"""0.11.0: open in a disposable, REMnux terminal, the note on egress labels recorded before Qubes support."""
import json
import os
from unittest import mock

from base import LabCase
from noxy import db, launch, qubes, sessions
from test_server import ServerBase


class CleanUrlTests(LabCase):
    def test_accepts_web_urls_and_hosts(self):
        self.assertEqual(launch.clean_url("https://evil.example/a?b=1&c=2"), "https://evil.example/a?b=1&c=2")
        self.assertEqual(launch.clean_url(" http://1.2.3.4:8080/x "), "http://1.2.3.4:8080/x")
        self.assertEqual(launch.clean_url("evil.example"), "https://evil.example/")

    def test_refuses_everything_else(self):
        for bad in ("javascript:alert(1)", "file:///etc/passwd", "ftp://x.example/", "https://a b.example/",
                    "https://x.example/\x1b[31m", "https://x.example/\nHost: y", "", "https://" + "a" * 2100, "-o/tmp/x",
                    "evil.example; rm -rf ~"):
            with self.assertRaises(launch.LaunchError, msg=repr(bad)):
                launch.clean_url(bad)


class OpenInDvmTests(LabCase):
    def test_qubes_only(self):
        with self.assertRaises(launch.LaunchError):
            launch.open_in_dvm(db.connect(), "https://x.example/")

    def test_runs_without_a_shell_and_logs(self):
        os.environ["NOXY_PROFILE"] = "qubes"
        con = db.connect()
        with mock.patch.object(launch.shutil, "which", return_value="/usr/bin/qvm-open-in-dvm"), \
                mock.patch.object(launch.subprocess, "Popen") as popen:
            r = launch.open_in_dvm(con, "https://evil.example/a?x=$(id)")
        args, kw = popen.call_args
        self.assertEqual(args[0], ["/usr/bin/qvm-open-in-dvm", "https://evil.example/a?x=$(id)"])
        self.assertTrue(kw["start_new_session"])
        self.assertNotIn("shell", kw)
        self.assertTrue(r["started"])
        row = con.execute("SELECT action, command, exit FROM command_log ORDER BY ts DESC LIMIT 1").fetchone()
        self.assertEqual((row[0], row[2]), ("open in disposable", 0))
        con.close()

    def test_missing_tool(self):
        os.environ["NOXY_PROFILE"] = "qubes"
        with mock.patch.object(launch.shutil, "which", return_value=None):
            with self.assertRaises(launch.LaunchError):
                launch.open_in_dvm(db.connect(), "https://x.example/")


class RemnuxTests(LabCase):
    def test_plan(self):
        home = str(self.home)                        # a real /home/user would bring its own rc file along
        p = launch.remnux_plan("Phish: Invoice #4471!", home=home)
        self.assertEqual(p["folder"], f"{home}/cases/phish-invoice-4471")
        c = p["command"]
        self.assertEqual(c[:6], ["podman", "run", "--rm", "-it", "-u", "0"], "container root is you (rootless podman)")
        self.assertNotIn("--userns=keep-id", " ".join(c), "keep-id copies the whole image")
        self.assertIn(f"{home}/cases/phish-invoice-4471:/root/files:Z", c)
        self.assertEqual(c[c.index("-w") + 1], "/root/files")
        self.assertIn("/tmp/.X11-unix:/tmp/.X11-unix:ro", c)
        self.assertTrue(any(x.startswith("DISPLAY=") for x in c))
        self.assertIsNone(p["rc"])
        self.assertEqual(c[-1], "bash")

    def test_plan_loads_your_shortcuts(self):
        rc = self.home / ".config" / "remnux" / "bash_aliases"
        rc.parent.mkdir(parents=True)
        rc.write_text("alias ll='ls -la'\n")
        c = launch.remnux_plan("x", home=self.home)["command"]
        self.assertIn(f"{rc}:/root/.noxy-rc:ro", c)
        self.assertEqual(c[-3:], ["bash", "--rcfile", "/root/.noxy-rc"])
        self.assertEqual(launch.case_slug("../../etc"), "etc")
        self.assertEqual(launch.case_slug("!!!"), "scratch")

    def test_terminal(self):
        con = db.connect()
        tools = {"podman": "/usr/bin/podman", "xfce4-terminal": "/usr/bin/xfce4-terminal"}
        with mock.patch.object(launch.shutil, "which", side_effect=lambda t: tools.get(t)), \
                mock.patch.object(launch.subprocess, "Popen") as popen, mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DISPLAY", None)
            r = launch.remnux_terminal(con, "lure check", home=self.home)
        args, kw = popen.call_args
        self.assertEqual(args[0][:4], ["xfce4-terminal", "--title", "REMnux: lure check", "-x"])
        self.assertEqual(args[0][4:6], ["podman", "run"])
        self.assertEqual(kw["env"]["DISPLAY"], ":0")
        self.assertTrue(os.path.isdir(r["folder"]))
        con.close()

    def test_no_podman_or_terminal(self):
        con = db.connect()
        with mock.patch.object(launch.shutil, "which", return_value=None):
            with self.assertRaises(launch.LaunchError):
                launch.remnux_terminal(con, "x", home=self.home)
        with mock.patch.object(launch.shutil, "which", side_effect=lambda t: "/usr/bin/podman" if t == "podman" else None):
            with self.assertRaises(launch.LaunchError):
                launch.remnux_terminal(con, "x", home=self.home)
        con.close()


class EgressLabelTests(LabCase):
    def test_old_label_is_marked_on_qubes(self):
        self.assertEqual(qubes.display_egress("home IP (eth0)"), "home IP (eth0)", "plain profile: a real home IP")
        os.environ["NOXY_PROFILE"] = "qubes"
        self.assertEqual(qubes.display_egress("home IP (eth0)"), f"home IP (eth0): {qubes.OLD_LABEL}")
        self.assertEqual(qubes.display_egress("sys-vpn-nl (10.137.0.21)"), "sys-vpn-nl (10.137.0.21)")
        self.assertIsNone(qubes.display_egress(None))


class LaunchRouteTests(ServerBase):
    def test_routes(self):
        st, _, raw = self.req("POST", "/api/sessions", {"name": "web case"})
        sid = json.loads(raw)["id"]
        self.assertEqual(self.req("POST", "/api/open-dvm", {"url": "https://x.example/"})[0], 400, "needs confirm")
        st, _, raw = self.req("POST", "/api/open-dvm", {"url": "https://x.example/", "confirm": True})
        self.assertEqual(st, 400, "plain profile: refused")
        self.assertEqual(self.req("POST", "/api/open-dvm", {"url": "https://x.example/", "confirm": True}, token=False)[0], 403)
        st, _, raw = self.req("GET", f"/api/sessions/{sid}/remnux")
        self.assertEqual(st, 200)
        plan = json.loads(raw)
        self.assertTrue(plan["folder"].endswith("/cases/web-case"))
        self.assertIn("podman run", plan["text"])
        st, _, raw = self.req("GET", "/api/pulse")
        self.assertIn("qubes", json.loads(raw))
