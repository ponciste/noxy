"""Qubes profile: detection, egress from the net qube, DNS, status lines, VPN UI off. Synthetic fixtures only."""
import json
import os
import socket
import struct
import subprocess
import sys
from pathlib import Path
from unittest import mock

from base import ROOT, LabCase
from noxy import commands, control, db, qubes, status, util

ROUTE_HEAD = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"


def route_line(iface, gw, metric=0, dest="00000000", mask="00000000"):
    hexgw = "%08X" % struct.unpack("<I", socket.inet_aton(gw))[0]
    return f"{iface}\t{dest}\t{hexgw}\t0003\t0\t0\t{metric}\t{mask}\t0\t0\t0\n"


class QubesCase(LabCase):
    """A fake Qubes VM under the test folder: marker, service gates, routes, interfaces, BTF, rc.local, resolv.conf."""

    def setUp(self):
        super().setUp()
        os.environ["NOXY_PROFILE"] = "qubes"
        q = self.tmp / "qubes"
        self.paths = {"MARK": q / "usr-share-qubes", "SERVICE_DIR": q / "qubes-service", "ROUTE": q / "route",
                      "SYS_NET": q / "sys-class-net", "BTF": q / "btf" / "vmlinux", "RC_LOCAL": q / "rc.local"}
        self._saved_q = {k: getattr(qubes, k) for k in self.paths}
        for k, v in self.paths.items():
            setattr(qubes, k, v)
        self.paths["MARK"].mkdir(parents=True)
        self.paths["SERVICE_DIR"].mkdir()
        self.paths["SYS_NET"].mkdir()
        self._saved_name = dict(qubes._name)
        qubes._name.clear()
        qubes._name["v"] = "noxy"
        self.resolv = q / "resolv.conf"
        self._saved_resolv, self._saved_tz = status.RESOLV_FILES, status.LOCALTIME
        status.RESOLV_FILES = (str(self.resolv),)
        zi = q / "zoneinfo" / "Etc"
        zi.mkdir(parents=True)
        (zi / "UTC").write_text("TZif")
        (q / "localtime").symlink_to(zi / "UTC")
        status.LOCALTIME = str(q / "localtime")

    def tearDown(self):
        for k, v in self._saved_q.items():
            setattr(qubes, k, v)
        qubes._name.clear()
        qubes._name.update(self._saved_name)
        status.RESOLV_FILES, status.LOCALTIME = self._saved_resolv, self._saved_tz
        super().tearDown()

    # -- fixture builders
    def online(self, gw="10.137.0.10", metric=0):
        qubes.ROUTE.write_text(ROUTE_HEAD + route_line("eth0", "0.0.0.0", 0, dest="0A890000", mask="FFFF0000")
                               + route_line("eth0", gw, metric))

    def offline(self):
        qubes.ROUTE.write_text(ROUTE_HEAD)

    def exits(self, mapping):
        util.DATA.mkdir(parents=True, exist_ok=True)
        (util.DATA / "config.json").write_text(json.dumps({"exits": mapping}))

    def healthy(self):
        """What a healthy noxy qube looks like from the inside (the parts these tests control)."""
        self.online()
        self.exits({"10.137.0.10": "sys-vpn-nl"})
        for g in ("noxy-capture", "noxy-sysmon"):
            (qubes.SERVICE_DIR / g).touch()
        qubes.BTF.parent.mkdir()
        qubes.BTF.write_bytes(b"\x9f\xeb")
        qubes.RC_LOCAL.write_text("#!/bin/sh\ntimedatectl set-timezone Etc/UTC\nsystemctl restart sysmon\n")
        self.resolv.write_text("nameserver 10.139.1.1\nnameserver 10.139.1.2\n")

    def by_id(self, st):
        return {c["id"]: c for c in st["checks"]}


class DetectionTests(QubesCase):
    def test_profile_switch(self):
        self.assertTrue(qubes.is_qubes())
        os.environ["NOXY_PROFILE"] = ""
        self.assertTrue(qubes.is_qubes(), "the marker folder decides when nothing is forced")
        self.paths["MARK"].rmdir()
        self.assertFalse(qubes.is_qubes())
        os.environ["NOXY_PROFILE"] = "plain"
        self.paths["MARK"].mkdir()
        self.assertFalse(qubes.is_qubes(), "a forced profile wins over the marker")

    def test_name_falls_back_to_hostname(self):
        qubes._name.clear()
        with mock.patch.object(util, "run", return_value=(127, "not found")):
            self.assertEqual(qubes.name(), socket.gethostname())
        qubes._name.clear()
        with mock.patch.object(util, "run", return_value=(0, "noxy\n")) as run:
            self.assertEqual(qubes.name(), "noxy")
            self.assertEqual(qubes.name(), "noxy")
            self.assertEqual(run.call_count, 1, "qubesdb-read runs once per process, never per poll")
        qubes._name.clear()
        with mock.patch.object(util, "run", return_value=(0, "noxy; rm -rf ~\n")):
            self.assertEqual(qubes.name(), socket.gethostname(), "an odd answer is not used in commands")

    def test_gateway_from_routes(self):
        self.online("10.137.0.10")
        self.assertEqual(qubes.gateway(), ("10.137.0.10", "eth0"))
        qubes.ROUTE.write_text(ROUTE_HEAD + route_line("eth0", "10.137.0.10", 100) + route_line("eth1", "10.137.0.20", 5))
        self.assertEqual(qubes.gateway(), ("10.137.0.20", "eth1"), "lowest metric wins")
        self.offline()
        self.assertEqual(qubes.gateway(), (None, None))
        qubes.ROUTE.unlink()
        self.assertEqual(qubes.gateway(), (None, None))
        qubes.ROUTE.write_text(ROUTE_HEAD + "eth0\t00000000\tZZZZ\t0003\t0\t0\t0\t00000000\t0\t0\t0\n")
        self.assertEqual(qubes.gateway(), (None, None), "garbage is ignored, not fatal")

    def test_exit_names(self):
        cfg = {"exits": {"10.137.0.10": "sys-vpn-nl", "10.137.0.5": "sys-firewall", "10.137.0.6": "direct",
                         "10.137.0.7": "", "10.137.0.8": 42}}
        self.assertEqual(qubes.exit_info(None, cfg), {"name": None, "kind": "offline"})
        self.assertEqual(qubes.exit_info("10.137.0.10", cfg), {"name": "sys-vpn-nl", "kind": "exit"})
        self.assertEqual(qubes.exit_info("10.137.0.5", cfg)["kind"], "direct")
        self.assertEqual(qubes.exit_info("10.137.0.6", cfg)["kind"], "direct")
        for gw in ("10.137.0.7", "10.137.0.8", "10.137.0.99"):
            self.assertEqual(qubes.exit_info(gw, cfg), {"name": f"net qube {gw} (unnamed)", "kind": "unnamed"})
        self.assertEqual(qubes.exit_info("10.137.0.10", {"exits": ["x"]})["kind"], "unnamed")
        self.assertNotIn("\x1b", qubes.exit_info("1.2.3.4", {"exits": {"1.2.3.4": "evil\x1b[31m"}})["name"])

    def test_rc_local(self):
        for text, ok in (("timedatectl set-timezone Etc/UTC\n", True), ("  timedatectl set-timezone UTC\n", True),
                         ("# timedatectl set-timezone Etc/UTC\n", False), ("timedatectl set-timezone Europe/Berlin\n", False)):
            qubes.RC_LOCAL.write_text(text)
            self.assertEqual(qubes.rc_local_utc(), ok, text)
        qubes.RC_LOCAL.unlink()
        self.assertFalse(qubes.rc_local_utc())

    def test_gates_and_disposables(self):
        self.assertEqual(qubes.gates(), {"noxy-capture": False, "noxy-sysmon": False})
        (qubes.SERVICE_DIR / "noxy-capture").touch()
        self.assertEqual(qubes.gates(), {"noxy-capture": True, "noxy-sysmon": False})
        for n in ("eth0", "vif12.0", "vif9.0", "lo"):
            (qubes.SYS_NET / n).mkdir()
        self.assertEqual(qubes.disposables(), ["vif12.0", "vif9.0"])


class EgressTests(QubesCase):
    def test_named_vpn_exit(self):
        self.online()
        self.exits({"10.137.0.10": "sys-vpn-nl"})
        eg = status.egress()
        self.assertEqual((eg["mode"], eg["state"], eg["tone"]), ("exit", "ok", "ok"))
        self.assertEqual(eg["label"], "sys-vpn-nl (10.137.0.10)")
        self.assertEqual(eg["ip_label"], "sys-vpn-nl")
        self.assertIn("qvm-prefs noxy netvm", eg["hint"])
        self.assertNotIn("vpn on", eg["hint"])

    def test_unnamed_exit_explains_config(self):
        self.online("10.137.0.33")
        eg = status.egress()
        self.assertEqual((eg["mode"], eg["state"]), ("exit", "info"))
        self.assertEqual(eg["label"], "net qube 10.137.0.33 (unnamed)")
        self.assertIn('"10.137.0.33"', eg["hint"])
        self.assertIn("visible_gateway", eg["hint"])

    def test_direct_warns(self):
        self.online("10.137.0.5")
        self.exits({"10.137.0.5": "sys-firewall"})
        eg = status.egress()
        self.assertEqual((eg["mode"], eg["state"], eg["ip_label"]), ("direct", "warn", "home IP"))

    def test_offline(self):
        self.offline()
        eg = status.egress()
        self.assertEqual((eg["mode"], eg["state"], eg["gateway"]), ("offline", "ok", None))

    def test_plain_profile_unchanged(self):
        os.environ["NOXY_PROFILE"] = "plain"
        eg = status.egress()
        self.assertIn(eg["mode"], ("offline", "home", "vpn"))
        self.assertIn("ip_label", eg)

    def test_public_ip_asks_again_when_the_exit_changes(self):
        self.online("10.137.0.10")
        self.exits({"10.137.0.10": "sys-vpn-nl", "10.137.0.11": "sys-vpn-us"})
        con = db.connect()
        pip = control.PublicIP()
        answers = iter([b"203.0.113.10", b"198.51.100.20"])

        def fake(*_a, **_k):
            r = mock.MagicMock()
            r.__enter__.return_value.read.return_value = next(answers)
            return r
        with mock.patch("urllib.request.urlopen", side_effect=fake) as uo:
            v1 = pip.get(con)
            self.assertEqual((v1["ip"], v1["label"]), ("203.0.113.10", "sys-vpn-nl"))
            pip.get(con)
            self.assertEqual(uo.call_count, 1, "same exit: cached")
            self.online("10.137.0.11")                 # same eth0, another exit qube
            v2 = pip.get(con)
            self.assertEqual(uo.call_count, 2)
            self.assertEqual((v2["ip"], v2["label"]), ("198.51.100.20", "sys-vpn-us"))
        con.close()

    def test_exit_switch_is_recorded(self):
        con = db.connect()
        state = {}
        self.online("10.137.0.10")
        self.exits({"10.137.0.10": "sys-vpn-nl", "10.137.0.11": "sys-vpn-us"})
        control.egress_watch(con, state)
        self.online("10.137.0.11")
        control.egress_watch(con, state)
        self.offline()
        control.egress_watch(con, state)
        details = [r["detail"] for r in control.egress_changes(con, 0, None)]
        self.assertEqual(details, ["sys-vpn-us (10.137.0.11)", "offline (no net qube)"])
        con.close()


class DnsTests(QubesCase):
    def test_virtual_dns_is_ok(self):
        self.resolv.write_text("nameserver 10.139.1.1\nnameserver 10.139.1.2\n")
        c = status.dns_check()
        self.assertEqual(c["state"], "ok")
        self.assertIn("Qubes virtual DNS", c["detail"])
        self.assertIn("whoami.akamai.net", c["hint"])

    def test_filtering_resolver_still_warns_without_vmware_hint(self):
        self.resolv.write_text("nameserver 9.9.9.9\n")
        c = status.dns_check()
        self.assertEqual(c["state"], "warn")
        self.assertNotIn("vm_harden", c["hint"])

    def test_vmware_proxy_rule_is_plain_only(self):
        self.resolv.write_text("nameserver 192.168.40.2\n")
        self.assertNotEqual(status.dns_check()["state"], "warn")
        os.environ["NOXY_PROFILE"] = "plain"
        self.assertEqual(status.dns_check()["state"], "warn")


class StatusTests(QubesCase):
    def test_healthy_qube_has_no_false_warnings_in_qubes_lines(self):
        self.healthy()
        st = status.checks(self.home)
        c = self.by_id(st)
        self.assertEqual(st["profile"], "qubes")
        self.assertEqual(st["qubes"]["name"], "noxy")
        self.assertNotIn("vpn", c, "no VPN line on Qubes")
        for cid in ("qube", "egress", "dns", "rc-utc", "btf", "utc"):
            self.assertEqual(c[cid]["state"], "ok", (cid, c[cid]))
        self.assertEqual(c["firewall"]["state"], "info")
        self.assertNotIn("ufw off", c["firewall"]["detail"])
        self.assertNotIn("vm_harden.py system", json.dumps(st), "no system-level hardening steps on Qubes")
        self.assertNotIn("vpn on", json.dumps(st))

    def test_gates_off_are_info_not_failures(self):
        self.healthy()
        for g in ("noxy-capture", "noxy-sysmon"):
            (qubes.SERVICE_DIR / g).unlink()
        with mock.patch.object(status, "_procs", return_value=[]):    # not the Sysmon running in a real noxy qube
            c = self.by_id(status.checks(self.home))
        self.assertEqual(c["capture"]["state"], "info")
        self.assertIn("qvm-service -e noxy noxy-capture", c["capture"]["hint"])
        self.assertEqual(c["sysmon"]["state"], "info")
        self.assertNotIn("btf", c, "BTF only matters where Sysmon is meant to run")

    def test_gate_on_but_capture_down_fails(self):
        self.healthy()
        with mock.patch.object(status, "_procs", return_value=[]):
            c = self.by_id(status.checks(self.home))
        self.assertEqual(c["capture"]["state"], "fail")

    def test_missing_btf_and_rc_local(self):
        self.healthy()
        qubes.BTF.unlink()
        qubes.RC_LOCAL.write_text("#!/bin/sh\n")
        c = self.by_id(status.checks(self.home))
        self.assertEqual(c["btf"]["state"], "fail")
        self.assertIn("pvgrub2-pvh", c["btf"]["hint"])
        self.assertEqual(c["rc-utc"]["state"], "warn")

    def test_disposables_line(self):
        self.healthy()
        for n in ("eth0", "vif14.0", "vif15.0"):
            (qubes.SYS_NET / n).mkdir()
        c = self.by_id(status.checks(self.home))
        self.assertEqual(c["dvms"]["detail"], "gateway for 2 (vif14.0, vif15.0)")
        self.assertNotIn("vif", c["nics"]["detail"])

    def test_firewall_endpoint_does_not_touch_ufw(self):
        with mock.patch.object(util, "run") as run:
            fw = control.firewall(force=True)
        run.assert_not_called()
        self.assertFalse(fw["available"])
        self.assertTrue(fw["qubes"])


class RecipeAndCliTests(QubesCase):
    def test_recipes_swap_vpn_for_egress(self):
        topics = {t["topic"]: t for t in commands.recipes("all")}
        self.assertNotIn("vpn", topics)
        egress = " ".join(r["cmd"] for r in topics["egress"]["recipes"])
        self.assertIn("qvm-prefs noxy netvm sys-vpn-<cc>", egress)
        self.assertIn("dig +short whoami.akamai.net", egress)
        st = " ".join(r["cmd"] for r in topics["status"]["recipes"])
        self.assertNotIn("ufw", st)
        self.assertIn("nft list ruleset", st)

    def test_vpn_command_refuses_with_dom0_hint(self):
        env = dict(os.environ, NOXY_PROFILE="qubes", NOXY_DATA=str(util.DATA))
        p = subprocess.run([sys.executable, "-I", str(ROOT / "noxy.py"), "vpn", "status"], capture_output=True, text=True,
                           env=env, timeout=60)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("set in dom0", p.stderr)
        self.assertIn("netvm sys-vpn-<cc>", p.stderr)
