"""Firewall overview: ufw status parser, snapshot service, polkit rule."""
import json
from unittest import mock

from base import LabCase
from noxy import control, setup
from test_server import ServerBase

UFW = """Status: active
Logging: on (low)
Default: deny (incoming), deny (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
Anywhere on proton-us      ALLOW OUT   Anywhere                   # noxy-vpn
203.0.113.10 51820/udp     ALLOW OUT   Anywhere                   # noxy-vpn
67/udp                     ALLOW OUT   Anywhere                   # noxy: DHCP renewals
10.0.0.0/8                 DENY OUT    Anywhere                   # noxy: no private networks
Anywhere (v6) on proton-us ALLOW OUT   Anywhere (v6)              # noxy-vpn
"""


class ParseTests(LabCase):
    def test_parse(self):
        fw = control.parse_ufw(UFW)
        self.assertEqual(fw["status"], "active")
        self.assertEqual(fw["defaults"], {"incoming": "deny", "outgoing": "deny", "routed": "deny"})
        self.assertEqual(len(fw["rules"]), 5)
        r = fw["rules"][0]
        self.assertEqual((r["to"], r["action"], r["direction"], r["comment"], r["v6"]), ("Anywhere on proton-us", "allow", "out", "noxy-vpn", False))
        self.assertEqual(fw["rules"][3]["action"], "deny")
        self.assertTrue(fw["rules"][4]["v6"])
        self.assertEqual(fw["rules"][4]["to"], "Anywhere on proton-us")

    def test_inactive(self):
        fw = control.parse_ufw("Status: inactive\n")
        self.assertEqual((fw["status"], fw["rules"]), ("inactive", []))

    def test_unit_and_polkit_text(self):
        unit = setup.FIREWALL.format(out="/var/lib/noxy/firewall.txt", group="noxy")
        self.assertIn("ExecStart=/bin/sh -c '/usr/sbin/ufw status verbose", unit)
        self.assertNotIn("/home", unit.split("ExecStart")[1], "nothing from your account runs as root")
        self.assertIn('unit == "noxy-firewall.service" && verb == "start"', setup.POLKIT)

    def test_without_unit(self):
        control._fw.update(ts=0, data=None)
        with mock.patch.object(control.Path, "exists", return_value=False):
            fw = control.firewall(force=True)
        self.assertFalse(fw["available"])
        self.assertIn("setup lab", fw["error"])


class FirewallApiTests(ServerBase):
    def test_route(self):
        st, _, raw = self.req("GET", "/api/firewall")
        self.assertEqual(st, 200)
        self.assertIn("available", json.loads(raw))
        self.assertEqual(self.req("GET", "/api/firewall", token=False)[0], 403)
