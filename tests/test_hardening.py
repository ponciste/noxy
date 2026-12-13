"""Tests for the hardening kit (vm_harden.py). Run from the noxy folder:  python3 -m unittest discover -s tests"""
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "hardening"))

import vm_harden  # noqa: E402

class VmTests(unittest.TestCase):
    def test_netplan_yaml(self):
        y = vm_harden.netplan_yaml("ens33", "ens36")
        self.assertIn("ens33:", y)
        self.assertIn("use-dns: false", y)
        self.assertIn("9.9.9.10", y)
        self.assertNotIn("9.9.9.9,", y)
        self.assertIn("use-routes: false", y)
        self.assertNotIn("\t", y)

    def test_netplan_without_hostonly(self):
        y = vm_harden.netplan_yaml("ens33", None)
        self.assertNotIn("use-routes", y)

    def test_strip_jsonc(self):
        text = '{\n // comment\n "a": "x // not a comment", /* block */ "b": "q\\"s",\n}'
        import json
        self.assertEqual(json.loads(vm_harden.strip_jsonc(text)), {"a": "x // not a comment", "b": 'q"s'})

    def test_system_refuses_on_qubes(self):
        a = mock.Mock(only=None, dry_run=False)
        with mock.patch.object(vm_harden, "on_qubes", return_value=True):
            with self.assertRaises(SystemExit) as cm:
                vm_harden.cmd_system(a)
            self.assertIn("dom0", str(cm.exception))
            for step in ("network", "firewall", "utc", "services"):
                a.only = step
                with self.assertRaises(SystemExit) as cm:
                    vm_harden.cmd_system(a)
                self.assertIn("dom0", str(cm.exception), step)

    def test_sysctl_allowed_on_qubes(self):
        a = mock.Mock(only="sysctl", dry_run=True)
        with mock.patch.object(vm_harden, "on_qubes", return_value=True), \
                mock.patch.object(vm_harden, "need_root") as nr, mock.patch.object(vm_harden, "run_steps") as rs, \
                mock.patch.object(vm_harden, "say"):
            vm_harden.cmd_system(a)
        nr.assert_called_once()
        rs.assert_called_once_with(vm_harden.SYSTEM_STEPS, "sysctl")

    def test_no_em_dash_anywhere(self):
        root = os.path.join(HERE, "..")
        for dirpath, _, files in os.walk(root):
            for f in files:
                if f.endswith((".py", ".md", ".js", ".html", ".css")):
                    with open(os.path.join(dirpath, f), encoding="utf-8") as fh:
                        self.assertNotIn("\u2014", fh.read(), f)


if __name__ == "__main__":
    unittest.main()
