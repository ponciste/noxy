"""Shared test setup: a temporary data, audit, capture and home folder per test."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "tests")]

from noxy import analysis, db, sysmon, util  # noqa: E402
import fixtures  # noqa: E402,F401


class LabCase(unittest.TestCase):
    def setUp(self):
        # The plain-VM profile unless a test asks for Qubes: the suite gives the same results inside a qube.
        self._profile = os.environ.get("NOXY_PROFILE")
        os.environ["NOXY_PROFILE"] = "plain"
        # systemd sets INVOCATION_ID for every service, CI runners included; noxy reads it as "I am the user service"
        self._invocation = os.environ.pop("INVOCATION_ID", None)
        self.tmp = Path(tempfile.mkdtemp(prefix="noxy-test-"))
        self._saved = (util.DATA, util.AUDIT_DIR, util.PCAP_DIR)
        util.DATA = self.tmp / "data"
        util.AUDIT_DIR = self.tmp / "audit"
        util.PCAP_DIR = self.tmp / "pcap"
        for d in (util.AUDIT_DIR, util.PCAP_DIR, self.tmp / "home"):
            d.mkdir(parents=True)
        self.home = self.tmp / "home"
        self._home_env = os.environ.get("HOME")
        os.environ["HOME"] = str(self.home)            # nothing a test does lands in the real ~/cases
        self._sysmon_log = sysmon.LOG
        sysmon.LOG = self.tmp / "sysmonlog" / "sysmon.log"
        self._temp_dirs = analysis.TEMP_DIRS
        analysis.TEMP_DIRS = ()
        self.t0 = time.time() - 900
        db.init()

    def tearDown(self):
        if self._invocation is not None:
            os.environ["INVOCATION_ID"] = self._invocation
        if self._home_env is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._home_env
        if self._profile is None:
            os.environ.pop("NOXY_PROFILE", None)
        else:
            os.environ["NOXY_PROFILE"] = self._profile
        util.DATA, util.AUDIT_DIR, util.PCAP_DIR = self._saved
        analysis.TEMP_DIRS = self._temp_dirs
        sysmon.LOG = self._sysmon_log
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_evidence(self, malicious=True, pcap=True):
        (util.AUDIT_DIR / "audit.log").write_text(fixtures.audit_log(self.t0, malicious))
        if pcap:
            name = "lab-%s.pcap" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.t0))
            fixtures.lure_pcap(util.PCAP_DIR / name, self.t0)
