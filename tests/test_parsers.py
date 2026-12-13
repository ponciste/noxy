"""audit.log parser and pcap reader, including hostile and broken input."""
import struct
import time

from base import LabCase, fixtures
from noxy import audit, pcap, util


class AuditTests(LabCase):
    def test_decode_saddr(self):
        self.assertEqual(audit.decode_saddr("020004C8010203280000000000000000"), "1.2.3.40:1224")
        v6 = "0A0001BB00000000" + "20010DB8000000000000000000000001" + "00000000"
        self.assertEqual(audit.decode_saddr(v6), "[2001:db8::1]:443")
        self.assertIsNone(audit.decode_saddr("01002F72756E2F6462757300"))     # unix socket
        self.assertIsNone(audit.decode_saddr("zz"))
        self.assertEqual(audit.split_dest("[2001:db8::1]:443"), ("2001:db8::1", 443))

    def test_parse_fixture(self):
        self.write_evidence(pcap=False)
        events, marks = audit.parse(audit.log_files(), since=self.t0 - 60)
        execs = [e for e in events if e["key"] == "exec"]
        nets = [e for e in events if e["key"] == "net"]
        self.assertTrue(any(e["cmdline"] == '/bin/sh -c "npm install --silent --no-progress"' for e in execs))
        self.assertTrue(all(e["dest"] for e in nets), "unix sockets must be dropped")
        self.assertIn("1.2.3.40:1224", {e["dest"] for e in nets})
        watch = [e for e in events if e["key"] == "persist"][0]
        self.assertEqual(watch["paths"], [f"{fixtures.HOME}/.config/autostart/update.desktop"])
        self.assertEqual({m["kind"] for m in marks}, {"DAEMON_START", "CONFIG_CHANGE"})
        self.assertTrue(all(e["exe"] for e in execs))

    def test_long_argument_and_node_prefix(self):
        long_arg = "A" * 50
        text = (f"node=lab type=SYSCALL msg=audit({self.t0:.3f}:7): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=2 "
                f'uid=1000 comm="x" exe="/usr/bin/x" key="exec"\n'
                f"node=lab type=EXECVE msg=audit({self.t0:.3f}:7): argc=2 a0=\"x\" a1_len=100 "
                f"a1[0]={long_arg.encode().hex()} a1[1]={long_arg.encode().hex()}\n")
        (util.AUDIT_DIR / "audit.log").write_text(text)
        events, _ = audit.parse(audit.log_files())
        self.assertEqual(events[0]["cmdline"], "x " + long_arg * 2)

    def test_window_and_garbage(self):
        (util.AUDIT_DIR / "audit.log").write_text("garbage line\n\x00\xff\ntype=SYSCALL msg=audit(abc:1): x\n" +
                                                  fixtures.audit_log(self.t0))
        events, _ = audit.parse(audit.log_files(), since=self.t0 + 65, until=self.t0 + 75)
        self.assertTrue(events)
        self.assertTrue(all(self.t0 + 65 <= e["ts"] <= self.t0 + 75 for e in events))

    def test_rotated_order(self):
        for n in ("audit.log", "audit.log.1", "audit.log.10", "audit.log.2"):
            (util.AUDIT_DIR / n).write_text("")
        self.assertEqual([p.name for p in audit.log_files()], ["audit.log.10", "audit.log.2", "audit.log.1", "audit.log"])


class PcapTests(LabCase):
    def test_lure_capture(self):
        p = fixtures.lure_pcap(self.tmp / "x.pcap", self.t0)
        r = pcap.parse_file(p)
        self.assertEqual([d["name"] for d in r["dns"]], ["api.github.com", "lure-demo.example.net"])
        self.assertEqual(r["dns"][1]["qtype"], "AAAA")
        self.assertEqual([t["name"] for t in r["tls"]], ["lure-demo.example.net"], "SNI split over two segments")
        self.assertEqual(len(r["http"]), 6)
        self.assertEqual(r["http"][0]["name"], "1.2.3.40:1224")
        self.assertTrue(r["http"][0]["uri"].startswith("/api/checkStatus?processInfo="))
        self.assertEqual(sum(1 for s in r["syn"] if s["dport"] == 1224), 6)
        self.assertEqual(r["udp"][0]["count"], 2)

    def test_window(self):
        p = fixtures.lure_pcap(self.tmp / "x.pcap", self.t0)
        r = pcap.parse_file(p, since=self.t0 + 70, until=self.t0 + 80)
        self.assertEqual(len(r["http"]), 2)

    def test_pcapng_refused(self):
        p = self.tmp / "x.pcapng"
        p.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
        with self.assertRaises(pcap.PcapError):
            pcap.parse_file(p)

    def test_truncated_and_hostile_lengths(self):
        p = fixtures.lure_pcap(self.tmp / "x.pcap", self.t0)
        data = p.read_bytes()
        (self.tmp / "cut.pcap").write_bytes(data[:len(data) - 37])
        r = pcap.parse_file(self.tmp / "cut.pcap")
        self.assertGreater(r["packets"], 10)
        evil = data[:24] + struct.pack("<IIII", int(time.time()), 0, 0x7FFFFFFF, 0x7FFFFFFF) + b"\x00" * 64
        (self.tmp / "evil.pcap").write_bytes(evil)
        self.assertEqual(pcap.parse_file(self.tmp / "evil.pcap")["packets"], 0)

    def test_fuzz_no_exceptions(self):
        import random
        rnd = random.Random(7)
        p = fixtures.lure_pcap(self.tmp / "x.pcap", self.t0)
        base = bytearray(p.read_bytes())
        for i in range(150):
            b = bytearray(base)
            for _ in range(20):
                j = rnd.randrange(24, len(b))
                b[j] = rnd.randrange(256)
            (self.tmp / "f.pcap").write_bytes(bytes(b))
            pcap.parse_file(self.tmp / "f.pcap")          # must never raise
        for blob in (b"", b"\x16\x03\x01\x00", b"\x16" + b"\xff" * 60):
            pcap.parse_sni(blob)
        self.assertIsNone(pcap.parse_dns_query(b"\x00" * 12 + b"\xc0\x0c" + b"\x00" * 4))
        self.assertIsNone(pcap.parse_http(b"GARBAGE / HTTP/1.1\r\n"))

    def test_safe_text(self):
        s = util.safe_text("ok\x1b[31mred‮txt.exe" + "x" * 5000, 100)
        self.assertNotIn("\x1b", s)
        self.assertNotIn("‮", s)
        self.assertIn("more chars", s)
