"""0.17.0: pins mark what needs another look; per case, validated, and never in a tuning bundle."""
import json

from base import LabCase
from noxy import db, report, sessions


class PinTests(LabCase):
    def setUp(self):
        super().setUp()
        self.con = db.connect()
        self.sid = sessions.start(self.con, "pins", at=self.t0)

    def tearDown(self):
        self.con.close()
        super().tearDown()

    def test_pin_and_unpin(self):
        r = sessions.set_pin(self.con, self.sid, "domain", "Lure-Demo.Example.NET.")
        self.assertEqual((r["kind"], r["value"]), ("domain", "lure-demo.example.net"))
        sessions.set_pin(self.con, self.sid, "domain", "lure-demo.example.net")          # twice is once
        sessions.set_pin(self.con, self.sid, "url", "https://lure-demo.example.net/A")
        self.assertEqual(len(sessions.pins(self.con, self.sid)), 2)
        sessions.set_pin(self.con, self.sid, "domain", "LURE-demo.example.net", pinned=False)
        self.assertEqual([p["kind"] for p in sessions.pins(self.con, self.sid)], ["url"])
        self.assertEqual(sessions.pins(self.con, self.sid)[0]["value"], "https://lure-demo.example.net/A", "URLs keep their case")

    def test_an_address_is_an_ip(self):
        self.assertEqual(sessions.pin_key("domain", "198.51.100.7"), ("ip", "198.51.100.7"))

    def test_invalid_pins(self):
        for kind, value in (("process", "bash"), ("url", ""), ("url", "javascript:alert(1)"), ("ip", "1.2.3.999"), ("file", "notahash"), ("domain", "a b.example"), ("file", "x" * 3000)):
            with self.assertRaises(sessions.SessionError):
                sessions.set_pin(self.con, self.sid, kind, value)
        with self.assertRaises(sessions.SessionError):
            sessions.set_pin(self.con, "nope", "ip", "198.51.100.7")

    def test_pins_go_with_the_case(self):
        sessions.set_pin(self.con, self.sid, "ip", "198.51.100.7")
        sessions.end(self.con, self.sid)
        sessions.delete_many(self.con, [self.sid])
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM pins").fetchone()[0], 0)

    def test_in_the_report_not_in_tuning(self):
        sessions.set_pin(self.con, self.sid, "ip", "198.51.100.7")
        sessions.end(self.con, self.sid)
        m = report.model(self.con, self.sid)
        sec = next(s for s in m["sections"] if s["id"] == "pinned")
        self.assertEqual(len(sec["rows"]), 1)
        doc = json.loads(report.to_tuning(m))
        self.assertNotIn("pinned", doc["sections"])
        self.assertNotIn("198.51.100.7", json.dumps(doc))
