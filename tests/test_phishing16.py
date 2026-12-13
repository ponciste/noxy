"""0.17.1, shaped like a phishing detonation (synthetic values, no case data): automatic lookups that say why they
did not run, Encrypted Client Hello names, the Microsoft sign-in look-alike finding, hop tags, common infrastructure,
what was opened in the exports, and the disposable's visibility settings."""
import importlib.util
import json
from pathlib import Path
from unittest import mock

from base import LabCase
from noxy import analysis, control, db, launch, report, sessions, ti

CLIENT = "10.137.0.50"
RESOLVER = "10.139.1.1"
KIT = "203.0.113.71"           # documentation addresses only
ASSETS = "198.51.100.67"
SERVICE = Path(__file__).resolve().parent.parent / "hardening" / "noxy_openurl.py"


class Wire(LabCase):
    def setUp(self):
        super().setUp()
        self.con = db.connect()
        self.sid = sessions.start(self.con, "phish", at=self.t0 - 60)

    def tearDown(self):
        self.con.close()
        super().tearDown()

    def row(self, kind, ts, src, dst, sport, dport, name=None, **kw):
        cols = dict(session_id=self.sid, kind=kind, ts=self.t0 + ts, src=src, dst=dst, sport=sport, dport=dport, name=name, **kw)
        self.con.execute(f"INSERT INTO net({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})", tuple(cols.values()))

    def lookup(self, ts, name, addr):
        self.row("dns", ts, CLIENT, RESOLVER, 50000, 53, name, qtype="A")
        self.row("answer", ts + 0.05, RESOLVER, CLIENT, 53, 50000, name, answer=addr)

    def test_ech_takes_the_name_from_dns(self):
        self.lookup(1, "lure-site.kit.example", KIT)
        self.row("tls", 2, CLIENT, KIT, 41000, 443, "cloudflare-ech.com")
        self.row("flow", 2, CLIENT, KIT, 41000, 443, proto="tcp", bytes_out=900, bytes_in=4000)
        self.con.commit()
        n = analysis.network(self.con, self.sid)
        t = n["tls"][0]
        self.assertEqual((t["name"], t["outer"], t["ech"]), ("lure-site.kit.example", "cloudflare-ech.com", True))
        self.assertEqual(n["flows"][0]["name"], "lure-site.kit.example", "the connection carries the real name")
        values = {i["value"] for i in analysis.indicators(self.con, self.sid)}
        self.assertIn("lure-site.kit.example", values)
        self.assertNotIn("cloudflare-ech.com", values, "the provider's ECH name is never an indicator")

    def test_ech_without_a_lookup_keeps_the_outer_name_marked(self):
        self.row("tls", 2, CLIENT, KIT, 41000, 443, "cloudflare-ech.com")
        self.con.commit()
        t = analysis.network(self.con, self.sid)["tls"][0]
        self.assertEqual((t["name"], t["ech"]), ("cloudflare-ech.com", True))

    def test_microsoft_signin_lookalike(self):
        self.lookup(1, "kit-bucket-1.cos.na-siliconvalley.myqcloud.com", KIT)
        self.lookup(3, "aadcdn.msauth.net", ASSETS)
        self.lookup(3.5, "logincdn.msftauth.net", ASSETS)
        self.con.commit()
        f = [f for f in analysis.network(self.con, self.sid)["findings"] if "sign-in" in f["what"]]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sev"], "medium")
        self.assertIn("after kit-bucket-1.cos.na-siliconvalley.myqcloud.com", f[0]["evidence"])
        self.assertIn("no Microsoft sign-in host contacted", f[0]["evidence"])

    def test_real_microsoft_signin_is_not_a_finding(self):
        self.lookup(1, "login.microsoftonline.com", ASSETS)
        self.lookup(2, "aadcdn.msauth.net", ASSETS)
        self.con.commit()
        self.assertFalse([f for f in analysis.network(self.con, self.sid)["findings"] if "sign-in" in f["what"]])


class Lists(LabCase):
    def test_hop_kinds(self):
        self.assertEqual(analysis.hop_kind("dub.sh"), "shortener")
        self.assertEqual(analysis.hop_kind("sites.google.com"), "site builder")
        self.assertEqual(analysis.hop_kind("x.pages.dev"), "site builder")
        self.assertEqual(analysis.hop_kind("b-1.cos.na-siliconvalley.myqcloud.com"), "storage")
        self.assertIsNone(analysis.hop_kind("google.com"))
        self.assertIsNone(analysis.hop_kind("notdub.sh"))

    def test_common_infrastructure(self):
        for host in ("example.org", "cloudflare-dns.com", "ciscobinary.openh264.org", "dl.google.com", "fonts.googleapis.com",
                     "fonts.gstatic.com", "www.gstatic.com", "ssl.gstatic.com", "www.virustotal.com"):
            self.assertTrue(analysis._benign(host), host)
        for host in ("sites.google.com", "storage.googleapis.com", "firebasestorage.googleapis.com", "dub.sh",
                     "aadcdn.msauth.net", "code.jquery.com", "maxcdn.bootstrapcdn.com"):
            self.assertFalse(analysis._benign(host), host)

    def test_short_url(self):
        self.assertEqual(report.short_url("https://kit.example/p?u=someone%40example.org"), "https://kit.example/p?...")
        self.assertEqual(report.short_url("https://kit.example/p#tok"), "https://kit.example/p")
        self.assertEqual(report.short_url("https://kit.example/"), "https://kit.example/")


class OpenedInExports(LabCase):
    def test_opened_section_and_not_in_tuning(self):
        con = db.connect()
        sid = sessions.start(con, "phish", at=self.t0 - 60)
        con.execute("INSERT INTO command_log(ts, source, action, command, exit, output, seconds, python) VALUES(?,?,?,?,?,?,?,?)",
                    (self.t0 - 30, "ui", "open in disposable",
                     "qrexec-client-vm @dispvm:noxy-sketchy noxy.OpenURL https://lure.example/a?r=someone (user agent win-ff159)",
                     0, "", 0, 0))
        sessions.end(con, sid)
        tree = [{"kind": "disposable", "url": "https://lure.example/a?r=someone", "ua": "win-ff159", "first": self.t0 - 29,
                 "origin": "disposable 10.138.3.4"}]
        with mock.patch.object(analysis, "traffic_tree", return_value=tree):
            m = report.model(con, sid)
        sec = next(s for s in m["sections"] if s["id"] == "opened")
        self.assertEqual(sec["rows"][0]["url"], "https://lure.example/a?...")
        self.assertEqual(sec["rows"][0]["ua"], "win-ff159")
        self.assertIn("Query strings are left out", sec["note"])
        doc = json.loads(report.to_tuning(m))
        self.assertNotIn("opened", doc["sections"])
        con.close()


class AutoLookups(LabCase):
    def setUp(self):
        super().setUp()
        self.con = db.connect()

    def tearDown(self):
        self.con.close()
        super().tearDown()

    def logs(self):
        return [tuple(r) for r in self.con.execute("SELECT action, exit, output FROM command_log WHERE action='threat intel'")]

    def test_no_key_is_a_choice_not_a_log_line(self):
        r = launch._ti_after_open(self.con, "https://lure.example/a")
        self.assertEqual((r["queued"], r["logged"], r["why"]), (False, False, ti.AUTO_NO_KEY))
        self.assertEqual(self.logs(), [])

    def test_a_failure_is_logged_and_reported(self):
        with mock.patch.object(ti, "auto_blocker", return_value=None), \
             mock.patch.object(ti, "on_open", side_effect=RuntimeError("database is locked")):
            r = launch._ti_after_open(self.con, "https://lure.example/a", "cli")
        self.assertEqual((r["queued"], r["logged"]), (False, True))
        self.assertIn("database is locked", r["why"])
        self.assertEqual(self.logs(), [("threat intel", 1, "error: RuntimeError: database is locked")])

    def test_queued(self):
        with mock.patch.object(ti, "get_key", return_value="k" * 64):
            r = launch._ti_after_open(self.con, "https://lure.example/a")
        self.assertEqual(r, {"queued": True})
        self.assertEqual(self.logs(), [])

    def test_blocker_reasons(self):
        self.assertEqual(ti.auto_blocker("https://lure.example/a"), ti.AUTO_NO_KEY)
        with mock.patch.object(ti, "get_key", return_value="k" * 64):
            self.assertIsNone(ti.auto_blocker("https://lure.example/a"))
            self.assertIn("not looked up", ti.auto_blocker("https://" + "a" * 2100 + ".example/"))
        with mock.patch.object(ti, "settings", return_value=dict(ti.DEFAULTS, auto=False)):
            self.assertEqual(ti.auto_blocker("https://lure.example/a"), ti.AUTO_MANUAL)


class DisposableFirefox(LabCase):
    def test_visibility_settings(self):
        spec = importlib.util.spec_from_file_location("noxy_openurl_t16", SERVICE)
        svc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(svc)
        for ua in ("", launch.USER_AGENTS[0]["ua"]):
            js = svc.user_prefs(ua)
            self.assertIn('user_pref("network.http.http3.enable", false);', js)
            self.assertIn('user_pref("network.dns.echconfig.enabled", false);', js)
            self.assertIn('user_pref("network.dns.http3_echconfig.enabled", false);', js)
            self.assertIn('user_pref("network.trr.mode", 5);', js)
