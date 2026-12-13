"""0.13.0: threat intel (VirusTotal) queue, budget, parsing, key handling, automatic lookups, routes, exports."""
import json
import os
import stat
import time
from unittest import mock

from base import LabCase
from noxy import db, launch, report, sessions, ti, util
from test_server import ServerBase

KEY = "a" * 63 + "9"


def domain_doc(created_days_ago=3000, malicious=0, ranks=True, **extra):
    now = time.time()
    a = {"last_analysis_stats": {"malicious": malicious, "suspicious": 0, "harmless": 60, "undetected": 30, "timeout": 0},
         "reputation": 0, "total_votes": {"harmless": 1, "malicious": 0}, "tags": ["dga"] if malicious else [],
         "creation_date": int(now - created_days_ago * 86400), "registrar": "Example Registrar",
         "categories": {"Forcepoint ThreatSeeker": "phishing" if malicious else "news"},
         "popularity_ranks": {"Tranco": {"rank": 1234, "timestamp": 1}} if ranks else {},
         "last_dns_records": [{"type": "A", "value": "93.184.215.14", "ttl": 60}],
         "last_analysis_results": {"EngineA": {"category": "malicious", "result": "phishing"}} if malicious else {},
         "whois": "Domain Name: EXAMPLE"}
    a.update(extra)
    return {"data": {"type": "domain", "id": "x", "attributes": a}}


def url_doc(**extra):
    a = {"last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 50, "undetected": 30, "timeout": 0},
         "url": "https://lure.example/a", "last_final_url": "https://kit.example/login",
         "redirection_chain": ["https://lure.example/a", "https://hop.example/r"], "last_http_response_code": 200,
         "title": "Sign in", "times_submitted": 3, "first_submission_date": 1700000000}
    a.update(extra)
    return {"data": {"type": "url", "id": "x", "attributes": a}}


class Fake:
    """A stand-in for VirusTotal: answers by path, records every call."""

    def __init__(self, answers=None, error=None):
        self.calls, self.answers, self.error = [], answers or {}, error

    def __call__(self, method, path, key, form=None):
        self.calls.append((method, path, form))
        if self.error:
            raise self.error
        for prefix, doc in self.answers.items():
            if path.startswith(prefix):
                if isinstance(doc, Exception):
                    raise doc
                return doc
        raise ti.VTError(404, "NotFoundError")


class TIBase(LabCase):
    def setUp(self):
        super().setUp()
        self.con = db.connect()
        self.w = ti.Worker()

    def tearDown(self):
        self.con.close()
        super().tearDown()

    def run_all(self, fake, n=10):
        for _ in range(n):
            self.w.step(fake)
        self.con.commit()

    def job(self, jid):
        return dict(self.con.execute("SELECT * FROM ti_jobs WHERE id=?", (jid,)).fetchone())


class IndicatorTests(LabCase):
    def test_classify(self):
        self.assertEqual(ti.classify("hxxps://Evil[.]example/a?x=1"), ("url", "https://Evil.example/a?x=1"))
        self.assertEqual(ti.classify("Login.Example.COM."), ("domain", "login.example.com"))
        self.assertEqual(ti.classify("93.184.215.14"), ("ip", "93.184.215.14"))
        self.assertEqual(ti.classify("A" * 64), ("file", "a" * 64))
        self.assertEqual(ti.classify("bücher.example")[1], "xn--bcher-kva.example")
        for bad in ("10.137.0.5", "192.168.1.1", "127.0.0.1", "", "not a thing", "ftp://x.example/", "x" * 3000):
            with self.assertRaises(ValueError, msg=bad):
                ti.classify(bad)

    def test_domain_key_and_shared_hosting(self):
        self.assertEqual(ti.domain_key("login.debitalert.example.com"), "example.com")
        self.assertEqual(ti.domain_key("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(ti.domain_key("kit-3f9a.pages.dev"), "kit-3f9a.pages.dev", "shared hosting: the full name")
        self.assertEqual(ti.domain_key("x.y.blob.core.windows.net"), "x.y.blob.core.windows.net")
        self.assertEqual(ti.domain_key("pages.dev"), "pages.dev")

    def test_benign_rules(self):
        self.assertIn("known platform domain", ti.benign_reason("accounts.google.com"))
        self.assertIsNone(ti.benign_reason("evil.github.io"), "shared hosting is never benign")
        self.assertIsNone(ti.benign_reason("tenant.sharepoint.com"))
        self.assertIsNone(ti.benign_reason("login-outlook-userverification.example.pro"))
        util.DATA.mkdir(parents=True, exist_ok=True)
        (util.DATA / "config.json").write_text(json.dumps({"ti": {"benign": ["mycorp.example"]}}))
        self.assertIn("your benign list", ti.benign_reason("vpn.mycorp.example"))

    def test_url_ids(self):
        self.assertEqual(ti.url_hash("HTTPS://Example.com"), ti.url_hash("https://example.com/"))
        self.assertEqual(len(ti.url_hash("https://x.example/a?b=1")), 64)
        self.assertNotIn("=", ti.url_b64("https://x.example/ab"))
        self.assertEqual(ti.api_path("url", "https://x.example/", "full"), "/urls/" + ti.url_b64("https://x.example/"))
        self.assertEqual(ti.api_path("domain", "example.com"), "/domains/example.com")
        self.assertTrue(ti.gui_link("ip", "93.184.215.14").endswith("/ip-address/93.184.215.14"))

    def test_settings_bounded_and_saved(self):
        util.DATA.mkdir(parents=True, exist_ok=True)
        (util.DATA / "config.json").write_text(json.dumps({"exits": {"a": "b"}, "ti": {"per_minute": "lots", "url_lookup": "weird"}}))
        cfg = ti.settings()
        self.assertEqual((cfg["per_minute"], cfg["url_lookup"]), (4, "hash"))
        ti.save_settings(auto=False, url_lookup="full", bogus=1)
        saved = json.loads((util.DATA / "config.json").read_text())
        self.assertEqual(saved["exits"], {"a": "b"}, "the rest of config.json stays")
        self.assertEqual((saved["ti"]["auto"], saved["ti"]["url_lookup"]), (False, "full"))
        self.assertNotIn("bogus", saved["ti"])


class KeyTests(LabCase):
    def test_key_file_private_and_hinted(self):
        self.assertIsNone(ti.get_key())
        self.assertEqual(ti.set_key(KEY), "...aaa9")
        self.assertEqual(stat.S_IMODE(os.stat(ti.key_path()).st_mode), 0o600)
        self.assertEqual(ti.get_key(), KEY)
        with self.assertRaises(ValueError):
            ti.set_key("not a key!")
        self.assertIsNone(ti.set_key(""))
        self.assertIsNone(ti.get_key())

    def test_key_never_in_the_database(self):
        ti.set_key(KEY)
        con = db.connect()
        ti.status(con)
        con.close()
        self.assertNotIn(KEY.encode(), db.path().read_bytes())


class QueueTests(TIBase):
    def test_automatic_minimum_on_open(self):
        sid = sessions.start(self.con, "c", at=util.iso(self.t0))
        self.assertIsNone(ti.on_open(self.con, "https://lure.example/a", sid), "no key: nothing queued")
        ti.set_key(KEY)
        r = ti.on_open(self.con, "https://kit.lure.example/a?email=x", sid)
        jobs = [dict(j) for j in self.con.execute("SELECT kind, value, mode, source, state FROM ti_jobs ORDER BY id")]
        self.assertEqual(jobs, [{"kind": "url", "value": "https://kit.lure.example/a?email=x", "mode": "hash", "source": "auto", "state": "queued"},
                                {"kind": "domain", "value": "lure.example", "mode": None, "source": "auto", "state": "queued"}])
        self.assertEqual(set(r), {"url", "domain"})

    def test_benign_domain_is_recorded_as_skipped(self):
        ti.set_key(KEY)
        ti.on_open(self.con, "https://docs.google.com/forms/x", None)
        dom = self.con.execute("SELECT state, detail FROM ti_jobs WHERE kind='domain'").fetchone()
        self.assertEqual(dom["state"], "skipped")
        self.assertIn("known platform domain", dom["detail"])
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM ti_jobs WHERE kind='url' AND state='queued'").fetchone()[0], 1)

    def test_ip_host_and_auto_off(self):
        ti.set_key(KEY)
        ti.on_open(self.con, "http://93.184.215.14/x", None)
        self.assertEqual(self.con.execute("SELECT kind FROM ti_jobs ORDER BY id").fetchall()[-1][0], "ip")
        ti.save_settings(auto=False)
        self.assertIsNone(ti.on_open(self.con, "https://other.example/", None))

    def test_dedup_and_force(self):
        a = ti.enqueue(self.con, "domain", "example.com")
        b = ti.enqueue(self.con, "domain", "example.com", force=True)
        self.assertEqual(a, b)
        self.assertEqual(self.job(a)["force"], 1)

    def test_cancel(self):
        a = ti.enqueue(self.con, "domain", "a.example")
        ti.enqueue(self.con, "domain", "b.example")
        self.assertEqual(ti.cancel(self.con, a), 1)
        self.assertEqual(ti.cancel(self.con), 1)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM ti_jobs WHERE state='queued'").fetchone()[0], 0)


class BudgetTests(TIBase):
    def test_minute_and_day(self):
        cfg, now = ti.settings(), time.time()
        for i in range(4):
            self.con.execute("INSERT INTO ti_calls(ts) VALUES(?)", (now - 50 + i,))
        when, why = ti.next_slot(self.con, cfg, now)
        self.assertAlmostEqual(when, now - 50 + 60.5, places=3)
        self.assertIn("4 a minute", why)
        start = now - (now % 86400)
        self.con.executemany("INSERT INTO ti_calls(ts) VALUES(?)", [(start + 1,)] * 496)
        when, why = ti.next_slot(self.con, cfg, now)
        self.assertEqual(when, start + 86400 + 5)
        self.assertIn("00:00 UTC", why)


class WorkerTests(TIBase):
    def setUp(self):
        super().setUp()
        ti.set_key(KEY)

    def test_lookup_parses_and_caches(self):
        jid = ti.enqueue(self.con, "domain", "lure.example", source="manual")
        self.con.commit()
        fake = Fake({"/domains/": domain_doc(created_days_ago=5, ranks=False)})
        self.run_all(fake)
        self.assertEqual(self.job(jid)["state"], "done")
        r = ti.get_result(self.con, "domain", "lure.example")
        self.assertEqual((r["status"], r["age_days"], r["ranks"], r["registrar"]), ("found", 5, {}, "Example Registrar"))
        self.assertEqual(r["verdict"], "suspicious", "a 5-day-old domain is suspicious")
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM ti_calls").fetchone()[0], 1)
        j2 = ti.enqueue(self.con, "domain", "lure.example", source="manual")
        self.con.commit()
        self.run_all(fake)
        self.assertEqual(len(fake.calls), 1, "a fresh result is not asked again")
        self.assertIn("cache", self.job(j2)["detail"])

    def test_url_by_hash_not_found_then_full(self):
        url = "https://lure.example/a?email=victim%40corp.example"
        jid = ti.enqueue(self.con, "url", url, mode="hash")
        self.con.commit()
        fake = Fake()
        self.run_all(fake)
        self.assertEqual(fake.calls[0], ("GET", "/urls/" + ti.url_hash(url), None), "only the hash leaves noxy")
        self.assertNotIn("victim", fake.calls[0][1])
        r = ti.get_result(self.con, "url", url)
        self.assertEqual((r["status"], r["looked_up_by"], r["verdict"]), ("not_found", "hash", "unknown"))
        ti.enqueue(self.con, "url", url, mode="full", force=True)
        self.con.commit()
        fake.answers = {"/urls/": url_doc()}
        self.run_all(fake)
        r = ti.get_result(self.con, "url", url)
        self.assertEqual((r["verdict"], r["final_url"], r["looked_up_by"]), ("malicious", "https://kit.example/login", "full URL"))
        self.assertEqual(r["redirects"], ["https://lure.example/a", "https://hop.example/r"])

    def test_manual_goes_before_automatic(self):
        ti.enqueue(self.con, "domain", "auto.example", source="auto")
        ti.enqueue(self.con, "domain", "mine.example", source="manual")
        self.con.commit()
        fake = Fake()
        self.w.step(fake)
        self.assertEqual(fake.calls[0][1], "/domains/mine.example")

    def test_rate_limit_waits_without_calling(self):
        now = time.time()
        self.con.executemany("INSERT INTO ti_calls(ts) VALUES(?)", [(now - 10,)] * 4)
        ti.enqueue(self.con, "domain", "a.example")
        self.con.commit()
        fake = Fake()
        wait = self.w.step(fake)
        self.assertEqual(fake.calls, [])
        self.assertGreater(wait, 40)
        self.assertEqual(self.w.status["state"], "waiting")

    def test_429_401_and_offline_requeue_and_pause(self):
        for err, state in ((ti.VTError(429, "QuotaExceededError"), "paused"), (ti.VTError(401, "WrongCredentialsError"), "paused"),
                           (ti.VTError(0, "no route"), "paused")):
            self.con.execute("DELETE FROM ti_jobs")
            self.con.execute("DELETE FROM ti_calls")
            jid = ti.enqueue(self.con, "domain", "a.example")
            self.con.commit()
            self.w = ti.Worker()
            self.w.step(Fake(error=err))
            self.assertEqual(self.job(jid)["state"], "queued", err)
            self.assertEqual(self.w.status["state"], state)
            self.assertGreater(self.w.pause_until, time.time())
            calls = Fake()
            self.w.step(calls)
            self.assertEqual(calls.calls, [], "no calls while paused")

    def test_other_errors_are_recorded(self):
        jid = ti.enqueue(self.con, "domain", "a.example")
        self.con.commit()
        self.run_all(Fake(error=ti.VTError(400, "BadRequestError")))
        self.assertEqual(self.job(jid)["state"], "error")
        self.assertEqual(ti.get_result(self.con, "domain", "a.example")["verdict"], "error")

    def test_no_key_waits(self):
        ti.set_key("")
        ti.enqueue(self.con, "domain", "a.example")
        self.con.commit()
        fake = Fake()
        self.w.step(fake)
        self.assertEqual((fake.calls, self.w.status["state"]), ([], "no key"))

    def test_submit_then_follow_up_lookup(self):
        sid = sessions.start(self.con, "c", at=util.iso(self.t0))
        ti.submit_url(self.con, "https://lure.example/x", sid)
        self.con.commit()
        fake = Fake({"/urls": {"data": {"type": "analysis", "id": "u-1"}}})
        self.w.step(fake)
        self.assertEqual(fake.calls[0], ("POST", "/urls", {"url": "https://lure.example/x"}))
        follow = self.con.execute("SELECT mode, force, not_before FROM ti_jobs WHERE action='lookup'").fetchone()
        self.assertEqual((follow["mode"], follow["force"]), ("full", 1))
        self.assertGreater(follow["not_before"], time.time() + 100)
        self.assertIn("submit url to VirusTotal", self.con.execute("SELECT command FROM command_log ORDER BY id DESC").fetchone()[0])
        with self.assertRaises(ValueError):
            ti.submit_url(self.con, "lure.example", sid)

    def test_switched_off(self):
        ti.save_settings(enabled=False)
        ti.enqueue(self.con, "domain", "a.example")
        self.con.commit()
        fake = Fake()
        self.w.step(fake)
        self.assertEqual((fake.calls, self.w.status["state"]), ([], "off"))


class ParseTests(LabCase):
    def test_hostile_answer_is_bounded(self):
        doc = domain_doc(registrar="R" * 10000, tags=["t"] * 500, categories={"V" * 500: "c" * 500, "ok": 5, 7: "x"},
                         popularity_ranks={"Tranco": {"rank": "first"}, "Majestic": {"rank": 10}},
                         last_dns_records="not a list", whois="W" * 100000)
        r = ti.parse("domain", doc)
        self.assertTrue(r["registrar"].startswith("R" * 200) and r["registrar"].endswith("more chars]"))
        self.assertLessEqual(len(r["registrar"]), 230)
        self.assertEqual(len(r["tags"]), 20)
        self.assertEqual(r["ranks"], {"Majestic": 10})
        self.assertEqual(r["dns"], [])
        self.assertLessEqual(len(r["whois"]), 3030)
        self.assertTrue(all(len(k) <= 90 for k in r["categories"]))
        self.assertNotIn(7, r["categories"])
        for bad in ({}, {"data": []}, {"data": {"attributes": "x"}}, []):
            with self.assertRaises(ValueError):
                ti.parse("domain", bad)

    def test_file_and_ip(self):
        f = ti.parse("file", {"data": {"attributes": {"meaningful_name": "invoice.js", "type_description": "JavaScript",
                                                      "popular_threat_classification": {"suggested_threat_label": "trojan.js/agent"},
                                                      "last_analysis_stats": {"malicious": 20}}}})
        self.assertEqual((f["threat_label"], f["stats"]["malicious"]), ("trojan.js/agent", 20))
        self.assertEqual(ti.verdict(dict(f, status="found")), "malicious")
        ip = ti.parse("ip", {"data": {"attributes": {"as_owner": "Example Hosting", "asn": 64500, "country": "NL"}}})
        self.assertEqual((ip["as_owner"], ip["asn"], ip["country"]), ("Example Hosting", 64500, "NL"))


class ViewTests(TIBase):
    def test_status_eta_and_case_intel(self):
        ti.set_key(KEY)
        sid = sessions.start(self.con, "c", at=util.iso(self.t0))
        ti.on_open(self.con, "https://kit.lure.example/a", sid)
        ti.enqueue(self.con, "file", "b" * 64, sid)
        self.con.commit()
        st = ti.status(self.con)
        self.assertEqual(st["key"], "...aaa9")
        etas = [j["eta"] for j in st["queue"]]
        self.assertEqual(etas, sorted(etas))
        self.assertAlmostEqual(etas[1] - etas[0], 15, delta=0.01, msg="4 a minute: 15 s apart")
        ci = ti.case_intel(self.con, sid)
        self.assertEqual({(r["kind"], r["value"]) for r in ci["rows"]},
                         {("url", "https://kit.lure.example/a"), ("domain", "lure.example"), ("file", "b" * 64)})
        self.assertEqual(ci["map"]["domain|lure.example"]["state"], "queued")
        self.assertIn("pages.dev", ci["lists"]["shared"])
        self.assertIn("co.uk", ci["lists"]["multi"])

    def test_purge_clears_threat_intel_but_keeps_the_budget(self):
        sid = sessions.start(self.con, "c", at=util.iso(self.t0))
        ti.enqueue(self.con, "domain", "a.example", sid)
        ti.store_result(self.con, "domain", "a.example", "found", {"stats": {}})
        self.con.execute("INSERT INTO ti_calls(ts) VALUES(?)", (time.time(),))
        sessions.end(self.con, sid)
        sessions.purge(self.con)
        for t in ("ti_case", "ti_jobs", "ti_results"):
            self.assertEqual(self.con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0], 0, t)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM ti_calls").fetchone()[0], 1)

    def test_export_has_the_results_and_tuning_does_not(self):
        sid = sessions.start(self.con, "c", at=util.iso(self.t0))
        ti.enqueue(self.con, "domain", "lure.example", sid)
        ti.store_result(self.con, "domain", "lure.example", "found", ti.parse("domain", domain_doc(created_days_ago=5, malicious=4)))
        self.con.commit()
        m = report.model(self.con, sid)
        sec = next(s for s in m["sections"] if s["id"] == "intel")
        row = sec["rows"][0]
        self.assertEqual((row["value"], row["verdict"], row["detections"]), ("lure.example", "malicious", "4/94"))
        self.assertIn("5 days", row["details"])
        report.to_pdf(m)
        self.assertNotIn("intel", json.loads(report.to_tuning(m))["sections"])

    def test_open_in_dvm_queues_the_automatic_lookups(self):
        ti.set_key(KEY)
        sessions.start(self.con, "c", at=util.iso(self.t0))
        self.con.commit()
        self.assertTrue(launch._ti_after_open(self.con, "https://lure.example/x"))
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM ti_jobs WHERE source='auto'").fetchone()[0], 2)


class RouteTests(ServerBase):
    def test_routes(self):
        st, _, raw = self.req("GET", "/api/ti/status")
        self.assertEqual((st, json.loads(raw)["key"]), (200, None))
        self.assertEqual(self.req("POST", "/api/ti/lookup", {"value": "lure.example"})[0], 400, "no key yet")
        self.assertEqual(self.req("POST", "/api/ti/key", {"key": "bad key"})[0], 400)
        st, _, raw = self.req("POST", "/api/ti/key", {"key": KEY})
        self.assertEqual((st, json.loads(raw)), (200, {"key": "...aaa9"}))
        self.assertNotIn(KEY, self.req("GET", "/api/ti/status")[2].decode())
        st, _, raw = self.req("POST", "/api/ti/lookup", {"value": "login.lure.example"})
        self.assertEqual((st, json.loads(raw)["value"]), (201, "lure.example"))
        st, _, raw = self.req("POST", "/api/ti/lookup", {"value": "login.lure.example", "as_entered": True})
        self.assertEqual(json.loads(raw)["value"], "login.lure.example")
        self.assertEqual(self.req("POST", "/api/ti/lookup", {"value": "10.137.0.5"})[0], 400)
        self.assertEqual(self.req("POST", "/api/ti/submit", {"url": "https://lure.example/"})[0], 400, "confirmation missing")
        self.assertEqual(self.req("POST", "/api/ti/submit", {"url": "https://lure.example/", "confirm": True})[0], 201)
        st, _, raw = self.req("GET", "/api/ti/result?kind=domain&value=lure.example")
        self.assertEqual((st, json.loads(raw)["job"]["state"]), (200, "queued"))
        self.assertEqual(self.req("GET", "/api/ti/result?kind=bogus&value=x")[0], 400)
        st, _, raw = self.req("POST", "/api/ti/settings", {"url_lookup": "full", "auto": False})
        self.assertEqual(json.loads(raw)["settings"]["url_lookup"], "full")
        st, _, raw = self.req("POST", "/api/sessions", {"name": "ti case", "at": "20m"})
        sid = json.loads(raw)["id"]
        st, _, raw = self.req("GET", f"/api/sessions/{sid}/intel")
        self.assertEqual(st, 200)
        self.assertIn("lists", json.loads(raw))
        st, _, raw = self.req("POST", "/api/ti/cancel", {})
        self.assertGreaterEqual(json.loads(raw)["cancelled"], 1)
        self.assertEqual(self.req("GET", "/api/ti/status", token=False)[0], 403)
        self.assertEqual(self.req("POST", "/api/ti/key", {"key": KEY}, token=False)[0], 403)
