"""Case exports: PDF writer, the shared model, CSV/JSON, tuning bundle scrubbing, export routes. Synthetic data only."""
import csv
import io
import json
import re
import zipfile
import zlib
from unittest import mock

from base import LabCase
from noxy import analysis, db, ingest, pdf, report, sessions, util
from test_server import ServerBase


def pdf_text(data):
    """Decompressed content streams of a PDF made by noxy (enough to check what was drawn)."""
    out = []
    for m in re.finditer(rb"/Length (\d+) /Filter /FlateDecode >>\nstream\n", data):
        start = m.end()
        out.append(zlib.decompress(data[start:start + int(m.group(1))]).decode("latin-1"))
    return "\n".join(out)


def check_structure(tc, data):
    tc.assertTrue(data.startswith(b"%PDF-1.4\n"))
    tc.assertTrue(data.rstrip().endswith(b"%%EOF"))
    xref = int(re.search(rb"startxref\n(\d+)\n", data).group(1))
    tc.assertTrue(data[xref:].startswith(b"xref\n"))
    n = int(re.search(rb"xref\n0 (\d+)\n", data).group(1))
    table = data[xref:].split(b"\n")[3:3 + n - 1]
    for k, line in enumerate(table, 1):
        off = int(line[:10])
        tc.assertTrue(data[off:].startswith(b"%d 0 obj\n" % k), f"object {k} offset")
    pages = int(re.search(rb"/Type /Pages /Kids \[[^\]]*\] /Count (\d+)", data).group(1))
    tc.assertEqual(pages, len(re.findall(rb"/Type /Page /Parent", data)))
    return pages


class PdfWriterTests(LabCase):
    def test_wrap(self):
        self.assertEqual(pdf.wrap("one two three", 7), ["one two", "three"])
        self.assertEqual(pdf.wrap("x" * 10, 4), ["xxxx", "xxxx", "xx"])
        self.assertEqual(pdf.wrap("a\nb", 10), ["a", "b"])
        self.assertEqual(pdf.wrap("", 5), [""])
        for line in pdf.wrap("short https://" + "a" * 90 + " end", 20):
            self.assertLessEqual(len(line), 20)

    def test_render_is_valid_and_escaped(self):
        doc = pdf.Doc("t (x)", "footer")
        doc.heading("Hello (world) \\ back")
        doc.text("caf\xe9 \u4e2d\u6587 \u202eevil\u202c \x1b[31m")
        doc.table([("a", 1), ("b", 3)], [["x", "y" * 2000, "high"]] * 60, sev_key=2)
        data = doc.render()
        pages = check_structure(self, data)
        self.assertGreater(pages, 2, "a long table spans pages")
        txt = pdf_text(data)
        self.assertTrue("\\(world\\) \\\\ back" in txt, '"\\\\(world\\\\) \\\\\\\\ back"')
        self.assertTrue("caf\xe9 ??" in txt, "non-Latin-1 text becomes '?'")
        self.assertFalse("\u202e" in txt, '"\u202e"')
        self.assertFalse("\x1b" in txt, '"\\x1b"')
        self.assertTrue(f"page {pages} of {pages}" in txt, 'f"page {pages} of {pages}"')
        self.assertGreaterEqual(txt.count("(a) Tj"), pages - 1, "the header row repeats on every page")
        self.assertTrue(" ..." in txt, "over-long cells are cut with a marker")


class ModelTests(LabCase):
    def make_case(self, notes=()):
        self.write_evidence()
        con = db.connect()
        sid = sessions.start(con, "lure-check", at=self.t0 - 5)
        for n in notes:
            sessions.add_note(con, sid, n)
        ingest.refresh(con, sid, home=self.home)
        return con, sid

    def test_sections_and_background(self):
        con, sid = self.make_case()
        m = report.model(con, sid)
        ids = [s["id"] for s in m["sections"]]
        self.assertEqual(ids, ["findings", "opened", "processes", "connections", "persistence", "files", "downloads", "dns", "http", "tls",
                               "flows", "urls", "iocs", "intel", "pinned", "notes"])
        sec = {s["id"]: s for s in m["sections"]}
        self.assertTrue(any(f["source"] == "wire" for f in sec["findings"]["rows"]), "network findings included")
        self.assertEqual(sec["findings"]["rows"][0]["sev"], "high", "highest severity first")
        bg = sec["processes"]["background"]
        self.assertTrue(any(r["process"] == "gsd-housekeeping" and r["hidden_by"] == "desktop" for r in bg))
        self.assertIn("desktop", sec["processes"]["rules"])
        self.assertFalse(any(r["hidden_by"] for r in sec["processes"]["rows"]))
        self.assertEqual(m["session"]["name"], "lure-check")
        con.close()

    def test_pdf_defangs_and_has_appendix(self):
        con, sid = self.make_case(notes=["checked 1.2.3.40 by hand"])
        data = report.to_pdf(report.model(con, sid))
        check_structure(self, data)
        txt = pdf_text(data)
        self.assertTrue("hxxp://1.2.3[.]40" in txt, '"hxxp://1.2.3[.]40"')
        self.assertFalse("http://1.2.3.40" in txt, '"http://1.2.3.40"')
        self.assertFalse("1.2.3.40" in txt, "addresses are defanged everywhere, notes included")
        self.assertTrue("Appendix: background activity" in txt, '"Appendix: background activity"')
        self.assertTrue("gsd-housekeeping" in txt, '"gsd-housekeeping"')
        con.close()

    def test_csv_zip(self):
        con, sid = self.make_case(notes=["=HYPERLINK(\"x\")"])
        z = zipfile.ZipFile(io.BytesIO(report.to_csv_zip(report.model(con, sid))))
        names = z.namelist()
        self.assertEqual(names[0], "00-case.csv")
        self.assertIn("03-processes.csv", names)
        rows = list(csv.DictReader(io.StringIO(z.read("03-processes.csv").decode())))
        self.assertIn("command_defanged", rows[0])
        self.assertTrue(any(r["hidden_by"] == "desktop" for r in rows), "background rows kept, labelled")
        notes = list(csv.DictReader(io.StringIO(z.read("16-notes.csv").decode())))
        self.assertTrue(notes[0]["text"].startswith("'="), "formula neutralised")
        http = list(csv.DictReader(io.StringIO(z.read("09-http.csv").decode())))
        self.assertTrue(all(r["url_defanged"].startswith("hxxp") for r in http))
        con.close()

    def test_json(self):
        con, sid = self.make_case()
        doc = json.loads(report.to_json(report.model(con, sid)))
        self.assertEqual(doc["kind"], "case")
        self.assertIn("background", doc["sections"]["processes"])
        self.assertTrue(doc["sections"]["iocs"]["rows"])
        ioc = doc["sections"]["iocs"]["rows"][0]
        self.assertIn("[.]", ioc["value_defanged"])
        con.close()

    def test_tuning_bundle_is_scrubbed(self):
        con, sid = self.make_case(notes=["secret case detail"])
        m = report.model(con, sid)
        with mock.patch("pwd.getpwuid", return_value=mock.Mock(pw_name="analyst")):
            raw = report.to_tuning(m, home="/home/analyst").decode()
        doc = json.loads(raw)
        self.assertEqual(doc["kind"], "tuning")
        self.assertFalse("/home/analyst" in raw, '"/home/analyst"')
        self.assertFalse("lure-check" in raw, '"lure-check"')
        self.assertFalse("secret case detail" in raw, '"secret case detail"')
        self.assertNotIn("notes", doc["sections"])
        self.assertTrue("~/samples" in raw, '"~/samples"')
        procs = doc["sections"]["processes"]
        self.assertTrue(any(r["hidden_by"] == "desktop" for r in procs["rows"]), "noise included")
        self.assertEqual(procs["background"], sum(v["count"] for v in procs["rules"].values()))
        self.assertIn("desktop", doc["noise_rules"]["processes"])
        self.assertEqual(doc["session"]["name"], "<case>")
        con.close()

    def test_scrub_keeps_rule_ids_and_app_name(self):
        m = {"session": {"name": "x", "host": "noxy"}}
        with mock.patch("pwd.getpwuid", return_value=mock.Mock(pw_name="user")):
            scrub = report.scrubber(m, home="/home/user")
        out = scrub({"cmd": "python3 /home/user/noxy/noxy.py serve", "who": "user", "hidden_by": "noxy",
                     "ua": "superuser-agent", "path": "/usr/bin/user"})
        self.assertEqual(out["cmd"], "python3 ~/noxy/noxy.py serve")
        self.assertEqual(out["who"], "user", "the generic Qubes account name is not a name")
        self.assertEqual(scrub({"p": "/run/user/1000/x"})["p"], "/run/user/1000/x")
        self.assertEqual(out["hidden_by"], "noxy")
        self.assertEqual(out["ua"], "superuser-agent")

    def test_export_files(self):
        con, sid = self.make_case()
        for fmt in report.FORMATS:
            r = report.export(con, sid, fmt)
            self.assertTrue(report.EXPORT_NAME.fullmatch(r["name"]), r["name"])
            self.assertEqual(r["sha256"], util.sha256_file(r["path"]))
            import os
            self.assertEqual(os.stat(r["path"]).st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            report.export(con, sid, "docx")
        with self.assertRaises(sessions.SessionError):
            report.export(con, 999, "pdf")
        con.close()


class UtilTests(LabCase):
    def test_defang_text(self):
        self.assertEqual(util.defang_text("curl http://evil.example/a 1.2.3.4 see bad.com now"),
                         "curl hxxp://evil[.]example/a 1.2.3[.]4 see bad[.]com now")
        self.assertEqual(util.defang_text(""), "")
        self.assertIsNone(util.defang_text(None))

    def test_csv_safe(self):
        self.assertEqual(util.csv_safe("=1+1"), "'=1+1")
        self.assertEqual(util.csv_safe(-115), -115)
        self.assertEqual(util.csv_safe(None), "")
        self.assertEqual(util.csv_safe("ok"), "ok")


class ExportRouteTests(ServerBase):
    def test_export_each_format(self):
        st, _, raw = self.req("POST", "/api/sessions", {"name": "web case", "at": "20m"})
        self.assertEqual(st, 201, raw)
        sid = json.loads(raw)["id"]
        types = {"pdf": "application/pdf", "csv": "application/zip", "json": "application/octet-stream",
                 "tuning": "application/octet-stream"}
        for fmt, ctype in types.items():
            st, _, raw = self.req("POST", f"/api/sessions/{sid}/export", {"format": fmt})
            self.assertEqual(st, 201, raw)
            name = json.loads(raw)["name"]
            st, hd, body = self.req("GET", f"/api/exports/{name}")
            self.assertEqual((st, hd["Content-Type"]), (200, ctype))
            self.assertIn("attachment", hd["Content-Disposition"])
            self.assertTrue(body)
        self.assertEqual(self.req("POST", f"/api/sessions/{sid}/export", {"format": "exe"})[0], 400)
        self.assertEqual(self.req("POST", "/api/sessions/999/export", {"format": "pdf"})[0], 400)
        self.assertEqual(self.req("POST", f"/api/sessions/{sid}/export", {"format": "pdf"}, token=False)[0], 403)
        self.assertEqual(self.req("GET", "/api/exports/noxy-case-1-20260101T000000Z.pdf")[0], 404)
        self.assertEqual(self.req("GET", "/api/exports/noxy.db")[0], 404)

    def test_case_route(self):
        st, _, raw = self.req("POST", "/api/sessions", {"name": "web case", "at": "20m"})
        sid = json.loads(raw)["id"]
        st, _, raw = self.req("GET", f"/api/sessions/{sid}/case")
        self.assertEqual(st, 200)
        o = json.loads(raw)
        self.assertEqual(o["session"]["name"], "web case")
        self.assertIn("counts", o)
        self.assertEqual(self.req("GET", f"/api/sessions/{sid}/case", token=False)[0], 403)


class CaseOverviewTests(LabCase):
    def test_overview_merges_findings_and_counts_signal(self):
        from noxy import server
        con, sid = ModelTests.make_case(self, notes=["n1", "n2"])
        o = server.case_overview(con, sid)
        self.assertEqual(o["session"]["id"], sid)
        kinds = {f["kind"] for f in o["findings"]}
        self.assertIn("wire", kinds, "network findings are in the same list")
        self.assertIn("exec", kinds)
        ranks = [server.SEV_RANK[f["sev"]] for f in o["findings"]]
        self.assertEqual(ranks, sorted(ranks), "worst first")
        self.assertEqual(sum(o["severity"].values()), len(o["findings"]))
        self.assertEqual(o["counts"]["notes"], 2)
        x = analysis.execution(con, sid)
        self.assertEqual(o["counts"]["processes"], sum(1 for p in x["processes"] if not p["noise"]))
        self.assertEqual(o["background"]["processes"], sum(1 for p in x["processes"] if p["noise"]))
        self.assertTrue({"exec", "net", "files"} <= set(o["histograms"]))
        self.assertEqual(server.case_overview(con, 999), {})
        con.close()


class DroppedRouteTests(ServerBase):
    def test_files_route_and_switch(self):
        st, _, raw = self.req("POST", "/api/sessions", {"name": "web case", "at": "20m"})
        sid = json.loads(raw)["id"]
        st, _, raw = self.req("GET", f"/api/sessions/{sid}/files")
        self.assertEqual(st, 200)
        d = json.loads(raw)["dropped"]
        self.assertTrue(d["enabled"])
        self.assertTrue(d["folder"].endswith("/cases/web-case/dropped"))
        self.assertTrue(json.loads(self.req("GET", "/api/pulse")[2])["copy_dropped"])
        self.assertEqual(self.req("POST", "/api/settings/copy-dropped", {"on": False}, token=False)[0], 403)
        st, _, raw = self.req("POST", "/api/settings/copy-dropped", {"on": False})
        self.assertEqual((st, json.loads(raw)), (200, {"copy_dropped": False}))
        self.assertFalse(json.loads(self.req("GET", "/api/pulse")[2])["copy_dropped"])
