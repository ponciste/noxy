"""0.16.0: several cases at once: export into one zip, delete with a typed confirmation that names the count."""
import zipfile

from base import LabCase
from noxy import db, report, sessions, util


class BulkTests(LabCase):
    def setUp(self):
        super().setUp()
        self.con = db.connect()
        self.ids = []
        for i in range(3):
            sid = sessions.start(self.con, f"case {i}", at=self.t0 - 100 + i)
            sessions.end(self.con, sid)
            self.ids.append(sid)

    def tearDown(self):
        self.con.close()
        super().tearDown()

    def test_export_many_zips_each_case(self):
        r = report.export_many(self.con, self.ids[:2], "json")
        self.assertRegex(r["name"], r"^noxy-export-\d{8}T\d{6}Z\.zip$")
        self.assertEqual(r["cases"], 2)
        with zipfile.ZipFile(r["path"]) as z:
            names = z.namelist()
        self.assertEqual(len(names), 2)
        self.assertTrue(all(report.EXPORT_NAME.fullmatch(n) for n in names))
        self.assertEqual([p for p in (util.DATA / "exports").iterdir() if p.is_dir()], [])   # the temporary folder is gone

    def test_export_many_needs_cases(self):
        with self.assertRaises(ValueError):
            report.export_many(self.con, [], "pdf")

    def test_delete_many(self):
        self.assertEqual(sessions.delete_many(self.con, self.ids[:2]), 2)
        left = [r["id"] for r in self.con.execute("SELECT id FROM sessions")]
        self.assertEqual(left, [self.ids[2]])

    def test_delete_many_refuses_the_open_case_and_unknown_ids(self):
        sid = sessions.start(self.con, "open one", at=self.t0)
        with self.assertRaises(sessions.SessionError):
            sessions.delete_many(self.con, [self.ids[0], sid])
        with self.assertRaises(sessions.SessionError):
            sessions.delete_many(self.con, [self.ids[0], 99999])
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 4)   # nothing deleted
