"""0.15.2: a case's analyses are worked out once per state of its evidence; a closed case opens from the cache."""
from base import LabCase
from noxy import analysis, db, ingest, server, sessions


class CacheTests(LabCase):
    def setUp(self):
        super().setUp()
        analysis.forget()
        self.write_evidence(True, True)
        self.con = db.connect()
        self.sid = sessions.start(self.con, "cached", at=self.t0 - 10)
        ingest.refresh(self.con, self.sid, home=self.home)

    def tearDown(self):
        self.con.close()
        analysis.forget()
        super().tearDown()

    def test_same_state_same_result(self):
        sessions.end(self.con, self.sid)
        a = analysis.execution(self.con, self.sid)
        self.assertIs(analysis.execution(self.con, self.sid), a)
        self.assertIs(analysis.network(self.con, self.sid), analysis.network(self.con, self.sid))

    def test_new_evidence_is_read(self):
        sessions.end(self.con, self.sid)
        before = analysis.execution(self.con, self.sid)
        n = len(before["processes"])
        self.con.execute("INSERT INTO events(session_id, ts, serial, key, syscall, success, pid, ppid, uid, auid, exe, comm, cmdline, cwd, paths) "
                         "VALUES(?, ?, 999999, 'exec', 'execve', 'yes', 4242, 1, '1000', '1000', '/usr/bin/curl', 'curl', 'curl x', '/', '[]')",
                         (self.sid, self.t0 + 5))
        self.con.commit()
        after = analysis.execution(self.con, self.sid)
        self.assertIsNot(after, before)
        self.assertEqual(len(after["processes"]), n + 1)

    def test_ending_the_case_is_a_new_state(self):
        a = analysis.execution(self.con, self.sid)
        sessions.end(self.con, self.sid)
        self.assertIsNot(analysis.execution(self.con, self.sid), a)

    def test_one_state_kept_per_case(self):
        sessions.end(self.con, self.sid)
        analysis.execution(self.con, self.sid)
        self.con.execute("UPDATE sessions SET name='renamed' WHERE id=?", (self.sid,))
        self.con.commit()
        self.assertEqual(analysis.execution(self.con, self.sid)["session"]["name"], "renamed")
        keys = [k for k in analysis._MEMO if k[0] == "execution" and k[1] == self.sid]
        self.assertEqual(len(keys), 1)

    def test_bounded(self):
        for i in range(6):
            sid = sessions.start(self.con, f"c{i}", at=self.t0 - 10) if not sessions.current(self.con) else None
            if sid is None:
                sessions.end(self.con, sessions.current(self.con)["id"])
                sid = sessions.start(self.con, f"c{i}", at=self.t0 - 10)
            sessions.end(self.con, sid)
            server.case_overview(self.con, sid)
        self.assertLessEqual(len(analysis._MEMO), analysis._MEMO_MAX)

    def test_case_overview_works_each_analysis_out_once(self):
        sessions.end(self.con, self.sid)
        server.case_overview(self.con, self.sid)
        mine = lambda: sorted(k[0] for k in analysis._MEMO if k[1] == self.sid)
        self.assertEqual(mine(), ["execution", "file_creations", "indicators", "network"])
        before = {k: id(v) for k, v in analysis._MEMO.items()}
        server.case_overview(self.con, self.sid)
        self.assertEqual({k: id(v) for k, v in analysis._MEMO.items()}, before)
