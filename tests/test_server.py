"""HTTP server: host check, token, origin, CSP, routes, CSV injection, exports."""
import http.client
import json
import re
import socket
import threading
from http.server import ThreadingHTTPServer

from base import LabCase
from noxy import backup, server


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class ServerBase(LabCase):
    """A running server on a free port; subclasses add the tests (so none run twice)."""

    def setUp(self):
        super().setUp()
        self.write_evidence()
        self.port = free_port()
        self.app = server.App(self.port)
        server.Handler.app = self.app
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), server.Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        super().tearDown()

    def req(self, method, path, body=None, token=True, host=None, origin=None, extra=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if token:
            h["X-Noxy-Token"] = self.app.token if token is True else token
        if origin:
            h["Origin"] = origin
        h.update(extra or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read()
        c.close()
        return r.status, dict(r.getheaders()), raw



class ServerTests(ServerBase):
    def test_index_carries_token_and_csp(self):
        st, hd, raw = self.req("GET", "/", token=False)
        self.assertEqual(st, 200)
        self.assertIn(self.app.token.encode(), raw)
        self.assertIn("script-src 'self'", hd["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", hd["Content-Security-Policy"])
        self.assertEqual(hd["X-Frame-Options"], "DENY")
        self.assertIn(b'<script type="module" src="/assets/js/main.js">', raw)
        self.assertIsNone(re.search(rb"<script>(?!</script>)", raw), "no inline scripts")

    def test_host_check(self):
        self.assertEqual(self.req("GET", "/", host="evil.example")[0], 421)
        self.assertEqual(self.req("GET", "/api/status", host=f"evil.example:{self.port}")[0], 421)

    def test_token_required(self):
        self.assertEqual(self.req("GET", "/api/status", token=False)[0], 403)
        self.assertEqual(self.req("GET", "/api/status", token="nope")[0], 403)
        self.assertEqual(self.req("GET", "/api/status")[0], 200)

    def test_origin_and_fetch_site(self):
        st, _, _ = self.req("POST", "/api/sessions", {"name": "x"}, origin="http://evil.example")
        self.assertEqual(st, 403)
        st, _, _ = self.req("POST", "/api/sessions", {"name": "x"}, extra={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(st, 403)
        st, _, _ = self.req("POST", "/api/sessions", {"name": "x"}, origin=f"http://127.0.0.1:{self.port}")
        self.assertEqual(st, 201)

    def test_static_whitelist(self):
        self.assertEqual(self.req("GET", "/assets/js/main.js", token=False)[0], 200)
        self.assertEqual(self.req("GET", "/assets/../backend/noxy/server.py", token=False)[0], 404)
        self.assertEqual(self.req("GET", "/assets/%2e%2e/%2e%2e/noxy.py", token=False)[0], 404)
        self.assertEqual(self.req("GET", "/data/noxy.db", token=False)[0], 404)

    def test_full_flow(self):
        st, _, raw = self.req("POST", "/api/sessions", {"name": "replica", "at": "20m"})
        self.assertEqual(st, 201)
        sid = json.loads(raw)["id"]
        self.assertEqual(self.req("POST", f"/api/sessions/{sid}/notes", {"text": "=cmd|' /C calc'!A0"})[0], 201)
        st, _, raw = self.req("POST", f"/api/sessions/{sid}/refresh", {})
        self.assertEqual(st, 200, raw)
        self.assertEqual(json.loads(raw)["verdict"]["level"], "suspicious")
        st, _, raw = self.req("GET", f"/api/sessions/{sid}/exec")
        self.assertEqual(json.loads(raw)["verdict"]["level"], "suspicious")
        st, _, raw = self.req("GET", f"/api/sessions/{sid}/net")
        self.assertTrue(json.loads(raw)["beacons"])
        st, hd, raw = self.req("GET", f"/api/sessions/{sid}/iocs.csv")
        self.assertEqual(st, 200)
        self.assertIn("attachment", hd["Content-Disposition"])
        for line in raw.decode().splitlines()[1:]:
            for cell in line.split(","):
                self.assertFalse(cell[:1] in "=+-@", f"formula-like cell: {cell}")
        self.assertEqual(self.req("DELETE", f"/api/sessions/{sid}", {})[0], 400, "delete needs confirmation")
        self.assertEqual(self.req("DELETE", f"/api/sessions/{sid}", {"confirm": f"delete {sid}"})[0], 200)

    def test_bad_input(self):
        self.assertEqual(self.req("POST", "/api/sessions", None, extra={"Content-Length": "999999"})[0], 400)
        c = http.client.HTTPConnection("127.0.0.1", self.port)
        c.request("POST", "/api/sessions", body=b"not json", headers={"Host": f"127.0.0.1:{self.port}",
                  "X-Noxy-Token": self.app.token, "Content-Type": "application/json"})
        self.assertEqual(c.getresponse().status, 400)
        self.assertEqual(self.req("GET", "/api/sessions/999/exec")[0], 200)
        self.assertEqual(self.req("GET", "/api/exports/../../etc/passwd")[0], 404)

    def test_backup_download(self):
        st, _, raw = self.req("POST", "/api/backup", {})
        self.assertEqual(st, 201)
        name = json.loads(raw)["name"]
        self.assertRegex(name, r"^noxy-backup-\d{8}T\d{6}Z\.zip$")
        self.assertEqual(self.req("POST", "/api/export", {})[0], 404, "the old database route is gone")
        st, hd, raw = self.req("GET", f"/api/exports/{name}")
        self.assertEqual((st, hd["Content-Type"]), (200, "application/zip"))
        self.assertTrue(raw.startswith(b"PK"))


class BackupTests(LabCase):
    def test_roundtrip_and_tamper(self):
        from noxy import db, sessions
        con = db.connect()
        sessions.start(con, "keep me")
        con.close()
        r = backup.export(self.tmp / "out")
        con = db.connect()
        con.execute("DELETE FROM sessions")
        con.commit()
        con.close()
        res = backup.import_(r["path"])
        self.assertEqual(res["sessions"], 1)
        con = db.connect()
        self.assertEqual(con.execute("SELECT name FROM sessions").fetchone()[0], "keep me")
        con.close()
        import zipfile
        bad = self.tmp / "bad.zip"
        with zipfile.ZipFile(r["path"]) as zin, zipfile.ZipFile(bad, "w") as zout:
            zout.writestr("manifest.json", zin.read("manifest.json"))
            zout.writestr("noxy.db", zin.read("noxy.db")[:-10] + b"x" * 10)
        with self.assertRaises(ValueError):
            backup.import_(bad)
        with zipfile.ZipFile(self.tmp / "extra.zip", "w") as z:
            z.writestr("manifest.json", "{}")
            z.writestr("noxy.db", "")
            z.writestr("../evil.sh", "x")
        with self.assertRaises(ValueError):
            backup.import_(self.tmp / "extra.zip")


class ServerConsoleTests(ServerBase):
    def test_console_routes(self):
        st, _, raw = self.req("GET", "/api/console")
        self.assertEqual(st, 200)
        self.assertIn("actions", json.loads(raw))
        self.assertEqual(self.req("GET", "/api/disk")[0], 200)
        st, _, raw = self.req("GET", "/api/commands?topic=net")
        self.assertEqual(json.loads(raw)["topics"][0]["topic"], "net")
        self.assertEqual(self.req("GET", "/api/commands?topic=evil")[0], 400)
        self.assertEqual(self.req("POST", "/api/control", {"action": "rm -rf /"})[0], 400)
        # 0.3.0: the web UI can only restart noxy; capture control, pruning and vacuum stay in the CLI
        for action in ("prune", "vacuum", "capture-stop", "capture-start", "noxy-stop", "publicip"):
            self.assertEqual(self.req("POST", "/api/control", {"action": action})[0], 400, action)
        st, _, raw = self.req("POST", "/api/control", {"action": "noxy-restart"})
        self.assertEqual(st, 400, "not running under systemd in tests")
        self.assertIn("terminal", json.loads(raw)["error"])
        self.assertEqual(self.req("POST", "/api/control", {"action": "noxy-restart"}, origin="http://evil.example")[0], 403)
        st, _, raw = self.req("GET", "/api/pulse")
        self.assertFalse(json.loads(raw)["restartable"])

    def test_stats_route(self):
        st, _, raw = self.req("POST", "/api/sessions", {"name": "s", "at": "20m"})
        sid = json.loads(raw)["id"]
        self.req("POST", f"/api/sessions/{sid}/refresh", {})
        st, _, raw = self.req("GET", f"/api/sessions/{sid}/stats")
        d = json.loads(raw)
        self.assertEqual(st, 200)
        self.assertGreater(d["exec"]["exec"], 0)
        self.assertGreater(d["net"]["http"], 0)
