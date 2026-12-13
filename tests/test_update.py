"""update-code.py: verified install, refusal of tampered or unexpected zips, data folder untouched."""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def make_release(dst, files, tamper=None, extra=None):
    sums = "".join(f"{hashlib.sha256(d).hexdigest()}  {n}\n" for n, d in sorted(files.items()))
    with zipfile.ZipFile(dst, "w") as z:
        for n, d in files.items():
            z.writestr("noxy/" + n, tamper.get(n, d) if tamper else d)
        z.writestr("noxy/SHA256SUMS", sums)
        for n, d in (extra or {}).items():
            z.writestr(n, d)


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="noxy-upd-"))
        shutil.copy(ROOT / "update-code.py", self.dir / "update-code.py")
        (self.dir / "backend/noxy").mkdir(parents=True)
        (self.dir / "backend/noxy/__init__.py").write_text('VERSION = "0.0.9"\n')
        (self.dir / "backend/noxy/old.py").write_text("# retired\n")
        (self.dir / "data").mkdir()
        (self.dir / "data/noxy.db").write_bytes(b"precious")
        self.files = {"noxy.py": b"print('new')\n", "backend/noxy/__init__.py": b'VERSION = "0.1.0"\n',
                      "frontend/index.html": b"<!doctype html>", "docs/CHANGELOG.md": b"# x\n"}

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def run_upd(self, *args):
        env = dict(os.environ)
        cmd = [sys.executable, str(self.dir / "update-code.py"), *args]
        if os.geteuid() == 0:                          # the updater refuses root; run it as nobody in CI containers
            os.system(f"chmod -R a+rwX {self.dir}")
            cmd = ["runuser", "-u", "nobody", "--"] + cmd
        return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=self.dir)

    def test_install(self):
        make_release(self.dir / "noxy-0.1.0.zip", self.files)
        r = self.run_upd("--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("0.0.9  ->  0.1.0", r.stdout)
        self.assertEqual((self.dir / "noxy.py").read_bytes(), b"print('new')\n")
        self.assertFalse((self.dir / "backend/noxy/old.py").exists())
        self.assertEqual((self.dir / "data/noxy.db").read_bytes(), b"precious")
        prev = list((self.dir / ".previous-versions").iterdir())[0]
        self.assertTrue((prev / "backend/noxy/old.py").exists())
        self.assertFalse((self.dir / "noxy-0.1.0.zip").exists())

    def test_tampered_refused(self):
        make_release(self.dir / "noxy-0.1.0.zip", self.files, tamper={"noxy.py": b"import os; os.system('x')"})
        r = self.run_upd("--yes")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not match SHA256SUMS", r.stdout + r.stderr)
        self.assertFalse((self.dir / "noxy.py").exists())

    def test_unexpected_file_refused(self):
        make_release(self.dir / "noxy-0.1.0.zip", self.files, extra={"noxy/data/noxy.db": b"overwrite"})
        r = self.run_upd("--yes")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("unexpected file", r.stdout + r.stderr)
        self.assertEqual((self.dir / "data/noxy.db").read_bytes(), b"precious")

    def test_dry_run(self):
        make_release(self.dir / "noxy-0.1.0.zip", self.files)
        r = self.run_upd("--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Dry run", r.stdout)
        self.assertFalse((self.dir / "noxy.py").exists())


if __name__ == "__main__":
    unittest.main()
