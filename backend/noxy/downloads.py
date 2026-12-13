"""Downloads from disposables: files a page made the disposable's Firefox save land in ~/cases/<case>/downloads/.

Only for disposables opened through the noxy.OpenURL service (a user agent picked). The service sets Firefox to save
every download into one folder without opening it; when you close Firefox, it sends each file back over the same
qrexec call noxy started, and the disposable is destroyed. Nothing leaves the disposable any other way, and the dom0
policy does not change: the data travels on a call noxy made.

The disposable is hostile, so this side trusts nothing it sends:

- frames are checked line by line: a header with the size, the SHA-256 and the name (base64url), then exactly that
  many bytes; anything else stops the transfer;
- caps: 100 MB per file, 500 MB and 50 files per disposable, 1 GB per case. A header over a cap stops the transfer
  (the service already skips such files, so a header over a cap is not the real service);
- the name is reduced to one printable path part; files are created 0600 with O_EXCL and O_NOFOLLOW in a 0700 folder
  that is never a symlink; a name in use gets a number;
- the SHA-256 is computed while writing: a mismatch keeps the file, marked "hash mismatch"; a cut-off file is removed.

downloads/MANIFEST.csv keeps one line per file. The case's state (files, bytes) is in the ingest table, source
"downloads", for the files section and the exports.
"""
import base64
import binascii
import csv
import hashlib
import io
import os
import re
import stat
import threading
from pathlib import Path

from . import control, db, ingest, sessions, util

MAX_FILE = 100 * 1024 * 1024
MAX_CALL = 500 * 1024 * 1024
MAX_FILES = 50
MAX_CASE = 1024 * 1024 * 1024
MANIFEST = "MANIFEST.csv"
FIELDS = ["received_at", "status", "name", "file", "size", "sha256", "url", "user_agent"]
PREFIX = b"noxy.OpenURL: "
HEADER = re.compile(rb"^noxy\.OpenURL: download (\d{1,12}) ([0-9a-f]{64}) ([A-Za-z0-9_-]{1,700}={0,2})\n$")
SKIPPED = re.compile(rb"^noxy\.OpenURL: skipped (\d{1,15}) ([A-Za-z0-9_-]{1,700}={0,2}) ([a-z-]{1,30})\n$")
DONE = re.compile(rb"^noxy\.OpenURL: done (\d{1,4})\n$")
_BAD = re.compile(r"[\x00-\x1f\x7f/\\]")
_LOCK = threading.Lock()


class Stop(Exception):
    """The stream broke the protocol or a cap: stop reading it."""


def is_frame(line):
    return line.startswith(PREFIX + b"download ") or line.startswith(PREFIX + b"skipped ") or line.startswith(PREFIX + b"done ")


def decode_name(b64):
    try:
        raw = base64.urlsafe_b64decode(b64 + b"=" * (-len(b64) % 4))
    except (binascii.Error, ValueError):
        return "unnamed"
    return raw.decode("utf-8", "replace")


def safe_name(name):
    """One printable path part, bounded; never '.', '..', hidden or the manifest's name."""
    n = _BAD.sub("_", str(name or "")).strip()[:120] or "unnamed"
    if n.startswith("."):
        n = "_" + n[1:] if len(n) > 1 else "_"
    if n == MANIFEST:
        n = "_" + n
    return n


def folder(case_name, home=None):
    from . import launch                                  # launch imports this module
    return launch.case_folder(case_name, home) / "downloads"


def _private_dir(path):
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise Stop(f"{path} is not a real folder")


def _make_folder(dest):
    dest.parent.parent.mkdir(mode=0o700, exist_ok=True)   # ~/cases: yours, may be a link you made
    _private_dir(dest.parent)                              # the case folder: never a link
    _private_dir(dest)


def _create(dest, name):
    """Create dest/name (or name-1, name-2 ...) exclusively. Returns (fd, final name)."""
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem:
        stem, ext = name, ""
    for i in range(0, 1000):
        n = name if i == 0 else (f"{stem}-{i}.{ext}" if ext else f"{stem}-{i}")
        try:
            fd = os.open(dest / n, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
            return fd, n
        except FileExistsError:
            continue
    raise Stop("too many files with that name")


class Receiver:
    """Reads download frames from one noxy.OpenURL call. One per disposable; used from the call's reader thread."""

    def __init__(self, sid, case_name, url, ua_id=None, home=None):
        self.sid, self.case_name, self.url, self.ua_id = sid, case_name, url, ua_id or ""
        self.dest = folder(case_name, home)
        self.files = 0
        self.bytes = 0
        self.stopped = None
        self.rows = []

    # one frame -----------------------------------------------------------------------------------------------------
    def handle(self, stream, line):
        """line is a frame header already read from stream. Returns False once the stream must not be read further."""
        if self.stopped:
            return False
        try:
            if DONE.match(line):
                return True
            m = SKIPPED.match(line)
            if m:
                self._record("skipped in the disposable: " + m.group(3).decode(), decode_name(m.group(2)), "",
                             int(m.group(1)), "")
                return True
            m = HEADER.match(line)
            if not m:
                raise Stop("a line that is not a download frame")
            size, sha, name = int(m.group(1)), m.group(2).decode(), decode_name(m.group(3))
            if self.files >= MAX_FILES:
                raise Stop(f"more than {MAX_FILES} files")
            if size > MAX_FILE:
                raise Stop(f"a file over {MAX_FILE // (1024 * 1024)} MB")
            if self.bytes + size > MAX_CALL:
                raise Stop(f"over {MAX_CALL // (1024 * 1024)} MB from one disposable")
            if self._case_bytes() + size > MAX_CASE:
                raise Stop("the case limit (1 GB of downloads)")
            self._receive(stream, size, sha, name)
            return True
        except Stop as e:
            self.stopped = str(e)
            self._record(f"transfer stopped: {e}", "", "", None, "")
            return False

    def _receive(self, stream, size, sha, name):
        _make_folder(self.dest)
        fd, final = _create(self.dest, safe_name(name))
        h = hashlib.sha256()
        got = 0
        try:
            while got < size:
                chunk = stream.read(min(1024 * 1024, size - got))
                if not chunk:
                    break
                got += len(chunk)
                h.update(chunk)
                os.write(fd, chunk)
        finally:
            os.close(fd)
        path = self.dest / final
        self.files += 1
        self.bytes += got
        if got < size:
            try:
                os.unlink(path)
            except OSError:
                pass
            self._record("cut off (removed)", name, "", got, "")
            raise Stop("the disposable stopped sending mid-file")
        os.chmod(path, 0o600)
        digest = h.hexdigest()
        self._record("received" if digest == sha else f"hash mismatch (sent {sha})", name, f"downloads/{final}", got, digest)

    # state ---------------------------------------------------------------------------------------------------------
    def _case_bytes(self):
        if self.sid is None:
            return 0
        con = db.connect()
        try:
            return int((ingest._get_info(con, self.sid, "downloads") or {}).get("bytes") or 0)
        finally:
            con.close()

    def _record(self, status, name, file, size, sha):
        row = {"received_at": util.iso(util.now_ts()), "status": status, "name": util.safe_text(name, 200), "file": file,
               "size": size, "sha256": sha, "url": self.url, "user_agent": self.ua_id}
        self.rows.append(row)
        with _LOCK:
            try:
                _make_folder(self.dest)
                _append_manifest(self.dest, [row])
            except (OSError, Stop):
                pass
            con = db.connect()
            try:
                if self.sid is not None:
                    st = ingest._get_info(con, self.sid, "downloads") or {"files": [], "bytes": 0}
                    st["files"] = (st.get("files") or [])[-499:] + [dict(row, ts=util.now_ts())]
                    if status == "received" or status.startswith("hash mismatch"):
                        st["bytes"] = int(st.get("bytes") or 0) + int(size or 0)
                    st["folder"] = str(self.dest)
                    ingest._set_info(con, self.sid, "downloads", st)
                if status != "received" or file:
                    control.log(con, "auto", "download from disposable",
                                f"{util.safe_text(name, 120) or '-'} from {self.url}", 0 if status == "received" else 1,
                                f"{status}; {file or 'not kept'}" + (f"; sha256 {sha}" if sha else ""), python=True)
                con.commit()
            finally:
                con.close()


def _append_manifest(dest, rows):
    path = dest / MANIFEST
    new = not path.exists()
    buf = io.StringIO()
    w = csv.writer(buf)
    if new:
        w.writerow(FIELDS)
    for r in rows:
        w.writerow([util.csv_safe(r.get(k)) for k in FIELDS])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", newline="") as f:
        f.write(buf.getvalue())


def for_case(con, sid):
    """What arrived for this case, newest first, for the files section and the exports."""
    st = ingest._get_info(con, sid, "downloads") or {}
    rows = [dict(r) for r in (st.get("files") or [])]
    rows.sort(key=lambda r: r.get("ts") or 0, reverse=True)
    return {"rows": rows, "folder": st.get("folder"), "bytes": int(st.get("bytes") or 0)}


def receiver_for_open(con, url, ua_id):
    """A Receiver for the case open now (downloads go to its folder), or ~/cases/scratch when no case is open."""
    cur = sessions.current(con)
    return Receiver(cur["id"] if cur else None, cur["name"] if cur else "scratch", url, ua_id)
