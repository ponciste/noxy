"""Copies of dropped files: every file created during an open case lands in ~/cases/<case>/dropped/, ready for REMnux.

Runs after each ingest (every 15 s while the case page is open). Only files that are not background, not noxy's own
and not already in a case folder. Everything here touches hostile files, so:

- the source is opened read-only with O_NOFOLLOW and O_NONBLOCK, and only a regular file is read (never a symlink,
  socket, device or FIFO);
- copies get mode 0600: no execute bit, and dropped/ is never an active location (autostart, shell rc, hooks);
- the destination path is the original path, sanitised, under dropped/; noxy refuses to write through a symlink or
  outside dropped/;
- caps: 50 MB per file, 500 MB per case. Bigger files are listed, not copied.

A file that changes after its copy (still being written) is copied again. dropped/MANIFEST.csv keeps one line per
event with the SHA-256. A file created and deleted between two reads is recorded as "gone before copy".
"""
import csv
import errno
import hashlib
import io
import json
import os
import re
import stat
from pathlib import Path

from . import analysis, control, ingest, launch, sessions, util

MAX_FILE = 50 * 1024 * 1024
MAX_CASE = 500 * 1024 * 1024
MANIFEST = "MANIFEST.csv"
FIELDS = ["copied_at", "status", "original_path", "created", "process", "user", "size", "sha256", "copy"]
_BAD = re.compile(r"[\x00-\x1f\x7f/\\]")


def enabled():
    return bool(util.load_config().get("copy_dropped", True))


def safe_rel(path):
    """The original path as a relative path under dropped/: each part printable, no '.' or '..', bounded."""
    parts = []
    for p in str(path).split("/"):
        if not p:
            continue
        p = _BAD.sub("_", p)[:120]
        if p in (".", ".."):
            p = "_" + p
        parts.append(p)
    rel = Path(*parts[-24:]) if parts else Path("unnamed")
    return Path("_" + MANIFEST) if str(rel) == MANIFEST else rel


def _skip(path, home, case_dir):
    p = str(path or "")
    if not p.startswith("/") or p.startswith(("/proc/", "/sys/", "/dev/", "/run/")):
        return True
    for base in (str(Path(home) / "cases") + "/", str(util.DATA) + "/", str(util.PCAP_DIR) + "/"):
        if p.startswith(base):
            return True
    return p.startswith(str(case_dir) + "/")


class Refused(Exception):
    pass


def _private_dir(path):
    """mkdir 0700, or accept an existing real folder. Never a symlink."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise Refused(path)


def _make_dirs(dest_root, rel_parent):
    """dropped/ and each folder below it, one step at a time, so a planted symlink is never followed."""
    dest_root.parent.parent.mkdir(mode=0o700, exist_ok=True)     # ~/cases: yours, may be a link you made
    _private_dir(dest_root.parent)                                # the case folder and below: never a link
    _private_dir(dest_root)
    cur = dest_root
    for part in rel_parent.parts:
        cur = cur / part
        _private_dir(cur)
    return cur


def _write_copy(src, dest_root, rel):
    """Copy src to dest_root/rel. Returns (status, size, sha256)."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(src, flags)
    except FileNotFoundError:
        return "gone before copy", None, None
    except PermissionError:
        return "unreadable", None, None
    except OSError as e:
        return ("symlink, not followed" if e.errno == errno.ELOOP else f"not copied ({e.strerror})"), None, None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "not a regular file", None, None
        if st.st_size > MAX_FILE:
            return "too large", st.st_size, None
        try:
            dest = _make_dirs(dest_root, rel.parent) / rel.name
        except Refused:
            return "refused (symlink or file in the way under dropped/)", st.st_size, None
        out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
        h = hashlib.sha256()
        size = 0
        try:
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_FILE:
                    break
                h.update(chunk)
                os.write(out, chunk)
        finally:
            os.close(out)
        os.chmod(dest, 0o600)
        if size > MAX_FILE:
            os.unlink(dest)
            return "too large", size, None
        return "copied", size, h.hexdigest()
    except OSError as e:
        return ("symlink, not followed" if e.errno == errno.ELOOP else f"not copied ({e.strerror})"), None, None
    finally:
        os.close(fd)


def _append_manifest(dest_root, rows):
    if not rows:
        return
    path = dest_root / MANIFEST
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


def copy_new(con, sid, home=None):
    """Copy what was dropped since the last run. Returns a summary for the refresh result."""
    s = sessions.get(con, sid)
    if s["ended"] is not None or not enabled():
        return {"enabled": enabled(), "copied": 0}
    home = Path(home or Path.home())
    case_dir = launch.case_folder(s["name"], home)
    dest_root = case_dir / "dropped"
    state = ingest._get_info(con, sid, "dropped") or {"files": {}, "bytes": 0, "folder": str(dest_root)}
    fc = analysis.file_creations(con, sid) or {"rows": []}
    events, copied = [], 0
    for r in fc["rows"]:
        path = r["path"]
        if r["noise"] or _skip(path, home, case_dir):
            continue
        prev = state["files"].get(path)
        try:
            st = os.lstat(path)
            sig = [st.st_size, int(st.st_mtime)]
        except OSError:
            sig = None
        if prev and (prev["sig"] == sig or (sig is None and prev["status"] != "copied")):
            continue                                   # unchanged since the last look
        if prev and sig is None:                       # copied before, now deleted: the copy stays
            prev["sig"] = None
            continue
        rel = safe_rel(path)
        if state["bytes"] >= MAX_CASE:
            status, size, sha = "case limit reached (500 MB)", sig[0] if sig else None, None
        else:
            status, size, sha = _write_copy(path, dest_root, rel)
            if status == "copied":
                if prev and prev.get("sha256") and prev["sha256"] != sha:
                    status = "copied again (changed)"
                state["bytes"] += size or 0
                copied += 1
        state["files"][path] = {"sig": sig, "status": "copied" if status.startswith("copied") else status,
                                "sha256": sha or (prev or {}).get("sha256"), "copy": f"dropped/{rel}" if sha else None,
                                "size": size}
        events.append({"copied_at": util.iso(util.now_ts()), "status": status, "original_path": path,
                       "created": util.iso(r["ts"]), "process": r["name"], "user": r.get("user") or "", "size": size,
                       "sha256": sha or "", "copy": f"dropped/{rel}" if sha else ""})
    if events:
        try:
            _make_dirs(dest_root, Path())
            _append_manifest(dest_root, events)
        except (OSError, Refused):
            pass
        control.log(con, "auto", "copy dropped files", f"copy to {dest_root}", 0,
                    f"{copied} copied, {len(events) - copied} listed only", python=True)
    ingest._set_info(con, sid, "dropped", state)
    return {"enabled": True, "copied": copied, "listed": len(events) - copied, "folder": str(dest_root)}


def status_map(con, sid):
    """path -> copy status, for the files section and exports."""
    state = ingest._get_info(con, sid, "dropped") or {}
    return {p: v for p, v in (state.get("files") or {}).items()}


def set_enabled(on):
    cfg_path = util.DATA / "config.json"
    cfg = util.load_config()
    cfg["copy_dropped"] = bool(on)
    util.DATA.mkdir(parents=True, exist_ok=True)
    tmp = cfg_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=1))
    os.replace(tmp, cfg_path)
    return cfg["copy_dropped"]
