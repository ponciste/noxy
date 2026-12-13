"""Sessions and notes."""
import ipaddress
import os
import re

from . import status, util

MAX_NAME = 80
MAX_NOTE = 4000
MAX_BACKDATE = 7 * 86400


class SessionError(Exception):
    pass


def clean_name(name):
    name = re.sub(r"\s+", " ", util.safe_text(name or "", MAX_NAME * 2)).strip()
    name = re.sub(r"[^\w .,:@()+-]", "_", name)[:MAX_NAME]
    return name or "session"


def current(con):
    r = con.execute("SELECT * FROM sessions WHERE ended IS NULL ORDER BY started DESC LIMIT 1").fetchone()
    return dict(r) if r else None


def start(con, name, at=None, tags=""):
    if current(con):
        raise SessionError("A session is already open. End it first.")
    now = util.now_ts()
    started = util.parse_time(at) if at else now
    if started > now + 5:
        raise SessionError("A session can't start in the future.")
    if now - started > MAX_BACKDATE:
        raise SessionError("A session can be backdated by 7 days at most.")
    cur = con.execute("INSERT INTO sessions(name, started, host, egress, tags, created) VALUES(?,?,?,?,?,?)",
                      (clean_name(name), started, os.uname().nodename, status.egress()["label"],
                       clean_name(tags) if tags else "", now))
    con.commit()
    return cur.lastrowid


def end(con, sid):
    s = get(con, sid)
    if s["ended"]:
        raise SessionError("This session is already closed.")
    con.execute("UPDATE sessions SET ended=?, egress_end=? WHERE id=?", (util.now_ts(), status.egress()["label"], sid))
    con.commit()


def get(con, sid):
    r = con.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    if not r:
        raise SessionError(f"No session {sid}.")
    return dict(r)


def listing(con):
    out = []
    for r in con.execute("SELECT s.*, (SELECT COUNT(*) FROM notes n WHERE n.session_id=s.id) AS notes, "
                         "(SELECT COUNT(*) FROM events e WHERE e.session_id=s.id) AS events, "
                         "(SELECT COUNT(*) FROM net x WHERE x.session_id=s.id) AS packets "
                         "FROM sessions s ORDER BY started DESC"):
        d = dict(r)
        d["started_iso"], d["ended_iso"] = util.iso(d["started"]), util.iso(d["ended"])
        d["duration"] = (d["ended"] or util.now_ts()) - d["started"]
        out.append(d)
    return out


def add_note(con, sid, text, ts=None):
    get(con, sid)
    text = (text or "").strip()
    if not text:
        raise SessionError("Empty note.")
    if len(text) > MAX_NOTE:
        raise SessionError(f"Notes are limited to {MAX_NOTE} characters.")
    cur = con.execute("INSERT INTO notes(session_id, ts, text) VALUES(?,?,?)", (sid, ts or util.now_ts(), text))
    con.commit()
    return cur.lastrowid


def notes(con, sid):
    return [dict(r, iso=util.iso(r["ts"])) for r in
            con.execute("SELECT * FROM notes WHERE session_id=? ORDER BY ts", (sid,))]


PIN_KINDS = ("url", "domain", "ip", "file")


_HASH = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")
_HOST = re.compile(r"(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def pin_key(kind, value):
    """(kind, value) as stored: domains and hashes in lower case, URLs and addresses as given.
    Raises SessionError for anything that is not a URL, domain, IP address or file hash."""
    kind, value = str(kind or ""), str(value or "").strip()
    bad = SessionError("Nothing to pin: a URL, domain, IP address or file hash.")
    if kind not in PIN_KINDS or not value or len(value) > 2048 or any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise bad
    if kind == "domain":                       # an address where no name was seen: pinned as an IP
        try:
            ipaddress.ip_address(value)
            kind = "ip"
        except ValueError:
            pass
    if kind in ("domain", "file"):
        value = value.lower().rstrip(".")
    ok = {"url": lambda v: re.match(r"https?://[^/]", v, re.I) is not None,
          "domain": lambda v: _HOST.fullmatch(v) is not None,
          "file": lambda v: _HASH.fullmatch(v) is not None}
    if kind == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise bad from None
    elif not ok[kind](value):
        raise bad
    return kind, value


def pins(con, sid):
    return [dict(r) for r in con.execute("SELECT kind, value, ts FROM pins WHERE session_id=? ORDER BY ts DESC", (sid,))]


def set_pin(con, sid, kind, value, pinned=True):
    """Pin (or unpin) an indicator in a case: pinned ones go to the top of every list and to the pinned section."""
    get(con, sid)
    kind, value = pin_key(kind, value)
    if pinned:
        con.execute("INSERT OR IGNORE INTO pins(session_id, kind, value, ts) VALUES(?,?,?,?)", (sid, kind, value, util.now_ts()))
    else:
        con.execute("DELETE FROM pins WHERE session_id=? AND kind=? AND value=?", (sid, kind, value))
    con.commit()
    return {"kind": kind, "value": value, "pinned": bool(pinned)}


def delete_note(con, sid, nid):
    con.execute("DELETE FROM notes WHERE id=? AND session_id=?", (nid, sid))
    con.commit()


def purge(con):
    """Delete every session with its evidence and notes, the command log and capture records. Not while one is open."""
    cur = current(con)
    if cur:
        raise SessionError(f"Session \"{cur['name']}\" is open: end it first.")
    n = con.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    con.execute("DELETE FROM sessions")
    con.execute("DELETE FROM command_log")
    con.execute("DELETE FROM lab_events")
    for t in ("ti_case", "ti_jobs", "ti_results"):      # threat intel results name case indicators; the call count stays
        con.execute(f"DELETE FROM {t}")
    con.commit()
    con.execute("VACUUM")
    return n


def delete(con, sid):
    get(con, sid)
    con.execute("DELETE FROM sessions WHERE id=?", (sid,))
    con.commit()


def delete_many(con, sids):
    """Delete the given cases. Not the open one: end it first."""
    sids = sorted({int(x) for x in sids})
    cur = current(con)
    if cur and cur["id"] in sids:
        raise SessionError(f"Session \"{cur['name']}\" is open: end it first.")
    for sid in sids:
        get(con, sid)                                       # SessionError for an unknown id, before anything is deleted
    for sid in sids:
        delete(con, sid)
    return len(sids)
