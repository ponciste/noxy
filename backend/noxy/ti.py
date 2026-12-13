"""Threat intelligence: VirusTotal lookups for indicators, as a background queue within VirusTotal's limits.

What runs on its own: the URL you open in a disposable (button, "open URL", `noxy.py open`) and its domain. Everything
else (other URLs, domains, IPs, the SHA-256 of dropped files) only when you ask, from its icon or drawer.

What leaves noxy, and to whom: only to www.virustotal.com, through noxy's current exit.
- URL lookup "hash" (default): the SHA-256 of the URL. Nothing else about the URL. VirusTotal canonicalises URLs before
  hashing and its exact rules are not published, so a hash lookup can miss a URL it knows: the result says so, and
  you can look it up by its full URL (base64 of the URL: VirusTotal then sees the URL, query string included).
- URL lookup "full": the URL itself, base64-encoded. A lookup, not a scan: nothing visits the page.
- Submit (manual, confirmed): VirusTotal fetches the page from its own servers and the URL becomes visible to its
  users. That can burn a one-time link or warn the operator. Never automatic.
- Domains, IPs: the name or address. Files: only the hash. noxy never uploads a file (text only leaves the lab).

Limits: the free key allows 4 requests a minute and 500 a day (00:00 UTC reset), and its terms limit it to
non-commercial use. noxy counts its own calls in the database (so a restart cannot overspend) and backs off on HTTP
429, which also covers calls made with the same key elsewhere. A premium key: raise "per_minute"/"per_day" in
config.json "ti".

Everything VirusTotal returns is treated as hostile input: size-capped, parsed with json, only selected fields kept,
strings bounded, shown as text. The API key lives in data/vt.key (0600), never in the database, exports, backups or
tuning bundles, and is only ever shown as its last four characters.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import VERSION, control, util

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"
MAX_BODY = 2 * 1024 * 1024
TIMEOUT = 25
KINDS = ("url", "domain", "ip", "file")
DEFAULTS = {"enabled": True, "auto": True, "per_minute": 4, "per_day": 500, "url_lookup": "hash", "benign": []}
TTL = {"url": 12 * 3600, "domain": 3 * 86400, "ip": 3 * 86400, "file": 7 * 86400, "not_found": 12 * 3600}
NEW_DOMAIN_DAYS = 30

KEY_OK = re.compile(r"^[A-Za-z0-9]{32,128}$")
HOST_OK = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
HASH_OK = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
URL_OK = re.compile(r"^https?://[^\s\x00-\x1f\x7f]{1,2000}$", re.I)

# Two-label public suffixes: the registered domain is three labels under these (example.co.uk).
MULTI_SUFFIX = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "com.au", "net.au", "org.au", "edu.au",
    "gov.au", "co.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "com.mx", "org.mx", "gob.mx", "co.za", "org.za", "gov.za", "co.in", "net.in",
    "org.in", "gov.in", "com.tr", "org.tr", "gov.tr", "com.sg", "org.sg", "gov.sg", "com.hk", "org.hk", "co.kr", "or.kr",
    "go.kr", "com.ar", "gob.ar", "com.pl", "net.pl", "org.pl", "com.ua", "org.ua", "co.il", "org.il", "gov.il", "com.my",
    "com.ph", "com.vn", "com.tw", "org.tw", "com.pk", "com.ng", "co.ke", "com.eg", "com.sa", "com.co", "com.pe", "co.id",
    "or.id", "co.th", "in.th", "com.ru", "co.at", "or.at", "com.es", "nom.es", "com.pt", "co.it", "com.gr", "co.ve",
}
# Platforms where anyone can own a subdomain: never benign at this level, and looked up by the full hostname.
SHARED_HOSTING = (
    "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com", "github.io", "githubusercontent.com", "github.dev",
    "gitlab.io", "netlify.app", "vercel.app", "web.app", "firebaseapp.com", "appspot.com", "herokuapp.com",
    "azurewebsites.net", "azurestaticapps.net", "blob.core.windows.net", "web.core.windows.net", "cloudfront.net",
    "amazonaws.com", "s3.amazonaws.com", "googleusercontent.com", "storage.googleapis.com", "ngrok.io", "ngrok.app",
    "ngrok-free.app", "blogspot.com", "wixsite.com", "weebly.com", "glitch.me", "repl.co", "replit.dev", "replit.app",
    "onrender.com", "fly.dev", "surge.sh", "000webhostapp.com", "duckdns.org", "ddns.net", "no-ip.org", "hopto.org",
    "sharepoint.com", "my.salesforce.com", "notion.site", "framer.app", "webflow.io", "carrd.co", "square.site",
    "godaddysites.com", "myshopify.com", "jsdelivr.net", "unpkg.com", "ipfs.io", "dweb.link", "translate.goog",
)
# Platform domains that serve the vendor itself and cannot carry someone else's page at this name. Only used to skip
# the automatic domain lookup; you can still look any of them up by hand. Shared hosting above wins over this list.
BENIGN = {
    "google.com", "gstatic.com", "googleapis.com", "gvt1.com", "gvt2.com", "google-analytics.com", "googletagmanager.com",
    "googlesyndication.com", "doubleclick.net", "youtube.com", "ytimg.com", "ggpht.com", "recaptcha.net",
    "microsoft.com", "microsoftonline.com", "live.com", "office.com", "office.net", "office365.com", "msftconnecttest.com",
    "windowsupdate.com", "bing.com", "msn.com", "azureedge.net", "apple.com", "icloud.com", "cdn-apple.com", "mzstatic.com",
    "mozilla.org", "mozilla.com", "mozilla.net", "firefox.com", "mozgcp.net", "cloudflare.com", "cloudflare-dns.com",
    "cloudflareinsights.com", "akamaihd.net", "akamaized.net", "akamai.net", "fastly.net", "fastly-edge.com",
    "bootstrapcdn.com", "jquery.com", "facebook.com", "fbcdn.net", "instagram.com", "twitter.com", "x.com", "twimg.com",
    "linkedin.com", "licdn.com", "amazon.com", "media-amazon.com", "wikipedia.org", "wikimedia.org", "github.com",
    "githubassets.com", "reddit.com", "redditstatic.com", "redditmedia.com", "redd.it", "duckduckgo.com", "yahoo.com",
    "digicert.com", "letsencrypt.org", "lencr.org", "sectigo.com", "globalsign.com", "virustotal.com", "ipify.org",
    "proton.me", "protonmail.com", "debian.org", "ubuntu.com", "python.org", "pypi.org", "npmjs.org", "npmjs.com",
    "qubes-os.org", "publicsuffix.org",
}

_lock = threading.Lock()


# ------------------------------------------------------------------ settings and key
def settings():
    cfg = dict(DEFAULTS)
    user = util.load_config().get("ti")
    if isinstance(user, dict):
        for k in DEFAULTS:
            if k in user:
                cfg[k] = user[k]
    try:
        cfg["per_minute"] = max(1, min(int(cfg["per_minute"]), 1000))
        cfg["per_day"] = max(1, min(int(cfg["per_day"]), 10_000_000))
    except (TypeError, ValueError):
        cfg["per_minute"], cfg["per_day"] = DEFAULTS["per_minute"], DEFAULTS["per_day"]
    cfg["url_lookup"] = "full" if cfg.get("url_lookup") == "full" else "hash"
    cfg["benign"] = [d for d in (cfg.get("benign") or []) if isinstance(d, str) and HOST_OK.match(d.lower())][:500]
    return cfg


def save_settings(**changes):
    """Update config.json "ti" with the given keys (auto, url_lookup, enabled), keeping everything else."""
    path = util.DATA / "config.json"
    try:
        cfg = json.loads(path.read_text())
        if not isinstance(cfg, dict):
            cfg = {}
    except (OSError, ValueError):
        cfg = {}
    ti = cfg.get("ti") if isinstance(cfg.get("ti"), dict) else {}
    for k, v in changes.items():
        if k in ("auto", "enabled"):
            ti[k] = bool(v)
        elif k == "url_lookup":
            ti[k] = "full" if v == "full" else "hash"
    cfg["ti"] = ti
    util.DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=1))
    os.replace(tmp, path)
    return settings()


def key_path():
    return util.DATA / "vt.key"


def get_key():
    try:
        k = key_path().read_text().strip()
    except OSError:
        return None
    return k if KEY_OK.match(k) else None


def set_key(k):
    k = (k or "").strip()
    if not k:
        try:
            key_path().unlink()
        except FileNotFoundError:
            pass
        return None
    if not KEY_OK.match(k):
        raise ValueError("that does not look like a VirusTotal API key (letters and digits, usually 64)")
    util.DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = key_path().with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(k + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, key_path())
    return key_hint()


def key_hint():
    k = get_key()
    return f"...{k[-4:]}" if k else None


# ------------------------------------------------------------------ indicators
def refang(v):
    v = (v or "").strip()
    v = re.sub(r"^hxxp", "http", v, flags=re.I)
    return v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")


def classify(raw):
    """(kind, value) for something a person or the UI hands in, or raise ValueError."""
    v = refang(raw)
    if not v or len(v) > 2000:
        raise ValueError("empty or too long")
    if URL_OK.match(v):
        p = urllib.parse.urlsplit(v)
        if not p.hostname:
            raise ValueError("a URL without a host")
        return "url", v
    low = v.lower()
    if HASH_OK.match(low):
        return "file", low
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise ValueError("a private or reserved address: VirusTotal knows nothing useful about it")
        return "ip", str(ip)
    host = low.rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    if HOST_OK.match(host):
        return "domain", host
    raise ValueError("not a URL, domain, public IP address or file hash")


def host_of(url):
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def registered_domain(host):
    labels = host.lower().rstrip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def shared_suffix(host):
    for suf in SHARED_HOSTING:
        if host == suf or host.endswith("." + suf):
            return suf
    return None


def domain_key(host):
    """The name to look up for a hostname: the registered domain (age, rank and category live there), except on
    shared hosting, where the full hostname is the only part that belongs to whoever runs the page."""
    host = host.lower().rstrip(".")
    suf = shared_suffix(host)
    if suf and host != suf:
        return host
    return registered_domain(host)


def benign_reason(host, cfg=None):
    """Why a hostname needs no automatic lookup, or None. Shared hosting is never benign."""
    cfg = cfg or settings()
    host = host.lower().rstrip(".")
    if shared_suffix(host):
        return None
    base = registered_domain(host)
    if base in {d.lower() for d in cfg["benign"]}:
        return f"on your benign list ({base})"
    if base in BENIGN:
        return f"known platform domain ({base})"
    return None


def url_hash(url):
    """VirusTotal's id for a URL is the SHA-256 of its canonical form. The full rules are not published; this applies
    the safe parts (lower-case scheme and host, "/" for an empty path) and may still miss."""
    p = urllib.parse.urlsplit(url)
    path = p.path or "/"
    canon = urllib.parse.urlunsplit((p.scheme.lower(), p.netloc.lower(), path, p.query, ""))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def url_b64(url):
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


GUI_PATH = {"domain": "domain", "ip": "ip-address", "file": "file"}


def gui_link(kind, value):
    """The VirusTotal page for a result, as text to copy (noxy never opens web pages itself)."""
    if kind == "url":
        return f"{GUI}/url/{url_hash(value)}"
    return f"{GUI}/{GUI_PATH[kind]}/{value}"


# ------------------------------------------------------------------ queue
def enqueue(con, kind, value, sid=None, source="manual", action="lookup", mode=None, force=False, not_before=None,
            detail=None, state="queued"):
    """Add a job unless the same one is already waiting. Links the indicator to the case. Returns the job id."""
    if kind not in KINDS:
        raise ValueError("unknown kind")
    if sid:
        con.execute("INSERT OR IGNORE INTO ti_case(session_id, kind, value, source, added) VALUES(?,?,?,?,?)",
                    (sid, kind, value, source, util.now_ts()))
    if state == "queued":
        same = con.execute("SELECT id FROM ti_jobs WHERE kind=? AND value=? AND action=? AND state IN ('queued','running')",
                           (kind, value, action)).fetchone()
        if same:
            if force:
                con.execute("UPDATE ti_jobs SET force=1 WHERE id=?", (same[0],))
            return same[0]
    cur = con.execute("INSERT INTO ti_jobs(kind, value, action, mode, force, session_id, source, state, created, not_before, "
                      "detail) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (kind, value, action, mode, 1 if force else 0, sid, source, state, util.now_ts(), not_before, detail))
    return cur.lastrowid


AUTO_OFF = "threat intel is off"
AUTO_MANUAL = "automatic lookups are off (threat intel section)"
AUTO_NO_KEY = "no VirusTotal key yet (threat intel section)"
AUTO_BY_CHOICE = (AUTO_OFF, AUTO_MANUAL, AUTO_NO_KEY)


def auto_blocker(url):
    """Why an opened URL gets no automatic lookups, in words for the command log, or None when it does."""
    cfg = settings()
    if not cfg["enabled"]:
        return AUTO_OFF
    if not cfg["auto"]:
        return AUTO_MANUAL
    if not get_key():
        return AUTO_NO_KEY
    try:
        kind, _ = classify(url)
    except ValueError as e:
        return f"not looked up: {e}"
    return None if kind == "url" else "not looked up: not a URL"


def on_open(con, url, sid=None):
    """A URL was opened in a disposable: queue the URL and its domain (the automatic minimum)."""
    cfg = settings()
    if not (cfg["enabled"] and cfg["auto"] and get_key()):
        return None
    try:
        kind, url = classify(url)
    except ValueError:
        return None
    if kind != "url":
        return None
    out = {"url": enqueue(con, "url", url, sid, "auto", mode=cfg["url_lookup"])}
    host = host_of(url)
    try:
        dkind, dval = classify(host)
    except ValueError:
        return out
    if dkind == "ip":
        out["ip"] = enqueue(con, "ip", dval, sid, "auto")
        return out
    name = domain_key(host)
    why = benign_reason(host, cfg)
    if why:
        out["domain"] = enqueue(con, "domain", name, sid, "auto", state="skipped", detail=why)
    else:
        out["domain"] = enqueue(con, "domain", name, sid, "auto")
    return out


def submit_url(con, url, sid=None):
    kind, url = classify(url)
    if kind != "url":
        raise ValueError("only URLs can be submitted for scanning")
    return enqueue(con, "url", url, sid, "manual", action="submit")


def cancel(con, job_id=None):
    if job_id is None:
        n = con.execute("UPDATE ti_jobs SET state='cancelled', finished=? WHERE state='queued'", (util.now_ts(),)).rowcount
    else:
        n = con.execute("UPDATE ti_jobs SET state='cancelled', finished=? WHERE id=? AND state='queued'",
                        (util.now_ts(), int(job_id))).rowcount
    return n


# ------------------------------------------------------------------ budget
def _day_start(now):
    return now - (now % 86400)


def usage(con, now=None):
    now = now or util.now_ts()
    minute = con.execute("SELECT ts FROM ti_calls WHERE ts > ? ORDER BY ts", (now - 60,)).fetchall()
    day = con.execute("SELECT COUNT(*) FROM ti_calls WHERE ts >= ?", (_day_start(now),)).fetchone()[0]
    return [r[0] for r in minute], day


def next_slot(con, cfg, now=None):
    """(when the next call may go, why it waits or None)."""
    now = now or util.now_ts()
    minute, day = usage(con, now)
    if day >= cfg["per_day"]:
        return _day_start(now) + 86400 + 5, f"daily limit reached ({cfg['per_day']}); resumes at 00:00 UTC"
    if len(minute) >= cfg["per_minute"]:
        return minute[len(minute) - cfg["per_minute"]] + 60.5, f"rate limit ({cfg['per_minute']} a minute)"
    return now, None


# ------------------------------------------------------------------ results
def get_result(con, kind, value):
    r = con.execute("SELECT status, fetched, summary FROM ti_results WHERE kind=? AND value=?", (kind, value)).fetchone()
    if not r:
        return None
    out = json.loads(r["summary"] or "{}")
    out.update(status=r["status"], fetched=r["fetched"], kind=kind, value=value)
    out["verdict"] = verdict(out)
    out["link"] = gui_link(kind, value)
    return out


def fresh(con, kind, value, now=None):
    r = con.execute("SELECT status, fetched FROM ti_results WHERE kind=? AND value=?", (kind, value)).fetchone()
    if not r:
        return False
    ttl = TTL["not_found"] if r["status"] == "not_found" else TTL[kind]
    return (now or util.now_ts()) - r["fetched"] < ttl


def store_result(con, kind, value, status, summary):
    con.execute("INSERT INTO ti_results(kind, value, status, fetched, summary) VALUES(?,?,?,?,?) "
                "ON CONFLICT(kind, value) DO UPDATE SET status=excluded.status, fetched=excluded.fetched, "
                "summary=excluded.summary", (kind, value, status, util.now_ts(), json.dumps(summary)))


def verdict(r):
    """One word for an icon: malicious, suspicious, clean, unknown (not in VirusTotal), error."""
    if not r:
        return None
    if r.get("status") == "not_found":
        return "unknown"
    if r.get("status") != "found":
        return "error"
    st = r.get("stats") or {}
    if st.get("malicious", 0) >= 3:
        return "malicious"
    if st.get("malicious", 0) or st.get("suspicious", 0) or (r.get("reputation") or 0) < 0:
        return "suspicious"
    age = r.get("age_days")
    if age is not None and age < NEW_DOMAIN_DAYS:
        return "suspicious"
    return "clean"


# ------------------------------------------------------------------ parsing (hostile input)
def _s(v, limit=300):
    return util.safe_text(v, limit) if isinstance(v, (str, int, float)) else None


def _i(v):
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _strs(v, n=20, limit=300):
    return [s for s in (_s(x, limit) for x in (v if isinstance(v, list) else [])[:n]) if s]


def _dict_strs(v, n=15, limit=120):
    if not isinstance(v, dict):
        return {}
    return {_s(k, 60): _s(x, limit) for k, x in list(v.items())[:n] if _s(k, 60) and _s(x, limit)}


def _cert(c):
    if not isinstance(c, dict):
        return None
    sub, iss, val = c.get("subject") or {}, c.get("issuer") or {}, c.get("validity") or {}
    return {"subject": _s(sub.get("CN") if isinstance(sub, dict) else None, 200),
            "issuer": _s(" / ".join(x for x in (iss.get("O"), iss.get("CN")) if isinstance(x, str)) if isinstance(iss, dict) else None, 200),
            "not_before": _s(val.get("not_before") if isinstance(val, dict) else None, 40),
            "not_after": _s(val.get("not_after") if isinstance(val, dict) else None, 40)}


def parse(kind, doc, now=None):
    """The fields noxy shows, from a VirusTotal object. Anything unexpected is dropped."""
    data = doc.get("data") if isinstance(doc, dict) else None
    a = data.get("attributes") if isinstance(data, dict) else None
    if not isinstance(a, dict):
        raise ValueError("unexpected answer from VirusTotal")
    st = a.get("last_analysis_stats") if isinstance(a.get("last_analysis_stats"), dict) else {}
    out = {
        "stats": {k: _i(st.get(k)) or 0 for k in ("malicious", "suspicious", "harmless", "undetected", "timeout")},
        "reputation": _i(a.get("reputation")),
        "votes": {k: _i((a.get("total_votes") or {}).get(k)) or 0 for k in ("harmless", "malicious")}
        if isinstance(a.get("total_votes"), dict) else None,
        "tags": _strs(a.get("tags"), 20, 60),
        "last_analysis": _i(a.get("last_analysis_date")),
        "categories": _dict_strs(a.get("categories")),
    }
    res = a.get("last_analysis_results") if isinstance(a.get("last_analysis_results"), dict) else {}
    out["detections"] = [{"engine": _s(eng, 60), "category": _s(r.get("category"), 20), "result": _s(r.get("result"), 120)}
                         for eng, r in list(res.items())[:200] if isinstance(r, dict)
                         and r.get("category") in ("malicious", "suspicious")][:30]
    now = now or util.now_ts()
    if kind == "domain":
        created = _i(a.get("creation_date"))
        ranks = a.get("popularity_ranks") if isinstance(a.get("popularity_ranks"), dict) else {}
        dns = a.get("last_dns_records") if isinstance(a.get("last_dns_records"), list) else []
        out.update(
            created=created, age_days=int((now - created) // 86400) if created else None,
            updated=_i(a.get("last_update_date")), registrar=_s(a.get("registrar"), 200),
            ranks={_s(k, 60): _i(v.get("rank")) for k, v in list(ranks.items())[:12]
                   if _s(k, 60) and isinstance(v, dict) and _i(v.get("rank"))},
            dns=[{"type": _s(r.get("type"), 10), "value": _s(r.get("value"), 200)} for r in dns[:20] if isinstance(r, dict)],
            cert=_cert(a.get("last_https_certificate")), whois=_s(a.get("whois"), 3000), tld=_s(a.get("tld"), 30))
    elif kind == "url":
        out.update(
            url=_s(a.get("url"), 2000), final_url=_s(a.get("last_final_url"), 2000),
            redirects=_strs(a.get("redirection_chain"), 20, 2000), http_code=_i(a.get("last_http_response_code")),
            title=_s(a.get("title"), 300), first_seen=_i(a.get("first_submission_date")),
            last_seen=_i(a.get("last_submission_date")), submissions=_i(a.get("times_submitted")),
            outgoing=_strs(a.get("outgoing_links"), 20, 500),
            content_sha256=_s(a.get("last_http_response_content_sha256"), 64))
    elif kind == "ip":
        out.update(
            as_owner=_s(a.get("as_owner"), 200), asn=_i(a.get("asn")), country=_s(a.get("country"), 4),
            continent=_s(a.get("continent"), 4), network=_s(a.get("network"), 60),
            rir=_s(a.get("regional_internet_registry"), 20), cert=_cert(a.get("last_https_certificate")))
    elif kind == "file":
        ptc = a.get("popular_threat_classification") if isinstance(a.get("popular_threat_classification"), dict) else {}
        out.update(
            name=_s(a.get("meaningful_name"), 300), names=_strs(a.get("names"), 10, 300),
            type=_s(a.get("type_description"), 120), size=_i(a.get("size")), first_seen=_i(a.get("first_submission_date")),
            last_seen=_i(a.get("last_submission_date")), submissions=_i(a.get("times_submitted")),
            threat_label=_s(ptc.get("suggested_threat_label"), 200), sha256=_s(a.get("sha256"), 64),
            md5=_s(a.get("md5"), 32), sha1=_s(a.get("sha1"), 40))
    return out


# ------------------------------------------------------------------ VirusTotal client
class VTError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def _call(method, path, key, form=None):
    data = urllib.parse.urlencode(form).encode() if form else None
    req = urllib.request.Request(API + path, data=data, method=method, headers={
        "x-apikey": key, "accept": "application/json", "user-agent": f"noxy/{VERSION}",
        **({"content-type": "application/x-www-form-urlencoded"} if data else {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body = r.read(MAX_BODY + 1)
            status = r.status
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read(65536) or b"{}").get("error") or {}
        except ValueError:
            err = {}
        raise VTError(e.code, util.safe_text(err.get("code") or e.reason or "", 120)) from None
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        raise VTError(0, util.safe_text(getattr(e, "reason", e), 200)) from None
    if len(body) > MAX_BODY:
        raise VTError(status, "answer too large")
    try:
        return json.loads(body)
    except ValueError:
        raise VTError(status, "answer is not JSON") from None


def api_path(kind, value, mode=None):
    if kind == "url":
        return f"/urls/{url_b64(value) if mode == 'full' else url_hash(value)}"
    return {"domain": f"/domains/{value}", "ip": f"/ip_addresses/{value}", "file": f"/files/{value}"}[kind]


# ------------------------------------------------------------------ worker
class Worker:
    """One background thread in `noxy.py serve`: takes the next job, respects the budget, calls VirusTotal."""

    def __init__(self):
        self.status = {"state": "starting", "detail": "", "since": util.now_ts(), "next": None}
        self.wake = threading.Event()
        self.pause_until = 0
        self.backoff = 60

    def _set(self, state, detail="", nxt=None):
        if self.status["state"] != state or self.status["detail"] != detail:
            self.status = {"state": state, "detail": detail, "since": util.now_ts(), "next": nxt}
        else:
            self.status["next"] = nxt

    def run(self):
        while True:
            try:
                wait = self.step()
            except Exception as e:                    # the worker must survive anything
                self._set("error", util.safe_text(repr(e), 200))
                wait = 30
            self.wake.wait(max(0.2, min(wait, 60)))
            self.wake.clear()

    def step(self, call=None):
        """One pass. Returns seconds to wait before the next. `call` is for tests."""
        from . import db
        call = call or _call
        con = db.connect()
        try:
            cfg, now = settings(), util.now_ts()
            con.execute("DELETE FROM ti_calls WHERE ts < ?", (now - 3 * 86400,))
            con.execute("UPDATE ti_jobs SET state='queued', started=NULL WHERE state='running' AND started < ?", (now - 300,))
            if not cfg["enabled"]:
                self._set("off", "threat intelligence is switched off (settings)")
                return 30
            job = con.execute("SELECT * FROM ti_jobs WHERE state='queued' AND (not_before IS NULL OR not_before <= ?) "
                              "ORDER BY CASE source WHEN 'manual' THEN 0 ELSE 1 END, id LIMIT 1", (now,)).fetchone()
            if not job:
                later = con.execute("SELECT MIN(not_before) FROM ti_jobs WHERE state='queued'").fetchone()[0]
                self._set("idle", "", later)
                con.commit()
                return (later - now) if later else 30
            if job["action"] == "lookup" and not job["force"] and fresh(con, job["kind"], job["value"], now):
                self._finish(con, job, "done", "from cache (looked up recently)")
                con.commit()
                return 0.2
            key = get_key()
            if not key:
                self._set("no key", "set a VirusTotal API key in settings or with: python3 noxy.py ti key")
                return 30
            if now < self.pause_until:
                self._set("paused", self.status["detail"] or "backing off", self.pause_until)
                return self.pause_until - now
            when, why = next_slot(con, cfg, now)
            if when > now:
                self._set("waiting", why, when)
                return when - now
            con.execute("UPDATE ti_jobs SET state='running', started=? WHERE id=?", (now, job["id"]))
            con.execute("INSERT INTO ti_calls(ts, kind, status) VALUES(?,?,NULL)", (now,  job["kind"]))
            con.commit()
            self._set("working", f"{job['action']} {job['kind']}")
            self._do(con, job, key, call)
            con.commit()
            return 0.2
        finally:
            con.close()

    def _finish(self, con, job, state, detail):
        con.execute("UPDATE ti_jobs SET state=?, finished=?, detail=? WHERE id=?",
                    (state, util.now_ts(), util.safe_text(detail, 400), job["id"]))

    def _do(self, con, job, key, call):
        kind, value = job["kind"], job["value"]
        try:
            if job["action"] == "submit":
                call("POST", "/urls", key, form={"url": value})
                self._finish(con, job, "done", "submitted; VirusTotal is scanning it, noxy looks it up again in 2 min")
                enqueue(con, "url", value, job["session_id"], "manual", mode="full", force=True,
                        not_before=util.now_ts() + 120)
                control.log(con, "ui", "threat intel", f"submit url to VirusTotal {value}", 0, "submitted for scanning",
                            python=True)
            else:
                doc = call("GET", api_path(kind, value, job["mode"]), key)
                summary = parse(kind, doc)
                summary["looked_up_by"] = ("full URL" if job["mode"] == "full" else "hash") if kind == "url" else kind
                store_result(con, kind, value, "found", summary)
                self._finish(con, job, "done", "found")
            self.backoff = 60
        except VTError as e:
            if e.code == 404:
                store_result(con, kind, value, "not_found", {
                    "looked_up_by": ("full URL" if job["mode"] == "full" else "hash") if kind == "url" else kind})
                self._finish(con, job, "done", "not in VirusTotal")
            elif e.code == 429:
                con.execute("UPDATE ti_jobs SET state='queued', started=NULL WHERE id=?", (job["id"],))
                self.pause_until = util.now_ts() + self.backoff
                self._set("paused", f"VirusTotal said too many requests (quota, perhaps used elsewhere with this key); "
                                    f"retrying in {int(self.backoff)} s", self.pause_until)
                self.backoff = min(self.backoff * 2, 1800)
            elif e.code in (401, 403):
                con.execute("UPDATE ti_jobs SET state='queued', started=NULL WHERE id=?", (job["id"],))
                self.pause_until = util.now_ts() + 600
                self._set("paused", f"VirusTotal refused the API key ({e}); check it in settings", self.pause_until)
            elif e.code == 0:
                con.execute("UPDATE ti_jobs SET state='queued', started=NULL WHERE id=?", (job["id"],))
                self.pause_until = util.now_ts() + 60
                self._set("paused", f"VirusTotal not reachable ({e}); waiting for egress", self.pause_until)
            else:
                store_result(con, kind, value, "error", {"error": f"HTTP {e.code} {e}"})
                self._finish(con, job, "error", f"HTTP {e.code} {e}")
        except ValueError as e:
            store_result(con, kind, value, "error", {"error": util.safe_text(e, 200)})
            self._finish(con, job, "error", util.safe_text(e, 200))


WORKER = None


def start_worker():
    global WORKER
    with _lock:
        if WORKER is None:
            WORKER = Worker()
            threading.Thread(target=WORKER.run, daemon=True, name="noxy-ti").start()
    return WORKER


def poke():
    if WORKER is not None:
        WORKER.wake.set()


# ------------------------------------------------------------------ views
def status(con):
    cfg, now = settings(), util.now_ts()
    minute, day = usage(con, now)
    when, why = next_slot(con, cfg, now)
    jobs = [dict(r) for r in con.execute(
        "SELECT id, kind, value, action, mode, source, state, created, not_before, started, session_id FROM ti_jobs "
        "WHERE state IN ('queued','running') ORDER BY CASE state WHEN 'running' THEN 0 ELSE 1 END, "
        "CASE source WHEN 'manual' THEN 0 ELSE 1 END, id LIMIT 200")]
    gap = 60 / cfg["per_minute"]
    t = max(when, now)
    for j in jobs:
        if j["state"] == "queued":
            if j["not_before"] and j["not_before"] > t:
                t = j["not_before"]
            j["eta"] = t
            t += gap
    recent = [dict(r) for r in con.execute(
        "SELECT id, kind, value, action, source, state, finished, detail, session_id FROM ti_jobs "
        "WHERE state NOT IN ('queued','running') ORDER BY id DESC LIMIT 30")]
    w = WORKER.status if WORKER else {"state": "not running", "detail": "the worker runs inside noxy.py serve", "next": None}
    return {"key": key_hint(), "settings": {k: cfg[k] for k in ("enabled", "auto", "per_minute", "per_day", "url_lookup")},
            "used_minute": len(minute), "used_today": day, "next_call": when, "wait_reason": why, "worker": w,
            "queue": jobs, "recent": recent}


def case_intel(con, sid):
    """The indicators of a case with their results and job states, plus a map for the icons."""
    rows = []
    for r in con.execute("SELECT kind, value, source, added FROM ti_case WHERE session_id=? ORDER BY added", (sid,)):
        res = get_result(con, r["kind"], r["value"])
        job = con.execute("SELECT state, detail, action FROM ti_jobs WHERE kind=? AND value=? ORDER BY id DESC LIMIT 1",
                          (r["kind"], r["value"])).fetchone()
        rows.append({"kind": r["kind"], "value": r["value"], "source": r["source"], "added": r["added"],
                     "result": res, "job": dict(job) if job else None})
    cfg = settings()
    return {"rows": rows, "map": states(con, [(r["kind"], r["value"]) for r in rows]), "key": bool(get_key()),
            "enabled": cfg["enabled"], "url_lookup": cfg["url_lookup"],
            "lists": {"multi": sorted(MULTI_SUFFIX), "shared": list(SHARED_HOSTING),
                      "benign": sorted(BENIGN | {d.lower() for d in cfg["benign"]})}}


def states(con, pairs=None):
    """kind|value -> {state, verdict, detail} for icons: every known result and waiting job (bounded)."""
    out = {}
    for r in con.execute("SELECT kind, value, status, summary FROM ti_results ORDER BY fetched DESC LIMIT 5000"):
        res = json.loads(r["summary"] or "{}")
        res["status"] = r["status"]
        out[f"{r['kind']}|{r['value']}"] = {"state": "done", "verdict": verdict(res)}
    for r in con.execute("SELECT kind, value, state, detail FROM ti_jobs WHERE state IN ('queued','running','skipped') "
                         "ORDER BY id"):
        k = f"{r['kind']}|{r['value']}"
        if r["state"] == "skipped":
            out.setdefault(k, {"state": "skipped", "detail": r["detail"]})
        else:
            out[k] = dict(out.get(k, {}), state=r["state"])
    return out
