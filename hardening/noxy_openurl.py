#!/usr/bin/python3 -I
"""noxy.OpenURL: open a URL in this disposable's Firefox with a chosen user agent. Qubes qrexec service.

Install in the disposable's template (debian-13-noxy), once:

    sudo install -m 0755 -o root -g root noxy_openurl.py /etc/qubes-rpc/noxy.OpenURL

dom0 policy (/etc/qubes/policy.d/30-noxy.policy):

    noxy.OpenURL  *  noxy  @dispvm:noxy-sketchy  allow

Input on stdin, two lines: the URL, then the user agent (an empty line keeps Firefox's own). Called by noxy
(`noxy.py open URL --ua ID`, or the web UI), or by hand:

    printf '%s\\n%s\\n' "$URL" "$UA" | qrexec-client-vm @dispvm:noxy-sketchy noxy.OpenURL

Runs only in a disposable (qubesdb /qubes-vm-persistence is "none"; on Qubes 4.2 /qubes-vm-type says "AppVM" in a
disposable too, so it is not used): the URL is live and hostile, and it never opens in the qube that calls it. Firefox runs in
the foreground, so the disposable lives until you close the browser (and the downloads are sent), then Qubes destroys
it. Firefox gets its own
profile in /tmp (a copy of this disposable's default profile when there is one, so your noxy-sketchy settings stay),
plus a user.js with the user agent, the matching platform values, no first-run pages, and the settings that keep the
traffic readable for noxy (VISIBLE: no HTTP/3, no Encrypted Client Hello, no DNS over HTTPS, so every server name is in
clear DNS and in the TLS handshake noxy captures). Standard library only.

It answers on stdout, which qrexec passes back to the caller (stderr stays in the disposable's journal): one line,
"noxy.OpenURL: opening ..." just before Firefox starts, or "noxy.OpenURL: error: ..." and exit 1.

Downloads (since noxy 0.19.0): Firefox saves every download into one folder without asking and never opens one
(DOWNLOADS). When you close Firefox, the service sends each complete regular file back on the same stdout, then the
call ends and Qubes destroys the disposable. Per file: a line "noxy.OpenURL: download <size> <sha256> <name>" (name in
base64url) and exactly <size> bytes; a file over a cap gets "noxy.OpenURL: skipped <size> <name> <reason>" instead;
the last line is "noxy.OpenURL: done <count>". Caps: 100 MB per file, 500 MB and 50 files per disposable. noxy checks
everything again on its side and writes the files to the case folder. No dom0 policy change: the data travels on the
call noxy made.
"""
import base64
import configparser
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

URL_OK = re.compile(r"^https?://[^\s\x00-\x1f\x7f]{1,2000}$", re.I)
UA_OK = re.compile(r"^Mozilla/5\.0 \([A-Za-z0-9 ;:._,/+-]{1,200}\)[A-Za-z0-9 ;:._,/()+-]{0,300}$")
PROFILE_DIRS = (".config/mozilla/firefox", ".mozilla/firefox")
SKIP = shutil.ignore_patterns("lock", ".parentlock", "parent.lock", "cache2", "startupCache", "crashes",
                              "minidumps", "sessionstore-backups", "sessionstore.jsonlz4")
QUIET = {
    "browser.shell.checkDefaultBrowser": False,
    "browser.aboutwelcome.enabled": False,
    "browser.startup.homepage_override.mstone": "ignore",
    "startup.homepage_welcome_url": "",
    "startup.homepage_welcome_url.additional": "",
    "datareporting.policy.dataSubmissionEnabled": False,
    "toolkit.telemetry.reportingpolicy.firstRun": False,
    "browser.sessionstore.resume_from_crash": False,
}
# So noxy sees every server name (since noxy 0.17.1). HTTP/3 runs over QUIC, where noxy cannot read the name; Encrypted
# Client Hello puts the provider's name (cloudflare-ech.com) on the wire instead of the site's; DNS over HTTPS would hide
# the lookups themselves. 5 = DNS over HTTPS off by choice (Firefox's automatic rollout leaves that alone).
VISIBLE = {
    "network.http.http3.enable": False,
    "network.dns.echconfig.enabled": False,
    "network.dns.http3_echconfig.enabled": False,
    "network.trr.mode": 5,
}

MAX_FILE = 100 * 1024 * 1024
MAX_CALL = 500 * 1024 * 1024
MAX_FILES = 50


def download_prefs(folder):
    """Save every download into folder, without asking, and never open one (since noxy 0.19.0)."""
    return {
        "browser.download.dir": str(folder),
        "browser.download.folderList": 2,
        "browser.download.useDownloadDir": True,
        "browser.download.always_ask_before_handling_new_types": False,
        "browser.download.start_downloads_in_tmp_dir": False,
        "browser.download.forbid_open_with": True,
        "browser.download.manager.addToRecentDocs": False,
        "browser.download.open_pdf_attachments_inline": False,
    }


def fail(msg):
    line = f"noxy.OpenURL: error: {msg}"
    print(line, flush=True)                      # back to the caller
    print(line, file=sys.stderr, flush=True)     # and into this disposable's journal
    sys.exit(1)


def qdb(key):
    try:
        r = subprocess.run(["qubesdb-read", key], capture_output=True, text=True, timeout=5)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def is_disposable():
    """A disposable has no persistent storage: /qubes-vm-persistence is "none" (an AppVM like noxy keeps its home,
    "rw-only"). Only if that key is missing, the default disposable name dispNNNN decides."""
    persistence = qdb("/qubes-vm-persistence")
    if persistence:
        return persistence == "none"
    return bool(re.fullmatch(r"disp\d{1,6}", qdb("/name")))


def read_input(raw):
    lines = raw.decode("utf-8", "replace").split("\n")
    url = lines[0].strip() if lines else ""
    ua = lines[1].strip() if len(lines) > 1 else ""
    if not URL_OK.match(url):
        fail("only http and https URLs, printable, at most 2000 characters")
    if ua and not UA_OK.match(ua):
        fail("that user agent is not accepted (printable, Mozilla/5.0 (...) form, no quotes)")
    return url, ua


def user_prefs(ua, folder=None):
    prefs = dict(QUIET, **VISIBLE)
    if folder is not None:
        prefs.update(download_prefs(folder))
    if ua:
        prefs["general.useragent.override"] = ua
        m = re.search(r"\(([^)]*)\)", ua)
        inside = m.group(1) if m else ""
        if inside.startswith("Windows NT"):
            prefs["general.platform.override"] = "Win32"
            prefs["general.oscpu.override"] = inside.split("; rv:")[0]
            prefs["general.appversion.override"] = "5.0 (Windows)"
        elif inside.startswith("Macintosh"):
            prefs["general.platform.override"] = "MacIntel"
            prefs["general.oscpu.override"] = inside.split("; rv:")[0].replace("Macintosh; ", "")
            prefs["general.appversion.override"] = "5.0 (Macintosh)"
    # json.dumps gives a valid JavaScript string or literal for every value
    return "".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items())


def default_profile(home):
    for base in PROFILE_DIRS:
        root = home / base
        ini = root / "profiles.ini"
        if not ini.is_file():
            continue
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read(ini)
        except configparser.Error:
            continue
        pick = None
        for sec in cp.sections():
            if sec.startswith("Install") and cp.has_option(sec, "Default"):
                pick = (cp.get(sec, "Default"), True)
                break
        if not pick:
            for sec in cp.sections():
                if sec.startswith("Profile") and cp.get(sec, "Default", fallback="0") == "1":
                    pick = (cp.get(sec, "Path", fallback=""), cp.get(sec, "IsRelative", fallback="1") == "1")
                    break
        if pick and pick[0]:
            p = root / pick[0] if pick[1] else Path(pick[0])
            if p.is_dir() and not p.is_symlink():
                return p
    return None


def main():
    if not is_disposable():
        fail("runs only in a disposable (this qube is not one); live URLs never open here")
    url, ua = read_input(sys.stdin.buffer.read(8192))
    browser = shutil.which("firefox-esr") or shutil.which("firefox")
    if not browser:
        fail("no Firefox in this disposable")
    home = Path.home()
    work = Path(tempfile.mkdtemp(prefix="noxy-ff-"))
    profile = work / "profile"
    src = default_profile(home)
    try:
        if src:
            shutil.copytree(src, profile, symlinks=True, ignore=SKIP)
        else:
            profile.mkdir(mode=0o700)
    except OSError:
        shutil.rmtree(profile, ignore_errors=True)
        profile.mkdir(mode=0o700)
    folder = work / "downloads"
    folder.mkdir(mode=0o700)
    with open(profile / "user.js", "a", encoding="utf-8") as f:
        f.write("\n// written by noxy.OpenURL\n" + user_prefs(ua, folder))
    print(f"noxy.OpenURL: opening with {'user agent ' + ua if ua else 'Firefox own user agent'}", flush=True)
    env = dict(os.environ)
    env.setdefault("DISPLAY", ":0")
    try:
        subprocess.run([browser, "--no-remote", "--new-instance", "--profile", str(profile), url], env=env,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        print(f"noxy.OpenURL: Firefox did not start: {e}", file=sys.stderr, flush=True)
    try:
        send_downloads(folder, sys.stdout.buffer)
    except (BrokenPipeError, OSError):
        pass                                     # noxy is gone (restarted): the files go with the disposable


def _b64(name):
    return base64.urlsafe_b64encode(name.encode("utf-8", "replace")[:500]).decode()


def send_downloads(folder, out):
    """Send every complete regular file in folder (not links, not Firefox's .part files), oldest first."""
    items = []
    for entry in os.scandir(folder):
        if entry.name.endswith(".part") or not entry.is_file(follow_symlinks=False):
            continue
        try:
            items.append((entry.stat(follow_symlinks=False).st_mtime, entry.name))
        except OSError:
            continue
    sent = total = 0
    for _, name in sorted(items):
        try:
            fd = os.open(os.path.join(folder, name), os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            continue
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                continue
            size = st.st_size
            why = ("too-large" if size > MAX_FILE else "over-total" if total + size > MAX_CALL
                   else "too-many" if sent >= MAX_FILES else None)
            if why:
                out.write(f"noxy.OpenURL: skipped {size} {_b64(name)} {why}\n".encode())
                continue
            h = hashlib.sha256()
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
            f.seek(0)
            out.write(f"noxy.OpenURL: download {size} {h.hexdigest()} {_b64(name)}\n".encode())
            left = size
            while left > 0:
                chunk = f.read(min(1024 * 1024, left))
                if not chunk:
                    out.write(b"\0" * left)             # the file shrank: keep the frame whole, noxy sees the mismatch
                    break
                out.write(chunk)
                left -= len(chunk)
            sent += 1
            total += size
    out.write(f"noxy.OpenURL: done {sent}\n".encode())
    out.flush()

if __name__ == "__main__":
    main()
