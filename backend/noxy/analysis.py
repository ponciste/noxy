"""Turns parsed evidence into answers: severity, explainable noise rules, process tree, verdict, beacons, IOCs."""
import functools
import ipaddress
import json
import os
import pwd
import re
import shutil
import sqlite3
import statistics
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlsplit

from . import audit, qubes, sysmon, util

INTERPRETERS = {"node", "nodejs", "python3", "perl", "ruby", "php", "java", "deno", "bun", "pwsh", "osascript"}
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish"}
NETTOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "ftp", "tftp", "telnet", "busybox"}
BROWSERS = {"firefox", "firefox-bin", "chrome", "chromium", "chromium-browse", "brave", "Web Content", "Socket Process"}
NEVER_NOISE = INTERPRETERS | SHELLS | NETTOOLS
DESKTOP_PREFIXES = ("gsd-", "gnome-", "tracker", "localsearch", "xdg-", "dbus-", "at-spi", "ibus-", "pipewire",
                    "wireplumber", "pulseaudio", "evolution-", "goa-", "gvfs", "update-notifier", "systemd",
                    "snap", "packagekit", "unattended-upgr", "apt-", "dpkg", "run-parts", "ubuntu-advantage",
                    "fwupd", "colord", "cupsd", "polkit", "nautilus", "Xwayland", "gjs", "ldconfig", "lsb_release",
                    "vmtoolsd", "vmware-", "motd", "gio-launch-desktop")
BENIGN_DOMAINS = ("ubuntu.com", "canonical.com", "snapcraft.io", "launchpad.net", "mozilla.org", "mozilla.net",
                  "mozilla.com", "firefox.com", "mozaws.net", "remnux.org", "quad9.net", "debian.org", "pypi.org",
                  "pythonhosted.org", "npmjs.org", "github.com", "githubusercontent.com", "ipify.org", "arpa",
                  # 0.17.0, seen in every long case: Qubes and VS Code package repositories, Debian's CDN, Firefox's
                  # privacy relay and Safe Browsing, Widevine updates, and uBlock Origin's filter lists. Exact
                  # names only: shared hosting (fastly, github.io, pages.dev, jsdelivr) stays visible.
                  "qubes-os.org", "packages.microsoft.com", "debian.map.fastly.net", "mozilla-ohttp.fastly-edge.com",
                  "mozgcp.net", "safebrowsing.googleapis.com", "update.googleapis.com", "edgedl.me.gvt1.com",
                  "ublockorigin.github.io", "ublockorigin.pages.dev", "malware-filter.gitlab.io", "pgl.yoyo.org",
                  "publicsuffix.org", "curbengh.github.io",
                  # 0.17.1, from a phishing detonation: Firefox's connectivity check (example.org) and DNS-over-HTTPS
                  # probe, the OpenH264 and Widevine downloads, Google's fonts and static files, and noxy's own
                  # VirusTotal lookups. Kit hosts on Google (sites.google.com, storage.googleapis.com) stay visible.
                  "example.org", "cloudflare-dns.com", "openh264.org", "dl.google.com", "fonts.googleapis.com",
                  "fonts.gstatic.com", "gstatic.com", "virustotal.com")
SEV_ORDER = {"high": 0, "medium": 1, "info": 2}

NOISE_RULES = [
    ("noxy", "started by noxy itself"),
    ("vscode-internal", "VS Code's own helper processes (tasks and terminals it starts are never hidden)"),
    ("ts-typings", "VS Code TypeScript type acquisition: npm with --ignore-scripts in ~/.cache/typescript"),
    ("desktop", "desktop, update and VMware Tools services, and Python scripts installed with the OS in /usr"),
    ("qubes", "Qubes plumbing: network hotplug, udev and qubes-firewall, the GUI agent, and the qrexec services dom0 calls (app icons and menus, monitor layout, session start)"),
    ("system", "system services started by systemd at boot or on a timer (log rotation, Xen and kernel modules, disk checks, getty), from system folders only"),
    ("packages", "software installs and upgrades: everything apt and dpkg run (unpacking, post-install scripts, triggers, menu and icon refresh)"),
    ("containers", "the container runtime podman starts for REMnux (crun, conmon, pasta); the shell and tools inside stay visible"),
    ("sysmon", "Sysmon, the lab's file monitor, rewriting its own service file and offsets when it starts"),
    ("probe", "address probes and lookups: connects to port 0 (no traffic sent), NAT64 checks, queries to the DNS resolver"),
]

# Qubes plumbing. Scripts are matched on their command line; the helpers they start are matched through the process
# chain, including subshells whose fork never shows in the audit log (see _Chain.infer).
# Matched on the process and its ancestors: what descends from these is plumbing too. Only scripts that never start
# anything of yours: everything you run in a qube also descends from qrexec (dom0 starts your terminal through it),
# so qrexec itself and /usr/lib/qubes are matched on the process alone (QUBES_SELF).
QUBES_SCRIPT = re.compile(r"/etc/xen/scripts/|^(/usr)?(/bin/)?(ba|da)?sh\s+(-\S+\s+)*/usr/lib/udev/|^/usr/lib/udev/|"
                          r"/usr/bin/qubes-firewall\b|/usr/lib/qubes/(init/|qubes-setup-dnat)|"
                          r"/etc/qubes-rpc/(qubes\.(GetImageRGBA|WaitForSession|SetMonitorLayout|GetAppmenus|SyncAppMenus|"
                          r"Notifications|SetDateTime|GetDate|SuspendPre|SuspendPost|SuspendPreAll|SuspendPostAll|PostInstall|"
                          r"ResizeDisk|GuiVMSession))\b")
QUBES_SELF = re.compile(r"^/usr/bin/qrexec-fork-server$|^/usr/lib/qubes/qrexec-agent$|^(/usr)?/bin/(ba|da)?sh\s+(-\S+\s+)*/usr/lib/qubes/|"
                        r"^/usr/lib/qubes/|^/usr/bin/qubes-gui\b|^/usr/bin/qubes-gui-runuser\b|^/usr/bin/qubesdb-")
# The qrexec services dom0 calls on its own: the wrapper's check and log line, and the icon conversion of
# qubes.GetImageRGBA (mktemp, rsvg-convert, gm, rm on /tmp/qimg-*). Matched on the command line, so they are
# recognised even when the fork that started them never shows in the audit log.
QUBES_RPC_CMD = re.compile(r"^systemctl is-active --quiet qubes-qrexec-agent$|"
                           r"^logger -t qubes\.(GetImageRGBA|WaitForSession|SetMonitorLayout|GetAppmenus|SyncAppMenus|"
                           r"Notifications|SetDateTime|GetDate|SuspendPre|SuspendPost|PostInstall|ResizeDisk)\+|"
                           r"^mktemp /tmp/qimg-X+\.png$|^rsvg-convert .* -o /tmp/qimg-\w+\.png /usr/share/(icons|pixmaps)/|"
                           r"^gm (identify|convert) .*(/usr/share/(icons|pixmaps)/|/tmp/qimg-\w+\.png)|^rm -f /tmp/qimg-\w+\.png$|"
                           r"^xrandr -q$|^grep -q QB\d+x\d+$|"
                           # the GUI agent starting the X session at boot
                           r"^/usr/bin/xinit /etc/X11/Xsession qubes-session|^/usr/lib/xorg/Xorg :0 .*xorg-qubes\.conf|"
                           r"xkbcomp -w 1 -R/usr/share/X11/xkb|^xrdb -merge /etc/X11/|^/usr/bin/cpp -P -DHOST=|"
                           r"^(chmod|chown) \S+ /var/run/xf86-qubes-socket$|^sed -e s/%MEM%/|^loginctl attach seat0 ")
# What qvm-open-in-dvm runs on the way (its URL check and the qrexec call): the script's own row stays visible.
QVM_OPEN = re.compile(r"/usr/bin/qvm-open-in-(dvm|vm)\b")
# Started by systemd and running from system folders: boot and timer units. Nothing that names a user-writable
# place, a URL or an address, and never a high finding.
SYSTEM_DIRS = ("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/usr/share/", "/bin/", "/sbin/", "/lib/", "/etc/")
USER_PLACES = re.compile(r"/home/|/tmp/|/var/tmp/|/dev/shm/|/run/user/|~|https?://|ftp://|\b\d{1,3}(\.\d{1,3}){3}:\d+")
SERVICE_STARTERS = {"systemd-executor", "systemd", "init"}
PACKAGE_TOOLS = {"apt", "apt-get", "aptitude", "dpkg", "dpkg-deb", "unattended-upgr", "unattended-upgrade", "packagekitd",
                 "apt-install"}
QUBES_ONLY_TOOLS = {"qubesdb-read", "qubesdb-cmd", "qubesdb-multiread", "xenstore-read", "xenstore-write",
                    "xenstore-exists", "xenstore-list", "ifquery", "ifup", "ifdown"}
SCRIPT_HELPERS = QUBES_ONLY_TOOLS | {"grep", "cut", "sed", "expr", "dirname", "basename", "readlink", "logger", "which",
                                     "cat", "tr", "head", "awk", "mawk"}
INTERACTIVE_FLAGS = {"-i", "-l", "--login", "--norc", "--noprofile", "--posix"}
PROBE_IPS = {"192.0.0.170", "192.0.0.171"}             # NAT64 discovery (ipv4only.arpa)
CONTAINER_RUNTIME = {"conmon", "crun", "runc", "catatonit"}
REMNUX_TOOL = re.compile(r"(^|\s)/opt/|^/usr/lib/jvm/|(^|\s)/usr/local/bin/[^/\s]+\.py\b")
TYPED_NET_TOOLS = NETTOOLS | {"dig", "whois", "ping", "host", "nslookup", "traceroute", "git", "openssl"}
STANDARD_PORTS = (43, 53, 80, 123, 443, 853)


SUBUID = Path("/etc/subuid")
UNSET_AUID = {"", "4294967295", "-1", "unset"}
_users = {}


def _subuid_ranges():
    """[(owner, start, count)] from /etc/subuid: rootless podman maps container users into these ranges."""
    out = []
    try:
        for line in SUBUID.read_text().splitlines():
            parts = line.strip().split(":")
            if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                out.append((parts[0], int(parts[1]), int(parts[2])))
    except OSError:
        pass
    return out


def user_name(uid):
    """Account name for a numeric uid; container users as 'container uid N'. Cached per process."""
    try:
        u = int(uid)
    except (TypeError, ValueError):
        return util.safe_text(uid or "", 32)
    if u in _users:
        return _users[u]
    try:
        name = pwd.getpwuid(u).pw_name
    except KeyError:
        name = f"uid {u}"
        for _owner, start, count in _subuid_ranges():
            if start <= u < start + count:
                name = f"container uid {u - start + 1}"
                break
    _users[u] = name
    return name


def who(e):
    """Who ran it: the account, plus the login account when they differ (sudo shows as 'root (by user)')."""
    name = user_name(e.get("uid"))
    auid = str(e.get("auid") or "")
    if auid not in UNSET_AUID and auid != str(e.get("uid")):
        login = user_name(auid)
        if login and login != name and not name.startswith("container uid"):
            return f"{name} (by {login})"
    return name


class _Chain:
    """Process ancestry for one session: who started what, with the parent's command line when the parent began
    before the session (read from /proc at ingest)."""

    def __init__(self, execs, parents):
        self.parents = parents
        self.by_pid = {}
        for e in execs:
            if e.get("pid"):
                self.by_pid.setdefault(e["pid"], []).append(e)
        self.pids = sorted(self.by_pid)

    def last(self, pid, ts):
        """The process that had this pid at ts: its latest execution before ts. Never a later one: a pid reused
        afterwards (hours later, or after a reboot) is someone else."""
        before = [e for e in (self.by_pid.get(pid) or []) if (e.get("ts") or 0) <= ts + 1]
        return before[-1] if before else None

    def infer(self, ev):
        """A parent that never exec'd (a subshell fork): the nearest earlier process that started just before."""
        ppid, ts = ev.get("ppid") or 0, ev.get("ts") or 0
        best = None
        for pid in self.pids:
            if pid >= ppid:
                break
            first = self.by_pid[pid][0]
            if ppid - pid <= 64 and ts - 15 <= (first.get("ts") or 0) <= ts + 1:
                best = pid
        return self.last(best, ts) if best else None

    def ancestors(self, ev, infer=False, limit=32):
        cur, seen = ev, set()
        while cur and len(seen) < limit:
            yield cur
            seen.add(cur.get("pid"))
            ppid = cur.get("ppid")
            nxt = self.last(ppid, cur.get("ts") or 0) if ppid in self.by_pid else (self.infer(cur) if infer else None)
            if not nxt or nxt.get("pid") in seen:
                return
            cur = nxt

    def typed(self, ev):
        """Started straight from an interactive shell with a terminal: a command you typed."""
        tty = (ev.get("tty") or "").strip('"')
        if not tty or tty == "(none)":
            return False
        ppid = ev.get("ppid")
        parent = self.last(ppid, ev.get("ts") or 0) if ppid in self.by_pid else None
        cmd = (parent.get("cmdline") if parent else ev.get("pcmd")) or ""
        parts = cmd.split()
        if not parts or os.path.basename(parts[0]).lstrip("-") not in SHELLS:
            return False
        return all(p in INTERACTIVE_FLAGS for p in parts[1:])

    def packages(self, ev):
        """Run by apt or dpkg (unpacking, maintainer scripts, triggers): the install you started."""
        return any(norm(_name(a)) in PACKAGE_TOOLS for a in self.ancestors(ev))      # logged parents only: no guessing

    def system(self, ev):
        """Started by systemd (a boot or timer unit), without a terminal, everything on the way from system folders."""
        if (ev.get("tty") or "(none)").strip('"') != "(none)":
            return False
        chain = list(self.ancestors(ev))                   # logged parents only: no guessing
        names = {base(a.get("exe")) for a in chain}
        if names & {"qrexec-fork-server", "qrexec-agent"}:  # dom0 starts your apps through qrexec
            return False
        for a in chain:
            exe, cmd = a.get("exe") or "", a.get("cmdline") or ""
            if (a.get("tty") or "(none)").strip('"') != "(none)" or norm(_name(a)) in NETTOOLS:
                return False
            if exe and not exe.startswith(SYSTEM_DIRS):
                return False
            if USER_PLACES.search(cmd) and not QUBES_RPC_CMD.search(cmd):
                return False
        top = chain[-1]
        return base(top.get("exe")) in SERVICE_STARTERS or top.get("ppid") in (1, "1")

    def in_container(self, ev):
        try:
            if int(ev.get("uid") or 0) >= 100000:          # rootless podman maps container users to subordinate ids
                return True
        except ValueError:
            pass
        return any(base(a.get("exe")) in CONTAINER_RUNTIME for a in self.ancestors(ev, infer=True))

    def qubes(self, ev):
        name = base(ev.get("exe")) or ev.get("comm") or ""
        no_tty = (ev.get("tty") or "(none)").strip('"') == "(none)"
        infer = no_tty and name in SCRIPT_HELPERS
        for a in self.ancestors(ev, infer=infer):
            if any(QUBES_SCRIPT.search(x.get("cmdline") or "") for x in self.by_pid.get(a.get("pid"), [a])):
                return True
        return no_tty and name in QUBES_ONLY_TOOLS


@functools.lru_cache(maxsize=8192)
def base(exe):
    return os.path.basename(exe or "")


def _name(ev):
    b = base(ev.get("exe"))
    return b or (ev.get("comm") or "")


@functools.lru_cache(maxsize=8192)
def norm(name):
    """'python3.12' -> 'python3', 'python3' -> 'python3'; keeps tool names comparable across versions."""
    m = re.fullmatch(r"(python|perl|ruby|php|node)[\d.]*", name or "")
    return {"python": "python3", "node": "node"}.get(m.group(1), m.group(1)) if m else name


# ------------------------------------------------------------------ classification

def _is_self(pid, ts, self_pids):
    return any(a - 1 <= ts <= b + 90 for a, b in self_pids.get(pid, ()))


def noise_rule(ev, self_pids, parents, chain=None):
    """Returns a noise rule id or None.

    self_pids: pid -> [(started, last_seen)] of noxy server processes (time-bounded, so a reused pid is not hidden).
    parents: pid -> ppid from the session's executions. chain: the session's _Chain, for the Qubes rule.
    """
    ts = ev.get("ts") or 0
    if chain is not None:                              # time-aware: a pid reused later (or after a reboot) is another process
        if any(_is_self(a.get("pid"), ts, self_pids) for a in chain.ancestors(ev)):
            return "noxy"
    else:
        pid = ev.get("pid")
        seen = set()
        while pid and pid not in seen and len(seen) < 64:
            if _is_self(pid, ts, self_pids):
                return "noxy"
            seen.add(pid)
            pid = parents.get(pid)
    if ev.get("ppid") and _is_self(ev["ppid"], ts, self_pids):
        return "noxy"
    name, exe, cmd = norm(_name(ev)), ev.get("exe") or "", ev.get("cmdline") or ""
    if ev.get("key") == "net" and ev.get("dest") in (f"127.0.0.1:{util.DEFAULT_PORT}", f"[::1]:{util.DEFAULT_PORT}"):
        return "noxy"                                  # the browser talking to noxy's own UI
    if "/noxy/noxy.py" in cmd or "/noxy/backend/" in cmd:
        return "noxy"
    if exe.startswith("/usr/share/code/") or exe.startswith("/snap/code/"):
        return "vscode-internal"
    if "/.cache/typescript/" in (ev.get("cwd") or "") and "--ignore-scripts" in cmd:
        return "ts-typings"
    if name == "python3" and re.match(r"^\S*python[\d.]*\s+(-\S+\s+)*/usr/(s?bin|lib|libexec|share)/", cmd):
        return "desktop"
    if name not in NEVER_NOISE and (name.startswith(DESKTOP_PREFIXES) or exe.startswith(("/usr/lib/apt/",
                                    "/usr/lib/update-notifier/", "/usr/libexec/", "/usr/lib/systemd/"))):
        return "desktop"
    if ev.get("key") == "net":
        ip, port = audit.split_dest(ev.get("dest"))
        if port == 0 or ip in PROBE_IPS or (port == 53 and ip and not util.is_public_ip(ip)):
            return "probe"
    if ev.get("key") in audit.WATCH_KEYS and chain is not None and chain.packages(ev):
        return "packages"
    paths = ev.get("paths") or []
    if isinstance(paths, str):                         # watch events reach here before their paths are decoded
        try:
            paths = json.loads(paths)
        except ValueError:
            paths = [paths]
    if ev.get("key") in audit.WATCH_KEYS and name.startswith("sysmon") and paths and all(
            re.search(r"/etc/systemd/system/sysmon\.service$|^/opt/sysinternalsEBPF/", p) for p in paths):
        return "sysmon"
    if ev.get("key") != "exec" or chain is None:
        return None
    if QUBES_RPC_CMD.search(cmd) or QUBES_SELF.search(cmd):
        return "qubes"
    if name in CONTAINER_RUNTIME | {"pasta", "pasta.avx2", "slirp4netns", "netavark", "aardvark-dns"} and any(
            base(a.get("exe")) == "podman" for a in chain.ancestors(ev)):
        return "containers"
    if not QVM_OPEN.search(cmd) and name in SCRIPT_HELPERS | {"qrexec-client-vm", "printf"} and any(
            QVM_OPEN.search(a.get("cmdline") or "") for a in list(chain.ancestors(ev))[1:]):
        return "qubes"
    if name not in INTERPRETERS and (name not in SHELLS or QUBES_SCRIPT.search(cmd)) and chain.qubes(ev):
        return "qubes"
    if classify_exec(ev)[0] == "high":                 # the broad rules below never hide a high finding
        return None
    if chain.packages(ev):
        return "packages"
    if chain.system(ev):
        return "system"
    return None


def adjust_exec(sev, why, typed, boxed, ev):
    """Context for a classified execution. High findings never change: a download piped into a shell is a finding
    even when you typed it."""
    if sev == "high":
        return sev, why
    name = norm(_name(ev))
    if boxed and REMNUX_TOOL.search((ev.get("exe") or "") + " " + (ev.get("cmdline") or "")):
        return "info", "REMnux tool in the container"
    if typed and (name in TYPED_NET_TOOLS or sev == "info"):
        return "info", "you ran this in a terminal" + (f": {why}" if why else "")
    if typed:
        return sev, (f"{why}, " if why else "") + "typed in a terminal"
    if boxed:
        return sev, why or "in the REMnux container"
    return sev, why


def classify_exec(ev):
    """Returns (severity, reason)."""
    cmd = ev.get("cmdline") or ""
    low = cmd.lower()
    name = norm(_name(ev))
    cwd = ev.get("cwd") or ""
    if re.search(r"(curl|wget)\b[^|]{0,400}\|\s*(sudo\s+)?(ba|da|z)?sh\b|(curl|wget)\b[^|]{0,400}\|\s*cmd\b", low) or \
            re.search(r"\bsh\s+-c\b.*(curl|wget)\b.*\|\s*(ba)?sh", low):
        return "high", "download piped straight into a shell"
    if re.search(r"/dev/(tcp|udp)/|\bnc(at)?\b.*\s-e\s|socat\b.*exec:|\bbash\s+-i\b", low):
        return "high", "reverse-shell pattern"
    if name in ("npm", "npx", "yarn", "pnpm", "bun") or re.search(r"\b(npm|npx|yarn|pnpm)(-cli\.js)?\b", low):
        if re.search(r"\b(install|i|ci|add|rebuild|exec|x)\b", low) and "--ignore-scripts" not in low \
                and "/.cache/typescript" not in cwd:
            return "high", f"package install that runs lifecycle scripts (in {cwd or '?'})"
        if re.search(r"\brun\b|\bstart\b|\btest\b", low):
            return "high", "npm script executed"
    if name in INTERPRETERS and re.search(r"\s-(e|c|-eval|-print)\s", f" {cmd} "):
        return "high", "inline code run by an interpreter"
    if re.search(r"\b(nohup|setsid|disown)\b", low) and re.search(r"\b(node|python3?|perl|sh|bash)\b", low):
        return "high", "detached background process"
    if re.search(r"start\s+/b\s+node|\bnode\s+server\b", low):
        return "high", "lure server started (node server)"
    if name == "crontab" and not re.search(r"\s-l\b", cmd):
        return "high", "crontab changed"
    if name == "systemctl" and re.search(r"--user\b.*\benable\b", low):
        return "high", "user service enabled"
    if name in ("node", "nodejs"):
        return "medium", "node executed"
    if name in NETTOOLS:
        return "medium", f"network tool {name}"
    if name == "base64" and re.search(r"\s-(d|-decode)\b", cmd):
        return "medium", "base64 decoding"
    if name == "chmod" and re.search(r"\+x|7[0-7][0-7]", cmd) and re.search(r"/(tmp|var/tmp|dev/shm)/", cmd):
        return "medium", "file made executable in a temp folder"
    if name in INTERPRETERS:
        return "medium", f"{name} executed"
    if name in ("git",) and re.search(r"\b(clone|fetch|pull|submodule)\b", low):
        return "info", "git network operation"
    return "info", ""


def classify_conn(ev):
    ip, port = audit.split_dest(ev.get("dest"))
    name = norm(_name(ev))
    if not ip:
        return "info", ""
    if ip.startswith("127.") or ip in ("::1", "0.0.0.0"):
        return "info", "loopback"
    if util.is_public_ip(ip):
        if name in INTERPRETERS | SHELLS | NETTOOLS:
            return "high", f"{name} connected to a public address"
        if name in BROWSERS or (ev.get("comm") or "") in BROWSERS:
            return "info", "browser"
        return "info", "public address"
    return "medium", "connection attempt to a private address"


def classify_watch(ev):
    name = _name(ev)
    if ev.get("key") == "persist" and any(re.search(r"(^|/)\.ssh(/|$)", p) for p in ev.get("paths") or []):   # also a relative ".ssh"
        return "high", f"SSH folder accessed by {name or '?'} (keys or known_hosts)"
    if ev.get("key") == "persist":
        return "high", f"persistence location written by {name or '?'}"
    if name in ("code", "electron") or (ev.get("exe") or "").startswith("/usr/share/code/"):
        return "info", "VS Code settings changed by VS Code"
    return "medium", f"VS Code settings changed by {name or '?'}"


# ------------------------------------------------------------------ session analysis

def load_self_pids(con, start, end):
    out = {}
    for r in con.execute("SELECT pid, started, last_seen FROM self_pids WHERE started <= ? AND last_seen >= ?",
                         (end or util.now_ts(), start - 120)):
        out.setdefault(r["pid"], []).append((r["started"], r["last_seen"]))
    return out


# ------------------------------------------------------------------ cache
# One case page asks for the same analysis several times (overview, indicators, the section), and a closed case never
# changes. Results are kept per case and per state of its evidence: any new row, a refresh, the end of the case or a
# new self-pid record makes a new key. An open case's key also moves every 15 s (its charts end "now").
# Callers may add keys to a cached result (the /files copy column, the /net tree); they never remove or rewrite.
_MEMO = {}
_MEMO_MAX = 8                                     # 4 analyses per case: the two most recent cases (a 10-hour case is ~300 MB)
_MEMO_LOCK = threading.Lock()                     # the server answers requests in threads


def _state(con, sid):
    s = con.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    if not s:
        return None
    one = lambda q: tuple(con.execute(q, (sid,)).fetchone())
    key = (str(util.DATA), qubes.is_qubes(), tuple(s),
           one("SELECT MAX(last_run), COUNT(*) FROM ingest WHERE session_id=?"),
           one("SELECT MAX(id), COUNT(*) FROM events WHERE session_id=?"),
           one("SELECT MAX(id), COUNT(*) FROM net WHERE session_id=?"),
           one("SELECT MAX(rowid), COUNT(*) FROM files WHERE session_id=?"),
           one("SELECT MAX(rowid), COUNT(*) FROM audit_marks WHERE session_id=?"))
    if s["ended"] is None:
        sp = con.execute("SELECT MAX(last_seen), COUNT(*) FROM self_pids").fetchone()
        key += (tuple(sp), int(util.now_ts() // 15))
    return key


def _memo(fn):
    @functools.wraps(fn)
    def wrapper(con, sid, *a, **kw):
        if a or kw:
            return fn(con, sid, *a, **kw)
        st = _state(con, sid)
        if st is None:
            return fn(con, sid)
        k = (fn.__name__, sid, st)
        with _MEMO_LOCK:
            if k in _MEMO:
                _MEMO[k] = _MEMO.pop(k)             # most recently used last
                return _MEMO[k]
        r = fn(con, sid)
        with _MEMO_LOCK:
            for old in [x for x in _MEMO if x[:2] == k[:2]]:
                del _MEMO[old]                      # an older state of the same case: never needed again
            _MEMO[k] = r
            while len(_MEMO) > _MEMO_MAX:
                del _MEMO[next(iter(_MEMO))]
        return r
    wrapper.uncached = fn
    return wrapper


def forget():
    """Drop every cached result (tests, config changes)."""
    with _MEMO_LOCK:
        _MEMO.clear()


@_memo
def execution(con, sid):
    s = con.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    if not s:
        return None
    start, end = s["started"], s["ended"]
    evs = [dict(r) for r in con.execute("SELECT * FROM events WHERE session_id=? ORDER BY ts, serial", (sid,))]
    self_pids = load_self_pids(con, start, end)
    execs = [e for e in evs if e["key"] == "exec"]
    parents = {}
    for e in execs:
        if e["pid"] and e["ppid"]:
            parents.setdefault(e["pid"], e["ppid"])
    findings = []
    procs = []
    chain = _Chain(execs, parents)
    typed_net = set()
    for e in execs:
        e["paths"] = json.loads(e["paths"] or "[]")
        rule = noise_rule(e, self_pids, parents, chain)
        sev, why = classify_exec(e)
        typed, boxed = chain.typed(e), chain.in_container(e)
        if typed and norm(_name(e)) in TYPED_NET_TOOLS:
            typed_net.add(e["pid"])
        if not rule:
            sev, why = adjust_exec(sev, why, typed, boxed, e)
        e["context"] = "terminal" if typed else "container" if boxed else ""
        procs.append(_proc_view(e, sev, why, rule, start))
        if not rule and sev != "info":
            findings.append({"sev": sev, "ts": e["ts"], "what": why, "evidence": e["cmdline"][:300],
                             "pid": e["pid"], "kind": "exec"})
    conns = []
    for e in (x for x in evs if x["key"] == "net"):
        rule = noise_rule(e, self_pids, parents, chain)
        sev, why = classify_conn(e)
        if e["pid"] in typed_net and not rule:
            sev, why = "info", "from a command you ran" + (f" ({why})" if why else "")
        ip, port = audit.split_dest(e["dest"])
        conns.append({"ts": e["ts"], "iso": util.iso(e["ts"]), "rel": e["ts"] - start, "pid": e["pid"],
                      "name": _name(e), "user": who(e), "dest": e["dest"], "ip": ip, "port": port, "public": util.is_public_ip(ip or ""),
                      "success": e["success"], "exit": e["exit"], "sev": sev, "why": why, "noise": rule})
        if not rule and sev != "info":
            findings.append({"sev": sev, "ts": e["ts"], "what": why, "evidence": f"{_name(e)} -> {e['dest']}",
                             "pid": e["pid"], "kind": "net"})
    watches = []
    for e in (x for x in evs if x["key"] in audit.WATCH_KEYS):
        rule = noise_rule(e, self_pids, parents, chain)
        sev, why = classify_watch(e)
        paths = json.loads(e["paths"] or "[]")
        watches.append({"ts": e["ts"], "iso": util.iso(e["ts"]), "rel": e["ts"] - start, "pid": e["pid"],
                        "name": _name(e), "key": e["key"], "paths": paths, "sev": sev, "why": why, "noise": rule})
        if not rule and sev != "info":
            findings.append({"sev": sev, "ts": e["ts"], "what": why, "evidence": ", ".join(paths)[:300],
                             "pid": e["pid"], "kind": "watch"})
    artefacts = _ingest_info(con, sid, "artefacts") or {}
    for f in artefacts.get("findings", []):
        findings.append(f)
    fc = file_creations(con, sid)                     # cached: the case page asks for it again
    findings.extend(fc["findings"])
    coverage = _coverage(con, sid, s)
    findings = group_findings(findings)
    verdict = _verdict(findings, coverage, len(evs))
    return {"session": dict(s), "verdict": verdict, "coverage": coverage, "findings": findings,
            "processes": _tree(procs), "connections": _dedupe_conns(conns), "watches": watches,
            "artefacts": artefacts, "noise_rules": [{"id": i, "label": l} for i, l in NOISE_RULES],
            "counts": {"exec": len(execs), "net": len(conns), "watch": len(watches), "events": len(evs),
                       "suppressed": sum(1 for p in procs if p["noise"]), "files": fc["total"]},
            "histogram": _histogram([e["ts"] for e in execs], start, end or util.now_ts())}


def group_findings(findings):
    """One finding per (severity, what, evidence): first time, count. Sorted by severity, then time."""
    agg = {}
    for f in findings:
        k = (f["sev"], f["what"], f["evidence"], f.get("origin"))
        a = agg.get(k)
        if a:
            a["count"] += 1
            if f.get("ts") and (not a.get("ts") or f["ts"] < a["ts"]):
                a["ts"] = f["ts"]
        else:
            agg[k] = dict(f, count=1)
    out = sorted(agg.values(), key=lambda f: (SEV_ORDER[f["sev"]], f.get("ts") or 0))
    for f in out:
        f["iso"] = util.iso(f["ts"]) if f.get("ts") else None
    return out


def _proc_view(e, sev, why, rule, start):
    return {"ts": e["ts"], "iso": util.iso(e["ts"]), "rel": e["ts"] - start, "pid": e["pid"], "ppid": e["ppid"],
            "uid": e["uid"], "user": who(e), "exe": e["exe"], "name": _name(e), "cmdline": e["cmdline"], "cwd": e["cwd"],
            "success": e["success"], "sev": sev, "why": why, "noise": rule, "tty": e.get("tty") or "",
            "context": e.get("context", "")}


def _tree(procs):
    """Orders executions as a forest. A re-exec of the same pid hangs under its previous image; otherwise a
    process hangs under the latest earlier execution of its ppid (a re-exec keeps its ppid, so the same pid with another
    ppid is a reused pid, not a re-exec). Each item gets depth and a trail for drawing."""
    by_pid = {}
    children, roots = {}, []
    for p in procs:                                   # procs are in time order
        parent = None
        same = by_pid.get(p["pid"])
        if same and same[-1].get("ppid") == p.get("ppid"):
            parent = same[-1]                         # a re-exec keeps its parent; a reused pid does not
        elif by_pid.get(p["ppid"]):
            parent = by_pid[p["ppid"]][-1]
        if parent is not None:
            children.setdefault(id(parent), []).append(p)
        else:
            roots.append(p)
        by_pid.setdefault(p["pid"], []).append(p)
    out = []
    stack = [(r, 0, []) for r in reversed(roots)]
    while stack:
        p, depth, trail = stack.pop()
        p["depth"], p["trail"] = depth, trail
        out.append(p)
        kids = children.get(id(p), [])
        for i in range(len(kids) - 1, -1, -1):
            stack.append((kids[i], depth + 1, trail + [i == len(kids) - 1]))
    return out


def _dedupe_conns(conns):
    """One row per (process name, destination): first time, attempts, worst severity."""
    agg = {}
    for c in conns:
        k = (c["name"], c["dest"], c["noise"])
        a = agg.get(k)
        if a:
            a["count"] += 1
            a["last"] = c["ts"]
            if SEV_ORDER[c["sev"]] < SEV_ORDER[a["sev"]]:
                a["sev"], a["why"] = c["sev"], c["why"]
        else:
            agg[k] = dict(c, count=1, last=c["ts"])
    return sorted(agg.values(), key=lambda c: c["ts"])


def _histogram(times, start, end, buckets=60):
    if end <= start:
        return {"start": start, "end": end, "bins": []}
    width = (end - start) / buckets
    bins = [0] * buckets
    for t in times:
        i = int((t - start) / width)
        if 0 <= i < buckets:
            bins[i] += 1
    return {"start": start, "end": end, "width": width, "bins": bins}


def _ingest_info(con, sid, source):
    r = con.execute("SELECT info FROM ingest WHERE session_id=? AND source=?", (sid, source)).fetchone()
    try:
        return json.loads(r["info"]) if r and r["info"] else None
    except ValueError:
        return None


def _coverage(con, sid, s):
    info = _ingest_info(con, sid, "audit") or {}
    marks = [dict(r) for r in con.execute("SELECT * FROM audit_marks WHERE session_id=? ORDER BY ts", (sid,))]
    gaps, notes = [], []
    from .control import egress_changes
    for e in egress_changes(con, s["started"], s["ended"]):
        notes.append(f"egress changed at {util.readable(e['ts'])}: now {e['detail']}")
    if not info:
        return {"state": "none", "text": "Not refreshed yet: press refresh to read the audit log.", "marks": marks, "notes": notes}
    if info.get("error"):
        return {"state": "unreadable", "text": info["error"], "marks": marks, "notes": notes}
    earliest = info.get("earliest")
    if earliest is None:
        return {"state": "empty", "text": "No audit records found: auditd is not running or has no rules loaded.",
                "marks": marks, "notes": notes}
    if earliest > s["started"] + 60:
        gaps.append(f"audit log starts {util.readable(earliest)}, after the session start (rotated or auditd started late)")
    down = None
    for m in marks:
        if m["kind"] in ("DAEMON_END", "DAEMON_ABORT"):
            down = m["ts"]
        elif m["kind"] == "DAEMON_START" and down:
            gaps.append(f"auditd was down {util.span(down, m['ts'])}")
            down = None
        elif m["kind"] == "CONFIG_CHANGE":
            notes.append(f"audit rules changed at {util.readable(m['ts'])}")
    if down:
        gaps.append(f"auditd stopped at {util.readable(down)} and did not restart")
    from .control import capture_gaps
    for a, b in capture_gaps(con, s["started"], s["ended"]):
        gaps.append(f"capture was down {util.span(a, b)}")
    if info.get("rules") is False:
        gaps.append("no exec/net records with noxy keys: are the noxy audit rules loaded? (noxy setup lab)")
    fi = _ingest_info(con, sid, "files") or {}
    if fi.get("error"):
        notes.append(fi["error"])
    elif fi.get("earliest") and fi["earliest"] > s["started"] + 60:
        notes.append(f"Sysmon log starts {util.readable(fi['earliest'])}, after the session start: earlier file "
                     "creations are not covered")
    state = "gaps" if gaps else "ok"
    text = "Audit and capture coverage complete for the session." if not gaps else "; ".join(gaps)
    return {"state": state, "text": text, "notes": notes, "marks": marks}


def _verdict(findings, coverage, n_events):
    high = sum(1 for f in findings if f["sev"] == "high")
    med = sum(1 for f in findings if f["sev"] == "medium")
    if high:
        return {"level": "suspicious", "title": f"Something ran: {high} high finding{'s' * (high != 1)}",
                "text": "Execution or persistence evidence below. Start from the first high finding."}
    if coverage["state"] in ("none", "unreadable", "empty"):
        return {"level": "unknown", "title": "Can't tell yet", "text": coverage["text"]}
    if med:
        return {"level": "review", "title": f"Review {med} finding{'s' * (med != 1)}",
                "text": "Nothing clearly malicious, but some activity needs reading in context."}
    if coverage["state"] == "gaps":
        return {"level": "unknown", "title": "Nothing seen, but coverage has gaps", "text": coverage["text"]}
    return {"level": "clean", "title": "Nothing ran", "text": f"No suspicious execution, connection or persistence "
            f"in {n_events} audit events with full coverage. Coffee's still warm."}


# ------------------------------------------------------------------ artefacts outside auditd

def artefacts(home, since, until):
    """npm logs, VS Code state, persistence items and new files in the session window. Read-only."""
    home = Path(home)
    until = until or util.now_ts()
    out = {"npm": [], "vscode": {}, "persistence": [], "files": [], "findings": []}

    def add(sev, what, evidence, ts=None):
        out["findings"].append({"sev": sev, "ts": ts, "what": what, "evidence": util.safe_text(evidence, 300),
                                "pid": None, "kind": "artefact"})

    for log in sorted((home / ".npm/_logs").glob("*-debug-*.log")):
        try:
            mt = log.stat().st_mtime
            if not since <= mt <= until + 60:
                continue
            text = log.read_text(errors="replace")[:200000]
        except OSError:
            continue
        argv = (re.search(r"verbose argv (.*)", text) or [None, "?"])[1]
        cwd = (re.search(r"verbose cwd (.*)", text) or [None, "?"])[1]
        ex = (re.search(r"verbose exit (.*)", text) or [None, "?"])[1]
        out["npm"].append({"ts": mt, "file": log.name, "argv": util.safe_text(argv, 400),
                           "cwd": util.safe_text(cwd, 300), "exit": ex})
        if "--ignore-scripts" not in argv and ".cache/typescript" not in cwd:
            add("high", "npm ran without --ignore-scripts", f"{argv} (cwd {cwd})", mt)
    settings = util.load_jsonc(home / ".config/Code/User/settings.json") or {}
    auto = settings.get("task.allowAutomaticTasks", "(not set)")
    out["vscode"]["automatic_tasks"] = auto
    if auto == "on":
        add("high", "VS Code automatic tasks are ON", "user settings.json")
    trusted = []
    db = home / ".config/Code/User/globalStorage/state.vscdb"
    if db.exists():
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "state.vscdb"
            try:
                shutil.copy2(db, tmp)
                c = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
                rows = c.execute("SELECT value FROM ItemTable WHERE key LIKE '%trust%'").fetchall()
                c.close()
            except (OSError, sqlite3.Error):
                rows = []
        for (val,) in rows:
            try:
                info = json.loads(val)
            except (TypeError, ValueError):
                continue
            for u in (info or {}).get("uriTrustInfo", []) if isinstance(info, dict) else []:
                trusted.append({"path": util.safe_text((u.get("uri") or {}).get("fsPath") or str(u.get("uri")), 300),
                                "trusted": bool(u.get("trusted"))})
    out["vscode"]["trusted"] = trusted
    opened = []
    ws_root = home / ".config/Code/User/workspaceStorage"
    if ws_root.is_dir():
        for ws in ws_root.iterdir():
            try:
                if since <= ws.stat().st_mtime <= until + 60 and (ws / "workspace.json").exists():
                    opened.append(util.safe_text((ws / "workspace.json").read_text(errors="replace").strip(), 300))
            except OSError:
                pass
    out["vscode"]["opened"] = opened
    for o in opened:
        add("medium", "a folder was opened in VS Code during the session", o)
    for p in (home / ".config/autostart", home / ".config/systemd/user", home / ".ssh", Path("/etc/cron.d")):
        try:
            for f in p.iterdir():
                mt = f.lstat().st_mtime
                item = {"path": str(f), "ts": mt, "changed": since <= mt <= until + 60}
                out["persistence"].append(item)
                if item["changed"]:
                    add("high", "persistence item changed during the session", str(f), mt)
        except OSError:
            pass
    out["files"] = new_files(home, since, until)
    for f in out["files"]:
        if f["flag"]:
            add("medium", "new or changed executable or script", f["path"], f["ts"])
    return out


SKIP_DIRS = re.compile(r"/\.cache/|/\.mozilla/|/snap/|/\.config/Code/(Cache|CachedData|logs|GPUCache|Dawn\w*Cache|"
                       r"User/workspaceStorage|User/globalStorage|Local Storage|Service Worker)|/\.npm/_cacache/|"
                       r"/node-compile-cache/|/\.local/state/|/\.local/share/(gnome-shell|tracker|Trash)/|/noxy/data/|"
                       r"/noxy/\.previous-versions/")
SCRIPT_EXT = (".js", ".mjs", ".cjs", ".sh", ".py", ".pl", ".elf", ".so", ".bin", ".exe", ".desktop", ".service",
              ".timer", ".cmd", ".bat", ".ps1", ".vbs", ".jar")


TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")


def new_files(home, since, until, limit=400, budget=60000):
    rows, seen = [], 0
    cases = os.path.join(str(home), "cases")
    for root in [Path(home)] + [Path(d) for d in TEMP_DIRS]:
        for dirpath, dirnames, files in os.walk(root, onerror=lambda e: None):
            if SKIP_DIRS.search(dirpath + "/"):
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules")]
            if os.path.dirname(dirpath) == cases:      # ~/cases/<case>/dropped/ and downloads/: noxy's own, never findings
                dirnames[:] = [d for d in dirnames if d not in ("dropped", "downloads")]
            for f in files:
                seen += 1
                if seen > budget:
                    rows.append({"path": "(file scan stopped after 60000 files)", "ts": None, "exec": False, "flag": False})
                    return rows
                p = os.path.join(dirpath, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if since <= st.st_mtime <= until + 60 and not SKIP_DIRS.search(p):
                    x = bool(st.st_mode & 0o111) and not os.path.islink(p)
                    flag = x or p.endswith(SCRIPT_EXT) or "/.ssh/" in p or p.endswith(("bashrc", "profile", "zshrc"))
                    rows.append({"path": util.safe_text(p, 400), "ts": st.st_mtime, "exec": x, "flag": flag})
    rows.sort(key=lambda r: r["ts"] or 0)
    return rows[:limit]


# ------------------------------------------------------------------ file creation (Sysmon)

FILE_NOISE_RULES = [
    ("noxy", "noxy's own database and the capture service's files"),
    ("browser", "the browser's profile, cache and shared-memory files (downloads stay visible)"),
    ("vscode-internal", "VS Code's own state, caches and temporary files"),
    ("desktop", "desktop, update and system services, and their caches and runtime files"),
    ("containers", "podman's own storage, locks and terminal files, JVM performance data (hsperfdata), and the REMnux container's own home (/root: shell history, rc file, tool settings; /root/files, the case folder, stays visible)"),
    ("git-internals", "git's own files inside .git (hook samples, locks, packs); checked-out files stay visible"),
]
CONTAINER_FILES = re.compile(r"/\.local/share/containers/|^/dev/shm/libpod_|^/var/tmp/conmon-term\.|^/tmp/hsperfdata_[^/]+/\d+$|"
                             r"^/run/user/\d+/(containers|libpod)/")
GIT_REAL_HOOK = re.compile(r"/\.git/hooks/[^/]+$")
PERSIST_FILE = re.compile(r"/\.config/(autostart|systemd/user)/|/\.(bashrc|profile|bash_profile|bash_login|zshrc|zprofile)$|"
                          r"/\.ssh/|/\.local/bin/|^/etc/(cron|crontab|systemd/system/|ld\.so\.preload|profile\.d/|"
                          r"xdg/autostart/|sudoers|rc\.local|environment)|^/var/spool/cron/|^/(usr/)?lib/systemd/system/")
BROWSER_PATHS = re.compile(r"/\.mozilla/|/\.config/mozilla/|/\.cache/(mozilla|chromium|google-chrome|BraveSoftware)/|/snap/firefox/|"
                           r"/\.config/(chromium|google-chrome|BraveSoftware)/|^/dev/shm/(org\.mozilla|org\.chromium|\.org\.chromium)|"
                           r"^/tmp/(firefox|mozilla|Temp-|tmpaddon|\.org\.chromium)")
VSCODE_PATHS = re.compile(r"/\.config/Code/|/\.vscode/|^/tmp/vscode-|^/run/user/\d+/vscode-")
VSCODE_KEEP = re.compile(r"/\.config/Code/User/(settings|tasks|keybindings)\.json$")
DESKTOP_PATHS = re.compile(r"^/run/|/\.cache/(tracker3?|fontconfig|thumbnails|ibus|gstreamer-1\.0|mesa_shader_cache|"
                           r"gnome-software|evolution|ubuntu-report|motd\.legal-displayed|event-sound-cache)|"
                           r"/\.local/share/(recently-used\.xbel|gvfs-metadata|tracker|gnome-shell|keyrings|"
                           r"sounds|Trash/info)|/\.config/(dconf|pulse|ibus|gnome-session|nautilus|enchant|"
                           r"evolution|goa-1\.0|monitors\.xml)|/\.local/state/(wireplumber|gnome)|"
                           r"^/var/(cache|lib/(apt|dpkg|systemd|PackageKit|snapd|ubuntu-advantage|NetworkManager|dhcp|"
                           r"upower|colord|polkit-1|fwupd|update-notifier|AccountsService|gdm3|fprint|private|"
                           r"command-not-found|ucf|vmware))/|^/var/spool/(cups|anacron)/|^/tmp/\.X11-unix/|^/tmp/\.ICE-unix/|"
                           r"^/tmp/(systemd-private-|snap-private-tmp|tracker-extract|\.font-unix)")
TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
FILE_ROWS_CAP = 20000


def file_noise(f, self_pids):
    name, image, path = norm(base(f["image"])), f["image"] or "", f["path"] or ""
    if f["pid"] and _is_self(f["pid"], f["ts"], self_pids):
        return "noxy"
    if path.startswith((str(util.DATA) + "/", str(util.PCAP_DIR) + "/")) or "/noxy/.previous-versions/" in path:
        return "noxy"
    if sysmon.PROBE_FILE.match(path):                # the Sysmon boot check's test file (0.20.0)
        return "noxy"
    if (name in BROWSERS or "/firefox" in image or "/chrom" in image) and BROWSER_PATHS.search(path):
        return "browser"
    if image.startswith(("/usr/share/code/", "/snap/code/")) and VSCODE_PATHS.search(path) and not VSCODE_KEEP.search(path):
        return "vscode-internal"
    if CONTAINER_FILES.search(path) and (name in ("podman", "conmon", "crun", "java") or path.startswith("/tmp/hsperfdata_")):
        return "containers"
    # /root written by your own account can only be the rootless REMnux container's root (the qube's /root is root's)
    if path.startswith("/root/") and not path.startswith("/root/files") and (f.get("user") or "root") not in ("root", "") \
            and not str(f.get("user")).startswith("root"):
        return "containers"
    if "/.git/" in path and (name == "git" or "/git-core/" in image) and \
            not (GIT_REAL_HOOK.search(path) and not path.endswith(".sample")):
        return "git-internals"
    if name in NEVER_NOISE:
        return None
    if name.startswith(DESKTOP_PREFIXES) or image.startswith(("/usr/lib/systemd/", "/usr/libexec/", "/usr/lib/apt/",
                                                               "/usr/lib/update-notifier/", "/usr/lib/snapd/")):
        return "desktop"
    if DESKTOP_PATHS.search(path) and not PERSIST_FILE.search(path):
        return "desktop"
    return None


def classify_file(f, home=None):
    name, path = norm(base(f["image"])), f["path"] or ""
    who = name or "?"
    risky = name in INTERPRETERS | SHELLS | NETTOOLS
    script = path.lower().endswith(SCRIPT_EXT)
    temp = path.startswith(TEMP_PREFIXES)
    if PERSIST_FILE.search(path):
        return "high", f"persistence file created by {who}"
    if "/node_modules/" in path:
        return "info", "package files"
    if temp and risky and (script or "." not in os.path.basename(path)):
        return "high", f"script or binary dropped in a temp folder by {who}"
    if temp and risky:
        return "medium", f"file created in a temp folder by {who}"
    if script and risky:
        return "medium", f"script created by {who}"
    if risky and re.search(r"^/home/[^/]+/\.[^/]+$", path):
        return "medium", f"hidden file in the home folder created by {who}"
    if "/Downloads/" in path:
        return "info", "download"
    return "info", ""


def fix_home_path(path):
    """Sysmon on Qubes resolves the /home bind mount twice: /home/home/user/x is /home/user/x."""
    if path and path.startswith("/home/home/") and not os.path.isdir("/home/home"):
        return path[5:]
    return path


def file_area(path):
    if path.startswith(TEMP_PREFIXES):
        return "temp"
    if path.startswith("/home/") or path.startswith("/root/"):
        return "home"
    if path.startswith(("/etc/", "/usr/", "/var/", "/opt/", "/lib", "/bin", "/sbin", "/boot/", "/srv/")):
        return "system"
    return "other"


@_memo
def file_creations(con, sid, s=None, self_pids=None):
    s = s or con.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    if not s:
        return None
    start, end = s["started"], s["ended"]
    self_pids = self_pids if self_pids is not None else load_self_pids(con, start, end)
    rows, findings, agg = [], [], {}
    noise_counts = {}
    total = 0
    for r in con.execute("SELECT ts, pid, image, path, user FROM files WHERE session_id=? ORDER BY ts", (sid,)):
        f = dict(r)
        f["path"] = fix_home_path(f["path"])
        total += 1
        rule = file_noise(f, self_pids)
        sev, why = classify_file(f)
        f.update(name=base(f["image"]) or "?", noise=rule, sev=sev, why=why, area=file_area(f["path"]),
                 folder=os.path.dirname(f["path"]), rel=f["ts"] - start)
        if rule:
            noise_counts[rule] = noise_counts.get(rule, 0) + 1
        elif sev != "info":
            k = (sev, why, f["folder"])
            a = agg.get(k)
            if a:
                a["n"] += 1
            else:
                agg[k] = {"sev": sev, "what": why, "ts": f["ts"], "first": f["path"], "n": 1, "pid": f["pid"]}
        rows.append(f)
    for a in agg.values():
        ev = a["first"] if a["n"] == 1 else f"{a['first']} (and {a['n'] - 1} more in the same folder)"
        findings.append({"sev": a["sev"], "ts": a["ts"], "what": a["what"], "evidence": ev[:300], "pid": a["pid"],
                         "kind": "file"})
    if len(rows) > FILE_ROWS_CAP:
        keep = [f for f in rows if not f["noise"]][:FILE_ROWS_CAP]
        rows = sorted(keep + [f for f in rows if f["noise"]][:max(0, FILE_ROWS_CAP - len(keep))], key=lambda f: f["ts"])
    info = _ingest_info(con, sid, "files") or {}
    return {"session": dict(s), "rows": rows, "total": total, "shown": len(rows), "findings": group_findings(findings),
            "noise_rules": [{"id": i, "label": l, "count": noise_counts.get(i, 0)} for i, l in FILE_NOISE_RULES],
            "source": info, "histogram": _histogram([f["ts"] for f in rows if not f["noise"]], start, end or util.now_ts())}


# ------------------------------------------------------------------ network

DISPOSABLE_NET = ipaddress.ip_network("10.138.0.0/16")   # Qubes gives disposables 10.138.x.x addresses
LARGE_UPLOAD = 1_000_000
LOPSIDED_MIN, LOPSIDED_RATIO = 100_000, 5
DNS_LONG_LABEL, DNS_MANY_NAMES = 40, 30
NAT_WINDOW = 120


def is_disposable(ip):
    """A disposable that uses noxy as its net qube (Qubes only)."""
    if not ip or not qubes.is_qubes():
        return False
    return _in_dvm_net(ip)


@functools.lru_cache(maxsize=65536)
def _in_dvm_net(ip):
    try:
        return ipaddress.ip_address(ip) in DISPOSABLE_NET
    except ValueError:
        return False


# Names a TLS client puts on the wire when it uses Encrypted Client Hello: the provider's public name, not the site.
# The real name is the one the client resolved to that address just before (DNS is still in clear text).
ECH_OUTER = ("cloudflare-ech.com",)


def is_ech_outer(name):
    n = (name or "").lower().rstrip(".")
    return any(n == o or n.endswith("." + o) for o in ECH_OUTER)


def origin_of(ip):
    return f"disposable {ip}" if is_disposable(ip) else "noxy"


def _nat_key(r):
    if r["kind"] == "dns":
        return ("dns", r["name"], r["qtype"], r["sport"])
    return (r["kind"], r["dst"], r["dport"], r["sport"])


def dedupe_nat(rows):
    """noxy forwards disposable traffic: each packet is captured on the vif (from the disposable) and again on eth0
    (NATed to noxy's address). Keep the vif side, drop the copy: same destination, ports and kind, close in time."""
    seen = {}
    for r in rows:
        if r["kind"] in ("flow", "syn", "http", "tls", "dns") and is_disposable(r.get("src")):
            seen.setdefault(_nat_key(r), []).append(r["ts"])
    if not seen:
        return rows
    out = []
    for r in rows:
        if r["kind"] in ("flow", "syn", "http", "tls", "dns") and not is_disposable(r.get("src")):
            times = seen.get(_nat_key(r))
            if times and any(abs(t - r["ts"]) <= NAT_WINDOW for t in times):
                continue
        out.append(r)
    return out


def _base_domain(name):
    parts = (name or "").rstrip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# ------------------------------------------------------------------ phishing hops (0.17.1, from a real detonation)
# What a server is used for in a phishing chain, shown as a tag in the traffic tree. Matched on the name or a parent
# domain. Context only: none of these is a finding by itself.
HOP_KINDS = {
    "shortener": ("bit.ly", "t.co", "tinyurl.com", "dub.sh", "dub.co", "is.gd", "ow.ly", "rebrand.ly", "cutt.ly",
                  "shorturl.at", "t.ly", "rb.gy", "s.id", "tiny.cc", "bl.ink", "short.gy", "lnkd.in", "buff.ly", "qrco.de",
                  "linktr.ee", "urlz.fr", "shorturl.gg"),
    "site builder": ("sites.google.com", "pages.dev", "github.io", "netlify.app", "vercel.app", "web.app",
                     "firebaseapp.com", "wixsite.com", "weebly.com", "webflow.io", "glitch.me", "framer.website",
                     "framer.app", "notion.site", "canva.site", "carrd.co", "godaddysites.com", "square.site",
                     "onrender.com", "replit.app", "workers.dev", "blogspot.com", "wordpress.com", "jimdosite.com",
                     "mystrikingly.com", "gitbook.io", "azurewebsites.net", "herokuapp.com"),
    "storage": ("myqcloud.com", "amazonaws.com", "r2.dev", "blob.core.windows.net", "web.core.windows.net",
                "storage.googleapis.com", "firebasestorage.googleapis.com", "aliyuncs.com", "digitaloceanspaces.com",
                "backblazeb2.com", "wasabisys.com", "linodeobjects.com", "ipfs.io", "dweb.link", "w3s.link",
                "cloudflare-ipfs.com", "4everland.io", "fleek.co"),
}


def hop_kind(name):
    n = (name or "").lower().rstrip(".")
    for kind, roots in HOP_KINDS.items():
        if any(n == r or n.endswith("." + r) for r in roots):
            return kind
    return None


# Microsoft's sign-in page loads its scripts and images from these hosts. A page that loads them while the source
# never contacts a Microsoft sign-in host is drawing a copy of the sign-in page: the usual credential phishing kit.
MS_SIGNIN_ASSETS = ("aadcdn.msauth.net", "aadcdn.msftauth.net", "logincdn.msftauth.net", "aadcdn.msftauthimages.net",
                    "aadcdn.msauthimages.net", "logincdn.msauth.net")
MS_SIGNIN_HOSTS = ("login.microsoftonline.com", "login.microsoft.com", "login.live.com", "login.windows.net",
                   "account.live.com", "login.microsoftonline.us", "login.partner.microsoftonline.cn",
                   "device.login.microsoftonline.com", "autologon.microsoftazuread-sso.com")
# Script libraries pages load from: not the page that drew the copy, so never named as "after".
LIBRARY_CDNS = ("code.jquery.com", "cdn.jsdelivr.net", "maxcdn.bootstrapcdn.com", "stackpath.bootstrapcdn.com",
                "cdnjs.cloudflare.com", "unpkg.com", "ajax.googleapis.com", "apis.google.com", "cdn.tailwindcss.com")


def _ms_vendor(name):
    """Microsoft's own CDNs, which the copied page loads too."""
    return name.endswith((".microsoft", ".microsoft.com", ".msauth.net", ".msftauth.net", ".edgesuite.net", ".akamaized.net"))


def signin_lookalike_findings(dns_rows, tls_rows, flows):
    """Per source: Microsoft sign-in assets loaded, no Microsoft sign-in host contacted. Names come from DNS first
    (clear text even when the connection uses QUIC or Encrypted Client Hello), then TLS and connections."""
    seen = {}                                          # origin -> {name: first time}
    for rows, key, tkey in ((dns_rows, "name", "ts"), (tls_rows, "name", "ts"), (flows, "name", "ts")):
        for r in rows:
            name = (r.get(key) or "").lower().rstrip(".")
            if name:
                d = seen.setdefault(r.get("origin") or "noxy", {})
                d[name] = min(d.get(name, r[tkey]), r[tkey])
    out = []
    for origin, names in seen.items():
        assets = sorted((t, n) for n, t in names.items() if n in MS_SIGNIN_ASSETS)
        if not assets or any(n in MS_SIGNIN_HOSTS for n in names):
            continue
        first = assets[0][0]
        before = [(t, n) for n, t in names.items() if t <= first and not _benign(n) and n not in MS_SIGNIN_ASSETS
                  and n not in LIBRARY_CDNS and not _ms_vendor(n)]
        after = f" after {max(before)[1]}" if before else ""
        out.append({"sev": "medium", "ts": first, "what": "Microsoft sign-in page served by another site",
                    "evidence": f"{', '.join(n for _, n in assets)} loaded{after}; no Microsoft sign-in host contacted",
                    "origin": origin})
    return out


def dns_tunnel_findings(dns_rows):
    """Long labels or many unique names under one domain: data can leave as DNS queries."""
    out = []
    groups = {}
    for r in dns_rows:
        if r["benign"] or r["name"].endswith((".arpa", ".local")):
            continue
        groups.setdefault((r["origin"], _base_domain(r["name"])), []).append(r)
    for (origin, base), rs in groups.items():
        names = {r["name"] for r in rs}
        longest = max((len(lbl) for n in names for lbl in n.split(".")), default=0)
        first = min(r["ts"] for r in rs)
        if longest >= DNS_LONG_LABEL:
            out.append({"sev": "medium", "ts": first, "what": f"long DNS label under {base} (data in DNS?)",
                        "evidence": max(names, key=len)[:300], "origin": origin})
        if len(names) >= DNS_MANY_NAMES:
            out.append({"sev": "medium", "ts": first, "what": f"{len(names)} unique names under {base} (DNS tunnel?)",
                        "evidence": ", ".join(sorted(names)[:5])[:300], "origin": origin})
    return out


@_memo
def network(con, sid):
    s = con.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    if not s:
        return None
    start = s["started"]
    rows = dedupe_nat([dict(r) for r in con.execute("SELECT * FROM net WHERE session_id=? ORDER BY ts", (sid,))])
    for r in rows:
        r["iso"] = util.iso(r["ts"])
        r["rel"] = r["ts"] - start
        r["origin"] = origin_of(r["dst"] if r["kind"] == "answer" else r.get("src"))
    by = {k: [r for r in rows if r["kind"] == k] for k in ("dns", "http", "tls", "syn", "udp", "flow", "answer")}

    names = {}                                        # address -> the name that resolved to it (first seen)
    for a in by["answer"]:
        names.setdefault(a["answer"], a["name"])
    seen_at = {}                                      # (asker, address) -> [(time, name)] from DNS answers
    for a in by["answer"]:
        seen_at.setdefault((a["dst"], a["answer"]), []).append((a["ts"], a["name"]))

    def asked_name(client, addr, ts):
        """The name this client last resolved to this address before the connection (else any name for it)."""
        best = None
        for t_, n_ in seen_at.get((client, addr), ()):
            if t_ <= ts + 1:
                best = n_
        return best or names.get(addr)

    by_conn = {}                                      # (client, port, server, port) -> TLS or HTTP name
    for t in by["tls"]:
        if is_ech_outer(t["name"]):                   # Encrypted Client Hello: the wire carries the provider's name
            real = asked_name(t["src"], t["dst"], t["ts"])
            t["outer"] = t["name"]
            if real and not is_ech_outer(real):
                t["name"], t["ech"] = real, True
            else:
                t["ech"] = True
        by_conn.setdefault((t["src"], t["sport"], t["dst"], t["dport"]), t["name"])
    for h in by["http"]:
        if h["name"]:
            by_conn.setdefault((h["src"], h["sport"], h["dst"], h["dport"]), h["name"].split(":")[0])

    dns = {}
    for r in by["dns"]:
        k = (r["origin"], r["name"], r["qtype"])
        d = dns.get(k)
        if d:
            d["count"] += 1
            d["last"] = r["ts"]
        else:
            dns[k] = dict(r, count=1, last=r["ts"], benign=_benign(r["name"]))
    answers = {}                                      # name -> the addresses it resolved to (one pass, not names x answers)
    for a in by["answer"]:
        answers.setdefault(a["name"], set()).add(a["answer"])
    for d in dns.values():
        d["answers"] = sorted(answers.get(d["name"], ()))[:8]

    conns = []                                        # one row per connection, with bytes
    for r in by["flow"]:
        name = by_conn.get((r["src"], r["sport"], r["dst"], r["dport"])) or names.get(r["dst"]) or ""
        conns.append({"ts": r["ts"], "iso": r["iso"], "rel": r["rel"], "last": r["last_ts"] or r["ts"], "proto": r["proto"],
                      "src": r["src"], "sport": r["sport"], "dst": r["dst"], "dport": r["dport"], "name": name,
                      "origin": r["origin"], "bytes_out": r["bytes_out"] or 0, "bytes_in": r["bytes_in"] or 0,
                      "pkts_out": r["pkts_out"] or 0, "pkts_in": r["pkts_in"] or 0, "public": util.is_public_ip(r["dst"]),
                      "benign": _benign(name)})
    flows = {}
    if conns:
        for c in conns:
            k = (c["origin"], c["proto"], c["dst"], c["dport"])
            f = flows.get(k)
            if f:
                f["count"] += 1
                f["last"] = max(f["last"], c["last"])
                f["bytes_out"] += c["bytes_out"]
                f["bytes_in"] += c["bytes_in"]
                f["name"] = f["name"] or c["name"]
            else:
                flows[k] = {k2: c[k2] for k2 in ("proto", "dst", "dport", "ts", "iso", "rel", "last", "origin", "name",
                                                 "bytes_out", "bytes_in", "public")}
                flows[k]["count"] = 1
    else:                                             # captures read before 0.10.0: connection starts only
        for r in by["syn"] + by["udp"]:
            proto = "tcp" if r["kind"] == "syn" else "udp"
            k = (r["origin"], proto, r["dst"], r["dport"])
            f = flows.get(k)
            n = r.get("count") or 1
            if f:
                f["count"] += n
                f["last"] = max(f["last"], r.get("last_ts") or r["ts"])
            else:
                flows[k] = {"proto": proto, "dst": r["dst"], "dport": r["dport"], "ts": r["ts"], "iso": r["iso"],
                            "rel": r["rel"], "count": n, "last": r.get("last_ts") or r["ts"], "origin": r["origin"],
                            "name": names.get(r["dst"], ""), "bytes_out": None, "bytes_in": None,
                            "public": util.is_public_ip(r["dst"])}
    for f in flows.values():
        f["benign"] = _benign(f["name"])
        f["duration"] = max(0, f["last"] - f["ts"])

    findings = []
    for r in by["http"]:
        host = r["name"] or r["dst"]
        r["url"] = f"http://{host}{r['uri']}" if r["uri"].startswith("/") else r["uri"]
        r["raw_ip_host"] = util.is_ip((host or "").split(":")[0].strip("[]"))
        r["benign"] = _benign(host)
        if r["raw_ip_host"] and util.is_public_ip(r["dst"]):
            findings.append({"sev": "high", "ts": r["ts"], "what": "HTTP to a raw public IP", "evidence": r["url"][:300],
                             "origin": r["origin"]})
        if re.search(r"[?&]\w*(env|process|info|data|sys)\w*=[^&]{200,}", r["uri"] or "", re.I):
            findings.append({"sev": "high", "ts": r["ts"], "what": "large data in the query string (exfiltration?)",
                             "evidence": r["url"][:300], "origin": r["origin"]})
    for t in by["tls"]:
        t["benign"] = _benign(t["name"])
    for f in flows.values():
        dest = f"{f['name'] + ' ' if f['name'] else ''}{f['dst']}:{f['dport']}"
        if f["public"] and f["dport"] not in STANDARD_PORTS:
            findings.append({"sev": "medium", "ts": f["ts"], "what": f"{f['proto'].upper()} to a non-standard port",
                             "evidence": f"{f['dst']}:{f['dport']} x{f['count']}", "origin": f["origin"]})
        out_b, in_b = f["bytes_out"] or 0, f["bytes_in"] or 0
        if not f["public"] or f["benign"]:
            continue
        mine = f["origin"] == "noxy"
        if out_b >= LARGE_UPLOAD:
            findings.append({"sev": "high" if mine else "medium", "ts": f["ts"],
                             "what": f"large upload: {util.human_bytes(out_b)} out", "evidence": f"{dest} ({util.human_bytes(in_b)} in)",
                             "origin": f["origin"]})
        elif out_b >= LOPSIDED_MIN and out_b >= LOPSIDED_RATIO * max(in_b, 1):
            findings.append({"sev": "medium", "ts": f["ts"], "what": "more sent than received (upload?)",
                             "evidence": f"{dest}: {util.human_bytes(out_b)} out, {util.human_bytes(in_b)} in", "origin": f["origin"]})
    dns_list = sorted(dns.values(), key=lambda d: d["ts"])
    findings += dns_tunnel_findings(dns_list)
    findings += signin_lookalike_findings(dns_list, by["tls"], list(flows.values()))
    beacons = detect_beacons(by["http"], by["syn"])
    for b in beacons:
        findings.append({"sev": "high", "ts": b["first"], "what": f"periodic traffic every ~{b['interval']:.1f}s",
                         "evidence": f"{b['target']} x{b['count']} (jitter {b['jitter']:.0f}%)", "origin": b["origin"]})
    findings = group_findings(findings)
    info = _ingest_info(con, sid, "pcap") or {}
    origins = sorted({r["origin"] for r in rows if r["origin"] != "noxy"})
    return {"session": dict(s), "findings": findings, "dns": dns_list,
            "http": by["http"], "tls": _first_per(by["tls"], ("origin", "name", "dst", "dport")),
            "flows": sorted(flows.values(), key=lambda f: f["ts"]), "connections": conns, "beacons": beacons,
            "names": names, "disposables": origins, "bytes": bool(conns),
            "capture": info, "histogram": _histogram([r["ts"] for r in rows if r["kind"] not in ("udp", "answer", "flow")],
                                                     start, s["ended"] or util.now_ts())}


def overall_verdict(x, n):
    """The case's verdict: process, file and persistence findings plus noxy's own network findings. Traffic from
    disposables is shown and labelled, but it is not something that ran in noxy."""
    own = x["findings"] + [f for f in n["findings"] if f.get("origin", "noxy") == "noxy"]
    return _verdict(own, x["coverage"], x["counts"].get("events", 0))


URL_IN_CMD = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>|;`]{3,2000}", re.I)


def command_urls(x):
    """URLs written in recorded command lines (curl, wget, git, scripts): the full URL, query string included."""
    out, seen = [], set()
    for p in x.get("processes", []):
        if p["noise"]:
            continue
        for m in URL_IN_CMD.finditer(p["cmdline"] or ""):
            url = m.group().rstrip(").,")
            k = (p["pid"], url)
            if k in seen:
                continue
            seen.add(k)
            host = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0].split("?")[0].split("@")[-1].split(":")[0]
            out.append({"ts": p["ts"], "iso": p["iso"], "pid": p["pid"], "process": p["name"], "user": p.get("user", ""),
                        "context": p.get("context", ""), "url": url, "host": host.lower(), "benign": _benign(host),
                        "sev": p["sev"]})
    return out


OPEN_LOG = re.compile(r"^(?:qvm-open-in-dvm|qrexec-client-vm \S+ noxy\.OpenURL) (\S+)(?: \(user agent ([a-z0-9-]+)\))?")


def logged_opens(con, sid):
    """URLs noxy opened in disposables during the case (web UI and noxy.py open), from its command log, with the
    user agent id when one was chosen. Covers the noxy.OpenURL path, whose URL is not on a command line."""
    s = con.execute("SELECT started, ended FROM sessions WHERE id=?", (sid,)).fetchone()
    if not s:
        return []
    out = []
    for r in con.execute("SELECT ts, command FROM command_log WHERE action='open in disposable' AND exit=0 "
                         "AND ts>=? AND ts<=? ORDER BY ts", (s["started"], s["ended"] or util.now_ts() + 60)):
        m = OPEN_LOG.match(r["command"] or "")
        if m:
            out.append({"ts": r["ts"], "url": m.group(1), "ua": m.group(2)})
    return out


def connection_rows(n, x):
    """The network section's connections: every captured connection (grouped as in "flows") with the process that
    made it when audit saw one (by address and port), and every audited attempt the capture did not see (refused,
    private, or before the capture ran). Source is the process name, "dvm" for a disposable, "noxy" when no process
    matched. Bytes and attempts stay on the row for the detail view."""
    names = n.get("names") or {}
    by_dest = {}
    for c in (x or {}).get("connections", []):
        by_dest.setdefault((c.get("ip"), c.get("port")), []).append(c)
    used = set()
    rows = []
    for f in n.get("flows", []):
        dvm = str(f.get("origin") or "").startswith("disposable")
        procs = [] if dvm else [c for c in by_dest.get((f["dst"], f["dport"]), []) if c["ts"] <= f["last"] + 120 and c["last"] >= f["ts"] - 120]
        used.update(id(c) for c in procs)
        rows.append({"ts": f["ts"], "last": f["last"], "kind": "captured", "origin": f.get("origin"),
                     "source": "dvm" if dvm else ", ".join(sorted({c["name"] for c in procs})) or "noxy",
                     "pids": sorted({c["pid"] for c in procs}), "user": ", ".join(sorted({c["user"] for c in procs if c.get("user")})),
                     "proto": f["proto"], "ip": f["dst"], "domain": f.get("name") or "", "port": f["dport"],
                     "count": f["count"], "bytes_out": f.get("bytes_out"), "bytes_in": f.get("bytes_in"), "duration": f.get("duration"),
                     "public": f["public"], "benign": f.get("benign", False),
                     "noise": bool(procs) and all(c.get("noise") for c in procs),
                     "sev": min((c["sev"] for c in procs if not c.get("noise")), key=lambda v: SEV_ORDER[v], default="info")})
    for c in (x or {}).get("connections", []):
        if id(c) in used:
            continue
        rows.append({"ts": c["ts"], "last": c["last"], "kind": "attempt", "origin": "noxy", "source": c["name"],
                     "pids": [c["pid"]], "user": c.get("user") or "", "proto": "", "ip": c.get("ip") or c["dest"],
                     "domain": names.get(c.get("ip") or "", ""), "port": c.get("port"), "count": c["count"],
                     "bytes_out": None, "bytes_in": None, "duration": None, "public": c["public"], "benign": False,
                     "noise": bool(c.get("noise")), "sev": c["sev"], "why": c.get("why"),
                     "result": util.connect_result(c.get("success"), c.get("exit"))})
    return sorted(rows, key=lambda r: r["ts"])


def traffic_tree(n, x, logged=None):
    """Two exact levels: a root per disposable (the URL it was opened with, when noxy saw qvm-open-in-dvm) and per
    process in noxy, then the servers each contacted, in order of first contact, with bytes."""
    names = n.get("names") or {}
    conns = n.get("connections") or []
    roots = []

    def child_list(items):
        kids = {}
        for c in items:
            key = c["name"] or c["dst"]
            k = kids.get(key)
            if not k:
                k = kids[key] = {"name": key, "addrs": set(), "first": c["ts"], "last": c["last"], "bytes_out": 0,
                                 "bytes_in": 0, "conns": 0, "ports": set(), "benign": _benign(c["name"]),
                                 "public": c["public"], "hop": hop_kind(c["name"])}
            k["addrs"].add(c["dst"])
            k["ports"].add(c["dport"])
            k["first"] = min(k["first"], c["ts"])
            k["last"] = max(k["last"], c["last"])
            k["bytes_out"] += c.get("bytes_out") or 0
            k["bytes_in"] += c.get("bytes_in") or 0
            k["conns"] += c.get("count", 1)
        out = sorted(kids.values(), key=lambda k: k["first"])[:300]
        for k in out:
            k["addrs"], k["ports"] = sorted(k["addrs"])[:6], sorted(k["ports"])[:6]
        return out

    def root(kind, label, ident, items, extra=None):
        kids = child_list(items)
        r = {"kind": kind, "label": label, "id": ident, "first": min((k["first"] for k in kids), default=None),
             "last": max((k["last"] for k in kids), default=None), "children": kids,
             "bytes_out": sum(k["bytes_out"] for k in kids), "bytes_in": sum(k["bytes_in"] for k in kids)}
        r.update(extra or {})
        return r

    # disposables, rooted at the URL they were opened with
    opens = [{"ts": p["ts"], "url": m.group().rstrip(").,"), "ua": None} for p in x.get("processes", [])
             if "qvm-open-in-dvm" in (p["cmdline"] or "") for m in [URL_IN_CMD.search(p["cmdline"] or "")] if m]
    for o in logged or []:                       # the command log adds the user agent, and the noxy.OpenURL opens
        same = [p for p in opens if p["url"] == o["url"] and abs(p["ts"] - o["ts"]) <= 5]
        if same:
            same[0]["ua"] = same[0]["ua"] or o["ua"]
        else:
            opens.append(dict(o))
    opens.sort(key=lambda o: o["ts"])
    used = set()
    for origin in n.get("disposables") or []:
        ip = origin.split(" ", 1)[1]
        items = [c for c in conns if c["origin"] == origin and c["public"]]
        first = min((c["ts"] for c in conns if c["origin"] == origin), default=None)
        url = ua = None
        if first is not None:
            for i, o in reversed(list(enumerate(opens))):
                if i not in used and o["ts"] <= first + 2 and first - o["ts"] <= 90:
                    url, ua, _ = o["url"], o.get("ua"), used.add(i)
                    break
        roots.append(root("disposable", url or f"disposable {ip}", ip, items, {"origin": origin, "url": url, "ua": ua}))

    # processes in noxy, from their audited connections matched to captured connections
    own = [c for c in conns if c["origin"] == "noxy" and c["public"]]
    matched = set()
    procs = {p["pid"]: p for p in x.get("processes", [])}
    by_pid = {}
    for a in x.get("connections", []):
        if a["noise"] or not a["public"] or not a.get("port"):
            continue
        by_pid.setdefault(a["pid"], []).append(a)
    for pid, alist in by_pid.items():
        items = []
        for a in alist:
            hit = [i for i, c in enumerate(own) if c["dst"] == a["ip"] and c["dport"] == a["port"]
                   and a["ts"] - 5 <= c["ts"] <= (a.get("last") or a["ts"]) + 5]
            if hit:
                for i in hit:
                    matched.add(i)
                    items.append(own[i])
            else:                                     # audited but not captured (capture down, or it failed)
                items.append({"ts": a["ts"], "last": a.get("last") or a["ts"], "dst": a["ip"], "dport": a["port"],
                              "name": names.get(a["ip"], ""), "public": True, "bytes_out": 0, "bytes_in": 0,
                              "count": a.get("count", 1)})
        p = procs.get(pid) or {}
        name = alist[0]["name"]
        roots.append(root("process", f"{name} (pid {pid})", pid, items,
                          {"cmdline": p.get("cmdline", ""), "user": alist[0].get("user", ""), "context": p.get("context", "")}))
    rest = [c for i, c in enumerate(own) if i not in matched]
    if rest:
        roots.append(root("other", "other traffic from noxy (no audited process)", "other", rest))
    return sorted(roots, key=lambda r: (r["first"] is None, r["first"] or 0))


def _first_per(rows, keys):
    seen = {}
    for r in rows:
        k = tuple(r[x] for x in keys)
        if k in seen:
            seen[k]["count"] += 1
        else:
            seen[k] = dict(r, count=1)
    return list(seen.values())


def _benign(host):
    h = (host or "").lower().rstrip(".").split(":")[0]
    return any(h == d or h.endswith("." + d) for d in BENIGN_DOMAINS)


def detect_beacons(http_rows, syn_rows, min_count=4, max_jitter=0.25):
    groups = {}
    for r in http_rows:
        path = (r["uri"] or "").split("?", 1)[0]
        groups.setdefault(("http", f"{r['method']} {r['name'] or r['dst']}{path}", r.get("origin", "noxy")), []).append(r["ts"])
    for r in syn_rows:
        if util.is_public_ip(r["dst"]):
            groups.setdefault(("tcp", f"{r['dst']}:{r['dport']}", r.get("origin", "noxy")), []).append(r["ts"])
    out = []
    for (kind, target, origin), times in groups.items():
        times.sort()
        if len(times) < min_count:
            continue
        gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 0.05]
        if len(gaps) < min_count - 1:
            continue
        med = statistics.median(gaps)
        if med < 0.5:
            continue
        mad = statistics.median(abs(g - med) for g in gaps)
        jitter = mad / med if med else 1
        if jitter <= max_jitter:
            out.append({"kind": kind, "target": target, "origin": origin, "count": len(times), "interval": med,
                        "jitter": jitter * 100, "first": times[0], "last": times[-1]})
    return sorted(out, key=lambda b: b["first"])


# ------------------------------------------------------------------ indicators

def _url_host(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:                                # a malformed URL from a sample
        return ""


@_memo
def indicators(con, sid):
    n = network(con, sid)
    x = execution(con, sid)
    if not n or not x:
        return None
    iocs = {}

    def add(kind, value, ts, source, benign=False):
        if not value:
            return
        k = (kind, value)
        i = iocs.get(k)
        if i:
            i["count"] += 1
            i["first"] = min(i["first"], ts)
            i["last"] = max(i["last"], ts)
            i["sources"].add(source)
        else:
            iocs[k] = {"type": kind, "value": value, "first": ts, "last": ts, "count": 1, "sources": {source},
                       "benign": benign}
    for d in n["dns"]:
        if not d["name"].endswith((".arpa", ".local")):
            for _ in range(d["count"]):
                add("domain", d["name"], d["ts"], "dns", d["benign"])
    for h in n["http"]:
        host = (h["name"] or "").split(":")[0]
        add("url", h["url"], h["ts"], "http", h["benign"])
        if host and not util.is_ip(host.strip("[]")):
            add("domain", host.lower(), h["ts"], "http", h["benign"])
    for t in n["tls"]:
        if not is_ech_outer(t["name"]):              # the provider's ECH name is not something the page asked for
            add("domain", t["name"], t["ts"], "tls", _benign(t["name"]))
    for f in n["flows"]:
        if f["public"]:
            add("ip", f["dst"], f["ts"], f["proto"])
    for c in x["connections"]:
        if c["public"] and not c["noise"]:
            add("ip", c["ip"], c["ts"], "audit")
    for u in command_urls(x):
        add("url", u["url"], u["ts"], "command line", u["benign"])
        if u["host"] and not util.is_ip(u["host"].strip("[]")):
            add("domain", u["host"], u["ts"], "command line", u["benign"])
    # The addresses a name resolved to or was reached at: DNS answers, TLS and HTTP connections, named flows.
    addrs = {}
    for d in n["dns"]:
        addrs.setdefault(d["name"].lower(), set()).update(d.get("answers") or ())
    for f in n["flows"]:
        if f.get("name"):
            addrs.setdefault(f["name"].lower(), set()).add(f["dst"])
    for t in n["tls"]:
        addrs.setdefault((t["name"] or "").lower(), set()).add(t["dst"])
    out = []
    for i in iocs.values():
        i["sources"] = sorted(i["sources"])
        host = i["value"].lower() if i["type"] == "domain" else _url_host(i["value"]) if i["type"] == "url" else ""
        i["ips"] = sorted(addrs.get(host, ()))[:12] if host else []
        i["defanged"] = util.defang_url(i["value"]) if i["type"] == "url" else util.defang_host(i["value"])
        i["first_iso"], i["last_iso"] = util.iso(i["first"]), util.iso(i["last"])
        out.append(i)
    order = {"url": 0, "domain": 1, "ip": 2}
    return sorted(out, key=lambda i: (i["benign"], order[i["type"]], i["first"]))
