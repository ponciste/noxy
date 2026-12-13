"""Qubes OS profile: the one switch for everything Qubes-specific, plus what noxy can read about its qube.

Status polling must not start processes (each one would land in the audit log), so everything here reads files
under /proc, /sys, /var/run and /rw. qubesdb-read runs once per noxy process, for the qube's name only.
Paths are module attributes so the tests can point them at fixtures.
"""
import os
import re
import socket
import struct
from pathlib import Path

from . import util

MARK = Path(os.environ.get("NOXY_QUBES_MARK") or "/usr/share/qubes")      # exists in every Qubes VM
SERVICE_DIR = Path("/var/run/qubes-service")                              # qvm-service gates, one file per enabled service
ROUTE = Path("/proc/net/route")
SYS_NET = Path("/sys/class/net")
BTF = Path("/sys/kernel/btf/vmlinux")
RC_LOCAL = Path("/rw/config/rc.local")
VIRTUAL_DNS = ("10.139.1.1", "10.139.1.2")                               # Qubes' virtual resolvers, DNATed by the net qube
GATES = {"noxy-capture": "capture", "noxy-sysmon": "Sysmon"}
DIRECT_NAMES = ("direct", "sys-firewall", "sys-net")                      # exits that use the home connection
_name = {}


def is_qubes():
    """NOXY_PROFILE=qubes|plain forces the profile (tests, odd setups); otherwise the Qubes marker decides."""
    forced = os.environ.get("NOXY_PROFILE", "").lower()
    if forced in ("qubes", "plain"):
        return forced == "qubes"
    return MARK.exists()


def name():
    """This qube's name (qubesdb-read /name, once per process); the hostname if that fails."""
    if "v" not in _name:
        rc, out = util.run(["qubesdb-read", "/name"], timeout=5)
        out = out.strip()
        _name["v"] = out if rc == 0 and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,31}", out) else socket.gethostname()
    return _name["v"]


def gateway():
    """(gateway IPv4, interface) of the default route, or (None, None) when the qube has no net qube.

    On Qubes the default gateway is the address qubesdb publishes as /qubes-gateway: the net qube as noxy sees it."""
    try:
        lines = ROUTE.read_text().splitlines()[1:]
    except OSError:
        return None, None
    best = None
    for line in lines:
        f = line.split()
        if len(f) < 8 or f[1] != "00000000" or f[7] != "00000000":
            continue
        try:
            gw = socket.inet_ntoa(struct.pack("<I", int(f[2], 16)))
            metric = int(f[6])
        except (ValueError, struct.error):
            continue
        if gw != "0.0.0.0" and (best is None or metric < best[0]):
            best = (metric, gw, f[0])
    return (best[1], best[2]) if best else (None, None)


def exit_info(gw, cfg=None):
    """Name and kind of the exit behind a gateway, from config.json "exits": {"10.137.0.10": "sys-vpn-nl"}.

    kind: 'offline' (no gateway), 'direct' (home connection), 'exit' (a named exit qube), 'unnamed'."""
    if not gw:
        return {"name": None, "kind": "offline"}
    exits = (cfg if cfg is not None else util.load_config()).get("exits") or {}
    label = exits.get(gw) if isinstance(exits, dict) else None
    if not isinstance(label, str) or not label.strip():
        return {"name": f"net qube {gw} (unnamed)", "kind": "unnamed"}
    label = util.safe_text(label.strip(), 40)
    return {"name": label, "kind": "direct" if label.lower().startswith(DIRECT_NAMES) else "exit"}


def gates():
    """{'noxy-capture': True/False, 'noxy-sysmon': True/False}: which noxy services dom0 enabled for this qube."""
    return {g: (SERVICE_DIR / g).exists() for g in GATES}


def disposables():
    """vif* interfaces: one per qube (noxy-sketchy disposables) using noxy as its net qube."""
    try:
        return sorted(d.name for d in SYS_NET.iterdir() if d.name.startswith("vif"))
    except OSError:
        return []


def btf():
    return BTF.exists()


def rc_local_utc():
    """True if /rw/config/rc.local sets the time zone to UTC (Qubes pushes dom0's zone at every boot)."""
    try:
        text = RC_LOCAL.read_text(errors="replace")
    except OSError:
        return False
    return bool(re.search(r"(?m)^\s*timedatectl\s+set-timezone\s+(Etc/)?(UTC|UCT|Zulu|Universal)\s*$", text))


def dom0(what, qube=None):
    """dom0 commands noxy shows but never runs: the exit is chosen outside the lab."""
    q = qube or name()
    return {
        "exit": f"qvm-prefs {q} netvm sys-vpn-<cc>",
        "offline": f"qvm-prefs {q} netvm ''",
        "gateway": f"qvm-prefs {q} visible_gateway",
        "capture": f"qvm-service -e {q} noxy-capture",
        "sysmon": f"qvm-service -e {q} noxy-sysmon",
        "kernel": f"qvm-prefs {q} kernel pvgrub2-pvh",
    }[what]


OLD_LABEL = "recorded before Qubes support, not reliable"


def display_egress(label):
    """Egress labels are stored when a case starts and ends. On Qubes, 'home IP (...)' was written by noxy 0.6.0,
    which did not know about Qubes (traffic went through the VPN qube): say so instead of showing it as fact."""
    if label and is_qubes() and label.startswith("home IP ("):
        return f"{label}: {OLD_LABEL}"
    return label


def summary():
    """What the UI needs to switch to Qubes wording."""
    if not is_qubes():
        return None
    q = name()
    return {"name": q, "commands": {k: dom0(k, q) for k in ("exit", "offline", "gateway")}}
