"""Launchers: open a URL in a disposable (optionally with a chosen user agent), open a REMnux container terminal.

Both run as your user, never through a shell (argument lists only), detached so noxy keeps answering, and both are
written to the command log. A URL from a sample is hostile input: only http(s), printable, bounded, and it only ever
goes to qvm-open-in-dvm, or to the noxy.OpenURL service in a new noxy-sketchy disposable (hardening/noxy_openurl.py,
installed in the template; dom0 policy allows it). Live URLs never open in noxy.
"""
import os
import queue
import re
import shlex
import shutil
import subprocess
import threading
import time
from pathlib import Path

from . import control, downloads, qubes, sessions, ti, util

URL_OK = re.compile(r"^https?://[^\s\x00-\x1f\x7f]{1,2000}$", re.I)
UA_OK = re.compile(r"^Mozilla/5\.0 \([A-Za-z0-9 ;:._,/+-]{1,200}\)[A-Za-z0-9 ;:._,/()+-]{0,300}$")   # same as the service
UA_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
# Real Firefox on Windows 10/11 strings (Windows 11 still says NT 10.0), checked 2026-11-18: release 160, the one
# before it, and ESR 153, the line most companies run. Firefox ships every two weeks: override or extend in
# data/config.json, "user_agents": [{"id": "...", "label": "...", "ua": "..."}].
USER_AGENTS = [
    {"id": "win-ff160", "label": "Firefox 160 on Windows 10/11",
     "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0"},
    {"id": "win-ff159", "label": "Firefox 159 on Windows 10/11",
     "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0"},
    {"id": "win-ff153esr", "label": "Firefox ESR 153 on Windows 10/11 (company PCs)",
     "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:153.0) Gecko/20100101 Firefox/153.0"},
]
SERVICE = "noxy.OpenURL"
SERVICE_WAIT = 60          # seconds: a disposable boots in 10 to 30 s; then the service answers
EXIT_HINTS = {
    126: "dom0 refused the call: check the noxy.OpenURL line in /etc/qubes/policy.d/30-noxy.policy (docs/INSTALL.md)",
    127: "the noxy.OpenURL service is not installed in the disposables' template (debian-13-noxy): install it, "
         "then shut the template down (docs/INSTALL.md, 'noxy.OpenURL')",
}
REMNUX_IMAGE = "docker.io/remnux/remnux-distro:noble"
TERMINALS = (["xfce4-terminal", "--title", "{title}", "-x"], ["gnome-terminal", "--title", "{title}", "--"],
             ["x-terminal-emulator", "-T", "{title}", "-e"])


class LaunchError(Exception):
    pass


def clean_url(raw):
    """A URL that may go to a disposable. Domains and bare hosts become https://host/."""
    v = (raw or "").strip()
    if v and "://" not in v and re.fullmatch(r"[A-Za-z0-9.-]{1,253}(:\d{1,5})?", v):
        v = f"https://{v}/"
    if not URL_OK.match(v):
        raise LaunchError("Only http and https URLs open in a disposable.")
    return v


def _detach(cmd, env=None, data=None):
    """Start cmd without a shell, in its own session, and reap it when it exits (both launchers wait for the
    disposable to close). data goes to its stdin, which is then closed."""
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, env=env)
    if data is not None:
        try:
            p.stdin.write(data)
        finally:
            p.stdin.close()
    threading.Thread(target=p.wait, daemon=True).start()
    return p


def _await_service(p, timeout, receiver=None):
    """Wait for noxy.OpenURL's answer: ("opened", text) when it starts Firefox, ("error", text) when it refuses or
    the call fails, ("starting", "") when the disposable is still booting at the timeout. Reaps the process.

    The reader thread keeps reading after the answer: when you close Firefox, the service sends the disposable's
    downloads on the same stream (since 0.19.0), and receiver (downloads.Receiver) writes them to the case folder."""
    lines, errs = queue.Queue(), []

    def read_out():
        with p.stdout:
            while True:
                raw = p.stdout.readline(4096)
                if not raw:
                    break
                if receiver is not None and downloads.is_frame(raw):
                    try:
                        if not receiver.handle(p.stdout, raw):
                            break
                    except Exception:                 # noqa: BLE001  a broken transfer never takes noxy down
                        break
                    continue
                lines.put(raw.decode("utf-8", "replace").strip())
        lines.put(None)

    def read_err():
        with p.stderr:
            for raw in p.stderr:
                if len(errs) < 20:
                    errs.append(raw.decode("utf-8", "replace").strip())

    reader = threading.Thread(target=read_out, daemon=True)
    reader.start()
    p.noxy_reader = reader                           # the CLI waits on it: the downloads arrive when Firefox closes
    threading.Thread(target=read_err, daemon=True).start()
    threading.Thread(target=p.wait, daemon=True).start()
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return "starting", ""
        try:
            line = lines.get(timeout=min(left, 1.0))
        except queue.Empty:
            continue
        if line is None:                              # stdout closed without an answer: the call ended
            try:
                code = p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                return "starting", ""
            time.sleep(0.1)
            detail = "; ".join(e for e in errs if e)
            hint = EXIT_HINTS.get(code, f"the call ended with exit {code}")
            return "error", util.safe_text(hint + (f" ({detail})" if detail else ""), 600)
        if line.startswith("noxy.OpenURL: opening"):
            return "opened", util.safe_text(line, 400)
        if line.startswith("noxy.OpenURL: error:"):
            return "error", util.safe_text(line.split("error:", 1)[1].strip(), 400)


def user_agents():
    """The user agents you can pick: config.json "user_agents" when it holds valid entries, else the defaults."""
    out, seen = [], set()
    for e in util.load_config().get("user_agents") or []:
        if not isinstance(e, dict):
            continue
        i, ua = str(e.get("id") or ""), str(e.get("ua") or "")
        if UA_ID.match(i) and UA_OK.match(ua) and i not in seen:
            seen.add(i)
            out.append({"id": i, "label": util.safe_text(e.get("label") or i, 80), "ua": ua})
    return out or [dict(u) for u in USER_AGENTS]


def find_ua(ua_id):
    for u in user_agents():
        if u["id"] == ua_id:
            return u
    raise LaunchError(f"Unknown user agent '{util.safe_text(ua_id, 40)}'. Choose one of: "
                      + ", ".join(u["id"] for u in user_agents()))


def dvm_template():
    v = str(util.load_config().get("disposable_template") or "noxy-sketchy")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,30}", v):
        raise LaunchError("config.json disposable_template is not a valid qube name.")
    return v


def open_in_dvm(con, raw_url, ua_id=None, source="ui", wait=SERVICE_WAIT, hold=None):
    """Open the URL in a new disposable. Without a user agent: qvm-open-in-dvm (the disposable's own Firefox, as
    configured). With one: the noxy.OpenURL service, which starts Firefox with that user agent; noxy waits for its
    answer (the disposable boots first), so a refusal or a missing service is reported instead of a disposable that
    just disappears.

    hold(p, receiver), when given, is called after the answer: the CLI passes one that waits for the call to end,
    because its process would otherwise exit and take the downloads' reader with it (0.19.2)."""
    if not qubes.is_qubes():
        raise LaunchError("Opening in a disposable needs Qubes OS.")
    url = clean_url(raw_url)
    if not ua_id:
        tool = shutil.which("qvm-open-in-dvm")
        if not tool:
            raise LaunchError("qvm-open-in-dvm is not installed in this qube.")
        cmd, data, text, ua = [tool, url], None, f"qvm-open-in-dvm {url}", None
        note = "started; dom0 policy opens it in a noxy-sketchy disposable"
    else:
        ua = find_ua(ua_id)
        tool = shutil.which("qrexec-client-vm")
        if not tool:
            raise LaunchError("qrexec-client-vm is not installed in this qube.")
        target = f"@dispvm:{dvm_template()}"
        cmd, data = [tool, target, SERVICE], f"{url}\n{ua['ua']}\n".encode()
        text = f"qrexec-client-vm {target} {SERVICE} {url} (user agent {ua['id']})"
        note = f"started; user agent: {ua['ua']}"
    if ua is None:
        try:
            _detach(cmd)
        except OSError as e:
            control.log(con, source, "open in disposable", text, 1, str(e))
            raise LaunchError(f"Could not start {os.path.basename(tool)}: {e}") from e
        control.log(con, source, "open in disposable", text, 0, note)
        return {"started": True, "url": url, "ua": None, "state": "started", "ti": _ti_after_open(con, url, source)}
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
    except OSError as e:
        control.log(con, source, "open in disposable", text, 1, str(e))
        raise LaunchError(f"Could not start {os.path.basename(tool)}: {e}") from e
    try:
        p.stdin.write(data)
        p.stdin.close()
    except OSError:
        pass
    receiver = downloads.receiver_for_open(con, url, ua["id"])
    state, detail = _await_service(p, wait, receiver)
    if state == "error":
        control.log(con, source, "open in disposable", text, 1, detail)
        con.commit()
        raise LaunchError(f"The disposable did not open the URL: {detail}")
    control.log(con, source, "open in disposable", text, 0,
                note if state == "opened" else note + " (disposable still starting when noxy stopped waiting)")
    out = {"started": True, "url": url, "ua": ua, "state": state, "ti": _ti_after_open(con, url, source),
           "downloads_to": str(receiver.dest)}
    if hold is not None:
        hold(p, receiver)                            # the CLI: keep this process (and the call) alive until it ends
    return out


def wait_for_call(p, receiver, poll=1.0):
    """Block until the disposable's call ends (you closed Firefox and the downloads arrived). Returns what arrived.
    A long-running noxy (the web UI) never needs this: its reader thread outlives the request."""
    reader = getattr(p, "noxy_reader", None)
    while reader is not None and reader.is_alive():
        reader.join(poll)
    return list(receiver.rows)


def _ti_after_open(con, url, source="ui"):
    """Queue the automatic threat intel lookups (the URL and its domain). Never stands in the way of opening; when
    nothing is queued, the command log says why (0.17.1: this used to fail silently)."""
    why = None
    try:
        why = ti.auto_blocker(url)
        if why is None:
            cur = sessions.current(con)
            jobs = ti.on_open(con, url, cur["id"] if cur else None)
            con.commit()
            ti.poke()
            if jobs:
                return {"queued": True}
            why = "nothing queued"
    except Exception as e:                       # noqa: BLE001  the URL is open; report, do not raise
        why = f"error: {type(e).__name__}: {e}"
    if why not in ti.AUTO_BY_CHOICE:             # off or no key: your choice, shown in the threat intel section
        try:
            control.log(con, source, "threat intel", f"automatic lookups for {url}", 1, why)
        except Exception:                        # noqa: BLE001
            pass
    return {"queued": False, "why": why, "logged": why not in ti.AUTO_BY_CHOICE}


RC_FILE = Path(".config/remnux/bash_aliases")      # your shortcuts (start-ghidra, ll ...), relative to home


def case_slug(name):
    s = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")[:48]
    return s or "scratch"


def case_folder(case_name, home=None):
    """~/cases/<case>: the one folder per case, shared with the REMnux container and holding dropped/ copies."""
    return Path(home or Path.home()) / "cases" / case_slug(case_name)


def case_folder_from_path(raw, home=None):
    """A folder you typed (`remnux ~/cases/phish-7/`): the case folder it names, or None when it is not one.
    Only ~/cases/<case> (or a folder below it, which maps to its case): the container gets root over what it mounts."""
    home = Path(home or Path.home())
    p = Path(os.path.expanduser(str(raw))) if not str(raw).startswith("~") else home / str(raw)[2:]
    try:
        rel = p.resolve(strict=False).relative_to((home / "cases").resolve(strict=False))
    except ValueError:
        return None
    if not rel.parts or rel.parts[0] in (".", ".."):
        return None
    return home / "cases" / rel.parts[0]


def remnux_plan(case_name, home=None, folder=None):
    """The case folder and the podman command, for showing and for running.

    Rootless podman maps container root to you, so the container runs as root: it reads and writes the private case
    folder as you, without the 14 GB ID-mapped image copy that --userns=keep-id would make. The display socket goes
    in read-only so GUI tools (Ghidra) open; your shortcut file is loaded if it exists."""
    home = Path(home or Path.home())
    folder = Path(folder) if folder else case_folder(case_name, home)
    display = os.environ.get("DISPLAY") or ":0"
    cmd = ["podman", "run", "--rm", "-it", "-u", "0", "-e", f"DISPLAY={display}",
           "-v", "/tmp/.X11-unix:/tmp/.X11-unix:ro"]
    rc = home / RC_FILE
    if rc.is_file():
        cmd += ["-v", f"{rc}:/root/.noxy-rc:ro"]
    cmd += ["-v", f"{folder}:/root/files:Z", "-w", "/root/files", REMNUX_IMAGE, "bash"]
    if rc.is_file():
        cmd += ["--rcfile", "/root/.noxy-rc"]
    return {"folder": str(folder), "command": cmd, "text": shlex.join(cmd), "rc": str(rc) if rc.is_file() else None}


def _terminal(title):
    for tpl in TERMINALS:
        if shutil.which(tpl[0]):
            return [x.format(title=title) for x in tpl]
    return None


def remnux_terminal(con, case_name, home=None, source="ui", folder=None):
    plan = remnux_plan(case_name, home, folder)
    if not shutil.which("podman"):
        raise LaunchError("podman is not installed: see docs/INSTALL.md, step 1.")
    term = _terminal(f"REMnux: {util.safe_text(case_name, 60)}")
    if not term:
        raise LaunchError("No terminal emulator found (xfce4-terminal, gnome-terminal). Copy the command instead.")
    Path(plan["folder"]).mkdir(parents=True, exist_ok=True, mode=0o700)
    env = dict(os.environ)
    env.setdefault("DISPLAY", ":0")                  # the user service may start without one; Qubes GUI is :0
    try:
        _detach(term + plan["command"], env=env)
    except OSError as e:
        control.log(con, source, "REMnux terminal", plan["text"], 1, str(e))
        raise LaunchError(f"Could not open a terminal: {e}") from e
    control.log(con, source, "REMnux terminal", plan["text"], 0, f"terminal opened; case folder {plan['folder']}")
    return dict(plan, started=True)
