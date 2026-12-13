# Using noxy

noxy runs in the noxy qube. Open **http://127.0.0.1:8669/** in its browser. All times are UTC.

## A case, step by step

1. **Check the lab.** The **lab** tab lists problems first, each with its fix. The top right shows your exit qube and public address.
2. **Start a case.** **cases** tab, the **+** icon, give it a name. noxy now records everything the qube does.
3. **Work.** Read the repository or the sample in a terminal or editor, never run it. To see a live page, use the globe icon in the case header: it opens the URL in a throwaway disposable, as is or as Windows Firefox. Close Firefox when you are done: whatever it downloaded comes back to the case.
4. **Watch.** The case page updates every 15 s. Findings come first, then one section at a time: **processes**, **network**, **files**, **indicators**, **threat intel**, **notes**. Click any row for its details and the raw evidence.
5. **Look closer.**
   - The **shield** next to a URL, domain, address or file looks it up in VirusTotal. The URL you open in a disposable is looked up on its own.
   - The **pin** keeps an indicator on top of every list and in the **pinned** tab.
   - The **terminal** icon in the case header opens the REMnux container in the case folder.
6. **Finish.** **end case** (red), then the **download** icon: PDF report, CSV or JSON. Move the export out of the qube with `qvm-copy`.

## Where things are

| Path | What |
|---|---|
| `~/cases/<case>/dropped/` | copies of the files the case created, under their original path, with `MANIFEST.csv` |
| `~/cases/<case>/downloads/` | files a disposable downloaded, with `MANIFEST.csv` |
| `~/noxy/data/exports/` | case exports and backups |
| `~/noxy/data/config.json` | settings (below) |

Dropped and downloaded files are hostile: mode 0600, never executable, never opened by noxy. Analyse them in the REMnux container, then remove the case folder.

## Commands

Every command runs in the noxy qube, from `~/noxy`, as `python3 noxy.py <command>`. Only the ones marked sudo need it. `python3 noxy.py <command> -h` shows every option.

| Command | What it does |
|---|---|
| **Setup** | |
| `setup lab` (sudo) | auditd rules, packet capture, noxy group. `--dry-run` previews |
| `setup sysmon` (sudo) | Sysmon for Linux, for file creation |
| `setup sysmon-check` (sudo) | checks after every boot that Sysmon records, restarts it if not |
| `setup remnux` | pulls the REMnux image, writes your container shortcuts |
| `setup service` | starts noxy now and at every login. `--remove` undoes it |
| **Cases** | |
| `session start NAME` | start a case. `--at 15m` backdates it |
| `session note TEXT` | add a note to the open case |
| `session end` | end the open case |
| `session list` | list all cases |
| `refresh` | read new evidence now |
| `report` | findings of a case in the terminal |
| **Disposables and REMnux** | |
| `open URL` | open a URL in a new disposable. `--ua ID` as Windows Firefox (waits for its downloads), `--list` shows the IDs |
| `remnux [CASE]` | REMnux container in a case folder: the open case, a name, an id or `~/cases/<case>/`. `--print` shows the command |
| **Threat intel** | |
| `ti key` | set the VirusTotal API key |
| `ti lookup VALUE` | look up a URL, domain, address or hash |
| `ti submit URL` | have VirusTotal visit a URL (asks first) |
| `ti status` / `ti cancel` | the queue / empty it |
| **Exports** | |
| `export` | export a case. `--format pdf`, `csv`, `json` or `all` |
| `backup` / `import FILE` | the whole database in one zip / restore it |
| **Lab** | |
| `status` | the lab checks in the terminal |
| `capture start\|stop\|restart` | the packet capture (a stop shows as a gap in the case) |
| `wipe` (sudo) | delete the collected telemetry. Refuses while a case is open, `--dry-run` previews |
| `disk` | disk use of the lab |
| `log` | commands noxy has run |
| `serve` | run noxy in a terminal instead of as a service |

## Settings

`~/noxy/data/config.json`, all optional. Restart noxy after a change (the button at the top right).

| Key | Example | What |
|---|---|---|
| `exits` | `{"10.137.0.x": "sys-vpn-nl"}` | names your exit qubes by the gateway noxy sees ([INSTALL](INSTALL.md#10-egress-dom0)) |
| `user_agents` | `[{"id": "win-ff161", "label": "...", "ua": "Mozilla/5.0 (...)"}]` | the Windows Firefox list for disposables |
| `copy_dropped` | `true` | copy dropped files into the case folder (also in settings) |
| `pcap_retention_days`, `pcap_max_gb` | `7`, `5` | how long and how much packet capture to keep |
| `ti` | `{"auto": true, "url_lookup": "hash", "benign": ["mycorp.example"]}` | threat intel: automatic lookups, hash or full URL, domains to skip. A premium key can raise `per_minute` and `per_day` |

The VirusTotal key is not in this file: set it in the threat intel tab or with `ti key`.

## Updating

Copy the new `noxy-<version>.zip` into `~/noxy`, check its SHA-256 against the release page, then:

```bash
python3 update-code.py --dry-run
python3 update-code.py
```

Your data is never touched; replaced files are kept in `.previous-versions/`. Each release note ends with **Ops impact**: anything the template, policy or disposables need too.
