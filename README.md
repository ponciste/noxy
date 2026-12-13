<p align="center"><img src=".github/banner.png" alt="noxy, lab companion for Qubes OS"></p>

<p align="center">
  <a href="https://github.com/ponciste/noxy/actions/workflows/ci.yml"><img src="https://github.com/ponciste/noxy/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ponciste/noxy/releases"><img src="https://img.shields.io/github/v/release/ponciste/noxy?display_name=tag" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/ponciste/noxy" alt="License"></a>
  <img src="https://img.shields.io/badge/platform-Qubes%20OS%204.3-3FD45A" alt="Platform: Qubes OS 4.3">
  <img src="https://img.shields.io/badge/python-3.13%2C%20stdlib%20only-blue" alt="Python 3.13, standard library only">
</p>

A lab companion for Qubes OS. Record a case and prove what ran, what was dropped and what went over the wire. Open phishing URLs in throwaway disposables, clone suspicious repositories safely, and keep the evidence. Built on auditd, Sysmon for Linux and packet capture, with a REMnux container for analysis.

![noxy case page](docs/screenshots/case.png)

## What it does

| | |
|---|---|
| **Lab status** | Which exit qube you are on, and whether auditd, capture and Sysmon are recording. Every problem comes with its fix. |
| **Processes** | Every execution, connection and persistence write, as a tree, with explainable noise filtering. |
| **Files** | Every file created, copied into the case folder before a sample can delete it. |
| **Network** | DNS, HTTP, TLS names and bytes per connection, for noxy and each disposable. |
| **Disposables** | Open any URL in a throwaway disposable, as is or as Windows Firefox. Its traffic and its downloads land in the case. |
| **Threat intel** | VirusTotal lookups by hash, automatic for the URL you open, a click for anything else. |
| **Exports** | PDF report, CSV or JSON, indicators defanged. |

## Screenshots

| processes | network |
|---|---|
| ![processes](docs/screenshots/processes.png) | ![network](docs/screenshots/net.png) |
| **files** | **threat intel** |
| ![files](docs/screenshots/files.png) | ![threat intel](docs/screenshots/intel.png) |
| **lab** | |
| ![lab](docs/screenshots/lab.png) | |

<sub>A synthetic demo case: an npm lure, and a disposable opening a fake invoice page that drops a zip. Threat intel results and engine names are made up.</sub>

## Install

Qubes OS 4.3, a Debian 13 template and a VPN qube with a kill switch. Python standard library only: no pip, no npm, no build step.

Step by step, with checks: **[docs/INSTALL.md](docs/INSTALL.md)**. Release zips and their SHA-256 are on the [Releases](https://github.com/ponciste/noxy/releases) page; commits and tags are signed.

## Use

Open **http://127.0.0.1:8669/** in the noxy qube. A case, step by step, and every command: **[docs/USAGE.md](docs/USAGE.md)**.

## What noxy is not

- **Not a sandbox.** It never runs, imports or installs anything from a sample. Live URLs open only in disposables.
- **Not a SIEM or EDR.** It watches one qube and its disposables, for the length of a case.
- **Not networked.** It listens on 127.0.0.1 only. Its only outbound calls are optional: a public IP check and the VirusTotal lookups you allow.

## Security

- Per-launch token, Host and Origin checks, strict CSP. Everything noxy shows comes from samples, so it is rendered as text only.
- Runs as your user, never root. What needs root is a sudo command, never a button (for example, wiping the telemetry: `sudo python3 noxy.py wipe`).
- Downloads and dropped files are kept private (0600), never executable, never opened.

## License

[MIT](LICENSE). Bundled fonts (IBM Plex Mono, VT323): SIL Open Font License. Not affiliated with Qubes OS, REMnux, Microsoft or VirusTotal.
