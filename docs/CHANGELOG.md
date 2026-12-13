# Changelog

## 0.20.4 (2026-12-13)

- Tests: systemd's `INVOCATION_ID` is cleared for every test. GitHub's runner is a systemd service, so one test thought noxy ran as the user service and failed in CI.

Ops impact: none.

## 0.20.3 (2026-12-13)

Leaner docs.

- README rebuilt: banner, badges, what noxy does in one table, screenshots, what it is not.
- USAGE rewritten: a case step by step in the web UI, every command in one table, settings, updating.
- SCOPE, DESIGN and CONTRIBUTING removed; the essentials are in the README.
- INSTALL: example gateway addresses are placeholders.
- CI: the tests run on every push.

Ops impact: none. The updater retires the three removed docs.

## 0.20.2 (2026-12-13)

First public release.

- Records a case in a Debian 13 qube on Qubes OS 4.3: executions, connections and persistence (auditd), file creation (Sysmon for Linux), DNS, HTTP, TLS names and bytes per connection (packet capture).
- Opens URLs in throwaway disposables, as is or as Windows Firefox; their traffic is labelled in the case and their downloads come back to the case folder.
- Copies dropped files into the case folder; opens the REMnux container there.
- VirusTotal lookups by hash; pins; PDF, CSV and JSON exports.
- Checks the lab after every boot, including whether Sysmon really records.
