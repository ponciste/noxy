# Install on Qubes OS

From a fresh Qubes OS 4.3 install (built and tested on 4.3.2) to a working noxy: a Debian 13 analysis qube behind a VPN qube, with throwaway browser disposables that use noxy as their gateway.

```mermaid
flowchart LR
  dvm["noxy-sketchy disposables<br/>live URLs, destroyed on close"] --> noxy
  subgraph noxy["noxy (Debian 13 AppVM)"]
    app["noxy web app + CLI"]
    ev["auditd, packet capture, Sysmon"]
    rx["REMnux container"]
  end
  noxy --> vpn["sys-vpn-&lt;cc&gt;<br/>VPN, kill switch"] --> fw["sys-firewall"] --> net["sys-net"]
```

The VPN qube is the only way out for noxy and its disposables. The dom0 policy decides what moves between qubes: links from noxy open only in noxy-sketchy disposables, files leave noxy only after a dom0 confirmation, nothing leaves the disposables.

**Where each command runs:** **T** is a terminal in the template `debian-13-noxy`, **N** a terminal in the `noxy` qube, **dom0** a dom0 terminal. The names (`noxy`, `debian-13-noxy`, `noxy-sketchy`, `sys-vpn-<cc>`) are the defaults the docs use; any names work.

## What you need

- Qubes OS 4.3 with the `debian-13-xfce` template (missing? in dom0: `qvm-template install debian-13-xfce`)
- a VPN qube with a kill switch (any provider; one qube per exit country, named `sys-vpn-<cc>`). noxy reports on it but never sets it up.
- about 60 GB for the noxy qube (the REMnux image is 14 GB, plus captures)
- the noxy release zip from the repository's Releases page, downloaded in any qube. Check it there first: `sha256sum noxy-<version>.zip` must match the release page.

## 1. Template and packages (dom0, then T)

```bash
qvm-template list --installed | grep -q debian-13-xfce || qvm-template install debian-13-xfce   # dom0
qvm-clone debian-13-xfce debian-13-noxy && qvm-run debian-13-noxy xfce4-terminal                 # dom0
```

```bash
sudo apt update                                                                      # T
sudo apt install -y auditd tcpdump tshark ufw rsyslog logrotate git python3 \
  wget curl iputils-ping traceroute bind9-dnsutils whois netcat-openbsd file xxd binutils jq \
  libimage-exiftool-perl 7zip unzip yara podman pipx
sudo apt purge -y tumbler            # no thumbnails of samples
```

tshark asks about non-root capture: answer **No**.

## 2. noxy setup lab (T)

Copy the zip in from the qube you downloaded it in: `qvm-copy noxy-<version>.zip`, pick `debian-13-noxy`. Then:

```bash
mkdir -p /tmp/noxy-rel && cd /tmp/noxy-rel && unzip -q ~/QubesIncoming/*/noxy-*.zip && cd noxy
sha256sum -c SHA256SUMS --quiet && echo ALL OK
python3 -m unittest discover -s tests          # all must pass
sudo python3 noxy.py setup lab --dry-run       # preview
sudo python3 noxy.py setup lab                 # noxy group, audit rules, capture unit, polkit, UTC
```

What `setup lab` changes:

| Area | Change | Why |
|---|---|---|
| Group | creates `noxy`, adds your account | read access to logs and captures without running noxy as root |
| Packages | installs `auditd`, `tcpdump` if missing | evidence sources |
| Time | `Etc/UTC` | everything lines up with your SIEM and EDR |
| Audit rules | `/etc/audit/rules.d/noxy.rules`: execve/execveat (key `exec`), IPv4/IPv6 `connect` (key `net`), writes to persistence locations (key `persist`, `~/.ssh` also on read), VS Code user settings (key `editor`) | "did anything run?" |
| Audit log | `auditd.conf`: `log_group = noxy`, 10 x 50 MB, rotate; `/var/log/audit` 0750 group noxy | noxy reads it as your user |
| Capture | `noxy-capture.service`: `tcpdump -i any`, one file per 10 minutes in `/var/lib/noxy/pcap`, noxy's own UI port left out | "what did it say on the wire?" |
| Capture control | `/etc/polkit-1/rules.d/50-noxy.rules`: the noxy group may start, stop and restart `noxy-capture.service` only | `noxy.py capture start|stop|restart`; every stop shows as a coverage gap |

## 3. Capture: gate, UTC, readable files (T)

```bash
sudo mkdir -p /etc/systemd/system/noxy-capture.service.d
printf '[Unit]\nConditionPathExists=/var/run/qubes-service/noxy-capture\n' \
  | sudo tee /etc/systemd/system/noxy-capture.service.d/qubes-gate.conf
printf '[Service]\nEnvironment=TZ=UTC\n' | sudo tee /etc/systemd/system/noxy-capture.service.d/utc.conf
sudo usermod -g noxy tcpdump         # capture files land in group noxy
```

The gate keeps the capture off in every other qube that uses this template (the disposables included); dom0 turns it on for noxy in step 8.

## 4. Kernel hardening (T)

```bash
sudo python3 hardening/vm_harden.py system --only sysctl
```

Writes `/etc/sysctl.d/90-noxy.conf`: restricted `dmesg` and kernel pointers, ptrace limited to parents, no unprivileged BPF, no core dumps of setuid programs, no ICMP redirects or source routing, reverse-path filtering. On Qubes the other `system` steps refuse to run: dom0 owns the network, firewall and time zone.

## 5. Sysmon for Linux (T)

File creation anywhere (Sysmon Event ID 11). The template reaches the internet only through the Qubes update proxy:

```bash
sudo env https_proxy=http://127.0.0.1:8082 wget -O /tmp/ms.deb \
  https://packages.microsoft.com/config/debian/13/packages-microsoft-prod.deb
dpkg-deb --info /tmp/ms.deb | head -8          # must be packages-microsoft-prod
sudo dpkg -i /tmp/ms.deb && sudo rm /tmp/ms.deb
sudo apt update && sudo apt install -y sysmonforlinux
sudo python3 noxy.py setup sysmon              # its self-test fails here (Qubes kernel): expected
sudo mkdir -p /etc/systemd/system/sysmon.service.d
sudo tee /etc/systemd/system/sysmon.service.d/qubes.conf > /dev/null << 'EOF'
[Unit]
ConditionPathExists=/var/run/qubes-service/noxy-sysmon
[Service]
ExecStartPre=-/usr/bin/rm -f /opt/sysinternalsEBPF/offsets.json
EOF
```

What `setup sysmon` changes: `/etc/noxy/sysmon.xml` (file creation only; home folders, `/tmp`, `/var/tmp`, `/dev/shm`, `/etc`, `/opt`, `/usr/local`, `/srv`, `/var/www`, cron and systemd unit folders; browser, desktop and editor caches skipped at the source), `/etc/rsyslog.d/30-noxy-sysmon.conf` (events to `/var/log/noxy/sysmon.log`, kept out of syslog) and `/etc/logrotate.d/noxy-sysmon` (10 x 50 MB).

## 6. Debian kernel (T)

The Qubes VM kernel has no BTF, so Sysmon would start and record nothing. noxy boots Debian's kernel instead:

```bash
sudo apt install -y linux-image-amd64 grub2-common qubes-kernel-vm-support
sudo mkdir -p /boot/grub && sudo grub-mkconfig -o /boot/grub/grub.cfg
```

## 7. Clean and close the template (T)

```bash
sudo systemctl daemon-reload
sudo systemctl stop noxy-capture sysmon
sudo rm -f /var/lib/noxy/pcap/* /var/log/noxy/sysmon.log* /opt/sysinternalsEBPF/offsets.json
cd ~ && rm -rf /tmp/noxy-rel ~/QubesIncoming
sudo poweroff
```

## 8. Create the noxy qube (dom0)

```bash
sudo qubes-dom0-update grub2-xen-pvh
qvm-create --template debian-13-noxy --label red noxy
qvm-prefs noxy netvm ''
qvm-prefs noxy vcpus 4
qvm-prefs noxy maxmem 8000
qvm-volume resize noxy:private 60G
qvm-prefs noxy kernel pvgrub2-pvh
qvm-service -e noxy noxy-capture
qvm-service -e noxy noxy-sysmon
qvm-appmenus --update noxy
```

## 9. noxy home (N)

Copy the zip into noxy the same way (`qvm-copy`, pick `noxy`), then:

```bash
cd ~ && unzip -q ~/QubesIncoming/*/noxy-*.zip && rm -rf ~/QubesIncoming
cd ~/noxy && sha256sum -c SHA256SUMS --quiet && echo ALL OK
mkdir -p ~/.config/Code/User ~/.config/systemd/user ~/.config/autostart ~/.local/bin ~/.ssh && chmod 700 ~/.ssh
python3 hardening/vm_harden.py user            # VS Code, npm and git settings that never run a sample's code
python3 noxy.py setup service                  # starts noxy now and at every login
sudo tee -a /rw/config/rc.local > /dev/null << 'EOF'
timedatectl set-timezone Etc/UTC
EOF
sudo chmod +x /rw/config/rc.local
sudo python3 noxy.py setup sysmon-check        # at every boot: is Sysmon recording? restart it if not
```

The folders must exist before the first boot with the audit rules: a watch on a missing folder stops auditd. `rc.local` puts UTC back after Qubes applies dom0's time zone at boot.

Sysmon can start before the qube is ready and then run without recording anything. `setup sysmon-check` puts a small check in `/rw/config` and starts it from `rc.local` about 30 s after boot: it writes a hidden test file in `/tmp`, waits for it in Sysmon's log, and restarts Sysmon if it is missing (three tries). The lab page shows the result on its **file creation (Sysmon)** line. A build from before noxy 0.20.0 has a `systemctl restart sysmon` line in `rc.local`: the command removes it.

Open **http://127.0.0.1:8669/** in noxy's browser.

## 10. Egress (dom0)

Build your VPN qube first, then:

```bash
qvm-prefs noxy netvm sys-vpn-<cc>
```

Name the exits so the lab page can tell a VPN from a direct connection. In `~/noxy/data/config.json`:

```json
{"exits": {"10.137.0.x": "sys-vpn-nl", "10.137.0.y": "sys-vpn-us", "10.137.0.z": "sys-firewall"}}
```

Replace `x`, `y` and `z` with the gateway noxy sees while connected to each net qube: read it on the lab page, or in dom0 `qvm-prefs noxy visible_gateway`. Restart noxy (button at the top right) after editing.

## 11. dom0 policy

`/etc/qubes/policy.d/30-noxy.policy`. The rule: nothing leaves the disposables and nothing reaches them except the URL noxy opens; files enter noxy from one qube you name, and leave it only after a dom0 confirmation.

dom0 has no clipboard from other qubes, so write the file in noxy, then pull it and read it before installing:

```bash
qvm-run --pass-io noxy 'cat ~/30-noxy.policy' > /tmp/30-noxy.policy    # dom0
less /tmp/30-noxy.policy && sudo cp /tmp/30-noxy.policy /etc/qubes/policy.d/
```

Replace `<transfer-qube>` with the qube you download noxy releases and samples in.

```
# Disposables (noxy-sketchy carries the tag noxy-lab, its disposables inherit it): nothing in, nothing out
qubes.Filecopy        *  @tag:noxy-lab    @anyvm                deny
qubes.OpenInVM        *  @tag:noxy-lab    @anyvm                deny
qubes.OpenURL         *  @tag:noxy-lab    @anyvm                deny
noxy.OpenURL          *  @tag:noxy-lab    @anyvm                deny
qubes.ClipboardPaste  *  @tag:noxy-lab    @anyvm                deny
qubes.ClipboardPaste  *  @anyvm           @tag:noxy-lab         deny
qubes.Filecopy        *  @anyvm           @tag:noxy-lab         deny

# Links and files from noxy open only in a new noxy-sketchy disposable
qubes.OpenURL         *  noxy             @dispvm               allow target=@dispvm:noxy-sketchy
qubes.OpenURL         *  noxy             @anyvm                deny
qubes.OpenInVM        *  noxy             @dispvm               allow target=@dispvm:noxy-sketchy
qubes.OpenInVM        *  noxy             @anyvm                deny
noxy.OpenURL          *  noxy             @dispvm:noxy-sketchy  allow
noxy.OpenURL          *  @anyvm           @anyvm                deny

# Into noxy: files from one qube, confirmed; nothing opens in noxy from elsewhere
qubes.Filecopy        *  <transfer-qube>  noxy                  ask
qubes.Filecopy        *  @anyvm           noxy                  deny
qubes.OpenURL         *  @anyvm           noxy                  deny
qubes.OpenInVM        *  @anyvm           noxy                  deny

# Out of noxy: text exports only, each one confirmed
qubes.Filecopy        *  noxy             @anyvm                ask
```

- `@dispvm:<name>` does not match as a source, which is why the disposables are matched by their tag.
- Lines are read top to bottom and the first match wins; `30-` sorts before the default `90-` files, so these win over them.
- The global clipboard to and from noxy keeps the Qubes default (Ctrl+Shift+C, Ctrl+Shift+V): convenient for indicators and notes. Add `qubes.ClipboardPaste * @anyvm noxy deny` and `qubes.ClipboardPaste * noxy @anyvm deny` to close it too.
- Downloads from disposables need no line: they come back on the `noxy.OpenURL` call noxy makes ([USAGE](USAGE.md)).

## 12. noxy-sketchy disposables (dom0)

```bash
qvm-create --template debian-13-noxy --label red --property template_for_dispvms=True noxy-sketchy
qvm-tags noxy-sketchy add noxy-lab
qvm-prefs noxy default_dispvm noxy-sketchy
qvm-shutdown --wait noxy
qvm-prefs noxy provides_network true
qvm-prefs noxy-sketchy netvm noxy
qvm-firewall noxy-sketchy reset
qvm-firewall noxy-sketchy add drop dst4=10.0.0.0/8
qvm-firewall noxy-sketchy add drop dst4=172.16.0.0/12
qvm-firewall noxy-sketchy add drop dst4=192.168.0.0/16
qvm-firewall noxy-sketchy add drop dst4=169.254.0.0/16
qvm-firewall noxy-sketchy del --rule-no 0
qvm-firewall noxy-sketchy add accept
qvm-firewall noxy-sketchy add --before 0 accept specialtarget=dns
qvm-features noxy-sketchy appmenus-dispvm 1 && qvm-appmenus --update noxy-sketchy
```

noxy is the disposables' gateway, so their traffic passes its capture before it reaches the VPN; switching noxy's exit moves them with it. The firewall keeps them off private ranges (noxy's UI and your LAN included); the DNS rule comes first or nothing resolves.

In noxy-sketchy itself (start it once from the Q menu, under Templates): create the same home folders as step 9, install uBlock Origin in Firefox, `sudo poweroff`.

## 13. noxy.OpenURL: Windows user agent and downloads

Optional. Without it, "open in disposable" works only "as is" (the disposable's own Firefox), and files the disposable downloads stay in it.

1. In noxy: `qvm-copy-to-vm debian-13-noxy ~/noxy/hardening/noxy_openurl.py`.
2. In the template (dom0: `qvm-run -a debian-13-noxy xfce4-terminal`): compare `sha256sum ~/QubesIncoming/noxy/noxy_openurl.py` with `grep noxy_openurl ~/noxy/SHA256SUMS` in noxy, then:

   ```bash
   sudo install -m 0755 -o root -g root ~/QubesIncoming/noxy/noxy_openurl.py /etc/qubes-rpc/noxy.OpenURL
   rm -r ~/QubesIncoming/noxy
   ```

3. dom0: `qvm-shutdown --wait debian-13-noxy`. A disposable starts from the template as it was at its last shutdown. Restart noxy when convenient.
4. The policy lines are already in step 11.
5. Check, in noxy with a case open: `python3 noxy.py open http://httpbin.org/headers --ua win-ff153esr`. The page shows the Windows user agent, and the case's HTTP view shows the same header.
6. Check downloads: open `https://httpbin.org/bytes/1024` the same way, then close Firefox. `ls -l ~/cases/<case>/downloads/` shows a 1024-byte file (mode `-rw-------`), and the case's files section lists it under downloads.

| noxy says | Fix |
|---|---|
| dom0 refused the call | the `noxy.OpenURL` policy line is missing, misspelt (case matters) or below a broader deny |
| not installed in the disposables' template | steps 1 to 3: check `ls -l /etc/qubes-rpc/noxy.OpenURL` in the template, then shut it down |
| runs only in a disposable | the policy target is not `@dispvm:noxy-sketchy` |

The service refuses to run outside a disposable. After a noxy update that changes `noxy_openurl.py` (the changelog says so), repeat steps 1 to 3.

## 14. REMnux container (N)

Optional: the full REMnux toolset in a throwaway container, opened in a case folder.

```bash
python3 noxy.py setup remnux --dry-run     # preview
python3 noxy.py setup remnux               # pull the image (capture paused), write your container shortcuts
python3 noxy.py remnux                     # check: a terminal with the container, in the open case's folder
```

The pull is about 6 GB and resumes if it stops. The shortcuts file `~/.config/remnux/bash_aliases` (`start-ghidra`, `ll`) is written once and then yours: noxy never overwrites it. If your `~/.bashrc` still has a `remnux()` function from an older build, `setup remnux` says so: remove it, `noxy.py remnux` replaces it.

## 15. Baseline (dom0)

```bash
qvm-shutdown --wait noxy && qvm-clone noxy noxy-baseline
```

Roll back: `qvm-remove noxy && qvm-clone noxy-baseline noxy`.

## Check the build

| Check | Where | Command | Expected |
|---|---|---|---|
| Kernel | N | `uname -r; ls /sys/kernel/btf/vmlinux` | a Debian kernel; the file exists |
| auditd | N | `sudo auditctl -s \| grep enabled` | `enabled 1` |
| Services | N | `systemctl is-active auditd noxy-capture sysmon` | `active` three times |
| Sysmon | N | `echo hi > /tmp/p.txt; sleep 3; sudo grep -c p.txt /var/log/noxy/sysmon.log` | `1` |
| Sysmon after a reboot | N | lab page, file creation (Sysmon), a minute after boot | `recording (checked at boot)` |
| Capture files | N | `ls -l /var/lib/noxy/pcap/; date -u` | group `noxy`, names in UTC |
| Gates | a noxy-sketchy disposable | `systemctl is-active noxy-capture sysmon` | `inactive` twice |
| Public IP | N | `curl -s -m 10 https://api.ipify.org` | the VPN's address |
| DNS leak | N | `dig +short whoami.akamai.net` | the VPN's resolver |
| Kill switch | VPN qube, then N | take the tunnel down, then `curl` in N | times out |
| LAN | N | `curl -m 5 http://<your router>` | fails |
| Disposable reach | a disposable | `curl -m 5 http://<noxy's gateway>:8669` and your router | both fail (exit 7) |
| Policy: links | N | `qvm-open-in-dvm https://example.com` | opens in noxy-sketchy |
| Policy: other qubes | N | `qvm-open-in-vm <another qube> https://example.com` | refused |
| Policy: files out | N | `qvm-copy /tmp/t.txt` | dom0 asks |
| Policy: disposables | a disposable | `qvm-copy /tmp/x` | refused |
| Policy: files into noxy | any qube but `<transfer-qube>` | `qvm-copy /tmp/x`, pick noxy | refused |
| Downloads | N | step 13, check 6 | the file in `downloads/` |
| UTC | N | `timedatectl \| grep zone` | `Etc/UTC` |
| noxy | N | lab page | no `fail` |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| auditd inactive, `audit-rules.service` failed | a watch on a missing folder (`~/.config/Code/User`) aborts augenrules | create the folders (step 9) |
| journal and logs in local time | Qubes sets dom0's time zone at every boot | the rc.local lines (step 9) |
| Sysmon running, no file events | Qubes kernel (no BTF), or a stale `offsets.json` from it | step 6 and the `ExecStartPre` line in step 5 |
| Sysmon catches nothing after boot | it starts before the system is ready | the boot check (step 9); by hand: `sudo systemctl restart sysmon` |
| `setup sysmon` refuses Debian | it expects Ubuntu unless Sysmon is installed | install `sysmonforlinux` first (step 5) |
| UI: "Permission denied" on capture files | tcpdump hands files to its own group | `usermod -g noxy tcpdump` (step 3) |
| capture file names an hour off | the capture starts before rc.local sets UTC | the `TZ=UTC` drop-in (step 3) |
| policy deny on disposables ignored | `@dispvm:<name>` is not valid as a source | the `noxy-lab` tag (steps 11, 12) |
| lab: `noxy group: not active for this login` | group membership is read at login | restart the qube |
| lab: `capture: not running` | | `systemctl status noxy-capture`, `journalctl -u noxy-capture -n 30` |
| "no exec/net records with noxy keys" | rules not loaded | `sudo augenrules --load`, then `sudo auditctl -l` lists `-k exec` and `-k net` |
| web UI "server unreachable" | | `systemctl --user status noxy`, `journalctl --user -u noxy -n 50` |
| port 8669 busy | | `python3 noxy.py setup service --port 8670` |
| container pull is slow | free VPN servers | let it run; `podman pull` resumes |
| mitmproxy missing | not in Debian 13 | `pipx install mitmproxy`, or use the REMnux container |

## Without Qubes

noxy also runs in a plain Debian or Ubuntu VM (`NOXY_PROFILE=plain` is picked automatically outside Qubes): `setup lab`, `setup sysmon` and `setup service` as above, with the in-VM WireGuard kill switch (`noxy.py vpn`) and `hardening/vm_harden.py system` for the firewall. It is covered by the tests but not used or supported: the disposables, exit qubes and dom0 policy are what make the lab safe.

## Uninstall

```bash
python3 ~/noxy/noxy.py setup service --remove                   # N
rm -rf ~/noxy ~/cases                                           # back up first if you want the data
qvm-remove noxy noxy-sketchy noxy-baseline                      # dom0: or simply remove the qubes
qvm-remove debian-13-noxy
sudo rm /etc/qubes/policy.d/30-noxy.policy
```
