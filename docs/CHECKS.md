# Check reference

Yata Guard ships **54 security checks** in ten categories. Scans are read-only: every check only reads files, configuration and process state. Findings carry plain-language guidance, and supported fixes can be applied explicitly through the desktop app or `yata-cli fix <ID>`.

> This file is generated from the check registry. Regenerate it with `python3 scripts/gen-checks-doc.py` after changing a check.

## Summary

| ID | Check | Category | Severity | Runs as |
| --- | --- | --- | --- | --- |
| `MAL-801` | Hidden executables and scripts | Malware | High | normal user |
| `MAL-802` | Malware and miner process indicators | Malware | Critical | normal user |
| `MAL-803` | Signature scan of high-risk folders | Malware | High | normal user |
| `MAL-804` | YARA rules for high-risk files | Malware | High | normal user |
| `MAL-805` | Ransomware notes and encrypted files | Malware | Critical | normal user |
| `MAL-806` | Bloatware and telemetry services | Malware | Low | normal user |
| `EXP-1001` | Kernel attack-surface switches | Exposure | High | normal user |
| `EXP-1002` | Polkit authorization rules | Exposure | High | administrator |
| `EXP-1003` | Sensitive configuration permissions | Exposure | High | normal user |
| `SYS-101` | Kernel memory protections | System | High | normal user |
| `SYS-102` | Network stack hardening | System | Medium | normal user |
| `SYS-103` | Filesystem and link protections | System | Medium | normal user |
| `SYS-104` | Mandatory access control | System | High | normal user |
| `SYS-105` | Secure Boot and firmware trust | System | Medium | normal user |
| `SYS-106` | Kernel taint and module trust | System | Info | normal user |
| `ACC-201` | Host firewall | Access | Critical | normal user |
| `ACC-202` | OpenSSH server configuration | Access | High | normal user |
| `ACC-203` | Account integrity | Access | High | normal user |
| `ACC-204` | Authentication file permissions | Access | High | normal user |
| `ACC-205` | Sudo policy | Access | Medium | normal user |
| `ACC-206` | Password and login defaults | Access | Low | normal user |
| `UPD-301` | Automatic security updates | Updates | High | normal user |
| `UPD-302` | Pending updates and reboot | Updates | High | normal user |
| `UPD-303` | Operating system support window | Updates | Critical | normal user |
| `UPD-304` | Malware scanner and signatures | Updates | Medium | normal user |
| `UPD-305` | Package source trust | Updates | High | normal user |
| `UPD-306` | Clock synchronization | Updates | Medium | normal user |
| `PST-401` | Desktop autostart entries | Persistence | High | normal user |
| `PST-402` | Cron jobs and systemd timers | Persistence | High | normal user |
| `PST-403` | Shell startup tampering | Persistence | High | normal user |
| `PST-404` | Suspicious running processes | Persistence | Critical | normal user |
| `PST-405` | Dynamic linker hijack | Persistence | Critical | normal user |
| `PST-406` | System service integrity | Persistence | High | normal user |
| `NET-501` | Listening network services | Network | High | normal user |
| `NET-502` | Hosts file and proxy hijack | Network | High | normal user |
| `NET-503` | DNS resolver configuration | Network | Low | normal user |
| `NET-504` | Container runtime exposure | Network | Critical | normal user |
| `NET-505` | Remote desktop services | Network | Medium | normal user |
| `USB-901` | USB device authorization policy | Devices | Medium | normal user |
| `USB-902` | Connected USB device inspection | Devices | High | normal user |
| `USB-903` | Removable storage and mount options | Devices | Medium | normal user |
| `USB-904` | udev rule integrity | Devices | High | normal user |
| `INT-601` | SUID and SGID binaries | Integrity | High | normal user |
| `INT-602` | World-writable files in system paths | Integrity | High | normal user |
| `INT-603` | SSH key permissions | Integrity | High | normal user |
| `INT-604` | Rootkit artifact locations | Integrity | Medium | normal user |
| `INT-605` | Executables in temporary directories | Integrity | High | normal user |
| `INT-606` | Package file integrity | Integrity | Critical | normal user |
| `INT-607` | Filesystem and drive error signals | Integrity | Critical | normal user |
| `DIA-701` | Disk space | Diagnostics | Medium | normal user |
| `DIA-702` | Memory and swap pressure | Diagnostics | Low | normal user |
| `DIA-703` | Failed system services | Diagnostics | Medium | normal user |
| `DIA-704` | Failed authentication attempts | Diagnostics | Medium | normal user |
| `DIA-705` | System logging health | Diagnostics | Low | normal user |

## Malware

_Malware, bloatware and active threat indicators._

### `MAL-801` Hidden executables and scripts

**Severity:** High · **Runs as:** normal user · **Tags:** `malware`, `hidden`, `executables`, `staging`

**Why it matters.** Malware hides binaries and launcher scripts under a leading dot so file managers and casual directory listings skip them. A hidden executable in a temporary directory or a home folder deserves a closer look.

**Recommended fix.** Inspect hidden files with `ls -la` and `file PATH`. Anything you do not recognise should be copied for analysis and removed; check which program or package created it before deleting. In /tmp and /dev/shm, hidden executables should not exist at all.

**References**

- <https://attack.mitre.org/techniques/T1564/001/>

### `MAL-802` Malware and miner process indicators

**Severity:** Critical · **Runs as:** normal user · **Tags:** `malware`, `cryptominer`, `process`, `botnet`

**Why it matters.** Crypto-miners and Linux botnets leave recognisable names and command-line options behind. A process whose executable was deleted while running from /tmp is a classic way to hide malicious code from package tools.

**Recommended fix.** Note the PID and inspect it with `ps -fp PID`, `ls -l /proc/PID/exe`, `cat /proc/PID/cmdline` and `sudo cat /proc/PID/environ`. Kill the process, remove its launcher (cron, systemd, autostart) and rotate passwords if it ran as root. If unsure, disconnect the network first.

**References**

- <https://attack.mitre.org/techniques/T1496/>
- <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>

### `MAL-803` Signature scan of high-risk folders

**Severity:** High · **Runs as:** normal user · **Tags:** `malware`, `clamav`, `signatures`, `antivirus`

**Why it matters.** Signature engines catch known malware families that heuristics miss. If ClamAV is installed, scanning temporary folders, shared memory and Downloads is the highest-value quick pass you can automate.

**Recommended fix.** If ClamAV is missing, install it with `sudo apt install clamav` (or your distribution's package), run `sudo freshclam`, then rescan. If a detection is reported, isolate the file and do not open it; submit it to a malware analysis service if needed.

**References**

- <https://docs.clamav.net/manual/Usage/Scanning.html>

### `MAL-804` YARA rules for high-risk files

**Severity:** High · **Runs as:** normal user · **Tags:** `malware`, `yara`, `rules`, `signatures`

**Why it matters.** YARA rules describe suspicious byte patterns and strings. A small local rule pack catches launcher scripts, webshells and loader stubs that signature databases may not list yet.

**Recommended fix.** Install YARA (`sudo apt install yara`) and place `.yar`/`.yara` rule files in `/etc/yata-guard/rules` (or `~/.config/yata-guard/rules` for user rules). Community packs such as the YARA-Rules repository are a good start; review rules before adding them.

**References**

- <https://virustotal.github.io/yara/>
- <https://github.com/Yara-Rules/rules>

### `MAL-805` Ransomware notes and encrypted files

**Severity:** Critical · **Runs as:** normal user · **Tags:** `ransomware`, `malware`, `files`, `encryption`

**Why it matters.** Ransomware leaves notes such as HOW_TO_DECRYPT.txt and renames documents to extensions like .locked or .encrypted. Finding them early tells you to disconnect backups before the encryption spreads.

**Recommended fix.** Disconnect the machine from the network and unplug backup drives immediately. Do not pay the ransom. Keep the note and a sample encrypted file for identification, check whether backups are intact, and consider reinstalling from a clean backup after identifying how it got in.

**References**

- <https://www.cisa.gov/stopransomware>

### `MAL-806` Bloatware and telemetry services

**Severity:** Low · **Runs as:** normal user · **Tags:** `bloatware`, `telemetry`, `privacy`, `services`

**Why it matters.** Preinstalled crash reporters, popularity trackers and vendor add-ons are not malware, but they run in the background, upload data and widen the attack surface. This check inventories the usual suspects so you can decide what to keep.

**Recommended fix.** Disable reporting services you do not want with `sudo systemctl disable --now apport.service kerneloops.service whoopsie.path` (names vary). Remove vendor add-ons with your package manager. Keep crash reporting if you rely on it for support.

**References**

- <https://wiki.ubuntu.com/Apport>
- <https://manpages.ubuntu.com/manpages/noble/man8/whoopsie.8.html>

## Exposure

_Exploit-prone settings and attack surface._

### `EXP-1001` Kernel attack-surface switches

**Severity:** High · **Runs as:** normal user · **Tags:** `kernel`, `sysctl`, `exploit-mitigation`, `sandbox`

**Why it matters.** Unprivileged user namespaces, userfaultfd and io_uring widen the kernel surface an attacker can reach from an ordinary account; many real privilege-escalation exploits start there. Turning them down for unprivileged users blocks whole exploit classes before a patch exists.

**Recommended fix.** Add to /etc/sysctl.d/99-yata-hardening.conf: `vm.unprivileged_userfaultfd = 0`, `kernel.io_uring_disabled = 1`, and either `kernel.unprivileged_userns_clone = 0` or `kernel.apparmor_restrict_unprivileged_userns = 1` on Ubuntu 24.04+. Apply with `sudo sysctl --system`. Some sandboxed apps (Flatpak, browsers) rely on user namespaces; prefer the AppArmor toggle if available.

**References**

- <https://docs.kernel.org/admin-guide/sysctl/kernel.html>
- <https://ubuntu.com/security/actively-exploited-vulnerabilities-catalogue>

### `EXP-1002` Polkit authorization rules

**Severity:** High · **Runs as:** administrator · **Tags:** `polkit`, `privilege-escalation`, `authorization`, `rules`

**Why it matters.** Polkit decides whether desktop actions need an administrator password. A rule that returns `polkit.Result.YES` for a group or local user hands out root-equivalent powers without prompting, and a writable rules file lets any local account add one.

**Recommended fix.** Review files in /etc/polkit-1/rules.d and /usr/share/polkit-1/rules.d. Remove rules you did not create that grant `polkit.Result.YES` or `AUTH_ADMIN_KEEP` to broad groups; keep files owned by root and not writable by others (`sudo chown root:root FILE && sudo chmod 644 FILE`).

**References**

- <https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html>
- <https://man.archlinux.org/man/polkit.rules.8>

### `EXP-1003` Sensitive configuration permissions

**Severity:** High · **Runs as:** normal user · **Tags:** `permissions`, `etc`, `pam`, `udev`, `privilege-escalation`

**Why it matters.** System authentication, PAM, udev, module and dynamic-linker configuration is read as root. If a local user can write such a file, they can usually gain root; executable bits on plain configuration are also a sign of tampering or a mistake.

**Recommended fix.** For each flagged path restore `sudo chown root:root PATH` and remove write/exec permissions as appropriate, for example `sudo chmod 644 PATH` (use 440 for sudoers.d). Reload the affected service (PAM changes affect new logins; test in a second terminal before closing your session).

**References**

- <https://www.cisecurity.org/controls>
- <https://man7.org/linux/man-pages/man5/pam.d.5.html>

## System

_Kernel, boot and low-level protections._

### `SYS-101` Kernel memory protections

**Severity:** High · **Runs as:** normal user · **Tags:** `kernel`, `sysctl`, `exploit-mitigation`

**Why it matters.** These kernel switches make it much harder for a malicious program to read secrets, inject code into other processes, or turn a small bug into full system control.

**Recommended fix.** Add the recommended values to /etc/sysctl.d/99-yata-hardening.conf and run `sudo sysctl --system`. Keep ptrace_scope at 1 unless you use a debugger.

**References**

- <https://docs.kernel.org/admin-guide/sysctl/kernel.html>

### `SYS-102` Network stack hardening

**Severity:** Medium · **Runs as:** normal user · **Tags:** `network`, `sysctl`, `spoofing`

**Why it matters.** Spoofed packets and redirect tricks are common on shared and public Wi-Fi. These switches make the kernel drop suspicious traffic before an app sees it.

**Recommended fix.** Set the listed net.* values in /etc/sysctl.d/99-yata-hardening.conf and apply with `sudo sysctl --system`.

**References**

- <https://docs.kernel.org/networking/ip-sysctl.html>

### `SYS-103` Filesystem and link protections

**Severity:** Medium · **Runs as:** normal user · **Tags:** `filesystem`, `tmp`, `symlink`

**Why it matters.** World-writable scratch space plus weak link handling is a classic way to trick a program into running an attacker's file with your permissions.

**Recommended fix.** Mount /tmp and /dev/shm with nosuid,nodev (and noexec where your apps allow it). Set fs.protected_* values in sysctl and remount.

**References**

- <https://docs.kernel.org/admin-guide/sysctl/fs.html>

### `SYS-104` Mandatory access control

**Severity:** High · **Runs as:** normal user · **Tags:** `apparmor`, `selinux`, `mac`

**Why it matters.** AppArmor or SELinux confines vulnerable programs even after they are exploited. Without it, one compromised app can read all your files.

**Recommended fix.** On Ubuntu/Zorin keep AppArmor enabled (it is on by default). Check `sudo aa-status`; do not disable profiles to silence warnings.

**References**

- <https://apparmor.net/>
- <https://selinuxproject.org/>

### `SYS-105` Secure Boot and firmware trust

**Severity:** Medium · **Runs as:** normal user · **Tags:** `uefi`, `boot`, `firmware`

**Why it matters.** Secure Boot verifies the bootloader and kernel before they run, blocking bootkit-style malware that survives reinstalls.

**Recommended fix.** Enable Secure Boot in firmware settings. If a driver prevents boot, prefer a signed module over disabling Secure Boot.

**References**

- <https://wiki.archlinux.org/title/Unified_Extensible_Firmware_Interface/Secure_Boot>

### `SYS-106` Kernel taint and module trust

**Severity:** Info · **Runs as:** normal user · **Tags:** `kernel`, `modules`, `rootkit`

**Why it matters.** A tainted kernel has loaded unofficial or misbehaving code. Proprietary graphics drivers do this legitimately, but unexpected flags can signal tampering.

**Recommended fix.** Investigate unexpected taint flags with `dmesg | grep -i taint`. Prefer in-tree or signed drivers where possible.

**References**

- <https://docs.kernel.org/admin-guide/tainted-kernels.html>

## Access

_Accounts, firewall and authentication._

### `ACC-201` Host firewall

**Severity:** Critical · **Runs as:** normal user · **Tags:** `firewall`, `ufw`, `network`

**Why it matters.** A firewall is the difference between a service being reachable by the whole coffee shop and being reachable only by you. It is the single highest-value control on a laptop.

**Recommended fix.** Enable the firewall that ships with your distribution: `sudo ufw enable` on Ubuntu/Zorin, or `sudo systemctl enable --now firewalld`. Allow only the ports you actually use.

**References**

- <https://help.ubuntu.com/community/UFW>
- <https://firewalld.org/>

### `ACC-202` OpenSSH server configuration

**Severity:** High · **Runs as:** normal user · **Tags:** `ssh`, `remote`, `brute-force`

**Why it matters.** If SSH is installed, it is a full login door to the machine. Password logins are brute-forced constantly by bots; key-only login with no direct root access closes that door.

**Recommended fix.** In /etc/ssh/sshd_config.d/99-yata.conf set: PermitRootLogin no, PasswordAuthentication no, PermitEmptyPasswords no, MaxAuthTries 4. Then `sudo systemctl restart ssh` and keep an existing session open until you verify key login works.

**References**

- <https://www.ssh.com/academy/ssh/sshd_config>

### `ACC-203` Account integrity

**Severity:** High · **Runs as:** normal user · **Tags:** `accounts`, `uid`, `passwd`

**Why it matters.** Extra UID 0 accounts, duplicate IDs or passwordless accounts are how attackers keep access after the initial break-in. They are rare on a healthy desktop.

**Recommended fix.** Remove unknown accounts with `sudo userdel -r name`, lock unused ones with `sudo usermod -L name`, and ensure only root has UID 0.

**References**

- <https://www.cisecurity.org/controls>

### `ACC-204` Authentication file permissions

**Severity:** High · **Runs as:** normal user · **Tags:** `permissions`, `shadow`, `sudo`

**Why it matters.** If /etc/shadow or sudoers is readable or writable by the wrong user, password hashes leak or an attacker can grant themselves root.

**Recommended fix.** Restore standard ownership and modes: `sudo chown root:shadow /etc/shadow && sudo chmod 640 /etc/shadow`, `sudo chmod 440 /etc/sudoers`.

**References**

- <https://wiki.debian.org/Permissions>

### `ACC-205` Sudo policy

**Severity:** Medium · **Runs as:** normal user · **Tags:** `sudo`, `privilege`, `nopasswd`

**Why it matters.** Passwordless sudo turns any process running as your user into instant root. It is convenient in scripts, but dangerous on a desktop you also browse the web on.

**Recommended fix.** Remove NOPASSWD from /etc/sudoers and /etc/sudoers.d. If a script needs it, scope it to one exact command instead of ALL.

**References**

- <https://www.sudo.ws/docs/man/sudoers.man/>

### `ACC-206` Password and login defaults

**Severity:** Low · **Runs as:** normal user · **Tags:** `password`, `umask`, `pam`

**Why it matters.** Weak defaults make new accounts easy to crack and can leave private files readable by other users on the machine.

**Recommended fix.** In /etc/login.defs use UMASK 027, PASS_MAX_DAYS 365, PASS_MIN_LEN 8. In /etc/security/pwquality.conf set minlen = 12 for new passwords.

**References**

- <https://man7.org/linux/man-pages/man5/login.defs.5.html>

## Updates

_Patching, signatures and time._

### `UPD-301` Automatic security updates

**Severity:** High · **Runs as:** normal user · **Tags:** `updates`, `patching`, `unattended`

**Why it matters.** Most real-world Linux compromises use a vulnerability that already had a patch. Automatic security updates close that window while you sleep.

**Recommended fix.** Ubuntu/Zorin: `sudo apt install unattended-upgrades && sudo dpkg-reconfigure --priority=low unattended-upgrades`. Fedora: `sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic.timer`.

**References**

- <https://help.ubuntu.com/community/AutomaticSecurityUpdates>

### `UPD-302` Pending updates and reboot

**Severity:** High · **Runs as:** normal user · **Tags:** `updates`, `security`, `reboot`

**Why it matters.** Updates that are downloaded but not installed leave known holes open. A pending kernel update also means the running kernel is still vulnerable until reboot.

**Recommended fix.** Install updates with `sudo apt upgrade` (or your package manager) and reboot when the kernel or core libraries change.

**References**

- <https://ubuntu.com/security/notices>

### `UPD-303` Operating system support window

**Severity:** Critical · **Runs as:** normal user · **Tags:** `eol`, `support`, `upgrade`

**Why it matters.** Once a distribution stops receiving security patches, every new vulnerability stays open forever. This is the most common reason an otherwise clean machine becomes unsafe.

**Recommended fix.** Plan an upgrade to a supported release before the end date. Ubuntu LTS users can extend 20.04/22.04 with Ubuntu Pro ESM if an upgrade is not possible yet.

**References**

- <https://endoflife.date/ubuntu>
- <https://endoflife.date/debian>

### `UPD-304` Malware scanner and signatures

**Severity:** Medium · **Runs as:** normal user · **Tags:** `clamav`, `malware`, `signatures`

**Why it matters.** Linux malware is real, and a scanner is also a safety net when you share files with Windows machines. An outdated signature database is nearly useless.

**Recommended fix.** Install ClamAV (`sudo apt install clamav clamav-daemon`), enable `clamav-freshclam`, and scan downloads monthly. It detects Windows malware too, so it protects people you send files to.

**References**

- <https://docs.clamav.net/>

### `UPD-305` Package source trust

**Severity:** High · **Runs as:** normal user · **Tags:** `apt`, `gpg`, `repositories`

**Why it matters.** A package repository with signature checks disabled can deliver a tampered package straight into a root-owned update. Attackers know this and target repository configuration.

**Recommended fix.** Remove `trusted=yes` and `AllowInsecureRepositories` settings. Prefer signed repositories and keep third-party sources to a minimum you recognise.

**References**

- <https://wiki.debian.org/SecureApt>

### `UPD-306` Clock synchronization

**Severity:** Medium · **Runs as:** normal user · **Tags:** `time`, `ntp`, `tls`

**Why it matters.** TLS certificates, sudo timestamps, logs and file signatures all depend on the clock. A drifting clock causes confusing failures and weakens audit trails.

**Recommended fix.** Enable systemd-timesyncd with `sudo timedatectl set-ntp true`, or run chrony. Check with `timedatectl`.

**References**

- <https://www.freedesktop.org/software/systemd/man/timedatectl.html>

## Persistence

_Autostart, cron and suspicious processes._

### `PST-401` Desktop autostart entries

**Severity:** High · **Runs as:** normal user · **Tags:** `autostart`, `desktop`, `persistence`

**Why it matters.** Autostart files are the easiest way for a malicious download to come back after every login. Legitimate apps add them too, so the goal is to know exactly what is there.

**Recommended fix.** Open Startup Applications in your desktop settings and remove entries you do not recognise. Delete suspicious .desktop files from ~/.config/autostart.

**References**

- <https://specifications.freedesktop.org/desktop-entry-spec/latest/>

### `PST-402` Cron jobs and systemd timers

**Severity:** High · **Runs as:** normal user · **Tags:** `cron`, `timers`, `persistence`

**Why it matters.** Scheduled tasks run unattended, often as root. A single injected cron line can re-download malware every hour and is easy to miss.

**Recommended fix.** Review `crontab -l`, /etc/crontab, /etc/cron.d and `systemctl list-timers`. Remove unknown entries and fix writable cron files with `sudo chown root:root` and `sudo chmod 644`.

**References**

- <https://man7.org/linux/man-pages/man5/crontab.5.html>

### `PST-403` Shell startup tampering

**Severity:** High · **Runs as:** normal user · **Tags:** `shell`, `bashrc`, `persistence`

**Why it matters.** Lines added to .bashrc or /etc/profile run every time you open a terminal. Attackers use them to disable history, inject libraries, or reinstall themselves quietly.

**Recommended fix.** Inspect ~/.bashrc, ~/.profile, ~/.zshrc, /etc/profile.d and /etc/environment. Remove lines that download and execute code, set LD_PRELOAD, or disable history.

**References**

- <https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html>

### `PST-404` Suspicious running processes

**Severity:** Critical · **Runs as:** normal user · **Tags:** `process`, `malware`, `live-response`

**Why it matters.** Malware running from /tmp or a deleted binary, or a process pretending to be sshd, is active right now. This check catches live intruders rather than historical traces.

**Recommended fix.** Investigate the process with `ps -fp PID` and `ls -l /proc/PID/exe`. Do not kill system daemons blindly; if the path is unexpected, isolate the machine and collect evidence first.

**References**

- <https://man7.org/linux/man-pages/man5/proc.5.html>

### `PST-405` Dynamic linker hijack

**Severity:** Critical · **Runs as:** normal user · **Tags:** `ld-preload`, `rootkit`, `library`

**Why it matters.** /etc/ld.so.preload forces a library into nearly every program, including sudo and sshd. It is almost never needed on a desktop and is a favourite rootkit technique.

**Recommended fix.** Inspect /etc/ld.so.preload and /etc/ld.so.conf.d. Remove unknown libraries and directories, then run `sudo ldconfig`.

**References**

- <https://man7.org/linux/man-pages/man8/ld.so.8.html>

### `PST-406` System service integrity

**Severity:** High · **Runs as:** normal user · **Tags:** `systemd`, `services`, `persistence`

**Why it matters.** A malicious systemd unit starts as root on every boot. Admin units in /etc/systemd/system are writable by root only on a healthy machine and should run real binaries.

**Recommended fix.** Review unknown units with `systemctl cat NAME`. Remove them with `sudo systemctl disable --now NAME` and delete the unit file.

**References**

- <https://www.freedesktop.org/software/systemd/man/systemd.unit.html>

## Network

_Listening services and name resolution._

### `NET-501` Listening network services

**Severity:** High · **Runs as:** normal user · **Tags:** `ports`, `exposure`, `services`

**Why it matters.** Every socket bound to 0.0.0.0 is reachable from the local network, and from the internet if your router forwards it. A forgotten database or VNC server is a common way in.

**Recommended fix.** Stop services you do not use and bind the rest to 127.0.0.1. Check with `sudo ss -tulpn`; block inbound ports at the firewall as a second layer.

**References**

- <https://man7.org/linux/man-pages/man8/ss.8.html>

### `NET-502` Hosts file and proxy hijack

**Severity:** High · **Runs as:** normal user · **Tags:** `hosts`, `dns`, `proxy`, `hijack`

**Why it matters.** Malware often redirects update and banking domains in /etc/hosts, or installs a proxy, so traffic silently passes through an attacker. Both are easy to check and easy to fix.

**Recommended fix.** Remove unknown lines from /etc/hosts and proxy settings from /etc/environment and /etc/apt/apt.conf.d. Standard hosts files only map localhost and your machine name.

**References**

- <https://man7.org/linux/man-pages/man5/hosts.5.html>

### `NET-503` DNS resolver configuration

**Severity:** Low · **Runs as:** normal user · **Tags:** `dns`, `resolver`, `privacy`

**Why it matters.** A resolver you did not choose can see every site you visit. systemd-resolved with a local stub is the normal, private default on modern desktops.

**Recommended fix.** Use systemd-resolved or your router's resolver. If /etc/resolv.conf points at an unknown server, inspect NetworkManager settings and remove the override.

**References**

- <https://man7.org/linux/man-pages/man5/resolv.conf.5.html>

### `NET-504` Container runtime exposure

**Severity:** Critical · **Runs as:** normal user · **Tags:** `docker`, `container`, `privilege`

**Why it matters.** Access to the Docker socket, or an unauthenticated Docker TCP port, is equivalent to root on the host. This is one of the most exploited misconfigurations on developer machines.

**Recommended fix.** Never expose 2375/tcp. Keep /var/run/docker.sock at root:docker 660, and remember that docker group membership is root-equivalent. Use rootless Docker or Podman for untrusted work.

**References**

- <https://docs.docker.com/engine/security/protect-access/>

### `NET-505` Remote desktop services

**Severity:** Medium · **Runs as:** normal user · **Tags:** `vnc`, `rdp`, `remote`

**Why it matters.** VNC and RDP are frequent ransomware entry points because they are often left on with weak passwords. If you do not use them, they should not be running.

**Recommended fix.** Disable unused remote desktop services. If you need one, require a strong password, bind it to localhost and reach it through an SSH tunnel or VPN.

**References**

- <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>

## Devices

_USB devices, removable media and udev rules._

### `USB-901` USB device authorization policy

**Severity:** Medium · **Runs as:** normal user · **Tags:** `usb`, `usbguard`, `badusb`, `policy`

**Why it matters.** Without a device policy, anything plugged into a USB port is trusted immediately. A malicious cable or drive that pretends to be a keyboard can type commands before you have time to react; USBGuard makes new devices wait for approval.

**Recommended fix.** Install USBGuard with `sudo apt install usbguard`, generate an initial policy with `sudo usbguard generate-policy > /etc/usbguard/rules.conf`, then enable the service with `sudo systemctl enable --now usbguard`. Keep a rescue path in mind before blocking ports wholesale.

**References**

- <https://usbguard.github.io/>

### `USB-902` Connected USB device inspection

**Severity:** High · **Runs as:** normal user · **Tags:** `usb`, `badusb`, `keyboard`, `hardware`

**Why it matters.** A malicious USB device can present itself as a keyboard, a network card or a disk. Devices that expose both keyboard (HID) and mass-storage interfaces at once are the classic BadUSB / Rubber Ducky pattern and should not be trusted.

**Recommended fix.** Unplug any device that exposes a keyboard together with storage unless you know exactly what it is. On a machine that handles sensitive data, use USBGuard (USB-901) to block new devices until approved and inspect them on an isolated system first. Legitimate USB keyboards, webcams, printers and modems are normal findings.

**References**

- <https://www.us-cert.gov/ncas/alerts/TA13-133A>
- <https://usbguard.github.io/>

### `USB-903` Removable storage and mount options

**Severity:** Medium · **Runs as:** normal user · **Tags:** `usb`, `removable`, `mount`, `staging`

**Why it matters.** Linux does not auto-run programs from a USB stick the way older Windows systems did, but a drive mounted with exec or suid permissions lets a crafted file or binary be used more easily. Mounting removable media with nosuid,nodev,noexec limits the damage if you open something from it.

**Recommended fix.** Unmount removable drives when finished. Configure udisks or `/etc/fstab` to mount removable media with `nosuid,nodev,noexec`; for a one-off mount use `sudo mount -o nosuid,nodev,noexec /dev/sdX1 /mnt/usb`.

**References**

- <https://man7.org/linux/man-pages/man8/mount.8.html>

### `USB-904` udev rule integrity

**Severity:** High · **Runs as:** normal user · **Tags:** `usb`, `udev`, `persistence`, `rules`

**Why it matters.** udev rules run as root the moment a matching device is plugged in. A rule that downloads something or runs a script from /tmp turns any USB port into a code-execution trigger; a writable rule file lets any local user add one.

**Recommended fix.** Inspect the flagged rule with `cat /etc/udev/rules.d/FILE`. Remove rules you do not recognise, make sure /etc/udev/rules.d files are owned by root and not writable by others (`sudo chown root:root` and `sudo chmod 644`), then reload with `sudo udevadm control --reload-rules`.

**References**

- <https://man7.org/linux/man-pages/man7/udev.7.html>
- <https://www.freedesktop.org/software/systemd/man/udev.html>

## Integrity

_File permissions, corruption and tamper indicators._

### `INT-601` SUID and SGID binaries

**Severity:** High · **Runs as:** normal user · **Tags:** `suid`, `privilege-escalation`, `binaries`

**Why it matters.** A SUID-root program runs with root power even when you start it as yourself. Attackers drop SUID copies in obscure folders to keep a permanent way back in.

**Recommended fix.** For each unexpected binary run `dpkg -S PATH` to see which package owns it. If nothing owns it, isolate the file for analysis instead of deleting it, then remove the package that installed it.

**References**

- <https://wiki.archlinux.org/title/Security#SUID_and_SGID>

### `INT-602` World-writable files in system paths

**Severity:** High · **Runs as:** normal user · **Tags:** `permissions`, `world-writable`, `tamper`

**Why it matters.** Any local user or any program running as any user can overwrite a world-writable file. In /etc, /usr/local or /opt that means replacing configuration or code that root may execute.

**Recommended fix.** Remove the world-write bit with `sudo chmod o-w FILE`. If a directory needs a public scratch area, use the sticky bit (1777) or move it under /tmp.

**References**

- <https://wiki.archlinux.org/title/File_permissions_and_attributes>

### `INT-603` SSH key permissions

**Severity:** High · **Runs as:** normal user · **Tags:** `ssh`, `keys`, `permissions`

**Why it matters.** An SSH private key readable by other users is a stolen identity. OpenSSH may refuse to use loose keys, but copies made before the fix stay loose.

**Recommended fix.** Run `chmod 600 ~/.ssh/id_*` (leave .pub files at 644), `chmod 700 ~/.ssh`, and `sudo chmod 600 /etc/ssh/ssh_host_*_key`. Set `chmod 600 ~/.ssh/authorized_keys`.

**References**

- <https://man.openbsd.org/ssh.1#FILES>

### `INT-604` Rootkit artifact locations

**Severity:** Medium · **Runs as:** normal user · **Tags:** `rootkit`, `artifacts`, `kernel`

**Why it matters.** Classic rootkits hide in the same handful of places and redirect the kernel's module loader. These are quick, cheap indicators, not a full rootkit scan.

**Recommended fix.** If a file is found, do not delete it in a hurry; identify its package with `dpkg -S PATH`. A modified modprobe path means the kernel was likely tampered with; reinstall or investigate offline.

**References**

- <https://www.chkrootkit.org/>
- <https://rkhunter.sourceforge.net/>

### `INT-605` Executables in temporary directories

**Severity:** High · **Runs as:** normal user · **Tags:** `tmp`, `executables`, `staging`

**Why it matters.** Legitimate software rarely leaves executable files in /tmp or /dev/shm. Malware stages payloads there because those directories are writable and often excluded from backups.

**Recommended fix.** Identify the file with `file PATH`, `stat PATH` and `lsof PATH` before removing it. Empty old files with `sudo find /tmp /var/tmp -type f -mtime +7`; reboot clears /tmp on most desktops.

**References**

- <https://man7.org/linux/man-pages/man5/hier.5.html>

### `INT-606` Package file integrity

**Severity:** Critical · **Runs as:** normal user · **Tags:** `packages`, `checksums`, `corruption`

**Why it matters.** Installed files that differ from the package checksum or are missing mean the package database and disk disagree: possible tampering, bad downloads or half-written installs.

**Recommended fix.** Compare against a clean snapshot or reinstall the affected package from the archive: `sudo apt install --reinstall <pkg>` (or your package manager's reinstall), then verify again. Do not edit package-owned files by hand; prefer config files managed by the package.

**References**

- <https://manpages.ubuntu.com/manpages/noble/man1/dpkg.1.html>

### `INT-607` Filesystem and drive error signals

**Severity:** Critical · **Runs as:** normal user · **Tags:** `disk`, `filesystem`, `errors`, `smart`

**Why it matters.** A filesystem that reports delayed errors, a drive with SMART failure, or kernel I/O errors is degrading before it breaks; catching it early means replacing hardware or filesystem before data loss.

**Recommended fix.** Check filesystem error counters and SMART status of physical drives; if errors appear, test the drive on another machine or replace it, keep a backup, and check the kernel log for the underlying cause. Do not clear counters without understanding them.

**References**

- <https://www.kernel.org/doc/html/latest/admin-guide/mm-errors.html>

## Diagnostics

_Health, storage and failed services._

### `DIA-701` Disk space

**Severity:** Medium · **Runs as:** normal user · **Tags:** `disk`, `storage`, `health`

**Why it matters.** A full root or home filesystem breaks logging, updates and the desktop itself, and makes recovery harder during an incident.

**Recommended fix.** Find large files with `du -xh --max-depth=2 / | sort -h | tail -20`, clear package caches (`sudo apt clean`), and remove old kernels or snap revisions.

**References**

- <https://man7.org/linux/man-pages/man2/statvfs.2.html>

### `DIA-702` Memory and swap pressure

**Severity:** Low · **Runs as:** normal user · **Tags:** `memory`, `swap`, `performance`

**Why it matters.** When memory runs out the desktop stutters or the kernel kills programs. Heavy swap use also wears SSDs and makes everything sluggish.

**Recommended fix.** Close heavy browser tabs or add RAM. If swap is almost full, check for a runaway process in the task monitor and reboot to clear a leak.

**References**

- <https://docs.kernel.org/filesystems/proc.html>

### `DIA-703` Failed system services

**Severity:** Medium · **Runs as:** normal user · **Tags:** `systemd`, `services`, `health`

**Why it matters.** A failed service is often the first visible symptom of a broken update or an intrusion attempt against a daemon. The logs say why.

**Recommended fix.** Read the reason with `systemctl status UNIT` and `journalctl -u UNIT -n 50`, then fix the configuration and run `sudo systemctl reset-failed UNIT`.

**References**

- <https://www.freedesktop.org/software/systemd/man/systemctl.html>

### `DIA-704` Failed authentication attempts

**Severity:** Medium · **Runs as:** normal user · **Tags:** `logs`, `authentication`, `brute-force`

**Why it matters.** Hundreds of failed logins mean something is guessing credentials on an exposed service. A successful password login for root is worse.

**Recommended fix.** Disable password logins (see the SSH check), install fail2ban or use key-only access, and inspect `sudo journalctl -u ssh -n 100` for the source addresses.

**References**

- <https://www.fail2ban.org/>

### `DIA-705` System logging health

**Severity:** Low · **Runs as:** normal user · **Tags:** `journal`, `logs`, `forensics`

**Why it matters.** Without persistent logs you cannot tell what happened after a break-in or a crash. Volatile logs vanish at reboot.

**Recommended fix.** Ensure systemd-journald is running with `systemctl status systemd-journald`, and enable persistent storage with `sudo mkdir -p /var/log/journal && sudo systemd-tmpfiles --create --prefix /var/log/journal`.

**References**

- <https://www.freedesktop.org/software/systemd/man/systemd-journald.service.html>

## How checks are scored

Each check has a severity weight: Critical 10, High 6, Medium 3, Low 1, Info 0. A pass earns the full weight, a review earns 45%, and a risk earns nothing. Informational, skipped and errored checks are excluded from the score. Grades are A (90-100), B (80-89), C (70-79), D (60-69) and F (below 60).

Checks marked **administrator** are skipped gracefully during a normal user scan. Use `yata-cli scan --elevated` (pkexec) or start the desktop app as administrator to include them.
