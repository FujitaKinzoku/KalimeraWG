<p align="center">
  <a href="README.md">Русский</a> ·
  <a href="README.en.md"><b>English</b></a>
</p>

<p align="center">
  <img src="assets/kinzoku.jpg" alt="KalimeraWG" width="680">
</p>

<h1 align="center">KalimeraWG</h1>

<p align="center">
  <b>Your own AmneziaWG 3.1 VPN cascade in one command.</b><br>
  Enter in your own country, exit abroad, keep local sites direct,<br>
  and keep a CDN fallback for allowlist-only networks.
</p>

<p align="center">
  <a href="https://github.com/FujitaKinzoku/KalimeraWG/releases/latest"><img src="https://img.shields.io/github/v/release/FujitaKinzoku/KalimeraWG?color=7B2CBF&label=release" alt="Latest release"></a>
  <a href="https://github.com/FujitaKinzoku/KalimeraWG/actions"><img src="https://img.shields.io/github/actions/workflow/status/FujitaKinzoku/KalimeraWG/validate.yml?label=checks" alt="Checks"></a>
  <img src="https://img.shields.io/badge/Ubuntu-24.04_LTS-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 24.04 LTS">
  <img src="https://img.shields.io/badge/AmneziaWG-3.1-7B2CBF" alt="AmneziaWG 3.1">
  <img src="https://img.shields.io/badge/Ansible-IaC-EE0000?logo=ansible&logoColor=white" alt="Ansible">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2EA44F" alt="MIT"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#day-to-day-use">Commands</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="CHANGELOG.md">What's new</a>
</p>

---

KalimeraWG turns two or three clean Ubuntu 24.04 VPS into a ready-to-use VPN
cascade. You answer the installer's questions, and 20–40 minutes later you have
working servers, a first client and a set of commands for everyday operation.
No hand-editing of configs, `iptables` or `systemd`.

**Why a cascade.** The client connects to an ENTRY server in its own country:
such connections are blocked less often and are faster. From there, traffic
travels through a dedicated tunnel to an EXIT server abroad, and websites see
the EXIT address. Russian sites still open directly from ENTRY, as if the VPN
were off. If AmneziaWG gets blocked or the network switches to allowlist mode,
a third server, FRONT, accepts VLESS through a Russian cloud CDN.

## Features

- **ENTRY → EXIT cascade.** A dedicated AmneziaWG 3.1 tunnel between the
  servers, running on the kernel module with its own keys and parameters. The
  EXIT port is open to the ENTRY address only.
- **Redeploy in one run.** A clean installation sets up the cascade with
  everything that protects it from blocking at once: a standby EXIT, the
  fallback transport, packet-size masking and foreign DNS through EXIT. The
  installer asks only for the second server and the domain names, and a line at
  the bottom of the screen shows the percentage done, the time spent and the
  time left.
- **Standby EXIT and fallback transport.** ENTRY moves foreign traffic to a
  second server abroad by itself when the primary one stops answering or keeps
  losing packets, and moves it back. When the direct tunnel transport is
  closed, the same tunnel runs inside TLS. The tunnel to the server that carries
  no traffic stays closed between checks, and when a path fails ENTRY works out
  the cause: a blocked address, a filter or a server failure. The primary EXIT
  is replaced with a new server by one command. See
  [docs/standby-exit.md](docs/standby-exit.md)
  and [docs/fallback-transport.md](docs/fallback-transport.md).
- **AmneziaWG 3.1 obfuscation.** The full set of obfuscation fields, with a
  profile structure generated anew for every installation. Packet-size masking
  and a first packet shaped as a DNS response are switched on by their own
  commands.
- **CDN fallback.** FRONT accepts VLESS/XHTTP directly or through a CDN and
  forwards traffic to ENTRY over an internal REALITY hop, so CDN clients never
  see the ENTRY address. Verified with Yandex Cloud CDN and VK Cloud CDN. FRONT
  can serve a site at the domain root instead of a 404.
- **Country-aware routing.** Russian networks and domains go directly from
  ENTRY or through your SOCKS5 proxy (for example, SOAX); everything else goes
  through EXIT. If the proxy fails, traffic falls back to the direct route.
- **Leak-free DNS.** Clients use a local Unbound resolver on ENTRY; upstream
  queries leave over DoT or DoH. Russian names are resolved by Yandex DNS: over
  DoH through the proxy or, without a proxy, over DoT straight from ENTRY. All
  other names go to DoT servers abroad. DNSSEC recursion on EXIT inside the
  tunnel is available as an option.
- **Profiles for every client.** `performance`, `balanced`, `masking`,
  `mobile/AWG3+` for AmneziaWG 5, and a compatibility profile for KeeneticOS 4.3.
  The external port of a profile is open only while the profile has clients.
- **Automatic MTU.** The installer measures path MTU in both directions and
  negotiates the MTU of every segment, client configs included.
- **No plaintext secrets on disk.** Shamir 2-of-N plus AES-256-GCM: plaintext
  configuration lives in RAM only and services receive it via systemd
  credentials. A stolen disk from one server reveals nothing.
- **No logs.** journald, Fail2Ban and login accounting live in RAM only. UFW
  and DNS query logs, shell history and core dumps are disabled.
- **Locked-down SSH.** A dedicated `kalimera` admin, key-only login, root
  disabled, a non-standard port and Fail2Ban.
- **Unattended operation.** The cascade is built to run for months without
  anyone logging in: Ubuntu updates are installed nightly, and once a week ENTRY
  reboots the servers one at a time when an update requires it, checking the
  cascade after each. A reboot does not start if the server might not come back.
  See [Unattended operation](#unattended-operation).
- **Self-monitoring.** `awg-health` and `server-audit` check services,
  firewall, DNS and routes. Telegram reports failures the cascade did not fix
  itself and new component versions, and sends a weekly digest.
- **Self-healing.** Every few minutes each server checks itself and fixes a
  local fault with the action for that exact fault: it restarts a stopped
  service, restores routing rules, refills the network set. Configuration drift
  and causes outside the server are not fixed, they are named. `cascade-check`
  shows a weekly summary for every server and for the cascade: how many faults
  there were, how many were repaired and which error is left.
- **Updates under control.** Every server checks daily for a new kernel,
  AmneziaWG and Xray-core and shows `UPD` with the command that applies it.
  An update is one command, verified and rolled back on failure.

### What KalimeraWG does not do

- It does not promise anonymity or protection from targeted surveillance.
- It does not guarantee bypassing every block. Operators can change policy at
  any time, and FRONT is an emergency path, not a universal solution.
- It does not install a web panel or open extra ports. Management is SSH only.
- It does not keep browsing logs or put client configs into Git or CI.
- It does not update itself. It reports new versions but installs them only
  on your command.

## How it works

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/cascade-en-mobile.svg">
    <img src="assets/cascade-en.svg" alt="KalimeraWG routing diagram" width="760">
  </picture>
</p>

| Path | Transport | When it is used |
|---|---|---|
| client → ENTRY | AmneziaWG 3.1, UDP/443; mobile/AWG3+ on UDP/8443 | primary path, lowest overhead |
| client → FRONT | TLS + VLESS/XHTTP, TCP/443 | AmneziaWG is blocked by its UDP fingerprint |
| client → CDN → FRONT | TLS + VLESS/XHTTP, TCP/443 | allowlist mode while a cloud CDN is reachable |
| FRONT → ENTRY | VLESS + REALITY | internal hop that hides ENTRY from CDN clients |
| ENTRY → EXIT | AmneziaWG 3.1 on the kernel module | all foreign traffic |
| ENTRY → RU | direct or through SOCKS5 | Russian networks and domains |

### Allowlist mode

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/whitelist-cascade-en-mobile.svg">
    <img src="assets/whitelist-cascade-en.svg" alt="KalimeraWG connection paths, including the CDN and FRONT fallback" width="760">
  </picture>
</p>

A field test confirmed that with allowlist mode active, a new session comes up
through **Russian cloud CDN → FRONT → ENTRY**, and after that Russian traffic
still goes direct while the rest leaves through EXIT. The result applies to the
networks, CDN and moment tested and does not guarantee identical behaviour on
every carrier.

Client-to-server data travels in the headers of GET requests without a request
body: since 30.09.2026 Yandex Cloud CDN answers `413` to a GET with a body. As
a result, upload through the CDN is limited to about 2.2 Mbit/s; download is not
limited. Details, CDN settings and the failure matrix are in
[docs/front-relay.md](docs/front-relay.md).

## Quick start

### 1. Prepare the servers

| | Requirement |
|---|---|
| **ENTRY** | a VPS in your country with a public IPv4. The installer runs here |
| **EXIT** | a VPS abroad with a public IPv4 |
| **FRONT** | optional: a VPS with a public IPv4 and a domain whose A record points to it |
| **Standby EXIT** | optional: a second VPS abroad at another hosting provider; for the fallback transport, one domain name with an A record for the address of each EXIT |
| **OS** | clean Ubuntu 24.04 LTS on every server |
| **Access** | to EXIT and FRONT: SSH login **with a password** as root or as a user with `sudo` |
| **Time** | 20–40 minutes |

The installer puts its own key on EXIT and FRONT through password login and, at
the end, disables both root login and passwords itself. ENTRY needs no
password: the installer runs there locally as root.

<details>
<summary><b>The server only has a key-based user without a password (common on clouds)</b></summary>

Temporarily allow root password login. As your user, run:

```bash
sudo passwd root
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' | sudo tee /etc/ssh/sshd_config.d/01-bootstrap.conf
sudo sshd -t && sudo systemctl restart ssh
```

Keep the session open and check `ssh root@IP` with the password from another
computer. After installation, remove the temporary file:

```bash
sudo rm /etc/ssh/sshd_config.d/01-bootstrap.conf && sudo systemctl restart ssh
```

By then the installer's settings already take precedence over this file.

</details>

### 2. Prepare the CDN (FRONT through a CDN only)

1. The A record of the origin domain, for example `example.com`, points to FRONT.
2. CDN resource: HTTPS origin on that domain, Host header and SNI equal to the
   origin domain, caching off, GET allowed.
3. The public CDN domain, for example `cdn.example.com`, is set up in DNS as
   your CDN provider instructs.

### 3. Run the installer

On ENTRY as root (`sudo -i` if you logged in as a regular user):

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v3.11.0/install.sh | bash
```

The command installs the pinned `v3.11.0` release rather than the moving `main`
branch. The installer asks for server addresses and SSH ports, your public SSH
key, the routing mode for Russian traffic, DNS, and whether you want SOCKS5,
Telegram, FRONT and a standby EXIT. Enter EXIT and FRONT addresses as IPv4, not
DNS names. Never paste a private key. Everything you choose is installed in the
same run; a line at the bottom of the screen shows the progress. See
[docs/interactive-deploy.md](docs/interactive-deploy.md).

<details>
<summary><b>Install through Git and review the code first</b></summary>

```bash
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y git
git clone --branch v3.11.0 --depth 1 \
  https://github.com/FujitaKinzoku/KalimeraWG.git /root/KalimeraWG
cd /root/KalimeraWG
./deploy
```

</details>

If the installation was interrupted, continue where it stopped:

```bash
cd /root/KalimeraWG && ./deploy --resume
```

### 4. Connect

At the end, the installer prints one-time account passwords: save them. The
first client is an ordinary `vpn-user` client: its configuration is issued on
ENTRY by the name you gave the installer (`vpn-user` by default). New clients
take one command; the first VLESS profile is issued on FRONT:

```bash
vpn-user list
```

```bash
vpn-user export NAME
```

```bash
vpn-user phone mobile
```

```bash
vless-user export initial
```

### 5. Verify

On every server:

```bash
awg-health --strict
server-audit
systemctl --failed --no-pager
```

Expected result: `GOOD`, zero audit errors and no failed units.

## Day-to-day use

After installation, log in to the servers as `kalimera`. Project commands work
without `sudo` and without a password, and every server shows a cascade status
table at login. Full reference: `kalimera-help`.

| Task | Commands |
|---|---|
| Status | `kalimera-status`, `awg-health --strict`, `server-audit` |
| Self-healing | `self-heal status`: weekly summary, what was fixed and what was not; `self-heal run`, `self-heal off`, `self-heal on` |
| Full cascade check (on ENTRY) | `cascade-check`: ENTRY, EXIT, FRONT, links and DNS; summary OK / WARN / FAIL |
| AmneziaWG clients | `vpn-user NAME PROFILE`, `vpn-user list`, `vpn-user export NAME`, `vpn-user delete NAME`; a profile's port is open while it has clients, port states are shown under `vpn-user list` |
| VLESS clients (on FRONT) | `vless-user create NAME cdn`, `list`, `export`, `delete`; profile with a backup cascade: `vless-user auto NAME FILE` |
| Domain routing | `ru-domain add`, `se-domain add`, `entry-domain add` |
| Russian proxy | `ru-proxy`, `ru-proxy-set`, `ru-direct-ports`; selected addresses only through the proxy: `proxy-domain add`, `proxy-address add` |
| Switching features on after install | `kalimera-deploy --resume --enable-ru-proxy`, `--enable-telegram`, `--enable-standby-exit`, `--enable-fallback-transport`, `--enable-loss-switch`, `--enable-cold-standby`, `--enable-dns-via-exit`, `--enable-front-site`, `--enable-size-masking`, `--enable-dns-signature`; off: the same names with `--disable-`. One command per run |
| Paths to EXIT (on ENTRY) | `exit-path status`, `exit-path drill`, `exit-path use standby`, `exit-path auto`, `exit-path speed`; fallback transport: `exit-path transport-drill`, `exit-path retest` |
| Replacing the primary EXIT | `kalimera-deploy --resume --replace-exit` (asks for the sudo password) |
| DNS | `dns-status`, `dot-switch`, `doh-switch` |
| Security | `fail2ban-client status sshd`, `f2b-reset`, `ssh-key-audit status`, `telegram-test` |
| Maintenance | `maintenance`, `update-all`, `kalimera-deploy --resume` |
| Maintenance time | `maintenance-time 02:20 Asia/Manila`, `maintenance-time show` (ENTRY only) |
| Cascade reboot (ENTRY only) | `cascade-reboot`: check without rebooting; `cascade-reboot --yes`; `cascade-reboot status`: automation, next window, result; `cascade-reboot auto on`, `auto off` |
| Controller state backup | on ENTRY: `controller-backup`, `controller-backup key`; on EXIT or FRONT: `controller-backup export > controller.kbk` |
| Updates | `kalimera-updates`, `kalimera-updates install kernel`, `kalimera-deploy --resume --update-amneziawg`, `--update-xray`, `--update-sing-box` |
| Replacing FRONT | `kalimera-deploy --resume --replace-front` (asks for the sudo password), then `--commit-front-replacement` |

```bash
ru-domain add example.ru       # open directly from ENTRY
se-domain add example.com      # always through EXIT
entry-domain add example.org   # direct, bypassing the Russian proxy
proxy-domain add example.net   # through the Russian proxy (SOCKS5)
proxy-address add 203.0.113.0/24   # an address or a network through the Russian proxy
```

### Client profiles

| Profile | Use it for | Interface |
|---|---|---|
| `balanced` | the recommended choice for most devices | `awg0`, UDP/443 |
| `performance` | lowest overhead, highest speed | `awg0` |
| `masking` | the widest set of obfuscation parameters | `awg0` |
| `mobile/AWG3+` | the full AWG 3.1 profile for AmneziaWG 5.0.1.5 and later | `awg-mobile`, UDP/8443 |
| `old` | KeeneticOS 4.3.x | `awg-old` |

## Security

| Area | How it is protected |
|---|---|
| Secrets | Ansible Vault, `no_log`, `0600` permissions; on servers Shamir 2-of-N and AES-256-GCM, plaintext only under `/run` |
| Boot | services wait for a share quorum and check pinned SSH host keys; a modified secret bundle does not start |
| SSH | key-only `kalimera`, root disabled, new access verified before the old port closes |
| Privileges | project commands through a restricted allowlist; full `sudo` requires a password |
| Firewall | default-deny UFW; the inter-server port is open between ENTRY and EXIT only |
| Updates | candidate checks, pinned versions and automatic rollback |
| Repository | Gitleaks, a custom secret scan, YAML, Ansible, Shell and Python checks in CI |

Threat model and vulnerability reporting: [SECURITY.md](SECURITY.md),
[docs/security-boundary.md](docs/security-boundary.md) and
[docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md).

## Verified compatibility

| Area | What was tested |
|---|---|
| Ubuntu 24.04 LTS | clean ENTRY + EXIT + FRONT install on real VPS, reboot, strict audit |
| ENTRY–EXIT | AWG 3.1 handshake on the kernel module, negotiated MTU, recovery after reboot |
| mobile/AWG3+ | full AWG 3.1 profile, real client connections |
| KeeneticOS | `balanced` and `old` profiles |
| Russian SOCKS5 | TCP/UDP, watchdog, automatic fallback to the direct route and recovery |
| Yandex Cloud CDN | header-based uplink on Xray v26.7.28, live probes through the CDN |
| VK Cloud CDN | clean install and working VLESS connections through the CDN |
| Xray-core v26.10.31 | client + server pair on real binaries: clients 26.7.28 and 26.10.31 work without reissuing profiles |
| Allowlist mode | a new session through Russian cloud CDN → FRONT → ENTRY |

The matrix records scenarios that actually passed and does not guarantee
identical behaviour across carriers, hosting providers and client versions.

## Updating

### System

Every night at 05:20 a server installs all Ubuntu updates and a new kernel of
the same flavour by itself, building the AmneziaWG module for it on ENTRY and
EXIT right away. AmneziaWG, sing-box and Xray are left alone. There is no
reboot: once a new kernel is installed, a `UPD` line says so. Reboot servers
of one cascade one at a time, the next one after `awg-health --strict` on the
previous one. The same by hand, right now: `update-all`. Security updates
only, as before v3.0.11: `awg_maintenance_upgrade_mode: security` in the
inventory.

### Components

Every server checks daily whether a new kernel, AmneziaWG or Xray-core is
out. This is a notice, not an error: `server-audit` and the login screen show
a line like

```
UPD  доступен Xray 26.11.9, работает 26.10.31
     → на ENTRY: kalimera-deploy --resume --update-xray (с проверкой через CDN и откатом)
```

Check again and show the full list on a server (no sudo): `kalimera-updates`.

| What | Command | What happens |
|---|---|---|
| kernel | installed nightly; the weekly window reboots, or right now on ENTRY: `cascade-reboot --yes` | installs the new kernel and builds the AmneziaWG module for it; servers reboot one at a time with a cascade check |
| AmneziaWG | on ENTRY: `kalimera-deploy --resume --update-amneziawg` | updates packages on ENTRY and EXIT, verifies the cascade, rolls back on failure; client configs stay the same |
| Xray-core | on ENTRY: `kalimera-deploy --resume --update-xray` | installs the latest stable release on FRONT with SHA-256 from GitHub, checks the uplink through the CDN, rolls back on failure |
| sing-box | on ENTRY: `kalimera-deploy --resume --update-sing-box` | installs, on ENTRY and on every EXIT with the fallback transport, the version the current KalimeraWG release was verified with, restarts the services on the new package, brings the previous version back on failure; a plain `--resume` tells you when such a version exists |

A new AmneziaWG or Xray version is also announced in Telegram: once per version,
with the install command. They are not updated automatically: an old version
does not break the cascade, and a new one may need attention.

### Unattended operation

The cascade can be left alone for months. What happens without a human:

| What | When | How |
|---|---|---|
| Ubuntu updates and a new kernel | every night | `awg-maintenance`; an interrupted package installation is finished automatically, an unreachable mirror is a skip until the next night, not an error |
| Reboot after an update | once a week | ENTRY reboots FRONT, EXIT and itself one at a time and checks the cascade after each |
| Local faults | every 5 minutes | `self-heal`: the action for the exact check that failed |
| FRONT certificate | when due | certbot, saved into the encrypted bundle |
| TLS certificate expiry | once a day | FRONT looks at the certificates served by the origin domain and the CDN domain; `cascade-check` shows the expiry of each, and with less than 10 days left gives a note with the renewal command and a Telegram message |
| Hung kernel | at once | the server reboots itself after a panic; a hung system is rebooted by the watchdog, when the kernel has one |
| Controller state backup | once a day and after a deploy | an encrypted file on EXIT and FRONT: ENTRY is restored from it on a new server |
| Telegram digest | once a week | cascade state, self-healing count, new versions, reboot |

**Reboot guards.** A server is not rebooted if it might not come back or not
rejoin the cascade:

- a package installation is unfinished or running right now;
- the kernel that would boot is not installed completely: no image, initramfs
  missing or damaged, no modules, kernel absent from the boot menu;
- the AmneziaWG module is not built for that kernel (ENTRY and EXIT);
- the secret store would not open after boot: the bundle cannot be read or the
  second server does not hand over its key share. Secrets are saved right
  before the reboot;
- the SSH configuration has an error or the root filesystem is almost full.

The automatic reboot follows additional rules of caution:

- a new kernel is held for 72 hours after installation: a bug in a fresh
  Ubuntu kernel is usually found and fixed within days;
- the `cascade-check` report must have no errors: a healthy cascade must not
  become broken because of a planned update;
- not more often than once in 6 days, and not within an hour after boot.

FRONT is rebooted first: without it the main AmneziaWG path keeps working. If a
server does not come back or the cascade fails the check afterwards, the other
servers are left alone, the automation stops and reports this to Telegram.
Resume after fixing the cause: `cascade-reboot auto on`.

The window is Sunday, ninety minutes after the nightly maintenance starts, in
its time zone; `maintenance-time` moves both. Settings live in
`inventory/production/group_vars/all/main.yml`, then `kalimera-deploy --resume`:

```yaml
awg_weekly_day: Sun                        # weekday of the window
awg_auto_reboot_enabled: true              # false - manual reboot only
awg_auto_reboot_kernel_min_age_hours: 72   # hold time for a new kernel
awg_telegram_label: "VK"                   # cascade label in Telegram messages
```

Where to look: `cascade-reboot status` (automation, next window, last
decision), `cascade-reboot` (guards of every server without rebooting),
`cascade-check` (self-healing summary, new versions, domain and certificate
expiry, Telegram delivery, hang watchdog, memory shortage).

**Failures of the server itself.**

- *Kernel panic.* The server reboots after 10 seconds
  (`security_kernel_panic_reboot_seconds`). Ubuntu by default leaves it hanging
  until a manual reset in the hosting panel.
- *Hang.* systemd checks in with the kernel watchdog; with no check-in for two
  minutes the kernel reboots the server. A server stuck during shutdown is
  rebooted forcibly too. The hypervisor watchdog is used, or the software
  `softdog` when there is none. The software watchdog does not help when all
  CPUs have stopped, and some cloud kernels do not ship it at all:
  `cascade-check` reports what this server has. Turn off:
  `awg_watchdog_enabled: false`.
- *Memory shortage.* The services that carry traffic (Unbound, dnsmasq,
  sing-box, Xray, Nginx) are the last ones the kernel kills: the module build
  and the package upgrade go first. `cascade-check` shows whether the kernel
  has killed processes since boot. There is no swap on purpose: the contents of
  the secret store would leave RAM for the disk.
- *Lost tunnel to EXIT.* Foreign traffic is rejected instead of leaving for the
  internet from the ENTRY address: the EXIT routing table keeps an
  `unreachable` backstop route, and a filter rule does not let such a packet
  out through WAN even when the policy routing rule itself is gone.

**Losing ENTRY.** ENTRY is the only place that holds the cascade inventory, the
Ansible Vault password, the orchestrator key and the client keys. Once a day
and after every `kalimera-deploy --resume` it packs all of that into one
encrypted file and stores it on EXIT and FRONT. The file is encrypted with a
recovery key those servers do not have: the server that keeps the copy learns
nothing from it.

Do two things in advance:

1. Save the recovery key outside the cascade servers, for example in a password
   manager. On ENTRY: `controller-backup key`; the command asks for the
   administrator's sudo password, because the key opens the passwords of every
   server. Nobody can open the copy without it.
2. Pin the public address of ENTRY to your account in the cloud console
   (a reserved or static address). EXIT and FRONT accept control only from that
   address, and the AmneziaWG client configs carry it too.

Restoring on a new Ubuntu 24.04 server with the same public address:

```bash
ssh -p PORT kalimera@EXIT 'sudo -n /usr/local/libexec/kalimera-admin-command controller-backup export' > controller.kbk
scp controller.kbk root@NEW_ENTRY:/root/
```

Then on the new server, with the same KalimeraWG release that made the copy:

```bash
git clone --depth 1 --branch vVERSION https://github.com/FujitaKinzoku/KalimeraWG /root/KalimeraWG
cd /root/KalimeraWG && ./deploy --restore-entry /root/controller.kbk
```

The command asks for the recovery key, lays the state out and applies it with
the usual `--resume`: server and client keys are the same, client configs keep
working. The new ENTRY gets a new SSH host key: your SSH client will warn about
the change on first login. Restoring to a server with a different public
address is not supported: the command stops and explains that the address has
to be brought back. The state layout is covered by tests; the whole restore has
not yet been run on a real server.

**What the cascade will not do by itself.** It does not pay for servers, the
domain, the proxy or the CDN. It does not bring back a server that failed to
boot. It does not update AmneziaWG and Xray. FRONT warns about the domain
registration a month ahead; the rest is yours to remember. Without Telegram
the cascade works the same, but has nowhere to report what needs you.

### KalimeraWG release

Re-apply the current release:

```bash
kalimera-deploy --resume
```

Move to a new release:

```bash
sudo git --no-pager -C /root/KalimeraWG fetch origin --tags --force
sudo git --no-pager -C /root/KalimeraWG switch --detach v3.11.0
kalimera-deploy --resume
```

Read the release notes before updating: some releases require reissuing client
profiles.

## Documentation

| Document | Topic |
|---|---|
| [docs/interactive-deploy.md](docs/interactive-deploy.md) | installation stages and installer answers |
| [docs/front-relay.md](docs/front-relay.md) | FRONT, CDN and allowlist mode |
| [docs/awg3.md](docs/awg3.md) | the inter-server AWG 3.1 channel, packet-size masking and the first packet before a handshake |
| [docs/standby-exit.md](docs/standby-exit.md) | standby EXIT, the path selector, replacing the primary EXIT |
| [docs/fallback-transport.md](docs/fallback-transport.md) | the fallback tunnel transport inside TLS |
| [docs/dns.md](docs/dns.md) | cascade DNS and foreign names through the EXIT resolver |
| [docs/security-boundary.md](docs/security-boundary.md) | secrets, firewall and trust boundaries |
| [docs/terminal.md](docs/terminal.md) | terminal interface and help |
| [docs/acceptance.md](docs/acceptance.md) | acceptance checks |
| [docs/upstream.md](docs/upstream.md) | pinned third-party component versions |
| [CHANGELOG.md](CHANGELOG.md) | release history |

## What's new

**v3.0** moved the inter-server channel and mobile onto the kernel module with
full AmneziaWG 3.1 (0.85% loss on the channel instead of 6–8%), added the FRONT
role with a CDN fallback, and made the profile structure random for every
installation.

- **v3.11.0:** cold standby and the cause of a failure. The tunnel to the EXIT that carries no traffic is closed: a heartbeat without data at random moments reports on the server, and the tunnel itself is opened for a check once in a few hours; moving to the standby takes as long as before. When a path stops answering, ENTRY works out the cause - a blocked address, a tunnel that does not pass while the address is reachable, a server failure - and changes the source port of the tunnel. The channel between the servers and the mobile/AWG3+ profile got the timers of plain WireGuard: a KeeneticOS router no longer marks a working connection as broken. Commands that reveal secrets or hand the account to a new server require the sudo password. Disk swap switches itself off when the server has enough memory. About sixty bugs from a code review are fixed, including the progress line lost between deploy steps.
- **v3.10.0:** redeploy in one run. A clean installation sets up the standby EXIT, the fallback transport, packet-size masking, foreign DNS through EXIT and leaving a lossy path at once: the installer asks only for the second server and the domain names. The installation and `kalimera-deploy --resume` show the percentage done, the time spent and the time left at the bottom of the screen, and the time of every step at the end. The external port of a client profile is open only while the profile has clients. The first client created by the installer is now an ordinary `vpn-user` client: its configuration is issued and the client is removed by the same command; on a running cascade a plain `--resume` converts it.
- **v3.9.0:** resistance to blocking, and masking. ENTRY moves foreign traffic to a standby EXIT by itself when the primary one stops answering or keeps losing packets, and the primary EXIT is replaced with a new server by one command. A fallback transport carries the same tunnel inside TLS when the direct one is closed. AmneziaWG 3.1 packet-size masking can be switched on without loss: the cause of the earlier loss was found and removed. The first packet before a handshake has the shape of a DNS response instead of a QUIC-like packet. FRONT can serve a site at the domain root instead of a 404. Foreign names can be resolved by the EXIT resolver inside the tunnel. sing-box 1.14.6 is pinned and is updated by its own command with a rollback. Every new feature is switched on by a command and is off until then.
- **v3.8.0:** failures of the server itself. A server reboots by itself after a kernel panic, the kernel watchdog reboots a hung one, and under memory pressure the services that carry traffic are killed last. When the tunnel to EXIT is lost, foreign traffic is rejected instead of leaving from the ENTRY address. `cascade-check` shows the expiry of every TLS certificate of the cascade and warns 10 days ahead. Once a day ENTRY stores an encrypted copy of its state on EXIT and FRONT; `./deploy --restore-entry` restores it on a new server.
- **v3.7.0:** unattended operation. Once a week ENTRY reboots the cascade servers one at a time when an update requires it, and does not start a reboot if a server might not come back. Telegram sends a weekly digest, announces new AmneziaWG and Xray versions and warns about domain expiry ahead of time. `cascade-check` shows the self-healing total for the whole cascade and available updates. Nightly maintenance finishes an interrupted package installation by itself and no longer fails because a mirror was unreachable once.
- **v3.6.0:** self-healing. Every five minutes each server checks itself and fixes a local fault with the action for that exact fault; configuration drift and causes outside the server are named, not fixed. `cascade-check` shows a 24-hour summary: how many faults there were, how many were repaired and what is left. Nightly maintenance records why it failed and no longer fails because of a one-off error.
- **v3.5.2:** a fix release after a review of the whole code base. Changes to the domain, address and port lists survive an ENTRY reboot. The daily audit and Telegram monitoring pass on schedule. Routing rules are applied without gaps, and a cascade update no longer restarts the routing service. Command messages match the outcome.
- **v3.5.1:** client browsers stay on the ENTRY resolver: the bootstrap names of encrypted DNS (DoH) do not resolve, so the domain lists also apply to a browser that used to switch to DoH on its own. In the `selected` scope `proxy-domain` names are resolved by the Russian DoT from ENTRY, with a cache.
- **v3.5.0:** the Russian proxy can carry selected sites only: the `proxy-domain` and `proxy-address` lists, while the rest of the Russian traffic leaves ENTRY directly. The proxy and Telegram notifications can be switched on for a running cascade: `kalimera-deploy --resume --enable-ru-proxy`, `--enable-telegram`; keys and client configs stay the same.
- **v3.4.1:** `dot-switch` refreshes the managed-file checksums itself: after changing the DoT servers the audit no longer reports an integrity error until the next deploy.
- **v3.4.0:** the EXIT MSS is fixed (derived from the channel MTU, so full-size TCP segments no longer stall in the tunnel); Unbound serves a stale answer immediately for up to an hour after the TTL; DNS queries of VLESS clients are answered by the ENTRY resolver; without the RU proxy, Russian names are resolved by Yandex DNS over DoT straight from ENTRY; 38 warm-up names; BBR for the servers' own TCP.
- **v3.3.2:** the DNS defaults apply on their own: an outdated Mullvad entry in the inventory is replaced by the dnscry and Digitale Gesellschaft pair; `dot-switch reset` and the status panel show the same list; the installer accepts `IP:TLS` pairs.
- **v3.3.1:** DNS defaults are now two DoT servers instead of Mullvad (dnscry in Lithuania and Digitale Gesellschaft in Switzerland); prefetch and cache-min-ttl in Unbound; `IP:TLS` pairs in `dot-switch`; the CDN check row is split into DNS and network.
- **v3.3.0:** `cascade-reboot` and `maintenance-time` (ENTRY only): planned
  reboot of the cascade one server at a time, FRONT, EXIT, ENTRY, with a check
  after each step (`--force` continues despite errors), and the nightly
  maintenance time in your own timezone.
- **v3.2.1:** the ENTRY address for the cascade-check report is determined by
  the deploy itself: EXIT and FRONT see it in the deploy session or in the TCP
  connection (this also works behind NAT), so the manual
  `cascade_check_entry_source_ipv4` variable is not needed.
- **v3.2.0:** `cascade-check` on ENTRY checks the whole cascade in one
  command: links and latency, CDN, DNS, EXIT and FRONT, with an OK / WARN /
  FAIL summary. Rolling back an AmneziaWG update no longer depends on the PPA
  or on apt cache cleanup.
- **v3.1.1:** VLESS resolves Russian names on ENTRY with the same DNS
  policy as AmneziaWG (Russian DoH via dnsmasq) instead of the foreign
  Unbound.
- **v3.1.0:** one VLESS profile for several cascades (up to six), moving to
  the next one only when the connection is lost (`vless-user auto`); own
  XHTTP disguise names for every installation, on an existing FRONT -
  `--rotate-front-disguise`; colour reports of `awg-health`, `server-audit`
  and `kalimera-updates` with a verdict and fixes; fixed the route via EXIT
  being lost after nightly maintenance.
- **v3.0.11:** nightly maintenance installs all Ubuntu updates and a new
  kernel (reboot by hand); explicit isolation of clients within one zone on
  ENTRY checked by `awg-health`; the Ubuntu 26.04 upgrade prompt is hidden.
- **v3.0.10:** `server-audit` on ENTRY no longer mistakes sing-box outgoing
  UDP sockets for unexpected listeners.
- **v3.0.9:** `kalimera-updates` on ENTRY and EXIT no longer exits with
  code 141; the command, run without sudo, refreshes package lists, checks and
  shows updates, and names unreachable repositories in an `INFO` line.
- **v3.0.8:** a regular `kalimera-deploy --resume` no longer contacts
  `keyserver.ubuntu.com` when the correct AmneziaWG PPA key is already installed.
- **v3.0.7:** a regular `kalimera-deploy --resume` no longer stops when
  Launchpad with the AmneziaWG PPA is down; package updates do not start
  without it and say why.
- **v3.0.6:** Xray-core v26.10.31 on FRONT; a daily check for new kernel,
  AmneziaWG and Xray versions with an `UPD` notice, plus commands to install them.
- **v3.0.5:** `server-audit` no longer mistakes short-lived outgoing sockets
  for unexpected listeners and prints the port of a real one.
- **v3.0.4:** installation no longer stops in the first stage with
  "Permission denied (publickey)" for root.
- **v3.0.3:** the negotiated client MTU is saved automatically.
- **v3.0.2:** the `fwupd-refresh` timer, which failed daily on VPS, is disabled.
- **v3.0.1:** packet size randomization is off on mobile/AWG3+; with it the
  profile lost about 5% of packets.

Full history in [CHANGELOG.md](CHANGELOG.md).

## Responsible use

KalimeraWG does not guarantee anonymity, IP reputation, availability of an
external proxy or the absence of blocking. An unencrypted protocol stays
unencrypted after it leaves the VPN. You are responsible for lawful use and for
following the rules of your hosting provider, proxy provider and the networks
you connect to.

KalimeraWG is not an official Amnezia VPN project. Third-party components and
their licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
The project is distributed under the [MIT](LICENSE) license.
