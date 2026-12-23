<p align="center">
  <a href="README.md">Русский</a> ·
  <a href="README.en.md"><b>English</b></a>
</p>

<h1 align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/hero-en-mobile.svg">
    <img src="assets/hero-en.svg" alt="KalimeraWG" width="100%">
  </picture>
</h1>

<p align="center">
  <b>Your own servers, a route and a transport that fit the network,<br>
  the whole chain managed from one menu.</b>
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
  <a href="#modules-for-your-conditions">Modules</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#resilience-changing-the-route-and-the-transport">Resilience</a> ·
  <a href="#internet-exit-warp-and-zero-trust">WARP and Zero Trust</a> ·
  <a href="#russian-traffic-the-soax-proxy">SOAX</a> ·
  <a href="#centralized-management">Management</a> ·
  <a href="#documentation">Documentation</a>
</p>

---

KalimeraWG is a specialized platform for managing distributed network
infrastructure. It joins two to five of your servers into one system and keeps
running it after installation: it selects the route and the transport, detects
and repairs faults, applies one configuration to every server and shows the
state of the whole chain in a single menu.

It is not a cascade with a fixed layout. The base is an entry in your country
(ENTRY) and an exit abroad (EXIT). Everything else is a module that is switched
on for particular conditions: up to three EXIT servers with fastest-path
selection, a tunnel inside TLS, a fallback entry through a cloud CDN, an exit
through Cloudflare WARP or your own Zero Trust organization, a SOAX proxy for
Russian traffic. A module is added to a running system with one command, without
reinstalling.

Devices connect over AmneziaWG 3.1 or VLESS. Russian sites are reached directly,
everything else goes through EXIT: the traffic policy is built for users in
Russia. There is no web panel and there are no agents on the servers: management
runs over SSH from ENTRY.

## Quick start

| | What you need |
|---|---|
| **ENTRY** | a VPS in your country with a public IPv4. The installer runs here, and so does all management |
| **EXIT** | a VPS abroad with a public IPv4; optionally one or two more at other providers |
| **FRONT** | optional: a VPS with a domain for the fallback TLS entry |
| **System** | a clean Ubuntu 24.04 LTS on every server |
| **Access** | to EXIT and FRONT: SSH as root or as a user with `sudo`, **with a password or with an SSH key**; the installer leaves key-only access behind |

### If a server has only a key, or root login is disabled

Cloud VPS are often created without a password: the provider gives you an
ordinary user and its SSH key. There is no need to enable password login on
such a server: this is how releases newer than 4.0.0 work, and release 4.0.0 is
covered below. When the installer asks for the user, name that user; when it
asks for the SSH password, press Enter and give the private key file you use to
log in to the server. From there the installer does the rest:

- logs in with that key and adds the management key of the cascade for the user;
- gets root rights through `sudo`; if `sudo` asks for a password, the installer
  asks you for it once and checks it on the server;
- at the end leaves only the `kalimera` login with your key on the server.

Put the key file on ENTRY beforehand with mode `600` and delete it after the
installation: the installer neither copies it nor remembers it. A key with a
passphrase works too, the installer asks for the passphrase.

You can also do without a file: before the password question the installer
shows the management key of the cascade. Give it to the provider when the
server is created, or append it to `~/.ssh/authorized_keys` of the user on the
server yourself, and press Enter at both questions. This way your private key
never leaves your computer.

On ENTRY the installer runs locally as root. If you logged in as an ordinary
user with `sudo`, the install command continues as root by itself.

**Release 4.0.0 and earlier.** Login with a key and the switch to root through
`sudo` appeared after release 4.0.0. Its installer accepts only a password for
the first login and runs only as root (`sudo -i` if you logged in as an ordinary
user). On an EXIT or FRONT that lets in only a key, run this as your user before
installing such a release:

```bash
sudo passwd root
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' | sudo tee /etc/ssh/sshd_config.d/01-bootstrap.conf
sudo sshd -t && sudo systemctl restart ssh
```

Keep the session open and check `ssh root@IP` with the password from another
computer. After installation remove the temporary file (by then the installer's
settings already override it and password login is closed):

```bash
sudo rm /etc/ssh/sshd_config.d/01-bootstrap.conf && sudo systemctl restart ssh
```

### Run the installer

On ENTRY, as root. A user with `sudo` runs the same command: in releases newer
than 4.0.0 it continues as root by itself, in release 4.0.0 run `sudo -i` first.

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v4.0.0/install.sh | bash
```

The command installs the pinned `v4.0.0` release. The installer asks for the
server addresses, your public SSH key and the composition of the cascade, then
configures every server in one run: 20-40 minutes for ENTRY, EXIT and FRONT. If
SSH drops, the deploy keeps running: `kalimera-deploy --attach` returns to it,
and `./deploy --resume` continues an interrupted installation.

<details>
<summary><b>Installing through Git, with a look at the code first</b></summary>

```bash
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y git
git clone --branch v4.0.0 --depth 1 \
  https://github.com/FujitaKinzoku/KalimeraWG.git /root/KalimeraWG
cd /root/KalimeraWG
./deploy
```

</details>

<details>
<summary><b>Preparing a CDN (FRONT through a CDN only)</b></summary>

1. The A record of the origin domain, for example `example.com`, points to FRONT.
2. CDN resource: HTTPS origin on that domain, Host header and SNI equal to the
   origin domain, caching off, GET allowed.
3. The public CDN domain, for example `cdn.example.com`, is set up in DNS as
   your CDN provider instructs.

</details>

### After installation

Log in to ENTRY as `kalimera`:

```bash
kalimera               # menu: the state of the cascade and every action
cascade-check          # checks every server; the expected result is FAIL 0
vpn-user phone mobile  # a new AmneziaWG device
controller-backup key  # the recovery key: keep it off the servers
```

> [!IMPORTANT]
> Without the recovery key nobody can open the encrypted copy of the state, and
> a lost ENTRY would have to be installed from scratch.

More: [docs/install.en.md](docs/install.en.md) covers preparation and the first
devices, [docs/interactive-deploy.md](docs/interactive-deploy.md) (in Russian)
the installer's questions.

## What makes it different

| Feature | What it gives you |
|---|---|
| **Routes are chosen by measurement** | The selector compares delay, loss and speed of up to three EXIT servers and keeps traffic on the fastest stable one. A decision takes several measurement rounds, so traffic does not flap |
| **A failure does not cut the connection** | Every link has a replacement: another EXIT, another transport, another WARP protocol, a direct exit, another entry. The move is automatic, and so is the return |
| **Nothing leaks on a failure** | If no EXIT responds, foreign traffic is rejected instead of leaving from the ENTRY address. Clients get DNS only from the cascade resolver |
| **The fallback entry looks like an ordinary site** | FRONT accepts VLESS over TLS directly or through a cloud CDN, and can serve a site at the domain root |
| **The servers work as one system** | One configuration with a revision, one cascade map, commands of any server typed on ENTRY, an operations journal |
| **The cascade maintains itself** | Self-healing, nightly updates, a one-by-one reboot with safety guards, a failure diagnosis in Telegram |
| **Profiles update without anyone's help** | A VLESS subscription inside the tunnel: AUTO, MAIN and RESERVE sets, a second cascade as a reserve, a per-device "direct" list |
| **Servers keep nothing extra** | Plaintext secrets in memory only, no browsing logs, key-only SSH |

What KalimeraWG does not do: it promises neither anonymity nor a way around
every block, installs no web panel and does not update AmneziaWG, Xray or
sing-box without your command. Xray is also installed by a plain
`kalimera-deploy --resume` of a release that pins a newer version.

## Modules for your conditions

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/modules-en-mobile.svg">
    <img src="assets/modules-en.svg" alt="KalimeraWG modules: device entry, paths to EXIT, internet exit, Russian traffic, DNS and masking, management and operations; some are there from the start, the rest is optional" width="760">
  </picture>
</p>

| Your conditions | What to switch on |
|---|---|
| You need your own exit abroad and direct access to Russian sites | the base: ENTRY and one EXIT |
| Speed drops in the evening, the provider is unreliable | a standby and a third EXIT at other providers, the fastest path |
| UDP between the servers is blocked | the fallback transport: the same tunnel inside TLS |
| The carrier blocks AmneziaWG | FRONT: an entry over VLESS on top of TLS |
| Allowlist mode | FRONT behind a cloud CDN |
| Websites must not see the EXIT address | the exit through WARP or your Zero Trust organization |
| Russian services reject data-center addresses | a SOAX proxy or another SOCKS5 |
| An app must see the phone's own address | domains straight from the device in the VLESS profile (`client-direct`) |
| You need a reserve for the loss of a whole cascade | a second cascade as RESERVE in the same subscriptions |

Every module is switched on at installation or later: `kalimera-deploy --resume`
with a flag, several flags in one run. A "shared question" is one installer
question about several modules at once.

| Module | Clean installation | Running cascade |
|---|---|---|
| **Standby EXIT** and cold standby: a second server, its tunnel stays closed until needed | a question, default "yes" | `--enable-standby-exit` |
| **Third EXIT**: the choice among three servers | a question, default "no" | `--enable-third-exit` |
| **Fastest path**: the route by delay, loss and speed | the shared question, "yes" | `--enable-fastest-path` |
| **Leaving a lossy path**: the same for a cascade with a fixed primary EXIT | the shared question, "yes" | `--enable-loss-switch` |
| **Fallback transport**: the tunnel inside TLS over TCP | a question, default "yes" | `--enable-fallback-transport` |
| **Reverse probe**: is the block one-way (`reverse-probe status` on EXIT) | a question, default "no" | `--enable-reverse-probe` |
| **Exit through WARP**: WireGuard with MASQUE as a fallback | a question, default "no": it needs consent to the Cloudflare terms | `--enable-exit-warp` |
| **Zero Trust**: WireGuard through your Cloudflare organization | only by the command, with a service token | `--enable-warp-zero-trust` |
| **Russian proxy**: SOAX or another SOCKS5 | a question | `--enable-ru-proxy` |
| **SOAX auto-tuning**: a lasting session, city, carrier, fallback levels | only by the command, with an API key | `--enable-soax-auto` |
| **SOAX refusal bypass** | together with the proxy | on by itself; off: `--disable-proxy-refusal-fallback` |
| **FRONT**: an entry over VLESS, directly or through a CDN | a question | `--enable-front` |
| **A site at the FRONT root** instead of a 404 | a question | `--enable-front-site` |
| **A spare CDN**: one more CDN resource with the same origin, in AUTO or as a cold reserve | only by the command | `--enable-spare-cdn` |
| **An emergency channel through an S3 bucket** (Xray XDRIVE): a cold reserve, switched on by a command or by the phone's knock | only by the command | `--enable-bucket-channel` |
| **Packet-size masking** | the shared question, "yes" | `--enable-size-masking` |
| **Foreign DNS through the EXIT resolver** | the shared question, "yes" | `--enable-dns-via-exit` |
| **Telegram notices** | a question, default "no" | `--enable-telegram` |

The "Функции каскада" section of the `kalimera` menu shows what is on and what
can be switched on. The order and compatibility of the flags:
[docs/interactive-deploy.md](docs/interactive-deploy.md#несколько-функций-одним-запуском)
(in Russian).

## Architecture

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/architecture-en-mobile.svg">
    <img src="assets/architecture-en.svg" alt="KalimeraWG architecture: devices connect to ENTRY over AmneziaWG or over VLESS through FRONT and a cloud CDN; ENTRY handles DNS, the routing policy and the path choice and acts as the controller; three EXIT servers abroad, one carries traffic and two are on cold standby; the operator works on ENTRY only" width="760">
  </picture>
</p>

| Server | Role | Required |
|---|---|---|
| **ENTRY** | Accepts devices, answers DNS, splits traffic by policy, selects the path to EXIT. It also hosts the controller: the installer, the menu and the checks | always |
| **EXIT primary** | Releases foreign traffic to the internet. The tunnel port is open to the ENTRY address only | always |
| **EXIT standby, EXIT third** | Servers at other providers. The tunnel stays closed while a server carries no traffic: this is cold standby | optional |
| **FRONT** | A fallback entry over VLESS on top of TLS: from outside it is ordinary HTTPS. It hands traffic to ENTRY over a closed service connection | optional |

There are three ways to connect, and after ENTRY the destination decides the
route:

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/traffic-flow-en-mobile.svg">
    <img src="assets/traffic-flow-en.svg" alt="Traffic flows: a device reaches ENTRY over AmneziaWG, over VLESS through FRONT, or through a CDN and FRONT; foreign traffic goes to the active EXIT, Russian networks and domains leave directly from ENTRY, selected lists go through a SOCKS5 proxy" width="760">
  </picture>
</p>

The cascade as one system, its limits and what is not part of the platform:
[docs/architecture.en.md](docs/architecture.en.md).

## Resilience: changing the route and the transport

The cascade moves traffic away from a faulty link by itself. In the diagrams
time runs left to right: the green bar carries traffic, the blue arrow is a move.

| What happened | What the cascade does | How long it takes |
|---|---|---|
| An EXIT stopped answering | moves traffic to another EXIT; moves it back after 15 minutes of stable answers | 30-40 seconds |
| A path answers but is slow or lossy | compares the paths and moves traffic to the best stable one | from 3 minutes of comparison |
| The UDP tunnel is blocked | carries the same tunnel inside TLS over TCP and changes the source port | about 1.5 minutes |
| An EXIT address is blocked | traffic is already on another EXIT; ENTRY names the cause, and the server is replaced with one command | diagnosis in about 5 minutes |
| No EXIT responds | foreign traffic is rejected, Russian traffic goes directly | immediately |
| AmneziaWG is blocked for the client | the device connects over VLESS to FRONT or through a CDN | the profile is issued in advance |
| WARP or Zero Trust does not answer | a direct exit from the EXIT address, then the second protocol, MASQUE | 10-20 seconds; MASQUE after 5 minutes |
| The SOAX proxy does not answer | a new address, the next level; meanwhile the lists go directly from ENTRY | about a minute |
| A service stopped, a rule is gone | the server restarts the service or restores the rule by itself | a check every 5 minutes |
| A server hung or the kernel crashed | it reboots by itself | from 10 seconds to 2 minutes |
| ENTRY is lost | restored on a new server from the encrypted copy | by hand |

A row applies to a cascade that has the corresponding module switched on.

### Paths to EXIT

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/route-failover-en-mobile.svg">
    <img src="assets/route-failover-en.svg" alt="An EXIT stopped responding: both standbys are opened and checked, after 30-40 seconds traffic runs through the standby, and after 15 minutes of stable answers it returns to the primary" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-slow-en-mobile.svg">
    <img src="assets/fail-slow-en.svg" alt="A path slows down or loses packets: a candidate is opened, after 3 minutes traffic moves to it, after 30 minutes every path is measured again" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-transport-en-mobile.svg">
    <img src="assets/fail-transport-en.svg" alt="UDP is blocked: in about a minute and a half the same tunnel runs inside TLS over TCP, and once a day the direct path is tried again" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-address-en-mobile.svg">
    <img src="assets/fail-address-en.svg" alt="An EXIT address is blocked: after 30-40 seconds traffic is on the standby, after 5 minutes the cause is known, the server is replaced with one command" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-none-en-mobile.svg">
    <img src="assets/fail-none-en.svg" alt="No EXIT responds: foreign traffic is rejected at ENTRY, Russian traffic keeps going directly" width="760">
  </picture>
</p>

`exit-path status` shows the state of the paths (the interface is in Russian):

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-paths-mobile.svg">
    <img src="assets/screen-paths.svg" alt="Terminal: exit-path status shows three paths to EXIT, the active path, the measured speeds and the last choice" width="760">
  </picture>
</p>

### Device entry

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-client-en-mobile.svg">
    <img src="assets/fail-client-en.svg" alt="AmneziaWG is blocked for the device: a VLESS profile through FRONT is switched on, in allowlist mode through a cloud CDN" width="760">
  </picture>
</p>

A field test confirmed that with allowlist mode active a new session is
established through a cloud CDN and FRONT. The result applies to the networks,
the CDN and the moment that were tested.

Details (in Russian): [docs/standby-exit.md](docs/standby-exit.md) covers the
paths, the fastest-path mode, the third EXIT and the cause of a failure;
[docs/fallback-transport.md](docs/fallback-transport.md) the tunnel inside TLS;
[docs/reverse-probe.md](docs/reverse-probe.md) the reverse probe;
[docs/front-relay.md](docs/front-relay.md) FRONT, the CDN and subscriptions.

## Internet exit: WARP and Zero Trust

Normally websites see the EXIT address, the same one ENTRY connects to. The exit
through Cloudflare separates the two: complaints and blocklists get a Cloudflare
address, not your server.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/warp-en-mobile.svg">
    <img src="assets/warp-en.svg" alt="Internet exit: the watchdog on EXIT sends traffic through WireGuard with a Zero Trust account or the ordinary WARP registration, through MASQUE as a fallback, and directly from the EXIT address while WARP is unhealthy" width="760">
  </picture>
</p>

| Option | When to choose it |
|---|---|
| **Directly from EXIT** | how a cascade works without the module; fewer links, the highest speed |
| **WARP** | a free registration on every EXIT, nothing to set up |
| **Zero Trust** | WireGuard runs through your Cloudflare organization: you need the organization, a service token and a device enrollment rule. Ordinary WARP stays as the fallback |

```bash
kalimera-deploy --resume --enable-exit-warp         # exit through WARP
kalimera-deploy --resume --enable-warp-zero-trust   # WireGuard through your organization
```

While Cloudflare stalls, the cascade does not wait: the exit and the protocol
change.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-warp-en-mobile.svg">
    <img src="assets/fail-warp-en.svg" alt="WARP stalls: after 10-20 seconds new connections leave from the EXIT address, and after 90 seconds of clean checks they return to WARP" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-zero-trust-en-mobile.svg">
    <img src="assets/fail-zero-trust-en.svg" alt="Zero Trust stopped responding: a direct exit, after 5 minutes MASQUE on the ordinary WARP registration, after 30 minutes WireGuard is probed aside and returns traffic after 15 minutes without delay" width="760">
  </picture>
</p>

WARP and Zero Trust are third-party services. Their terms restrict this kind of
use and Cloudflare may suspend the service: the installer shows the terms and
asks for consent, and if the service is suspended the cascade moves to the
direct exit by itself. Some sites show Cloudflare addresses an "are you human"
check; `warp-bypass add DOMAIN` releases such a site past WARP. Details:
[docs/exit-warp.md](docs/exit-warp.md) (in Russian).

## Russian traffic: the SOAX proxy

Some Russian services reject data-center addresses or look for signs of a VPN.
For them ENTRY sends the selected sites through a proxy with the address of a
Russian ISP, while the rest of the Russian traffic still goes directly.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/soax-en-mobile.svg">
    <img src="assets/soax-en.svg" alt="Russian traffic through SOAX: domain and network lists, trackers and address checkers go through a SOAX session with the levels city and carrier, city, region, all of Russia; on a failure directly from ENTRY" width="760">
  </picture>
</p>

```bash
kalimera-deploy --resume --enable-ru-proxy --enable-soax-auto   # the proxy and auto-tuning
proxy-domain add example.ru    # a site through the proxy
proxy-trackers apply           # trackers and address checkers with one command
ru-proxy traffic               # how much traffic went through the proxy and where
```

- **What to send** is your choice: only the lists or all Russian traffic. Known
  trackers and address checkers are moved by `proxy-trackers apply`.
- **Auto-tuning** keeps one SOAX session with the region, city and carrier you
  picked, and widens the rules by itself when no suitable node is available.
- **A separate SOAX package** for each cascade is created by the same run with an
  administrator key.
- **Another SOCKS5** is connected the same way, without auto-tuning.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-proxy-en-mobile.svg">
    <img src="assets/fail-proxy-en.svg" alt="SOAX stopped responding: auto-tuning changes the address and the level, after a minute the lists go directly from ENTRY, after three successful checks they return to the proxy" width="760">
  </picture>
</p>

Details (in Russian): [docs/soax-auto.md](docs/soax-auto.md) covers auto-tuning
and the balance, [docs/soax-package.md](docs/soax-package.md) a package per
cascade, [docs/proxy-refusals.md](docs/proxy-refusals.md) SOAX refusals,
[docs/proxy-traffic.md](docs/proxy-traffic.md) traffic by domain.

## Centralized management

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/control-plane-en-mobile.svg">
    <img src="assets/control-plane-en.svg" alt="Control plane: the operator logs in over SSH to ENTRY, which holds the kalimera menu, kalimera-deploy, cascade-check, the revision and the journal; ENTRY applies configuration and runs commands on FRONT and three EXIT servers over SSH" width="760">
  </picture>
</p>

The whole cascade is managed from ENTRY. There is no need to remember commands:
`kalimera` opens a menu where you pick a task from a list, and the menu shows
the command it is about to run.

- **Cascade map.** The traffic path, one line per server and a summary:
  `kalimera-status --cascade`, or the first screen of the menu.
- **Commands of other servers.** `vless-user`, `exit-warp` and
  `kalimera-on front|exit|exit2|exit3 COMMAND` are typed on ENTRY. Viewing needs
  no password; changes, profiles and links ask for the sudo password - on
  every server.
- **One configuration.** Every run gets a revision and every server keeps its
  mark, so a server that is behind shows up in `cascade-check` and on the map.
  `kalimera-deploy --journal` shows what was applied and when,
  `kalimera-settings` which value is in effect and where it comes from.
- **Planned maintenance.** `cascade-maintenance start exit` moves traffic away
  from a server and pauses the notices; `cascade-reboot` reboots the servers one
  by one.
- **Traffic does not depend on the controller.** Tunnels, the path selector and
  the watchdogs are services on the servers themselves: they keep working while
  no deploy or menu is running.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-cascade-map-mobile.svg">
    <img src="assets/screen-cascade-map.svg" alt="Terminal: the cascade map shows the traffic path, the links between servers and the state of every server with its configuration revision" width="760">
  </picture>
</p>

The interface and all of its screens: [docs/terminal.md](docs/terminal.md) (in
Russian). Commands by task: [docs/commands.en.md](docs/commands.en.md).

## Security

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/secrets-en-mobile.svg">
    <img src="assets/secrets-en.svg" alt="Secrets are opened in memory only: the disk holds an encrypted bundle and one key share, the second share comes from another server at boot" width="760">
  </picture>
</p>

| Area | How it is protected |
|---|---|
| Secrets | on the servers Shamir 2-of-N plus AES-256-GCM, plaintext in memory only; in the repository and on the controller, Ansible Vault |
| Boot | services wait for a quorum of key shares and check pinned SSH host keys; a modified secret bundle does not start |
| Access | key-only SSH for a dedicated administrator, root disabled; only status, lists and checks run without a password, while changes, issuing profiles or links and printing secrets ask for the sudo password |
| Network | default-deny UFW; the EXIT tunnel port is open to the ENTRY address only; clients cannot reach each other or the private networks behind the servers |
| Leaks | foreign traffic never leaves from the ENTRY address, even when no EXIT responds; clients get DNS only from the cascade resolver |
| Logs | journald, Fail2Ban and login accounting live in memory only; UFW and DNS logs, shell history and core dumps are disabled |
| Updates | pinned versions and checksums of third-party components, verification and automatic rollback |

Threat model and vulnerability reporting: [SECURITY.md](SECURITY.md),
[docs/security-boundary.md](docs/security-boundary.md),
[docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md) (the last two in Russian).

## Supported configurations and requirements

**Servers.** Ubuntu 24.04 LTS with a public IPv4. ENTRY and one EXIT are
required; the standby and third EXIT, FRONT, a cloud CDN, a SOCKS5 proxy, the
exit through WARP and Telegram are optional, at installation or later.

**Devices.** AmneziaVPN and AmneziaWG on phones and computers, KeeneticOS
routers; for VLESS, clients based on Xray-core. AmneziaWG profiles: `balanced`,
`performance`, `masking`, `mobile/AWG3+`, and `old` for KeeneticOS 4.2-5.0.

**Modules.** What is installed right away and what is switched on later:
["Modules for your conditions"](#modules-for-your-conditions).

What has been verified on real servers and what only by tests:
[docs/architecture.en.md](docs/architecture.en.md#what-has-been-verified).

## Documentation

English documents: [docs/install.en.md](docs/install.en.md),
[docs/architecture.en.md](docs/architecture.en.md),
[docs/commands.en.md](docs/commands.en.md),
[docs/operations.en.md](docs/operations.en.md). The rest of the documentation
is in Russian.

| Document | What it covers |
|---|---|
| [docs/install.en.md](docs/install.en.md) | preparing servers, installation, first devices |
| [docs/architecture.en.md](docs/architecture.en.md) | the cascade as one system: roles, traffic flows, management, recovery |
| [docs/commands.en.md](docs/commands.en.md) | commands by task |
| [docs/operations.en.md](docs/operations.en.md) | updates, unattended operation, planned maintenance, restoring ENTRY |
| [docs/terminal.md](docs/terminal.md) | the menu, the cascade map, status screens |
| [docs/interactive-deploy.md](docs/interactive-deploy.md) | installer questions, domain policy, applying again, revision and journal |
| [docs/standby-exit.md](docs/standby-exit.md) | paths to EXIT: standby and third server, fastest path, cold standby |
| [docs/fallback-transport.md](docs/fallback-transport.md) | the fallback transport of the tunnel inside TLS |
| [docs/exit-warp.md](docs/exit-warp.md) | the internet exit through Cloudflare WARP and Zero Trust |
| [docs/reverse-probe.md](docs/reverse-probe.md) | the reverse probe when an EXIT address is blocked |
| [docs/front-relay.md](docs/front-relay.md) | FRONT, CDN, VLESS profiles and subscriptions |
| [docs/bucket-channel.md](docs/bucket-channel.md) | The emergency VLESS channel through an S3 bucket: cold reserve, switching on, the knock (in Russian) |
| [docs/dns-api.md](docs/dns-api.md) | DNS provider API token: the installer changes A records when a server is replaced (in Russian) |
| [docs/soax-auto.md](docs/soax-auto.md), [docs/soax-package.md](docs/soax-package.md) | SOAX auto-tuning, the balance, a package per cascade |
| [docs/proxy-refusals.md](docs/proxy-refusals.md), [docs/proxy-traffic.md](docs/proxy-traffic.md) | sites that SOAX refuses; proxy traffic by domain |
| [docs/dns.md](docs/dns.md) | DNS of the cascade |
| [docs/settings.md](docs/settings.md) | settings layers: which value is in effect and why |
| [docs/security-boundary.md](docs/security-boundary.md), [docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md) | trust boundaries and the secret store |
| [docs/acceptance.md](docs/acceptance.md) | acceptance testing and verified scenarios |
| [CHANGELOG.md](CHANGELOG.md) | release history |

## Updating and maintenance

Moving to a new release, on ENTRY:

```bash
sudo git --no-pager -C /root/KalimeraWG fetch origin --tags --force
sudo git --no-pager -C /root/KalimeraWG switch --detach v4.0.0
kalimera-deploy --resume
```

Read the [release notes](https://github.com/FujitaKinzoku/KalimeraWG/releases)
before updating: some releases require device profiles to be issued again.
AmneziaWG and sing-box are updated by separate commands with verification and
rollback: `--update-amneziawg`, `--update-sing-box`. Xray is installed with
verification and rollback by `--update-xray`. When a release pins a newer Xray,
a plain `kalimera-deploy --resume` installs it too: with the CDN check at the
end, but without an automatic return. Earlier releases stay available under
their tags.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/recovery-en-mobile.svg">
    <img src="assets/recovery-en.svg" alt="Recovery logic: four layers - path to EXIT, internet exit, server, cascade - each detects a fault, finds the cause, acts and returns to normal operation" width="760">
  </picture>
</p>

Without anyone's help the cascade installs Ubuntu updates, reboots the servers
one by one once a week, watches the certificates and stores an encrypted copy
of the ENTRY state on the other servers. What exactly and when:
[docs/operations.en.md](docs/operations.en.md).

## License

[MIT](LICENSE). Third-party components and their licenses:
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). KalimeraWG is not an official
Amnezia VPN project.

You are responsible for the lawfulness of use and for following the rules of
your hosting provider, proxy provider and the networks you connect to. The
project guarantees neither anonymity, nor the reputation of IP addresses, nor
the absence of blocking.
