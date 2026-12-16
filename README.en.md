<p align="center">
  <a href="README.md">Русский</a> ·
  <a href="README.en.md"><b>English</b></a>
</p>

<p align="center">
  <img src="assets/logo.svg" alt="" width="88">
</p>

<h1 align="center">KalimeraWG</h1>

<p align="center">
  <b>A self-hosted platform for deploying, managing and operating<br>
  resilient multi-server VPN infrastructure.</b>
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
  <a href="#architecture">Architecture</a> ·
  <a href="#resilience-and-route-management">Resilience</a> ·
  <a href="#centralized-management">Management</a> ·
  <a href="#documentation">Documentation</a>
</p>

---

KalimeraWG joins two to five Ubuntu 24.04 servers into one system, a cascade:
an entry node in your country (ENTRY), up to three exit nodes abroad (EXIT) and
a fallback TLS entry (FRONT). Devices connect over AmneziaWG 3.1 or VLESS.
Russian sites are reached directly; everything else goes through the EXIT that
is currently the fastest and most stable. The traffic policy is built for users
in Russia.

The installer is one part of the platform. After installation the platform
operates the cascade itself: it selects the path, detects and repairs faults,
applies one configuration to every server and shows the state of the whole
chain in a single menu. There is no web panel and no agents: management runs
over SSH from ENTRY.

## Quick start

| | What you need |
|---|---|
| **ENTRY** | a VPS in your country with a public IPv4. The installer runs here, and so does all management |
| **EXIT** | a VPS abroad with a public IPv4; optionally one or two more at other providers |
| **FRONT** | optional: a VPS with a domain for the fallback TLS entry |
| **System** | a clean Ubuntu 24.04 LTS on every server |
| **Access** | to EXIT and FRONT: SSH with a password, as root or as a user with `sudo`; the installer leaves key-only access behind |

On ENTRY, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v4.0.0/install.sh | bash
```

The command installs the pinned `v4.0.0` release. The installer asks for the
server addresses, your public SSH key and the composition of the cascade, then
configures every server in one run: 20-40 minutes for ENTRY, EXIT and FRONT. If
SSH drops, the deploy keeps running: `kalimera-deploy --attach` returns to it,
and `./deploy --resume` continues an interrupted installation.

After installation log in to ENTRY as `kalimera`:

```bash
kalimera               # menu: the state of the cascade and every action
cascade-check          # checks every server; the expected result is FAIL 0
vpn-user phone mobile  # a new AmneziaWG device
controller-backup key  # the recovery key: keep it off the servers
```

> [!IMPORTANT]
> Without the recovery key nobody can open the encrypted copy of the state, and
> a lost ENTRY would have to be installed from scratch.

Preparing servers and a CDN, installing through Git, first devices:
[docs/install.en.md](docs/install.en.md). The installer's questions:
[docs/interactive-deploy.md](docs/interactive-deploy.md) (in Russian).

## Features

| Area | What you get |
|---|---|
| **Deployment** | One run configures every server. `kalimera-deploy --resume` applies the configuration again; features are switched on with flags on a running cascade, several in one run |
| **Paths and exits** | Up to three EXIT servers with cold standby. The path selector measures delay, loss and speed and keeps traffic on the fastest stable path. The fallback transport carries the tunnel inside TLS. Optionally the internet exit goes through Cloudflare WARP, including your own Zero Trust organization |
| **Entries** | AmneziaWG 3.1 with masking; a fallback VLESS/XHTTP entry through FRONT, directly or via a cloud CDN |
| **Traffic policy** | Russian networks and domains leave directly from ENTRY, selected lists through a SOCKS5 proxy, chosen domains straight from the device. Lists change with one command; `proxy-trackers apply` moves trackers and address checkers. Clients get DNS only from the cascade resolver |
| **Devices** | AmneziaWG profiles for phones, computers and routers. VLESS profiles by subscription: AUTO, MAIN and RESERVE sets, a per-device "direct" list, and a view of who has already updated |
| **Management** | The `kalimera` menu, the cascade map, commands of any server from ENTRY, configuration revision, operations journal, settings layers, planned maintenance |
| **Operations** | Self-diagnosis and self-healing, nightly updates, a weekly one-by-one reboot with safety guards, WARP and kernel watchdogs, Telegram notices |
| **Security** | Plaintext secrets in memory only, key-only SSH, no browsing logs |

What KalimeraWG does not do: it promises neither anonymity nor a way around
every block, installs no web panel, keeps no browsing logs and does not update
AmneziaWG, Xray or sing-box without your command.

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

After ENTRY the route depends on the destination, not on how the device
connected: foreign traffic goes through the tunnel to the active EXIT, Russian
traffic leaves directly from ENTRY or through a SOCKS5 proxy. If no EXIT
responds, foreign traffic is rejected and never leaves from the ENTRY address.
Traffic-flow and recovery diagrams and the description of the cascade as one
system: [docs/architecture.en.md](docs/architecture.en.md).

## Resilience and route management

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/route-failover-en-mobile.svg">
    <img src="assets/route-failover-en.svg" alt="Route failover: the primary EXIT stops responding, both standbys are opened and checked, after 30-40 seconds traffic runs through the standby, and after 15 minutes of stable answers it returns to the primary" width="760">
  </picture>
</p>

| What happened | What the cascade does | How long it takes |
|---|---|---|
| An EXIT stopped answering | moves traffic to another EXIT; moves it back after 15 minutes of stable answers | 30-40 seconds |
| A path answers but is slow or lossy | in fastest-path mode compares the paths and moves traffic to the best stable one | from 3 minutes of comparison |
| The UDP tunnel is blocked | carries the same tunnel inside TLS over TCP and changes the source port | about 1.5 minutes |
| An EXIT address is blocked | traffic is already on another EXIT; ENTRY names the cause, and the server is replaced with one command | diagnosis in about 5 minutes |
| AmneziaWG is blocked for the client | the device connects to FRONT over VLESS, in allowlist mode through a cloud CDN | the profile is issued in advance |
| WARP on an EXIT stops answering | new connections leave from the EXIT address and return to WARP by themselves; on a long failure the watchdog tries the second protocol, MASQUE | 10-20 seconds |
| A service stopped, a rule is gone | the server restarts the service or restores the rule by itself | a check every 5 minutes |
| A server hung or the kernel crashed | it reboots by itself | from 10 seconds to 2 minutes |
| ENTRY is lost | restored on a new server from the encrypted copy | by hand |

The rows about standby EXIT servers, the fallback transport, FRONT and WARP
apply to a cascade that has them installed. `exit-path status` shows the state
of the paths (the interface is in Russian):

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-paths-mobile.svg">
    <img src="assets/screen-paths.svg" alt="Terminal: exit-path status shows three paths to EXIT, the active path, the measured speeds and the last choice" width="760">
  </picture>
</p>

Details (in Russian): [docs/standby-exit.md](docs/standby-exit.md) covers the
paths, the fastest-path mode, the third EXIT and cold standby;
[docs/fallback-transport.md](docs/fallback-transport.md) the tunnel inside TLS;
[docs/exit-warp.md](docs/exit-warp.md) the exit through WARP;
[docs/reverse-probe.md](docs/reverse-probe.md) the reverse probe.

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
  no password; changes ask for the sudo password.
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
| Access | key-only SSH for a dedicated administrator, root disabled; commands that reveal secrets or change the composition of the cascade ask for the sudo password |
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

**Features.** What is on right away and what `kalimera-deploy --resume` switches
on with a flag:

| Feature | Clean installation | Running cascade |
|---|---|---|
| Standby EXIT and cold standby | an installer question, default "yes" | `--enable-standby-exit` |
| Third EXIT | an installer question, default "no" | `--enable-third-exit` |
| Fastest path | a shared question, default "yes"; with a standby EXIT | `--enable-fastest-path` |
| Leaving a path that loses packets | the same shared question | `--enable-loss-switch` |
| Fallback transport inside TLS | an installer question, default "yes" | `--enable-fallback-transport` |
| Packet-size masking | the same shared question | `--enable-size-masking` |
| Foreign DNS through the EXIT resolver | the same shared question | `--enable-dns-via-exit` |
| Exit through Cloudflare WARP | an installer question, default "no": it needs consent to the Cloudflare terms | `--enable-exit-warp` |
| Zero Trust for WARP | only by the command, with the organization's service token | `--enable-warp-zero-trust` |
| Reverse probe (`reverse-probe status` on EXIT) | an installer question, default "no" | `--enable-reverse-probe` |
| FRONT, RU proxy, Telegram, a site at the FRONT domain root | installer questions | `--enable-front`, `--enable-ru-proxy`, `--enable-telegram`, `--enable-front-site` |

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
AmneziaWG, Xray and sing-box are updated by separate commands with verification
and rollback: `--update-amneziawg`, `--update-xray`, `--update-sing-box`.
Earlier releases stay available under their tags.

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
