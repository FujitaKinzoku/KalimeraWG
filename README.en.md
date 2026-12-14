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
  <b>Your own AmneziaWG 3.1 VPN cascade in one command.</b><br>
  Enter in your own country, exit abroad, keep Russian sites direct.<br>
  A standby server and a fallback entry for when things get blocked.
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
  <a href="#how-it-works">How it works</a> ·
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#day-to-day-use">Commands</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="https://github.com/FujitaKinzoku/KalimeraWG/releases">Releases</a>
</p>

---

KalimeraWG is an Ansible-based installer that turns two to four clean Ubuntu
24.04 VPS into a ready-to-use VPN cascade. You answer the installer's questions
and get working servers, a first client and a set of commands for everyday
operation. No hand-editing of configs, `iptables` or `systemd`. It is built for
users in Russia: traffic is split by Russian networks and domains.

**Why a cascade.** The client connects to an ENTRY server in its own country:
such connections are blocked less often and are faster. From there, traffic
travels through a dedicated tunnel to an EXIT server abroad, and websites see
the EXIT address. Russian sites still open directly from ENTRY, as if the VPN
were off.

**What happens when something is blocked.** When the tunnel to EXIT is blocked,
ENTRY automatically wraps it in TLS or moves traffic to a standby EXIT. When
AmneziaWG itself is blocked or the carrier switches to allowlist mode (only an
approved list of sites stays reachable), FRONT remains: clients reach it over
VLESS, directly or through a cloud CDN.

**Which address websites see.** The EXIT address, or a Cloudflare address when
the exit through Cloudflare WARP is switched on. Then the address ENTRY connects
to is not visible to websites. While WARP is down, traffic leaves directly by
itself.

## How it works

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/cascade-en-mobile.svg">
    <img src="assets/cascade-en.svg" alt="Map of a KalimeraWG cascade: clients, ENTRY, FRONT with an optional cloud CDN in front, the primary and the standby EXIT; optionally your SOCKS5 proxy for selected Russian addresses and the exit from EXIT through Cloudflare WARP" width="760">
  </picture>
</p>

Purple marks what is optional: your SOCKS5 proxy for selected Russian addresses
and the exit from EXIT to the internet through Cloudflare WARP.

| Server | What it does | Needed |
|---|---|---|
| **ENTRY** | A VPS in your country. Accepts clients, answers DNS, splits traffic into Russian and foreign, chooses the path to EXIT. The installer runs here | always |
| **EXIT** | A VPS abroad. Lets foreign traffic out to the internet. The tunnel port is open to the ENTRY address only | always |
| **Standby EXIT** | A second VPS abroad at another hosting provider. Takes the traffic when the primary EXIT is unavailable. Until then its tunnel is closed: this is a cold standby | optional |
| **FRONT** | A VPS with a domain. A fallback entry over VLESS on top of TLS: from outside it is ordinary HTTPS. Clients connect directly or through a cloud CDN, and FRONT forwards traffic to ENTRY over a closed internal hop (REALITY) | optional |

### Three ways to connect

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/whitelist-cascade-en-mobile.svg">
    <img src="assets/whitelist-cascade-en.svg" alt="Three ways to reach ENTRY: AmneziaWG, VLESS through FRONT, VLESS through a cloud CDN and FRONT" width="760">
  </picture>
</p>

| Path | Transport | When it is needed |
|---|---|---|
| client → ENTRY | AmneziaWG 3.1 on UDP/443; the mobile/AWG3+ profile on UDP/8443 | the main path, lowest overhead |
| client → FRONT → ENTRY | TLS + VLESS/XHTTP on TCP/443 | AmneziaWG is blocked |
| client → CDN → FRONT → ENTRY | TLS + VLESS/XHTTP on TCP/443 | allowlist mode while a cloud CDN is reachable |

After ENTRY every client takes the same route: Russian networks and domains
leave directly from ENTRY or through your SOCKS5 proxy, everything else goes
through the tunnel to EXIT.

A field test confirmed that with allowlist mode active, a new session comes up
through **cloud CDN → FRONT → ENTRY**. The result applies to the networks, CDN
and moment tested and does not guarantee identical behaviour on every carrier.
Through a CDN, client-to-server data travels in request headers, so upload is
limited to about 2.2 Mbit/s; download is not limited. Details and CDN settings:
[docs/front-relay.md](docs/front-relay.md) (in Russian).

### Internet exit through Cloudflare WARP

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/warp-en-mobile.svg">
    <img src="assets/warp-en.svg" alt="Exit through Cloudflare WARP: client traffic goes from ENTRY to EXIT and on to the internet through a WARP tunnel, websites see a Cloudflare address; when WARP fails traffic leaves directly, and the server's own traffic always goes directly" width="760">
  </picture>
</p>

Normally websites see the EXIT address, the same one ENTRY connects to. The exit
through WARP separates the two: if the address websites see gets blocked, the
tunnel between ENTRY and EXIT is not affected. Only client traffic and the
queries of the EXIT resolver go through WARP. SSH, the tunnel to ENTRY, updates
and Telegram keep using the server's own address.

- A watchdog on every EXIT checks the tunnel every 10 seconds. After two
  failures in a row new connections leave directly, after 90 seconds of checks
  without delay they return to WARP. Lasting trouble sends one Telegram message
  when it starts and one when it ends.
- If Cloudflare does not answer the server's WireGuard, the watchdog tries spare
  addresses and ports and after 5 minutes on the direct exit tries the second
  WARP protocol, MASQUE, by itself.
- If WARP works on only one of the two EXIT servers, that server can be made the
  preferred one with `exit-path prefer standby`. Automatic failover stays on.

The feature is off until you switch it on. WARP is a third-party free service
with a personal licence, and the installer asks you to accept its terms. Some
websites show Cloudflare addresses an "are you a robot" check. See
[docs/exit-warp.md](docs/exit-warp.md) (in Russian).

### What happens on a failure or a block

The cascade moves traffic away from the broken part by itself. In every
diagram time runs from left to right. A green bar carries traffic, a red dashed
bar is what stopped working, a grey dashed bar is closed or not in use. A blue
arrow is traffic moving.

**The primary EXIT stops answering**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/failover-en-mobile.svg">
    <img src="assets/failover-en.svg" alt="The primary EXIT fails: in 30-40 seconds traffic goes through the standby EXIT, and after 15 minutes of stable answers it moves back to the primary" width="760">
  </picture>
</p>

**The direct tunnel to EXIT is blocked**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-transport-en-mobile.svg">
    <img src="assets/fail-transport-en.svg" alt="The direct UDP tunnel is blocked: in about a minute and a half the same tunnel runs inside TLS over TCP" width="760">
  </picture>
</p>

**A path answers but loses packets**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-loss-en-mobile.svg">
    <img src="assets/fail-loss-en.svg" alt="The primary EXIT loses packets: after 10 minutes traffic moves to the standby EXIT and returns once the primary path has been clean for 30 minutes" width="760">
  </picture>
</p>

**The EXIT address is blocked**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-address-en-mobile.svg">
    <img src="assets/fail-address-en.svg" alt="The address of the primary EXIT is blocked: traffic goes through the standby EXIT, ENTRY names the cause, the server is replaced with one command" width="760">
  </picture>
</p>

**Neither EXIT answers**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-both-en-mobile.svg">
    <img src="assets/fail-both-en.svg" alt="Neither EXIT answers: foreign traffic is rejected on ENTRY and never leaves from its address" width="760">
  </picture>
</p>

**AmneziaWG is blocked for the client**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-client-en-mobile.svg">
    <img src="assets/fail-client-en.svg" alt="AmneziaWG is blocked by the client's carrier: the client turns on the VLESS profile and connects through a cloud CDN and FRONT" width="760">
  </picture>
</p>

**WARP stops answering**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-warp-en-mobile.svg">
    <img src="assets/fail-warp-en.svg" alt="WARP stops answering: in 10-20 seconds new connections leave from the EXIT address and return to WARP after 90 seconds of checks without delay" width="760">
  </picture>
</p>

**Cloudflare does not answer the server's WireGuard**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-masque-en-mobile.svg">
    <img src="assets/fail-masque-en.svg" alt="Cloudflare does not answer WireGuard: after 5 minutes on the direct exit the watchdog tries the second WARP protocol, MASQUE" width="760">
  </picture>
</p>

| What happened | What the cascade does | How long it takes |
|---|---|---|
| The primary EXIT stopped answering | moves foreign traffic to the standby EXIT; moves it back after 15 minutes of stable answers | 30-40 seconds |
| The direct tunnel to EXIT is blocked | carries the same tunnel inside TLS over TCP (the fallback transport) and changes the source port of the tunnel | about 1.5 minutes |
| The EXIT address is blocked | traffic is already on the standby EXIT; ENTRY names the cause in Telegram, `exit-path status` and `cascade-check`. The server is replaced with `kalimera-deploy --resume --replace-exit` | diagnosis in about 5 minutes |
| A path answers but loses packets | switches to the other path if that one is clean | 10 minutes of observation |
| Neither EXIT responds | routing is not changed: foreign traffic is rejected and never leaves from the ENTRY address | immediately |
| AmneziaWG is blocked for the client | the client connects to FRONT over VLESS, in allowlist mode through a cloud CDN | the profile is issued in advance |
| WARP on EXIT stops answering or data through it stalls | new connections leave from the EXIT address, open ones stay on their path; traffic returns to WARP after 90 seconds of checks without delay, after 2-3 minutes when stalls are frequent. A long stretch of stalls brings one Telegram message at the start and one at the end | 10-20 seconds |
| Cloudflare does not answer the server's WireGuard or WARP does not come back over it | the watchdog reconnects the tunnel and after 5 minutes on the direct exit tries the second WARP protocol, MASQUE | about 5 minutes |
| WARP works on only one EXIT | `cascade-check` and a Telegram message name the command that makes this server the preferred one: `exit-path prefer standby` | one command |
| A server hung or the kernel crashed | after a kernel panic the server reboots by itself; a hung server is rebooted by the kernel watchdog, when the server has one | from 10 seconds to 2 minutes |
| A service stopped, a rule is gone | the server restarts the service or restores the rule by itself | a check every 5 minutes |
| ENTRY is lost | restored on a new server from an encrypted copy: `./deploy --restore-entry FILE` | by hand |

The rows about the standby EXIT, the fallback transport, FRONT and the exit
through WARP apply to a cascade that has them installed or switched on. A standby EXIT does not replace ENTRY and does
not help when the tunnel protocol is blocked on both paths at once: that is what
the fallback transport is for. FRONT covers a different case: AmneziaWG blocked
between the client and ENTRY. See
[docs/standby-exit.md](docs/standby-exit.md) and
[docs/fallback-transport.md](docs/fallback-transport.md) (in Russian).

### The reverse probe: is the block one-way

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/reverse-probe-en-mobile.svg">
    <img src="assets/reverse-probe-en.svg" alt="The reverse probe: the EXIT address is closed to connections from Russia, EXIT itself sends requests to ENTRY, the answers get back - the block is one-way" width="760">
  </picture>
</p>

When the EXIT address is blocked, connections from Russia do not reach it. But
a block can be one-way: connections that EXIT itself starts still get through.
The reverse probe measures this and writes the result into the failure
description.

```bash
kalimera-deploy --resume --enable-reverse-probe
```

- It needs a standby EXIT. On a clean install it is a separate question of the
  installer, "no" by default.
- While EXIT hears ENTRY it stays silent. After 90 seconds of silence it sends
  short TCP and UDP requests to ENTRY: every 30-60 seconds for the first 10
  minutes, then every 3-9 minutes.
- ENTRY answers the requests and counts them. On a second port EXIT reports
  that the answer reached it.
- The result goes into `exit-path status`, `cascade-check` and the Telegram
  message: requests arrive and answers get back; requests arrive without a
  confirmation; nothing arrived.
- On EXIT the state is shown by `reverse-probe status`.

It is a measurement: routes and transport do not change. See
[docs/reverse-probe.md](docs/reverse-probe.md) (in Russian).

## Features

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/features-en-mobile.svg">
    <img src="assets/features-en.svg" alt="Six key features of KalimeraWG: a standby EXIT, cold standby, the tunnel inside TLS, masking, entry through a CDN, secrets kept in memory only" width="760">
  </picture>
</p>

| Area | What you get |
|---|---|
| **Installation** | One run sets up the cascade with everything that protects it from blocking: a standby EXIT, the fallback transport, packet-size masking and foreign DNS through EXIT. The installer screen shows the steps, the current task, per-server counts, the percentage done and the time left |
| **Resistance to blocking** | A standby EXIT with automatic failover and return, cold standby, the fallback transport inside TLS, a new source port for the tunnel, replacing the primary EXIT with one command. When a path fails, ENTRY names the cause: a blocked address, a blocked tunnel with a reachable address, or a server failure |
| **Masking** | The full set of AmneziaWG 3.1 fields, a profile structure of its own for every installation, packet-size masking, a first packet shaped as a DNS response |
| **Fallback entry** | FRONT accepts VLESS/XHTTP directly or through a cloud CDN. A VLESS client connects only to FRONT or the CDN: the ENTRY address is not in its profile. FRONT can serve a site at the domain root instead of a 404 |
| **Internet exit** | Optionally, client traffic leaves EXIT through Cloudflare WARP: websites see a Cloudflare address instead of the address ENTRY connects to. When WARP fails the watchdog restores the direct exit by itself, and when Cloudflare does not answer WireGuard it switches to the second protocol, MASQUE |
| **Routing** | Russian networks and domains leave directly from ENTRY or through your SOCKS5 proxy, the rest goes through EXIT. Domain and address lists change with one command. If the proxy fails, traffic goes direct by itself |
| **Leak-free DNS** | Clients are answered only by the ENTRY resolver inside the tunnel. Russian names are resolved by a Russian resolver over DoT or DoH, foreign names by the EXIT resolver inside the tunnel or by DoT servers abroad |
| **Clients** | The `balanced`, `performance`, `masking`, `mobile/AWG3+` profiles and `old` for KeeneticOS 4.2-5.0. The external port of a profile is open only while it has clients. The MTU of every segment and of client configs is negotiated automatically |
| **Secrets and access** | Shamir 2-of-N plus AES-256-GCM: plaintext configuration lives in RAM only. SSH is key-only, with a dedicated administrator. Commands that reveal secrets or hand the account to a new server require the sudo password |
| **No browsing logs** | journald, Fail2Ban and login accounting live in RAM only; UFW and DNS query logs, shell history and core dumps are disabled |
| **Unattended operation** | Nightly Ubuntu updates, a weekly reboot of the servers one at a time with safety guards, self-healing, a hang watchdog, an encrypted copy of the ENTRY state on the other servers, a digest and notices in Telegram |
| **Control** | `cascade-check` verifies the whole cascade with one command and a summary OK / WARN / FAIL. `awg-health`, `server-audit` and `kalimera-updates` show the state of a server and new versions with the command that installs them |

What is on right away and what is switched on by `kalimera-deploy --resume` with
a flag. A "shared question" is one installer question that covers several
features at once:

| Feature | Clean installation | Running cascade |
|---|---|---|
| Standby EXIT | an installer question, default "yes" | `--enable-standby-exit` |
| Third EXIT: one more reserve, the choice among three servers | an installer question after the standby one, default "no" | `--enable-third-exit` |
| Cold standby | together with the standby EXIT; can be declined in the shared question | switches on by itself; off: `--disable-cold-standby` |
| Fallback transport inside TLS | an installer question, default "yes" | `--enable-fallback-transport` |
| Leaving a path that loses packets | one shared installer question, default "yes"; only with a standby EXIT | `--enable-loss-switch` |
| Choosing the fastest and most stable path to EXIT | the same shared question, default "yes"; only with a standby EXIT | `--enable-fastest-path` |
| Packet-size masking | the same shared question, default "yes" | `--enable-size-masking` |
| Foreign DNS through the EXIT resolver | the same shared question, default "yes" | `--enable-dns-via-exit` |
| First packet shaped as a DNS response | always | `--enable-dns-signature` |
| EXIT leaves to the internet through Cloudflare WARP | a separate installer question, default "no": it needs consent to the Cloudflare terms | `--enable-exit-warp` |
| Zero Trust for WARP: WireGuard through your Cloudflare organization, MASQUE as the fallback (`exit-warp account` on EXIT) | only by the command, with consent and the organization's service token | `--enable-warp-zero-trust` |
| Reverse probe: EXIT sends requests to ENTRY while it cannot hear ENTRY (`reverse-probe status` on EXIT) | a separate installer question, default "no"; only with a standby EXIT | `--enable-reverse-probe` |
| SOAX refusal fallback: a site that SOAX refuses goes directly from ENTRY (`ru-proxy refused`) | together with the RU proxy | switches on by itself; off: `--disable-proxy-refusal-fallback` |

### What KalimeraWG does not do

- It does not promise anonymity or protection from targeted surveillance.
- It does not guarantee bypassing every block. Operators can change policy at
  any time, and FRONT is an emergency path, not a universal solution.
- It does not install a web panel or open extra ports. Management is SSH only.
- It does not keep browsing logs or put client configs into Git or CI.
- It does not update AmneziaWG, Xray and sing-box by itself. It reports new
  versions but installs them only on your command.

## Quick start

### 1. Prepare the servers

| | Requirement |
|---|---|
| **ENTRY** | a VPS in your country with a public IPv4. The installer runs here |
| **EXIT** | a VPS abroad with a public IPv4 |
| **Standby EXIT** | optional: a second VPS abroad at another hosting provider. For the fallback transport, one domain name per EXIT, each with an A record pointing to that server |
| **FRONT** | optional: a VPS with a public IPv4 and a domain whose A record points to it |
| **OS** | clean Ubuntu 24.04 LTS on every server |
| **Access** | to EXIT and FRONT: SSH login **with a password** as root or as a user with `sudo` |
| **Time** | 20-40 minutes for ENTRY + EXIT + FRONT; longer with a standby EXIT and the fallback transport, not measured yet |

The installer puts its own key on EXIT and FRONT through password login and, at
the end, disables both root login and passwords itself. ENTRY needs no
password: the installer runs there locally as root.

<details>
<summary><b>The server only has a key-based user without a password (common with cloud providers)</b></summary>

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

<details>
<summary><b>Preparing the CDN (FRONT through a CDN only)</b></summary>

1. The A record of the origin domain, for example `example.com`, points to FRONT.
2. CDN resource: HTTPS origin on that domain, Host header and SNI equal to the
   origin domain, caching off, GET allowed.
3. The public CDN domain, for example `cdn.example.com`, is set up in DNS as
   your CDN provider instructs.

</details>

### 2. Run the installer

On ENTRY as root (`sudo -i` if you logged in as a regular user):

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v3.12.1/install.sh | bash
```

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/terminal-install-mobile.svg">
    <img src="assets/terminal-install.svg" alt="Terminal: one command starts the installer; its screen shows the steps, the current task, the servers, the percentage and the time left (the output is in Russian)" width="760">
  </picture>
</p>

The command installs the pinned `v3.12.1` release rather than the moving `main`
branch. The installer asks for server addresses and SSH ports, your public SSH
key, the routing mode for Russian traffic, DNS, and whether you want a standby
EXIT, the fallback transport, FRONT, SOCKS5 and Telegram. Enter EXIT and FRONT
addresses as IPv4, not DNS names. Never paste a private key. Everything you
choose is installed in the same run. See
[docs/interactive-deploy.md](docs/interactive-deploy.md) (in Russian).

<details>
<summary><b>Install through Git and review the code first</b></summary>

```bash
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y git
git clone --branch v3.12.1 --depth 1 \
  https://github.com/FujitaKinzoku/KalimeraWG.git /root/KalimeraWG
cd /root/KalimeraWG
./deploy
```

</details>

If the installation was interrupted, continue where it stopped:

```bash
cd /root/KalimeraWG && ./deploy --resume
```

### 3. Connect

At the end, the installer shows, once only, the permanent passwords of the
`kalimera` and `root` accounts on each server. Save them in a password manager:
they cannot be shown again, and the `kalimera` password is the one `sudo` asks
for.

The installer has already created the first client under the name you gave it
(`vpn-user` by default). An AmneziaWG config is imported into the AmneziaVPN or
AmneziaWG app or into a KeeneticOS router, a VLESS profile into a client built
on Xray-core.

```bash
vpn-user list              # clients and profile ports
vpn-user export NAME       # a client's configuration
vpn-user phone mobile      # a new client with the mobile/AWG3+ profile
vless-user export initial  # on FRONT: the first VLESS profile
```

### 4. Verify

On ENTRY, one command verifies the whole cascade: servers, links, DNS and CDN.

```bash
cascade-check
```

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/terminal-check-mobile.svg">
    <img src="assets/terminal-check.svg" alt="Terminal: cascade-check prints a summary for every server and for the whole cascade - OK, WARN and FAIL (the output is in Russian)" width="760">
  </picture>
</p>

Expected summary: `FAIL 0`. On a single server the same is shown by
`awg-health --strict` and `server-audit`.

### 5. Save the recovery key

> [!IMPORTANT]
> Save the recovery key outside the cascade servers: on ENTRY,
> `controller-backup key`. Nobody can open the encrypted copy of the state
> without it, and a lost ENTRY would have to be installed from scratch.

## Day-to-day use

After installation, log in to the servers as `kalimera`. Project commands work
without `sudo` and without a password; the sudo password is asked only by
commands that reveal secrets or hand the account to a new server. At login
every server shows a short status screen: the servers of the cascade, the paths
and the self-check summary; the full screen is `kalimera-status`.

There is no need to remember commands: `kalimera` opens a menu of tasks. You
pick a task from the list (devices, sites and routes, internet exit, updates,
cascade features); the menu asks for the parameters and shows the command it
runs. The whole cascade is managed from ENTRY: FRONT and EXIT commands
(`vless-user`, `exit-warp`, `kalimera-on front|exit COMMAND`) are typed there
and run on the right server - viewing without a password, changes and issuing
profiles with the sudo password. Details: [docs/terminal.md](docs/terminal.md).

After installation the installer is called on ENTRY as `kalimera-deploy`: the
same `./deploy`, run through `sudo`. Full reference: `kalimera-help`.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/terminal-status-mobile.svg">
    <img src="assets/terminal-status.svg" alt="Terminal: the kalimera command shows the server's place in the cascade, the internet exit, how traffic flows, protection and the self-check summary in one box at the bottom" width="760">
  </picture>
</p>

The rows and the commands depend on the role of the server and on the features
that are switched on: ENTRY, EXIT and FRONT each show their own screen. The
screens are in Russian.

| Task | Commands |
|---|---|
| Verify the whole cascade (on ENTRY) | `cascade-check` |
| State of a server | `kalimera-status`, `awg-health --strict`, `server-audit` |
| AmneziaWG clients | `vpn-user NAME PROFILE`, `vpn-user list`, `vpn-user export NAME`, `vpn-user delete NAME` |
| VLESS clients (on FRONT) | `vless-user create NAME... cdn`, `list`, `export`, `delete NAME... --yes`; subscriptions: `vless-user subscription NAME...`; reserve cascade for many devices: `vless-user bundle` / `bundle-import`; which devices fetched the current subscription: `vless-user status`; profile set: `vless-user profiles` |
| Domain routing | `ru-domain add`, `se-domain add`, `entry-domain add` (for VLESS clients too) |
| Paths to EXIT (on ENTRY) | `exit-path status`, `exit-path check`, `exit-path drill` |
| Exit through WARP (on EXIT) | `exit-warp status`, `exit-warp check`, `exit-warp off`, `exit-warp on`, `exit-warp transport masque|wireguard|auto` |
| Apply the current release again | `kalimera-deploy --resume` |
| Return to a running deploy (it carries on by itself after an SSH drop) | `kalimera-deploy --attach` |
| Updates | `kalimera-updates` |

```bash
ru-domain add example.ru       # open directly from ENTRY
se-domain add example.com      # always through EXIT
entry-domain add example.org   # direct, bypassing the Russian proxy
proxy-domain add example.net   # through the Russian proxy (SOCKS5)
proxy-domain add a.example b.example   # several domains: one check and one apply
proxy-address add 203.0.113.0/24   # an address or a network through the Russian proxy
```

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/terminal-warp-mobile.svg">
    <img src="assets/terminal-warp.svg" alt="Terminal: exit-warp status shows that traffic leaves through WARP, the tunnel checks, the latest switches and the summary in a box" width="760">
  </picture>
</p>

<details>
<summary><b>More commands</b></summary>

| Task | Commands |
|---|---|
| Self-healing | `self-heal status`: weekly summary, what was fixed and what was not; `self-heal run`, `self-heal off`, `self-heal on` |
| VLESS clients (on FRONT) | one profile for several cascades: `vless-user auto NAME FILE`, see [docs/front-relay.md](docs/front-relay.md); domains the phone opens directly, bypassing the cascade (government services, banks, heavy traffic): `vless-user export NAME --direct gov,banks`, the list is kept by `client-direct` on ENTRY, see [docs/interactive-deploy.md](docs/interactive-deploy.md) (Russian) |
| Sites bypassing WARP (on ENTRY) | `warp-bypass add DOMAIN`: EXIT sends the site from its own address, bypassing Cloudflare WARP, see [docs/exit-warp.md](docs/exit-warp.md) (Russian) |
| Russian proxy | `ru-proxy`, `ru-proxy-set`, `ru-direct-ports`; selected addresses only through the proxy: `proxy-domain add`, `proxy-address add`; trackers and IP checks in one command: `proxy-trackers apply` (`list`, `remove`, `--dry-run`); traffic through the proxy by domain: `ru-proxy traffic`, see [docs/proxy-traffic.md](docs/proxy-traffic.md); sites that SOAX refuses by its own policy go directly from ENTRY by themselves: `ru-proxy refused`, check without changes: `proxy-trackers check`, see [docs/proxy-refusals.md](docs/proxy-refusals.md) |
| SOAX auto-tuning | `kalimera-deploy --resume --enable-soax-auto`: one stateful SOAX session with a city and an operator and fallback levels; `soax-auto status`, `soax-auto locations`; account balance and how long it lasts: `soax-auto balance`, a Telegram message when it runs low; a separate SOAX package per cascade - the same run with an admin key, see [docs/soax-auto.md](docs/soax-auto.md) and [docs/soax-package.md](docs/soax-package.md) (Russian) |
| Switching features on | the resilience flags are in the table under Features; besides them `kalimera-deploy --resume --enable-ru-proxy`, `--enable-telegram`, `--enable-front-site`. Off: the same names with `--disable-`. `--enable-standby-exit` asks for the sudo password. Several flags can go into one run: `kalimera-deploy --resume --enable-exit-warp --enable-reverse-probe`; the КОМПОНЕНТЫ section of the `kalimera-status` screen and the "Функции каскада" section of the `kalimera` menu show what is on and what can be switched on |
| Paths to EXIT (on ENTRY) | `exit-path use standby`, `exit-path use primary`, `exit-path auto`, `exit-path speed`; swap the roles of the two servers and keep the automation: `exit-path prefer standby`, back with `exit-path prefer primary`; fallback transport: `exit-path transport-drill`, `exit-path retest` |
| Replacing the primary EXIT | `kalimera-deploy --resume --replace-exit` (asks for the sudo password) |
| Replacing FRONT | `kalimera-deploy --resume --replace-front` (asks for the sudo password), then `--commit-front-replacement` |
| DNS | `dns-status`, `dot-switch`, `doh-switch` |
| Security | `fail2ban-client status sshd`, `f2b-reset`, `ssh-key-audit status`, `telegram-test` |
| Maintenance | `maintenance`, `update-all` |
| Maintenance time (ENTRY only) | `maintenance-time 02:20 Asia/Manila`, `maintenance-time show` |
| Cascade reboot (ENTRY only) | `cascade-reboot`: check without rebooting; `cascade-reboot --yes`; `cascade-reboot status`; `cascade-reboot auto on`, `auto off` |
| Planned works on a server | on ENTRY: `cascade-maintenance start exit --minutes 45` (checks the server, moves traffic off the EXIT, pauses its alerts; asks for the sudo password), `cascade-maintenance`, `cascade-maintenance finish`; see [docs/operations.en.md](docs/operations.en.md#planned-works-on-a-server) |
| What is in force and where it comes from | `kalimera-settings`: cascade configuration values and local changes on the server; on ENTRY `kalimera-settings layers` shows settings by layer (cascade, role, server); see [docs/settings.md](docs/settings.md) |
| Controller state backup | on ENTRY: `controller-backup`, `controller-backup key` (asks for the sudo password); on EXIT or FRONT: `controller-backup export > controller.kbk` |
| Component updates | `kalimera-updates install kernel`, `kalimera-deploy --resume --update-amneziawg`, `--update-xray`, `--update-sing-box` |

The proxy and Telegram notices can be switched on later, on a running cascade:
`kalimera-deploy --resume --enable-ru-proxy` asks for the SOCKS5 address and
what to send through it - all Russian traffic or only the `proxy-domain` and
`proxy-address` lists. Keys and client configs stay the same.

</details>

### Client profiles

| Profile | Use it for | Interface |
|---|---|---|
| `balanced` | the recommended choice for most devices | `awg0`, UDP/443 |
| `performance` | lowest overhead, highest speed | `awg0` |
| `masking` | the widest set of obfuscation parameters | `awg0` |
| `mobile/AWG3+` | the full AWG 3.1 profile for AmneziaVPN 5.0.1.5 and later and for AmneziaWG with AWG 3.1 support (iOS and macOS 3.1.4+) | `awg-mobile`, UDP/8443 |
| `old` | KeeneticOS 4.2-5.0 | `awg-old` |

### Moving to a new release

```bash
sudo git --no-pager -C /root/KalimeraWG fetch origin --tags --force
sudo git --no-pager -C /root/KalimeraWG switch --detach v3.12.1
kalimera-deploy --resume
```

Read the [release notes](https://github.com/FujitaKinzoku/KalimeraWG/releases)
before updating: some releases require reissuing client profiles. AmneziaWG,
Xray and sing-box are updated by their own commands, verified and rolled back on
failure.
`sudo` asks for the `kalimera` password shown at the end of installation.

## Security

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/secrets-en-mobile.svg">
    <img src="assets/secrets-en.svg" alt="Secrets are opened in memory only: the disk holds the encrypted bundle and one key share, and a second share comes from another server at boot" width="760">
  </picture>
</p>

| Area | How it is protected |
|---|---|
| Secrets | Ansible Vault, `no_log`, `0600` permissions; on servers Shamir 2-of-N and AES-256-GCM, plaintext only under `/run` |
| Boot | services wait for a share quorum and check pinned SSH host keys; a modified secret bundle does not start |
| SSH | key-only `kalimera`, root disabled, new access verified before the old port closes |
| Privileges | project commands through a restricted allowlist without a password; `controller-backup key`, `--replace-exit`, `--replace-front`, `--enable-standby-exit` and full `sudo` require the password |
| Firewall | default-deny UFW; the EXIT tunnel port is open to the ENTRY address only, and of the two tunnel transports only one is open |
| Leaks | foreign traffic never leaves from the ENTRY address, even when the tunnel to EXIT is gone; clients cannot reach each other or the private networks behind the servers |
| Memory | disk swap is turned off automatically when the server has enough memory (900 MB or more): otherwise secrets held in RAM could be written to disk |
| Updates | candidate checks, pinned versions and automatic rollback |
| Repository | Gitleaks, a custom secret scan, YAML, Ansible, Shell and Python checks in CI |

Threat model and vulnerability reporting: [SECURITY.md](SECURITY.md),
[docs/security-boundary.md](docs/security-boundary.md) and
[docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md).

## Unattended operation

The cascade is built to run for months without anyone logging in.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/autopilot-en-mobile.svg">
    <img src="assets/autopilot-en.svg" alt="What the cascade does by itself: a path check every 10 seconds, the standby heartbeat, self-healing, nightly updates, a weekly reboot and digest" width="760">
  </picture>
</p>

| What | When | How |
|---|---|---|
| Path to EXIT | every 10 seconds | ENTRY checks the tunnel and changes the path or the transport by itself |
| Standby EXIT | a heartbeat every 3-9 minutes, a tunnel check every 2-6 hours | cold standby: the intervals are randomised, the tunnel opens by itself when the working path fails |
| Local faults | every 5 minutes | self-healing: a targeted fix for the check that failed |
| Ubuntu updates and a new kernel | every night | an interrupted package installation is finished automatically |
| Reboot after an update | once a week | ENTRY reboots the servers one at a time and checks the cascade after each; a reboot does not start if the server might not come back |
| Kernel panic or hang | from 10 seconds to 2 minutes | the server reboots itself after a panic; a hung system is rebooted by the watchdog, when the kernel has one |
| Copy of the ENTRY state | once a day and after a deploy | an encrypted file on EXIT and FRONT: ENTRY is restored from it on a new server |
| FRONT certificates and domain | once a day | the expiry is shown in `cascade-check`; a Telegram message comes in advance |
| Telegram digest | once a week | cascade state, self-healing count, new versions |

Reboot guards, component updates, failures of the server itself and restoring
ENTRY on a new server are described in
[docs/operations.en.md](docs/operations.en.md).


## What was verified

| Area | What was tested |
|---|---|
| Ubuntu 24.04 LTS | clean ENTRY + EXIT + FRONT install on real VPS, reboot, strict audit |
| ENTRY-EXIT | AWG 3.1 handshake on the kernel module, negotiated MTU, recovery after reboot |
| Standby EXIT | a move to the standby server and back on a real failure of the direct transport; cold standby: closing and opening the tunnel, the heartbeat |
| Fallback transport | a drill moving the tunnel inside TLS and back |
| mobile/AWG3+ | full AWG 3.1 profile, real client connections, a KeeneticOS router |
| KeeneticOS | `balanced` and `old` profiles |
| Russian SOCKS5 | TCP/UDP, watchdog, automatic fallback to the direct route and recovery |
| Cloud CDN | clean install and working VLESS connections through a CDN at two providers |
| Allowlist mode | a new session through cloud CDN → FRONT → ENTRY |
| Exit through WARP | switching it on for a running cascade, the WireGuard tunnel on both EXIT servers, trying spare Cloudflare addresses (one server was answered only by a spare one), switching off and on by hand |
| Deploy screen and commands | the new deploy screen and the common style of command output on a running cascade |

Not yet run on real servers: a clean installation with every feature in one
run, replacing the primary EXIT, a complete restore of ENTRY, a move to the cold
standby on a real failure, working out the cause of a failure and changing the
source port, a switch away from a path on real packet loss, the
`--disable-...` commands, a switch to the second WARP protocol (MASQUE), a WARP
failure under traffic, the `exit-path prefer` command, and the reverse probe on
a real path failure. The table records scenarios that actually passed and does not
guarantee identical behaviour across carriers, hosting providers and client
versions.

## Documentation

The guides are in Russian unless marked otherwise.

| Document | Topic |
|---|---|
| [docs/interactive-deploy.md](docs/interactive-deploy.md) | installation stages and installer answers |
| [docs/standby-exit.md](docs/standby-exit.md) | standby EXIT, cold standby, the cause of a path failure, replacing the primary EXIT |
| [docs/fallback-transport.md](docs/fallback-transport.md) | the fallback tunnel transport inside TLS |
| [docs/exit-warp.md](docs/exit-warp.md) | EXIT leaving to the internet through Cloudflare WARP, with a return to the direct exit while WARP is down |
| [docs/reverse-probe.md](docs/reverse-probe.md) | the reverse probe: whether connections started by EXIT reach ENTRY when the address of EXIT is blocked |
| [docs/front-relay.md](docs/front-relay.md) | FRONT, CDN and allowlist mode |
| [docs/awg3.md](docs/awg3.md) | the inter-server AWG 3.1 channel, packet-size masking and the first packet before a handshake |
| [docs/dns.md](docs/dns.md) | cascade DNS and foreign names through the EXIT resolver |
| [docs/operations.en.md](docs/operations.en.md) | updates, unattended operation, server failures, restoring ENTRY (English) |
| [docs/security-boundary.md](docs/security-boundary.md) | secrets, firewall and trust boundaries |
| [docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md) | the secret store on the servers |
| [docs/terminal.md](docs/terminal.md) | terminal interface and help |
| [docs/acceptance.md](docs/acceptance.md) | acceptance checks |
| [docs/upstream.md](docs/upstream.md) | pinned third-party component versions |
| [CHANGELOG.md](CHANGELOG.md) | release history |

## Releases

The current release is **v3.12.1**: internet exit through Cloudflare WARP with
an automatic return to the direct exit, a preferred path to EXIT, the reverse
probe, a new deploy screen and one style for command output. Notes for every release are on the
[Releases](https://github.com/FujitaKinzoku/KalimeraWG/releases) page, the full
history is in [CHANGELOG.md](CHANGELOG.md).

## Responsible use

KalimeraWG does not guarantee anonymity, IP address reputation, availability of
the external proxy or the absence of blocks. Once traffic leaves the VPN, an
unencrypted protocol stays unencrypted. You are responsible for lawful use and
for following the rules of your hosting provider, proxy provider and the
networks you connect to.

KalimeraWG is not an official Amnezia VPN project. Third-party components and
their licences are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
The project is distributed under the [MIT](LICENSE) licence.
