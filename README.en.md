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
  <a href="#architecture">Architecture</a> ·
  <a href="#new-in-release-420">New in 4.2.0</a> ·
  <a href="#modules-for-your-conditions">Modules</a> ·
  <a href="#resilience-changing-the-route-and-the-transport">Resilience</a> ·
  <a href="#emergency-channel-through-an-s3-bucket">S3 bucket channel</a> ·
  <a href="#internet-exit-warp-and-zero-trust">WARP and Zero Trust</a> ·
  <a href="#russian-traffic-the-soax-proxy">SOAX</a> ·
  <a href="#centralized-management">Management</a> ·
  <a href="#restoring-servers">Restoring</a> ·
  <a href="#updating-and-maintenance">Updating</a> ·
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
selection, a tunnel inside TLS, a fallback entry through a cloud CDN, a spare
CDN and an emergency channel through an S3 bucket for the case when the CDN is
unreachable, an exit through Cloudflare WARP or your own Zero Trust
organization, a SOAX proxy for Russian traffic. A module is added to a running
system with one command, without reinstalling.

Devices connect over AmneziaWG 3.1 or VLESS. Russian sites are reached directly,
everything else goes through EXIT: the traffic policy is built for users in
Russia. There is no web panel and there are no agents on the servers: management
runs over SSH from ENTRY.

Release 4.2.0 taught the fastest-path choice to compare delay: when no path
wins on speed, traffic moves to the EXIT that answers notably quicker, and for a
while the delay rule does not pick a path that failed to keep such traffic.
Details: ["New in release 4.2.0"](#new-in-release-420).

Release 4.1.0 added installation on a server that accepts only an SSH key and
as a user with `sudo`, a spare CDN, an emergency channel through an S3 bucket,
replacing any EXIT and restoring a lost FRONT with one command. The whole list:
["New in release 4.1.0"](#new-in-release-410).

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
such a server: this is how release 4.1.0 and newer work, and release 4.0.0 and
earlier are covered below. There are two ways.

**Your private key file.** When the installer asks for the user, name that
user; when it asks for the SSH password, press Enter and give the private key
file you use to log in to the server. From there the installer does the rest:

- logs in with that key and adds the management key of the cascade for the user;
- gets root rights through `sudo`; if `sudo` asks for a password, the installer
  asks you for it once and checks it on the server;
- at the end leaves only the `kalimera` login with your key on the server.

Put the key file on ENTRY beforehand with mode `600` and delete it after the
installation: the installer neither copies it nor remembers it. A key with a
passphrase works too, the installer asks for the passphrase.

```bash
chmod 600 /root/provider-key   # the private key file on ENTRY: for its owner only
```

**The management key of the cascade, without a file.** Before the password
question the installer shows the management key of the cascade. Give it to the
provider when the server is created, or append it to `~/.ssh/authorized_keys`
of the user on the server yourself, and press Enter at both questions. This way
your private key never leaves your computer.

This is how the installer takes over EXIT and FRONT during installation and the
new servers of the commands `--enable-front`, `--enable-standby-exit`,
`--enable-third-exit`, `--replace-exit`, `--replace-front` and
`--restore-front`. A wrong answer does not abort the installation: the
installer names the cause and asks again, three times in all. The picture shows
a standby EXIT being added where the provider lets the user in only with a key
(the interface is in Russian):

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-install-key-mobile.svg">
    <img src="assets/screen-install-key.svg" alt="Terminal: the installer takes over a new server that accepts only an SSH key: a non-root user, an empty answer to the password question, the private key file, installation of the cascade's management key and the sudo password" width="760">
  </picture>
</p>

On ENTRY the installer runs locally as root. If you logged in as an ordinary
user with `sudo`, the install command continues as root by itself.

**Release 4.0.0 and earlier.** Login with a key and the switch to root through
`sudo` appeared in release 4.1.0. The installer of earlier releases accepts only
a password for the first login and runs only as root (`sudo -i` if you logged in
as an ordinary user). On an EXIT or FRONT that lets in only a key, run this as
your user before installing such a release:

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

On ENTRY, as root. A user with `sudo` runs the same command: in release 4.1.0
and newer it continues as root by itself, in release 4.0.0 and earlier run
`sudo -i` first.

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v4.2.1/install.sh | bash
```

The command installs the pinned `v4.2.1` release. The installer asks for the
server addresses, your public SSH key and the composition of the cascade, then
configures every server in one run: 20-40 minutes for ENTRY, EXIT and FRONT. If
SSH drops, the deploy keeps running: `kalimera-deploy --attach` returns to it,
and `./deploy --resume` continues an interrupted installation.

The installation and every later `kalimera-deploy --resume` show their progress
on a screen that is redrawn in place: the steps, the current task, the task
counts per server, the latest changes and errors, the percent and the time left.
The picture is one frame of this screen on a demo cascade: the sections and the
tasks are named as in a real deploy, while the task counts, the changes and the
timing are demo values.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-deploy-mobile.svg">
    <img src="assets/screen-deploy.svg" alt="Terminal: the deploy progress screen: step 1 of 4, the current section and task, task counts per server, the latest changes, the bar with the percent and the time left, the path to the full log" width="760">
  </picture>
</p>

<details>
<summary><b>Installing through Git, with a look at the code first</b></summary>

```bash
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y git
git clone --branch v4.2.1 --depth 1 \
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

There are three ordinary ways to connect, and after ENTRY the destination
decides the route:

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/traffic-flow-en-mobile.svg">
    <img src="assets/traffic-flow-en.svg" alt="Traffic flows: a device reaches ENTRY over AmneziaWG, over VLESS through FRONT, or through a CDN and FRONT; foreign traffic goes to the active EXIT, Russian networks and domains leave directly from ENTRY, selected lists go through a SOCKS5 proxy" width="760">
  </picture>
</p>

### Entry paths and subscription profiles

An AmneziaWG config takes a device straight to ENTRY. For the VLESS entry one
subscription link brings all the profiles of a device at once, and the app
updates the subscription by itself, from inside the tunnel. The `-MAIN` profile
is this cascade: through the cloud CDN or directly to FRONT. The `-AUTO` profile
walks the paths in order and returns to an earlier one by itself. Release 4.1.0
added `-SPARE` (this cascade through the spare CDN) and the emergency profiles
`-BUCKET` and `-RESERVE-BUCKET` (through an S3 bucket): a fourth, emergency way
to connect, for the case when the three ordinary ones are unreachable.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/entry-paths-en-mobile.svg">
    <img src="assets/entry-paths-en.svg" alt="Device entry paths: AmneziaWG straight to ENTRY and the -MAIN profile are picked in the app; the -AUTO profile switches by itself, in order, between the cloud CDN, the spare CDN and the reserve cascade; the -BUCKET and -RESERVE-BUCKET profiles of the emergency channel through an S3 bucket are picked by hand only" width="760">
  </picture>
</p>

The cascade as one system, its limits and what is not part of the platform:
[docs/architecture.en.md](docs/architecture.en.md). FRONT, the CDN, profiles
and subscriptions: [docs/front-relay.md](docs/front-relay.md) (in Russian).

## What makes it different

| Feature | What it gives you |
|---|---|
| **Routes are chosen by measurement** | The selector compares delay, loss and speed of up to three EXIT servers and keeps traffic on the fastest stable one. When no path wins on speed, traffic goes to the path that answers notably quicker. A decision takes several measurement rounds, not one: a single bad sample does not move traffic |
| **A failure does not cut the connection** | Every link has a replacement: another EXIT, another transport, another WARP protocol, a direct exit, another entry. The move is automatic, and so is the return |
| **Nothing leaks on a failure** | If no EXIT responds, foreign traffic is rejected instead of leaving from the ENTRY address. Clients get DNS only from the cascade resolver |
| **The fallback entry looks like an ordinary site** | FRONT accepts VLESS over TLS directly or through a cloud CDN, and can serve a site at the domain root |
| **The entry has a reserve for a CDN failure** | A spare CDN in the AUTO profile or in cold reserve, and when no path answers, an emergency channel through an S3 bucket |
| **The servers work as one system** | One configuration with a revision, one cascade map, commands of any server typed on ENTRY, an operations journal |
| **A server is replaced with one command** | Any EXIT and a lost FRONT are installed on a new server with a command on ENTRY: client keys, profiles and subscription links stay the same |
| **The cascade maintains itself** | Self-healing, nightly updates, a one-by-one reboot with safety guards, a failure diagnosis in Telegram |
| **Profiles update without anyone's help** | A VLESS subscription inside the tunnel: AUTO, MAIN and RESERVE sets, plus SPARE and BUCKET with a spare CDN and the bucket channel; a second cascade as a reserve, a per-device "direct" list |
| **Servers keep nothing extra** | Plaintext secrets in memory only, no browsing logs, key-only SSH |

What KalimeraWG does not do: it promises neither anonymity nor a way around
every block, installs no web panel and does not update AmneziaWG, Xray or
sing-box without your command. Xray is also installed by a plain
`kalimera-deploy --resume` of a release that pins a newer version.

### New in release 4.2.0

| What appeared | What it is for | Command and section |
|---|---|---|
| **Delay in the choice of the path** | in fastest-path mode traffic moves to the EXIT that answers notably quicker (by 20% and at least 20 ms) and downloads no less than the active one. Before, the choice of the path could move traffic only on speed, and traffic could stay on a path with almost twice the delay | on by default; `exit-path status`: ["Paths to EXIT"](#paths-to-exit) |
| **A pause for a path that failed to keep traffic** | a path that took traffic on delay and gave it up within 24 hours is not chosen by the rule for a day, then two, four and finally a week on repeats. This keeps the delay rule and the speed rule from passing traffic back and forth | the "Пауза по задержке" row of `exit-path status`: the same section |
| **A return from a path that loses checks** | if during the first 24 hours after such a move the active path loses more than 1% of checks in an hour, the planned choice returns traffic to the path it stood on before the move | the reason of the move in the journal and in Telegram: the same section |
| **Knock mode in the state of the bucket channel** | `vless-user bucket` says that knock mode is configured while the channel was switched on by a command and will not switch off by itself: for FRONT to switch it on when a phone connects, the channel has to be switched off. For a channel switched on for a set time it says that FRONT will switch it on by itself once it is off | `vless-user bucket`, `vless-user bucket off`: [the channel section](#emergency-channel-through-an-s3-bucket) |

Client profiles, ports, masking parameters and pinned programs did not change in
release 4.2.0. The delay rule works only in fastest-path mode and is switched
off by the setting `entry_exit_path_fastest_choice_latency: false`. The order of
moving is in ["Moving from 4.1.x to 4.2.0"](#moving-from-41x-to-420); what the
rule costs and what it cannot tell apart is in
[docs/standby-exit.md](docs/standby-exit.md), section "Скорость загрузки" (in
Russian).

Release 4.2.1 added a second source for the Ansible collections. Before, an
outage of the Ansible Galaxy service stopped a clean installation and the first
update from 4.0.0. Now, during such an outage, the same versions are downloaded
from GitHub by pinned commits. On a cascade that runs 4.2.0 the release does not
change the programs and settings of the servers.

### New in release 4.1.0

| What appeared | What it is for | Command and section |
|---|---|---|
| **Installation with an SSH key and as a user with `sudo`** | a server where the provider lets in only a user with a key is taken over without enabling password login; the install command started by an ordinary user continues as root by itself | Enter at the SSH password question: ["If a server has only a key"](#if-a-server-has-only-a-key-or-root-login-is-disabled) |
| **A spare CDN** | the VLESS entry when the main CDN is unreachable: the `-SPARE` profile, in `-AUTO` or in cold reserve | `--enable-spare-cdn`: ["Device entry"](#device-entry) |
| **An emergency channel through an S3 bucket** | the last reserve of the entry: the phone and FRONT exchange data through object storage and never connect to each other | `--enable-bucket-channel`, `vless-user bucket on`: [the channel section](#emergency-channel-through-an-s3-bucket) |
| **Replacing any EXIT** | the primary, standby or third EXIT is replaced by a new server in its place; before, one command replaced only the primary | `--replace-exit`: ["Restoring servers"](#restoring-servers) |
| **Restoring a lost FRONT** | a new server on the same domain with the same users, profiles and subscription links, from the copy on ENTRY | `--restore-front`: the same section |
| **A records through the DNS provider's API** | when a server is replaced the installer changes the record, and the replacement does not wait for the owner | `kalimera-deploy --dns-api set`: the same section |
| **A package copy on the controller** | a new server gets the same program versions the cascade runs, even when their source is unavailable | filled by itself on `kalimera-deploy --resume`: the same section |
| **An announcement in the subscription** | a text under the subscription name in the app: for example, which profile to pick in an emergency | `vless-user announce set TEXT`: ["Management"](#centralized-management) |
| **The administrator gateway** | only viewing runs without the sudo password; changes, profiles, links and secrets ask for the password on every server | ["Management"](#centralized-management), ["Security"](#security) |
| **Notices about pinned programs** | `kalimera-updates` on EXIT reports new usque and wgcf releases | `kalimera-updates`: ["Updating"](#updating-and-maintenance) |
| **A project audit** | a list of findings with a rating for each, saying what was fixed and what stays open | the reports in the repository root: ["Security"](#security) |
| **Updated programs** | Xray-core 26.12.22, sing-box 1.14.11, usque 4.3.0, ansible-core 2.21.7 | ["Updating"](#updating-and-maintenance) |

Client profiles, ports and masking parameters did not change in release 4.1.0:
nothing has to be issued again. The order of moving a running cascade is in
["Updating and maintenance"](#updating-and-maintenance), and every change of the
release is in [CHANGELOG.md](CHANGELOG.md) (in Russian).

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
| The cloud CDN may become unreachable | a spare CDN at another provider or on another domain |
| You need an entry when both the CDN and the direct FRONT address are unreachable | the emergency channel through an S3 bucket |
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
| **Third transport**: the tunnel inside SSH when TLS is closed too | only by the command | `--enable-ssh-transport` |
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
| **A spare AmneziaWG profile** with a name instead of the ENTRY address, for the day the cloud changes the address | only by the command, needs a separate domain | `--enable-named-profile` |
| **Packet-size masking** | the shared question, "yes" | `--enable-size-masking` |
| **Foreign DNS through the EXIT resolver** | the shared question, "yes" | `--enable-dns-via-exit` |
| **Telegram notices** | a question, default "no" | `--enable-telegram` |

The "Функции каскада" section of the `kalimera` menu shows what is on and what
can be switched on. The order and compatibility of the flags:
[docs/interactive-deploy.md](docs/interactive-deploy.md#несколько-функций-одним-запуском)
(in Russian).

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-features-mobile.svg">
    <img src="assets/screen-features.svg" alt="Terminal: the 'Cascade features' section of the kalimera menu: the modules of the cascade and the state of each, among them the spare CDN and the emergency VLESS channel through the S3 bucket" width="760">
  </picture>
</p>

## Resilience: changing the route and the transport

The cascade moves traffic away from a faulty link by itself. In the diagrams
time runs left to right: the green bar carries traffic, the blue arrow is a move.

| What happened | What the cascade does | How long it takes |
|---|---|---|
| An EXIT stopped answering | moves traffic to another EXIT; moves it back after 15 minutes of stable answers | 30-40 seconds |
| A path answers but is slow or lossy | compares the paths and moves traffic to the best stable one | from 3 minutes of comparison |
| Another path answers notably quicker and downloads no less | the planned choice moves traffic to it; a path that failed to keep traffic for 24 hours gets a pause | at one of the next choices, a choice once an hour |
| The UDP tunnel is blocked | carries the same tunnel inside TLS over TCP and changes the source port | about 1.5 minutes |
| An EXIT address is blocked | traffic is already on another EXIT; ENTRY names the cause, and the server is replaced with one command | diagnosis in about 5 minutes |
| No EXIT responds | foreign traffic is rejected, Russian traffic goes directly | immediately |
| AmneziaWG is blocked for the client | the device connects over VLESS to FRONT or through a CDN | the profile is issued in advance |
| The cloud CDN is unreachable | the `-AUTO` profile moves to the spare CDN, then to the reserve cascade, and returns by itself | to the spare CDN usually in 15-30 seconds |
| Both the CDN and the direct FRONT address are unreachable | the owner switches on the emergency channel through the S3 bucket, and the `-BUCKET` profile is picked on the device | by hand; in knock mode the service starts within a minute |
| WARP or Zero Trust does not answer | a direct exit from the EXIT address, then the second protocol, MASQUE | 10-20 seconds; MASQUE after 5 minutes |
| The SOAX proxy does not answer | a new address, the next level; meanwhile the lists go directly from ENTRY | about a minute |
| A service stopped, a rule is gone | the server restarts the service or restores the rule by itself | a check every 5 minutes |
| A server hung or the kernel crashed | it reboots by itself | from 10 seconds to 2 minutes |
| An EXIT or FRONT is lost | a new server is installed in its place with one command on ENTRY | by hand |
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
    <img src="assets/screen-paths.svg" alt="Terminal: exit-path status shows three paths to EXIT, the active path, the measured speeds and delays, the last choice and the row that names the delay rule" width="760">
  </picture>
</p>

**Delay in the choice of the path** appeared in release 4.2.0. In fastest-path
mode the selector measures every path once an hour. If no path wins on speed
(that takes a lead of 1.25 times and 15 Mbit/s in two measurement rounds),
traffic moves to the path that during the choice answered notably quicker - by
20% and at least 20 ms - and without loss, and that downloads no less than the
active one. To keep the two rules from passing traffic back and forth, the path
has to keep it:

- it gave traffic up within 24 hours: the rule does not choose it for a day,
  then two, four and finally a week on repeats;
- during the first 24 hours it lost more than 1% of checks in an hour: the
  planned choice returns traffic to the path it stood on before the move.

In `exit-path status` this shows as the rows "По задержке" and "Пауза по
задержке", and the "Последний выбор" row carries the delay of every path next to
its samples. Every move cuts open connections, so the rule is cautious; what it
costs and what it cannot tell apart is described in
[docs/standby-exit.md](docs/standby-exit.md), section "Скорость загрузки" (in
Russian). To switch it off, write
`entry_exit_path_fastest_choice_latency: false` to
`inventory/production/group_vars/entry.yml` and run `kalimera-deploy --resume`.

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

**The spare CDN** appeared in release 4.1.0. The cloud CDN is the bottleneck of
the VLESS entry: when its resource or the provider itself is unreachable, the
profiles through the CDN do not connect. A spare CDN is one more CDN resource,
at another provider or on another domain, with the same origin. A request
through it arrives at the same FRONT, so nothing changes on the server, and the
subscription of every device gets a `-SPARE` profile: the same user, the same
keys and the same internet exit.

```bash
kalimera-deploy --resume --enable-spare-cdn    # asks for the domain and checks that it leads to this FRONT
kalimera-deploy --resume --disable-spare-cdn   # switch the spare CDN off
```

- **In AUTO.** The `-AUTO` profile brings in the spare CDN only when the main
  one is excluded (two failed checks out of three, usually 15-30 seconds) and
  gives way again when the main CDN is back. The external address does not
  change. With a spare CDN the `-AUTO` profile is built even without a reserve
  cascade.
- **In cold reserve.** Answer "no" to the question about including the spare
  CDN in the AUTO profile: phones do not probe it, FRONT sends no checks through
  it, and not a single request goes through the resource until the `-SPARE`
  profile is picked in the app. The same command, `--enable-spare-cdn`, changes
  the mode.
- **How many.** Up to two spare CDN domains can be connected.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-cdn-en-mobile.svg">
    <img src="assets/fail-cdn-en.svg" alt="The cloud CDN is unreachable: usually within 15-30 seconds the -AUTO profile moves to the spare CDN, then to the reserve cascade, and when no path answers the owner switches on the channel through the S3 bucket and the -BUCKET profile is picked on the device; when the CDN is back the device returns to -AUTO and the channel is switched off" width="760">
  </picture>
</p>

When none of these paths answers, the
[emergency channel through an S3 bucket](#emergency-channel-through-an-s3-bucket)
remains. `vless-user status` shows which profiles are in the subscription of
every device and which devices have already fetched its current version (the
interface is in Russian):

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-devices-mobile.svg">
    <img src="assets/screen-devices.svg" alt="Terminal: vless-user status shows the VLESS devices, the profiles in each subscription (AUTO, MAIN, SPARE, BUCKET) and which devices have already fetched the current subscription version" width="760">
  </picture>
</p>

Details (in Russian): [docs/standby-exit.md](docs/standby-exit.md) covers the
paths, the fastest-path mode, the third EXIT and the cause of a failure;
[docs/fallback-transport.md](docs/fallback-transport.md) the tunnel inside TLS;
[docs/reverse-probe.md](docs/reverse-probe.md) the reverse probe;
[docs/front-relay.md](docs/front-relay.md) FRONT, the CDN, the spare CDN and
subscriptions.

## Emergency channel through an S3 bucket

The emergency channel appeared in release 4.1.0. It is the last reserve of the
VLESS entry: for the case when both the CDN and the direct FRONT address are
unreachable while the object storage itself is open. The phone and FRONT never
connect to each other: both write objects to an S3 bucket and read them (the
Xray XDRIVE transport), and on the network the phone talks to the storage only.
The channel is slower than a CDN and costs storage requests, so it does not
replace the CDN, it is a spare path: it is set up completely in advance and
lies in cold reserve.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/bucket-en-mobile.svg">
    <img src="assets/bucket-en.svg" alt="Emergency channel through an S3 bucket: unlike the ordinary VLESS entry, where the phone connects to FRONT directly or through a cloud CDN, the phone with the -BUCKET profile and a separate Xray service on FRONT talk to the storage only and never connect to each other, and the access key is kept in the Vault on ENTRY, on FRONT and in the device profile" width="760">
  </picture>
</p>

### Connecting the channel

You need in advance a bucket in a storage with the S3 API, an access key with
rights to this bucket only (writing, reading, listing and deleting objects),
the HTTPS address of the storage and the region. It is better to keep the
bucket in an account that holds neither FRONT nor the CDN: then a block of the
bucket does not touch the rest of the cascade.

```bash
kalimera-deploy --resume --enable-bucket-channel    # asks for the storage, region, bucket and key; checks the bucket
kalimera-deploy --resume --disable-bucket-channel   # remove the service, clean the bucket folder, delete the key from the Vault
```

After that the channel is set up on FRONT and on the devices but does not run:
the `kalimera-bucket.service` unit is stopped and not enabled at boot, FRONT
sends no request to the storage (in knock mode, one list request a minute), and
the `-BUCKET` profile lies in the subscription of every device and does not
connect. A deploy does not change the
state of the channel. The key is kept in the Vault and goes into the `-BUCKET`
profiles; the storage sees only encrypted objects, because the channel requires
VLESS Encryption (on by default).

### Usage schemes

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/bucket-modes-en-mobile.svg">
    <img src="assets/bucket-modes-en.svg" alt="Modes of the emergency channel: in cold reserve the service is stopped and FRONT does not touch the storage; the channel is switched on with vless-user bucket on, for a set time with --hours, or by a phone knock that FRONT notices by reading the folder list every 60 seconds; switching off stops the service and cleans the bucket folder" width="760">
  </picture>
</p>

The commands run on FRONT; from ENTRY the same commands go through
`kalimera-on front`.

| Scheme | Command | What happens |
|---|---|---|
| Cold reserve | `vless-user bucket` | shows the state of the channel; the command does not touch the storage |
| Switch on, on FRONT | `vless-user bucket on` | removes the objects of earlier connections and starts the service; the channel runs until it is switched off |
| Switch on, from ENTRY | `kalimera-on front vless-user bucket on` | the same, without logging in to FRONT |
| Switch on for a set time | `vless-user bucket on --hours 12` | from 1 to 720 hours; when the time is up the channel switches itself off |
| The phone's knock | the mode is chosen when the channel is connected | once a minute FRONT reads the folder list with one request; a connection with the `-BUCKET` profile starts the service within a minute, and after 30 minutes without traffic the channel goes back to sleep |
| Switch off | `vless-user bucket off` | stops the service and cleans the bucket folder |
| Check the bucket and the key | `vless-user bucket check` | writes, lists and deletes an object from FRONT |
| Active-polling window | `vless-user bucket window`, `vless-user bucket window 30`, `vless-user bucket window default` | show the window, set your own from 2 to 300 seconds without a deploy, return to the inventory value |
| The reserve cascade's channel in the main cascade's subscription | `vless-user bundle NAME...` on the reserve cascade, `vless-user bundle-import` on the main one | the subscription gets a `-RESERVE-BUCKET` profile; it connects when the channel is on at the reserve cascade |

The picture is a root session on a demo FRONT, with an S3 imitation in place of
the storage. For the `kalimera` administrator the shell says before `bucket on`
and `bucket off` that the command needs the sudo password; the state of the
channel is shown without a password.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-bucket-mobile.svg">
    <img src="assets/screen-bucket.svg" alt="Terminal: vless-user bucket shows the emergency channel through the S3 bucket in cold reserve, switches it on for 12 hours, shows the state of the running channel and switches it off" width="760">
  </picture>
</p>

- **In an emergency** switch the channel on and pick the `-BUCKET` profile on
  the device. The order does not matter: a connection started before the
  channel was switched on begins to work once the service has started, if less
  than five minutes have passed since its start. The channel is not part of the
  `-AUTO` profile: otherwise every phone would keep a session through the
  bucket open, and FRONT would keep polling the storage for it.
- **The knock** is for the case when in an emergency FRONT and ENTRY cannot be
  reached even over SSH, so there is nothing to switch the channel on with.
  Without the knock (the default) FRONT in cold reserve does not touch the
  storage at all.
- **Switch the channel off when the main path is back:** while it is on, FRONT
  polls the storage several times a second.
- **The active-polling window** is how many seconds after the last transfer the
  polling stays frequent: 10 by default. A longer window means a faster answer
  after a pause and more list requests. The command changes its own value, the
  service configuration on FRONT and the `-BUCKET` profiles in the
  subscriptions at once; a phone gets the window when it updates the
  subscription. With the channel on, the service is restarted and the
  connections through the channel break: change the window while nobody uses
  the channel.

### Cost and limits

- **Speed.** On a test stand with real Xray and an S3 imitation, with a phone
  link of 30/8 Mbit/s and 60 ms to the storage: 28 Mbit/s down and 7 Mbit/s up;
  the first request takes about a second, the following ones about 0.5 s.
- **Cost.** A running channel means about two list requests a second from
  FRONT, about six with a phone connected, and three more a second from the
  phone itself; every megabyte of data takes one write, one read and one
  delete. Where requests are billed, a channel left on for nothing costs money.
  The knock costs one request a minute.
- **Cloud rules.** Some providers forbid proxying through their services: the
  bucket may be blocked together with the account.
- **The key in the profiles.** Anyone who has a `-BUCKET` profile can read and
  write the channel folder. The content is encrypted, but such a person can
  disrupt the channel. After the channel is disconnected, revoke the key at the
  provider yourself.
- **Service restart.** The service of a channel switched on by a command
  restarts itself one to four times a day so that abandoned connections stop
  polling the storage. A restart breaks the connections through the channel: a
  device that lost the link is helped by switching its connection off and on.
- **The app.** The XDRIVE transport exists only in recent Xray versions. If the
  app does not accept the `-BUCKET` profile, give that device a set without
  `bucket`: `vless-user profiles NAME auto,main,reserve`, or
  `auto,main,spare,reserve` on a cascade with a spare CDN. The set `auto,main`
  would also take the `-SPARE` and `-RESERVE` profiles from the device.
- **What has been verified.** The channel was tested on a stand: real Xray on
  both sides and an S3 imitation. It has not been tested with an app on a
  phone, with a real storage or in allowlist networks. Before you rely on the
  channel, switch it on and connect from a phone.

Details: [docs/bucket-channel.md](docs/bucket-channel.md) (in Russian).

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
- **The administrator gateway.** Release 4.1.0 narrowed the password rule:
  without a password the gateway runs only status, lists, checks and help, and
  the list of such forms is closed, so a new action of a program asks for the
  password by default. A command is typed as usual: the shell and the menu say
  that a password is needed, and sudo remembers it in the same terminal, 15
  minutes by default. There is one exception: on EXIT and FRONT the gateway
  hands out the encrypted copy of the controller (`controller-backup export`)
  without a password, because it is fetched after ENTRY is lost, and without
  the recovery key it reveals nothing. What runs without a password and what
  asks for it:
  [docs/commands.en.md](docs/commands.en.md#what-runs-without-a-password-and-what-asks-for-the-sudo-password).
- **Device subscriptions.** `vless-user status` shows which devices fetched the
  current subscription version, `vless-user profiles` sets the profile set, and
  `vless-user announce set TEXT` changes the announcement the app shows under
  the subscription name (up to 200 characters): for example, which profile is
  the main one and which is for emergencies. The text changes without a deploy,
  and devices see it when they update the subscription.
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

## Restoring servers

The cascade repairs most faults by itself, layer by layer:

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/recovery-en-mobile.svg">
    <img src="assets/recovery-en.svg" alt="Recovery logic: four layers - path to EXIT, internet exit, server, cascade - each detects a fault, finds the cause, acts and returns to normal operation" width="760">
  </picture>
</p>

A server that is lost (deleted by the provider, does not boot, its address is
blocked) is replaced by a new one with a single command on ENTRY. You need a
new server with a clean Ubuntu 24.04 and its address; the installer does the
rest.

| What is lost | Command | What stays the same |
|---|---|---|
| EXIT: primary, standby or third | on ENTRY: `kalimera-deploy --resume --replace-exit` | addresses inside the tunnel, ports, client configs; traffic runs through another EXIT all that time |
| FRONT | on ENTRY: `kalimera-deploy --resume --restore-front` | the domain, the CDN settings, VLESS profiles and subscription links (from the copy on ENTRY) |
| Two servers at once | the same commands one at a time: the installer names the server that does not answer and asks whether to go on without it | |
| ENTRY | on a new server with the same public address: `./deploy --restore-entry FILE` | server and client keys, client configs (from the encrypted copy on EXIT and FRONT) |
| The ENTRY address: the cloud changed it | on every EXIT and FRONT: `entry-address allow ADDRESS`, then on ENTRY: `kalimera-deploy --resume --entry-move` | the server, the keys, VLESS profiles; AmneziaWG profiles with an address are issued again, those with a name are not ([the order](docs/operations.en.md#the-cloud-changed-the-entry-address)) |

- **Replacing an EXIT.** Since release 4.1.0 any of the three is replaced:
  `--replace-exit primary`, `standby` or `third`. Without a place name the
  installer shows every EXIT and offers the one whose path check fails. ENTRY
  itself names the command with the place: in the Telegram message, in
  `exit-path status` and in `cascade-check`. While the cascade has another
  working EXIT, the replacement goes without an interruption.
- **Restoring FRONT.** ENTRY keeps an encrypted copy of the FRONT state: the
  user registry, the keys of the subscription links, the "direct" lists, the
  reserve cascades, the profile sets, the VLESS Encryption pair and the
  certificate. The copy is refreshed after every run and once a day;
  `cascade-check` shows when it was compared, and a copy older than three days
  is a warning. The new server takes the place of the old one on the same
  domain: only the A record changes, so profiles and links do not have to be
  issued again. While it is being installed, VLESS of this cascade does not
  work; AmneziaWG is not affected, and the AUTO profile moves to the reserve
  cascade by itself. A FRONT that works and is trusted is safer to replace in
  two stages: `--replace-front`, then `--commit-front-replacement`.
- **A records through the DNS provider's API.** `kalimera-deploy --dns-api set`
  stores an API token. With it `--restore-front` points the origin domain to
  the new FRONT by itself, and `--replace-exit` points the name of the fallback
  transport to the new EXIT. The record is changed after the login to the new
  server and its checks; if the command stops after that, the previous address
  and TTL are put back. Without a token the owner changes the record in the
  provider's panel, and the replacement waits for that. The state of the token:
  `kalimera-deploy --dns-api`, a check: `--dns-api check`, removal:
  `--dns-api remove`. Which provider is supported and which token is needed:
  [docs/dns-api.md](docs/dns-api.md) (in Russian).
- **A package copy on the controller.** A new server gets the same program
  versions the cascade runs: the pinned archives and packages and the AmneziaWG
  packages of the installed version are kept on ENTRY in
  `~/.local/share/awg-iac/package-cache/`. The copies are not taken on trust:
  archives are checked against their checksum, AmneziaWG packages by name and
  version. A replacement no longer stops because the package source already
  holds only a newer AmneziaWG version. The copy is filled by itself on a plain
  `kalimera-deploy --resume`.
- **What to do in advance.** Store the DNS provider's API token, make sure that
  `cascade-check` on ENTRY shows a fresh copy of the FRONT state, keep the ENTRY
  address, the SSH port and the sudo password at hand, and keep the recovery
  key (`controller-backup key`) off the servers.

Details: [docs/operations.en.md](docs/operations.en.md#losing-an-exit-or-front)
covers the loss of an EXIT, FRONT and ENTRY;
[docs/standby-exit.md](docs/standby-exit.md#замена-exit) replacing an EXIT and
[docs/front-relay.md](docs/front-relay.md#восстановление-front-на-новом-сервере)
restoring FRONT (both in Russian).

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

**Audit.** Before release 4.1.0 the whole code of the project was audited: 12
areas, 238 findings, no finding of the CRITICAL level, and all four findings of
the HIGH level fixed. For the owner of a cascade the reports give a list of what
was fixed and what stays open, with a rating for each finding, a summary of the
parameters along the chain from the client to the internet, and a record of
what is verified by tests and what on servers (the reports are in Russian):
[AUDIT_REPORT.md](AUDIT_REPORT.md), [SECURITY_REVIEW.md](SECURITY_REVIEW.md),
[CONFIGURATION_MATRIX.md](CONFIGURATION_MATRIX.md),
[PERFORMANCE_REPORT.md](PERFORMANCE_REPORT.md), [TEST_REPORT.md](TEST_REPORT.md).

Threat model and vulnerability reporting: [SECURITY.md](SECURITY.md),
[docs/security-boundary.md](docs/security-boundary.md),
[docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md) (the last two in Russian).

## Supported configurations and requirements

**Servers.** Ubuntu 24.04 LTS with a public IPv4. ENTRY and one EXIT are
required; the standby and third EXIT, FRONT, a cloud CDN, a spare CDN, an S3
bucket, a SOCKS5 proxy, the exit through WARP and Telegram are optional, at
installation or later.

**Devices.** AmneziaVPN and AmneziaWG on phones and computers, KeeneticOS
routers; for VLESS, clients based on Xray-core. AmneziaWG profiles: `balanced`,
`performance`, `masking`, `mobile/AWG3+`, and `old` for KeeneticOS 4.2-5.0.

**Modules.** What is installed right away and what is switched on later:
["Modules for your conditions"](#modules-for-your-conditions).

What has been verified on real servers and what only by tests:
[docs/architecture.en.md](docs/architecture.en.md#what-has-been-verified).
Before release 4.1.0 one working cascade with three EXIT servers and a FRONT
behind a cloud CDN was moved to this code: the deploy on ansible-core 2.21.7
passed, `cascade-check` gave no warnings and no failures, Xray 26.12.22 runs on
FRONT, and MASQUE on usque 4.3.0 works on an EXIT. That check did not include a
device on VLESS, an Xray rollback, the bucket channel or replacing servers.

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
| [docs/operations.en.md](docs/operations.en.md) | updates, moving from 4.0.0 to 4.1.0, unattended operation, planned maintenance, losing an EXIT, FRONT or ENTRY |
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
| [docs/upstream.md](docs/upstream.md) | pinned versions of third-party programs and what in them matters to the cascade |
| [docs/security-boundary.md](docs/security-boundary.md), [docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md) | trust boundaries and the secret store |
| [docs/acceptance.md](docs/acceptance.md) | acceptance testing and verified scenarios |
| [AUDIT_REPORT.md](AUDIT_REPORT.md) | the audit report with links to the companion reports |
| [CHANGELOG.md](CHANGELOG.md) | release history |

## Updating and maintenance

Moving to a new release, on ENTRY:

```bash
sudo git --no-pager -C /root/KalimeraWG fetch origin --tags --force
sudo git --no-pager -C /root/KalimeraWG switch --detach v4.2.1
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

### Moving from 4.1.x to 4.2.0

The three commands above and nothing else: client profiles, ports, masking
parameters and pinned programs did not change. On a cascade in fastest-path mode
`exit-path status` on ENTRY shows the row "По задержке" after the deploy, and
after the first choice the "Последний выбор" row shows the delay of every path.
The delay rule is on by default and works in that mode: at one of the next
planned choices traffic may move to the EXIT that answers notably quicker. The
move cuts open connections, like any change of the path. To keep the earlier
choice, write `entry_exit_path_fastest_choice_latency: false` to
`inventory/production/group_vars/entry.yml` before updating.

The same three commands move a cascade from 4.2.0 to 4.2.1. The programs and
settings of the servers stay as they are.

### Moving from 4.0.0 to 4.1.0

Client profiles, ports and masking parameters did not change: nothing has to be
issued again. The order that keeps a rollback for Xray on any cascade:

1. Still on the previous code: `kalimera-deploy --resume --update-xray`. The
   command installs the latest stable Xray-core release on FRONT (26.12.22 on
   the day release 4.1.0 came out), checks the uplink through the CDN and
   brings the previous version back by itself on failure. A cascade without a
   FRONT does not need this step.
2. The three commands above: the `v4.2.1` code and `kalimera-deploy --resume`.
   The first run upgrades the controller environment to ansible-core 2.21.7 by
   itself: at that minute ENTRY needs access to PyPI and to Galaxy, or to
   GitHub when Galaxy does not answer. This code also brings the delay rule from
   the section above.
3. Log in to the servers again: an SSH session opened before the update is
   refused when it tries to change anything.
4. `kalimera-deploy --resume --update-sing-box`: sing-box 1.14.11 on ENTRY and
   on every EXIT with the fallback transport, with a cascade check and a
   rollback.

If the code is already updated, run `kalimera-deploy --resume --update-xray` as
the first command instead of a plain `--resume`. It has a rollback only when
the inventory holds a record of an Xray version older than the pinned one: an
earlier run of `--update-xray` leaves such a record. Without a record the
command answers that there is nothing to update, and 26.12.22 is installed by a
plain `kalimera-deploy --resume`, without a rollback. The details, what the
owner will notice and the way back:
[docs/operations.en.md](docs/operations.en.md#moving-from-400-to-410).

### Pinned programs

| Program | Version in 4.2.1 | Where it runs | How it reaches a running cascade |
|---|---|---|---|
| Xray-core | 26.12.22 | FRONT | `--update-xray` with verification and rollback, or a plain `kalimera-deploy --resume` without a rollback |
| sing-box | 1.14.11 | ENTRY and every EXIT with the fallback transport | only `kalimera-deploy --resume --update-sing-box`, with verification and rollback |
| usque (the fallback protocol, MASQUE) | 4.3.0 | every EXIT with the exit through WARP | a plain `kalimera-deploy --resume`; there is no rollback |
| ansible-core | 2.21.7 | the controller environment on ENTRY | the first run after the code update upgrades the environment in place |

usque is pinned to 4.3.0 rather than the newer 5.0.0: on a working EXIT the
MASQUE tunnel of 5.0.0 connected, but the first packets after a pause left with
a delay of seconds, and the watchdog did not move traffic to such a tunnel. What
in each version matters to the cascade: [docs/upstream.md](docs/upstream.md) (in
Russian).

`kalimera-updates` on any server shows what can be updated: the kernel, on
ENTRY and EXIT AmneziaWG, on FRONT Xray-core, on ENTRY sing-box. Since release
4.1.0 it also reports new usque and wgcf releases on EXIT. A program that is
installed only with a KalimeraWG release verified with its new version gets an
`INFO` line: it is a notice, and the result of the check does not change (the
interface is in Russian).

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-updates-mobile.svg">
    <img src="assets/screen-updates.svg" alt="Terminal: kalimera-updates on EXIT: the kernel and AmneziaWG are current, a newer usque is reported as information, the pinned wgcf is the latest, the verdict is that everything is up to date" width="760">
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
