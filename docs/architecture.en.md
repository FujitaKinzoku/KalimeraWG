# Architecture: the cascade as one system

KalimeraWG operates several servers as one system. Every server has its own
role, all of them share one configuration, the state of the whole chain is
visible from one place, and a fault is handled by the layer where it occurs.
This document describes how that works, what is implemented and where the
limits are.

Русская версия: [architecture.md](architecture.md).

## Server roles

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/architecture-en-mobile.svg">
    <img src="../assets/architecture-en.svg" alt="KalimeraWG architecture: devices connect to ENTRY over AmneziaWG or over VLESS through FRONT and a cloud CDN; ENTRY handles DNS, the routing policy and the path choice and acts as the controller; three EXIT servers abroad, one carries traffic and two are on cold standby; the operator works on ENTRY only" width="760">
  </picture>
</p>

| Server | Role | Required |
|---|---|---|
| **ENTRY** | A VPS in your country. Accepts devices, answers DNS, splits traffic into Russian and foreign, selects the path to EXIT. It also hosts the cascade controller: the installer, the inventory, the menu and the checks | always |
| **EXIT primary** | A VPS abroad. Releases foreign traffic to the internet from its own address or through Cloudflare WARP. The tunnel port is open to the ENTRY address only | always |
| **EXIT standby** | a second VPS abroad at another provider | optional |
| **EXIT third** | one more VPS; it is added after the standby | optional |
| **FRONT** | A VPS with a domain. A fallback entry over VLESS on top of TLS: from outside it is ordinary HTTPS. A device connects directly or through a cloud CDN, and FRONT hands traffic to ENTRY over a closed service connection (REALITY) | optional |

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/modules-en-mobile.svg">
    <img src="../assets/modules-en.svg" alt="KalimeraWG modules: device entry, paths to EXIT, internet exit, Russian traffic, DNS and masking, management and operations; some are there from the start, the rest is optional" width="760">
  </picture>
</p>

The smallest cascade is ENTRY and one EXIT. The other servers are added at
installation or later, one at a time: `--enable-standby-exit`,
`--enable-third-exit`, `--enable-front`. A cascade supports at most three EXIT
servers.

In the diagram the primary EXIT carries traffic: that is an example. Which
server carries traffic right now is decided by the path selector on ENTRY; the
tunnels of the others stay closed until they are needed (cold standby).

## Traffic flows

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/traffic-flow-en-mobile.svg">
    <img src="../assets/traffic-flow-en.svg" alt="Traffic flows: a device reaches ENTRY over AmneziaWG, over VLESS through FRONT, or through a CDN and FRONT; foreign traffic goes to the active EXIT, Russian networks and domains leave directly from ENTRY, selected lists go through a SOCKS5 proxy" width="760">
  </picture>
</p>

There are three ways to connect, and after ENTRY the route is the same for
every device. The VLESS entry has two reserves: a spare CDN and an emergency
channel through an S3 bucket (see
["The VLESS entry: profiles and reserves"](#the-vless-entry-profiles-and-reserves)).

| Path | Transport | When it is needed |
|---|---|---|
| device → ENTRY | AmneziaWG 3.1 on UDP/443; the mobile/AWG3+ profile on UDP/8443 | the main path, lowest overhead |
| device → FRONT → ENTRY | TLS + VLESS/XHTTP on TCP/443 | AmneziaWG is blocked |
| device → CDN → FRONT → ENTRY | TLS + VLESS/XHTTP on TCP/443 | allowlist mode, while the cloud CDN stays reachable |
| device → spare CDN → FRONT → ENTRY | TLS + VLESS/XHTTP on TCP/443 | the main CDN is unreachable |
| device → S3 bucket ← FRONT → ENTRY | objects in the storage, the Xray XDRIVE transport | both the CDN and the direct FRONT address are unreachable; only while the channel is on |

- **Foreign destinations** go through the tunnel to the active EXIT. Websites
  see the EXIT address, or a Cloudflare address with the exit through WARP.
- **Russian networks and domains** leave directly from ENTRY. Selected lists
  (`proxy-domain`, `proxy-address`) or all Russian traffic can be sent through
  your own SOCKS5 proxy; if the proxy fails, traffic goes direct by itself.
- **Domains marked "direct from the device"** in a VLESS profile
  (`client-direct`) bypass the cascade: the site sees the device's own address.
- **DNS** is answered to devices only by the ENTRY resolver inside the tunnel.
  Russian names are resolved by a Russian resolver, the rest by the EXIT
  resolver inside the tunnel or by DoT servers ([dns.md](dns.md), in Russian).
- **Without a working EXIT** foreign traffic is rejected at ENTRY and never
  leaves from its address.

A field test confirmed that with allowlist mode active a new session is
established through the chain cloud CDN → FRONT → ENTRY. The result applies to
the networks, the CDN and the moment that were tested. Through a CDN the data
from the client travels in request headers, so upload is limited to about
13 Mbit/s; download is not limited. Details: [front-relay.md](front-relay.md)
(in Russian).

## Paths to EXIT

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/route-failover-en-mobile.svg">
    <img src="../assets/route-failover-en.svg" alt="An EXIT stopped responding: both standbys are opened and checked, after 30-40 seconds traffic runs through the standby, and after 15 minutes of stable answers it returns to the primary" width="760">
  </picture>
</p>

The path selector on ENTRY checks the active path every 10 seconds and works in
one of two modes.

- **A usual path with standbys.** Traffic runs through the usual path (the
  primary EXIT by default). On a failure it moves to the first standby that
  answers and returns after 15 minutes of uninterrupted answers.
- **Fastest path** (`--enable-fastest-path`). There is no fixed usual path. The
  selector keeps the delay and loss of every path, measures download speed once
  an hour and keeps traffic on the fastest stable one. For speed alone it moves
  only after another path has won two measurement rounds; when no path wins on
  speed, it moves to a path that answers notably quicker and downloads no less;
  a path that traffic was forced to leave gets it back after a probation period.
- **Cold standby.** The tunnel of a path that carries no traffic is closed, so
  no second identical channel is visible from outside. The server is watched by
  a heartbeat every 3-9 minutes and a tunnel check every 2-6 hours.
- **Fallback transport.** If the UDP tunnel is blocked, the same tunnel runs
  inside TLS over TCP and the source port changes.

The scenarios one by one.

**The UDP tunnel is blocked**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/fail-transport-en-mobile.svg">
    <img src="../assets/fail-transport-en.svg" alt="UDP is blocked: in about a minute and a half the same tunnel runs inside TLS over TCP, and once a day the direct path is tried again" width="760">
  </picture>
</p>

**A path slows down or loses packets**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/fail-slow-en-mobile.svg">
    <img src="../assets/fail-slow-en.svg" alt="A path slows down or loses packets: a candidate is opened, after 3 minutes traffic moves to it, after 30 minutes every path is measured again" width="760">
  </picture>
</p>

**An EXIT address is blocked**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/fail-address-en-mobile.svg">
    <img src="../assets/fail-address-en.svg" alt="An EXIT address is blocked: after 30-40 seconds traffic is on the standby, after 5 minutes the cause is known, the server is replaced with one command" width="760">
  </picture>
</p>

**No EXIT responds**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/fail-none-en-mobile.svg">
    <img src="../assets/fail-none-en.svg" alt="No EXIT responds: foreign traffic is rejected at ENTRY, Russian traffic keeps going directly" width="760">
  </picture>
</p>

**AmneziaWG is blocked for the client**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/fail-client-en-mobile.svg">
    <img src="../assets/fail-client-en.svg" alt="AmneziaWG is blocked for the device: a VLESS profile through FRONT is switched on, in allowlist mode through a cloud CDN" width="760">
  </picture>
</p>

| What happened | What the cascade does | How long it takes |
|---|---|---|
| An EXIT stopped answering | moves foreign traffic to another EXIT; in usual-path mode moves it back after 15 minutes of stable answers | 30-40 seconds |
| A path answers but is slow or lossy | in fastest-path mode opens a candidate, compares the paths in the same checks and moves traffic to the better one | from 3 minutes of comparison |
| The direct tunnel to EXIT is blocked | carries the same tunnel inside TLS over TCP (the fallback transport) and changes the source port of the tunnel | about 1.5 minutes while the server address answers; when the address is silent too, the fallback transport is tried after 5 minutes |
| TLS to EXIT is closed too, while SSH passes | if the third transport is on (`--enable-ssh-transport`), carries the tunnel inside SSH | about 2.5 minutes more |
| An EXIT address is blocked | traffic is already on another EXIT; ENTRY names the cause in Telegram, `exit-path status` and `cascade-check`. The server is replaced with `kalimera-deploy --resume --replace-exit`: ENTRY names it with the place (`primary`, `standby`, `third`) | diagnosis in about 5 minutes |
| No EXIT responds | routing is not changed: foreign traffic is rejected and never leaves from the ENTRY address | immediately |
| AmneziaWG is blocked for the client | the device connects to FRONT over VLESS, in allowlist mode through a cloud CDN | the profile is issued in advance |
| The cloud CDN is unreachable | the `-AUTO` profile moves to the spare CDN, then to the reserve cascade, and returns by itself when the main CDN answers again | to the spare CDN usually in 15-30 seconds |
| Both the CDN and the direct FRONT address are unreachable | the owner switches on the emergency channel through the S3 bucket (`vless-user bucket on`), and the `-BUCKET` profile is picked on the device | by hand; in knock mode the service starts within a minute |
| FRONT is lost | AmneziaWG is not affected, the AUTO profile moves to the reserve cascade. A new server is installed on the same domain from the copy on ENTRY with `kalimera-deploy --resume --restore-front`: profiles and subscription links stay the same | the time it takes to install the new server after the A record is changed |

Details (in Russian): [standby-exit.md](standby-exit.md),
[fallback-transport.md](fallback-transport.md).

## The VLESS entry: profiles and reserves

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/entry-paths-en-mobile.svg">
    <img src="../assets/entry-paths-en.svg" alt="Device entry paths: AmneziaWG straight to ENTRY and the -MAIN profile are picked in the app; the -AUTO profile switches by itself, in order, between the cloud CDN, the spare CDN and the reserve cascade; the -BUCKET and -RESERVE-BUCKET profiles of the emergency channel through an S3 bucket are picked by hand only" width="760">
  </picture>
</p>

One subscription link brings all the VLESS profiles of a device, and the app
updates the subscription by itself, from inside the tunnel.

- **`-MAIN`** is this cascade: through the cloud CDN or directly to FRONT,
  depending on the mode of the device.
- **`-AUTO`** walks the paths in order: the main CDN, the spare CDN, the reserve
  cascades. It checks the paths every 10 seconds, excludes a path after two
  failed checks out of three and returns to an earlier one by itself when it
  answers again. The profile is in the subscription when the cascade has a
  spare CDN in `-AUTO` or a reserve cascade.
- **`-SPARE`** is this cascade through the spare CDN: one more CDN resource
  with the same origin. A request arrives at the same FRONT, and the external
  address does not change. The spare CDN can be left in cold reserve: then it
  is not part of `-AUTO`, phones do not probe it, and the profile is picked in
  the app (`--enable-spare-cdn`,
  [front-relay.md](front-relay.md#запасной-cdn), in Russian).
- **`-RESERVE`** is the reserve cascade with its own FRONT and ENTRY; the
  external address is different.
- **`-BUCKET` and `-RESERVE-BUCKET`** are the emergency channel through an S3
  bucket, of this cascade and of the reserve one. They are not part of `-AUTO`
  and connect only while the channel is on.

**The cloud CDN is unreachable**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/fail-cdn-en-mobile.svg">
    <img src="../assets/fail-cdn-en.svg" alt="The cloud CDN is unreachable: usually within 15-30 seconds the -AUTO profile moves to the spare CDN, then to the reserve cascade, and when no path answers the owner switches on the channel through the S3 bucket and the -BUCKET profile is picked on the device; when the CDN is back the device returns to -AUTO and the channel is switched off" width="760">
  </picture>
</p>

**The emergency channel through an S3 bucket**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/bucket-en-mobile.svg">
    <img src="../assets/bucket-en.svg" alt="Emergency channel through an S3 bucket: unlike the ordinary VLESS entry, where the phone connects to FRONT directly or through a cloud CDN, the phone with the -BUCKET profile and a separate Xray service on FRONT talk to the storage only and never connect to each other, and the access key is kept in the Vault on ENTRY, on FRONT and in the device profile" width="760">
  </picture>
</p>

The channel is the last reserve of the entry: for the case when both the CDN
and the direct FRONT address are unreachable while the object storage itself is
open. The phone and FRONT never connect to each other: both write objects to
the bucket and read them. FRONT runs a separate Xray service for this
(`kalimera-bucket.service`) that opens no port and polls the bucket itself;
from there traffic goes to ENTRY as usual. The channel is slower than a CDN and
costs storage requests, so it is set up in advance (`--enable-bucket-channel`)
and lies in cold reserve: the service is stopped, and FRONT sends no request to
the storage (in knock mode, one list request a minute).

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/bucket-modes-en-mobile.svg">
    <img src="../assets/bucket-modes-en.svg" alt="Modes of the emergency channel: in cold reserve the service is stopped and FRONT does not touch the storage; the channel is switched on with vless-user bucket on, for a set time with --hours, or by a phone knock that FRONT notices by reading the folder list every 60 seconds; switching off stops the service and cleans the bucket folder" width="760">
  </picture>
</p>

The channel is switched on with a command on FRONT or from ENTRY, for a set
time or by a phone knock; switching off stops the service and cleans the bucket
folder. Connecting, the commands, the cost and the limits:
[bucket-channel.md](bucket-channel.md) (in Russian).

## Internet exit

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/warp-en-mobile.svg">
    <img src="../assets/warp-en.svg" alt="Internet exit: the watchdog on EXIT sends traffic through WireGuard with a Zero Trust account or the ordinary WARP registration, through MASQUE as a fallback, and directly from the EXIT address while WARP is unhealthy" width="760">
  </picture>
</p>

Normally websites see the EXIT address, the same one ENTRY connects to. The
exit through Cloudflare WARP (`--enable-exit-warp`) separates the two. Only
client traffic and the queries of the EXIT resolver go through WARP; SSH, the
tunnel to ENTRY, updates and Telegram use the server's own address.

- A watchdog on every EXIT checks the tunnel every 10 seconds. After two
  failures in a row new connections leave directly; after 90 seconds of checks
  without delay they return to WARP.
- The main protocol is WireGuard: its tunnel is kept by the kernel. If
  Cloudflare does not answer it, the watchdog goes through spare addresses and
  ports and, after 5 minutes on the direct exit, tries the second protocol,
  MASQUE. From a healthy MASQUE the watchdog returns to WireGuard by itself
  after 15 minutes of clean probes.
- WireGuard can run through your own Cloudflare Zero Trust organization
  (`--enable-warp-zero-trust`); MASQUE stays as the fallback.

**WARP stalls or goes silent**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/fail-warp-en-mobile.svg">
    <img src="../assets/fail-warp-en.svg" alt="WARP stalls: after 10-20 seconds new connections leave from the EXIT address, and after 90 seconds of clean checks they return to WARP" width="760">
  </picture>
</p>

**Zero Trust stopped responding**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/fail-zero-trust-en-mobile.svg">
    <img src="../assets/fail-zero-trust-en.svg" alt="Zero Trust stopped responding: a direct exit, after 5 minutes MASQUE on the ordinary WARP registration, after 30 minutes WireGuard is probed aside and returns traffic after 15 minutes without delay" width="760">
  </picture>
</p>

WARP is a third-party service with its own terms: the installer asks for
consent. Details: [exit-warp.md](exit-warp.md) (in Russian).

## Russian traffic through a proxy

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/soax-en-mobile.svg">
    <img src="../assets/soax-en.svg" alt="Russian traffic through SOAX: domain and network lists, trackers and address checkers go through a SOAX session with the levels city and carrier, city, region, all of Russia; on a failure directly from ENTRY" width="760">
  </picture>
</p>

By default Russian networks and domains leave directly from ENTRY. The Russian
proxy module sends selected lists or all Russian traffic through SOAX or another
SOCKS5: websites see the address of a Russian ISP instead of a data center.

Auto-tuning keeps one named SOAX session and checks it every 30 seconds. On a
fault it asks for a new address, then takes the next level of rules. A site that
SOAX refuses by its own rules is sent directly by the cascade itself.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/fail-proxy-en-mobile.svg">
    <img src="../assets/fail-proxy-en.svg" alt="SOAX stopped responding: auto-tuning changes the address and the level, after a minute the lists go directly from ENTRY, after three successful checks they return to the proxy" width="760">
  </picture>
</p>

Details (in Russian): [soax-auto.md](soax-auto.md),
[proxy-refusals.md](proxy-refusals.md), [soax-package.md](soax-package.md),
[proxy-traffic.md](proxy-traffic.md).

## Control plane

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/control-plane-en-mobile.svg">
    <img src="../assets/control-plane-en.svg" alt="Control plane: the operator logs in over SSH to ENTRY, which holds the kalimera menu, kalimera-deploy, cascade-check, the revision and the journal; ENTRY applies configuration and runs commands on FRONT and three EXIT servers over SSH" width="760">
  </picture>
</p>

The operator works on ENTRY only. The inventory and the Ansible Vault live
there, the installer applies configuration to every server from there over SSH,
and the `kalimera` menu opens there.

- **Agentless.** FRONT and EXIT run no management service. ENTRY logs in over
  SSH with keys accepted only from its address; the command channel has two
  keys, one for viewing and one for changes
  ([security-boundary.md](security-boundary.md), in Russian).
- **Two access levels.** Status, lists and checks need no password. Changes and
  issuing profiles or links ask for the administrator's sudo password - on
  every server and for every command, not only through the channel from ENTRY
  ([commands.en.md](commands.en.md#what-runs-without-a-password-and-what-asks-for-the-sudo-password)).
- **One configuration.** A value comes from the topmost layer that sets it:
  release, cascade, role, server, a local change on the server
  ([settings.md](settings.md), in Russian). Every full run gets a revision; a
  server writes its mark at the start and at the end, and `cascade-check`
  compares the marks with ENTRY.
- **Operations journal.** `kalimera-deploy --journal` keeps the installer runs:
  time, arguments, the revision before and after, the outcome. The 20 latest
  copies of the inventory are stored next to it.
- **An unreachable server.** If the public address of an EXIT is closed, it is
  managed through its address inside the tunnel (`--via-tunnel`). If the standby
  EXIT or FRONT does not answer, the other servers are updated without it
  (`--skip-unreachable`).
- **Planned maintenance.** `cascade-maintenance start exit` checks the cascade,
  moves traffic away from the server and pauses the notices
  ([operations.en.md](operations.en.md)).

Management traffic and user traffic are separate. Management runs over SSH
between the public addresses of the servers; device traffic runs through the
AmneziaWG tunnels and the FRONT service connection. Tunnels, the path selector
and the watchdogs are services on the servers themselves: while no deploy or
menu is running, the cascade works as before.

The interface and its screens: [terminal.md](terminal.md) (in Russian).

## Recovery

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/recovery-en-mobile.svg">
    <img src="../assets/recovery-en.svg" alt="Recovery logic: four layers - path to EXIT, internet exit, server, cascade - each detects a fault, finds the cause, acts and returns to normal operation" width="760">
  </picture>
</p>

Each layer acts on its own and does not wait for the others: the path selector
on ENTRY, the WARP watchdog on every EXIT, self-healing and the kernel watchdog
on every server, nightly and weekly maintenance from ENTRY. Long faults are
reported to Telegram when it is enabled.

The reverse probe (`--enable-reverse-probe`) helps to find the cause of a path
failure. When an EXIT address is blocked, connections from Russia do not reach
it, but a block can be one-way. An EXIT that no longer hears ENTRY sends it
short requests, and ENTRY records in the failure description whether they
arrived. The probe changes no routes ([reverse-probe.md](reverse-probe.md), in
Russian).

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/reverse-probe-en-mobile.svg">
    <img src="../assets/reverse-probe-en.svg" alt="Reverse probe: the EXIT address is closed to connections from Russia, EXIT sends requests to ENTRY itself, the answers come back, so the block is one-way" width="760">
  </picture>
</p>

The owner's command is needed when a server is lost. A lost EXIT (primary,
standby or third) and a lost FRONT are replaced by a new server with one
command on ENTRY: `kalimera-deploy --resume --replace-exit` and
`kalimera-deploy --resume --restore-front`
([operations.en.md](operations.en.md#losing-an-exit-or-front)). A lost ENTRY is
restored on a new server with the same public address from the encrypted copy
that is saved to EXIT and FRONT once a day
([operations.en.md](operations.en.md#losing-entry)).

## What "one system" means

| Property | How it is implemented | Where to look |
|---|---|---|
| Servers have specialized roles | entry (ENTRY), exits (up to three EXIT), fallback entry (FRONT); the role defines the services, rules and commands of a server | `kalimera-status` |
| One configuration model | one inventory and Vault on ENTRY, the layers "cascade, role, server", a revision for every run | `kalimera-settings layers`, `kalimera-deploy --journal` |
| State is available from one interface | the cascade map: the traffic path, the links, one line per server, a summary | `kalimera`, `kalimera-status --cascade`, `cascade-check` |
| Individual servers stay manageable | commands of any server are typed on ENTRY; a server keeps its own commands and local changes, which show up as differences | `kalimera-on SERVER COMMAND`, `kalimera-settings` |
| Network paths are redundant | up to three EXIT, the fallback transport inside TLS, the fallback entry through FRONT and a CDN, a spare CDN and the emergency channel through an S3 bucket | `exit-path status`, `vless-user status`, `vless-user bucket` |
| Faults are detected automatically | the path selector, the WARP and kernel watchdogs, self-diagnosis every 5 minutes, the full cascade check | `cascade-check`, Telegram |
| Recovery uses built-in mechanisms | moving to another path or transport, the direct exit instead of WARP, self-healing, a reboot with safety guards | `self-heal status`, `cascade-reboot status` |
| A failure of the management interface does not stop traffic | the controller runs on demand; traffic does not depend on it | - |

## Limits

- **There is one ENTRY.** All traffic and all management go through it. Its
  failure stops the cascade; there is no automatic standby for it, only
  restoration from the encrypted copy on a new server.
- **Traffic runs through one EXIT.** The others are standbys. There is no load
  balancing across EXIT servers.
- **At most three EXIT servers and one FRONT.** The third EXIT is added after
  the standby and removed before it.
- **The map does not state what a server cannot know.** Server revisions come
  from the last full check; when that check is older than the last run, the map
  says the revision has not been compared.
- **Path measurements are short-lived.** Delay is kept per minute for an hour
  and per hour for a day, and is collected anew after an ENTRY reboot.
- **Third-party services stay third-party.** The availability of the CDN, WARP
  and the SOCKS5 proxy depends on their owners.
- **Some scenarios are verified by tests only.** See the next section.

## What is not part of the platform

The following is not implemented and is not claimed by the current release:

- a web panel, an API and agents on the servers: management deliberately runs
  over SSH from ENTRY;
- a standby ENTRY with automatic failover;
- a second FRONT;
- several EXIT servers working at once with load balancing.

## What has been verified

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
| Exit through WARP | switching it on for a running cascade, the WireGuard tunnel on both EXIT servers, trying spare Cloudflare addresses (one server was answered only by a spare one), leaving for the direct exit and returning during real stalls, switching to the second protocol (MASQUE) and carrying traffic over it, switching off and on by hand |
| Zero Trust for WARP | registration in a Cloudflare organization, WireGuard through it and the `gateway=on` answer on every EXIT of two cascades |
| Third EXIT | adding it to two running cascades, three paths in `exit-path status`, a full reboot of a cascade with three EXIT servers: tunnels, resolvers and WARP came up by themselves |
| Fastest path | choosing the path by measured speed on two cascades with three EXIT servers |
| Management from ENTRY | commands of other servers (`kalimera-on`), the revision comparison in `cascade-check`, a one-by-one reboot of the cascade |
| VLESS subscriptions | AUTO, MAIN and RESERVE sets, the bundle of reserves between two cascades, the download mark |
| Uplink through a CDN | the `packet-up` check with about 23 KB of headers |
| Deploy screen and commands | the new deploy screen and the common style of command output on a running cascade |
| Moving to release 4.1.0 | one working cascade with three EXIT servers and a FRONT behind a cloud CDN was moved to the release code: the deploy on ansible-core 2.21.7, `cascade-check` without warnings or failures, Xray 26.12.22 on FRONT, sing-box 1.14.11 on ENTRY, MASQUE on usque 4.3.0 on an EXIT |

Not yet run on real servers: a clean installation with every feature in one
run, replacing the primary EXIT, a complete restore of ENTRY, a move to the cold
standby on a real failure, working out the cause of a failure and changing the
source port, a switch away from a path on real packet loss, the
`--disable-...` commands, the return from MASQUE to WireGuard, the
`exit-path prefer` command, and the reverse probe on a real path failure. The table records scenarios that actually passed and does not
guarantee identical behaviour across carriers, hosting providers and client
versions.

About release 4.1.0. The check of the working cascade did not include a device
on VLESS, an Xray rollback, the bucket channel or replacing servers. A first
installation, replacing an EXIT and restoring FRONT have not been run on real
servers with ansible-core 2.21. The first login to a server with an SSH key has
not been verified at a real hosting provider: it was verified on a test stand
with real ssh, sshd and ssh-agent. The emergency channel through the bucket was
verified on a test stand with real Xray and an S3 imitation; it has not been
verified with a real storage or with an app on a phone.
