# Updates and unattended operation

What the cascade does by itself, how updates are installed and what to do in
advance in case ENTRY is lost. A short summary is in the
[README](../README.en.md#updating-and-maintenance).

## Ubuntu and kernel updates

Every night at 05:20 server time a server installs all Ubuntu updates and a new
kernel of the same flavour by itself, building the AmneziaWG module for it on
ENTRY and EXIT right away. AmneziaWG, sing-box and Xray are left alone. Servers
are not rebooted at night: once a new kernel is installed, a `UPD` line says so,
and the reboot is done by the weekly window (below) or by `cascade-reboot --yes`
on ENTRY. The same update by hand, right now: `update-all`. `maintenance-time`
changes the time and the time zone. Security updates only:
`awg_maintenance_upgrade_mode: security` in the inventory.

## Component updates

Every server checks daily whether a new kernel, AmneziaWG or Xray-core is
out. This is a notice, not an error: `server-audit` and the login screen show
a line like this (the servers print their messages in Russian)

```
UPD  доступен Xray 26.11.9, работает 26.10.31
     → на ENTRY: kalimera-deploy --resume --update-xray (с проверкой через CDN и откатом)
```

Check again and show the full list on a server (no sudo, no password): `kalimera-updates`.

| What | Command | What happens |
|---|---|---|
| kernel | installed nightly; the weekly window reboots, or right now on ENTRY: `cascade-reboot --yes` | installs the new kernel and builds the AmneziaWG module for it; servers reboot one at a time with a cascade check |
| AmneziaWG | on ENTRY: `kalimera-deploy --resume --update-amneziawg` | updates packages on ENTRY and EXIT, verifies the cascade, rolls back on failure; client configs stay the same |
| Xray-core | on ENTRY: `kalimera-deploy --resume --update-xray` | installs the latest stable release on FRONT with SHA-256 from GitHub, checks the uplink through the CDN, rolls back on failure |
| sing-box | on ENTRY: `kalimera-deploy --resume --update-sing-box` | installs, on ENTRY and on every EXIT with the fallback transport, the version the current KalimeraWG release was verified with, restarts the services on the new package, brings the previous version back on failure; a plain `--resume` tells you when such a version exists; `kalimera-updates` on ENTRY reports a newer sing-box on GitHub, and it is installed only with a KalimeraWG release verified with it |
| usque and wgcf (the exit through WARP) | on ENTRY: a plain `kalimera-deploy --resume` after moving to a new KalimeraWG release | installs, on every EXIT with the exit through WARP, the usque version pinned in the release; the WARP device is not registered again; a MASQUE tunnel that carries traffic at that moment is restarted once; there is no rollback, and when MASQUE fails the watchdog stays on WireGuard or on the direct exit. `kalimera-updates` on EXIT reports newer usque and wgcf releases on GitHub as an `INFO` line; wgcf is needed only to register a new device ([exit-warp.md](exit-warp.md#запасной-протокол-masque), in Russian) |

A new AmneziaWG or Xray version is also announced in Telegram: once per version,
with the install command. They are not updated automatically: an old version
does not break the cascade, and a new one may need attention. The `INFO` lines
about sing-box, usque and wgcf are not sent to Telegram and do not change the
result of the check.

A component update takes a run of its own, one at a time: on failure it brings
the previous version back. Switching cascade features on and off, on the
contrary, can be combined:
`kalimera-deploy --resume --enable-exit-warp --enable-reverse-probe` asks the
questions of every feature and runs one deploy
([interactive-deploy.md](interactive-deploy.md#несколько-функций-одним-запуском),
in Russian).

## Moving from 4.0.0 to 4.1.0

Client profiles, ports and masking parameters did not change in release 4.1.0:
nothing has to be issued again. Inventory variables, Vault keys, state files and
the syntax of the commands are the same. The pinned programs change: Xray-core
26.12.22 instead of 26.10.31 on FRONT, sing-box 1.14.11 instead of 1.14.9 on
ENTRY and on every EXIT with the fallback transport, usque 4.3.0 instead of
4.2.1 on every EXIT with the exit through WARP, ansible-core 2.21.7 instead of
2.18.18 in the controller environment.

The order that keeps a rollback for Xray on any cascade. Every command runs on
ENTRY.

1. **Xray, still on the previous code.**

   ```bash
   kalimera-deploy --resume --update-xray
   ```

   The command installs the latest stable Xray-core release from GitHub on
   FRONT (26.12.22 on the day release 4.1.0 came out), checks the uplink
   through the CDN at the end and brings the previous version back by itself on
   failure: the inventory and FRONT. The previous code writes the rule list of
   the Xray configuration under the name `finalRules`: 26.12.22 works with it
   and writes a deprecation warning to the service journal at start. A cascade
   without a FRONT does not need this step.

2. **The release code.**

   ```bash
   sudo git --no-pager -C /root/KalimeraWG fetch origin --tags --force
   sudo git --no-pager -C /root/KalimeraWG switch --detach v4.2.1
   ```

3. **The release on every server.**

   ```bash
   kalimera-deploy --resume
   ```

   The first run upgrades the controller environment in place by itself: `pip`
   downloads ansible-core 2.21.7 from PyPI and replaces 2.18.18 with it,
   `ansible-galaxy` downloads two collections from galaxy.ansible.com. This
   takes less than a minute, and at that minute ENTRY needs access to PyPI and
   to Galaxy. Since release 4.2.1, when Galaxy is down, the same collection
   versions are downloaded from GitHub. If PyPI or both sources of the
   collections do not answer, `./deploy` stops before the installer starts, and
   the next run continues. The same run installs usque 4.3.0 on every EXIT with the
   exit through WARP (a MASQUE tunnel that carries traffic at that moment is
   restarted once), the new administrator gateway and the parameter files for
   `vpn-user`. On FRONT, after step 1, only the name of the rule list changes
   in the configuration, and Xray restarts once more. The run ends with a line
   saying that this release was verified with sing-box 1.14.11 and naming the
   command of step 5.

4. **A new SSH session.** Log in to the servers again: a session opened before
   the update remembers the previous commands and is refused when it tries to
   change anything. From this step on, changes and issuing profiles or links
   ask for the administrator's sudo password on every server, including any
   `kalimera-deploy --resume`
   ([commands.en.md](commands.en.md#what-runs-without-a-password-and-what-asks-for-the-sudo-password)).

5. **sing-box.**

   ```bash
   kalimera-deploy --resume --update-sing-box
   ```

   The command installs 1.14.11 on ENTRY and on every EXIT with the fallback
   transport, verifies the cascade and brings the previous version back by
   itself on failure. The update restarts the RU proxy, VLESS and active
   fallback transport services once. A plain `kalimera-deploy --resume` does
   not change the sing-box version.

**If the code is already updated.** Run `kalimera-deploy --resume --update-xray`
as the first command on the new code instead of a plain
`kalimera-deploy --resume`. It keeps the rollback only on a cascade where
`group_vars/front.yml` holds a record of an Xray version older than the pinned
one
(`front_xray_version`, for example v26.11.9): an earlier run of `--update-xray`
leaves such a record. On a cascade without a record the command answers that
Xray-core on FRONT is already the latest stable version and there is nothing to
update, as long as GitHub has no release newer than the pinned one, and applies
nothing. There 26.12.22 is installed by a plain `kalimera-deploy --resume`: it
checks the uplink through the CDN at the end, but it has no rollback. Any other
command run first updates Xray without a rollback in the same way:
`--update-sing-box`, `--rotate-front-disguise`, `--update-amneziawg`
([front-relay.md](front-relay.md#актуальность-версии-xray-core), in Russian).

**What the owner will notice.**

- `kalimera-updates` after the move (the servers print their messages in
  Russian): on FRONT "OK   Xray 26.12.22 актуален", on ENTRY "OK   sing-box
  1.14.11 актуален", on EXIT "INFO usque 4.3.0; вышел 5.0.0: ...". The last one
  is a notice, and the verdict stays "всё актуально": 5.0.0 is not pinned,
  because on a working EXIT its MASQUE tunnel delayed the first packets by
  seconds ([upstream.md](upstream.md), in Russian).
- A script that calls `sudo -n /usr/local/libexec/kalimera-admin-command` with
  a change gets exit code 2 and a line with the command for the
  `kalimera-admin-password` name.
- The Telegram monitor repeats the passed settings checks every 15 minutes
  rather than every minute: a change that `awg-health` itself does not check is
  reported later, within 15 minutes (below, "Telegram monitor").
- The Fail2Ban jail is rewritten on every server. An
  `entry_ru_proxy_watch_interval` above 300 seconds in the inventory now stops
  the deploy at the role check.
- The deploy log gets Ansible deprecation warnings (`INJECT_FACTS_AS_VARS`,
  `apt_repository`); they do not affect operation.

**Checking after the move.** `cascade-check` on ENTRY: the expected result is
`FAIL 0`. The fallback protocol of the exit through WARP is checked on one
EXIT: `exit-warp transport masque`, then after a minute or two
`exit-warp status` must show the exit through WARP with the MASQUE protocol and
TLS answers faster than a second, then `exit-warp transport auto`. During the
check the traffic of that server leaves from its own address.

**The way back.** The previous commit and `kalimera-deploy --resume` bring the
previous controller environment back: `pip` installs ansible-core 2.18.18 by
the previous `requirements.lock`, `ansible-galaxy` the previous collections.
The 4.0.0 code has no second source for them: while Galaxy does not answer, the
way back stops at this step, before the installer starts.
After a successful update no command brings the previous Xray back: the only
way back verified by tests is the automatic rollback inside `--update-xray`
([front-relay.md](front-relay.md#актуальность-версии-xray-core), in Russian).
Moving a running cascade back to release 4.0.0 has not been verified on real
servers.

**What has been verified.** Before the release one working cascade with three
EXIT servers and a FRONT behind a cloud CDN was moved to this code
(2026-12-24): the deploy on ansible-core 2.21.7 passed, `cascade-check` gave no
warnings and no failures, Xray 26.12.22 runs on FRONT, and MASQUE on usque
4.3.0 works on the EXIT where 5.0.0 did not. That check did not include a
device on VLESS, an Xray rollback, the bucket channel or replacing servers.
Step 1 on the 4.0.0 code was verified on a test stand: the check playbook of
release 4.0.0 passes with the Xray 26.12.22 archive. Details are in
[TEST_REPORT.md](../TEST_REPORT.md) (in Russian).

## What happens without a human

The cascade can be left alone for months. What happens without a human:

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="../assets/autopilot-en-mobile.svg">
    <img src="../assets/autopilot-en.svg" alt="What the cascade does by itself: a path check every 10 seconds, the standby heartbeat, self-healing, nightly updates, a weekly reboot and digest" width="760">
  </picture>
</p>

| What | When | How |
|---|---|---|
| Ubuntu updates and a new kernel | every night | `awg-maintenance`; an interrupted package installation is finished automatically, an unreachable mirror is a skip until the next night, not an error |
| Reboot after an update | once a week | ENTRY reboots FRONT, the EXIT servers and itself one at a time and checks the cascade after each |
| Path to EXIT | every 10 seconds | the path selector on ENTRY: moving to the standby or third EXIT and back, the fallback transport, a new source port, the cause of a failure. The usual path is set with `exit-path prefer primary\|standby\|third`; `exit-path prefer auto` (or `--enable-fastest-path`) turns on choosing the fastest stable path with no fixed usual one. The automation keeps working as before ([standby-exit.md](standby-exit.md), in Russian) |
| Standby EXIT | a heartbeat every 3-9 minutes, a tunnel check every 2-6 hours | cold standby: the delays are random, the tunnel opens by itself when the working path fails |
| Exit through WARP | every 10 seconds, when enabled (`kalimera-deploy --resume --enable-exit-warp`) | the watchdog on every EXIT: while WARP is down, foreign traffic leaves directly from the server's own address and returns to WARP by itself; when WireGuard does not answer or keeps stalling, the watchdog tries the second WARP protocol, MASQUE; a Telegram message when lasting trouble starts and when it ends. When neither protocol answers on the EXIT that carries traffic while WARP works on another one, `cascade-check` names the command `exit-path prefer NAME` for the server where WARP works ([exit-warp.md](exit-warp.md), in Russian) |
| Reverse probe | every 30 seconds on EXIT and every 10 seconds on ENTRY, when enabled (`kalimera-deploy --resume --enable-reverse-probe`) | an EXIT that cannot hear ENTRY sends it short requests; the path selector counts them and records in the path failure whether they arrived and whether the answers got back. Routing is not changed. On EXIT: `reverse-probe status` ([reverse-probe.md](reverse-probe.md), in Russian) |
| Disk swap | at deploy and at every boot | switched off when the server has enough memory |
| CDN domains as phones see them | every 5 minutes, when the spare CDN is part of `-AUTO` | `kalimera-domains` on ENTRY: which domain phones stopped coming through, and why; a Telegram message once the cause is confirmed and another when the phones are back. By default nothing is changed: phones move to the spare domain by themselves; `kalimera-domains act` lets the cascade replace a blocked domain ([front-relay.md](front-relay.md#какой-домен-перестал-работать-у-телефонов), in Russian) |
| Local faults | every 5 minutes | `self-heal`: the action for the exact check that failed |
| Telegram monitor | once a minute, when enabled (`kalimera-deploy --resume --enable-telegram`) | every run: the cascade state (`awg-health --strict`), disk, systemd units, the Fail2Ban service and a foreign root SSH key; passed checks of security settings are repeated once in 15 minutes (below, "Telegram monitor") |
| FRONT certificate | when due | certbot, saved into the encrypted bundle |
| TLS certificate expiry | once a day | FRONT looks at the certificates served by the origin domain and the CDN domain; `cascade-check` shows the expiry of each, and with less than 10 days left gives a note with the renewal command and a Telegram message |
| Hung kernel | at once | the server reboots itself after a panic; a hung system is rebooted by the watchdog, when the kernel has one |
| Controller state backup | once a day and after a deploy | an encrypted file on EXIT and FRONT: ENTRY is restored from it on a new server |
| Telegram digest | once a week | cascade state, self-healing count, new versions, reboot |
| SOAX refusals | continuously, when the RU proxy is on | a service on ENTRY notices sites that SOAX refuses by its own policy (finance, government zones), checks them and sends them directly from ENTRY; entries are rechecked once a day. On ENTRY: `ru-proxy refused` ([proxy-refusals.md](proxy-refusals.md), in Russian) |
| SOAX balance | once an hour, when SOAX auto-tuning is on and the key has the `account:read` scope | `soax-auto` on ENTRY reads the account credits, the daily spend and how long they last; when the balance runs low, a Telegram message (once, a reminder at most once a day, a message after a top-up). On ENTRY: `soax-auto balance` ([soax-auto.md](soax-auto.md#баланс-аккаунта-и-сообщения-в-telegram), in Russian) |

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
  become broken because of a planned update. When the report cannot be
  obtained, the reboot is postponed; a standby EXIT that does not answer is a
  note, not an error;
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
awg_telegram_label: "main"                 # cascade label in Telegram messages
```

Where to look: `cascade-reboot status` (automation, next window, last
decision), `cascade-reboot` (guards of every server without rebooting),
`cascade-check` (self-healing summary, new versions, domain and certificate
expiry, Telegram delivery, hang watchdog, memory shortage).

**Service time limits.** Every service started by a timer has a time limit:
nightly maintenance - 3 hours, the server audit and the update check - 15
minutes, the Telegram monitor - 20 minutes, the RU proxy watchdog - from 5
minutes, the others - from 5 to 30 minutes. systemd ends a service that hangs,
and the next timer run starts it again. Before, there was no limit: a hung
step of nightly maintenance stopped both self-healing and the automatic reboot
until someone stepped in.

**Telegram monitor.** The monitor runs once a minute
(`awg_telegram_monitor_interval`) and every time checks the cascade state
(`awg-health --strict`), the disk, failed systemd units, the Fail2Ban service,
a foreign root SSH key and swap, and on ENTRY that the client profile
parameters for `vpn-user` are in place. The setting checks of `server-audit`
(SSH, UFW, Fail2Ban policy and state, logs, modes of secret files, the PPA key,
integrity of managed files, AppArmor, external listeners) do not change from
minute to minute. The monitor used to run them every minute. Now it repeats a
passed setting check at most once per `awg_telegram_monitor_full_audit_minutes`
minutes: 15 by default, from 0 to 60, 0 means a full audit on every run, as
before. A failed check is run on every run.

The audit is full:

- on the first monitor run after the server boots and after a deploy;
- on every run while `awg-health --strict` finds an error or a remark;
- while a deploy is in progress.

What this changes. When a setting breaks that `awg-health` itself does not
check (a managed file is modified, the SSH configuration, the PPA key), the
message arrives later - up to 15 minutes. A fault that `awg-health` also sees
(UFW, logs, Fail2Ban, the working administrator, the secret store) is reported
at once and in one message with all its lines, as before. `server-audit` by
hand, `cascade-check`, the login screen, nightly maintenance and `update-all`
always run the full audit.

The monitor keeps the result of the last full audit in
`/run/awg-server-audit.security`: the file is gone after a reboot and every
deploy drops it. One limitation: `playbooks/front.yml` run on its own sets no
mark of a running deploy, so the first monitor run on FRONT after it may not
repeat the passed setting checks - for one term at most. To go back to the old
behaviour: `awg_telegram_monitor_full_audit_minutes: 0` in
`inventory/production/group_vars/all/main.yml` and `kalimera-deploy --resume`.
A running cascade needs no inventory change.

**List of Russian networks.** Once a day ENTRY downloads the list of networks
whose traffic leaves from its own address. A new list is not accepted if it
covers more than `entry_ru_zone_max_addresses` addresses (60 million; the real
list has about 45) or if, compared with the last accepted list, more than
`entry_ru_zone_max_change_percent` (20 %) of the addresses changed side. The
last accepted list then stays in effect and the `awg-ru-zone-update` service
ends with an error that names the numbers; `awg-health` and self-healing see
it. A correct list with a large change is accepted by hand (the variable goes
after `sudo`, otherwise it does not reach the program; it does not lift the
size limit):

```bash
sudo AWG_RU_ZONE_ACCEPT=1 awg-ru-zone-update
```

**Switching the RU proxy off.** `ru-proxy off` carries out every step even if
one of them fails, and then names what was not applied (exit code 1).
Repeating the command finishes the switch.

**RU proxy watchdog.** The watchdog period (`entry_ru_proxy_watch_interval`)
is from 1 to 300 seconds. SOAX auto-tuning and the memory of SOAX refusals
treat the watchdog mark as fresh for three of its periods plus the probe time,
but not less than a minute. If the watchdog is silent for longer,
`ru-proxy refused` and `cascade-check` show a remark with the command that
restarts its timer.

**Measuring speed.** The `scripts/perf` directory holds two scripts with no
dependencies: `client-path.sh` measures the client path (DNS, connect, TLS and
first-byte times, download and upload speed), `perf-snapshot.sh` records the
server load during a measurement. The order of measurements and the
before-and-after comparison are in
[scripts/perf/README.md](../scripts/perf/README.md) (in Russian).

## Planned works on a server

`cascade-maintenance` takes a server out for maintenance: it checks the server
before and after the works, moves traffic off an EXIT in advance, and pauses
the server's alerts and self-healing for the duration. Works on another server
are started and finished on ENTRY, because ENTRY chooses the traffic path.

```bash
cascade-maintenance start exit --minutes 45    # start works on the primary EXIT
cascade-maintenance                            # are works in progress, how long is left
cascade-maintenance finish                     # check the server and finish
```

The server is `entry`, `exit`, `exit2` (the standby EXIT), `exit3` (the third
EXIT) or `front`. The same
actions are in the `kalimera` menu: "Серверы каскада" → the server → "Начать
плановые работы на этом сервере". Starting and finishing works pauses the
server's Telegram messages and its self-healing, so on every server they ask
for the sudo password. The state (`cascade-maintenance` alone) needs none.

**Start.**

1. The server is checked (`awg-health --strict`) and the result is remembered:
   the check after the works is compared with it.
2. Traffic is moved off the EXIT to the other EXIT (`exit-path works`). If the
   other EXIT does not answer, the works do not start and nothing changes; to
   start without moving traffic use `--keep-traffic`. When there is nowhere to
   move traffic, the command says plainly what will stop: all foreign traffic
   without another EXIT, the VLESS clients of this cascade for FRONT, all
   clients of the cascade for ENTRY.
3. A works mark is set on the server. While it is in force:
   - the server sends none of its own Telegram messages: neither "status check
     failed" nor "server restarted". A message about a foreign root SSH key is
     still sent, also when the server's own check fails. Messages of the WARP
     watchdog wait for the end of the works (for six hours at most);
   - scheduled self-healing fixes nothing: it will not bring back a service you
     stopped. `self-heal run` still works;
   - the automatic cascade reboot is postponed. `cascade-reboot` refuses while
     works started from ENTRY are in progress or a traffic move
     (`exit-path works`) is set: works on one EXIT mean all foreign traffic
     goes through the other one. To reboot regardless:
     `cascade-reboot --yes --force`. Works started on an EXIT or FRONT itself
     do not stop a manual reboot: `cascade-reboot` shows them as a row saying
     the automatic reboot is postponed.
4. What ENTRY itself does while the works are on an EXIT:
   - traffic has been moved to the other EXIT: ENTRY watches itself as usual,
     but the silence of the primary EXIT under works is not a failure -
     `awg-health` says the handshake with it is not checked;
   - traffic stays on the server under works (no other EXIT, `--keep-traffic`
     on the EXIT that carries traffic, or the other EXIT does not answer
     steadily yet): the mark is set on ENTRY as well, otherwise ENTRY would
     report a tunnel failure and restart the tunnel. The command says so in
     the row "Отметка на ENTRY"; a repeated `start` removes it once traffic
     has moved.

**Finish.** The server is checked again. If there are failures that were not
there before the works, or the server did not answer, the works are not
finished: traffic stays moved away and the command names the new failures. Fix
them and repeat `cascade-maintenance finish`, or finish regardless with
`finish --force` (exit code 3). Then the marks are removed and path selection
returns to the usual rules: traffic returns to the server by itself once it
has answered continuously for 15 minutes.

Do not run `finish` while the server is still rebooting: wait until it answers
(the cascade map or `cascade-check`). A connection that the server drops at
login is treated by the ENTRY command channel as dangerous for Fail2Ban, and
the channel closes itself: for 15 minutes after the first such break within a
day, and until a day after the first one when a second follows (the message
names the term). While the channel is closed the server check cannot be
obtained: wait for the term or finish the works with `finish --force`. On an
EXIT that has an address inside the tunnel only the public path is closed, and
commands go through the tunnel.

**Term.** Works always have a term: 60 minutes by default, `--minutes` sets
another one, at most 720. A repeated `start` for the same server extends it.
Forgotten works end by themselves: when the term runs out, the mark on the
server and the traffic move stop applying, and `cascade-maintenance`, the
cascade map and the login screen on ENTRY remind you that the server has not
been checked after the works. A mark with a term beyond the longest one (for example,
written while the server clock was wrong) is not in force.

During the works:

- the cascade map and the first menu screen name the server under works; its
  silence over SSH and the failure of its tunnel are shown as remarks, not as a
  failure of the cascade;
- `cascade-maintenance` says where foreign traffic is now from the answer of
  the path selector, not from the record made at the start: moved away from
  the server, going through it (the other path does not answer), or "the move
  has been lifted" (after `exit-path auto` or `exit-path works off`);
- `cascade-check` shows the row "идут плановые работы" for that server;
- Telegram gets a message at the start, at every extension of the term and at
  the end - from ENTRY, and from a server where the works were started locally.

Servers are taken out one at a time: works on another server do not start
until the current ones are finished or their term has run out. Works do not
start during a deploy. If `start` was interrupted, `cascade-maintenance` shows
that the start is not complete and what has already changed; repeat `start` or
run `finish`.

On EXIT and FRONT `cascade-maintenance start` sets only that server's own mark
(pausing its messages and self-healing): traffic is moved off it by ENTRY.

**What the mark does not cover.** It is set on the server under works and,
when traffic goes through that server, on ENTRY. The other servers know
nothing about the works. During works on ENTRY, the EXIT and FRONT servers,
which check their link to it, report the failure as usual - once the failure
of their check has lasted eight minutes.

`cascade-reboot` and the weekly window move traffic the same way before
rebooting an EXIT when the cascade has more than one, and return path selection
to the usual rules once the server has booted and the cascade has passed its
check. If the server does not come back, traffic does not return to it until
the mark's term ends (30 minutes); to lift it earlier: `exit-path works off`.
A mark that you set yourself is neither changed nor removed by the reboot. To
switch the move off: `cascade_reboot_drain_enabled: false` in
`group_vars/all/main.yml`.

## Managing EXIT through the tunnel

ENTRY manages EXIT over SSH to its public address: that is how the deploy,
`cascade-check`, `kalimera-on exit ...` commands and the works mark travel. A
ban of the address or a TCP freeze towards the hoster's network closes that
path, while the UDP tunnel may still work: traffic flows, but the server cannot
be managed. For that case EXIT has a reserve management path - its address
inside the tunnel.

What is installed on EXIT for this (by an ordinary deploy, while the public
path works):

- UFW allows SSH on the tunnel interface only from ENTRY's address inside the
  tunnel;
- ENTRY's keys and the report user are accepted from two addresses: ENTRY's
  public address and its address inside the tunnel;
- Fail2Ban does not count logins from ENTRY's address inside the tunnel.

The port, keys and commands are the same as on the public address. EXIT's host
key is checked against the one recorded for its public address: a foreign
server behind the tunnel address is refused. Cascade clients cannot reach
EXIT's address inside the tunnel: ENTRY does not let them into the ENTRY-EXIT
service network.

What ENTRY does:

- **`cascade-check` and the cascade map.** If the public address does not
  answer over SSH or the report is cut short, the report is requested through
  the tunnel. The server gets the remark "управление через туннель": it is
  alive, but cannot be managed over its public address.
- **`kalimera-on exit ...` commands.** Before a command, ENTRY checks whether
  the SSH port of the public address opens. If it does not, and the port inside
  the tunnel does, the command goes through the tunnel and says so in one line.
  For 15 minutes after that, commands go through the tunnel at once; then the
  public address is checked again. A refusal inside the tunnel does not close
  the command channel.
- **The deploy** does not go through the tunnel by itself. An ordinary
  `kalimera-deploy --resume` stops before Ansible and names the flag:

  ```bash
  kalimera-deploy --resume --via-tunnel
  ```

  With the flag, an EXIT that does not answer on its public address (or
  answers but does not pass volume) stays in the run and is managed through
  the tunnel. The inventory is not changed.

Limits of a run through the tunnel - everything that could break the tunnel
itself:

- only on ENTRY, only an ordinary apply, and only with the AmneziaWG kernel
  module on the inter-server link. Together with any other operation
  (component updates, switching features, replacing or adding servers) the
  flag is refused before the first change. It combines only with
  `--skip-unreachable`, for the case when the standby or third EXIT or FRONT
  does not answer at all at the same time;
- only on top of an inventory that has been applied in full: unapplied changes
  may contain new tunnel keys;
- the configuration of the tunnel itself is not changed. If the release
  changes it, such a run installs it neither on ENTRY nor on EXIT: the tunnel
  keeps working on the previous one, everything else is applied, and the
  installer says so at the end. It is applied by an ordinary
  `kalimera-deploy --resume` once the public address answers again;
- the shared MTU is not changed: it is measured towards the public address,
  which is exactly what does not answer.

The tunnel of a path in cold standby is opened automatically and kept open
while the command or the run lasts. If neither the public address nor the
address inside the tunnel answers, everything works as before: the run stops
and `cascade-check` shows a failure.

Switch: `security_tunnel_management_enabled: false` in
`group_vars/all/main.yml` or for one server in `hosts.yml`. It removes the UFW
rule and the tunnel address from the key restrictions; ENTRY stops trying this
path.

The reserve path does not help when EXIT's address is closed entirely,
together with UDP: then the tunnel does not work either, the other EXIT
carries the traffic, and the server is replaced.

## Failures of the server itself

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
  has killed processes since boot. There is no disk swap on purpose: the
  contents of the secret store would leave RAM for the disk. A hosting image
  may enable swap by itself, so the deploy and every boot switch it off when the
  server has at least 900 MB of memory (`awg_swap_min_ram_mb`). On a smaller
  server swap stays, otherwise there would not be enough memory to build the
  module, and `server-audit` reports it as a note. `awg_swap_policy: keep`
  leaves swap without the note, `off` switches it off whatever the memory size.
  Check and apply by hand: `sudo kalimera-swap status`, `sudo kalimera-swap
  apply`. zram is left alone: it is compressed memory.
- *Lost tunnel to EXIT.* With a standby EXIT, traffic moves to it. When both
  servers are silent, or there is no standby, foreign traffic is rejected
  instead of leaving for the internet from the ENTRY address: the EXIT routing table keeps an
  `unreachable` backstop route, and a filter rule does not let such a packet
  out through WAN even when the policy routing rule itself is gone.

## Losing an EXIT or FRONT

A server that is lost (removed by the hoster, does not boot, its address is
blocked) is replaced with a new one by a single command on ENTRY. You need a
new server with a clean Ubuntu 24.04 and its address; the installer does the
rest.

| What is lost | Command on ENTRY | What stays the same |
|---|---|---|
| An EXIT: primary, standby or third | `kalimera-deploy --resume --replace-exit` | addresses inside the tunnel, ports, client configs; traffic goes through another EXIT meanwhile |
| FRONT | `kalimera-deploy --resume --restore-front` | the domain, CDN settings, VLESS profiles and subscription links (from the copy on ENTRY) |
| Two servers at once | the same commands, one at a time: the installer names the server that does not answer and asks whether to go on without it | |

Details (in Russian): [standby-exit.md](standby-exit.md) and
[front-relay.md](front-relay.md).

Worth doing in advance, while every server works:

- store the DNS provider API token, so that the installer changes A records
  itself when a server is replaced ([dns-api.md](dns-api.md)); without the
  token the owner changes the record;
- make sure `cascade-check` on ENTRY shows a fresh copy of the FRONT state and
  a working API token;
- keep the ENTRY address, its SSH port and the sudo password at hand: the
  replacement commands ask for it.

### Packages for a new server

A new server gets the same program versions the cascade runs. It used to
download them from the internet itself: Xray, sing-box, usque and wgcf from
GitHub releases, AmneziaWG from the PPA. The PPA keeps only the latest version:
after its next release the previous one is gone, and replacing an EXIT would
stop at installing AmneziaWG.

Now every server hands a downloaded package over to the controller, and a new
server takes it from there:

- pinned archives and packages are kept under the name of their checksum from
  the inventory. The copy is not trusted blindly: the same task that would
  download the package checks the sum; a spoiled file is downloaded again;
- AmneziaWG packages of the installed version are saved on every apply. They
  are installed from the copy only when the needed version is neither on the
  server nor in the PPA, and only as a complete set;
- the PPA key comes from the copy as well and is checked by its full fingerprint.

A server that has everything installed does not depend on the copy: a file it
already has is never replaced from it. Only a server that lacks the package
takes the copy. A copy whose checksum does not match (an interrupted transfer,
a full disk) is replaced with the good package from a server on the next apply,
with no action from the owner. Before AmneziaWG packages are installed from the
copy, each one is read in full and must name the cascade's package and version.

The copy lives on the controller in `~/.local/share/awg-iac/package-cache/`.
It is not part of the controller state backup: the packages are public and
large. It fills itself during an ordinary `kalimera-deploy --resume`; after the
cascade is updated to a version with this feature, running it once is enough.

What the copy does not cover: dependencies from the Ubuntu archive (dkms, build
tools) and the PPA index itself still come from the internet, and so do the
ble.sh sources for the terminal. If the copy has no complete set of AmneziaWG
packages and the PPA no longer serves the cascade version, the installer stops
and names the way out: update AmneziaWG on the cascade
(`kalimera-deploy --resume --update-amneziawg`) and repeat the command.

## Losing ENTRY

ENTRY is the only place that holds the cascade inventory, the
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

This command does not ask for the sudo password, although every other change
and every output of secrets on any server does: the server passwords are inside
the copy itself, and after ENTRY is lost there would be nothing to ask for.
Without the recovery key the file reveals nothing
([security-boundary.md](security-boundary.md), in Russian).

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

## The cloud changed the ENTRY address

You change the address when the old one is blocked, or the cloud changes it for
you. The old address is gone at once and ENTRY has no second one. So AmneziaWG
clients disconnect, the tunnel to EXIT closes, FRONT looks for ENTRY at the old
address, and EXIT and FRONT accept the ENTRY keys only from the old one. After a
reboot the secret storage does not open either: ENTRY takes the key shares from
the same servers.

ENTRY cannot fix this by itself. The owner admits the new address from their own
computer, one command does the rest. It never starts by itself.

### In advance, while the connection works

```bash
kalimera-deploy --entry-move-check
```

The command changes nothing. It checks that every server answers and has
`entry-address`, that the inventory is fully applied, that the copy of the ENTRY
state is fresh, and that the [spare profile with a name](#a-spare-profile-with-a-name)
is on and its name points to ENTRY. Then it asks what only you know: whether you
have logged in to every server with your own key without the VPN of this cascade,
and whether the sudo passwords, emergency share No. 5 and the recovery key are at
hand. If anything is missing, the answer is the same: do not change the address
yet.

It also prints the order of the change with the addresses and ports of your cascade
and the fingerprint of the ENTRY SSH key. Keep it somewhere other than ENTRY: while
the cascade is down you cannot read it there.

### Changing the address

1. Change the address in the cloud console and pin the new one to the server at
   once (a static address).
2. Log in with your own key to FRONT, then to every EXIT, and run:

   ```bash
   entry-address allow NEW_ADDRESS
   ```

   The command asks for the sudo password of that server. It adds the new address
   next to the old one for the two ENTRY keys (management and the storage share),
   lifts a Fail2Ban ban from it and allows it SSH in UFW. Other keys, yours
   included, stay as they are. If a part of this fails, the command names the
   reason; a repeat completes what is left.
3. If ENTRY was rebooted, it opens the secret storage by itself: self-healing
   repeats the attempts. To check on ENTRY: `kalimera-secretctl check`.
4. On ENTRY:

   ```bash
   kalimera-deploy --resume --entry-move
   ```

   The command asks for the sudo password. It learns the new address from EXIT and
   FRONT rather than from you, checks that connections to it reach ENTRY, and asks
   you to compare it with the cloud console. Then it points the name of the spare
   profile to it, changes the inventory, brings the tunnel and FRONT back within
   seconds and applies the whole configuration. After that the old address is
   admitted nowhere.
5. Switch the spare profile with a name off and on on the devices. Issue the
   profiles with an address again: `vpn-user export NAME`, the keys are the same.
   VLESS profiles and subscription links do not change.

The A record is changed with the [DNS provider API key](dns-api.md) (in Russian). If
the key is limited by IP, the provider refuses: add the new address to its allowed
list. Without a key the command names the record and waits for you to change it; a
«+» leaves it for later.

The command stops and changes nothing if a server does not let ENTRY in yet (it
names the server and the command for it), if the servers see ENTRY at different
addresses, or if the address did not change. A lost FRONT, standby or third EXIT can
be skipped with `--skip-unreachable`; when it comes back, it needs
`entry-address allow` first. The same command or a plain `kalimera-deploy --resume`
finishes an interrupted move. A `--resume` started after an address change without
`--entry-move` stops and names this command.

`entry-address` without words shows which addresses the server accepts the ENTRY
keys from. If the address was wrong, `entry-address cancel` brings the previous
settings back, and `allow` with another address replaces the temporary one. Until
the configuration is applied `awg-health` on this server notes that UFW differs from
the managed policy: the temporary rule was not added by a deploy.

If the cascade is managed from a separate machine, `--entry-move` does not fit: the
address of that machine did not change. Put the new address into the inventory
(`ansible_host` of ENTRY, `entry_public_endpoint` in `group_vars/entry.yml`,
`security_interserver_peer_ipv4` and `awg3_peer_endpoint_host` in
`group_vars/exit.yml`) and run `./deploy --resume`.

Checked on a stand with real sshd, UFW, Fail2Ban and the storage: from the new
address ENTRY is refused and the tunnel is closed; after `allow` the shares open the
storage; the short playbook opens the tunnel, both direct and inside TLS; after the
full run the old address is in neither the rules nor the keys. The ENTRY address was
not changed on a working cascade.

## A spare profile with a name

An ordinary AmneziaWG profile holds the ENTRY address: it works without DNS and
stays the main one. But if the cloud changes the address, such profiles stop
working on all devices at once and new ones have to be handed out one by one. The
spare profile differs in one line: `Endpoint` holds a name instead of the address.
After an address change you edit one A record. Hand it out in advance, while the
connection works.

```bash
kalimera-deploy --resume --enable-named-profile
```

The command asks for a domain and offers a random name in it (Enter accepts). If a
[DNS provider API key](dns-api.md) (in Russian) is saved and sees the zone of that
domain, the installer creates the A record. Otherwise it names the record and waits
for you to create it: not proxied (the grey cloud at Cloudflare), a TTL of 60
seconds. Then it checks that the name points to ENTRY and has no AAAA record.

Handing it out, on ENTRY:

```bash
vpn-user export NAME             # the main profile, with the address
vpn-user export NAME --domain    # the spare one, with the name; the same keys
```

Keep both on the device and switch on one: they share the keys, and the server
answers whoever spoke last. The app resolves the name when it connects, so after
the record changes the profile has to be switched off and on.

What the name should be:

- **In a separate domain**, without the names of FRONT, the CDN or the fallback
  transport. Whoever knows the name learns the new ENTRY address too, and a block
  of a shared domain would close everything at once. If the domain is shared, the
  installer warns and asks.
- **Random and mentioned nowhere else.** It needs no certificate, and one would do
  harm: issued certificates are public.

Also worth knowing:

- The name does not help against a block of the new address: it only tells the
  address.
- While DNS does not work, the spare profile does not connect and the main one does.
- `cascade-check` warns when the name is not found or does not point to ENTRY.
- A repeat of the command checks the record and points it to the ENTRY address from
  the inventory, or gives a new name. With a new name the spare profiles have to be
  handed out again.
- `--disable-named-profile` stops handing them out. Profiles already handed out work
  as long as the A record exists: you delete it.

Checked on a stand with the real `awg` and `amneziawg-go`, for the main profile and
mobile/AWG3+: the configs differ only in the `Endpoint` line; after the address and
the record change, the profile with the name connects once it is switched off and on
and does not recover without that; the profile with the old address does not
connect. It was not tried on a phone or a router.

## What the cascade will not do by itself

It does not pay for servers, the
domain, the proxy or the CDN. It does not bring back a server that failed to
boot. It does not update AmneziaWG, Xray and sing-box. FRONT warns about the domain
registration a month ahead; the rest is yours to remember. Without Telegram
the cascade works the same, but has nowhere to report what needs you.
