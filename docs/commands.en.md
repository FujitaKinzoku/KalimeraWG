# Commands by task

There is no need to remember commands: `kalimera` opens a menu where a task is
picked from a list ([terminal.md](terminal.md), in Russian). This document is a
reference of the same actions as commands. Full help on a server:
`kalimera-help`.

Русская версия: [commands.md](commands.md).

Log in to the servers as `kalimera`. Project commands are typed without `sudo`.
Status, lists and checks need no password. Changes and issuing profiles or
links ask for the administrator's sudo password, on every server: the command
says so and sudo prompts
([what needs the password](#what-runs-without-a-password-and-what-asks-for-the-sudo-password)).
The whole cascade is managed from ENTRY: FRONT and EXIT commands (`vless-user`,
`exit-warp`, `kalimera-on front|exit|exit2|exit3 COMMAND`) are typed there and
run on the right server. After installation the installer is called on ENTRY
as `kalimera-deploy`: the same `./deploy`, started through `sudo`.

| Task | Commands |
|---|---|
| Verify the whole cascade (on ENTRY) | `cascade-check` |
| State of a server | `kalimera-status`, `awg-health --strict`, `server-audit` |
| AmneziaWG clients | `vpn-user NAME PROFILE`, `vpn-user list`, `vpn-user export NAME`, `vpn-user delete NAME`; a spare profile with a name instead of the ENTRY address: `kalimera-deploy --resume --enable-named-profile`, then `vpn-user export NAME --domain`, see [operations.en.md](operations.en.md#a-spare-profile-with-a-name) |
| VLESS clients (on FRONT) | `vless-user create NAME... cdn`, `list`, `export`, `delete NAME... --yes`; subscriptions: `vless-user subscription NAME...`; reserve cascade for many devices: `vless-user bundle` / `bundle-import`; which devices fetched the current subscription: `vless-user status`; profile set: `vless-user profiles`; the announcement the app shows under the subscription name: `vless-user announce` (`set TEXT`, `preset`, `off`) |
| Domain routing | `ru-domain add`, `se-domain add`, `entry-domain add` (for VLESS clients too) |
| Paths to EXIT (on ENTRY) | `exit-path status`, `exit-path check`, `exit-path drill` |
| Exit through WARP (on EXIT) | `exit-warp status`, `exit-warp check`, `exit-warp off`, `exit-warp on`, `exit-warp transport masque\|wireguard\|auto` |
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

## More commands

| Task | Commands |
|---|---|
| Self-healing | `self-heal status`: weekly summary, what was fixed and what was not; `self-heal run`, `self-heal off`, `self-heal on` |
| VLESS clients (on FRONT) | one profile for several cascades: `vless-user auto NAME FILE`, see [front-relay.md](front-relay.md); domains the phone opens directly, bypassing the cascade (government services, banks, heavy traffic): `vless-user export NAME --direct gov,banks`, the list is kept by `client-direct` on ENTRY, see [interactive-deploy.md](interactive-deploy.md) (Russian) |
| Sites bypassing WARP (on ENTRY) | `warp-bypass add DOMAIN`: EXIT sends the site from its own address, bypassing Cloudflare WARP, see [exit-warp.md](exit-warp.md) (Russian) |
| Russian proxy | `ru-proxy`, `ru-proxy-set`, `ru-direct-ports`; selected addresses only through the proxy: `proxy-domain add`, `proxy-address add`; trackers and IP checks in one command: `proxy-trackers apply` (`list`, `remove`, `--dry-run`); traffic through the proxy by domain: `ru-proxy traffic`, see [proxy-traffic.md](proxy-traffic.md); sites that SOAX refuses by its own policy go directly from ENTRY by themselves: `ru-proxy refused`, check without changes: `proxy-trackers check`, see [proxy-refusals.md](proxy-refusals.md) |
| SOAX auto-tuning | `kalimera-deploy --resume --enable-soax-auto`: one stateful SOAX session with a city and an operator and fallback levels; `soax-auto status`, `soax-auto locations`; account balance and how long it lasts: `soax-auto balance`, a Telegram message when it runs low; a separate SOAX package per cascade - the same run with an admin key, see [soax-auto.md](soax-auto.md) and [soax-package.md](soax-package.md) (Russian) |
| Switching features on | the resilience flags are in the table under ["Modules for your conditions"](../README.en.md#modules-for-your-conditions) on the main page; besides them `kalimera-deploy --resume --enable-ru-proxy`, `--enable-telegram`, `--enable-front-site`. Off: the same names with `--disable-`. Several flags can go into one run: `kalimera-deploy --resume --enable-exit-warp --enable-reverse-probe`; the КОМПОНЕНТЫ section of the `kalimera-status` screen and the "Функции каскада" section of the `kalimera` menu show what is on and what can be switched on |
| Paths to EXIT (on ENTRY) | `exit-path use primary\|standby\|third`, `exit-path auto`, `exit-path speed`; set the usual path and keep the automation: `exit-path prefer standby`, back with `exit-path prefer primary`; fastest path: `exit-path prefer auto`; where WARP works and whether to move there automatically: `exit-path warp`, `exit-path warp act`; fallback transport: `exit-path transport-drill`, `exit-path retest`; let a blocked address rest: `exit-path quarantine PATH`, end it with `exit-path quarantine off` |
| Replacing an EXIT: primary, standby or third | `kalimera-deploy --resume --replace-exit [primary\|standby\|third]` (asks for the sudo password; without a name asks which one); with `--from-spares` it takes a server from the reserve and asks nothing about it |
| Reserve of EXIT servers (on ENTRY) | `kalimera-deploy --spares`: which servers are ready; `--spares check` checks them all; `--spares add`, `--spares remove ADDRESS` (ask for the sudo password); see [standby-exit.md](standby-exit.md#запас-серверов) (in Russian) |
| Replacing FRONT | `kalimera-deploy --resume --replace-front` (asks for the sudo password), then `--commit-front-replacement` |
| A spare CDN | `kalimera-deploy --resume --enable-spare-cdn` (asks for the domain and whether it joins AUTO; "no" keeps it as a cold reserve), `--disable-spare-cdn`; the `-SPARE` profile in the subscription, see [front-relay.md](front-relay.md) (in Russian) |
| Reserve of CDN domains (on ENTRY) | `kalimera-deploy --domains`: which domains are in the profiles and which are ready to replace them; `--domains check` checks them all; `--domains add DOMAIN`, `--domains remove DOMAIN` (ask for the sudo password); see [front-relay.md](front-relay.md#запас-доменов) (in Russian) |
| Replacing a blocked CDN domain | `vless-user domains replace DOMAIN` (on ENTRY or FRONT, sudo password): a ready domain from the reserve takes its place in the profiles, without a deploy; `vless-user domains restore DOMAIN` brings it back; see [front-relay.md](front-relay.md#замена-закрытого-домена) (in Russian) |
| CDN domains as phones see them | on ENTRY: `kalimera-domains` shows which domain phones stopped coming through and why, `kalimera-domains check` checks the cause now, `kalimera-domains act` replaces a blocked domain without you (`advise` only advises), `kalimera-domains off`, `on`; on FRONT: `vless-user domains` shows when phones last came through each domain; see [front-relay.md](front-relay.md#какой-домен-перестал-работать-у-телефонов) (in Russian) |
| An emergency channel through an S3 bucket | `kalimera-deploy --resume --enable-bucket-channel` (asks for the storage, the bucket and the key; the channel stays a cold reserve), `--disable-bucket-channel`; on FRONT: `vless-user bucket` (state), `bucket on [--hours N]`, `bucket off`, `bucket check`, `bucket window [SECONDS\|default]` (the eager polling window without a deploy: show it, set 2 to 300 s, return to the inventory value); the `-BUCKET` profile in the subscription, see [bucket-channel.md](bucket-channel.md) (in Russian) |
| Restoring a lost FRONT on a new server | `kalimera-deploy --resume --restore-front` (asks for the sudo password): the same domain, users, subscription links and certificate from the copy on ENTRY; refresh the copy now: `controller-backup` |
| DNS | `dns-status`, `dot-switch`, `doh-switch` |
| Security | `fail2ban-client status sshd`, `f2b-reset`, `ssh-key-audit status`, `telegram-test` |
| Changing the ENTRY address (on ENTRY) | `kalimera-deploy --entry-move-check`: whether the cascade is ready, and the order of the change; changes nothing; `kalimera-deploy --resume --entry-move`: move the cascade to the new address once it has changed (asks for the sudo password); see [operations.en.md](operations.en.md#the-cloud-changed-the-entry-address) |
| A new ENTRY address (on EXIT and FRONT) | the cloud changed the ENTRY address: `entry-address allow ADDRESS`, entered with your own key on every EXIT and on FRONT (asks for the sudo password); `entry-address` shows which addresses the server accepts the ENTRY keys from, `entry-address cancel` takes the admission back; see [operations.en.md](operations.en.md#the-cloud-changed-the-entry-address) |
| Maintenance | `maintenance`, `update-all` |
| Maintenance time (ENTRY only) | `maintenance-time 02:20 Asia/Manila`, `maintenance-time show` |
| Cascade reboot (ENTRY only) | `cascade-reboot`: check without rebooting; `cascade-reboot --yes`; `cascade-reboot status`; `cascade-reboot auto on`, `auto off` |
| Planned works on a server | on ENTRY: `cascade-maintenance start exit --minutes 45` (checks the server, moves traffic off the EXIT, pauses its alerts; asks for the sudo password), `cascade-maintenance`, `cascade-maintenance finish`; see [operations.en.md](operations.en.md#planned-works-on-a-server) |
| What is in force and where it comes from | `kalimera-settings`: cascade configuration values and local changes on the server; on ENTRY `kalimera-settings layers` shows settings by layer (cascade, role, server); see [settings.md](settings.md) |
| Controller state backup | on ENTRY: `controller-backup`, `controller-backup key` (both ask for the sudo password); on EXIT or FRONT: `controller-backup export > controller.kbk` (no password) |
| DNS provider API token (Cloudflare) | on ENTRY: `kalimera-deploy --dns-api` (state), `--dns-api set` (store the token, asks for the sudo password), `--dns-api check`, `--dns-api remove`; with the token the installer changes A records itself when a server is replaced, see [dns-api.md](dns-api.md) |
| Component updates | `kalimera-updates install kernel`, `kalimera-deploy --resume --update-amneziawg`, `--update-xray`, `--update-sing-box` |

The proxy and Telegram notices can be switched on later, on a running cascade:
`kalimera-deploy --resume --enable-ru-proxy` asks for the SOCKS5 address and
what to send through it - all Russian traffic or only the `proxy-domain` and
`proxy-address` lists. Keys and client configs stay the same.

## What runs without a password and what asks for the sudo password

One rule on every server. Status, lists, checks and help need no password.
Changes, issuing profiles or links and everything that prints secrets ask for
the administrator's sudo password. The command is typed as usual: the shell
prints a line saying that the command needs the sudo password (the servers
print their messages in Russian), and sudo prompts. In the same terminal sudo
remembers the password, 15 minutes by default. The `kalimera` menu does the
same and says so before it runs the action.

With the sudo password:

| Commands | What asks for the password |
|---|---|
| `vpn-user` | `NAME [PROFILE]` (create), `export`, `show`, `delete` - everything except `list` |
| `vless-user` (on FRONT and from ENTRY) | `create`, `export`, `subscription`, `auto`, `bundle`, `bundle-import`, `delete`, `domains replace\|restore`, `direct NAME add\|exclude\|restore\|groups\|reset`, `profiles` with a set, `bucket on\|off\|check`, `bucket window N\|default`, `announce set\|preset\|off` |
| `ru-domain`, `se-domain`, `entry-domain`, `proxy-domain`, `warp-bypass`, `proxy-address` | `add`, `del`, `clear`, `sync` |
| `ru-proxy`, `ru-proxy-set`, `ru-direct-ports` | `ru-proxy on\|off`, `ru-proxy refused forget\|keep-proxy\|unkeep`, `ru-proxy-set`, `ru-direct-ports add\|del\|clear\|apply` |
| `proxy-trackers`, `client-direct`, `soax-auto` | `proxy-trackers apply\|remove` without `--dry-run`; `client-direct add\|del\|exclude\|restore\|apply\|remove\|push`; `soax-auto run\|rotate` |
| `exit-path` | `use`, `prefer`, `auto`, `works`, `drill`, `retest`, `transport-drill`, `quarantine PATH\|off` |
| `exit-warp` (on EXIT and from ENTRY) | `on`, `off`, `transport`, `account` |
| `dot-switch`, `doh-switch`, `reality-dest-switch`, `awg-mobile`, `awg-old` | everything except the state and the list: `custom`, `yandex`, `set`, `reset`, `on`, `off` |
| maintenance | `self-heal run\|on\|off`, `kalimera-domains on\|off\|act\|advise`, `maintenance`, `update-all`, `kalimera-updates install kernel`, `maintenance-time HH:MM ZONE` |
| security | `f2b-reset IP\|--all`, `ssh-key-audit delete`, `telegram-test`, `kalimera-secretctl seal\|adopt\|link\|unlock`; on EXIT and FRONT: `entry-address allow ADDRESS`, `entry-address cancel` |
| `kalimera-deploy` | every `--resume`, with or without flags, `--terminal-only`, `--dns-api set\|remove`, `--domains add\|remove`, `--spares add\|remove` |
| cascade | on ENTRY: `cascade-reboot --yes`, `cascade-reboot auto on\|off`, `controller-backup` (create the copy), `controller-backup key`; on any server: `cascade-maintenance start\|finish` |

Without a password:

- screens and checks: `kalimera` (the menu), `kalimera-help`,
  `kalimera-status`, `kalimera-test`, `awg-health`, `server-audit`,
  `cascade-check`, `dns-status`, `kalimera-updates` (the version check),
  `kalimera-settings`, `domain-route`;
- clients: `vpn-user list`; `vless-user list`, `status`, `profiles`, `domains`,
  `route DOMAIN`, `bucket`, `bucket window`, `announce`, `direct NAME` and
  `direct NAME check DOMAIN`;
- lists, bare or with `list`: `ru-domain`, `se-domain`, `entry-domain`,
  `proxy-domain`, `warp-bypass`, `proxy-address`, `ru-direct-ports`,
  `proxy-trackers`, `client-direct` (and `client-direct show GROUP`);
- state, bare or with `status`: `ru-proxy`, `exit-path`, `exit-warp`,
  `soax-auto`, `dot-switch`, `doh-switch`, `reality-dest-switch`, `awg-mobile`,
  `awg-old`, `self-heal`, `kalimera-domains`, `f2b-reset`, `ssh-key-audit`, `transport-guard`,
  `reverse-probe`, on EXIT and FRONT `entry-address`; `fail2ban-client status sshd`;
  `kalimera-secretctl status|verify|check|seal-status`;
- checks that configure nothing: `exit-path check`, `exit-path speed`,
  `exit-warp check`, `ru-proxy traffic`, `ru-proxy refused check`,
  `proxy-trackers check`, `proxy-trackers apply|remove ... --dry-run`,
  `soax-auto locations`, `soax-auto balance`, `kalimera-domains check`;
- the installer and the cascade: `kalimera-deploy --summary`, `--attach`,
  `--journal`, `--dns-api`, `--dns-api check`, `--domains`, `--domains check`, `--spares`, `--spares check`,
  `--entry-move-check`; a bare `cascade-reboot` (the
  order and a check, no reboot) and `cascade-reboot status`; a bare
  `cascade-maintenance` (state); `maintenance-time show`;
- the help of a command that has one: `COMMAND --help`;
- on EXIT and FRONT, `controller-backup export`: after ENTRY is lost the
  encrypted controller copy is taken with the SSH key alone
  ([operations.en.md](operations.en.md#losing-entry)).

Log in again after the update: a session opened before it remembers the old
commands and answers a change with a refusal. A script that calls
`sudo -n /usr/local/libexec/kalimera-admin-command COMMAND` with a change gets
exit code 2 and a line with the command to run with the password:
`sudo /usr/local/libexec/kalimera-admin-password COMMAND`. How the two names of
the gateway work: [security-boundary.md](security-boundary.md) (in Russian).


## Client profiles

| Profile | Use it for | Interface |
|---|---|---|
| `balanced` | the recommended choice for most devices | `awg0`, UDP/443 |
| `performance` | lowest overhead, highest speed | `awg0` |
| `masking` | the widest set of obfuscation parameters | `awg0` |
| `mobile/AWG3+` | the full AWG 3.1 profile for AmneziaVPN 5.0.1.5 and later and for AmneziaWG with AWG 3.1 support (iOS and macOS 3.1.4+) | `awg-mobile`, UDP/8443 |
| `old` | KeeneticOS 4.2-5.0 | `awg-old` |

## Moving to a new release

```bash
sudo git --no-pager -C /root/KalimeraWG fetch origin --tags --force
sudo git --no-pager -C /root/KalimeraWG switch --detach v4.2.1
kalimera-deploy --resume
```

Read the [release notes](https://github.com/FujitaKinzoku/KalimeraWG/releases)
before updating: some releases require reissuing client profiles. AmneziaWG
and sing-box are updated by their own commands, verified and rolled back on
failure. Xray is installed with verification and rollback by
`kalimera-deploy --resume --update-xray`; when a release pins a newer Xray, a
plain `kalimera-deploy --resume` installs it too - with the CDN check at the
end, but without an automatic return. usque (the exit through WARP) comes with
the release itself, with a plain `kalimera-deploy --resume`.
`sudo` asks for the `kalimera` password shown at the end of installation;
`kalimera-deploy --resume` asks for the same password.

Moving from 4.0.0 to 4.1.0 has its own order: first
`kalimera-deploy --resume --update-xray` still on the previous code, then the
three commands above, a new SSH session and
`kalimera-deploy --resume --update-sing-box`. Why, and what to do when the code
is already updated:
[operations.en.md](operations.en.md#moving-from-400-to-410).
