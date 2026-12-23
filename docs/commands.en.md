# Commands by task

There is no need to remember commands: `kalimera` opens a menu where a task is
picked from a list ([terminal.md](terminal.md), in Russian). This document is a
reference of the same actions as commands. Full help on a server:
`kalimera-help`.

Русская версия: [commands.md](commands.md).

Log in to the servers as `kalimera`. Project commands work without `sudo` and
without a password; the sudo password is asked only by commands that reveal
secrets, change the composition of the cascade or issue profiles. The whole
cascade is managed from ENTRY: FRONT and EXIT commands (`vless-user`,
`exit-warp`, `kalimera-on front|exit|exit2|exit3 COMMAND`) are typed there and
run on the right server. After installation the installer is called on ENTRY
as `kalimera-deploy`: the same `./deploy`, started through `sudo`.

| Task | Commands |
|---|---|
| Verify the whole cascade (on ENTRY) | `cascade-check` |
| State of a server | `kalimera-status`, `awg-health --strict`, `server-audit` |
| AmneziaWG clients | `vpn-user NAME PROFILE`, `vpn-user list`, `vpn-user export NAME`, `vpn-user delete NAME` |
| VLESS clients (on FRONT) | `vless-user create NAME... cdn`, `list`, `export`, `delete NAME... --yes`; subscriptions: `vless-user subscription NAME...`; reserve cascade for many devices: `vless-user bundle` / `bundle-import`; which devices fetched the current subscription: `vless-user status`; profile set: `vless-user profiles`; the announcement the app shows under the subscription name: `vless-user announce` (`set TEXT`, `preset`, `off`) |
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

## More commands

| Task | Commands |
|---|---|
| Self-healing | `self-heal status`: weekly summary, what was fixed and what was not; `self-heal run`, `self-heal off`, `self-heal on` |
| VLESS clients (on FRONT) | one profile for several cascades: `vless-user auto NAME FILE`, see [front-relay.md](front-relay.md); domains the phone opens directly, bypassing the cascade (government services, banks, heavy traffic): `vless-user export NAME --direct gov,banks`, the list is kept by `client-direct` on ENTRY, see [interactive-deploy.md](interactive-deploy.md) (Russian) |
| Sites bypassing WARP (on ENTRY) | `warp-bypass add DOMAIN`: EXIT sends the site from its own address, bypassing Cloudflare WARP, see [exit-warp.md](exit-warp.md) (Russian) |
| Russian proxy | `ru-proxy`, `ru-proxy-set`, `ru-direct-ports`; selected addresses only through the proxy: `proxy-domain add`, `proxy-address add`; trackers and IP checks in one command: `proxy-trackers apply` (`list`, `remove`, `--dry-run`); traffic through the proxy by domain: `ru-proxy traffic`, see [proxy-traffic.md](proxy-traffic.md); sites that SOAX refuses by its own policy go directly from ENTRY by themselves: `ru-proxy refused`, check without changes: `proxy-trackers check`, see [proxy-refusals.md](proxy-refusals.md) |
| SOAX auto-tuning | `kalimera-deploy --resume --enable-soax-auto`: one stateful SOAX session with a city and an operator and fallback levels; `soax-auto status`, `soax-auto locations`; account balance and how long it lasts: `soax-auto balance`, a Telegram message when it runs low; a separate SOAX package per cascade - the same run with an admin key, see [soax-auto.md](soax-auto.md) and [soax-package.md](soax-package.md) (Russian) |
| Switching features on | the resilience flags are in the table under ["Modules for your conditions"](../README.en.md#modules-for-your-conditions) on the main page; besides them `kalimera-deploy --resume --enable-ru-proxy`, `--enable-telegram`, `--enable-front-site`. Off: the same names with `--disable-`. `--enable-standby-exit` asks for the sudo password. Several flags can go into one run: `kalimera-deploy --resume --enable-exit-warp --enable-reverse-probe`; the КОМПОНЕНТЫ section of the `kalimera-status` screen and the "Функции каскада" section of the `kalimera` menu show what is on and what can be switched on |
| Paths to EXIT (on ENTRY) | `exit-path use primary|standby|third`, `exit-path auto`, `exit-path speed`; set the usual path and keep the automation: `exit-path prefer standby`, back with `exit-path prefer primary`; fastest path: `exit-path prefer auto`; fallback transport: `exit-path transport-drill`, `exit-path retest` |
| Replacing an EXIT: primary, standby or third | `kalimera-deploy --resume --replace-exit [primary\|standby\|third]` (asks for the sudo password; without a name asks which one) |
| Replacing FRONT | `kalimera-deploy --resume --replace-front` (asks for the sudo password), then `--commit-front-replacement` |
| A spare CDN | `kalimera-deploy --resume --enable-spare-cdn` (asks for the domain and whether it joins AUTO; "no" keeps it as a cold reserve), `--disable-spare-cdn`; the `-SPARE` profile in the subscription, see [front-relay.md](front-relay.md) (in Russian) |
| An emergency channel through an S3 bucket | `kalimera-deploy --resume --enable-bucket-channel` (asks for the storage, the bucket and the key; the channel stays a cold reserve), `--disable-bucket-channel`; on FRONT: `vless-user bucket` (state), `bucket on [--hours N]`, `bucket off`, `bucket check`, `bucket window [SECONDS\|default]` (the eager polling window without a deploy: show it, set 2 to 300 s, return to the inventory value); the `-BUCKET` profile in the subscription, see [bucket-channel.md](bucket-channel.md) (in Russian) |
| Restoring a lost FRONT on a new server | `kalimera-deploy --resume --restore-front` (asks for the sudo password): the same domain, users, subscription links and certificate from the copy on ENTRY; refresh the copy now: `controller-backup` |
| DNS | `dns-status`, `dot-switch`, `doh-switch` |
| Security | `fail2ban-client status sshd`, `f2b-reset`, `ssh-key-audit status`, `telegram-test` |
| Maintenance | `maintenance`, `update-all` |
| Maintenance time (ENTRY only) | `maintenance-time 02:20 Asia/Manila`, `maintenance-time show` |
| Cascade reboot (ENTRY only) | `cascade-reboot`: check without rebooting; `cascade-reboot --yes`; `cascade-reboot status`; `cascade-reboot auto on`, `auto off` |
| Planned works on a server | on ENTRY: `cascade-maintenance start exit --minutes 45` (checks the server, moves traffic off the EXIT, pauses its alerts; asks for the sudo password), `cascade-maintenance`, `cascade-maintenance finish`; see [operations.en.md](operations.en.md#planned-works-on-a-server) |
| What is in force and where it comes from | `kalimera-settings`: cascade configuration values and local changes on the server; on ENTRY `kalimera-settings layers` shows settings by layer (cascade, role, server); see [settings.md](settings.md) |
| Controller state backup | on ENTRY: `controller-backup`, `controller-backup key` (asks for the sudo password); on EXIT or FRONT: `controller-backup export > controller.kbk` |
| DNS provider API token (Cloudflare) | on ENTRY: `kalimera-deploy --dns-api` (state), `--dns-api set` (store the token, asks for the sudo password), `--dns-api check`, `--dns-api remove`; with the token the installer changes A records itself when a server is replaced, see [dns-api.md](dns-api.md) |
| Component updates | `kalimera-updates install kernel`, `kalimera-deploy --resume --update-amneziawg`, `--update-xray`, `--update-sing-box` |

The proxy and Telegram notices can be switched on later, on a running cascade:
`kalimera-deploy --resume --enable-ru-proxy` asks for the SOCKS5 address and
what to send through it - all Russian traffic or only the `proxy-domain` and
`proxy-address` lists. Keys and client configs stay the same.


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
sudo git --no-pager -C /root/KalimeraWG switch --detach v4.0.0
kalimera-deploy --resume
```

Read the [release notes](https://github.com/FujitaKinzoku/KalimeraWG/releases)
before updating: some releases require reissuing client profiles. AmneziaWG,
Xray and sing-box are updated by their own commands, verified and rolled back on
failure.
`sudo` asks for the `kalimera` password shown at the end of installation.
