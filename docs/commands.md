# Команды по задачам

Команды помнить не обязательно: `kalimera` открывает меню, где задача
выбирается из списка ([terminal.md](terminal.md)). Этот документ - справочник
тех же действий в виде команд. Полная справка на сервере: `kalimera-help`.

English version: [commands.en.md](commands.en.md).

Входите на серверы как `kalimera`. Команды проекта вводятся без `sudo`.
Состояние, списки и проверки идут без пароля. Изменения, выдача профилей и
ссылок спрашивают пароль sudo администратора - на любом сервере: команда сама
говорит об этом, и sudo задаёт вопрос
([что идёт без пароля и что с паролем](#что-идёт-без-пароля-и-что-с-паролем-sudo)).
Весь каскад управляется с ENTRY:
команды FRONT и EXIT (`vless-user`, `exit-warp`,
`kalimera-on front|exit|exit2|exit3 КОМАНДА`) вводятся там же и выполняются на
нужном сервере. Установщик после установки вызывается на ENTRY командой
`kalimera-deploy`: это тот же `./deploy`, запущенный через `sudo`.

| Задача | Команды |
|---|---|
| Проверить весь каскад (на ENTRY) | `cascade-check` |
| Состояние сервера | `kalimera-status`, `awg-health --strict`, `server-audit` |
| Клиенты AmneziaWG | `vpn-user ИМЯ ПРОФИЛЬ`, `vpn-user list`, `vpn-user export ИМЯ`, `vpn-user delete ИМЯ`; запасной профиль с именем вместо адреса ENTRY: `kalimera-deploy --resume --enable-named-profile`, затем `vpn-user export ИМЯ --domain`, см. [operations.md](operations.md#запасной-профиль-с-именем) |
| Клиенты VLESS (на FRONT) | `vless-user create ИМЯ... cdn`, `list`, `export`, `delete ИМЯ... --yes`; профиль обновляется сам: `vless-user subscription ИМЯ...`; резерв многим устройствам: `vless-user bundle` / `bundle-import`; кто скачал нынешнюю версию подписки: `vless-user status`; набор профилей: `vless-user profiles`; объявление под названием подписки в приложении: `vless-user announce` (`set ТЕКСТ`, `preset`, `off`) |
| Маршруты доменов | `ru-domain add`, `se-domain add`, `entry-domain add` (и для клиентов VLESS) |
| Пути до EXIT (на ENTRY) | `exit-path status`, `exit-path check`, `exit-path drill` |
| Выход через WARP (на EXIT) | `exit-warp status`, `exit-warp check`, `exit-warp off`, `exit-warp on`, `exit-warp transport masque\|wireguard\|auto` |
| Повторно применить выпуск | `kalimera-deploy --resume` |
| Вернуться к идущему deploy (после обрыва SSH он продолжается сам) | `kalimera-deploy --attach` |
| Обновления | `kalimera-updates` |

```bash
ru-domain add example.ru       # открывать напрямую с ENTRY
se-domain add example.com      # всегда через EXIT
entry-domain add example.org   # напрямую, минуя российский прокси
proxy-domain add example.net   # через российский прокси (SOCKS5)
proxy-domain add a.example b.example   # несколько доменов: одна проверка и одно применение
proxy-address add 203.0.113.0/24   # адрес или сеть через российский прокси
```

## Остальные команды

| Задача | Команды |
|---|---|
| Самовосстановление | `self-heal status`: итог за неделю, что исправлено и что нет; `self-heal run`, `self-heal off`, `self-heal on` |
| Клиенты VLESS (на FRONT) | один профиль на несколько каскадов: `vless-user auto ИМЯ ФАЙЛ`, см. [front-relay.md](front-relay.md); домены напрямую с телефона, мимо каскада (госуслуги, банки, объёмный трафик): `vless-user export ИМЯ --direct gov,banks`, список ведёт `client-direct` на ENTRY (`add`, `exclude`), см. [interactive-deploy.md](interactive-deploy.md#сайты-напрямую-с-телефона-client-direct); свой список одного устройства: `vless-user direct ИМЯ`; подписка внутри туннеля, см. [front-relay.md](front-relay.md#подписка-профиль-обновляется-сам) |
| Сайты мимо WARP (на ENTRY) | `warp-bypass add ДОМЕН`: EXIT выпускает сайт со своего адреса, мимо Cloudflare WARP, см. [exit-warp.md](exit-warp.md) |
| Российский прокси | `ru-proxy`, `ru-proxy-set`, `ru-direct-ports`; только выбранные адреса через прокси: `proxy-domain add`, `proxy-address add`; трекеры и проверки адреса одной командой: `proxy-trackers apply`, см. [interactive-deploy.md](interactive-deploy.md#трекеры-и-проверки-адреса-proxy-trackers); трафик через прокси по доменам: `ru-proxy traffic`, см. [proxy-traffic.md](proxy-traffic.md); сайты, которым SOAX отказывает по своим правилам, сами идут напрямую с ENTRY: `ru-proxy refused`, проверка без изменений: `proxy-trackers check`, см. [proxy-refusals.md](proxy-refusals.md) |
| Автонастройка SOAX | `kalimera-deploy --resume --enable-soax-auto`: постоянная сессия SOAX с городом и оператором и запасными уровнями; `soax-auto status`, `soax-auto locations`; баланс аккаунта и на сколько хватит: `soax-auto balance`, о низком остатке - сообщение в Telegram; отдельный пакет SOAX для каждого каскада - тот же запуск с ключом администратора, см. [soax-auto.md](soax-auto.md) и [soax-package.md](soax-package.md) |
| Включение функций | флаги устойчивости - в таблице раздела [«Модули под ваши условия»](../README.md#модули-под-ваши-условия) главной страницы; кроме них `kalimera-deploy --resume --enable-ru-proxy`, `--enable-telegram`, `--enable-front-site`. Выключение: те же имена с `--disable-`. Несколько флагов можно указать в одном запуске: `kalimera-deploy --resume --enable-exit-warp --enable-reverse-probe`; что включено и что можно включить, показывает раздел «КОМПОНЕНТЫ» на экране `kalimera-status` и раздел «Функции каскада» меню `kalimera` |
| Пути до EXIT (на ENTRY) | `exit-path use primary\|standby\|third`, `exit-path auto`, `exit-path speed`; назначить обычный путь без выключения автоматики: `exit-path prefer standby`, обратно `exit-path prefer primary`; самый быстрый путь: `exit-path prefer auto`; где работает WARP и уходить ли туда самому: `exit-path warp`, `exit-path warp act`; запасной транспорт: `exit-path transport-drill`, `exit-path retest`; отдых заблокированному адресу: `exit-path quarantine ПУТЬ`, снять - `exit-path quarantine off` |
| Замена EXIT: основного, резервного или третьего | `kalimera-deploy --resume --replace-exit [primary\|standby\|third]` (спросит пароль sudo; без имени спросит, какой); с `--from-spares` - сервером из запаса, без вопросов о нём |
| Запас серверов EXIT (на ENTRY) | `kalimera-deploy --spares`: какие серверы готовы; `--spares check` - проверить все; `--spares add`, `--spares remove АДРЕС` (спросят пароль sudo); см. [standby-exit.md](standby-exit.md#запас-серверов) |
| Замена FRONT | `kalimera-deploy --resume --replace-front` (спросит пароль sudo), затем `--commit-front-replacement` |
| Запасной CDN | `kalimera-deploy --resume --enable-spare-cdn` (спросит домен и входит ли он в AUTO; «нет» - холодный резерв), `--disable-spare-cdn`; профиль `-SPARE` в подписке, см. [front-relay.md](front-relay.md) |
| Запас доменов CDN (на ENTRY) | `kalimera-deploy --domains`: какие домены в профилях, какие готовы на замену; `--domains check` - проверить все; `--domains add ДОМЕН`, `--domains remove ДОМЕН` (спросят пароль sudo); см. [front-relay.md](front-relay.md#запас-доменов) |
| Замена закрытого домена CDN | `vless-user domains replace ДОМЕН` (на ENTRY или FRONT, пароль sudo): вместо него в профили встаёт готовый домен из запаса, без deploy; `vless-user domains restore ДОМЕН` - вернуть; см. [front-relay.md](front-relay.md#замена-закрытого-домена) |
| Домены CDN у телефонов | на ENTRY: `kalimera-domains` - через какой домен телефоны перестали приходить и почему, `kalimera-domains check` - проверить причину сейчас, `kalimera-domains act` - заменять закрытый домен без вас (`advise` - только советовать), `kalimera-domains off`, `on`; на FRONT: `vless-user domains` - когда через какой домен приходили; см. [front-relay.md](front-relay.md#какой-домен-перестал-работать-у-телефонов) |
| Аварийный канал через бакет S3 | `kalimera-deploy --resume --enable-bucket-channel` (спросит хранилище, бакет и ключ; канал остаётся в холодном резерве), `--disable-bucket-channel`; на FRONT: `vless-user bucket` (состояние), `bucket on [--hours ЧАСЫ]`, `bucket off`, `bucket check`, `bucket window [СЕКУНДЫ\|default]` (окно активного опроса без deploy: показать, задать от 2 до 300 с, вернуть значение из inventory); профиль `-BUCKET` в подписке, см. [bucket-channel.md](bucket-channel.md) |
| Восстановление погибшего FRONT на новом сервере | `kalimera-deploy --resume --restore-front` (спросит пароль sudo): прежний домен, пользователи, ссылки подписки и сертификат из копии на ENTRY; обновить копию сейчас: `controller-backup` |
| DNS | `dns-status`, `dot-switch`, `doh-switch` |
| Безопасность | `fail2ban-client status sshd`, `f2b-reset`, `ssh-key-audit status`, `telegram-test` |
| Смена адреса ENTRY (на ENTRY) | `kalimera-deploy --entry-move-check`: готов ли каскад и порядок смены, ничего не меняет; `kalimera-deploy --resume --entry-move`: перевести каскад на новый адрес, когда он уже сменился (спросит пароль sudo); см. [operations.md](operations.md#облако-сменило-адрес-entry) |
| Новый адрес ENTRY (на EXIT и FRONT) | облако сменило адрес ENTRY: `entry-address allow АДРЕС` своим ключом на каждом EXIT и на FRONT (спросит пароль sudo); `entry-address` - с каких адресов сервер принимает ключи ENTRY, `entry-address cancel` - отменить; см. [operations.md](operations.md#облако-сменило-адрес-entry) |
| Обслуживание | `maintenance`, `update-all` |
| Время обслуживания (только ENTRY) | `maintenance-time 02:20 Asia/Manila`, `maintenance-time show` |
| Перезагрузка каскада (только ENTRY) | `cascade-reboot`: проверка без перезагрузки; `cascade-reboot --yes`; `cascade-reboot status`; `cascade-reboot auto on`, `auto off` |
| Плановые работы на сервере | на ENTRY: `cascade-maintenance start exit --minutes 45` (проверка, увод трафика с EXIT, пауза оповещений; спросит пароль sudo), `cascade-maintenance`, `cascade-maintenance finish`; см. [operations.md](operations.md#плановые-работы-на-сервере) |
| Что действует и откуда | `kalimera-settings`: значения конфигурации каскада и местные изменения на сервере; на ENTRY `kalimera-settings layers` - настройки по слоям «каскад, роль, сервер»; см. [settings.md](settings.md) |
| Копия состояния контроллера | на ENTRY: `controller-backup`, `controller-backup key` (обе спросят пароль sudo); на EXIT или FRONT: `controller-backup export > controller.kbk` (без пароля) |
| Ключ API провайдера DNS (Cloudflare) | на ENTRY: `kalimera-deploy --dns-api` (состояние), `--dns-api set` (сохранить ключ, спросит пароль sudo), `--dns-api check`, `--dns-api remove`; с ключом установщик сам меняет A-записи при замене сервера, см. [dns-api.md](dns-api.md) |
| Обновления компонентов | `kalimera-updates install kernel`, `kalimera-deploy --resume --update-amneziawg`, `--update-xray`, `--update-sing-box` |

Прокси и Telegram-уведомления можно включить позже, на работающем каскаде:
`kalimera-deploy --resume --enable-ru-proxy` спросит адрес SOCKS5 и что через
него направлять - весь российский трафик или только списки `proxy-domain` и
`proxy-address`. Ключи и клиентские конфиги при этом не меняются.

## Что идёт без пароля и что с паролем sudo

Правило одно на всех серверах. Состояние, списки, проверки и справка идут без
пароля. Изменения, выдача профилей и ссылок и всё, что печатает секреты,
спрашивают пароль sudo администратора. Команда вводится как обычно: оболочка
печатает «Команда требует пароль sudo учётной записи администратора.», и sudo
спрашивает пароль. В том же терминале sudo помнит его, по умолчанию 15 минут.
Меню `kalimera` поступает так же и говорит о пароле до запуска.

С паролем sudo:

| Команды | Что спрашивает пароль |
|---|---|
| `vpn-user` | `ИМЯ [ПРОФИЛЬ]` (создать), `export`, `show`, `delete` - всё, кроме `list` |
| `vless-user` (на FRONT и с ENTRY) | `create`, `export`, `subscription`, `auto`, `bundle`, `bundle-import`, `delete`, `domains replace\|restore`, `direct ИМЯ add\|exclude\|restore\|groups\|reset`, `profiles` с набором, `bucket on\|off\|check`, `bucket window N\|default`, `announce set\|preset\|off` |
| `ru-domain`, `se-domain`, `entry-domain`, `proxy-domain`, `warp-bypass`, `proxy-address` | `add`, `del`, `clear`, `sync` |
| `ru-proxy`, `ru-proxy-set`, `ru-direct-ports` | `ru-proxy on\|off`, `ru-proxy refused forget\|keep-proxy\|unkeep`, `ru-proxy-set`, `ru-direct-ports add\|del\|clear\|apply` |
| `proxy-trackers`, `client-direct`, `soax-auto` | `proxy-trackers apply\|remove` без `--dry-run`; `client-direct add\|del\|exclude\|restore\|apply\|remove\|push`; `soax-auto run\|rotate` |
| `exit-path` | `use`, `prefer`, `auto`, `works`, `drill`, `retest`, `transport-drill`, `quarantine ПУТЬ\|off` |
| `exit-warp` (на EXIT и с ENTRY) | `on`, `off`, `transport`, `account` |
| `dot-switch`, `doh-switch`, `reality-dest-switch`, `awg-mobile`, `awg-old` | всё, кроме состояния и списка: `custom`, `yandex`, `set`, `reset`, `on`, `off` |
| обслуживание | `self-heal run\|on\|off`, `kalimera-domains on\|off\|act\|advise`, `maintenance`, `update-all`, `kalimera-updates install kernel`, `maintenance-time ЧЧ:ММ ЗОНА` |
| безопасность | `f2b-reset IP\|--all`, `ssh-key-audit delete`, `telegram-test`, `kalimera-secretctl seal\|adopt\|link\|unlock`; на EXIT и FRONT: `entry-address allow АДРЕС`, `entry-address cancel` |
| `kalimera-deploy` | любой `--resume`, с флагами и без, `--terminal-only`, `--dns-api set\|remove`, `--domains add\|remove`, `--spares add\|remove` |
| каскад | на ENTRY: `cascade-reboot --yes`, `cascade-reboot auto on\|off`, `controller-backup` (создать копию), `controller-backup key`; на любом сервере: `cascade-maintenance start\|finish` |

Без пароля:

- экраны и проверки: `kalimera` (меню), `kalimera-help`, `kalimera-status`,
  `kalimera-test`, `awg-health`, `server-audit`, `cascade-check`, `dns-status`,
  `kalimera-updates` (проверка версий), `kalimera-settings`, `domain-route`;
- клиенты: `vpn-user list`; `vless-user list`, `status`, `profiles`, `domains`,
  `route ДОМЕН`, `bucket`, `bucket window`, `announce`, `direct ИМЯ` и
  `direct ИМЯ check ДОМЕН`;
- списки без слов и с `list`: `ru-domain`, `se-domain`, `entry-domain`,
  `proxy-domain`, `warp-bypass`, `proxy-address`, `ru-direct-ports`,
  `proxy-trackers`, `client-direct` (и `client-direct show ГРУППА`);
- состояние без слов и со `status`: `ru-proxy`, `exit-path`, `exit-warp`,
  `soax-auto`, `dot-switch`, `doh-switch`, `reality-dest-switch`, `awg-mobile`,
  `awg-old`, `self-heal`, `kalimera-domains`, `f2b-reset`, `ssh-key-audit`, `transport-guard`,
  `reverse-probe`, на EXIT и FRONT - `entry-address`; `fail2ban-client status sshd`;
  `kalimera-secretctl status|verify|check|seal-status`;
- проверки, которые ничего не настраивают: `exit-path check`, `exit-path speed`,
  `exit-warp check`, `ru-proxy traffic`, `ru-proxy refused check`,
  `proxy-trackers check`, `proxy-trackers apply|remove ... --dry-run`,
  `soax-auto locations`, `soax-auto balance`, `kalimera-domains check`;
- установщик и каскад: `kalimera-deploy --summary`, `--attach`, `--journal`,
  `--dns-api`, `--dns-api check`, `--domains`, `--domains check`, `--spares`, `--spares check`,
  `--entry-move-check`; `cascade-reboot` без слов (порядок и проверка
  без перезагрузки) и `cascade-reboot status`; `cascade-maintenance` (состояние);
  `maintenance-time show`;
- справка команды, где она есть: `КОМАНДА --help`;
- на EXIT и FRONT - `controller-backup export`: зашифрованную копию контроллера
  после потери ENTRY забирают одним SSH-ключом
  ([operations.md](operations.md#потеря-entry)).

После обновления войдите на сервер заново: сеанс, открытый до него, помнит
прежние команды и на изменение отвечает отказом. Сценарий, который вызывает
`sudo -n /usr/local/libexec/kalimera-admin-command КОМАНДА` с изменением,
получает код 2 и строку с командой, которую нужно выполнить с паролем:
`sudo /usr/local/libexec/kalimera-admin-password КОМАНДА`. Как устроены два
имени шлюза: [security-boundary.md](security-boundary.md).


## Клиентские профили

| Профиль | Для чего | Интерфейс |
|---|---|---|
| `balanced` | рекомендуемый вариант для большинства устройств | `awg0`, UDP/443 |
| `performance` | минимум накладных расходов, максимум скорости | `awg0` |
| `masking` | максимальный набор параметров маскировки | `awg0` |
| `mobile/AWG3+` | полный профиль AWG 3.1 для AmneziaVPN 5.0.1.5 и новее и для AmneziaWG с поддержкой AWG 3.1 (iOS и macOS 3.1.4+) | `awg-mobile`, UDP/8443 |
| `old` | KeeneticOS 4.2-5.0 | `awg-old` |

## Обновление выпуска

```bash
sudo git --no-pager -C /root/KalimeraWG fetch origin --tags --force
sudo git --no-pager -C /root/KalimeraWG switch --detach v4.2.1
kalimera-deploy --resume
```

Перед обновлением прочитайте
[описание выпуска](https://github.com/FujitaKinzoku/KalimeraWG/releases): в
некоторых выпусках нужно заново выдать клиентские профили. AmneziaWG и sing-box
обновляются отдельными командами с проверкой и откатом. Xray с проверкой и
откатом ставит `kalimera-deploy --resume --update-xray`; если выпуск закрепил
более новую версию Xray, её ставит и обычный `kalimera-deploy --resume` - с
проверкой через CDN в конце, но без автоматического возврата. usque (выход
через WARP) приходит с самим выпуском, обычным `kalimera-deploy --resume`.
`sudo` спросит пароль `kalimera`, показанный в конце установки; его же спросит
`kalimera-deploy --resume`.

Переход с 4.0.0 на 4.1.0 идёт в своём порядке: сначала
`kalimera-deploy --resume --update-xray` ещё на прежнем коде, затем три команды
выше, новый сеанс SSH и `kalimera-deploy --resume --update-sing-box`. Почему
так и что делать, если код уже обновлён:
[operations.md](operations.md#переход-с-400-на-410).
