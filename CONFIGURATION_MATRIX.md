# Матрица параметров KalimeraWG

Сводная опись значимых параметров по состоянию `main` ff30c7e (выпуск 4.0.0 и 37 коммитов), собранная при аудите 2026-12-22. Номера строк относятся к этому коммиту. Для каждого параметра: где задан, значение по умолчанию, единицы, где применяется, с чем связан, есть ли проверка диапазона, замечание. Изменения этой ветки, которые меняют значения, перечислены в конце.

## Согласованность по цепочке «клиент → ENTRY → EXIT → интернет»

### MTU и MSS

| Участок | MTU | Чем ограничен размер сегмента TCP | Согласованность |
|---|---|---|---|
| ENTRY ↔ EXIT, прямой UDP (kernel-интерфейсы awg1, awg4, awg5 либо userspace awg3) | `max(min(PMTU − 80 − 32 − S4, 1420), 1120)`; при PMTU 1500 и S4 = 24 это 1364. Одно значение на все пути: наименьшее из измеренных | на EXIT `TCPMSS --set-mss MTU − 40` в обе стороны | согласовано. Запас 52 байта сверх необходимых 60 - число в коде (известный пункт N11). Неудавшееся измерение больше не понижает MTU (DEPLOY-SUPPORT-02, исправлено) |
| клиент AmneziaWG ↔ ENTRY (awg0, mobile) | `min(MTU канала, 1380)`; профиль old: `min(MTU канала, 1280)` | на ENTRY `TCPMSS --clamp-mss-to-pmtu` в обе стороны | согласовано: MTU клиента не больше MTU канала. Значение inventory `entry_awg0_mtu: 1420` не действует никогда (N10). Путь клиент-ENTRY не измеряется (NET-12, гипотеза) |
| ENTRY ↔ EXIT внутри TLS (запасной транспорт) | тот же MTU интерфейса; пакеты туннеля идут потоком TCP | не нужен: поток делит TCP | согласовано; TCP внутри TCP при потерях медленнее прямого - свойство транспорта |
| клиент VLESS → CDN → FRONT → backend на ENTRY | TCP завершается на каждом узле | исходящие сокеты backend идут в туннель до EXIT, MSS = MTU канала − 40 от ядра | согласовано; UDP клиента (QUIC) больше MTU канала − 28 дробится на ENTRY |
| ENTRY → российский прокси (TUN) | `entry_ru_tun_mtu` 1380 | clamp на ENTRY; TCP завершается в sing-box | согласовано: при MTU клиента 1364 запас есть; расчётом с MTU клиента не связан |
| EXIT → WARP | `exit_warp_mtu` 1280 (WireGuard и MASQUE) | `exit_warp_mss` 1240; действует меньшее из него и `MTU канала − 40` | согласовано для TCP. Пакеты без TCP крупнее 1280 зависят от ICMP «нужна фрагментация»: не измерялось (N14) |

Правила MSS на EXIT снимаются по числу: после смены MTU канала или `exit_warp_mss` прежнее правило
остаётся до перезагрузки EXIT (NET-16, WARP-06, открыты). Действует меньшее значение, поэтому связь не
ломается, но правило с прежним числом продолжает занижать сегмент.

### Сроки обнаружения отказа и переключения

| Механизм | Период проверки | Порог | Срок реакции | Возврат |
|---|---|---|---|---|
| переключатель путей ENTRY (`kalimera-exit-path`) | 10 с | 3 проверки без ответа; с WARP - не меньше 4 | 30-40 с | 15 мин устойчивых ответов (`failback_seconds` 900) |
| запасной транспорт пути | 10 с | 60 с без ответа работавшего транспорта; 150 с на попытку нового | около 1,5 мин | проверка прямого: раз в 30 мин у пути без трафика, в 01:00 UTC у пути с трафиком |
| сторож транспорта на EXIT | 10 с | 75 с молчания открытого транспорта и свежий стук | до 95 с | - |
| сторож WARP на EXIT | 10 с | 2 неудачи подряд | 10-20 с до прямого выхода | 90 с проверок без задержек; MASQUE через 5 мин; возврат на WireGuard после 15 мин чистых проверок |
| сторож RU-прокси | 10 с | по `entry_ru_proxy_*` | около 1 мин до выхода напрямую | 3 удачные проверки |
| автонастройка SOAX | 30 с | по состоянию сессии | смена адреса, затем уровня | возврат к первому уровню по `upgrade_after` |
| самовосстановление | 5 мин | неисправность подтверждается второй проверкой через 20 с | до 5 мин 30 с | до 3 попыток действия в час |
| монитор Telegram | 60 с | `awg_telegram_monitor_fail_delay` | сообщение после выдержки | - |

Согласованность сроков: порог переключателя при WARP (4 проверки = 40 с) больше срока сторожа WARP (20 с),
поэтому отказ WARP сначала получает прямой выход, а не смену EXIT. Срок попытки нового транспорта (150 с)
больше срока сторожа на EXIT (95 с). Срок службы переключателя (`TimeoutStartSec=60`) теперь больше суммы
сроков сообщений одной проверки (40 с от её начала и не меньше 10 с первому сообщению: вместе 50 с, PATH-01).
Срок монитора Telegram (20 мин) больше срока аудита, который он запускает (15 мин); срок сторожа RU-прокси
(от 5 мин) больше его худшего цикла проверок с перезапуском sing-box. Пороги 10 и 75 секунд зашиты в программах и не следуют
за переменными интервалов (PATH-12, WARP-07, открыты): менять интервалы в inventory без правки программ нельзя.

### DNS

| Узел | Кто отвечает | Куда пересылает | Кэш |
|---|---|---|---|
| клиент | dnsmasq на адресе ENTRY внутри туннеля (порт 53 перенаправлен принудительно, DoT 853 отклонён) | Unbound на ENTRY | у dnsmasq кэша нет (`cache-size=0`) |
| ENTRY, зарубежные имена | Unbound | резолвер EXIT внутри туннеля («DNS через EXIT») либо серверы DoT | `cache-max-ttl 3600`, prefetch |
| ENTRY, российские имена | Unbound, отдельные зоны | российский DoT | то же |
| EXIT | Unbound (рекурсивный), запросы идут через WARP, если он включён | корневые серверы | свой |

Адрес резолвера EXIT достижим только через туннель: с этой ветки для него стоит запасной маршрут
`unreachable`, и без туннеля запрос не уходит в WAN (NET-01).

### Таблицы маршрутов, метки и приоритеты ENTRY

Метка EXIT (`entry_exit_mark`) → таблица `entry_exit_table` (маршрут по умолчанию в туннель выбранного
пути и запасной `unreachable` с метрикой 4294967295); метка российского прокси (`entry_ru_mark`) → таблица
`entry_ru_table` (маршрут в TUN прокси, только пока прокси исправен). Метку ставит цепочка `AWG_RU_PROXY`
в `mangle PREROUTING` по наборам ipset; пакет с меткой EXIT, вышедший в WAN, отклоняет правило REJECT в
`FORWARD` и `OUTPUT`. Метка ставится на каждый пакет, без CONNMARK (N8, открыт).

## Несогласованности параметров

Находки аудита, в которых параметры противоречат друг другу, переопределяют друг друга, зашиты числом или не применяются. Статус - на конец аудита.

| Находка | Критичность | Что не согласовано | Статус |
|---|---|---|---|
| DEPLOY-A-03 | MEDIUM | SSH-порт третьего EXIT не сверяется с портом запасного транспорта; порт проверки адреса не сверяется в установщике | исправлено (коммит bd51cb7) |
| DEPLOY-A-05 | LOW | Повторный --enable-ru-proxy молча снимает проверку внешнего адреса; область по умолчанию расходится с мастером, ролью и документацией | открыто |
| DEPLOY-A-09 | LOW | Установщик при каждом --resume перезаписывает значения inventory, которые выглядят настраиваемыми | открыто |
| DEPLOY-B-09 | LOW | Юнит проверки после перезагрузки ENTRY: при срыве остаётся включённым, статус навсегда «ещё идёт», срок по настенным часам | открыто |
| DEPLOY-B-10 | LOW | Шаги после успешного применения могут завершить deploy отказом; mobile-конфиг получает MTU обычного профиля | открыто |
| DEPLOY-B-14 | LOW | Чистая установка: порты 39746 и 53 записываются без сверки с выбранными портами AWG | открыто |
| DEPLOY-SUPPORT-01 | HIGH | Зависший шаг deploy бессрочно держит отметку deploy на ENTRY: переключатель путей и самовосстановление стоят | исправлено (коммит aff26d8) |
| DEPLOY-SUPPORT-02 | MEDIUM | Неудачное измерение MTU принимается за PMTU 1280: общий MTU падает до ~1144 и сам не возвращается | исправлено (коммит 485fdab) |
| DEPLOY-SUPPORT-12 | LOW | Сохранённый MTU читается без проверки диапазона; нижняя граница не применяется после правила «не выше действующего» | открыто |
| DEPLOY-SUPPORT-15 | LOW | kalimera-settings layers: значение длиннее 60 знаков нельзя увидеть целиком ни на экране одной настройки, ни в простом тексте | открыто |
| PATH-01 | HIGH | Сообщение о смене транспорта уходит до применения и записи состояния; два-три сообщения подряд превышают TimeoutStartSec, и проверка обрывается, не сменив транспорт | исправлено (коммит fbac3e2) |
| PATH-05 | LOW | Порог неудач считается в проверках, а не в секундах: команды запускают проверки вне очереди и сокращают время до переключения | открыто |
| PATH-06 | LOW | Ошибка записи в /run или непредвиденное значение в состоянии обрывает проверку до записи состояния: счётчики не растут, переключения нет | открыто |
| PATH-09 | LOW | У службы сторожа RU-прокси нет срока выполнения | исправлено (коммит e0a76bf) |
| PATH-12 | LOW | Интервал проверок и сроки сторожа транспорта задаются переменными, а пороги программы зашиты под 10 и 75 секунд | открыто |
| PATH-14 | LOW | Все сроки переключателя считаются по настенным часам | открыто |
| WARP-06 | LOW | После изменения MSS, подсети туннеля или WAN-интерфейса прежние правила iptables остаются | открыто |
| WARP-07 | LOW | Проверки параметров пропускают значения, которые сторож отвергает; константы 10/15/180 с не следуют за exit_warp_interval | открыто |
| NET-06 | LOW | Сторож транспорта на EXIT считает все интервалы по системным часам | открыто |
| NET-07 | LOW | На EXIT в холодном резерве туннель молчит по замыслу, и транспорт переключает любой стук с адресом ENTRY | открыто |
| NET-08 | LOW | Fail2Ban: dbpurgeage = 3600 делает растущий срок блокировки недействующим; блокировка закрывает и порты VPN | открыто |
| NET-12 | LOW | MTU клиента выводится только из пути ENTRY-EXIT; путь клиент-ENTRY в расчёт не входит | открыто |
| NET-13 | LOW | dnsmasq без кэша и с пределом 150 одновременных пересылок: зависшие зарубежные запросы могут вытеснять российские | открыто |
| NET-16 | LOW | После смены MTU канала на EXIT остаётся правило TCPMSS с прежним числом | открыто |
| FRONT-02 | MEDIUM | vless-user auto ИМЯ - читает резервы из stdin (или FIFO) под общим замком; замок без срока ожидания | исправлено (коммит f48271c) |
| FRONT-10 | LOW | Очистка папки бакета перечисляет все объекты без предела времени и удаляет по одному | открыто |
| FRONT-13 | LOW | Привратник одноразовой ссылки: запрос без скачивания расходует попытку, адрес с параметрами отклоняется | открыто |
| FRONT-15 | LOW | Проверки параметров роли пропускают неработающие сочетания | открыто |
| FRONT-18 | LOW | Файлы с полными профилями остаются в /run без срока | открыто |
| FRONT-16 | IMPROVEMENT | Простой соединения: предел Xray 300 с делает час ожидания в nginx недействующим | открыто |
| RUPROXY-01 | MEDIUM | Срок свежести проверок сторожа (60 с) зашит в soax-auto и kalimera-proxy-refusals, а интервал сторожа не ограничен сверху | исправлено (коммит 8aeb228) |
| RUPROXY-07 | LOW | У работы soax-auto с сессией нет общего срока: 10 обращений по 15 с и своя проверка превышают TimeoutStartSec=120 | открыто |
| RUPROXY-09 | LOW | ru-proxy status называет источником настроек локальное переопределение, когда sing-box входит в сессию SOAX | открыто |
| RUPROXY-11 | IMPROVEMENT | Цена наблюдения: журнал sing-box на уровне debug, опрос всех соединений раз в секунду, предел ответа 32 МиБ при MemoryMax=128M, задержка sniff | открыто |
| RUPROXY-16 | LOW | Прочие места обрезки: строка хода проверки, примечания разделов, срезы значений без многоточия | открыто |
| RUPROXY-19 | LOW | proxy-address: нет проверки особых диапазонов, запись списка и rule-set неатомарна | открыто |
| OPS-01 | HIGH | Hung nightly maintenance permanently disables self-heal and automatic reboot | исправлено (коммит e0a76bf) |
| OPS-16 | LOW | Controller backup and the weekly window start back to back | открыто |
| HEALTH-07 | MEDIUM | Fail2Ban can ban a neighbouring cascade server because of share exchange | исправлено (коммит cf7fdf0) |
| HEALTH-18 | LOW | conntrack: only the entry limit is raised | открыто |
| HEALTH-20 | LOW | Inconsistent and duplicated parameters | открыто |
| UI-02 | MEDIUM | kalimera-settings не знает третьего EXIT: `exit-path use third` и `prefer third` показаны как значение конфигурации | исправлено (коммит c92c52b) |
| UI-03 | MEDIUM | Ширина KalimeraUi ограничена 100 столбцами, а без терминала равна 99: значения режутся на широком экране и в файле | частично (коммит c972466) |
| UI-09 | LOW | Полная проверка из карты: 420 с на всё при 150 с на сервер; при превышении отбрасываются все строки | открыто |

## Параметры по областям

### deploy-a: Установщик, первая половина (вывод, Vault и inventory, функции, замена серверов)


Область: `scripts/lib/interactive_deploy.py`, строки 1-9150. Путь файла в столбце «Где задан» опущен: везде `scripts/lib/interactive_deploy.py`, если не сказано иное. «Нет» в столбце проверки значит, что значение задано в коде и вводом не меняется.

#### Запуск, вывод, ввод

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `TUNNEL_HOLD_REFRESH_SECONDS` | :77 | 120 | с | запуск через туннель (`--via-tunnel`) | окно открытого туннеля 180 с у переключателя путей | нет | запас 60 с задан двумя числами в разных файлах |
| `ADDRESS_CHECK_BYTES` | :94 | 262144 | байт | проверка адреса EXIT объёмом | порог замирания ~16 КБ | нет | в `docs/standby-exit.md:55` «256 КБ» - совпадает |
| `ADDRESS_CHECK_TIMEOUT` | :98 | 90 | с | передача в одну сторону | `ServerAliveInterval` ssh (15 с тишины) | нет | - |
| ширина вывода `ui_width()` | :215-217 | `columns - 1`, не меньше 48 и не больше 100 | столбцы | все панели и строки | `KalimeraUi.width` (`deploy_progress.py:478`) | 48..100 | известный D6: терминал уже 49 столбцов; см. DEPLOY-A-10 |
| ширина столбца меток `ui_rows` | :255 | `min(28, самая длинная метка)` | знаки | экран итогов (`:10829-10835`) | `KalimeraUi.rows` по умолчанию 24 (`deploy_progress.py:524`) | нет | метка длиннее 28 обрезается «…» (DEPLOY-A-10) |
| `INSTALL_SECTIONS` | :260 | 7 | разделы | примечание «раздел N из 7» | вызовы `ui_section` после строки 9150 | нет | число задано отдельно от самих разделов |
| срок запроса Bot API | :120 | 15 | с | `telegram_api_result` | `getUpdates?timeout=10` (:1265) | нет | длинный опрос 10 с меньше срока 15 с - согласовано |
| ответ «да» без владельца | :7384-7401 | не принимается | - | `prompt_bool` | `SESSION.detached`, `SESSION.protected` | - | вопрос с «да» по умолчанию останавливает deploy, с «нет» - принимает «нет» |
| порт во вводе `prompt_port` | :7404-7412 | значение вызывающего | номер порта | все вопросы о портах | - | 1..65535 | неверный ответ повторяет вопрос без подсказки (DEPLOY-A-11) |
| последовательности шаблона | :7313 | `{{`, `{%`, `{#` | - | `prompt`, `prompt_secret`, значения из API SOAX и FRONT | Ansible вычисляет строки inventory и Vault | отказ | вводы `getpass` в `prompt_telegram_credentials` (:1237) идут мимо, но там свой шаблон токена |

#### RU-прокси и SOAX

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_proxy_port` | :1128-1130 | текущее значение или 1080 | порт | sing-box на ENTRY | `entry_proxy_server` | 1..65535 | - |
| `entry_ru_proxy_scope` | :1161-1164 | при первом включении `selected`, при повторе - текущее | - | роль `entry_routing` | `roles/entry_routing/defaults/main.yml:21` = `all`; мастер `:16983` = `all`; `docs/interactive-deploy.md:741` = `all` | `all`/`selected` | три места называют `all`, команда предлагает `selected` (DEPLOY-A-05) |
| `entry_ru_proxy_expected_ip` | :1147-1157, :2159-2166 | пусто | IPv4 | сторож RU-прокси | `entry_soax_auto_enabled` (обнуляет) | `ipaddress.IPv4Address` | при повторе команды предлагается пусто, а не текущее значение (DEPLOY-A-05) |
| проверочные адреса SOCKS5 | :1048-1052 | 3 адреса | - | `probe_socks5_proxy` | - | нет | первый за Cloudflare; перебор до первого ответа |
| срок проверки SOCKS5 | :1076, :1089 | `max-time = 15`; срок процесса 25 | с | `socks5_probe_answer` | 3 адреса подряд | нет | при мёртвом прокси до 45 с без вывода |
| `SOAX_API_BASE` | :1580 | `https://api.platform.soax.com/v1` | - | клиент API | программа `kalimera-soax-auto.py` | нет | - |
| предел вызовов API | :1653 | `max_calls=200` | вызовы на клиента | `soax_api_client` | `SOAX_PACKAGE_PAGES` | нет | - |
| `SOAX_PACKAGE_PAGES` | :1627, :2247 | 20 страниц по 100 | пакеты | `soax_admin_packages` | - | нет | больше 2000 пакетов аккаунта молча не видны |
| `SOAX_PENDING_LIMIT` | :2507 | 8 | названия | `soax-pending-packages.json` | - | нет | хранится хвост списка |
| `SOAX_REVOKE_TIMEOUT` | :2789 | 5.0 | с | отзыв ключа после прерывания | `client.timeout` | нет | одна попытка |
| имя сессии SOAX | :1626-1629, :2375 | `kw` + 10 знаков `[a-z0-9]` | - | `entry_soax_auto_session_name` | название пакета `kalimera-<метка>-<сессия>` | `^[a-z0-9]{1,16}$` | до 5 попыток подобрать свободное (:1840) |
| метка каскада для пакета | :1624, :2263, :2347 | из `awg_telegram_label` | до 16 знаков `[a-z0-9]` | название пакета и ключа | `SOAX_GENERIC_SLUGS = {"cascade"}` | шаблон | домены и адреса не берутся |
| пароль пакета SOAX | :1851-1855 | - | до 255 байт | вход SOCKS5 в сессию | `vault_soax_auto_password` | без пробелов и управляющих знаков | RFC 1929 |
| ограничение трафика пакета | :2461-2474 | без ограничения | ГБ (гибибайты) → байты | тело создания пакета | - | `0 < x < 10^9` | - |
| права ключа каскада | :1606-1614 | `proxy:packages:read`, `proxy:packages:write` + необязательные | - | выпуск и проверка ключа | `SOAX_ADMIN_SCOPES` | подмножество запрошенных (:2770) | ключ с `api-keys:*` на ENTRY не попадает |
| `entry_soax_auto_balance_notify` | :2175-2193 | `true` | - | роль `entry_soax_auto` | `roles/entry_soax_auto/defaults/main.yml:112` = `true` | bool | спрашивается только при включённом Telegram и праве `account:read` |
| `entry_proxy_refusal_fallback_enabled` | :3657-3693 | действует, пока нет `false` | - | роль `sing_box` | `roles/sing_box/defaults/main.yml:98` = `true` | bool | включение удаляет ключ, выключение пишет `false` |

#### Telegram, WARP, Zero Trust, DNS

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| токен и chat ID Telegram | :105-110, :1240 | - | - | `vault_telegram_bot_token`, `vault_telegram_chat_id` | `awg_telegram_monitor_enabled` | шаблоны `[0-9]{6,20}:[A-Za-z0-9_-]{20,}` и `-?[1-9][0-9]{0,19}` | шаблон токена записан дважды (:108 и :1240) |
| `exit_warp_enabled` | :1361, :1397-1425 | `false` | - | роли `exit_warp`, `security` | `exit_warp_masque_enabled` (`roles/exit_warp/defaults/main.yml:195` = `true`) | bool | включение только после согласия в терминале |
| `exit_warp_zero_trust_enabled`, `exit_warp_zero_trust_team` | :1428-1432, :1470-1519 | выключено | - | роль `exit_warp` | `vault_exit_warp_zero_trust_client_id/_secret` | имя организации до 63 знаков; Client ID `[0-9a-f]{32}.access`; секрет до 512 знаков без пробелов | `--disable-exit-warp` токен и признак Zero Trust не убирает |
| `entry_dns_default_via_exit` | :1331-1358 | `false` (мастер включает) | - | роли `entry_dns`, `exit` | - | bool | - |

#### FRONT, запасной CDN, бакет

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| управляемый SSH-порт FRONT | :4406-4408, :7096-7101 | 56777 | порт | `ssh_listen_port` | `ansible_port`, `security_allow_ssh_port_change` | 1024..65535 | - |
| `front_xhttp_path` | :4496 | `/` + `secrets.token_urlsafe(9)` | 12 знаков | nginx, Xray, профили | значение роли `/api/stream` | нет | создаётся один раз |
| `front_access_modes` | :4429-4437 | `["direct"]` | - | роль `front` | `front_cdn_state`, `front_client_domain` | 1/2/3 | - |
| `front_site_title` | :3899-3907 | пусто (выбирается сборщиком) | до 60 знаков | сайт в корне FRONT | `front_site_seed` (16 байт), `front_site_created`, `front_site_language` (`en`) | длина, управляющие знаки, шаблон | - |
| `SPARE_CDN_MAX` | :4028 | 2 | домены | `front_spare_cdn_domains` | `front_spare_cdn_auto` (`roles/front/defaults/main.yml:31` = `true`) | шаблон домена; сверка кода ответа | сверка только по коду HTTP (DEPLOY-A-13) |
| `front_bucket_folder` | :4292 | `assets/` + 8 hex | - | канал через бакет | `front_bucket_wake` (`manual`; роль = `manual`) | - | при замене бакета папка прежняя |
| адрес, регион, имя бакета, ключ | :4172-4175 | - | - | `front_bucket_*`, `vault_front_bucket_*` | `front_bucket_path_style` | шаблоны; секрет до 512 знаков | - |
| `front_vless_encryption_enabled`, `front_xhttp_disguise_enabled` | :344-345, :356-357 | `true` | - | роль `front` | проверка `:4265` | - | принудительно `true` при каждом `--resume` (DEPLOY-A-09) |
| вид строк пары VLESS Encryption | :6962 | - | 16..8192 знаков `[A-Za-z0-9._=-]` | `vault_front_vless_encryption_pair` | - | шаблон | - |
| срок чтения пары с FRONT | :7016 | 300 | с | `read_front_vless_encryption_pair` | - | нет | каталог в `/run` (:6985) |
| SSH к старому FRONT | :6881-6884 | `ConnectTimeout=15`, `ConnectionAttempts=1`, `StrictHostKeyChecking=yes` | с | `_read_front_users_over_ssh` | - | нет | срока на саму команду нет |

#### Резервный и третий EXIT, замена EXIT

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| интерфейсы туннелей | :4577, :5204 | `awg4` (резервный), `awg5` (третий) | - | `entry_standby_exit_interface`, `entry_third_exit_interface` | файл `active` переключателя содержит имя интерфейса (`kalimera-exit-path.py:861`) | нет | согласовано |
| служебная подсеть туннеля | :4590-4594 | первая свободная из `10.78.0.0/24`..`10.99.0.0/24` | - | `entry_*_exit_subnet`, `exit_awg_subnet` хоста | подсети клиентов, `entry_ru_tun_address` | пересечения с перечисленными | 22 варианта; пересечение с сетями вне перечня не проверяется |
| порт туннеля на ENTRY | :4899-4914, :5358-5377 | `awg3_transit_listen_port` (в inventory мастера 39745, `:16894`) + 1, далее первый свободный | UDP-порт | `entry_standby_exit_listen_port`, `entry_third_exit_listen_port` | роль проверяет отличие от `awg3_transit_listen_port` (`roles/entry/tasks/main.yml:83-85`, `:113-115`) | до 65535 | запасное число 39745 в коде не равно значению роли `awg3_transit` (443, `roles/awg3_transit/defaults/main.yml:4`); срабатывает только если ключа нет в `entry.yml` |
| порт туннеля на EXIT | :4898, :5357 | `exit_awg_listen_port` или 443 | UDP-порт | `entry_*_exit_endpoint` | `roles/exit/defaults/main.yml:16` = 443 | нет | согласовано |
| управляемый SSH-порт нового EXIT | :4791-4793, :5245-5247, :6627-6631 | порт основного EXIT или 56777 | порт | `ssh_listen_port` | `transit_tls_port`, `security_liveness_port` (4434) | 1024..65535 | с `transit_tls_port` сверяется только при замене и при включении транспорта (DEPLOY-A-03) |
| `STANDBY_ROUTE_PROBES` | :4653 | 100 | подключения | `probe_tcp_route` | пауза 0,1 с, срок подключения 5 с (:4665-4666) | нет | общего срока нет (DEPLOY-A-06) |
| `STANDBY_ROUTE_LOSS_PERCENT` | :4655 | 2 | % | `standby_route_verdict` | `docs/standby-exit.md:79` «2% и больше» | нет | согласовано |
| `ROUTE_RETRANSMIT_SECONDS` | :4658 | 0.9 | с | граница «со второй попытки» | начальный RTO TCP 1 с | нет | при задержке маршрута больше 0,9 с чистое подключение считается потерей |
| досрочная остановка серии | :4690 | первые 5 подряд без ответа | подключения | `probe_tcp_route` | - | нет | - |
| каталог состояния переключателя | :5075, :5226, :5618, :6127 | `/run/kalimera-exit-path` | - | предохранители отключения и замены | `roles/entry_exit_path/defaults/main.yml:7` | нет | возраст файлов не проверяется (DEPLOY-A-12, P9) |
| `security_finalize_admin_access` | :5023-5025, :5482-5484, :6846-6848 | `false` при новом сервере | - | двухшаговый переход SSH | возврат в `true` после перехода (`:11538`, `:17965`) | bool | - |
| SSH-проверка sudo | :6319-6321 | `ConnectTimeout=10`, `ConnectionAttempts=1`, `StrictHostKeyChecking=accept-new` | с | `passwordless_sudo_works` | - | нет | - |

#### Запасной транспорт

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `transit_tls_port` | :5714, :5859 | 443 | TCP-порт | все EXIT | `roles/transit_tls/defaults/main.yml:8` = 443; порты SSH EXIT | 1..65535; не равен портам SSH основного и резервного | порты третьего EXIT не сверяются (DEPLOY-A-03) |
| имя транспорта | :5576 | - | доменное имя | `transit_tls_server_name` хоста | A-запись на адрес сервера | шаблон; своё у каждого EXIT; сверка адреса | - |
| сертификат транспорта | :5593-5606 | EC P-256, самоподписанный, `CA:TRUE, pathlen:0` | срок 3650 дней, начало на сутки раньше | `vault_transit_tls[хост]` | `uuid` на хост | нет | продления нет: через 10 лет транспорт перестанет подниматься |

#### Учётные записи и хранилище секретов

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| длина пароля учётной записи | :7437-7440 | 30 | знаки | kalimera и root на каждой роли | хеш SHA-512 crypt (`openssl passwd -6`) | не меньше 25 | алфавит без `{`: шаблон Ansible в пароле невозможен |
| порог и число долей | :7697-7704, :7896-7899 | порог 2, долей `max(5, серверов + 2)` | доли | `vault_runtime_secret_shares` | `runtime_secrets_threshold`, `runtime_secrets_total_shares` | порог 2..16, всего до 16 | новые доли досчитываются (`extend_runtime_shares`, :7802) и сверяются `ssss-combine` |
| `runtime_secrets_peer_timeout_seconds` | :7952 | 7 | с | открытие хранилища | `roles/runtime_secrets/defaults/main.yml:11` = 7 | нет | перезаписывается при каждом `--resume` (DEPLOY-A-09) |
| `runtime_secrets_unlock_timeout_seconds` | :7953 | 180 | с | служба `kalimera-secrets-unlock` | `roles/runtime_secrets/defaults/main.yml:12` = 180 | нет | то же |
| пути хранилища | :7949-7951, :7955 | `/run/kalimera-secrets`, `/var/lib/kalimera-secrets`, `/etc/kalimera-secrets`, `/usr/local/sbin/kalimera-secretctl` | - | роль `runtime_secrets` | - | нет | то же |
| `security_admin_user` | :8202 | `kalimera` | - | роль `security` | - | нет | принудительно при каждом запуске |
| проверка dest REALITY | :7527, :7538 | 3 попытки, срок 8 | с | `probe_reality_dest` | та же логика на сервере | нет | TLS 1.3, сертификат не проверяется намеренно |

#### Профили AmneziaWG

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| подсеть mobile/AWG3+ | :585 | первая свободная `/24` из `10.68.0.0/16` | - | `entry_mobile_client_subnet` | подсети клиентов и туннеля | пересечения | - |
| порт mobile/AWG3+ | :609 | 8443 | UDP-порт | `entry_mobile_client_listen_port` | `roles/entry/defaults/main.yml:60` = 8443 | нет | согласовано |
| прежние порты mobile | :610-611 | 53 и 39746 | порты | снятие прежнего перенаправления | `roles/entry/defaults/main.yml:62-63` | нет | 39746 совпадает с портом туннеля резервного EXIT по умолчанию; правила различаются комментарием iptables, конфликта нет |
| `entry_mobile_client_mtu` | :612 | 1380 | байт | профиль mobile | `roles/entry/defaults/main.yml:64` = 1380 | нет | известный N10: значение inventory затем пересчитывается |
| таймеры mobile/AWG3+ | :8358-8368 | `rekey_after_time` 100-120; `rekey_timeout` 5-8; `reject_after_time` 180-240; `keepalive_timeout` 10-15; `max_handshake_attempts` 18-24; `persistent_keepalive` 20-25 | с (попытки) | профиль mobile | `roles/awg3_mobile/defaults/main.yml:41`, `:46` (100-120, 20-25) | нет | сумма 120 + 25 < 180 выдержана; прежние значения `120-180`, `22-30` заменяются (:8373-8376) |
| `AWG_QUIC_INITIAL_SIZE` | :8378 | 1200 (при смене вида I1: 1200-1252, :8993) | байт | I1 в форме QUIC | `AWG_MINIMUM_OUTER_PMTU` | размер + 28 ≤ 1280 | 1252 + 28 = 1280: ровно на границе |
| `AWG_CPS_RANDOM_TAG_MAX` | :8379 | 1000 | байт | теги `<r N>` | - | 1..1000 | - |
| `AWG_MINIMUM_OUTER_PMTU` | :8380 | 1280 | байт | `validate_awg_obfuscation` | Jmax, I1-I5 | Jmax + 28 ≤ 1280 | - |
| Jc/Jmin/Jmax | :8661-8663 (общий), :8746-8748 (mobile), :8791-8793 (канал) | общий 4-8 / 48-80 / 150-230; mobile 3-7 / 6-14 / 35-70; канал 8-16 / 48-80 / 384-640 | пакеты / байты | профили | - | `1 ≤ Jc ≤ 128`, `Jmin ≤ Jmax` | таблица `AWG_CLIENT_PROFILES` (:8329-8345) задаёт клиентские профили отдельно |
| S1-S3 | :8609-8618 | 16-64 | байт | профили | - | 0..65535; `S1 + 56 ≠ S2`; `S2 + 28 ≠ S3` | - |
| S4 | :8670 | 12-32 | байт | каждый пакет данных | расчёт MTU каскада | не меньше 12 для профилей с HeaderProtectionKey | при замене EXIT и у новых путей берётся S4 основного туннеля (:4606-4607) |
| H1-H4 | :8621-8647 (диапазоны), :8715-8732 (одиночные) | диапазоны для клиентского профиля; одиночные 5..2^31-1 для канала и mobile | - | профили | маскировка размеров | 1..2147483647, без пересечений | проверка допускает 1-4, генератор их не выдаёт |
| I2-I5 | :8389-8394, :8794-8805 | общий: 80-220, 50-180, 35-145, 22-110; канал: 80-430, 50-360, 38-290, 25-220 | байт | профили | - | размер + 28 ≤ 1280 | - |
| I1 в форме ответа DNS | :8535-8553 | до 96 байт, 1-3 записи A, TTL 20-600 | байт, с | канал и клиентские профили | `awg_signature_kind` | не больше `AWG_DNS_SIGNATURE_MAX_SIZE` | - |
| маскировка размеров | :8818-8828 | `content_padding_addition` `10-100`; `random_trailers` `true`; `disable_cookies` `true` | байт | `awg3_*` в `all/main.yml`, `awg3_mobile_*` в `entry.yml` | значения ролей `"0"` (`roles/awg3_transit/defaults/main.yml:50`, `roles/awg3_mobile/defaults/main.yml:31`) | нет | повтор при частично включённой маскировке меняет H всех туннелей (DEPLOY-A-15) |

#### Расхождения, вынесенные в находки

- Область RU-прокси по умолчанию: команда `selected`, мастер, роль и документация `all` - DEPLOY-A-05.
- SSH-порт третьего EXIT не сверяется с `transit_tls_port`; `security_liveness_port` не сверяется в установщике - DEPLOY-A-03.
- Значения `front_*_enabled` и сроки `runtime_secrets_*` перезаписываются при каждом запуске - DEPLOY-A-09.
- Ширина столбца меток 28 и ширина заголовка раздела - DEPLOY-A-10.
- Срок проверки маршрута не ограничен - DEPLOY-A-06.
- Запасное число 39745 в `:4910` и `:5371` не равно значению роли `awg3_transit_listen_port` (443); действует только при отсутствии ключа в `entry.yml`, отдельной находкой не оформлено.

### deploy-b: Установщик, вторая половина (шаги Ansible, журнал, перезагрузка, копии, DNS API)


Файл без имени - `scripts/lib/interactive_deploy.py`.

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| ADDRESS_CHECK_BYTES | :94 | 262144 | байт | `ssh_volume_check` 9847, `volume_problem` 9891 | ADDRESS_CHECK_TIMEOUT, `--no-address-check` | нет | проверяются только EXIT (10217); FRONT объёмом не проверяется (DEPLOY-B-08) |
| ADDRESS_CHECK_TIMEOUT | :98 | 90 | с | 9872, 9882 | ServerAliveInterval=5 x CountMax=3 (9864) | нет | - |
| ssh ConnectTimeout | 9715, 9789, 9829, 9863, 9942 | 10 | с | все проверки SSH | ansible.cfg `timeout = 30` (ansible.cfg:15) | нет | у `check_ssh` и `remote_observed_ssh_source_ipv4` нет ServerAlive и общего срока (DEPLOY-B-08) |
| bootstrap_key timeout / попытки | 9724, 9729 | 45 / 3 | с / шт | `ssh-copy-id` | ServerAliveInterval=5, CountMax=2 | нет | - |
| TUNNEL_HOLD_REFRESH_SECONDS | :77 | 120 | с | `keep_resting_tunnels_open` 10035 | `exit-path check --hold 180`, timeout 120 (10016-10017) | нет | цикл = сон 120 + сама проверка до 120 с: при медленной проверке между отметками до 240 с при удержании 180 с (гипотеза: туннель в резерве закроется посреди запуска) |
| TUNNEL_SSH_CONFIG | :73 | /run/kalimera-deploy-tunnel.ssh | путь | `write_tunnel_ssh_config` 10112-10114 | ANSIBLE_SSH_ARGS = ansible.cfg:23 + `-F` | - | совпадает с ssh_args в ansible.cfg сейчас; при изменении ansible.cfg строку 10114 нужно менять вручную |
| ADHOC_TIMEOUT_SECONDS | :11744 | 90 | с | `ansible_adhoc` 11757 | ansible.cfg timeout 30 + sudo 32 | нет | - |
| GUARD_TIMEOUT_SECONDS | :11889 | 900 | с | `run_reboot_guard` | сборка DKMS | нет | - |
| GUARD_WAIT_ATTEMPTS x GUARD_WAIT_SECONDS | :11904-11905 | 20 x 120 | шт x с | `decide_auto_reboot` 12403-12411 | блокировка deploy на всё окно | нет | до 40 мин ожидания WAIT с занятой блокировкой |
| REBOOT_DRAIN_MINUTES | :12035 | 30 | мин | `exit-path works PATH --minutes` 12134 | `wait_for_host_reboot` (30 + 20 x (до 90 + 20) с), `wait_for_cascade` 12 x 30 с | нет | худший случай ожидания сервера (~37 мин) больше срока отметки 30 мин |
| REBOOT_DRAIN_TIMEOUT_SECONDS | :12036 | 240 | с | `exit_path_answer` 12073 | - | нет | - |
| cascade_reboot_drain_enabled | inventory all/main.yml, читается 12039-12047 | true | bool | 12159, 12522 | - | строки false/no/0/off понимаются | - |
| wait_for_host_reboot | :11837-11841 | 30 с + 20 x 20 с | с | 12263, 12561 | ADHOC_TIMEOUT_SECONDS | нет | - |
| wait_for_cascade | :11628 | 12 x 30 | шт x с | 12269, 12564 | `run_cascade_check` без timeout (DEPLOY-B-08) | нет | - |
| Перезагрузка сервера / ENTRY | 11824 / 11731 | 3 / 15 | с | `systemd-run --on-active` | - | нет | - |
| Проверка после перезагрузки ENTRY | 11654, 11658, 11665, 11708 | 120 с сон, срок 600 с, шаг 30 с, TimeoutStartSec 1800 | с | `kalimera-cascade-verify.service` | cascade-check | нет | срок по `date +%s`; cascade-check без timeout (DEPLOY-B-09) |
| CASCADE_CONFIRM_ATTEMPTS / SECONDS | :12347-12348 | 3 / 90 | шт / с | `read_confirmed_cascade_rows` | timeout cascade-check --tsv 900 с (12331) | нет | до ~48 мин |
| awg_auto_reboot_enabled | inventory, читается 12301 | true | bool | `decide_auto_reboot` | AUTO_OFF_FILE, AUTO_BLOCK_FILE | `bool()`: строка "false" считается включённой | расходится с разбором `cascade_reboot_drain_enabled` (12047) |
| awg_auto_reboot_min_interval_days | inventory, 12297; DEFAULT :11903 | 6 | сут | 12423-12430 | период `kalimera-weekly.timer` (7 сут) | `max(x, 0)`, не число -> 6 | `auto-last` пишется до первой подготовки (12520): отложенная попытка считается перезагрузкой |
| WEEKLY_LOCK_WAIT_SECONDS | :11902 | 300 | с | `retry_lock` 16162 | блокировка deploy | нет | - |
| awg_maintenance_calendar | inventory; DEFAULT :11550 | `*-*-* 05:20:00` | OnCalendar | `maintenance_calendar` 11554-11562 | `--maintenance-time`, `--maintenance-zone` | ЧЧ:ММ и ZoneInfo | нельзя сменить вместе с `--skip-unreachable` (DEPLOY-B-02) |
| telegram_notify timeout | :12022 | 90 | с | `awg-telegram-monitor --notify` | - | нет | - |
| CONTROLLER_BACKUP_REFRESH_SECONDS | :12725 | 6 x 86400 | с | `run_controller_backup` 14529 | ежедневный запуск | нет | - |
| CONTROLLER_BACKUP_PUSH_TIMEOUT_SECONDS | :12728 | 300 | с | `push_controller_backup` 14445 | - | нет | на группу, не на сервер (DEPLOY-B-07) |
| FRONT_STATE_MAX_BYTES / MAX_MEMBERS | :12812, :12815 | 32 МиБ / 4096 | байт / шт | `parse_front_state`, `fetch_front_state` 13305 | LETSENCRYPT_FILE_MAX_BYTES 256 КиБ (:12819) | да | - |
| fetch_front_state timeout | :13296 | 300 | с | read-front-state.yml | - | нет | - |
| FRONT_CDN_WAIT_SECONDS / STEP | :12825-12826 | 300 / 20 | с | `settle_restored_front` 16643 | `http_status` timeout 10 с (13770) | нет | - |
| FRONT_CERTIFICATE_MIN_VALID_SECONDS | :12828 | 86400 | с | `front_certificate_note` 13179 | - | нет | - |
| _http_get timeout | :9507 | 30 | с | GitHub API, PPA InRelease | - | нет | PPA проверяется по `dists/noble` (9408): выпуск Ubuntu зашит |
| HISTORY_KEEP / JOURNAL_KEEP | cascade_state.py:41, :39 | 20 / 500 | шт | журнал операций 11420 (показ 20) | MESSAGE_LENGTH 240, ARGUMENT_LENGTH 80 (:45, :44) | - | причина отказа: первая строка, 240 знаков (DEPLOY-B-12) |
| Срок копии feature-switches-* | :14898 | 86400 | с | `apply_feature_switches` | - | нет | - |
| CLEAN_INSTALL_STAGES / RESUME_STAGES | :10877-10885 | 6 / 4 шага | - | `start_deploy_progress` | install:site.yml добавляется при незавершённом переходе SSH (16506-16512) | - | повторы site.yml (16598, откат 16684, entry.yml/front.yml) в план хода не входят |
| Управляемый SSH-порт | 16865-16873, 13630-13634 | 56777 | TCP | hosts.yml `ssh_listen_port` | `security_allow_ssh_port_change` | >= 1024 | - |
| Порты AWG ENTRY: клиенты / старые / mobile / межсерверный | 16874-16902 | 443 / 39744 / 8443 / 39745+ | UDP | entry.yml 17457, 17473, 17481, 17459 | 17482-17483: 53 и 39746 константами | взаимное различие четырёх портов | 53 и 39746 не сверяются (DEPLOY-B-14) |
| Порт туннеля на EXIT | 16875-16878 | 443 | UDP | exit.yml 17553-17555 | `security_interserver_peer_ipv4` | диапазон порта | - |
| Подсети клиентов / старых / mobile / транзита | 17197-17204 | 10.66.0.0/24, 10.67.0.0/24, 10.68.0.0/24, 10.77.0.0/24 | IPv4 | 17450-17480, 17556 | подсети резервного и третьего EXIT (мастер устойчивости) | взаимное непересечение четырёх | - |
| entry_awg0_mtu, entry_awg_client_mtu, entry_mobile_client_mtu | 17460-17461, 17484 | 1380 | байт | inventory; конфиг клиента 17860 (legacy 1280) | mtu.yml (`client_mtu`, `legacy_client_mtu`, `mobile_client_mtu`) 9236-9262 | итог 576..1420 (9248) | известное N10: значения inventory перекрываются расчётом; mobile-конфиг на контроллере получает `client_mtu` (DEPLOY-B-10) |
| PersistentKeepalive клиента | :17837 | 25 (mobile - из профиля) | с | клиентский конфиг 17872 | awg3_mobile_persistent_keepalive 17494 | нет | - |
| runtime_secrets_threshold / total_shares / unlock_timeout | 17439-17442 | 2 / 5 / 180 | шт / шт / с | all/main.yml | `split_runtime_secret(threshold=2, total=5)` 17702-17704 | нет | порог и число долей заданы дважды (inventory и вызов) |
| DoT по умолчанию | 17095-17098 | 162.254.86.13, 185.95.218.43 | IPv4:TLS-имя | `entry_dot_upstreams` | DoH 77.88.8.8 `common.dot.dns.yandex.net` 17116-17118 | IPv4 и вид имени | - |
| front_xhttp_path | :17608 | случайный, 12 знаков | - | front.yml | - | - | - |
| REALITY dest | 16986, 16994-16998 | yandex.ru | имя | entry.yml 17521 | `probe_reality_dest` | проба TLS 1.3 | - |
| Xray: версия и SHA256 | 9491-9550 | последний стабильный с GitHub | тег vX.Y.Z | front.yml `front_xray_version/packages` | роль front (значение по умолчанию) | тег и sha256 по образцу | текущая версия из inventory не проверяется по образцу (DEPLOY-B-18) |
| sing-box: версия | 9432-9464 | из inventory/example | X.Y[.Z] | entry.yml | - | образец версии | версия новее проверенной не понижается |
| awg_package_version_mode | 9340, 9358, 9427, 17427 | candidate -> pinned | - | all/main.yml | amneziawg-package-lock.txt | полнота трёх пакетов (9337) | запись после site.yml меняет отпечаток inventory (DEPLOY-B-01); неполный lock останавливает запуск (DEPLOY-B-11) |

### deploy-support: Библиотеки установщика, плейбуки, install.sh, жизненный цикл


Пути - от корня дерева `.claude/worktrees/audit-20261222`. «Нет» в столбце проверки диапазона значит, что значение принимается любым.

#### Установщик: блокировка, отсоединение, --attach

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `STATUS_INTERVAL_SECONDS` | scripts/lib/deploy_detach.py:92 | 1.0 | с | `DeploySession.write` - частота записи `current.json` | `VIEW_INTERVAL_SECONDS` | константа | - |
| `MARKER_REFRESH_SECONDS` | scripts/lib/deploy_detach.py:97 | 300 | с | `refresh_marker` - подновление `/run/kalimera-deploy.active` на ENTRY | срок отметки 10800 с у потребителей | константа | Подновление без предела отменяет трёхчасовой предохранитель: DEPLOY-SUPPORT-01 |
| Срок действия отметки deploy | roles/health/templates/awg-self-heal.sh.j2:37; roles/entry_exit_path/files/kalimera-exit-path.py:5686; roles/operations/templates/cascade-maintenance.py.j2:273; roles/operations/templates/reboot-guard.sh.j2:112; roles/cascade_check/templates/kalimera-report.sh.j2:530; roles/terminal/templates/kalimera-status.py.j2:1126 | 10800 | с | самовосстановление, переключатель путей, защита перезагрузки, отчёты | `MARKER_REFRESH_SECONDS` | константа | Одно число записано в шести местах без общей переменной |
| `kalimera_deploy_marker_path` | roles/health/defaults/main.yml:27; значение по умолчанию повторено в playbooks/site.yml:14,945, playbooks/cleanup.yml:9, scripts/lib/deploy_detach.py:96 и в шаблонах | /run/kalimera-deploy.active | путь | отметка идущего deploy | - | установщик принимает только абсолютный путь без `{{` (interactive_deploy.py:10927) | Значение по умолчанию продублировано в восьми местах |
| `MARKER_CLOCK_SLACK_SECONDS` | scripts/lib/deploy_detach.py:100 | 5.0 | с | `refresh_marker` - чужая отметка не подновляется | `started_at` (стенные часы) | константа | Сравнение по стенным часам: шаг часов назад во время deploy прекращает подновление |
| `TERMINAL_WRITE_SECONDS` | scripts/lib/deploy_detach.py:105 | 60.0 | с | `terminal_write`, `setitimer` - срок записи в терминал | повтор таймера 1.0 с (:974) | константа | - |
| `INTERRUPT_GRACE_SECONDS` / `TERMINATE_GRACE_SECONDS` / `KILL_GRACE_SECONDS` | scripts/lib/deploy_detach.py:88-90 | 15 / 10 / 5 | с | `stop_child`: SIGINT → SIGTERM → SIGKILL | - | константы | - |
| `ATTACH_INTERVAL_SECONDS` | scripts/lib/deploy_detach.py:108 | 0.5 | с | опрос файла состояния и журнала в `attach` | - | константа | - |
| `ATTACH_STALE_SECONDS` | scripts/lib/deploy_detach.py:107 | 60 | с | строка «Обновлено … назад» | `STATUS_INTERVAL_SECONDS` | константа | Стенные часы |
| `ATTACH_PROGRESS_SECONDS` | scripts/lib/deploy_detach.py:112 | 10 | с | частота строки хода в `--attach` | - | константа | - |
| `ATTACH_CONTEXT_BYTES` / `ATTACH_CONTEXT_LINES` | scripts/lib/deploy_detach.py:109-110 | 65536 / 12 | байт / строк | последние строки журнала при подключении | - | константы | - |
| Предел строки отказа в `--attach` | scripts/lib/deploy_detach.py:1369 | 300 | знаков | `log_line_view` | - | константа | Обрезка без знака: DEPLOY-SUPPORT-14 |
| Ожидание блокировки `wait` | scripts/lib/deploy_detach.py:621, 643-654 | 0.0 (еженедельное окно - `WEEKLY_LOCK_WAIT_SECONDS`) | с | `acquire` | проба `deploy_running` | `max(0, wait)` | При 0 проба `./deploy` может дать ложный отказ: DEPLOY-SUPPORT-10 |
| Каталог состояния | scripts/lib/deploy_progress.py:658-668 | /run/kalimera-deploy (root), иначе `$TMPDIR/kalimera-deploy-UID` | путь | журналы, `current.json`, `deploy.lock` | `KALIMERA_DEPLOY_LOG_DIR` | владелец и права 0700 (`owned_directory`) | tmpfs: после перезагрузки сведений о прошлом запуске нет |

#### Экран и оценка хода

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `VIEW_INTERVAL_SECONDS` | scripts/lib/deploy_progress.py:71 | 0.25 | с | цикл `run_stage`: опрос процесса, событий, перерисовка | `EVENT_INTERVAL_SECONDS` | константа | - |
| `EVENT_INTERVAL_SECONDS` | scripts/lib/deploy_progress.py:69 | 1.0 | с | плагин: событие `progress` в файл событий | - | константа | Файл событий растёт на строку в секунду, удаляется в конце шага |
| `LINE_INTERVAL_SECONDS` / `KALIMERA_PROGRESS_INTERVAL` | scripts/lib/deploy_progress.py:67, 52; kalimera_progress.py:108 | 15 | с | строка «Выполнено N%» в журнале | - | `max(1.0, …)` | - |
| `VIEW_MIN_ROWS` / `VIEW_MIN_COLUMNS` | scripts/lib/deploy_progress.py:73-74 | 12 / 60 | строк / колонок | `live_view_supported` | ширина `KalimeraUi` | проверяется только при старте шага | Сужение окна во время шага не проверяется (известное D6) |
| Ширина `KalimeraUi` | scripts/lib/deploy_progress.py:478, 1181 | терминал − 1, зажата в 48..100 | колонок | вся вёрстка экрана | `VIEW_MIN_COLUMNS` | `max(48, min(100, …))` | Верхний предел 100 режет текст в широком терминале: DEPLOY-SUPPORT-13 |
| `VIEW_EVENTS_KEPT` | scripts/lib/deploy_progress.py:76 | 8 | событий | раздел «ИЗМЕНЕНИЯ И ОШИБКИ» | - | константа | - |
| `LOGS_KEPT` | scripts/lib/deploy_progress.py:77 | 3 | файлов | `new_log_file` | - | константа | - |
| Пределы текста ошибки | scripts/callback_plugins/kalimera_progress.py:185; scripts/lib/deploy_progress.py:977,990 | 400; 4 строки по 200 | знаков | итог шага | - | константы | Обрезка без знака: DEPLOY-SUPPORT-14 |
| `DEFAULT_STAGE_SECONDS` | scripts/lib/deploy_progress.py:83-91 | audit 30; install 1200; apply 720; verify 10; finalize 5; terminal 60; entry 240 | с | оценка времени первого deploy | `TAIL_SECONDS` 30, `DEFAULT_OTHER_STAGE_SECONDS` 120 | константы | verify.yml при стойком замечании длится ≥ 180 с: DEPLOY-SUPPORT-17 |
| `MODULE_WEIGHTS`, `UNSEEN_TASK_WEIGHT` | scripts/lib/deploy_progress.py:108-136 | apt 20; command 2.5; прочие 1.5; невиданная 0.2 | с | вес задачи без журнала | `NAMED_WEIGHTS` | константы | - |

#### Журнал операций, ревизия, копия контроллера, API DNS, слои настроек

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `JOURNAL_KEEP` | scripts/lib/cascade_state.py:39 | 500 | записей | `append_journal` (две записи на операцию) | - | константа | - |
| `HISTORY_KEEP` | scripts/lib/cascade_state.py:41 | 20 | копий inventory | `snapshot_inventory` | - | константа | Временные каталоги `.имя.PID.tmp` после сбоя не убираются |
| `ARGUMENT_LIMIT` / `ARGUMENT_LENGTH` / `MESSAGE_LENGTH` | scripts/lib/cascade_state.py:43-45 | 30 / 80 / 240 | штук / знаков | журнал операций | - | константы | Обрезка без знака: DEPLOY-SUPPORT-14 |
| `REVISION_LENGTH` | scripts/lib/cascade_state.py:37 | 12 | шестн. знаков | идентификатор ревизии | `revision-mark.json.j2` | шаблон чистит значения регулярными выражениями | - |
| `kalimera_operation_journal` | inventory/example/group_vars/all/main.yml:70 | true | - | `OPERATION.begin(enabled=…)` | - | - | - |
| Формат и шифр копии контроллера | scripts/lib/controller_backup.py:32-36, 151-165 | версия 1, AES-256-GCM, одноразовое число 12 байт | - | `encrypt`/`decrypt` | ключ `KWG1-…` (32 байта + контрольная группа) | длина ключа, контрольная группа | `created` и `release` в открытом заголовке не заверены (это подсказка) |
| `TIMEOUT_SECONDS` | scripts/lib/dns_api.py:37 | 20 | с | один запрос к API Cloudflare | - | константа | - |
| `MAX_RESPONSE_BYTES` | scripts/lib/dns_api.py:38 | 1 048 576 | байт | `send` | - | константа | - |
| `MIN_TTL_SECONDS` / `AUTO_TTL` / `MAX_KEPT_TTL_SECONDS` | scripts/lib/dns_api.py:39-44 | 60 / 1 (=300 с) / 300 | с | `point` - срок хранения A-записи | DNS TTL клиента CDN | TTL записи принимается в 1..31 536 000 (:265) | - |
| `VALUE_LIMIT` / `INLINE_LIMIT` / `FULL_LINES` | scripts/lib/settings_layers.py:82-84 | 60 / 48 / 40 | знаков / знаков / строк | `brief`, `_full` | ширина `KalimeraUi` | константы | Длинное скалярное значение нельзя увидеть целиком: DEPLOY-SUPPORT-15 |
| `GROUP_DEPTH_LIMIT` / `DIRECTORY_DEPTH_LIMIT` | scripts/lib/settings_layers.py:86-87 | 16 / 8 | уровней | обход групп и каталогов переменных | - | константы | - |

#### Ansible и загрузочные сценарии

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `timeout` / `ANSIBLE_TIMEOUT` | ansible.cfg:15; deploy:118 | 30 | с | соединение SSH и запрос sudo | - | нет | Срока выполнения задачи и `ServerAliveInterval` нет: DEPLOY-SUPPORT-01 |
| `ssh_args` | ansible.cfg:23; interactive_deploy.py:10114 (режим туннеля) | `ControlMaster=auto ControlPersist=60s` | - | все ssh-соединения Ansible | keepalive ядра 7200 с | - | Нет `ServerAliveInterval`/`ServerAliveCountMax` |
| `fact_caching_timeout` | ansible.cfg:11 | 3600 | с | кэш фактов `.ansible/facts` на диске контроллера | комментарий playbooks/site.yml:718-719 | нет | Комментарий ссылается на кэш для фактов `reality_fallback_*`, но `cacheable: true` в ролях нет: факты живут только в пределах одного запуска |
| `forks` | не задан | 5 (значение Ansible) | процессов | параллельность по серверам | до 5 серверов каскада | - | Ровно по числу серверов наибольшего каскада |
| Повторы APT | deploy:53-57; install.sh:27-29; playbooks/site.yml:97-108 | `Acquire::Retries 5`, `DPkg::Lock::Timeout 600`, `http(s)::Timeout 30` | раз / с | установка пакетов | `lock_timeout: 600` (site.yml:205) | - | - |
| `awg_apt_dns_wait_timeout_seconds` / `awg_apt_dns_probe_name` | playbooks/site.yml:55-56 | 180 / archive.ubuntu.com | с | проверка системного DNS до изменений | - | `int` | Только при `awg_prepare_apt` |
| `awg_apt_wait_timeout_seconds` | inventory/example/group_vars/all/main.yml:60; playbooks/site.yml:122 | 1800 | с | ожидание unattended-upgrade | - | `int` | - |
| `awg_prepare_apt` / `awg_restore_apt` | playbooks/site.yml:75, 916; interactive_deploy.py:16566 | true / true | - | остановка и возврат таймеров apt-daily | playbooks/cleanup.yml:131-139 | `bool` | В конце таймеры включаются безусловно, прежнее состояние не запоминается |
| Закреплённый выпуск | install.sh:5; docs/install.md:62,79,134; VERSION:1 | v4.0.0 / 4.0.0 | - | `git clone --branch` | проверка install.sh:34-37 | сравнение с `VERSION` | Число записано в пяти местах; при несовпадении каталог остаётся: DEPLOY-SUPPORT-09 |
| Коллекции Ansible | requirements.yml:3-8 | ansible.posix 2.2.1; ansible.utils 6.1.1; community.general 11.4.0 (до 2026-12-24: 2.1.0, 6.0.0, 11.4.0) | версии | `scripts/lib/install-collections.sh` (из `deploy` и CI): Galaxy, при его сбое GitHub | requirements.lock (pip, с хэшами); requirements-collections.lock (коммиты GitHub тех же версий) | версии закреплены; у загрузки с Galaxy хэшей нет, у загрузки с GitHub закреплён коммит | Обновление окружения идёт без блокировки deploy: DEPLOY-SUPPORT-10 |

#### Сценарии: MTU, проверки, ожидания

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| Серии ICMP | playbooks/site.yml:339-343 | 3 пакета через 0.2 с, ожидание 1 с; повтор 5 пакетов | - | `fits()` - проходит ли размер | - | - | - |
| Границы поиска PMTU | playbooks/site.yml:346-348 | нижняя 1000, верхняя MTU интерфейса − 28, запасное 1280 | байт | двоичный поиск | - | результат не больше MTU интерфейса | Запасное 1280 при полном отказе ICMP понижает MTU каскада: DEPLOY-SUPPORT-02 |
| `awg3_mtu_overhead` | playbooks/site.yml:376 | 80 | байт | расчёт MTU туннеля: PMTU − 80 − 32 − S4 | `awg3_transit_obfuscation.s4` (пример 24) | `int` | Известное N11 (запас в MTU туннеля) |
| `awg3_mtu_ceiling` / `awg3_mtu_minimum` | inventory/example/group_vars/all/main.yml:42; playbooks/site.yml:378-379 | 1420 / 1120 | байт | границы MTU одного направления | `exit_awg_mtu`, `entry_awg1_mtu` 1420 | применяются до шага «не выше действующего», после него нет | DEPLOY-SUPPORT-12 |
| Потолки клиентского MTU | playbooks/site.yml:532-535; playbooks/tasks/saved-mtu.yml:31-34 | 1380 (awg0, клиент, mobile), 1280 (legacy) | байт | `set_fact` поверх inventory | `entry_awg0_mtu: 1420`, `entry_mobile_client_mtu: 1380` (inventory/example/group_vars/entry.yml:17,44) | `min` | Значение inventory `entry_awg0_mtu: 1420` никогда не действует (известное N10); числа 1380 и 1280 записаны в двух файлах |
| `awg_mtu_keep_stable` / `awg_mtu_raise` | playbooks/site.yml:183-185; interactive_deploy.py:16562-16564 | true / false | - | MTU сам меняется только вниз | `--raise-mtu` | `bool` | - |
| Сохранённый MTU | playbooks/site.yml:540-555 → /var/lib/awg-iac/mtu.yml | - | байт | потолок следующего запуска; `saved-mtu.yml` | - | `[0-9]{1,5}` и `> 0` | Диапазон не проверяется: DEPLOY-SUPPORT-12 |
| Ожидание резолвера EXIT | playbooks/site.yml:832-841 | 12 попыток через 5 с | - | `getent ahostsv4 example.com` на ENTRY | `entry_dns_default_via_exit` (all/main.yml:119, false) | - | Зависит от внешнего имени example.com |
| Ожидание SSH после sshd | playbooks/site.yml:854-857 | 60 | с | `wait_for_connection` | - | - | - |
| Строгая проверка | playbooks/verify.yml:29-31 | 36 повторов через 5 с | - | `awg-health --strict`, коды 0 и 3 | вызывается 2-4 раза за deploy | - | DEPLOY-SUPPORT-17 |
| Проверка после отката | playbooks/rollback-entry.yml:189-194; rollback-exit.yml:112-118 | коды 0 и 3, без повторов | - | перед seal | - | - | DEPLOY-SUPPORT-04 |

#### Пример inventory: значения, от которых зависит поведение

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `awg_adoption_mode` | inventory/example/group_vars/all/main.yml:6 | audit | - | условие почти всех задач сценариев (`== 'apply'`) | scripts/deploy.sh:57 (`-e awg_adoption_mode=apply`) | нет | `finalize-monitoring.yml` и `cleanup.yml` режим не проверяют |
| `ansible_port` / `ssh_listen_port` | all/main.yml:3, 44 | 56777 / 56777 | порт | SSH управления | `RU_DIRECT_PORTS` в scripts/apply-policy-profile.sh:28-44 содержит 22 и 56777 | роль | Порт управления повторён в профиле политики числом |
| `entry_exit_mark` / `entry_exit_table` / `entry_exit_rule_priority` | entry.yml:85-87 | 0x1 / 100 / 10000 | метка / таблица / приоритет | маршрут зарубежного трафика | `entry_ru_mark` 0x2 / таблица 200 / приоритет 9999 (entry.yml:89-91) | роль | playbooks/test-failover.yml:51-52 ищет метки строками `fwmark 0x1`/`0x2`, а не по переменным |
| `entry_exit_persistent_keepalive` | entry.yml:25 | 25 | с | туннель ENTRY-EXIT | - | роль | - |
| `entry_ru_proxy_watch_interval` / `fail_threshold` / `success_threshold` | entry.yml:105-107 | 10s / 6 / 3 | с / проверок | сторож RU-прокси | `connect_timeout` 7, `max_probe_time` 15 (entry.yml:115-116) | роль | Известное N3: проверка каждые 10 с. Наибольшее время проверки 15 с больше периода 10 с |
| `entry_ru_tun_mtu` / `exit_awg_mtu` / `entry_awg1_mtu` | entry.yml:158, 18; exit.yml:18 | 1380 / 1420 / 1420 | байт | интерфейсы | расчёт в site.yml | роль | См. N10 |
| `runtime_secrets_threshold` / `total_shares` | all/main.yml:102-103 | 2 / 5 | долей | хранилище секретов | `runtime_secrets_share_index` 1/2/3 | роль | - |
| `runtime_secrets_peer_timeout_seconds` / `unlock_timeout_seconds` | all/main.yml:107-108 | 7 / 180 | с | открытие пакета при загрузке | - | роль | - |
| `awg_watchdog_runtime_seconds` / `security_kernel_panic_reboot_seconds` | all/main.yml:95, 90 | 120 / 10 | с | сторож ядра, перезагрузка после panic | - | роль | Перезагрузка без seal возвращает прежний пакет: DEPLOY-SUPPORT-03 |
| `awg_auto_reboot_min_interval_days` / `kernel_min_age_hours` | all/main.yml:83, 86 | 6 / 72 | дней / часов | еженедельное окно | `awg_weekly_day` Sun | роль | - |
| `awg_telegram_monitor_interval` | all/main.yml:66 | 60s | с | таймер мониторинга | `finalize-monitoring.yml` | роль | - |
| Закреплённые версии | all/main.yml:22-33; entry.yml:141-148 | Go 1.25.12; amneziawg-go v3.1.20260814; sing-box 1.14.11 (sha256; до третьего прохода 1.14.9) | версии | роли сборки и установки | `--update-components`, `--update-sing-box` | контрольные суммы | - |
| `fail2ban_sshd` | all/main.yml:50-56 | maxretry 3; findtime 24h; bantime 5h; множитель 2; предел 10d | - | роль fail2ban | - | роль | - |

### path: Переключатель путей ENTRY-EXIT, сторож RU-прокси, обратная проверка


Сокращения: `d/eep` - `roles/entry_exit_path/defaults/main.yml`; `py` -
`roles/entry_exit_path/files/kalimera-exit-path.py`; `cfg.j2` -
`roles/entry_exit_path/templates/config.json.j2`; `t/eep` -
`roles/entry_exit_path/tasks/main.yml`; `d/erp` -
`roles/exit_reverse_probe/defaults/main.yml`; `rp.py` -
`roles/exit_reverse_probe/files/kalimera-reverse-probe.py`; `ex/entry` -
`inventory/example/group_vars/entry.yml`; `watch.sh` -
`roles/entry_watchdog/templates/awg-ru-proxy-watch.sh.j2`.

#### Переключатель путей (ENTRY)

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_exit_path_interval` | d/eep:22; timer.j2:6 | 10s | с | `OnUnitActiveSec` таймера | пороги `py:3508`, `3897`, `1276`, `6642` | t/eep:6, только вид `Ns` | в программу не передаётся; пороги зашиты под 10 с (PATH-12) |
| `OnBootSec` таймера | kalimera-exit-path.timer.j2:5 | 45s | с | первая проверка после загрузки | файл `boot` | нет | до первой проверки маршрут - по файлу `boot` (PATH-07) |
| `TimeoutStartSec` службы | kalimera-exit-path.service.j2:22 | 60 | с | обрыв проверки | `notify` 45 с (`py:5842`), `systemctl` 60 с (`py:1422-1424`), curl Telegram 30 с | нет | сумма внутренних сроков больше внешнего (PATH-01) |
| `entry_exit_path_probe_targets` | d/eep:25-28 | 1.1.1.1, 8.8.8.8, 9.9.9.9 : 443 | адрес:порт | `probe_path` `py:1124-1135` | кворум | t/eep:7, только число | не проверяется, что это адреса IPv4: имя разрешалось бы без срока |
| `entry_exit_path_probe_quorum` | d/eep:29 | 2 | адресов | `record_probe` `py:1183` | цели | t/eep:8-9; `py:479` | - |
| `entry_exit_path_probe_timeout_seconds` | d/eep:30 | 3 | с | `probe_target`, `tcp_answer`, сердцебиение | интервал 10 с | t/eep:10-11 (1-10) | при двух путях проверки идут по очереди: 2 × срок |
| `entry_exit_path_fail_threshold` | d/eep:32 | 3 | проверок | `decide` `py:5611`, `5634`; `decide_fastest` `py:3988` | интервал | t/eep:12; `py:481` | считается в проверках, не в секундах (PATH-05) |
| `entry_exit_path_fail_threshold_with_warp` | d/eep:42; cfg.j2:205 | 4 | проверок | то же при `exit_warp_enabled` | сторож WARP на EXIT (14-24 с) | нет | берётся наибольшее из двух |
| `entry_exit_path_failback_seconds` | d/eep:45 | 900 | с | `py:5658`, `5621`, `5570` | - | t/eep:13 (>= 0) | не растёт при повторных отказах (PATH-15); настенные часы (PATH-14) |
| `entry_exit_path_drill_seconds` | d/eep:47 | 300 | с | `command_drill` `py:7132` | `--minutes` до 240 | t/eep:14 (>= 60) | - |
| `entry_exit_path_slow_probe_seconds` | d/eep:51 | 0.9 | с | `py:1195` | повтор SYN через 1 с | нет | - |
| `entry_exit_path_loss_warn_percent` | d/eep:54 | 2 | % за час | `path_is_lossy` `py:1171` | `QUALITY_MIN_PROBES` | нет | только отчёт |
| `entry_exit_path_loss_switch_enabled` | d/eep:59 | false | - | cfg.j2:37-42 | - | - | в обычном режиме по умолчанию путь с потерями не оставляется |
| `..._loss_switch_percent` / `_minutes` | d/eep:63-64 | 5 / 10 | % / мин | `loss_move_reason` `py:1291` | `loss_clean_percent` | t/eep:15-21; `py:351-361` | нужна запись за каждую минуту окна (`py:1276`) |
| `..._loss_clean_percent` / `_loss_return_minutes` | d/eep:68-69 | 1 / 30 | % / мин | `path_is_clean`, `primary_may_return`; в режиме самого быстрого пути - `candidate_verdict` `py:3802` | - | то же | действует и без `loss_switch_enabled` (значение по умолчанию в программе) |
| `QUALITY_MINUTES`, `QUALITY_MIN_PROBES` | py:294-295 | 60 / 60 | мин / подключений | счёт потерь | интервал, число целей | зашито | 60 подключений = 20 проверок |
| `entry_exit_path_fastest` | d/eep:78 | false | - | cfg.j2:48-65; файл `prefer` | `prefer auto` | - | выбор хранится файлом, настройка - значение по умолчанию |
| `fastest_early_loss_percent` / `loss_minutes` | d/eep:82-83 | 2.5 / 10 | % / мин | `degradation_signs` `py:3572` | - | `py:573-587` | неверное значение молча заменяет весь набор значениями по умолчанию (строка в `status`) |
| `fastest_early_latency_percent` / `_ms` / `latency_minutes` | d/eep:84-86 | 30 / 20 / 5 | % / мс / мин | `latency_raised` `py:3537` | «обычная» = лучший час суток `py:3513` | то же | - |
| `fastest_confirm_seconds` / `measure_seconds` / `check_seconds` | d/eep:89-91 | 180 / 600 / 120 | с | `review_candidate` `py:3900` | `least_samples` `py:3895` | 30 <= confirm <= measure <= 3600; check 30-900 | - |
| `fastest_better_percent` / `_ms` | d/eep:93-94 | 20 / 20 | % / мс | `latency_better` `py:3546` | - | то же | - |
| `fastest_calm_seconds` / `embargo_seconds` / `retry_seconds` / `review_seconds` | d/eep:100-103 | 600 / 1800 / 1800 / 1800 | с | `faster_allowed`, `arm_rechoice`, `drop_candidate`, `plan_candidate` | `RECHOICE_MIN_SECONDS` 600 | >= 0 / >= 60 | - |
| `fastest_probation_minutes` | d/eep:108 | 10 | мин | `probation_minutes` `py:4923` | `PROBATION_MAX_MINUTES` 40, embargo 30 мин | 0-15 | срок 40 мин длиннее embargo 30 мин: повторный выбор после третьего ухода путь заведомо не возьмёт, только следующий плановый |
| `fastest_speed` и `fastest_speed_*` | d/eep:122-130 | true; 100 МБ; 4 соед.; 2 с; 30 мин; 1.25; 15 Мбит/с; 0; 60 мин | - | `plan_speed`, `initial_step`, `speed_better` | `SPEED_*` `py:3360-3418` | `py:596-624` | объём замеров описан в `docs/standby-exit.md:815-824`; без холодного резерва сравнение раз в 30 мин добавляет 4 замера |
| `fastest_choice_latency` | d/eep:139; cfg.j2:82 | true | - | `latency_step`, `latency_verdict` (в выборе пути, после правила скорости) | `fastest_better_percent` / `_ms`, `loss_clean_percent`, `fastest_speed_better_*` | в роли нет; программа: не логическое значение выключает правило и даёт строку в `status` | добавлено 2026-12-25; шаблон приводит значение фильтром `bool`, поэтому опечатка в слове `true` правило молча выключает; без `fastest_speed` выбора нет и правило не действует; `false` = программа до изменения |
| `LATENCY_ROUNDS_NEEDED`, `LATENCY_KEEP_SECONDS`, `LATENCY_HOLD_SECONDS`, `LATENCY_HOLD_MAX_SECONDS` | py:4696-4705 | 2 круга; 24 ч; 24 ч; 7 сут | - | `latency_seat`, `latency_hold`, `seat_loss`, `note_latency_move` | `QUALITY_MINUTES` (судят по полному часу), `held_at` (час с deploy не в счёт), `fastest_better_percent` / `_ms` (возврат трафика идёт прежде всего пути, на котором он стоял до перехода по задержке, с самого этого пути возврата нет; другому - только если действующий заметно быстрее него) | зашито | записи `latency_seat`, `latency_taker`, `latency_from` и `latency_hold` лежат в состоянии под `/run`: перезагрузка ENTRY паузы забывает; пауза связывает только переход по задержке, сравнение рядом и правило скорости работают как раньше; без холодного резерва особый счёт кончается на возврате трафика |
| `INITIAL_*`, `DEPLOY_SETTLE_SECONDS` | py:3420-3460 | 60 / 600 / 300 с; 4 круга; 120 с | - | выбор пути | - | зашито | - |
| `entry_exit_path_diagnosis_after/confirm/interval_seconds` | d/eep:142-144 | 120 / 180 / 300 | с | `diagnose_paths` `py:2162-2172` | `liveness_port` | t/eep:44-46 (>= 60) | диагноз через 5 мин, как в документации |
| `security_liveness_port` | roles/security/defaults/main.yml:118 | 4434 | порт TCP | `check_address`, сердцебиение | SSH, порт TLS | t/eep:47-52 | - |
| `liveness_check_seconds` / `liveness_valid_seconds` | py:431-433 | 3600 / 10800 | с | проверки впрок | `cold_check_seconds` (`py:456-458`) | в шаблоне нет | только в программе |
| `entry_exit_path_source_port_range` | d/eep:156 | [21000, 32000] | порты UDP | `renew_source_port` `py:1965` | `transit_tls_local_ports` 20443-20445 | t/eep:36-41; `py:409-420` | - |
| `..._source_port_after_seconds` / `_retry_seconds` | d/eep:157-158 | 30 / 480 | с | `manage_source_ports` `py:1995` | 420 с памяти ТСПУ | t/eep:42-43 | - |
| `entry_exit_path_cold_standby` | d/eep:167 | true | - | cfg.j2:147-156 | проверка адреса, kernel-движок | - | - |
| `..._cold_heartbeat_seconds` | d/eep:170 | [180, 540] | с | `beat_paths` `py:3091` | - | t/eep:68-73; `py:544` | 3-9 мин, как в документации |
| `..._cold_check_seconds` | d/eep:176 | [7200, 21600] | с | `next_check_delay` `py:2933` | awg-health на EXIT | t/eep:74-79 | 2-6 ч |
| `COLD_*` | py:2776-2790 | окно 60 с; 2 молчания; повтор 30-90 с; вне очереди 30-120 с не чаще 600 с; первая 120-300 с; далее 900-1800 с с удвоением; ожидание команды 45 с, шаг 5 с | - | холодный резерв | - | зашито | событие сердцебиения теряется (PATH-04); шаг 5 с ускоряет счёт неудач (PATH-05) |
| `transport_fail_seconds` | py:393 | 60 | с | `choose_transport` `py:1377` | `transport_guard_idle_seconds` 75 (roles/transit_tls/defaults/main.yml:50) | в шаблоне нет | не следует за переменной сторожа (PATH-12); с третьего прохода при молчащем адресе сервера действует срок `transport_unreachable_seconds` 300 (PATH-03, частично) |
| `transport_trial_seconds` | py:394 | 150 | с | `py:1382`, `cold_window` `py:2798`, `trial_until` `py:1617` | сторож: 75 с + интервал 10 с | в шаблоне нет | то же |
| `transport_retest_seconds` | py:397 | 1800 | с | `retest_at` `py:1629`, `next_check_delay` | - | в шаблоне нет | - |
| `transit_tls_retest_hour_utc` | roles/transit_tls/defaults/main.yml:61; cfg.j2:12,34 | 1 | час UTC | `retest_due` `py:1357-1361` | - | нет (0-23 не проверяется) | проверка у пути с трафиком выглядит отказом (PATH-02) |
| `transit_tls_entry_chain` | cfg.j2:83 | KALIMERA-TRANSIT | цепочка | `sync_transport_firewall` `py:1500` | цепочка обратной проверки | t/eep:100-103 | должна стоять первой в INPUT и OUTPUT |
| `entry_exit_table` | ex/entry:86 | 100 | таблица | `set_route` `py:5728` | маршрут unreachable с метрикой 4294967295 (awg-entry-routing.sh.j2:31,308) | int | переключатель запасной маршрут не трогает |
| `kalimera_deploy_marker_path`, срок отметки | roles/health/defaults/main.yml:27; py:5686 | /run/kalimera-deploy.active; 3 ч | - | `deploy_in_progress` | awg-self-heal, тот же срок | зашито | живость deploy не проверяется (PATH-08) |
| `WORKS_DEFAULT_MINUTES` / `WORKS_MAX_MINUTES` / запас часов | py:307-309 | 60 / 720 / 300 с | мин | `read_works` `py:1055` | cascade-maintenance | `py:7541` | - |
| Сроки уведомлений | py:5842; py:1753-1754 | 45 с; 20 с; повтор 300 с | с | `notify`, `notify_cause` | `SEND_MAX_TIME` 30 с (telegram-monitor.sh.j2:90) | зашито | PATH-01 |
| `entry_exit_persistent_keepalive` | ex/entry:25; cfg.j2:160-171 | 25 | с | `ensure_keepalive` `py:2823` | `quiet_seconds` 90, сторож 75 | нет | при снятии переключателя не возвращается (PATH-13) |
| `entry_exit_path_speed_url` | d/eep:181 | speed.cloudflare.com/__down | URL | `measure_transfer` `py:4767` | 50 МБ на соединение | нет | - |
| `entry_dns_default_via_exit` / `entry_dns_via_exit_both` | inventory/example/group_vars/all/main.yml:119; roles/entry_dns/defaults/main.yml:83 | false / true | - | `sync_dns` `py:5762` | холодный резерв: один резолвер | - | - |

#### Обратная проверка (EXIT и сторона ENTRY)

| Параметр | Где задан | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `exit_reverse_probe_enabled` | d/erp:10 | false | - | обе роли | резервный EXIT | - | - |
| `exit_reverse_probe_port` / `_confirm_port` | d/erp:16-17 | 4436 / 4437 | порты TCP и UDP | rp.py:504-522; `reverse_rules` `py:2333` | SSH, 4434, порт туннеля | обе роли | значения по умолчанию повторены в cfg.j2:104-105 и t/eep:104-117 |
| `exit_reverse_probe_interval` | d/erp:20; timer.j2:6 | 30s | с | таймер на EXIT; `tick_seconds` на ENTRY (cfg.j2:109) | `STALE_SECONDS` 180 (rp.py:267) | вид `Ns` | порог устаревания зашит |
| `exit_reverse_probe_quiet_seconds` | d/erp:23 | 90 | с | `is_silent` rp.py:491 | keepalive 25 с | >= 30 | «слышен» - по счётчику интерфейса (P4/P11) |
| `..._fast_seconds` / `_fast_interval_seconds` / `_slow_interval_seconds` | d/erp:29-31 | 600 / [30, 60] / [180, 540] | с | `next_delay` rp.py:496; `reverse_minimum` `py:2468` | сердцебиение 180-540 | tasks:24-34 | - |
| `..._tcp_timeout_seconds` / `_udp_wait_seconds` | d/erp:34-35 | 4 / 2 | с | rp.py:449-484 | срок службы 60 с | 1-15 | - |
| `..._udp_payload_bytes` | d/erp:38 | [32, 96] | байт | rp.py:517 | - | до 1200 | - |
| `exit_reverse_probe_entry_chain` | d/erp:42 | KALIMERA-REVERSE | цепочка | `py:2403-2465` | KALIMERA-TRANSIT | t/eep:100-103; `py:638` | правила REJECT без `--syn` (P7) |

#### Сторож RU-прокси (ENTRY)

| Параметр | Где задан | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_ru_proxy_watch_interval` | ex/entry:105; awg-ru-proxy-watch.timer.j2:6 | 10s | с | таймер | длительность проверки до 23 с | tasks:6, вид `Ns` | каждая проверка идёт через прокси, и при отключённом прокси тоже (N3) |
| `OnBootSec` | awg-ru-proxy-watch.timer.j2:5 | 30s | с | первая проверка | отметка в `/run` | - | после перезагрузки прокси считается исправным, пока не наберётся порог |
| `entry_ru_proxy_fail_threshold` / `_success_threshold` | ex/entry:106-107 | 6 / 3 | проверок | watch.sh:149, 189 | - | tasks:7-8 (>= 2) | - |
| `entry_ru_proxy_connect_timeout` / `_max_probe_time` | ex/entry:115-116 | 7 / 15 | с | curl watch.sh:73-75; запасным адресам 5 / 8 | срок службы | tasks:9-10 | у службы нет `TimeoutStartSec` (PATH-09) |
| `entry_ru_proxy_probe_url`, `_probe_fallback_urls` | ex/entry:108; roles/entry_watchdog/defaults/main.yml:7-9 | api.ipify.org; yandex, amazonaws | URL | watch.sh:6 | `expected_ip` | tasks:11-12 (https) | - |
| `entry_ru_proxy_disabled_flag` | roles/entry_routing/defaults/main.yml:12 | /run/awg-ru-proxy.disabled | файл | watch.sh:149-201; маршрутизация; awg-dns-policy | ручная отметка в /var/lib | - | снимается до применения (PATH-11) |
| `entry_ru_proxy_watch_state_dir` | roles/entry_watchdog/defaults/main.yml:13 | /run/awg-ru-proxy-watch | каталог | счётчики, блокировка | - | - | счётчики пишутся не атомарно; пустой файл читается как 0 |

### warp: Выход через WARP, роль EXIT, резолвер EXIT


`D` = `roles/exit_warp/defaults/main.yml`, `T` = `roles/exit_warp/tasks/main.yml` (проверка параметров, строки 14-110),
`C` = `roles/exit_warp/templates/config.json.j2`, `W` = `roles/exit_warp/files/kalimera-exit-warp.py`.

#### Сторож WARP: интерфейс, маршрутизация, отметки

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `exit_warp_interface` | D:13 | `kwarp` | имя | W:371, модуль MASQUE `-n`, UFW (роль security) | `exit_awg_interface`, `exit_warp_masque_return_interface` | T:18-19; W:546 | при смене - `down` по прежним настройкам, см. WARP-05 |
| `exit_warp_table` | D:15 | 4100 | номер таблицы | W:1699-1712 | `exit_warp_masque_return_table` (4101) | T:20 (>= 1) | верхней границы нет |
| `exit_warp_rule_priority` | D:21 | 4090 | приоритет `ip rule` | W:649-670: -4 служебные адреса, -3 warp-bypass, -2/-1 отметки, +0/+1 постоянные, +2/+3 режим WARP, +4 проверка возврата | - | T:21, 24, 98; W:580 | с другими ролями на EXIT не пересекается (других `ip rule` на EXIT нет) |
| отметки conntrack | W:319-322 | 0x100000 WARP, 0x200000 напрямую, 0x300000 warp-bypass, маска 0x300000 | fwmark | W:1859-1892, 2046-2073 | - | в коде | другие роли EXIT эти биты не используют |
| `exit_warp_bypass_dscp` | D:28 | 7 | DSCP | W:2057-2073 | `entry_warp_bypass_dscp` на ENTRY | T:22-23; W:585 | равенство с ENTRY не проверяется в этой роли |
| `exit_warp_listen_port` | D:32 | 51871 | UDP-порт | W:1546-1560 | `exit_warp_masque_return_listen_port` (51872), `exit_awg_listen_port` | T:25-27 | - |
| `exit_warp_mtu` | D:34 | 1280 | байт | W:1809-1811, usque `-m` | MTU `awg0` (`awg3_shared_effective_mtu`, иначе `exit_awg_mtu` 1420) | нет | пакеты клиентов без TCP крупнее 1280 при DF зависят от ICMP «нужна фрагментация»; на практике не измерялось (нужен замер QUIC/UDP через WARP с клиента, у которого MTU туннеля больше 1280) |
| `exit_warp_mss` | D:35 | 1240 | байт | W:1674-1679 | `exit_tcp_mss_effective` (MTU `awg0` - 40) | T:42 | действует меньшее из двух; задан отдельным числом, а не `mtu - 40`; при смене прежнее правило остаётся - WARP-06 |
| `exit_warp_keepalive` | D:36 | 25 | с | W:1559 | `handshake_max_age` | нет | - |
| `exit_warp_resolver_user` | D:310 | `unbound` | пользователь | W:1651-1661 (правило `uidrange`) | `entry_dns_default_via_exit` | нет | пусто, если резолвера нет; известный пункт Q8/W9 |
| `service_addresses` | C:18-41 | из inventory | IPv4 | W:2033-2043 | адреса ENTRY, других EXIT, FRONT | W:587 (не больше 64) | - |

#### Сторож WARP: проверки и переходы

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `exit_warp_interval` | D:41 | 10s | systemd | шаблон таймера:6 | `QUALITY_STEP_MAX` 10 (W:332), `CREDIT_STEP_MAX` 15 (W:333), `STALE_SECONDS` 180 (W:352), порог ENTRY | нет | в `config.json` не передаётся; константы за ним не следуют - WARP-07 |
| `OnBootSec` таймера | шаблон таймера:5 | 30 | с | первая проверка после загрузки | `exit_warp_start_seconds` | числом | WARP включается примерно через 100 с после загрузки |
| `TimeoutStartSec` службы | шаблон службы:26 | 90 | с | предел одной проверки | `notice_timeout`, тайм-ауты проверок | числом | - |
| `exit_warp_handshake_max_age_seconds` | D:44 | 180 | с | W:2541 | перевыпуск ключа WireGuard 120 с | нет | считается по настенным часам - WARP-08 |
| `exit_warp_trace_hosts` | D:47-49 | 1.1.1.1, 1.0.0.1 | адреса | W:2329-2343 | `trace_timeout` 6 с (W:403, в шаблон не выведен) | нет | тайм-аут на каждую операцию сокета, не на запрос |
| `exit_warp_trace_interval_seconds` | D:52 | 60 | с | W:2451-2471 | - | нет | в программе по умолчанию 0 (W:406) |
| `exit_warp_probe_targets` | D:60-63 | 8.8.8.8, 9.9.9.9, 208.67.222.222 : 443 | адрес:порт | W:2346-2361 | `exit_warp_probe_quorum` | T:43 | те же адреса напрямую решают «сервер без связи» - WARP-10 |
| `exit_warp_probe_quorum` | D:64 | 2 | адресов | W:2401, 2529 | - | T:43-44; W:548 | - |
| `exit_warp_probe_timeout_seconds` | D:65 | 4 | с | W:409 | `probe_slow`, `probe_good` | T:41 (`float > 0`) | шаблон пишет `int` (C:72): 0.5 даёт 0 и отказ сторожа - WARP-07 |
| `exit_warp_probe_good_seconds` / `_slow_seconds` | D:70-71 | 1 / 2 | с | W:412-415, 2379-2402 | `STALL_BELOW` 0.6 (W:2415) | T:46-47; W:550-553 | - |
| `exit_warp_fail_threshold` | D:75 | 2 | проверок | W:3838, 3888, 3942 | `entry_exit_path_fail_threshold_with_warp` = 4 | T:45 | уход за 14-24 с; при долгой отправке Telegram - до 40 с, WARP-01 |
| `exit_warp_quality_half_life_seconds` | D:84 | 20 | с | W:2872 | `QUALITY_STEP_MAX` | T:48 | - |
| `exit_warp_quality_leave` / `_return` | D:85-86 | 55 / 90 | 0-100 | W:3840, 3883 | - | T:49-51; W:556 | от нуля до 90 - семь чистых проверок (70 с) |
| `exit_warp_hold_base_seconds` / `_slope` / `_max_seconds` | D:94-96 | 90 / 0.06 / 600 | с | W:2842-2861 | `penalty_step`, `penalty_half_life` | T:52-55; W:558 | - |
| `exit_warp_penalty_step` / `_half_life_seconds` | D:97-98 | 1000 / 900 | очки / с | W:2819-2832, 2966 | `PENALTY_MAX` 50000 | T:56-57 | - |
| `exit_warp_lull_factor` / `_max_seconds` / `_window_seconds` | D:102-104 | 1.5 / 180 / 1800 | - / с / с | W:2835-2861, 2876-2892 | - | T:58-60 | - |
| `exit_warp_start_seconds` | D:106 | 60 | с | W:2848 | `quality_return` | T:38 | фактически 70 с: оценка растёт с нуля |
| `exit_warp_drain_seconds` | D:117 | 120 | с | W:3930-3953, 3095 | - | T:61 | - |
| `exit_warp_direct_linger_seconds` | D:118 | 0 | с | W:3005, 3851-3855 | - | T:62 | строка документации программы (W:39-41) говорит «15 минут» - WARP-07 |
| `exit_warp_redial_schedule_seconds` | D:124 | 120, 300, 900, 1800 | с | W:3074-3102 | `redial_verify_ticks` 3 (в шаблон не выведен) | T:63-65; W:566 | - |
| `exit_warp_transport_trial_seconds` / `_soon_seconds` | D:131-132 | 300 / 120 | с | W:3242-3280 | `DEPARTURE_WINDOW` 3600 | T:66-67 | - |
| `exit_warp_transport_backoff_seconds` / `_max_` / `_reset_` | D:133-135 | 1200 / 7200 / 7200 | с | W:3283-3329, 3856-3859 | - | T:68-70 | для Zero Trust теряется при перезагрузке - WARP-02 |
| `exit_warp_endpoint_ports` | D:151 | 2408, 500, 1701, 4500 | UDP | W:1373-1376, 3105-3147 | порт из профиля | T:35-37 | - |
| `exit_warp_endpoint_addresses` | D:157-161 | 4 адреса | IPv4 | W:1498-1509 | `exit_warp_zero_trust_endpoint_addresses` (D:292-295) | T:31-32 | полный круг: 5 адресов × 4 порта × 40 с ≈ 13 мин |
| `exit_warp_endpoint_rotate_ticks` | D:164 | 4 | проверок | W:3023-3061 | `ROTATE_SLOWDOWN_LIMIT` 16 | нет | - |
| `exit_warp_masque_retry_wireguard_seconds` | D:223 | 21600 | с | W:3273 | `wireguard_tried` | T:85 | отсчёт не обновляется, если WireGuard отвечал - WARP-09 |
| `exit_warp_masque_return_after_seconds` | D:237 | 1800 | с | W:3600-3606 | `_backoff_max_seconds` 21600 (D:238) | T:88, 91 | - |
| `exit_warp_masque_return_hold_seconds` | D:246 | 900 | с | W:3609-3618 | вдвое после неудачи | T:89 | - |
| `exit_warp_masque_return_probe_interval_seconds` | D:247 | 30 | с | W:3754 | `exit_warp_interval` | T:90 | - |
| `exit_warp_masque_return_quiet_kbps` / `_wait_seconds` | D:253-254 | 1000 / 3600 | кбит/с / с | W:3577-3589, 3771-3773 | `RETURN_QUIET_TICKS` 3 | T:92-93 | - |
| `exit_warp_masque_restart_seconds` | D:220 | 15 | с | модуль MASQUE:20 | `StartLimitIntervalSec=0` | нет | - |
| `exit_warp_masque_port` | D:218 | 443 | UDP | модуль MASQUE:18 | - | T:39-40 | - |
| `exit_warp_notice_direct_seconds` / `_departures` | D:143-144 | 600 / 3 | с / раз | W:3453-3459 | - | T:71-72 | - |
| `exit_warp_episode_calm_seconds` | D:145 | 1800 | с | W:3442 | - | T:73 | - |
| `exit_warp_notice_reminder_seconds` / `_daily_cap` | D:146-147 | 21600 / 6 | с / сообщений | W:3460, 2758-2789 | `ALERT_EXTRA` 3, `NOTICES_KEPT` 4 | T:74-75 | - |
| `notice_timeout` | W:473 | 10 | с | W:2808-2809 | `NOTICE_KEEP_SECONDS` 21600, период таймера | W:577 | в defaults и шаблоне нет; равен периоду таймера - WARP-01 |
| версии | D:174, 199 | wgcf 2.3.1, usque 4.3.0 (до третьего прохода 4.2.1) | - | T:261-277, register.yml:20-28 | контрольные суммы D:179-182, 204-207 | T:77-84 | закреплены sha256 |
| `exit_warp_register_attempts` / `_timeout_seconds` | D:187-188 | 3 / 120 | раз / с | register*.yml | пауза 10 с | нет | - |

#### EXIT: туннель и резолвер

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `exit_awg_mtu` | `roles/exit/defaults/main.yml:17` | 1420 | байт | `awg0.conf.j2:4` | `awg3_shared_effective_mtu` | нет | перекрывается расчётом (известный пункт N10) |
| `exit_tcp_mss_effective` | `roles/exit/defaults/main.yml:24-27` | MTU - 40 | байт | `awg0.conf.j2:6-7` | `exit_warp_mss` | нет | прежние правила остаются при изменении - WARP-06 |
| `exit_wan_interface` | `roles/exit/defaults/main.yml:15` | `eth0` (inventory: `auto`) | имя | `awg0.conf.j2:6-7`, UFW | - | preflight | - |
| `exit_awg_listen_port` | `roles/exit/defaults/main.yml:16` | 443 | UDP | `awg0.conf.j2:5` | `exit_warp_listen_port` | T:27 | - |
| `exit_dns_port` | `roles/exit_dns/defaults/main.yml:2` | 53 | порт | `90-awg-recursive.conf.j2:8` | UFW (роль security) | нет | - |
| `access-control` | `90-awg-recursive.conf.j2:9-10` | подсеть туннеля allow, остальное refuse | - | Unbound | `exit_awg_address` | `exit_dns/tasks/main.yml:3-9` | - |
| `StartLimitIntervalSec` / `StartLimitBurst` / `RestartSec` Unbound | `90-awg-recursive.service.conf.j2:18-19, 32-33` | 60 / 5 / 3 | с / раз / с | `unbound.service` | самовосстановление (роль health) | числом | после пяти неудач служба остаётся failed - WARP-12 |
| размеры кэша, потоки Unbound | не заданы | значения пакета (1 поток, кэши по 4 МБ) | - | Unbound | кэш резолвера ENTRY | - | не настраиваются; измерений нагрузки нет |

### net: Плоскость данных: AmneziaWG, транзит, запасной транспорт, маршрутизация и DNS ENTRY


Пути - от корня дерева `.claude/worktrees/audit-20261222`. «inv» = `inventory/example/group_vars`.
«Проверка диапазона»: assert роли или проверка в программе; «нет» - значение принимается как есть.

#### Сводка пути MTU и MSS

| Участок | MTU интерфейса | Чем ограничен MSS | Замечание |
|---|---|---|---|
| клиент AmneziaWG → ENTRY (awg0, awg-mobile) | min(MTU канала, 1380); old: min(MTU канала, 1280) | на ENTRY `TCPMSS --clamp-mss-to-pmtu` в обе стороны (`awg-entry-routing.sh.j2:440-444`) → MTU клиента − 40 | внешний пакет клиента = MTU + 60 + S4 (1448 при 1364 и S4 = 24); путь клиент-ENTRY не измеряется (NET-12) |
| ENTRY → EXIT, прямой UDP (awg1/awg4/awg5 или awg3) | max(min(PMTU − 80 − 32 − S4, 1420), 1120); при PMTU 1500 и S4 = 24 это 1364 | на EXIT `--set-mss MTU − 40` в обе стороны (`roles/exit/templates/awg0.conf.j2`, `transit-setup.sh.j2:46-47`) | один MTU на все три пути (минимум измеренных); 32 байта - число в коде (N11) |
| ENTRY → EXIT, внутри TLS (запасной транспорт) | тот же MTU интерфейса; пакеты туннеля идут потоком TCP (VLESS xudp) | не нужен: TCP сам делит поток | TCP внутри TCP: при потерях скорость падает сильнее, чем на прямом |
| клиент VLESS → CDN → FRONT → REALITY → backend на ENTRY | TCP завершается на каждом узле | исходящие сокеты sing-box идут в awg1 по метке 0x1, MSS = MTU awg1 − 40 от ядра | UDP клиента (QUIC) больше MTU awg1 − 28 ядро фрагментирует локально |
| ENTRY → RU-прокси (TUN sb-ru) | `entry_ru_tun_mtu` 1380 | clamp-to-pmtu на ENTRY; TCP завершается в sing-box | при MTU клиента 1364 запас есть |
| EXIT → WARP | MTU интерфейса WARP (роль exit_warp) | `--set-mss` роли exit_warp (`kalimera-exit-warp.py:1674`) | вне области; числа сверены только на наличие правила |

#### MTU и MSS

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `awg3_mtu_auto` | roles/awg3_transit/defaults/main.yml:35 | true | да/нет | roles/awg3_transit/tasks/main.yml:240-245 | awg3_transit_mtu | нет | действует только на userspace-движок; шаблоны kernel-режима (awg1.conf.j2:5) его не читают (N10) |
| `awg3_transit_mtu` | roles/awg3_transit/defaults/main.yml:40 | 1280 | байт | tasks/main.yml:243-244 (запасное значение userspace) | awg3_shared_effective_mtu | нет | в kernel-режиме запасное значение другое: `entry_awg1_mtu` 1420 |
| `awg3_mtu_ceiling` | awg3_transit/defaults:38; inv/all/main.yml:42 | 1420 | байт | playbooks/site.yml:378 | awg3_mtu_overhead | нет | задан дважды одним значением |
| `awg3_mtu_minimum` | awg3_transit/defaults:37 | 1120 | байт | playbooks/site.yml:379 | - | нет | нижняя граница применяется, даже если путь её не пропускает |
| `awg3_mtu_overhead` | awg3_transit/defaults:39 | 80 | байт | playbooks/site.yml:376 | литерал 32 там же, S4 | нет | вместе с 32 даёт резерв 52 байта сверх 60 (N11) |
| `awg3_mtu_fallback_outer_pmtu` | awg3_transit/defaults:36 | 1420 | байт | блок измерения site.yml | - | нет | если первый ping 1000 байт не прошёл, скрипт берёт 1280 (site.yml:346-349), а не это значение |
| `awg3_shared_effective_mtu` | вычисляется: playbooks/site.yml:444-447, 494-504; playbooks/tasks/saved-mtu.yml:21 | - | байт | entry/templates/awg1.conf.j2:5, awg-standby.conf.j2:5, awg-third.conf.j2:5; exit awg0.conf.j2:4; transit-setup.sh.j2:35; exit_tcp_mss_effective | /var/lib/awg-iac/mtu.yml | границы 1120-1420 | не поднимается выше прежнего без явной команды (site.yml:461-517) |
| `entry_awg1_mtu` | inv/entry.yml:18 | 1420 | байт | awg1/standby/third.conf.j2:5 (только если нет вычисленного) | awg3_shared_effective_mtu | нет | значение inventory перекрывается расчётом (N10) |
| `entry_awg0_mtu` | inv/entry.yml:17; перезапись site.yml:532 | 1420 → min(канал, 1380) | байт | entry/templates/awg0.conf.j2:5 | entry_awg_client_mtu | нет | inventory 1420 противоречит пределу 1380 (N10) |
| `entry_awg_client_mtu` | roles/entry/defaults/main.yml:26; site.yml:533 | 1380 | байт | entry/tasks/initial_clients.yml:99-104; выдача профилей (роль operations) | entry_awg0_mtu | нет | число 1380 повторено литералом в site.yml:532-535, 547-548, 563-565 и saved-mtu.yml:31-34 |
| `entry_legacy_client_mtu` | roles/entry/defaults/main.yml:53; site.yml:534 | 1280 | байт | entry/templates/awg-old.conf.j2:5 | - | нет | - |
| `entry_mobile_client_mtu` | roles/entry/defaults/main.yml:64; inv/entry.yml:44; site.yml:535 | 1380 | байт | awg3_mobile/templates/mobile.conf.j2:5 | - | нет | задан в трёх местах |
| `entry_ru_tun_mtu` | inv/entry.yml:158 | 1380 | байт | роль sing_box (TUN RU-прокси) | MTU клиента | нет | с MTU клиента не связан расчётом |
| `exit_tcp_mss_effective` | roles/exit/defaults/main.yml:24-27 | MTU канала − 40 | байт | awg3_transit/templates/transit-setup.sh.j2:46-47,54-55; exit awg0.conf.j2 | awg3_shared_effective_mtu | нет | правило снимается по числу: после смены MTU прежнее правило остаётся до перезагрузки EXIT (NET-16) |
| MSS на ENTRY | awg-entry-routing.sh.j2:440-444 | clamp-to-pmtu | - | mangle FORWARD, клиентские интерфейсы | MTU awg0/awg1 | - | числа нет, следует за MTU интерфейсов |
| измерение PMTU | playbooks/site.yml:339-365 | 3 + 5 пакетов, от 1000 до MTU WAN − 28 | байт | расчёт MTU канала | icmp_echo_ignore_all | - | на время измерения ICMP echo открыт только для второго сервера |

#### Порты и адреса

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_awg0_listen_port` | roles/entry/defaults/main.yml:27; inv/entry.yml:16 | 443 | UDP | awg0.conf.j2:4 | UFW (роль security) | нет | - |
| `awg3_transit_listen_port` | roles/awg3_transit/defaults/main.yml:4; inv/entry.yml:30 | 443 в роли, 39745 в inventory | UDP | awg1.conf.j2:4; transit.conf.j2:3; transit-restart.sh.j2:6 | security_interserver_listen_port (inv/entry.yml:22, то же число вторым именем) | 1-65535 (awg3_transit/tasks:36-37, только userspace) | значение роли и inventory расходятся; два имени одного порта |
| `awg3_peer_endpoint_port` | awg3_transit/defaults:5; inv/entry.yml:31 | = listen_port; 443 в inventory | UDP | transit.conf.j2:34 | порт EXIT | 1-65535; взаимная сверка preflight/tasks/main.yml:79-84 (только userspace) | для kernel-режима порт EXIT берётся из `entry_exit_endpoint` без сверки |
| `entry_exit_endpoint` | inv/entry.yml:19 | 192.0.2.20:443 | адрес:порт | awg1.conf.j2:42 | - | не пусто (entry/tasks:66) | - |
| `entry_standby_exit_listen_port`, `entry_third_exit_listen_port` | записывает установщик | - | UDP | awg-standby.conf.j2:4, awg-third.conf.j2:4 | awg3_transit_listen_port | 1-65535 и не равны друг другу и основному (entry/tasks:83-85,113-115) | - |
| `entry_legacy_client_listen_port` | roles/entry/defaults/main.yml:52 | 39744 | UDP | awg-old.conf.j2:4 | - | нет | - |
| `entry_mobile_client_listen_port` | roles/entry/defaults/main.yml:60; inv/entry.yml:41 | 8443 | UDP | mobile.conf.j2:4; awg-mobile-firewall.sh.j2:5 | правило в `ufw-before-input` | 1-65535 (awg3_mobile/tasks:34-35) | правило стирает `ufw reload`; возвращает самовосстановление |
| `entry_mobile_legacy_public_port` / `_internal_port` | roles/entry/defaults/main.yml:62-63 | 53 / 39746 | UDP | awg-mobile-firewall.sh.j2:6-7 (только удаление старых правил) | - | нет | остаток прежней схемы |
| `entry_dns_default_port` | inv/entry.yml:118 | 5353 | UDP/TCP 127.0.0.1 | 90-awg-dot.conf.j2:3; 50-awg-base.conf.j2:15; 60-kalimerawg-resolved.conf.j2:3; front-backend.json.j2:297; kalimera-dns-warm.sh.j2:10 | - | должен быть ровно 5353 (entry_dns/tasks:69) | переменная, которую нельзя изменить |
| `entry_dns_ru_port` | inv/entry.yml:119 | 5354 | UDP 127.0.0.1 | DoH российских имён через RU-прокси (роль sing_box) | - | ровно 5354 (entry_dns/tasks:70) | то же |
| `reality_fallback_port` | роль reality/установщик | - | TCP | front-backend.json.j2:10 (`listen ::`) | UFW | 1-65535 (front_backend/tasks:11-12) | слушает на всех адресах, ограничение - только UFW |
| `transit_tls_port` | roles/transit_tls/defaults/main.yml:8 | 443 | TCP на EXIT | client.json.j2:21; server.json.j2:13; guard-config.json.j2:17 | цепочка KALIMERA-TRANSPORT | 1-65535 (tasks:13-14) | - |
| `transit_tls_local_ports` | roles/transit_tls/defaults/main.yml:29-32 | 20443 / 20444 / 20445 | UDP 127.0.0.1 на ENTRY | client.json.j2:12 | Endpoint туннеля ставит переключатель путей | не равны друг другу (tasks:37-43) | third имеет запасное 20445 литералом (tasks:318) |
| подсети клиентов | inv/entry.yml:12-14; roles/entry/defaults/main.yml:49-51,57-59 | 10.66.0.0/24, 10.67.0.0/24 (old), 10.68.0.0/24 (mobile) | IPv4 | awg-entry-routing.sh.j2:4-6; 50-awg-base.conf.j2 | - | нет | - |
| адреса туннеля | inv/all/main.yml:13; inv/entry.yml:32 | ENTRY 10.77.0.2/32, EXIT 10.77.0.1 | IPv4 | awg1.conf.j2:3,8; 90-awg-dot.conf.j2:74 | маршрут /32 в PostUp | ipv4 (entry_dns/tasks:91) | без интерфейса адрес EXIT маршрутизируется в WAN (NET-01) |

#### Метки, таблицы, приоритеты, наборы

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_exit_mark` | inv/entry.yml:85 | 0x1 | fwmark | awg-entry-routing.sh.j2:17,32,328,367; front-backend.json.j2:37 | entry_exit_table | ровно '0x1' (entry_routing/tasks:6) | метка ставится на каждый пакет, без CONNMARK (N8) |
| `entry_ru_mark` | inv/entry.yml:89 | 0x2 | fwmark | awg-entry-routing.sh.j2:20,342,358-360; front-backend.json.j2:55,66 | entry_ru_table | ровно '0x2' (tasks:7) | - |
| `entry_exit_table` / `entry_ru_table` | inv/entry.yml:86,90 | 100 / 200 | таблица маршрутов | awg-entry-routing.sh.j2:18,21,308-309,317 | переключатель путей пишет в ту же таблицу без общей блокировки | ровно 100 и 200 (tasks:8-9) | - |
| `entry_exit_rule_priority` / `entry_ru_rule_priority` | inv/entry.yml:87,91 | 10000 / 9999 | приоритет ip rule | awg-entry-routing.sh.j2:19,22,310,318 | - | только «не равны» (tasks:10) | нет проверки, что оба меньше 32766 |
| запасной маршрут | awg-entry-routing.sh.j2:31,308 | metric 4294967295 | - | таблица 100 | EXIT_GUARD (строки 32-33, 304-307) | - | в основной таблице такого маршрута для адресов EXIT нет (NET-01) |
| `entry_warp_bypass_dscp` | roles/entry_routing/defaults/main.yml:26 | 7 | DSCP | awg-entry-routing.sh.j2:69,376-395 | exit_warp_bypass_dscp на EXIT | нет (допустимо 0-63) | равенство с EXIT ничем не проверяется |
| наборы `force_exit`, `force_ru`, `force_entry_bank`, `force_proxy`, `warp_bypass` | awg-entry-routing.sh.j2:245-257 | timeout 86400, maxelem 262144 | с / записей | наполняет dnsmasq, читает цепочка | cache-max-ttl 3600 | - | числа в коде; после перезагрузки пусты |
| наборы `ru`, `force_proxy_net` | awg-entry-routing.sh.j2:248-254,262-301; awg-ru-zone-update.sh.j2:39-50 | maxelem 65536 | записей | цепочка AWG_RU_PROXY | entry_ru_zone_min_networks | регулярное выражение мягче, чем ipset (NET-03) | - |
| `entry_required_ipsets`, `entry_ipsets` | roles/entry/defaults/main.yml:5-10; inv/entry.yml:93-98 | 5 имён | - | проверки вне области | скрипт создаёт 10 наборов | - | список в двух местах и неполон относительно скрипта |
| `entry_ru_proxy_scope` | roles/entry_routing/defaults/main.yml:21 | all | all/selected | awg-entry-routing.sh.j2:56; front-backend.json.j2:50 | entry_ru_proxy_enabled | assert (tasks:13) | - |
| `entry_ru_zone_min_networks` | roles/entry_routing/defaults/main.yml:11; inv/entry.yml:184 | 1000 | сетей | awg-ru-zone-update.sh.j2:7,34; tasks/main.yml:160-173 | - | только нижняя граница | верхней границы и проверки префиксов нет (NET-05) |

#### Таймеры туннелей

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_exit_persistent_keepalive` | inv/entry.yml:25 | 25 | с | awg1.conf.j2:43 | transport_guard_idle_seconds 75; conntrack UDP 30 с (ядро) | нет | при холодном резерве переключатель ставит 0 |
| `entry_standby_exit_persistent_keepalive`, `entry_third_exit_persistent_keepalive` | roles/entry/defaults/main.yml:37,45 | 25 | с | awg-standby.conf.j2:41; awg-third.conf.j2:41 | то же | нет | - |
| `awg3_persistent_keepalive` | roles/awg3_transit/defaults/main.yml:67 | 20-25 | с | transit.conf.j2:35 (только userspace) | - | нет | в kernel-режиме число 25 из другой переменной |
| `awg3_rekey_after_time` | awg3_transit/defaults:62 | 100-120 | с | awg1/standby/third.conf.j2; transit.conf.j2:22 | reject_after_time | нет | каждая сторона выбирает своё значение из диапазона |
| `awg3_rekey_timeout` | defaults:63 | 5-8 | с | те же | max_handshake_attempts | нет | 18-24 попытки × 5-8 с = 90-192 с до отказа от рукопожатия |
| `awg3_reject_after_time` | defaults:64 | 180-240 | с | те же | порог свежести в awg-health | нет | - |
| `awg3_keepalive_timeout` | defaults:65 | 10-15 | с | те же | - | нет | - |
| `awg3_max_handshake_attempts` | defaults:66 | 18-24 | раз | те же | - | нет | - |
| `awg3_content_padding_addition`, `awg3_random_trailers`, `awg3_disable_cookies` | defaults:50,68-69 | 0 / false / false | - | те же | H1-H4 одиночные значения | нет | включаются только командой установщика |
| `awg3_mobile_rekey_after_time` … `_max_handshake_attempts` | roles/awg3_mobile/defaults/main.yml:41-45 | те же значения | с / раз | mobile.conf.j2:31-35 | - | нет | копия значений канала под другими именами |
| `awg3_mobile_persistent_keepalive` | awg3_mobile/defaults:46 | 20-25 | с | в шаблонах роли не используется | клиентские профили (вне области) | нет | на сервере PersistentKeepalive не задаётся |
| S1-S4 | inv/entry.yml:51-54,71-74; roles/entry/defaults/main.yml:71-74,88-91 | 48/56/32/24; mobile 32/48/24/16; old 48/56/0/0 | байт | шаблоны интерфейсов; S4 входит в расчёт MTU (site.yml:377) | MTU | ≥ 12 только для userspace-канала и mobile (awg3_transit/tasks:41-44; awg3_mobile/tasks:36-39) | для kernel-канала awg1 проверки нет; набор mobile задан дважды (роль и inventory) |

#### Запасной транспорт и сторож транспорта (EXIT)

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `transport_guard_interval` | roles/transit_tls/defaults/main.yml:47 | 10s | с | kalimera-transport-guard.timer.j2:6 | knock_packets | нет | на проверку около 9 запусков внешних программ |
| `transport_guard_idle_seconds` | defaults:50 | 75 | с | guard-config.json.j2:21; kalimera-transport-guard.py:65,259 | keepalive 25; холодный резерв (keepalive 0) | ≥ 1 (py:77) | при холодном резерве условие выполнено всегда (NET-07) |
| `transport_guard_knock_packets` | defaults:51 | 2 | пакетов за проверку | py:68,289 | Jc (мусорные пакеты тоже считаются) | ≥ 1 | - |
| `transport_guard_knock_fresh_seconds` | defaults:52 | 30 | с | py:69,265 | interval | нет | - |
| `transport_guard_boot_grace_seconds` | defaults:56 | 300 | с | py:74,257 | ENTRY даёт транспорту 150 с | нет | по системным часам (NET-06) |
| таймер сторожа | kalimera-transport-guard.timer.j2:5-7 | OnBootSec 20s, AccuracySec 1s | с | - | - | - | - |
| `transit_tls_retest_hour_utc` | defaults:61 | 1 | час UTC | переключатель путей | - | 0-23 или пусто (tasks:44) | - |
| `transit_tls_fingerprint` | defaults:18 | firefox | - | client.json.j2:30 | версия sing-box | нет | - |
| TLS запасного транспорта | client.json.j2:24-31; server.json.j2:15-22 | TLS 1.3, ALPN h2 и http/1.1, свой сертификат EXIT | - | - | vault_transit_tls | имя сервера по шаблону (tasks:15) | проверка сертификата есть: доверие только закреплённому |
| `LimitNOFILE` | kalimera-transit-tls*.service.j2:28; front-backend.service.j2:14 | 65535 | дескрипторов | sing-box | - | - | у awg3-transit не задан (предел systemd по умолчанию) |
| перезапуск служб | awg3-transit.service.j2:13-15; front-backend.service.j2:12-13; kalimera-transit-tls*.service.j2:26-27; dnsmasq-dependencies.conf.j2:9-10 | on-failure 5 с (stop 15 с); always 2 с; on-failure 2 с; on-failure 5 с | с | systemd | - | - | on-failure не поднимает службу после выхода с кодом 0 (NET-11) |

#### Маршрутизация ENTRY: ожидания и блокировки

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| ожидание блокировки | awg-entry-routing.sh.j2:122-126 | 30 | с | /run/awg-entry-routing.lock | awg-ru-zone-update блокировку не берёт (NET-09) | - | режим UDP прокси читается до блокировки (строки 115-120) |
| ожидание xtables | все скрипты | `-w 10` | с | iptables | - | - | - |
| ожидание интерфейса прокси | awg-entry-routing.sh.j2:106-113 | 50 × 0,1 | с | proxy_ready | - | - | выполняется под блокировкой |
| `entry_ru_zone_update_calendar` | inv/entry.yml:185; awg-ru-zone-update.timer.j2:5-7 | 03:17, разброс 20 мин, Persistent | время | таймер | ночное обслуживание 05:20 | нет | - |
| загрузка списка | awg-ru-zone-update.sh.j2:14-18 | connect 10, всего 60, 2 повтора через 2 с | с | curl | два источника (inv/entry.yml:182-183) | https в начале URL (entry_routing/tasks:11-12) | перенаправления не ограничены HTTPS (NET-05) |
| `entry_ru_direct_tcp_ports_file` | roles/entry_routing/defaults/main.yml:14 | /etc/awg/ru-direct-ports | файл портов | awg-entry-routing.sh.j2:34-45,273-280 | набор ru_direct_tcp_ports | 1-65535 и не 25, иначе выход с ошибкой | ошибка в файле срывает и apply, и remove (NET-03) |
| `entry_ru_proxy_watch_interval` и пороги | inv/entry.yml:105-116 | 10s; отказ после 6, возврат после 3; connect 7 с; проба 15 с | с / раз | сторож прокси (вне области) | awg-entry-routing reload при смене состояния | - | N3 |

#### DNS

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_dns_cache_min_ttl` | roles/entry_dns/defaults/main.yml:12 | 300 | с | 90-awg-dot.conf.j2:13 | prefetch, прогрев | нет | - |
| `entry_dns_cache_max_ttl` | defaults:163 | 3600 | с | 90-awg-dot.conf.j2:19 | timeout наборов 86400 | нет | с serve-expired ответ может жить до 2 часов после получения |
| `entry_dns_serve_expired_ttl` | defaults:98 | 3600 | с | 90-awg-dot.conf.j2:44-52 (client-timeout 0) | cache-max-ttl | 0 выключает | - |
| `entry_dns_infra_host_ttl` / `entry_dns_via_exit_infra_host_ttl` | defaults:71,74 | 3600 / 60 | с | 90-awg-dot.conf.j2:27,31 | infra-keep-probing | нет | - |
| `entry_dns_infra_keep_probing` | defaults:87 | true | да/нет | 90-awg-dot.conf.j2:38 | - | - | - |
| `entry_dns_msg_cache_size` / `entry_dns_rrset_cache_size` | defaults:89-90 | 32m / 64m | байт | 90-awg-dot.conf.j2:40-41 | - | нет | кэш теряется при каждом перезапуске Unbound (NET-14) |
| `entry_dns_prefetch`, `entry_dns_prefetch_key` | defaults:14,92 | true | да/нет | 90-awg-dot.conf.j2:22,43 | - | - | - |
| не заданы: `num-threads`, `outgoing-num-tcp`, `num-queries-per-thread`, `edns-buffer-size` | 90-awg-dot.conf.j2 | 1 / 10 / 1024 / 1232 (значения Unbound) | - | Unbound | DoT держит соединения TCP | - | 10 исходящих TCP на весь DoT (NET-13) |
| `entry_dns_warm_interval_seconds` | defaults:19 | 60 | с | kalimera-dns-warm.timer.j2:5-7 (OnBootSec 60s, AccuracySec 5s) | список из 38 имён + домен CDN | нет | dig `+time=2 +tries=1`; запросы идут мимо dnsmasq и наборы не наполняют |
| серверы DoT | defaults:102-106; inv/entry.yml:126-130 | 162.254.86.13 (vno01.dnscry.pt), 185.95.218.43 (dns.digitale-gesellschaft.ch) | - | 90-awg-dot.conf.j2:94-97 | /etc/awg/dot-override.json | ipv4 и имя TLS (entry_dns/tasks:30-38) | список задан дважды |
| российский DoT | defaults:130-134 | 77.88.8.8, 77.88.8.1 (common.dot.dns.yandex.net) | - | awg-ru-dns-sync.sh.j2:66,179 | зоны ru, xn--p1ai и списки | assert (tasks:401-429) | - |
| проверка после сборки зон | awg-ru-dns-sync.sh.j2:264-274 | 5 попыток: dig 3 с + пауза 2 с | с | deploy, команды списков | probe `yandex.ru` (defaults:136) | - | недоступность Yandex DoT в момент правки списка = ошибка команды и возврат прежнего файла |
| `entry_dns_default_via_exit` | inv/all/main.yml:119 | false | да/нет | 90-awg-dot.conf.j2:23-92; via_exit_mode.yml | entry_dns_via_exit_both (defaults:83), холодный резерв | - | пересылка открытым DNS по адресу в туннеле (NET-01) |
| dnsmasq | 50-awg-base.conf.j2:11-17 | cache-size 0, strict-order, filter-AAAA, bind-dynamic, no-resolv | - | клиенты AmneziaWG и backend FRONT | `dns-forward-max` не задан (150) | `dnsmasq --test` (tasks:209-215) | NET-13 |
| ожидания deploy | entry_dns/tasks/main.yml:179-192,282-287,345-354; via_exit_switch.yml:7-22 | dig 2 с × 2; порт 15 с; getent 12 × 5 с; 12 × 5 с | с | deploy | - | - | - |
| systemd-resolved | 60-kalimerawg-resolved.conf.j2:3-7 | DNS 127.0.0.1:5353, Cache no, Domains ~. | - | собственные запросы ENTRY | - | - | - |

#### Fail2Ban, пакеты, версии

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `fail2ban_sshd.*` | inv/all/main.yml:50-56 | maxretry 3, findtime 24h, bantime 5h, factor 2, max 10d | - | fail2ban-sshd.local.j2:12-17 | dbpurgeage | `fail2ban-client -t` | рост срока не действует при dbpurgeage 3600 (NET-08) |
| `dbpurgeage`, `dbfile` | fail2ban.local.j2:4-5 | 3600, :memory: | с | fail2ban | bantime | - | число в шаблоне, не переменная |
| `banaction` | fail2ban-sshd.local.j2:9 | ufw | - | блокировка адреса | порты VPN | - | закрывает все порты, не только SSH |
| `awg3_go_version` и суммы | awg3_transit/defaults:15-22; inv/all/main.yml:22-29 | 1.25.12 | - | awg3_transit/tasks:83-123 | - | sha256 | задано дважды |
| `awg3_go_source_version` / `_commit` | awg3_transit/defaults:23-24; inv/all/main.yml:30-31 | v3.1.20260814 / 1b86b2ae… | - | tasks:125-156 | - | сверка HEAD с коммитом | задано дважды |
| `awg3_tools_source_version` / `_commit` | awg3_transit/defaults:25-26; inv/all/main.yml:32-33 | v3.1.20260812 / ee0f0a9a… | - | tasks:135-156 | - | то же | задано дважды |
| `entry_sing_box_version`, пакеты | inv/entry.yml:141-148 | 1.14.11 + sha256 | - | transit_tls/tasks:56-118 (через hostvars ENTRY) | transit_tls_fingerprint | URL и sha256 (tasks:61-68) | - |
| ключ PPA | roles/amneziawg/defaults/main.yml:3-7 | отпечаток 75C9…0828 | - | amneziawg/tasks:38-88 | - | полный отпечаток | - |
| `awg_package_version_mode` | amneziawg/defaults:9; inv/all/main.yml:17 | pinned в роли, candidate в inventory | - | amneziawg/tasks:118-164,322-328 | awg_package_versions | assert (tasks:118-124) | значения роли и inventory расходятся |
| загрузка пакетов | amneziawg/defaults:29-37; common/defaults:40-41 | Acquire timeout 15 с, без повторов; apt update: 3 попытки через 20 с | с | package-store.yml; apt-refresh.yml | lock_timeout 600 | - | - |
| поддерживаемая система | roles/preflight/defaults/main.yml:2-3 | Ubuntu ≥ 24.04 и < 25.00 | - | preflight/tasks:9-16 | linux-headers текущего ядра | assert | - |

#### sysctl и conntrack (задаёт роль security, перечислено как часть пути данных)

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `net.ipv4.ip_forward` | roles/security/templates/sysctl.conf.j2:2; roles/security/tasks/main.yml:1568-1575 | 1 | - | ядро | политика UFW routed deny + разрешения | - | задан дважды (шаблон и задача) одним значением |
| `rp_filter` all/default | sysctl.conf.j2:3-4 | 2 | - | ядро | policy routing | - | - |
| `icmp_echo_ignore_all` | sysctl.conf.j2:14; tasks:1577-1584; site.yml:430-436 | 1 | - | ядро | измерение MTU временно ставит 0 | - | задан в трёх местах |
| `tcp_congestion_control`, `tcp_slow_start_after_idle`, `tcp_mtu_probing` | sysctl.conf.j2:21-23 | bbr / 0 / 1 | - | TCP самого сервера (sing-box, TLS-транспорт) | `default_qdisc` не задан | - | NET-15 |
| `nf_conntrack_max` | sysctl.conf.j2:35-37 | 65536 / 131072 / 262144 по памяти | записей | ядро | корзины и сроки не заданы | `security_conntrack_max` без проверки | NET-15 |
| не заданы: `nf_conntrack_buckets`, `nf_conntrack_tcp_timeout_established`, `nf_conntrack_udp_timeout*`, `rmem_max`, `wmem_max`, `netdev_max_backlog` | - | значения ядра (5 суток; 30 и 120 с; 212992 байт; 1000) | - | - | keepalive 25 с меньше 30 с | - | для kernel-модуля буферы сокетов не важны; для userspace-движка и sing-box действуют значения ядра (не измерялось) |

### front: FRONT: Nginx, Xray, vless-user, подписка, запасной CDN, канал через бакет


Сокращения: `d` = `roles/front/defaults/main.yml`, `t` = `roles/front/tasks/main.yml`, `ng` = `roles/front/templates/nginx-front.conf.j2`,
`xc` = `roles/front/templates/xray-config.json.j2`, `cs` = `roles/front/templates/vless-client-settings.json.j2`,
`vu` = `roles/front/templates/vless-user.py.j2`, `kb` = `roles/front/files/kalimera-bucket.py`.

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `front_xray_version` / `front_xray_packages` | d:319-326 | v26.12.22 (до 2026-12-23 v26.10.31), sha256 по архитектуре | версия | t:531-579; от версии зависит имя списка правил freedom в `xray-config.json.j2` (`firewall` с 26.12.22, иначе `finalRules`) | версия Xray в Happ; `xdrive` есть только в свежих версиях | адрес и вид sha256; с 2026-12-23 ещё вид версии `vN.N.N` и адрес архива того же выпуска | Работающая версия не сверяется с закреплённой; прерванный deploy оставляет старый процесс (FRONT-03) |
| `front_xhttp_listen_port` | d:334 | 8080 | порт TCP 127.0.0.1 | xc:8, ng:8 | 8444, 8445, 8446, 8447 | только неравенство с 8444/8445 (t:129, 138-140) | С портами бакета не сверяется (FRONT-15) |
| `front_xhttp_mode` | d:345 | packet-up | режим | xc:22-25, cs:61 | `uplinkHTTPMethod: GET` только в packet-up | t:10 | - |
| `front_xhttp_uplink_data_placement` | d:379 | header | - | cs:67, 90 (клиент); сервер всегда `auto` (xc:30, 41) | размер пакета, предел поля nginx 8k | t:94 (`header`/`cookie`) | `cookie` + 16426 через HTTP/1.1 не помещается в одно поле 8 КБ, assert пропускает (FRONT-15) |
| `front_xhttp_uplink_data_key` | d:387 | X-Client-State | имя заголовка | xc:31, 40; cs:68, 87 | `underscores_in_headers off` nginx | t:95 | Должен совпадать у клиента и сервера; оба берут одну переменную |
| `front_xhttp_uplink_chunk_size` | d:396 | 5476-5600 | символы base64url | cs:69, 91 | предел поля nginx 8k; проверенный через CDN предел 6000 | t:96-98 (64..6000) | - |
| `front_xhttp_uplink_max_each_post_bytes` | d:428 | 16426 | байты | cs:70, 92 (клиент); сервер без предела (1 000 000 Xray) | `serverMaxHeaderBytes`, буферы nginx | t:99-100, 104-106, 111-115 | 16426 → 21902 символа → 4 заголовка |
| `front_xhttp_uplink_min_posts_interval_ms` | d:441 | 8-12 | мс | cs:71, 93 | потолок отдачи ~13 Мбит/с, ~100 запросов/с | t:101-102 (> 0) | - |
| `front_xhttp_server_max_header_bytes` | d:446 | 32768 | байты (+4096 в Go) | xc:32, 42 | пакет аплинка + заголовки CDN и nginx | t:103-106 | - |
| `front_xhttp_server_max_buffered_posts` | d:482 | 200 | пакеты на сессию | xc:33, 43 | xmux `maxConnections 3` | нет | Диапазона нет (FRONT-15) |
| `front_nginx_large_client_header_buffers` | d:454 | `8 8k` | число и размер | ng:159, 368 | число заголовков аплинка + 2 | t:109-115 | Действует и для HTTP/2 только в nginx ≥ 1.19.7 (Ubuntu 24.04 - 1.24) |
| `front_nginx_worker_connections` | d:513 | 8192 | соединений на процесс | t:349-355 (правка nginx.conf) | на сессию нужно ещё соединение с Xray | нет | - |
| `front_nginx_worker_rlimit_nofile` | d:514 | 16384 | дескрипторы | t:357-364 | ≥ 2 × worker_connections | нет | Связь с числом соединений не проверяется (FRONT-15) |
| `front_nginx_keepalive_requests` | d:515 | 10000 | запросов на соединение | ng:13 (upstream), ng:148 (клиент) | `hMaxRequestTimes` клиента 2000-3000 | нет | Сервер выше клиента: срок соединения выбирает клиент |
| upstream `keepalive` | ng:9 | 64 | простаивающих соединений на процесс | ng:7-14 | ~100 запросов/с на клиента | жёстко в шаблоне | - |
| `proxy_read_timeout` / `proxy_send_timeout` | ng:183-184, 396-397 | 1h | время | путь XHTTP, сервер подписки | `connIdle` Xray 300 с | жёстко | Раньше срабатывает предел Xray (FRONT-16) |
| `policy.connIdle` Xray (FRONT и клиент) | не задан: xc:1-4, vu:729-763 | 300 (встроенное Xray) | с | все соединения VLESS | `proxy_read_timeout`, простои sing-box ENTRY | - | Не управляется переменной (FRONT-16) |
| xmux клиента: `maxConnections`, `cMaxReuseTimes`, `hMaxRequestTimes`, `hMaxReusableSecs`, `hKeepAlivePeriod` | cs:104-110 (и xc:51-56, на сервере не действует) | 3; 200-300; 2000-3000; 1800-2400 с; 30 с | - | профиль устройства | `keepalive_requests` 10000, `keepalive_time` nginx 1h (встроенное), `keepalive_timeout` 75 с | жёстко в шаблоне | При полной отдаче соединение меняется каждые 20-90 с (2000-3000 запросов) |
| `xPaddingBytes`, `seqKey`, размещения | cs:97-103, xc:44-50 | 10-50; chunk/query; cookie | - | клиент и сервер | должны совпадать | жёстко в двух шаблонах | Два независимых места: при правке одного сервер отклонит запросы |
| `front_xhttp_disguise_session_*`, `padding_key` | d:560-564 | PHPESSID, hex, 32, mc_token | - | xc:36-46, cs:78-99 | установщик пишет свой набор | t:34-38 | - |
| `front_vless_encryption_appearance` | d:536 | random | вид потока | t:758-773 (обе строки пары) | все выданные профили | t:116 | Смена требует выдать все профили заново |
| `front_reality_flow` | d:498 | xtls-rprx-vision-udp443 | - | xc:71 | flow sing-box на ENTRY | t:11 | - |
| `LimitNOFILE` Xray | `xray.service.j2`:18, `kalimera-bucket.service.j2`:14 | 65535 | дескрипторы | службы | 2 дескриптора на сессию | жёстко | - |
| `RestartSec` Xray / бакет | `xray.service.j2`:13; `kalimera-bucket.service.j2`:13 | 2 с / 5 с | с | `Restart=always` | StartLimit systemd 5 за 10 с | жёстко | При 2 с шестой запуск выходит за окно 10 с с малым запасом; предел не срабатывает |
| `front_tunnel_subscription_listen_port` | d:190 | 8444 | порт TCP 127.0.0.1 | ng:359, xc:96-102, vu:321 | 8080, 8445 | t:127-129 | - |
| `front_tunnel_subscription_gate_port` | d:216 | 8445 | порт TCP 127.0.0.1 | сокет привратника, ng:330 | 8080, 8444 | t:136-140 | - |
| `front_tunnel_subscription_open_grace_seconds` | d:214 | 180 | с | привратник:31, vu:292, awg-health:1594 | - | t:141-142 (0..900) | Документация: «три минуты» - совпадает |
| `front_tunnel_subscription_open_max_hours` | d:215 | 24 | ч | vu:293, 2958 | `--open` по умолчанию 1 ч | t:143-144 (1..168) | - |
| срок запроса привратника | привратник:34-35; `...gate@.service.j2`:15-16; ng:337-338 | 8192 байт; 5 с; RuntimeMaxSec 10; connect 3 с, read 5 с | - | auth_request | `MaxConnections=16` сокета | жёстко | - |
| уборка открытых ссылок | `...sweep.timer.j2`:8-10 | 60 с, точность 5 с | с | `vless-user subscription-refresh` | замок vless-user | жёстко | Служба oneshot без `TimeoutStartSec` (FRONT-02) |
| `profile-update-interval` | d:258-260 | 1 | ч | заголовок подписки ng:311-313, 378-380; vu:375, 2523-2529 | `SEEN_LATE_MARGIN` 900 с (vu:311) | t:163-176 (только вид значения) | - |
| учёт скачиваний: `MAX_MARKS`, `IDLE_SECONDS`, `ReceiveBuffer` | `...seen.py.j2`:45-46; `...seen.socket.j2`:13 | 1000; 60 с; 262144 байт | - | приёмник отметок | `SEEN_PROBE_AGE` 60 с, `SEEN_CONFIRM_SECONDS` 900 с (vu:319-320) | жёстко | Отметки отозванных ссылок убирает `forget_seen` (vu:2389-2399) |
| `AUTO`: проба наблюдателя | vu:2040-2048 | 10 с, 3 пробы, срок 5 с | - | профиль -AUTO | `AUTO_MAX_RESERVES` 5, цены vu:1406-1408 | жёстко | Цена пробы не измерена (FRONT-17) |
| DNS профиля | cs:52-58 | 77.88.8.8, 77.88.8.1, UseIP | - | vu:729-735, 1735-1754 (`tcp+local` только для имён каскадов) | известный пункт V1 | жёстко | - |
| `front_spare_cdn_domains` / `front_spare_cdn_auto` | d:30-31 | [] / true | - | cs:10-13, vu:327-331, 1451-1474 | `front_cdn_domain`, `front_access_modes` | t:25-30 (до двух, только с cdn) | Заглавные буквы проходят assert, но не `DOMAIN_RE` (FRONT-15) |
| `front_bucket_wake` | d:61 | manual | manual / knock | cs:30, kb:320-330, 427-443 | таймер наблюдения | t:56 | - |
| `front_bucket_knock_seconds` | d:63 | 60 | с | `kalimera-bucket-watch.timer.j2`:9-11; kb:331 | `session_ttl` 300 с (cs:33, жёстко) | t:57-58 (20..240); kb:52, 331 | Период шага наблюдения тот же и у включённого канала |
| `front_bucket_idle_minutes` | d:64 | 30 | мин | kb:332, 570-577 | `REFRESH_HOURS` 6 (kb:57, жёстко) | t:59-60 (5..1440) | С третьего прохода служба включённого командой канала перезапускается после 6 ч в паузу 180 с без трафика, без паузы - через 24 ч (`REFRESH_QUIET_SECONDS`, `REFRESH_LIMIT_HOURS`, жёстко; FRONT-09, исправлено) |
| `front_bucket_segment_bytes` / `concurrency` | d:69-70 | 1048576 / 4 | байт / передач | cs:27-28, vu:545-546 | память клиента iOS ~50 МБ | t:61-64 | Запасные значения в vu:345-346 совпадают |
| `front_bucket_eager_seconds` | d:83 | 10 | с | cs:29, vu:547 (`eagerWindowMs`) | профиль -BUCKET и пакет резервов | t:68-70 (2..300); vu:353, 1977-1990 | - |
| `front_bucket_listen_port` / `metrics_port` | d:86-87 | 8447 / 8446 | порт TCP 127.0.0.1 | vu:571, 578-579; kb:334, 385 | 8080, 8444, 8445 | t:71 (только между собой) | FRONT-15 |
| `front_bucket_memory_high` / `max` | d:88-89 | 384M / 512M | память | `kalimera-bucket.service.j2`:18-20 | `OOMScoreAdjust=500` | нет | - |
| сроки запросов к хранилищу | kb:135, 195-197, 59, 502, 542; `kalimera-bucket-watch.service.j2`:9 | 10 с на запрос, 2 попытки, ответ до 8 МиБ, очистка 20 с / 60 с, шаг до 180 с | - | kalimera-bucket | замок `/run/kalimera-bucket.lock` | жёстко | Перечисление папки сроком не ограничено (FRONT-10) |
| `mux` профиля -BUCKET | vu:1934 | concurrency 8 | - | профиль устройства | требование XDRIVE | жёстко | - |
| срок проверки CDN при deploy | t:243-260 | 6 попыток, 10 с + 10 с | - | каждый deploy при `front_cdn_state == ready` | - | жёстко | Останавливает deploy (FRONT-05) |
| пакеты apt | t:314-324 | `cache_valid_time` 3600 | с | каждый deploy | `roles/common/tasks/apt-refresh.yml` | - | Обходит устойчивое обновление списков (FRONT-04) |
| `BATCH_MAX_NAMES`, `DEVICE_DIRECT_MAX_DOMAINS`, `CLIENT_DIRECT_MAX_*`, `BUNDLE_MAX_BYTES` | vu:3604, 274, 267-268, 3608 | 50; 200; 524288 байт и 4000 записей; 1 МиБ | - | vless-user | `kalimera-remote` на ENTRY (те же 50) | в программе | - |
| имена и ключи | vu:246, 286, 2975 | имя до 32 знаков; ключ ссылки 32 случайных байта (43 знака) | - | vless-user, nginx (регулярное выражение 43 знака) | привратник, приёмник отметок | в программе | - |
| Certbot | t:479-495; hook `certbot-deploy-hook.sh.j2` | webroot `/var/www/html`, таймер пакета certbot | - | продление | порт 80 открыт ролью security (`FRONT ACME`) | - | Порядок шагов hook (FRONT-06) |

### ruproxy: Российский прокси: автонастройка SOAX, sing-box, отказы, статистика


Пути - от корня дерева `.claude/worktrees/audit-20261222`. Сокращения: `soax.py` = `roles/entry_soax_auto/files/kalimera-soax-auto.py`, `ref.py` = `roles/sing_box/files/kalimera-proxy-refusals.py`, `stats.py` = `roles/sing_box/files/kalimera-proxy-stats.py`, `sb.j2` = `roles/sing_box/templates/config.json.j2`, `inv` = `inventory/example/group_vars/entry.yml`.

#### Автонастройка SOAX (roles/entry_soax_auto)

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_soax_auto_interval` | `defaults/main.yml:77` | 30 | с | таймер `OnUnitActiveSec` (`kalimera-soax-auto.timer.j2:6`), `Config.interval` (`soax.py:472`), срок устаревания `max(180, 6 x интервал)` (`soax.py:576-578`) | `settle_seconds`, `TimeoutStartSec` | >= 10 (`tasks/main.yml:178`, `soax.py:479`) | верхней границы нет |
| `OnBootSec` таймера | `kalimera-soax-auto.timer.j2:5` | 40 | с | первая проверка после загрузки | таймер сторожа `OnBootSec=30s` | - | зашито |
| `TimeoutStartSec` проверки | `kalimera-soax-auto.service.j2:42` | 120 | с | systemd обрывает `tick` | `TICK_TIMEOUT` (`soax.py:356`), `BALANCE_DEADLINE` 105 (`soax.py:399`) | - | число повторено в двух файлах; у работы с сессией своего срока нет (RUPROXY-07) |
| `API_TIMEOUT` | `soax.py:355` | 15 | с | каждое обращение к API | `max_api_calls` | - | 10 x 15 > 120 |
| `entry_soax_auto_max_api_calls` | `defaults/main.yml:90` | 10 | обращений за проверку | `SoaxApi.max_calls` | `BALANCE_CALLS` 4 (`soax.py:388`) | >= 3; >= 5 с балансом (`tasks/main.yml:186-189`) | верхней границы нет (RUPROXY-07) |
| `entry_soax_auto_settle_seconds` | `defaults/main.yml:83` | 25 | с | ожидание после действия (`soax.py:1891`), срок «возврат не удался» `max(120, 4 x settle)` (`soax.py:580-582`) | интервал сторожа 10 с | >= 0 | меньше интервала: действие в каждой проверке |
| `entry_soax_auto_watch_failures` | `defaults/main.yml:86` | 2 | проверок подряд | `read_watch` (`soax.py:1295`) | `entry_ru_proxy_fail_threshold` 6 | 1..порог сторожа (`tasks/main.yml:181-184`) | |
| `WATCH_FRESH_SECONDS` | `soax.py:325`; `ref.py:343` | 60 | с | свежесть `failure.count` | `entry_ru_proxy_watch_interval`, `entry_ru_proxy_max_probe_time` | нет | зашито, не следует интервалу сторожа (RUPROXY-01) |
| `entry_soax_auto_upgrade_after` | `defaults/main.yml:80` | 21600 | с | `maybe_upgrade` (`soax.py:2005-2014`) | `level_since` | >= 0; 0 - не возвращаться | считается от перехода на уровень, а не от исправной работы (RUPROXY-06) |
| `entry_soax_auto_rotate_cooldown` | `defaults/main.yml:88` | 300 | с | новый адрес на самом широком уровне (`soax.py:1943-1951`) | - | >= 0 | |
| `entry_soax_auto_analytics_interval` | `defaults/main.yml:92` | 3600 | с | трафик за сегодня (`soax.py:2051-2065`) | - | >= 60 | |
| `package_check_interval` | `soax.py:500` | 120 | с | кэш проверки пакета | - | нет | в шаблон настроек не выведен: менять нельзя |
| `probe_cache` | `soax.py:501` | 90 | с | кэш своей проверки сессии | - | нет | в шаблон не выведен |
| `probe_timeout` | `soax.py:499` | 8 | с на операцию сокета | `probe_session` | `deploy_lock_wait` (`soax.py:3335-3342`) | нет | общего срока проверки нет (RUPROXY-07) |
| `LOGIN_FRESH_SECONDS` | `soax.py:347` | 600 | с | годность проверки входа для первого перехода | - | - | |
| `MOVE_RESUME_SECONDS` | `soax.py:392` | 600 | с | продолжение перебора уровней | - | - | |
| `entry_soax_auto_proxy_server` / `_port` | `defaults/main.yml:73-74` | proxy.soax.com / 1337 | имя / порт | ветка сессии `sb.j2:114-115`, `Config.session_server` | `entry_soax_server`/`entry_soax_port` (`inv:151-152`), `entry_proxy_server`/`_port` (`inv:155-156`) | имя, порт 1..65535 (`tasks/main.yml:194-196`) | три пары переменных для одного шлюза |
| `entry_soax_auto_api_base` | `defaults/main.yml:121` | https://api.platform.soax.com/v1 | URL | `SoaxApi` | - | только https (`tasks/main.yml:191`, `soax.py:430`) | |
| `entry_soax_auto_placement_region` | `defaults/main.yml:55` | eu | - | создание сессии | - | eu/na/se | у существующей сессии не меняется |
| `entry_soax_auto_balance_interval` | `defaults/main.yml:99` | 3600 | с | `balance_due` | `BALANCE_ERROR_RETRY` 600, `BALANCE_SCOPE_RETRY` 86400 | >= 600 | |
| `entry_soax_auto_balance_low_days` / `critical_days` | `defaults/main.yml:102-103` | 7 / 2 | дней | `balance_level` (`soax.py:2412-2433`) | выход из «на исходе» x1,5 | low >= critical >= 0 | |
| `entry_soax_auto_balance_low_credits` / `critical_credits` | `defaults/main.yml:104-105` | 10 / 2 | кредитов | то же | - | low >= critical >= 0; 0 - не учитывать | |
| `entry_soax_auto_balance_burn_window` | `defaults/main.yml:107` | 259200 | с | расход по изменению баланса | `BALANCE_MIN_SPAN` 43200, история 8 суток | >= 43200 | |
| `entry_soax_auto_balance_remind_hours` | `defaults/main.yml:109` | 24 | ч | в настройках x3600 (`templates/config.json.j2:41`) | - | >= 1 | |
| `NOTIFY_TIMEOUT` / `NOTIFY_MIN_TIME` | `soax.py:404-405` | 40 / 35 | с | отправка в Telegram | `curl --max-time 30` в `telegram-monitor.sh.j2:90` | - | согласованы числами в комментарии, не переменной |
| Каталоги состояния | `defaults/main.yml:129-130` | /run/kalimera-soax-auto, /var/lib/kalimera-soax-auto | - | `RuntimeDirectory`, `StateDirectory` | - | имя без вложенности (`tasks/main.yml:192-193`) | state.json 0644 |

#### sing-box, статистика, отказы SOAX (roles/sing_box)

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_sing_box_version` | `inv:141` | 1.14.11 | версия | пакет, `sing-box check` | разбор журнала `ref.py:2162-2166` | url и sha256 (`tasks/main.yml:11-14`) | разбор отказов привязан к тексту журнала этой линии (RUPROXY-13) |
| `entry_ru_tun_mtu` | `inv:158` | 1380 | байт | `sb.j2:36` | MTU клиентских и транзитного туннелей | нет | известное N10: в этой области подставляется как есть |
| `entry_ru_tun_address` | `inv:157` | 172.19.0.1/30 | сеть | `sb.j2:35` | - | нет | |
| `entry_ru_tun_stack` | `defaults/main.yml:13`, `inv:149` | gvisor | - | `sb.j2:39` | - | system/gvisor/mixed (`tasks/main.yml:15`) | задан в двух местах |
| `entry_dns_ru_port` | `inv:119` | 5354 | порт | вход `dns-in` (`sb.j2:46`) | dnsmasq ENTRY | нет | DNS российских имён идёт DoH через `ru-socks` (`sb.j2:392-407`), кэш выключен |
| Уровень журнала sing-box | `sb.j2:20-24` | debug, вывод /dev/null (при обходе отказов) | - | поток `/logs` clash_api | `entry_proxy_refusal_fallback_enabled` | - | цена: RUPROXY-11 |
| sniff на `ru-tun` | `sb.j2:250-253` | срок по умолчанию sing-box (300 мс) | - | имя сайта для статистики и отказов | - | - | задержка у протоколов «сервер первый» (RUPROXY-11) |
| `sing_box_clash_api_listen` / `_port` | `defaults/main.yml:77-78` | 127.0.0.1 / 9097 | адрес / порт | `sb.j2:414-419`, обе службы | - | только петля (`ref.py:503-506`, `stats.py:289-292`) | занятый порт = sing-box не запустится |
| `entry_proxy_stats_poll_seconds` / `write_seconds` | `defaults/main.yml:87-88` | 5 / 30 | с | `stats.py:297-298` | - | >= 1; запись не чаще опроса | |
| `MAX_HOSTS` / `MAX_DOMAINS` | `stats.py:265-266` | 5000 / 2000 | записей | `Collector.bucket` | - | - | без вытеснения (RUPROXY-10) |
| `MAX_RESPONSE_BYTES` | `stats.py:261`, `ref.py:319` | 32 МиБ | байт | ответ `/connections` | `MemoryMax=128M` (`kalimera-proxy-stats.service.j2:42`, `kalimera-proxy-refusals.service.j2:48`) | - | не согласованы (RUPROXY-11) |
| `entry_proxy_refusal_fallback_enabled` | `defaults/main.yml:98` | true | - | шаблон, службы, `ru-proxy`, `proxy-trackers` | `entry_ru_proxy_enabled` | - | в `sb.j2:11` запасное значение false, в остальных шаблонах true (объяснено в комментарии) |
| `entry_proxy_refusals_recheck_hours` | `defaults/main.yml:110` | 24 | ч | `ref.py:522` | `OK_RETRY_SECONDS` 3600, `OK_STREAK_TO_REMOVE` 2 | в программе не меньше 1 ч | |
| `entry_proxy_refusals_idle_days` | `defaults/main.yml:111` | 30 | дней | `ref.py:523`, `housekeeping` | - | не меньше 1 дня | |
| `entry_proxy_refusals_max_entries` | `defaults/main.yml:112` | 500 | записей | `ref.py:528` | `MAX_ENTRIES_LIMIT` 2000, `MAX_LIST_BYTES` 1 МиБ | 1..2000 в программе | |
| `entry_proxy_refusals_learn_limit` | `defaults/main.yml:115` | 10 | сайтов за 10 мин | предохранитель (`ref.py:2613-2623`) | `BREAKER_WINDOW` 600, `BREAKER_SECONDS` 3600 | >= 1 | |
| Опрос соединений службой отказов | `ref.py:3000-3001` | 1 | с | `Detector.step` | `STALL_SECONDS` 3, `STALL_UPLOAD` 64 КиБ | - | зашито |
| Сигналы «нет ответа» | `ref.py:328-339` | 2 сигнала за 120 с; запрет 600 с после удачного; одна проверка сайта в 600 с | - | `handle_connections` | - | - | общего часового запаса для этих проверок нет |
| Запасы проверок | `ref.py:346-355` | 20 повторных и 20 проверок списка в час, 2 за проход, список раз в 7 суток | - | `budget`, `check_list` | - | - | известное R6 |
| Сроки проверки сайта | `ref.py:361-362`, `:395-396` | TLS 6 с, SOCKS 8 с, подтверждение через 5 с с ожиданием 12 с | с | `probe_host` | - | - | |
| Очередь проверок | `ref.py:369-376` | 2 места; пауза 1,0 с (вход клиентов) и 0,25 с; служба ждёт место 60 с | - | `ProbeGate` | - | - | |
| `CONTROL_FRESH` | `ref.py:340` | 600 | с | годность проверки checker.soax.com | - | - | отказ по правилам запоминается без новой проверки, пока она свежа (известное R11) |
| Запечатывание списка | `ref.py:358` (`SEAL_INTERVAL`) | 6 | ч | `command_persist` | `TimeoutStartSec=360` (`kalimera-proxy-refusals-persist.service.j2:10`), срок seal 300 с (`ref.py:1031`) | - | общая отметка `/run/kalimera-lists.seal-pending` (известное RU2) |
| `Restart`/`RestartSec` служб | `kalimera-proxy-refusals.service.j2:24-25`; `kalimera-proxy-stats.service.j2:14-15` | always / 5 с; on-failure / 10 с | - | systemd | - | - | |

#### Команды ru-proxy и сторож (параметры, от которых зависит область)

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `entry_ru_proxy_watch_interval` | `inv:105` | 10s | с | таймер сторожа (`awg-ru-proxy-watch.timer.j2:6`) | `WATCH_FRESH_SECONDS` 60 | `^[1-9][0-9]*s$` (`roles/entry_watchdog/tasks/main.yml:6`) | верхней границы нет (RUPROXY-01); проверка каждые 10 с тратит трафик SOAX (известное N3) |
| `entry_ru_proxy_fail_threshold` / `success_threshold` | `inv:106-107` | 6 / 3 | проверок подряд | сторож | `entry_soax_auto_watch_failures` | >= 2 | «fail-open через минуту» верно при быстрых отказах; при молчащем прокси 6 проверок идут 23 + 5 x 15 = около 98 с (`awg-ru-proxy-watch.sh.j2:104-117`) |
| `entry_ru_proxy_connect_timeout` / `max_probe_time` | `inv:115-116` | 7 / 15 | с | сторож, `ru-proxy.sh.j2:13-14` | - | connect >= 1; max >= connect | верхней границы нет (RUPROXY-01) |
| `entry_ru_proxy_probe_url` + запасные | `inv:108`; `roles/operations/defaults/main.yml:132-134`, `roles/entry_watchdog/defaults/main.yml:7-9` | api.ipify.org; ipv4-internet.yandex.net, checkip.amazonaws.com | URL | сторож, `ru-proxy on`, `ru-proxy-set`, `never_learn` (`kalimera-proxy-refusals.json.j2:16-32`) | - | нет | запасные заданы одинаково в двух ролях |
| `entry_ru_proxy_expected_ip` | `inv:114` | "" | IPv4 | сторож (обнуляется при автонастройке), `ru-proxy.sh.j2:11`, `ru-proxy-set.sh.j2:161` (не обнуляется) | `entry_soax_auto_enabled` | нет | расхождение (RUPROXY-14) |
| `TIMEOUT` проверки SOCKS5 | `roles/operations/files/ru-proxy-capability.py:19` | 7 | с | TCP и UDP проверки | - | - | UDP: одна датаграмма на 1.1.1.1:53 (`:119`), без повтора (RUPROXY-04) |
| Режим UDP | `roles/entry_routing/defaults/main.yml:15` (`/var/lib/awg-routing/proxy-udp.mode`) | proxy или direct | - | маршрутизация, пишет `ru-proxy-capability --update-state` | - | - | хранится на диске, переживает перезагрузку |
| Отметки состояния прокси | `inv:103-104` | `/run/awg-ru-proxy.disabled` (tmpfs), `/var/lib/awg-routing/ru-proxy.manual-off` (диск) | - | сторож, маршрутизация, sing_box, refusals, soax-auto | - | - | fail-open после перезагрузки начинается заново |
| `entry_ru_proxy_scope` | `roles/entry_routing/defaults/main.yml:21` | all | - | маршрутизация, тексты `ru-proxy`, `proxy-trackers` | - | - | |
| Набор `force_proxy_net` | `awg-entry-routing.sh.j2:254` | maxelem 65536 | записей | список proxy-address | `proxy-address.sh.j2` | в команде - только /0 | особые диапазоны не проверяются (RUPROXY-19) |
| Таблица маршрутов RU | `entry_ru_table` (inventory) | 200 | номер | `ru-proxy-set.sh.j2:203` | - | - | в сообщении `ru-proxy-set.sh.j2:205` число 200 зашито текстом |
| Копии настроек | `roles/sing_box/defaults/main.yml:5` (`sing_box_backup_dir`), `ru-proxy-set.sh.j2:75-82`, `proxy-address.sh.j2:10` | /root/config-backups/entry/... | - | копия при каждом изменении | зашифрованный пакет (`roles/runtime_secrets/templates/config.json.j2:31`) | - | срока хранения и числа копий нет (RUPROXY-12) |

### ops: Операторские и обслуживающие программы


Пути - от корня репозитория; `defaults` = `roles/operations/defaults/main.yml`, `tpl/` = `roles/operations/templates/`.

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| awg_maintenance_calendar | defaults:30 | `*-*-* 05:20:00` | выражение systemd | tpl/awg-maintenance.timer.j2:5; расчёт окна tpl/kalimera-weekly.timer.j2:10-16 | RandomizedDelaySec=20m, Persistent=true (timer:6-7); awg_weekly_offset_minutes | только «не пусто» (tasks/main.yml:8) | формат не проверяется; при ином виде окно молча становится `Sun *-*-* 07:00:00` (weekly.timer:18) |
| TimeoutStartSec awg-maintenance.service | tpl/awg-maintenance.service.j2 (нет строки) | бесконечно | - | systemd | пропуск self-heal (roles/health/templates/awg-self-heal.sh.j2:964), WAIT в reboot-guard:101 | - | OPS-01; так же нет срока у kalimera-updates, server-audit, telegram-monitor |
| awg_maintenance_upgrade_mode | defaults:35 | full | - | tpl/maintenance.sh.j2:63-88 | awg_unattended_security_updates (inventory/example/group_vars/all/main.yml:58) | assert full/security (tasks/main.yml:9) | в режиме security счётчик пропусков не используется |
| awg_maintenance_max_skipped | tpl/maintenance.sh.j2:27 (только default в шаблоне) | 3 | запусков подряд | maintenance.sh.j2:76-82 | счётчик `/run/awg-maintenance.skipped` (RAM) | int | в defaults роли нет; перезагрузка обнуляет счётчик |
| audit_attempts / audit_retry_delay | tpl/maintenance.sh.j2:21-22 | 3 / 60 | попыток / с | maintenance.sh.j2:103-111 | окно failed телеграм-монитора (OPS-02) | зашито | - |
| Ожидание замка apt | tpl/maintenance.sh.j2:60, tpl/update-all.sh.j2:15, tpl/kalimera-updates.sh.j2:761 (600); kalimera-updates.sh.j2:303 (60) | 600 / 60 | с | `flock -w` на `/run/awg-apt-maintenance.lock` | DPkg::Lock::Timeout=600 (apt-full-upgrade.inc.j2:102, awg-kernel-guard.sh.j2:72) | зашито | удержания пакетов живут дольше замка (OPS-08) |
| awg_maintenance_hold_state_path | tpl/apt-full-upgrade.inc.j2:24 | /var/lib/awg-iac/maintenance-holds | путь (диск) | apt-full-upgrade.inc.j2:26-39, 115-116 | awg_held_packages (:8) | - | - |
| common_apt_optional_source_pattern | tpl/apt-full-upgrade.inc.j2:18 | ppa.launchpadcontent.net/amnezia/ | подстрока | awg_apt_update (:64-66) | - | - | - |
| kalimera_updates_calendar | defaults:42 | `*-*-* 06:10:00` | systemd | tpl/kalimera-updates.timer.j2:5-8 (+OnBootSec=10min, RandomizedDelaySec=30m, Persistent) | kalimera_updates_state_dir=/run/kalimera-updates (defaults:40) | нет | после загрузки возможны два запуска подряд (OnBootSec и Persistent) |
| kalimera_updates_cert_warn_days | defaults:50 | 10 | дни | tpl/kalimera-updates.sh.j2:42, 568-569 | порог = min(10, срок/5) | int | - |
| kalimera_updates_domain_warn_days | tpl/kalimera-updates.sh.j2:32 (default в шаблоне) | 30 | дни | :517 | ступени напоминаний 1,3,7,14,30 (:610-619) | int | в defaults роли нет |
| CERT_ATTEMPTS, таймауты проверок | tpl/kalimera-updates.sh.j2:43, 532-533; curl :390, 408, 474, 494 | 3 попытки, 20 с TLS, пауза 3 с; curl 15 с | - | check_certificate, check_xray, check_sing_box, RDAP | - | зашито | - |
| kalimera_updates_xray_releases_api / sing_box_releases_api | defaults:43, 46 | api.github.com/.../releases/latest | URL | kalimera-updates.sh.j2:390, 408 | - | - | без токена: лимит GitHub 60 запросов в час с адреса |
| awg_weekly_day / awg_weekly_offset_minutes / awg_weekly_calendar | defaults:58-60 | Sun / 90 / "" | день / мин / systemd | tpl/kalimera-weekly.timer.j2:6-20 (Persistent=false, RandomizedDelaySec=0) | awg_maintenance_calendar; docs/operations.md:103 | assert нет; неверный день → запасное `Sun 07:00` | итог по умолчанию: Sun 06:50 |
| TimeoutStartSec kalimera-weekly.service | tpl/kalimera-weekly.service.j2:11 | 3h | - | systemd | WEEKLY_LOCK_WAIT_SECONDS=300 (scripts/lib/interactive_deploy.py:11902) | - | - |
| awg_controller_backup_calendar | defaults:119 | `*-*-* 06:40:00` | systemd | tpl/kalimera-controller-backup.timer.j2:5-8 (+RandomizedDelaySec=10min); служба TimeoutStartSec=15min, SuccessExitStatus=1 | окно 06:50 | нет | OPS-16: конец случайной задержки совпадает с окном |
| awg_controller_backup_stale_days | defaults:121 | 3 | сутки | cascade-check (чужая область) | - | - | - |
| awg_auto_reboot_enabled | defaults:65 | true | bool | тексты tpl/maintenance.sh.j2:130-134, tpl/update-all.sh.j2:39-45; оркестратор | cascade_reboot_drain_enabled (defaults:76) | - | - |
| awg_auto_reboot_min_interval_days | defaults:68 | 6 | сутки | оркестратор (scripts/lib) | docs/operations.md:96 | - | в файлах области не применяется |
| awg_auto_reboot_kernel_min_age_hours | defaults:71 | 72 | часы | tpl/reboot-guard.sh.j2:39, 198-204 (по ctime vmlinuz) | docs/operations.md:90 | int | возраст считается от установки на сервере, по настенным часам |
| awg_auto_reboot_min_uptime_seconds | tpl/reboot-guard.sh.j2:40 (default в шаблоне) | 3600 | с | reboot-guard:79-87 | docs: «не раньше чем через час» | int | в defaults роли нет |
| awg_reboot_guard_disk_limit_percent | tpl/reboot-guard.sh.j2:41 | 95 | % | reboot-guard:224-232 (только `/`) | порог аудита 90% (tpl/server-audit.sh.j2:373) | int | два порога одного показателя; /boot отдельным разделом не проверяется |
| Срок отметки deploy | tpl/reboot-guard.sh.j2:112; tpl/cascade-maintenance.py.j2:273 | 10800 | с | WAIT / отказ start | то же число в self-heal | зашито в трёх программах | должно следовать одной переменной |
| Наибольший срок отметки работ | tpl/cascade-maintenance.py.j2:270-271 (720 мин + 300 с); tpl/reboot-guard.sh.j2:121 и tpl/telegram-monitor.sh.j2:126 (43500) | 43500 | с | read_mark / works_active | DEFAULT_MINUTES=60 (:269) | argparse 0..720 (:1094) | число 43500 в bash зашито и должно следовать MAX_MINUTES |
| HEALTH/REMOTE/PATH/NOTICE_SECONDS | tpl/cascade-maintenance.py.j2:274-277 | 300 / 120 / 180 / 45 | с | run(), remote(), notify() | SEND_MAX_TIME=30 | зашито | - |
| awg_telegram_monitor_interval | inventory/example/group_vars/all/main.yml:66 | 60s | с | tpl/telegram-monitor.timer.j2:5-6 (OnBootSec=2m, AccuracySec=5s) | FAIL_DELAY | assert `^[1-9][0-9]*s$` (tasks/main.yml:7) | в defaults роли нет; с третьего прохода пройденные проверки настроек повторяются раз в `awg_telegram_monitor_full_audit_minutes` (15) минут, остальное - каждый запуск (OPS-06, исправлено) |
| awg_telegram_monitor_fail_delay | tpl/telegram-monitor.sh.j2:19 (default в шаблоне) | 480 | с | :216-226 | цикл self-heal | int | в defaults роли нет |
| SEND_MAX_TIME (KALIMERA_NOTIFY_MAX_TIME) | tpl/telegram-monitor.sh.j2:90-91 | 30 (1..999) | с | curl --max-time; --check: 2 × 10 с (:106-112) | NOTICE_SECONDS=45 | да | повторов отправки нет, повтор - следующий запуск |
| awg_telegram_monitor_state_dir | defaults:26 | /var/lib/awg-telegram-monitor | путь (диск) | status, boot-id, failed-since, lock; отметки kalimera-updates (*-notified) | - | - | - |
| awg_server_audit_calendar | inventory/example/group_vars/all/main.yml:61 | `*-*-* 04:40:00` | systemd | tpl/server-audit.timer.j2 (+5m, Persistent) | - | «не пусто» | в defaults роли нет |
| SERVER_AUDIT_LISTENER_RECHECK_SECONDS | tpl/server-audit.sh.j2:681 | 3 | с | повторный снимок слушателей | - | переменная окружения | - |
| Число названий в строках | tpl/server-audit.sh.j2:324 (5); tpl/telegram-monitor.sh.j2:171 (8); tpl/cascade-maintenance.py.j2:280 (12) | 5 / 8 / 12 | шт | отчёт, сообщение | - | зашито | OPS-12 |
| awg_swap_policy / awg_swap_min_ram_mb / awg_swap_reserve_mb | defaults:16, 19, 21 | auto / 900 / 200 | - / МБ / МБ | tpl/kalimera-swap.sh.j2:20-24, 77-99 | docs/operations.md:317 | политика проверяется в скрипте (:39-42), числа - int | - |
| awg_watchdog_runtime_seconds / reboot_seconds | defaults:89-90 | 120 / 600 | с | tpl/kalimera-watchdog.conf.j2:7-8 | softdog (tpl/kalimera-watchdog.service.j2) | assert ≥30 / ≥60 (tasks/resilience.yml:10-11) | верхней границы нет |
| awg_oom_score_adjust | defaults:97 | -500 | - | tpl/kalimera-oom.conf.j2:5; files/kalimera-oom-apply.sh | awg_oom_protected_units_by_role (defaults:99-112) | assert -1000..0; сам скрипт принимает до +1000 | - |
| PersistentKeepalive клиента | tpl/vpn-user.sh.j2:495, 500 (25, зашито); mobile: awg3_mobile_persistent_keepalive (:480) | 25 | с | клиентский конфиг | таймеры mobile (:212-217) | зашито | у standard/old не следует переменной |
| Jc/Jmin/Jmax по профилям | tpl/vpn-user.sh.j2:451-455 | performance 4/64/80-96; balanced 5-7/64-96/128-384; masking 8-10/96-192/384-1024; mobile 5/10/50; old 4-6/64/80-96 | шт / байты | клиентский конфиг | MTU клиента | зашито | - |
| MTU клиента | tpl/vpn-user.sh.j2:194, 200, 218, 464, 476, 491 | entry_awg_client_mtu, entry_legacy_client_mtu, entry_mobile_client_mtu | байты | конфиг; при export подставляется текущее (:246-268) | N10 (расчёт MTU) | - | - |
| Порог «активен» | tpl/vpn-user.sh.j2:58 | 180 | с | vpn-user list | - | зашито | - |
| MAX_DOMAINS | tpl/domain-admin.sh.j2:69 (200); tpl/client-direct.py.j2:290 (200); tpl/domain-route.py.j2:56 (20) | 200 / 200 / 20 | доменов за команду | разбор аргументов | - | да | - |
| Наполнение наборов после очистки | tpl/domain-admin.sh.j2:566, 573-574 | 200 имён, 8 потоков, dig 2 с, всего 30 с | - | refill_flushed_sets | - | зашито | идёт под замком списков |
| Порты резолверов зон | tpl/awg-dns-policy.sh.j2:11-12; tpl/domain-admin.sh.j2:487-526 | entry_dns_default_port / entry_dns_ru_port | порт | строки `server=` dnsmasq | entry_ru_proxy_scope | - | каждое изменение - перезапуск dnsmasq (N7) |
| MAX_ENTRIES / MAX_DOCUMENT_BYTES / SSH_TIMEOUT | tpl/client-direct.py.j2:291-293 | 4000 / 524288 / 30 | записей / байт / с | collect, document_bytes, push | таймер передачи: 5 мин после загрузки, далее 1 ч, срок службы 2 мин (tpl/kalimera-client-direct-push.*) | да | передача идёт каждый час и без изменений |
| MAX_ADDRESSES / таймаут вопроса | tpl/domain-route.py.j2:57, 209 | 4 / 3 | адресов / с | resolve, parse_answer | - | зашито | OPS-12 |
| Пробы dot-switch / doh-switch | tpl/dot-switch.sh.j2:184; tpl/doh-switch.sh.j2:142 | dig 5 с / 7 с, одна попытка | с | откат при неудаче | - | зашито | - |
| Пробы reality-dest-switch | tpl/reality-dest-switch.sh.j2:72-73, 200-203 | 3 пробы по 10 с; ожидание порта 15 с | - | probe_dest, проверка слушателя | reality_fallback_port | порт 1..65535 (:119, без ограничения длины) | - |
| Прямые RU-порты | tpl/ru-direct-ports.sh.j2:67 | 1..65535, кроме 25 | порт TCP | файл entry_ru_direct_tcp_ports_file | та же проверка roles/entry_routing/templates/awg-entry-routing.sh.j2:38-39 | да, но с переполнением | OPS-09 |
| Отпечаток ключа PPA AmneziaWG | tpl/server-audit.sh.j2:547 | 75C9DD72…57290828 | - | ppa_key_isolated | - | зашит | - |
| Внешние порты в аудите | tpl/server-audit.sh.j2:565-590 | из переменных ролей | порт | unexpected_public_listeners | диапазон смены порта 21000-32000 (:641-642) | - | адреса 10/8, 172.16/12, 192.168/16 пропускаются: на VPS с NAT это внешний адрес |

### health: Проверки состояния, самовосстановление, защита сервера, хранилище секретов


Пути от корня дерева `.claude/worktrees/audit-20261222`. `health` = `roles/health/templates/awg-health.sh.j2`,
`heal` = `roles/health/templates/awg-self-heal.sh.j2`, `sctl` = `roles/runtime_secrets/templates/secretctl.py.j2`.

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `awg_self_heal_enabled` | roles/health/defaults/main.yml:11 | true | - | roles/health/tasks/main.yml:45-55; health:1005 | отметка `awg_self_heal_manual_off_flag` | нет | при false повтор открытия хранилища не делает никто (HEALTH-16) |
| `awg_self_heal_boot_delay` | roles/health/defaults/main.yml:16 | 3min | время systemd | awg-self-heal.timer.j2:5 (`OnBootSec`) | `runtime_secrets_unlock_timeout_seconds` (180 с) | нет | первый цикл приходится на конец ожидания кворума |
| `awg_self_heal_interval` | roles/health/defaults/main.yml:17 | 5min | время systemd | awg-self-heal.timer.j2:6 (`OnUnitInactiveSec`) | `TimeoutStartSec=15min` | нет | отсчёт от конца цикла; при закрытом хранилище цикл длится до 4-5 минут |
| `awg_self_heal_confirm_delay` | roles/health/defaults/main.yml:20 | 20 | с | heal:42,984 | время переключения пути 30-40 с (docs/architecture.md:154) | нет | меньше времени переключения пути: сбой на время переключения подтверждается |
| `awg_self_heal_settle_delay` | roles/health/defaults/main.yml:22 | 10 | с | heal:43,1062 | - | нет | - |
| `awg_self_heal_max_attempts` | roles/health/defaults/main.yml:24 | 3 | попыток за окно | heal:44,556-562 | исключения в коде: `unit_maintenance` 1, `secrets_unlock` 1000 | нет | после исчерпания окна попытки повторяются каждый час без предела |
| `awg_self_heal_attempts_window` | roles/health/defaults/main.yml:25 | 3600 | с | heal:45,540-552 | `unit_maintenance` 21600 (heal:542) | нет | стенные часы; файл `attempts` не обрезается (HEALTH-12) |
| `awg_self_heal_summary_days` | heal:29 (в defaults нет) | 7 | сут | heal:29-30,748-787 | журнал событий 500 строк (heal:674) | нет | скрытый параметр (HEALTH-20) |
| `awg_self_heal_disk_limit_percent` | heal:33 (в defaults нет) | 90 | % | heal:635-639 | - | нет | только `/`; `/run` не проверяется (HEALTH-17) |
| предел отметки deploy | heal:37 (константа) | 10800 | с | heal:845-850 | roles/operations/templates/reboot-guard.sh.j2:112 (10800), kalimera-status `DEPLOY_MARKER_SECONDS` | - | значение повторено в нескольких программах |
| наибольший срок отметки работ | heal:862; health:710 | 43500 | с | `works_until`, `primary_exit_works_away` | cascade-maintenance: до 720 минут | - | повторено в двух файлах |
| `TimeoutStartSec` self-heal | awg-self-heal.service.j2:13 | 15min | - | systemd | ожидание кворума до 900 с + 30 (runtime_secrets/tasks/main.yml:11) | нет | конфликт при ожидании кворума больше ~780 с (HEALTH-20) |
| размеры журналов self-heal | heal:570,674,839,897,918 | 50 / 500 / 5 / 50 / 10 | строк | история, события, cascade-check, status | - | - | обрезка без сообщения (HEALTH-13) |
| повторы awg-health в deploy | roles/health/tasks/main.yml:71-73 | 12 × 5 | попыток × с | этап 4 | условие `attempts > 12` | - | код 3 (только замечания) deploy не останавливает |
| возраст рукопожатия ENTRY–EXIT | health:1072,1075,1084,1087,1386,1393 | 180 | с | `handshake_recent` | `awg3_rekey_after_time` 100-120 (roles/awg3_transit/defaults/main.yml:62), keepalive 20-25 (:67) или 25 | нет | запас 35 с; число не следует за переменными (HEALTH-20) |
| возраст рукопожатия EXIT, холодный резерв | health:1391 | 21600+3600 = 25200 | с | `handshake_recent_or_awaited` | `entry_exit_path_cold_check_seconds` [7200, 21600] | tests/render-shell.yml:839 | срок отсчитывается заново после перезапуска интерфейса (HEALTH-10) |
| проба DNS | health:788-800; 770; 779 | `+time=3 +tries=1`, 2 попытки, пауза 2 | с | `dns_resolves_a` | `cache-size=0` dnsmasq (health:579) | - | `aaaa_filtered` делает одну попытку (HEALTH-02) |
| `entry_ru_zone_min_networks` | health:808 (default 1000) | 1000 | сетей | `ru_set_is_populated` | - | нет | - |
| проба сайта маскировки REALITY | health:905-918 | 3 × 10 + 2 | попыток × с | `reality_dest_tls13` | - | - | внешняя зависимость в критичной проверке, действие не назначается |
| проба TLS endpoint | health:1531 | 10 | с | `front_tls_endpoint_ready` | - | - | при отказе перезапускается Nginx (HEALTH-03) |
| срок сертификата FRONT | health:1885-1886 | 604800 | с | `openssl x509 -checkend` | certbot продлевает за 30 суток | - | - |
| проба аплинка | health:1852 | 20 | с на запрос | `front_uplink_probe_request` | до 2 запросов на домен, плюс запасные CDN | - | - |
| срок открытых ссылок подписки | health:1594 | 180 + 60 | с | `front_subscription_has_no_expired_links` | `front_tunnel_subscription_open_grace_seconds` | - | - |
| `security_kernel_panic_reboot_seconds` | roles/security/defaults/main.yml:5 | 10 | с | sysctl.conf.j2:45; health:957-959 | - | нет | неплановая перезагрузка теряет несохранённое в пакет (HEALTH-08) |
| `security_conntrack_max` | roles/security/defaults/main.yml:10; sysctl.conf.j2:35-37 | 0 → 65536 (<900 МБ), 131072 (<4 ГБ), 262144 | записей | `net.netfilter.nf_conntrack_max` | `nf_conntrack_buckets`, `nf_conntrack_tcp_timeout_established` не заданы | нет | HEALTH-18 |
| rp_filter, ip_forward, icmp_echo_ignore_all | sysctl.conf.j2:2-14 | 2 / 1 / 1 | - | health:965-967; roles/security/tasks/main.yml:378-386,1568-1584 | /etc/ufw/sysctl.conf | - | - |
| TCP сервера | sysctl.conf.j2:21-23 | bbr, slow_start_after_idle=0, mtu_probing=1 | - | TCP самого сервера (FRONT↔ENTRY, sing-box) | - | - | проверки в awg-health нет |
| `security_journal_runtime_max_use` | roles/security/defaults/main.yml:102 | 32M | байт | journald-limits.conf.j2:3 | размер `/run` (10 % RAM) | нет | делит tmpfs с хранилищем секретов (HEALTH-17) |
| `security_journal_max_retention` | roles/security/defaults/main.yml:103 | 2h | время | journald-limits.conf.j2:4 | `MaxFileSec=15min` (:5) | нет | журнал старше 2 часов недоступен |
| ограничение частоты journald | journald-limits.conf.j2:6-7 | 30s / 1000 | с / сообщений | journald | - | - | - |
| sshd: пределы входа | roles/security/templates/sshd-awg.conf.j2:52-54 | MaxAuthTries 3, LoginGraceTime 30, MaxStartups 10:30:60 | - | sshd | `fail2ban_sshd.maxretry`; `ConnectTimeout=7` обмена долями | - | - |
| `ssh_listen_port` | inventory | - | порт | sshd-awg.conf.j2:5; fail2ban jail; UFW | `ansible_port`, `security_allow_ssh_port_change` | roles/security/tasks/main.yml:554-560 (1024-65535) | - |
| `fail2ban_sshd.*` | inventory/example/group_vars/all/main.yml:50-56 | maxretry 3, findtime 24h, bantime 5h, рост до 10d | - | fail2ban-sshd.local.j2:10-15; health:451 | повторы обмена долями (HEALTH-07) | нет | значений по умолчанию в ролях нет; в роли security лежит неиспользуемая копия шаблона (HEALTH-20) |
| `ignoreip` Fail2Ban | roles/fail2ban/templates/fail2ban-sshd.local.j2:11; roles/security/templates/fail2ban-sshd.local.j2:9 | 127.0.0.1/8 ::1 + адрес автоматизации + адрес ENTRY в туннеле | - | Fail2Ban; закреплено health:456-458 | `security_automation_source_ipv4` (roles/security/defaults/main.yml:59-67) | - | держатели долей не входят (HEALTH-07) |
| `security_liveness_port` | roles/security/defaults/main.yml:118 | 4434 | порт TCP | roles/security/tasks/main.yml:1329-1384 | порт SSH, `transit_tls_port` | roles/security/tasks/main.yml:1312-1327 | - |
| `security_client_private_destinations` | roles/security/defaults/main.yml:124-128 | 10/8, 172.16/12, 192.168/16, 100.64/10 | сети | roles/security/tasks/main.yml:1268-1300 | 169.254.0.0/16 отдельным правилом | нет | - |
| `security_tunnel_management_enabled` | roles/security/defaults/main.yml:75 | true | - | roles/security/tasks/main.yml:721-748; sshd AllowUsers; ignoreip | `awg3_peer_tunnel_address` | проверка формата адреса | - |
| sudoers администратора | roles/security/templates/kalimera-admin.sudoers.j2:2,7,8,12 | env_reset, use_pty, secure_path; env_keep LESSHISTFILE; NOPASSWD шлюз и выдача доли | - | sudo | имя шлюза с паролем (roles/security/defaults/main.yml:46) | `visudo -cf` | HEALTH-05 (исправлено: под именем без пароля шлюз выполняет только формы просмотра), HEALTH-14 |
| `runtime_secrets_threshold` | roles/runtime_secrets/defaults/main.yml:3 | 2 | долей | sctl:53,119-144 | `runtime_secrets_total_shares` | assert == 2 (tasks/main.yml:7) | - |
| `runtime_secrets_total_shares` | roles/runtime_secrets/defaults/main.yml:4 | 5 | долей | tasks/main.yml:8-9,15 | таблица долей docs/RUNTIME-SECRETS.md:28-33 (упоминает шестую) | 3-16 | - |
| `runtime_secrets_peer_timeout_seconds` | roles/runtime_secrets/defaults/main.yml:11 | 7 | с | sctl:81 (`ConnectTimeout`), sctl:91 (завершение через +2) | Fail2Ban (HEALTH-07) | в коде 2-30, assert нет | обрыв до входа считается неудачным входом |
| `runtime_secrets_unlock_timeout_seconds` | roles/runtime_secrets/defaults/main.yml:12 | 180 | с | unlock-runtime.sh.j2:5; unlock.service.j2:12 (+30) | `awg_self_heal_boot_delay`, `TimeoutStartSec` self-heal | 30-900 (tasks/main.yml:10-11) | верхняя граница конфликтует с пределом self-heal (HEALTH-20) |
| пауза между попытками открытия | unlock-runtime.sh.j2:6 | 5 | с | цикл ожидания кворума | до ~36 попыток за 180 с | - | без нарастания (HEALTH-07) |
| пакет секретов | sctl:232-241 | AES-256-GCM, nonce 12 байт, AAD с `cluster_id` | - | `seal`, `decrypt_bundle` | `key_sha256` | - | одна копия пакета без предыдущего поколения (HEALTH-15) |
| права файлов хранилища | roles/runtime_secrets/tasks/main.yml:32-34,45,55,122,131 | каталоги 0700; доля, ключ, known_hosts 0400; config 0600 | - | sctl:464-466 (`verify`) | - | `verify` отклоняет права шире 0700 | - |
| отображения хранилища | roles/runtime_secrets/templates/config.json.j2:24-53 | 10-13 путей | - | `adopt`, `link`, `verify` | файловые: `/etc/awg-telegram-monitor.env`, пароль Vault, ключ контроллера | - | файловые отображения перезаписываются на диск (HEALTH-06) |

### ui: Интерфейс: меню, экраны состояния, cascade-check, канал команд, настройки


Сокращения файлов: `menu` = roles/terminal/files/kalimera-menu.py, `status` = roles/terminal/templates/kalimera-status.py.j2,
`remote` = roles/cascade_check/templates/kalimera-remote.py.j2, `check` = roles/cascade_check/templates/cascade-check.sh.j2,
`report` = roles/cascade_check/templates/kalimera-report.sh.j2, `settings` = roles/settings/templates/kalimera-settings.py.j2,
`t-tasks` = roles/terminal/tasks/main.yml, `cc-def` = roles/cascade_check/defaults/main.yml, `s-def` = roles/settings/defaults/main.yml.

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| Ширина вывода `KalimeraUi.width` | menu:77-87 (тот же блок в status, settings и др.) | ширина терминала - 1, в пределах 48..100; без терминала 99 | столбцы | все экраны Python-программ: рамки, `fit`, таблицы, перенос | `COLUMNS`, `KALIMERA_REPORT_STYLE` | `max(48, min(100, …))` | Предел 100 и запасные 99 без терминала режут данные: UI-03 |
| Ширина меток `rows` | menu:132-133; `LABEL_WIDTH` status:322; `--render` status:2654 | min(24, самая длинная); 20 на сводном экране; до 30 в `--render` | знаки | строки «метка - значение» | допустимая длина ключа `--render` 34 (status:2641), имя VLESS до 32 (menu:242) | нет | Метка длиннее ширины обрезается: UI-13 |
| Ширина рамок bash-отчётов | check:154-158, 225-228, 244-247, 1035-1038 | `tput cols`, 40..100, иначе 80 | столбцы | рамка и заголовки cascade-check | - | зажим 40..100 | Текст переносится по словам, не режется |
| `CASCADE_SECONDS` | menu:2247 | 60 | с | как часто меню запрашивает карту заново | `CASCADE_REQUEST_SECONDS` | - | После каждого действия карта запрашивается сразу |
| `CASCADE_REQUEST_SECONDS` | menu:2248 | 30 | с | срок ответа `kalimera-status --cascade --json` | суммы сроков внутри карты: 4,5 с (связь) + 6 с (пути) + 5 с (работы) + … | - | Остальные запросы меню с захватом вывода идут без срока (menu:873-878); их ограничивает только канал (250 с) |
| `CASCADE_PROBE_SECONDS` | status:1830 | 2,5 | с | проверка порта SSH серверов для карты | `tcp_ms` в check:328 (5 с), `ROUTE_PROBE_SECONDS` remote:94 (5 с), `ConnectTimeout` 10 с | - | Три разных срока для одного вопроса «отвечает ли порт SSH»: карта может показать «НЕ ОТВЕЧАЕТ» (FAIL), когда cascade-check даёт «TCP … мс: высокая задержка» (WARN) |
| `CASCADE_CHECK_SECONDS` | status:1831 | 420 | с | срок `cascade-check --tsv` при `--refresh` | `timeout 150 ssh` (check:538) × до 4 серверов × до 2 путей; `check --hold 180` | - | Меньше суммы частных сроков: UI-09 |
| `CASCADE_STALE_SECONDS` | status:1832 | 1800 | с | после этого замечания отчётов помечаются «с тех пор не проверялось» и не дают FAIL | docs/terminal.md:320 (30 минут) | - | Согласовано с документацией; полная проверка по расписанию не запускается |
| `CASCADE_PATHS_STALE_SECONDS` | status:1835 | 120 | с | возраст `tick_at` переключателя путей на карте | период переключателя 10 с | проверка только при `tick_at > 0` | На сводном экране (status:988-999) возраст не проверяется: известный пункт P9 |
| `CASCADE_ROWS_MAX`, `CASCADE_CELL_MAX` | status:1836-1837 | 500 строк, 400 знаков | - | приём строк отчётов | - | срез без отметки | UI-16 |
| `BOOT_GRACE_SECONDS`, `STARTUP_WAIT_SECONDS` | status:320-321 | 120, 10 | с | льготный срок после загрузки, ожидание рукопожатия | порог свежести рукопожатия 180 с (status:388) | - | - |
| Порог «клиент на связи» `ONLINE_SECONDS` | status:1047 | 180 | с | строка «Клиенты» | рукопожатие WireGuard раз в ~120 с | - | - |
| `DISK_WARN_PERCENT` | status:1048 | 90 | % | строка «Ресурсы» | только корневая ФС; /run (tmpfs) не проверяется | - | - |
| `AUDIT_TIMEOUT`, `AUDIT_RETRY_PAUSE`, `AUDIT_BUDGET` | status:500-502 | 12, 2, 20 | с | `server-audit --quiet` на каждом экране и при входе | сроки остальных программ экрана по 4-6 с | - | В сумме вход может ждать 30-50 с: UI-23 |
| Срок `run()` | status:326; settings:302 | 5 | с | все внешние программы экранов | - | - | После SIGTERM ожидание без срока (status:357) |
| `DEPLOY_MARKER_SECONDS` | status:1126; число 10800 в report:530 | 10800 | с | сколько действует отметка идущего deploy | самовосстановление (3 часа) | - | Одно число записано в двух программах |
| Предел срока плановых работ | status:711; report:556 | 43500 | с | отметка работ действует, если до срока не больше этого | меню: 1..720 минут (menu:2453); канал: `MINUTES_RE` 1..999 (remote:135) | да | Канал пропускает до 999 минут, а отметка дольше 725 минут не действует; предел 720 должна проверять сама cascade-maintenance (в этой области не проверено) |
| `DECORATE_IDLE` | status:2728 | 0,08 | с | после этой паузы незавершённая строка считается приглашением | - | - | - |
| Порты для экрана: клиенты, old, mobile, туннель ENTRY, туннель EXIT, backend FRONT | t-tasks:34-53 | 443, 39744, 8443, 39745, 443, 8444 | порт | сводный экран, строка Firewall, проверка FRONT→ENTRY (status:2183) | report:34 `front_entry_reality_port` (по умолчанию 0) | нет | Порт приёма от FRONT в status и в report берётся из разных переменных (`reality_fallback_port` и `front_entry_reality_port`); совпадение не проверяется |
| Порядок серверов группы `exit` | t-tasks:86-100; cc-def:31-36, 59-95; status:76 | [0] основной, [1] резервный, [2] третий | - | порты SSH, имена `exit2`/`exit3`, положение EXIT | `exit_path_name` | нет | Всё держится на порядке в inventory; проверки порядка в ролях области нет |
| `terminal_blesh_revision` | roles/terminal/defaults/main.yml:5 | d69e4d5…57dfc | коммит git | сборка ble.sh | `terminal_blesh_repository` (https) | - | Закреплён полным хэшем коммита; исходники обновляются только при смене ревизии |
| Имя устройства VLESS / AmneziaWG | menu:242-243; remote:126 | до 32 знаков | знаки | вопросы меню, сверка канала | `%-24s` в vpn-user list | да | Имя длиннее 24 знаков ломает оформленный список: UI-15 |
| `MAX_VLESS_NAMES` / `MAX_NAMES` | menu:267; remote:141 | 50 | шт. | пакетные команды vless-user | - | да | Согласовано |
| `MAX_JOINED_NAMES_BYTES` | menu:270 | 500 | байт | имена через запятую одним аргументом | `MAX_ARGUMENT_BYTES` remote:104 (512) | да | Согласовано с запасом |
| Доменов в команде | menu:814 (200), 1894 (20); remote:138 (200); шлюз client-direct (200) | 200 | шт. | списки доменов | `MAX_ARGUMENTS` remote:103 (220) | да | Согласовано |
| Объявление подписки | menu:277 (400 знаков, 60 слов); remote:145-146 | 400 / 60 | знаки / слова | `vless-user announce set` | 200 знаков самого объявления проверяет vless-user | да | Согласовано |
| Часы открытия ссылки | menu:1233, 1778 (1..24), 1412-1413 (0..24); remote:130 (`[0-9]{1,2}`) | 1 / 24 | ч | `--open` | - | да в меню | Канал пропускает 0..99, предел проверяет vless-user |
| `MAX_PASTE_BYTES`, `MAX_RESERVES` | menu:264-265 | 262144, 5 | байт, шт. | вставка JSON резервов и пакета | `MAX_INPUT_BYTES` remote:102 (1048576) | да | 5 × 256 КиБ больше 1 МиБ: теоретически пять предельных вставок канал отклонит уже после ввода; настоящие профили на порядки меньше |
| Пределы вопросов меню: минуты учебного перехода, удержание туннеля, объём замера, строки отчёта, порт | menu:2005-2020, 1956, 1976 | drill 1..240 (5); transport-drill 3..240 (5); hold 0..900; mb 20..200 (100); top 0..10000 (20); порт 1..65535, кроме 25 | мин, с, МБ, шт. | аргументы `exit-path`, `ru-proxy traffic`, `ru-direct-ports` | проверки самих программ | да | Дублируют пределы программ: при их изменении меню надо править вручную |
| `CONNECT_TIMEOUT` | remote:108 | 10 | с | ssh канала команд | check:539 (10 с) | - | - |
| `ServerAliveInterval` × `CountMax` | remote:674; check:539 | 15 × 4 = 60 с; 5 × 3 = 15 с | с | обнаружение оборванного сеанса | - | - | Разные значения в двух программах одного канала: отчёт считает сеанс мёртвым через 15 с тишины, команда - через 60 с |
| `DEFAULT_TIMEOUT`, `TIMEOUTS` | remote:112-121 | 240; kalimera-test 900; awg-health и server-audit 600; self-heal 900; kalimera-updates и maintenance 3600; update-all 5400 | с | срок команды на ENTRY (+10 с) и срок просмотра на сервере | изменение на сервере не обрывается | - | По истечении срока вывод изменения теряется (например пакет `vless-user bundle`) |
| `HANDSHAKE_BLOCK_SECONDS` | remote:124 | 43200 | с | закрытие канала после нераспознанного сбоя ssh | отметки `*.blocked` в /etc/kalimera/cascade-check/remote (диск) | - | UI-06 |
| `ROUTE_SECONDS`, `ROUTE_PROBE_SECONDS`, `ROUTE_HOLD_REFRESH_SECONDS` | remote:93-97 | 900, 5, 120 | с | память о сбое публичного пути, проверка порта, продление туннеля | `--hold 180` (remote:726), `COMMAND_WAIT_SECONDS` 45 (exit-path) | - | UI-07 |
| `MAX_REQUEST_BYTES`, `MAX_INPUT_BYTES`, `MAX_ARGUMENTS`, `MAX_ARGUMENT_BYTES`, `MAX_PENDING_CHARS` | remote:101-107 | 1572864, 1048576, 220, 512, 65536 | байт, шт., знаки | приём запроса на FRONT и EXIT | base64 от 1 МиБ ≈ 1,4 МБ < 1,5 МБ | да | Согласовано |
| Срок проверки порта и порог задержки | check:328, 337 | 5 с; WARN при > 300 мс | с, мс | строки «ENTRY → …: SSH» | - | - | В измерение входит запуск `timeout` и `bash` (несколько мс) |
| Срок удалённого отчёта | check:538 | 150 | с | `ssh` за `kalimera-report` | - | - | См. `CASCADE_CHECK_SECONDS` |
| Коды возврата cascade-check | check:5-6, 788-803 | 0 - OK, 3 - замечания, 1 - ошибки | код | меню, карта, еженедельная сводка, автоперезагрузка | - | - | Меню показывает 3 как сбой команды: UI-08 |
| Сроки `curl` | check:617, 641; report:729, 767 | 10 | с | CDN, выход через туннель | 3 попытки на путь в `check_tunnel` | - | Единственная цель - example.com: UI-21 |
| Пороги туннеля | report:749-751 | разброс ≥ 900 мс; среднее > 250 мс | мс | WARN в строке «TCP через туннель» | повтор SYN ядром через 1 с | - | - |
| DNS-проверка | report:11-12, 642-654 | порты 5353 и 5354; `+time=3 +tries=1`, 3 попытки, пауза 2 с | порт, с | строки DNS | `entry_dns_default_port`, `entry_dns_ru_port` | - | До 13 с на строку при отказе |
| Открытие холодного резерва | report:847; check:560; remote:726 | `--hold 180` | с | перед проверками туннелей и запасным путём | проверки туннелей до 40 с на путь (до 120 с на три пути) | - | Запас 60 с при трёх путях; при медленном DNS или потере удержания может не хватить |
| `reboot_overdue_days` | report:49 | 21 | дни | WARN о несостоявшейся автоперезагрузке | `awg_auto_reboot_overdue_days`; отметки `auto-off`, `auto-blocked` | - | `auto-off` отчёт не читает: UI-04 |
| Каталог отметок автоперезагрузки | status:797-798 (число); report:48 и s-def:55-56 (переменная `awg_auto_reboot_state_dir`) | /var/lib/kalimera/cascade-reboot | путь | строка «Перезагрузка» | - | - | В status путь записан числом и не следует переменной |
| `controller_backup_stale_days`, `dns_api_expiry_warning_days` | report:59, 65 | 3, 14 | дни | замечания о копии контроллера, копии FRONT, ключе DNS | суточный таймер копии | - | Второе число задано в шаблоне, переменной нет |
| `MANAGED_TIMEOUT`, `MANAGED_SHOWN` | settings:277-278 | 20, 8 | с, шт. | `awg-managed-integrity check`, сколько файлов назвать | - | - | Остальные файлы названы числом |
| Файл настроек | s-def:15; roles/settings/tasks/main.yml:70-75 | /etc/kalimera/settings.json, 0640 root | - | что задаёт конфигурация | `MANIFEST_SCHEMA = 1` (settings:262) | схема и роль сверяются | - |
| Состояния пути в списке настроек | s-def:322-395 | primary, standby (и auto) | слово в файле | строки «Выбор пути до EXIT», «Обычный путь» | переключатель пишет и `third` | нет | UI-02 |
| Виды профилей подписки | menu:279-283 (auto, main, reserve); remote:134; vless-user.py.j2:327 (ещё spare, bucket) | - | - | «Набор профилей» в меню | флаги `spare_cdn`, `bucket_channel` | нет | UI-01 |
| `cascade_check_remote_enabled` | cc-def:23 | true | - | ключи и права канала команд на всех серверах | sudoers 91-kalimera-report | - | false убирает ключи при следующем deploy |
| Пути ключей канала | cc-def:9-28 | отчёт и просмотр: /etc/kalimera/cascade-check (диск, 0750); изменения: /etc/awg/remote-control (tmpfs хранилища) | путь | ssh с ENTRY | отметки `remote/<сервер>` (адрес, порт, оба ключа) | сверка ключа с отметкой | После перезагрузки ENTRY до сохранения хранилища ключа изменений нет: программа говорит об этом и SSH не открывает |
| Ограничения ключей на FRONT и EXIT | roles/cascade_check/tasks/entry_keys.yml:25-43 | `from=` адрес ENTRY (и адрес в туннеле), одна команда, `restrict` у ключей команд | - | authorized_keys пользователя отчёта | `security_cascade_report_source_ipv4`, `cascade_check_tunnel_source_ipv4` | assert на число строк и вид строки | - |

### secdeps: Зависимости, цепочка поставки, прежний скан безопасности


Сведения о последних выпусках и уязвимостях получены 2026-12-22. «Не проверено» - источник не
запрашивался; «не подтверждено» - запрашивался, ответа нет.

| Компонент | Версия | Где закреплён (файл:строка) | Как проверяется загрузка | Последний известный выпуск | Уязвимости и поддержка | Источник | Замечание |
|---|---|---|---|---|---|---|---|
| Выпуск KalimeraWG | v4.0.0 | `install.sh:5`; `docs/install.md:62, 79`; `README.md:110`; `VERSION` | TLS до GitHub; `VERSION` == имя тега (`install.sh:34-37`); тег не подписан | - | - | - | SECDEPS-08, SECDEPS-13; обновление: `docs/commands.md:82-88` (`fetch --tags --force`) |
| ansible-core | 2.21.7 (до 2026-12-24 2.18.18) | `requirements.txt:1`; `requirements.lock:7-9` | `pip --require-hashes` (`deploy`, `validate.yml:67`) | 2.21.7 - последний в своей линии; 2.22.1 требует Python 3.13 | линия 2.21 получает исправления до ноября 2027; линия 2.18 без поддержки с 2026-05-31 | https://endoflife.date/ansible-core ; https://pypi.org/pypi/ansible-core/2.21.7/json | SECDEPS-01 (частично); управляющему компьютеру нужен Python 3.12 или новее |
| cryptography | 46.0.3 | `requirements.txt:2`; `requirements.lock:113-167` | хэши | исправления в 46.0.5, 46.0.6, 46.0.7, 48.0.1, 49.0.0, 50.0.0 | 7 записей: CVE-2026-26007, CVE-2026-34073, CVE-2026-39892, GHSA-537c-gmf6-5ccf, CVE-2026-69248, CVE-2026-69249, CVE-2026-69247 | https://pypi.org/pypi/cryptography/46.0.3/json | SECDEPS-02 |
| netaddr | 1.3.0 | `requirements.txt:3`; `requirements.lock:266-268` | хэши | не проверено | не проверено | - | нужен фильтрам `ansible.utils` |
| yamllint | 1.37.1 | `requirements.txt:4`; `requirements.lock:363-365` | хэши | не проверено | не проверено | - | только CI |
| jinja2 (транзитивная) | 3.1.6 | `requirements.lock:171-173` | хэши | не проверено | записей в PyPI нет | https://pypi.org/pypi/jinja2/3.1.6/json | Dependabot lock не читает (SECDEPS-11) |
| pyyaml (транзитивная) | 6.0.3 | `requirements.lock:282` | хэши | не проверено | записей в PyPI нет | https://pypi.org/pypi/pyyaml/6.0.3/json | то же |
| markupsafe, cffi, packaging, pathspec, pycparser, resolvelib | 3.0.3, 2.1.1, 26.3, 1.1.1, 3.0, 1.0.1 | `requirements.lock:175, 11, 270, 274, 278, 359` | хэши | не проверено | не проверено | - | то же |
| ansible.posix | 2.2.1 (до 2026-12-24 2.1.0) | `requirements.yml:3-4` | только версия, TLS до Galaxy (`deploy`, `validate.yml:70`) | 2.2.2 (отличается от 2.2.1 только описанием) | не проверено; в 2.2.1 `authorized_key` не идёт по символьной ссылке на месте файла ключей | https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/ansible/posix/ | SECDEPS-05 |
| ansible.utils | 6.1.1 (до 2026-12-24 6.0.0) | `requirements.yml:5-6` | только версия | 6.1.1 | не проверено | https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/ansible/utils/ | SECDEPS-05 |
| community.general | 11.4.0 (при переходе на ansible-core 2.21.7 не менялась) | `requirements.yml:7-8` | только версия | 14.1.0; в своей линии 11.4.10 | поддержка ветки 11.x не подтверждена; модули `ufw` и `modprobe` на ansible-core 2.21.7 предупреждений не дают | https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/community/general/ ; https://raw.githubusercontent.com/ansible-collections/community.general/main/README.md | SECDEPS-01, SECDEPS-05 |
| sing-box (ENTRY, EXIT с запасным транспортом) | 1.14.11 (до третьего прохода 1.14.9) | `inventory/example/group_vars/entry.yml:141-148` (проверенный набор выпуска); production inventory после установки; `docs/upstream.md:27-32` | SHA-256 (`roles/sing_box/tasks/main.yml:195-207`, `roles/transit_tls/tasks/main.yml:87-98`); проверка адреса и вида суммы (`roles/sing_box/tasks/main.yml:13-14`, `roles/transit_tls/tasks/main.yml:65-66`) | 1.14.11 (2026-12-23); 1.15.0-beta.4 | единственная запись GHSA-r5hm-mp3j-285g от 2023 года | https://github.com/SagerNet/sing-box/releases ; https://github.com/SagerNet/sing-box/security/advisories | суммы в документе и inventory совпадают; обновление `--update-sing-box` берёт набор из выпуска KalimeraWG (`scripts/lib/interactive_deploy.py:9436-9473`) |
| Xray-core (FRONT) | v26.12.22 (до 2026-12-23 v26.10.31) | `roles/front/defaults/main.yml:319-326`; `docs/upstream.md:56-61`; переопределение в production `front.yml` после `--update-xray` | SHA-256 (`roles/front/tasks/main.yml:531-543`); проверка адреса (`roles/front/tasks/main.yml:14`) | v26.11.9 (2026-11-09) | GHSA-5wf9-h793-w73c (2026-07-10, `pinnedPeerCertSha256`); закреплённая версия новее исправления | https://github.com/XTLS/Xray-core/releases ; https://github.com/XTLS/Xray-core/security/advisories | SECDEPS-06: `--update-xray` берёт сумму из ответа API |
| Пакеты AmneziaWG (amneziawg, amneziawg-dkms, amneziawg-tools) | в репозитории не закреплены: при установке берётся версия из PPA, затем она записывается в production inventory | `roles/amneziawg/defaults/main.yml:9`; `scripts/lib/interactive_deploy.py:9340-9341`; на сервере `/var/lib/awg-iac/amneziawg-package-lock.txt` | подпись APT, отдельный keyring `Signed-By`, отпечаток ключа 75C9DD72…0828 (`roles/amneziawg/defaults/main.yml:4-7`, `tasks/main.yml:75-88`) | не проверено | не проверено | - | SECDEPS-07; копия пакетов на управляющем узле (`package-store.yml`, `package-restore.yml`) |
| Ключ PPA AmneziaWG | отпечаток 75C9DD72C799870E310542E24166F2C257290828 | `roles/amneziawg/defaults/main.yml:4-6` | проверка вхождения отпечатка (`tasks/main.yml:63-66, 85-88`) | - | - | - | SECDEPS-07 |
| Компилятор Go (только userspace-движок) | 1.25.12 | `roles/awg3_transit/defaults/main.yml:15-22`; `docs/upstream.md:82` | SHA-256 по архитектуре (`roles/awg3_transit/tasks/main.yml:83-95`) | в ветке 1.25.14; поддерживаются 1.26.x и 1.27.x | ветка 1.25 без поддержки; в 1.25.13 исправления безопасности | https://go.dev/doc/devel/release | SECDEPS-10; `GOTOOLCHAIN` и `GOFLAGS` при сборке не заданы (`tasks/main.yml:175-178`) |
| amneziawg-go | v3.1.20260814, коммит 1b86b2ae… | `roles/awg3_transit/defaults/main.yml:23-24`; `docs/upstream.md:78-79` | git по тегу, затем сверка `HEAD` с коммитом (`tasks/main.yml:125-156`); модули Go по `go.sum` | теги v3.1.20260828, v3.1.20261116, v3.1.20261221 | содержание новых тегов не подтверждено | https://github.com/amnezia-vpn/amneziawg-go/tags | SECDEPS-10 |
| amneziawg-tools | v3.1.20260812, коммит ee0f0a9a… | `roles/awg3_transit/defaults/main.yml:25-26`; `docs/upstream.md:80-81` | git по тегу и сверка коммита | закреплён последний тег | - | https://github.com/amnezia-vpn/amneziawg-tools/tags | - |
| wgcf | 2.3.1 | `roles/exit_warp/defaults/main.yml:174-182`; `docs/upstream.md:113-117` | SHA-256 (`roles/exit_warp/tasks/register.yml:20-28`); проверка адреса (`tasks/main.yml:78`) | 2.3.1 | записей нет | https://github.com/ViRb3/wgcf/releases | у задачи загрузки нет `timeout` и повторов, в отличие от остальных (`register.yml:20-28`); повторяет внешний цикл из 3 попыток |
| usque | 4.3.0 (до третьего прохода 4.2.1) | `roles/exit_warp/defaults/main.yml:199-207`; `docs/upstream.md:131-135` | SHA-256 (`roles/exit_warp/tasks/main.yml:261-273`); проверка адреса (`tasks/main.yml:83`) | 5.0.0 (2026-12-13) | записей нет; исправления 4.3.0 вошли, 5.0.0 на рабочем EXIT задерживала пакеты MASQUE и не закреплена | https://github.com/Diniboy1123/usque/releases | SECDEPS-03 (частично); новые выпуски показывает `kalimera-updates` на EXIT |
| ble.sh | коммит d69e4d549a18… | `roles/terminal/defaults/main.yml:4-5`; `docs/upstream.md:97` | git по хэшу коммита, подмодули по записи коммита (`roles/terminal/tasks/main.yml:247-258`); `make install` от root | не проверено | не проверено | - | исполняется в каждой интерактивной оболочке |
| amneziawg-installer (происхождение, запасной список сетей) | коммит 2c86966f59d5… | `THIRD_PARTY_NOTICES.md:7`; `docs/upstream.md:7`; `inventory/example/group_vars/entry.yml:183` | адрес raw.githubusercontent с хэшем коммита | - | - | - | данные, не код |
| Список российских сетей (ipdeny) | без версии | `inventory/example/group_vars/entry.yml:182` | TLS; вид строк и минимум записей (`roles/entry_routing/templates/awg-ru-zone-update.sh.j2:29-37`) | - | - | - | F23: нет ограничения размера |
| actions/checkout | v4.4.0, 11d5960a… | `.github/workflows/validate.yml:17` | закрепление по хэшу | v7.0.1 | - | https://github.com/actions/checkout/releases | SECDEPS-11 |
| actions/setup-python | v5.6.0, a26af69b… | `.github/workflows/validate.yml:22` | закрепление по хэшу | v7.1.0; Node 24 с v6.0.0 | объявлено для Node 20 | https://github.com/actions/setup-python/releases | SECDEPS-11 |
| gitleaks/gitleaks-action | v2.3.9, ff98106e… | `.github/workflows/validate.yml:76` | закрепление по хэшу | v3.0.0 (Node 24) | объявлено для Node 20 | https://github.com/gitleaks/gitleaks-action/releases | SECDEPS-11 |
| Python в CI | 3.12 | `.github/workflows/validate.yml:24` | - | - | - | - | совпадает с Ubuntu 24.04 |
| Исполнитель CI | ubuntu-24.04 | `.github/workflows/validate.yml:15` | - | - | - | - | - |
| Пакеты управляющего узла | без версий | `deploy:51` (python3, python3-venv, openssh-client, openssl, sshpass, ssss); `install.sh:27-29` (git, ca-certificates) | подпись APT Ubuntu | - | - | - | - |
| Пакеты Ubuntu на серверах (nginx, unbound, dnsmasq, certbot, wireguard-tools, fail2ban и другие) | без версий | задачи `apt` ролей | подпись APT Ubuntu; обновляются ночным обслуживанием | - | - | - | в области других аудиторов |

#### Параметры поведения в файлах области

| Параметр | Где задан (файл:строка) | По умолчанию | Единицы | Где применяется | Связанные параметры | Проверка диапазона | Замечание |
|---|---|---|---|---|---|---|---|
| `KALIMERA_VERSION` | `install.sh:5` | v4.0.0 | тег | `git clone --branch` | `VERSION` | сверка с `VERSION` (`install.sh:34-37`) | принимает и имя ветки (SECDEPS-13) |
| `KALIMERA_DIR` | `install.sh:6` | /root/KalimeraWG | путь | каталог установки | `security_controller_repo_path` | нет | - |
| `Acquire::Retries`, `DPkg::Lock::Timeout` | `install.sh:27-29`; `deploy:53-57` | 5; 600 | попытки; секунды | apt при установке | - | нет | - |
| `ANSIBLE_TIMEOUT` | `deploy:118` | 30 | секунды | SSH и запрос sudo | `ansible.cfg` | нет | значение владельца не меняется |
| `ANSIBLE_LOCAL_TEMP` | `deploy:107-111` | /run/kalimera-ansible/tmp | путь | временные файлы Ansible | - | только при root и доступном /run | - |
| срок `_http_get` | `scripts/lib/interactive_deploy.py:9507` | 30 | секунды | GitHub API, PPA | - | нет | повторов нет |
| загрузка пакетов: `timeout`, `retries`, `delay` | `roles/*/tasks/main.yml` (`get_url`) | 30; 3; 10 | секунды; попытки; секунды | sing-box, Xray, Go, usque, ключ PPA | - | нет | у wgcf не заданы |
| `kalimera_package_cache_dir` | `roles/common/tasks/package-seed.yml:32-35` | ~/.local/share/awg-iac/package-cache | путь | копия пакетов на управляющем узле | `kalimera_package_cache_enabled` | вид суммы | имя файла копии - сумма |
| Dependabot: `interval`, `open-pull-requests-limit` | `.github/dependabot.yml:6-8, 12-14` | weekly; 3 | - | pip, github-actions | - | - | SECDEPS-11 |
| `GENERATOR_REVISION` | `roles/front/files/kalimera-front-site.py:51` | 4 | номер | входит в отпечаток настроек сайта: смена пересобирает сайт | - | - | - |
| предел кэша медиа | `roles/front/files/kalimera-front-site.py:6023-6027` | 256 | записей | память сборщика | - | - | - |
| показ расхождений `verify` | `roles/front/files/kalimera-front-site.py:7955` | 20 | строк | вывод проверки сайта | - | - | остальное не печатается и не считается (SECDEPS-12) |
| `title` сайта | `roles/front/files/kalimera-front-site.py:5606-5608`; `roles/front/tasks/main.yml:1326` | пусто | до 60 символов | заголовки страниц | `front_site_title_problem` (`interactive_deploy.py:3899-3906`) | длина и управляющие символы | - |

## Значения, изменённые в ветке fix/audit-20261222

| Параметр | Было | Стало | Где | Находка |
|---|---|---|---|---|
| `ssh_args` Ansible | `-o ControlMaster=auto -o ControlPersist=60s` | то же и `-o ServerAliveInterval=15 -o ServerAliveCountMax=4` | `ansible.cfg`; запуск через туннель - `interactive_deploy.py` | DEPLOY-SUPPORT-01 |
| срок подновления отметки deploy при зависшем шаге | не ограничен | 2700 с без смены задачи (`MARKER_STALL_SECONDS`) | `scripts/lib/deploy_detach.py` | DEPLOY-SUPPORT-01 |
| `TimeoutStartSec` awg-maintenance.service | не задан (бесконечно) | 3 ч | `roles/operations/templates` | OPS-01 |
| `TimeoutStartSec` kalimera-updates.service, awg-server-audit.service | не задан | 15 мин | там же | OPS-01 |
| `TimeoutStartSec` awg-telegram-monitor.service | не задан | 20 мин (монитор сам запускает аудит, у которого 15 мин) | там же | OPS-01, R-08 |
| `TimeoutStartSec` awg-ru-proxy-watch.service | не задан | `max(300, entry_ru_proxy_max_probe_time + 240)` с | `roles/entry_watchdog/templates` | PATH-09, R-09 |
| `TimeoutStartSec` awg-ru-zone-update.service, kalimera-swap.service | не задан | 30 мин | `roles/entry_routing`, `roles/operations` | OPS-01 |
| `TimeoutStartSec` kalimera-dns-warm.service, kalimera-front-subscription.service | не задан | 10 мин | `roles/entry_dns`, `roles/front` | OPS-01 |
| `TimeoutStartSec` awg-local-peer-apply.service, kalimera-front-subscription-sweep.service | не задан | 5 мин | `roles/operations`, `roles/front` | OPS-01 |
| срок сообщений одной проверки переключателя путей | до 45 с на каждое сообщение | 40 с на все сообщения проверки по таймеру (`NOTIFY_BUDGET_SECONDS`); первое сообщение получает не меньше 10 с (`NOTIFY_FLOOR_SECONDS`); команды оператора сроком не ограничены | `kalimera-exit-path.py` | PATH-01, R-13 |
| срок `systemctl start/stop` службы запасного транспорта | 60 с | 20 с (`TRANSPORT_UNIT_TIMEOUT_SECONDS`) | `kalimera-exit-path.py` | PATH-01 |
| зависимость awg-entry-routing от интерфейсов | `Requires=` | `Wants=` | `awg-entry-routing.service.j2` | NET-02 |
| PMTU при неудавшемся измерении | 1280 | действующее значение сервера для серверов, путь до которых уже измерялся (список `/var/lib/awg-iac/mtu-peers`); 1280 на первой установке и для нового или заменённого сервера | `playbooks/site.yml` | DEPLOY-SUPPORT-02, R-10 |
| загрузка списка российских сетей | любой протокол после перенаправления, без предела размера | только HTTPS, не больше 4 МиБ, сеть шире /8 отклоняет список - и при загрузке, и при применении правил | `awg-ru-zone-update.sh.j2`, `awg-entry-routing.sh.j2` | NET-05, F23, R-06 |
| запасной маршрут `unreachable` до адреса EXIT в туннеле | нет | есть для каждого подключённого EXIT, метрика 4294967295; адрес, ушедший из настроек, теряет маршрут (`/run/awg-entry-routing.peers`) | `awg-entry-routing.sh.j2` | NET-01, R-07 |
| повтор применения правил ENTRY при смене интерфейсов | нет | до трёх повторов подряд (`AWG_ROUTING_PASS`) | `awg-entry-routing.sh.j2` | R-01 |
| экран deploy в окне 12-14 строк | шкала хода и путь журнала уходили за край | раздел и задача по одной строке, шкала и путь остаются | `scripts/lib/deploy_progress.py` | R-11 |
| варианты меню «Набор профилей» | AUTO, MAIN, RESERVE, «как у всех» | те же под прежними номерами, затем SPARE и BUCKET (если включены) и «все виды» | `kalimera-menu.py` | UI-01 |
| ожидание замка командой `telegram-test` | 0 с (молчаливый выход) | 90 с | `telegram-monitor.sh.j2` | OPS-07 |
| порядок действий самовосстановления | открытие хранилища перед SSH, UFW, параметрами ядра | после них; всё, что стоит за открытием, при неудаче ждёт, как раньше | `awg-self-heal.sh.j2` | HEALTH-04, R-02 |
| `cryptography` (окружение установщика) | 46.0.3 | 51.0.1 | `requirements.txt`, `requirements.lock` | SECDEPS-02 |
| повтор неотправленного сообщения сторожа WARP | на каждой проверке | через 60 с и дальше вдвое, не больше 600 с (`NOTICE_RETRY_SECONDS`, `NOTICE_RETRY_MAX_SECONDS`) | `kalimera-exit-warp.py` | WARP-01 |
| предел объёма списка российских сетей | нет | `entry_ru_zone_max_addresses` = 60 000 000 адресов (в настоящем списке 45,2 млн) | `roles/entry_routing/defaults/main.yml` | NET-05 |
| предел изменения списка российских сетей | нет | `entry_ru_zone_max_change_percent` = 20 % от последнего принятого списка | там же | NET-05 |
| срок свежести отметки сторожа RU-прокси | 60 с (зашит в двух программах) | `max(60, 3 * период сторожа + срок пробы + 8)` с (`watch_fresh_seconds` в настройках программ) | `kalimera-soax-auto.py`, `kalimera-proxy-refusals.py` | RUPROXY-01 |
| `entry_ru_proxy_watch_interval` | любое число секунд | от 1 до 300 с (проверка роли) | `roles/entry_watchdog/tasks/main.yml` | RUPROXY-01 |
| повтор сохранения хранилища секретов самовосстановлением | не было | в ближайшем цикле, затем не чаще раза в 90 000 с (25 ч) | `awg-self-heal.sh.j2` | HEALTH-08 |
| проверка хранилища службой открытия после загрузки | `verify` | `verify --boot` (обычный файл на месте ссылки - предупреждение) | `unlock.service.j2` | HEALTH-06 |
| `ignoreip` jail sshd | `127.0.0.1/8 ::1`, адрес ENTRY, адрес ENTRY в туннеле | то же и адреса остальных держателей долей (`security_fail2ban_peer_ignoreip`) | оба `fail2ban-sshd.local.j2`, `awg-health`, `server-audit` | HEALTH-07 |
| отметка «интерфейс ждёт перезапуска» | нет | `/run/awg-restart-pending.<интерфейс>` (`awg_restart_pending_marker`) | роли entry, exit, awg3_transit, awg3_mobile; `cleanup.yml` | NET-04, DEPLOY-SUPPORT-03 |
| проверка состояния после отката | один раз | 12 повторов по 5 с | `rollback-entry.yml`, `rollback-exit.yml` | DEPLOY-SUPPORT-04 |
| число серверов в запуске `rollback-exit.yml` | вся группа exit | один (`--limit`) | `rollback-exit.yml` | DEPLOY-SUPPORT-04 |
| ожидание замка `vless-user` | без срока | 180 с (`LOCK_WAIT_SECONDS`) | `vless-user.py.j2` | FRONT-02 |
| обновление списков apt ролью front | `update_cache: true`, `cache_valid_time: 3600` | не обновляет (списки обновляет роль common) | `roles/front/tasks/main.yml` | FRONT-04 |
| проверка CDN в начале роли front | обязательна всегда, имя в сертификате не сверяется | обязательна при первом подключении CDN и при `front_cdn_check_required: true` (запуски с автоматическим откатом); имя сверяется | `roles/front/tasks/main.yml`, `roles/front/defaults/main.yml` | FRONT-05 |
| закрытие канала команд после обрыва до входа | 12 ч после первого обрыва | 15 мин после первого за сутки (`HANDSHAKE_PAUSE_SECONDS` = 900), до суток от первого после второго (`HANDSHAKE_WINDOW_SECONDS` = 86400); нечитаемая отметка - 12 ч | `kalimera-remote.py.j2` | UI-06 |
| память о сервере, молчащем по обоим путям | нет | 120 с (`ROUTE_SILENT_SECONDS`) | `kalimera-remote.py.j2` | UI-07 |
| срок `cascade-check` в установщике | нет | 900 с (`CASCADE_CHECK_TIMEOUT_SECONDS`) | `interactive_deploy.py` | DEPLOY-B-08 |
| срок сохранения списков перед перезагрузкой каскада | нет | 300 с (`LIST_SEAL_TIMEOUT_SECONDS`) | `interactive_deploy.py` | DEPLOY-B-08 |
| проверки SSH установщика | без срока и без проверки связи | 60 с (`SSH_CHECK_TIMEOUT`), `ServerAliveInterval=5`, `ServerAliveCountMax=3` | `interactive_deploy.py` | DEPLOY-B-08 |

Значения, которые видит клиент (MTU профилей, порты, интервалы keepalive, параметры маскировки, XHTTP),
в этой ветке не менялись: перевыпускать профили не нужно.

## Значения, изменённые третьим проходом (2026-12-23)

| Параметр | Было | Стало | Где | Находка |
|---|---|---|---|---|
| срок ухода на запасной транспорт, когда молчит и адрес сервера | 60 с, как при любом молчании туннеля | `entry_exit_path_transport_unreachable_seconds` = 300 с (от 60 до 3600; 60 - прежнее правило); адрес проверяется с 30-й секунды отказа, молчанием считаются две проверки подряд | `roles/entry_exit_path/defaults/main.yml`, `kalimera-exit-path.py` | PATH-03 |
| ранняя проверка прямого транспорта у пути с трафиком | нет | `entry_exit_path_transport_early_retest_seconds` = 0 (выключена; от 60 до 3600 включает) | там же | PATH-03 |
| повтор пройденных проверок настроек монитором Telegram | каждый запуск (60 с) | раз в `awg_telegram_monitor_full_audit_minutes` = 15 минут (от 0 до 60; 0 - каждый запуск); состояние в `/run/awg-server-audit.security` | `roles/operations/defaults/main.yml`, `server-audit.sh.j2`, `telegram-monitor.sh.j2` | OPS-06 |
| параметры клиентских профилей `vpn-user` | в тексте `/usr/local/sbin/vpn-user` | файлы `standard.params`, `old.params`, `mobile.params` в `awg_client_profile_dir` = `/etc/awg/client-profiles` (0600, хранилище секретов) | `roles/operations/templates/client-profile.params.j2`, `vpn-user.sh.j2` | OPS-05 |
| что шлюз администратора выполняет без пароля sudo | любые аргументы разрешённых программ | закрытый список форм просмотра; остальное - под именем `kalimera-admin-password` | `roles/security/templates/kalimera-admin-command.sh.j2` | HEALTH-05 |
| перезапуск службы канала через бакет, включённого командой | после 6 ч и 30 минут без трафика | после 6 ч в паузу 180 с без трафика (`REFRESH_QUIET_SECONDS`); без паузы - через 24 ч (`REFRESH_LIMIT_HOURS`); постоянные программы | `roles/front/files/kalimera-bucket.py` | FRONT-09 |
| файлы, принятые в хранилище секретов | удалялись с диска | перезаписываются нулями блоками по 1 МиБ после того, как снятие имён дошло до диска; заранее открывается до 256 файлов на путь (`WIPE_BLOCK`, `WIPE_HELD_FILES`) | `roles/runtime_secrets/templates/secretctl.py.j2` | F9 |
| sing-box | 1.14.9 | 1.14.11 | `inventory/example/group_vars/entry.yml` | SECDEPS-10 |
| usque | 4.2.1 | 4.3.0 (один день была 5.0.0: на рабочем EXIT её туннель MASQUE задерживал пакеты на секунды) | `roles/exit_warp/defaults/main.yml` | SECDEPS-03 |
| Xray-core на FRONT | v26.10.31 | v26.12.22 | `roles/front/defaults/main.yml` | SECDEPS-10 |
| имя списка правил выхода freedom в конфигурации Xray FRONT | `finalRules` | `firewall` для Xray с v26.12.22, `finalRules` для более ранних - по `front_xray_version`; точечное обновление берёт версию у установленной программы | `roles/front/templates/xray-config.json.j2`, `roles/front/tasks/client-export-update.yml` | - |
| запись прежней версии Xray в inventory при `--update-xray` | удалялась в начале любого запуска, если выпуск закрепил версию не старше | в запуске с `--update-xray` остаётся: по ней команда ставит выпуск с проверкой и к ней возвращает откат; остальные запуски удаляют её, как раньше | `scripts/lib/interactive_deploy.py` | - |
| обмен ключами MASQUE только постквантовый | настройки не было | `exit_warp_masque_require_pq` = false; `true` роль принимает только с usque 5.0.0 и новее, с закреплённой 4.3.0 - отказ | там же | SECDEPS-03 |
| ansible-core | 2.18.18 | 2.21.7 (2026-12-24); управляющему компьютеру нужен Python 3.12 или новее | `requirements.txt`, `requirements.lock` | SECDEPS-01 |
| коллекции `ansible.posix`, `ansible.utils` | 2.1.0, 6.0.0 | 2.2.1, 6.1.1; `community.general` осталась 11.4.0 | `requirements.yml` | SECDEPS-01 |
| переменная окружения `PYTHONWARNINGS` у программ Ansible | как задал владелец | к значению владельца добавляется один фильтр: предупреждение о ключах DSA модуля `ansible._internal._ssh._ssh_agent`; остальные предупреждения видны | `deploy`, `scripts/lib/deploy_progress.py` (`ANSIBLE_DSA_WARNING_FILTER`), `scripts/lib/interactive_deploy.py` (`main`) | SECDEPS-01 |
| кеш фактов Ansible на управляющем узле | файлы `.ansible/facts/ИМЯ` | файлы `.ansible/facts/s1_ИМЯ` (формат ansible-core 2.21); прежние файлы не читаются и остаются на диске | `ansible.cfg` (`fact_caching_connection`) | SECDEPS-01 |

Значения, которые видит клиент, третий проход тоже не менял: перевыпускать профили не нужно.
