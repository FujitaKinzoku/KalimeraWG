<p align="center">
  <a href="README.md"><b>Русский</b></a> ·
  <a href="README.en.md">English</a>
</p>

<h1 align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/hero-ru-mobile.svg">
    <img src="assets/hero-ru.svg" alt="KalimeraWG" width="100%">
  </picture>
</h1>

<p align="center">
  <b>Собственный VPN-каскад на AmneziaWG 3.1 одной командой.</b><br>
  Вход в своей стране, выход за рубежом, российские сайты напрямую.<br>
  Резервный сервер и резервный вход на случай блокировок.
</p>

<p align="center">
  <a href="https://github.com/FujitaKinzoku/KalimeraWG/releases/latest"><img src="https://img.shields.io/github/v/release/FujitaKinzoku/KalimeraWG?color=7B2CBF&label=release" alt="Последний выпуск"></a>
  <a href="https://github.com/FujitaKinzoku/KalimeraWG/actions"><img src="https://img.shields.io/github/actions/workflow/status/FujitaKinzoku/KalimeraWG/validate.yml?label=checks" alt="Проверки"></a>
  <img src="https://img.shields.io/badge/Ubuntu-24.04_LTS-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 24.04 LTS">
  <img src="https://img.shields.io/badge/AmneziaWG-3.1-7B2CBF" alt="AmneziaWG 3.1">
  <img src="https://img.shields.io/badge/Ansible-IaC-EE0000?logo=ansible&logoColor=white" alt="Ansible">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2EA44F" alt="MIT"></a>
</p>

<p align="center">
  <a href="#как-это-работает">Как это работает</a> ·
  <a href="#возможности">Возможности</a> ·
  <a href="#быстрый-старт">Быстрый старт</a> ·
  <a href="#повседневная-работа">Команды</a> ·
  <a href="#документация">Документация</a> ·
  <a href="https://github.com/FujitaKinzoku/KalimeraWG/releases">Выпуски</a>
</p>

---

KalimeraWG - установщик на Ansible, который превращает от двух до четырёх чистых
VPS с Ubuntu 24.04 в готовый VPN-каскад. Вы отвечаете на вопросы установщика и
получаете работающие серверы, первого клиента и команды для повседневной
работы. Править конфиги, `iptables` и `systemd` вручную не нужно.

**Зачем каскад.** Клиент подключается к серверу ENTRY в своей стране: такое
соединение реже блокируют, и оно быстрее. Дальше трафик уходит по отдельному
туннелю на зарубежный EXIT, и сайты видят адрес EXIT. Российские сайты
открываются напрямую с ENTRY, как будто VPN выключен.

**Что будет при блокировке.** Если туннель до EXIT заблокирован, ENTRY сам
ведёт его внутри TLS или переводит трафик на резервный EXIT. Если заблокирован
сам AmneziaWG или оператор включил режим белых списков (открываются только
сайты из разрешённого списка), остаётся FRONT: к нему подключаются по VLESS
напрямую или через облачный CDN.

**Какой адрес видят сайты.** Адрес EXIT, а если включён выход через Cloudflare
WARP - адрес Cloudflare. Тогда адрес, с которым соединяется ENTRY, сайтам не
виден. Пока WARP неисправен, трафик сам выходит напрямую.

## Как это работает

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/cascade-ru-mobile.svg">
    <img src="assets/cascade-ru.svg" alt="Карта каскада KalimeraWG: клиенты, ENTRY, FRONT и облачный CDN перед ним, основной и резервный EXIT; по желанию - ваш SOCKS5-прокси для выбранных российских адресов и выход с EXIT через Cloudflare WARP" width="760">
  </picture>
</p>

Фиолетовым на схеме показано то, что включается по желанию: ваш SOCKS5-прокси
для выбранных российских адресов и выход с EXIT в интернет через Cloudflare
WARP.

| Сервер | Что делает | Нужен |
|---|---|---|
| **ENTRY** | VPS в вашей стране. Принимает клиентов, отвечает на DNS, делит трафик на российский и зарубежный, выбирает путь до EXIT. С него запускается установщик | всегда |
| **EXIT** | VPS за рубежом. Выпускает зарубежный трафик в интернет. Порт туннеля открыт только для адреса ENTRY | всегда |
| **Резервный EXIT** | Вторая зарубежная VPS у другого хостера. Принимает трафик, когда основной EXIT недоступен. До этого его туннель закрыт: это холодный резерв | по желанию |
| **FRONT** | VPS с доменом. Резервный вход по VLESS поверх TLS: снаружи это обычный HTTPS. Клиент подключается напрямую или через облачный CDN, а FRONT передаёт трафик на ENTRY по закрытому служебному соединению (REALITY) | по желанию |

### Три способа подключиться

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/whitelist-cascade-ru-mobile.svg">
    <img src="assets/whitelist-cascade-ru.svg" alt="Три способа подключиться к ENTRY: AmneziaWG, VLESS через FRONT, VLESS через облачный CDN и FRONT" width="760">
  </picture>
</p>

| Путь | Транспорт | Когда нужен |
|---|---|---|
| клиент → ENTRY | AmneziaWG 3.1 на UDP/443; профиль mobile/AWG3+ на UDP/8443 | основной путь, минимум накладных расходов |
| клиент → FRONT → ENTRY | TLS + VLESS/XHTTP на TCP/443 | AmneziaWG заблокирован |
| клиент → CDN → FRONT → ENTRY | TLS + VLESS/XHTTP на TCP/443 | режим белых списков, пока доступен облачный CDN |

После ENTRY маршрут у всех клиентов общий: российские сети и домены выходят
напрямую с ENTRY или через ваш SOCKS5-прокси, всё остальное идёт по туннелю на
EXIT.

Полевой тест подтвердил: при активном режиме белых списков новая сессия
устанавливается по цепочке **облачный CDN → FRONT → ENTRY**. Результат
относится к проверенным сетям, CDN и моменту проверки и не гарантирует
одинаковую работу у всех операторов. Через CDN данные от клиента идут в
заголовках запросов, поэтому отдача ограничена примерно 13 Мбит/с; скачивание
не ограничено. Подробности и настройки CDN:
[docs/front-relay.md](docs/front-relay.md).

### Выход в интернет через Cloudflare WARP

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/warp-ru-mobile.svg">
    <img src="assets/warp-ru.svg" alt="Выход через Cloudflare WARP: трафик клиентов идёт от ENTRY на EXIT и в интернет через туннель WARP, сайты видят адрес Cloudflare; при сбое WARP трафик выходит напрямую, а собственный трафик сервера идёт напрямую всегда" width="760">
  </picture>
</p>

Обычно сайты видят адрес EXIT - тот же, с которым соединяется ENTRY. Выход через
WARP разводит эти два адреса: если адрес, который видят сайты, попадёт под
блокировку, туннель между ENTRY и EXIT это не затронет. Через WARP идут только
трафик клиентов и запросы резолвера EXIT. SSH, туннель до ENTRY, обновления и
Telegram идут с адреса сервера, как раньше.

- Сторож на каждом EXIT проверяет туннель каждые 10 секунд. После двух неудач
  подряд новые соединения выходят напрямую, после 90 секунд проверок без
  задержек возвращаются на WARP. О затяжных перебоях приходит одно сообщение в
  Telegram в начале и одно в конце.
- Если Cloudflare не отвечает серверу по WireGuard, сторож перебирает запасные
  адреса и порты, а через 5 минут на прямом выходе сам пробует второй протокол
  WARP - MASQUE.
- Если WARP работает только на одном из двух EXIT, этот сервер можно сделать
  предпочитаемым командой `exit-path prefer standby`. Автоматическое
  переключение при этом остаётся.

Функция выключена, пока вы её не включите. WARP - сторонняя бесплатная служба с
личной лицензией, и установщик спрашивает согласие с её условиями. Часть сайтов
показывает адресам Cloudflare проверку «вы не робот». Подробнее:
[docs/exit-warp.md](docs/exit-warp.md).

### Что происходит при сбое или блокировке

Каскад сам уводит трафик с неисправного участка. На каждой схеме время идёт
слева направо. Зелёная полоса несёт трафик, красный пунктир - то, что перестало
работать, серый пунктир - то, что закрыто или не используется. Синяя стрелка -
переход трафика.

**Основной EXIT перестал отвечать**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/failover-ru-mobile.svg">
    <img src="assets/failover-ru.svg" alt="Отказ основного EXIT: через 30-40 секунд трафик идёт через резервный EXIT, а после 15 минут устойчивых ответов возвращается на основной" width="760">
  </picture>
</p>

**Прямой туннель до EXIT заблокирован**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-transport-ru-mobile.svg">
    <img src="assets/fail-transport-ru.svg" alt="Прямой туннель по UDP заблокирован: примерно через полторы минуты тот же туннель идёт внутри TLS по TCP" width="760">
  </picture>
</p>

**Путь отвечает, но теряет пакеты**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-loss-ru-mobile.svg">
    <img src="assets/fail-loss-ru.svg" alt="Основной EXIT теряет пакеты: через 10 минут трафик уходит на резервный EXIT и возвращается, когда основной путь 30 минут чист" width="760">
  </picture>
</p>

**Адрес EXIT заблокирован**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-address-ru-mobile.svg">
    <img src="assets/fail-address-ru.svg" alt="Адрес основного EXIT заблокирован: трафик идёт через резервный EXIT, ENTRY называет причину, сервер заменяется одной командой" width="760">
  </picture>
</p>

**Не отвечают оба EXIT**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-both-ru-mobile.svg">
    <img src="assets/fail-both-ru.svg" alt="Не отвечают оба EXIT: зарубежный трафик отклоняется на ENTRY и с его адреса не выходит" width="760">
  </picture>
</p>

**AmneziaWG заблокирован у клиента**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-client-ru-mobile.svg">
    <img src="assets/fail-client-ru.svg" alt="AmneziaWG заблокирован у оператора клиента: клиент включает профиль VLESS и подключается через облачный CDN и FRONT" width="760">
  </picture>
</p>

**WARP перестал отвечать**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-warp-ru-mobile.svg">
    <img src="assets/fail-warp-ru.svg" alt="WARP перестал отвечать: через 10-20 секунд новые соединения выходят с адреса EXIT, после 90 секунд проверок без задержек возвращаются на WARP" width="760">
  </picture>
</p>

**Cloudflare не отвечает серверу по WireGuard**

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-masque-ru-mobile.svg">
    <img src="assets/fail-masque-ru.svg" alt="Cloudflare не отвечает по WireGuard: через 5 минут на прямом выходе сторож пробует второй протокол WARP, MASQUE" width="760">
  </picture>
</p>

| Что случилось | Что делает каскад | Сколько занимает |
|---|---|---|
| Основной EXIT перестал отвечать | переводит зарубежный трафик на резервный EXIT; возвращает после 15 минут устойчивых ответов | 30-40 секунд |
| Прямой туннель до EXIT заблокирован | ведёт тот же туннель внутри TLS по TCP (запасной транспорт) и меняет исходный порт туннеля | около 1,5 минуты |
| Адрес EXIT заблокирован | трафик уже на резервном EXIT; ENTRY называет причину в Telegram, `exit-path status` и `cascade-check`. Сервер заменяется командой `kalimera-deploy --resume --replace-exit` | диагноз - примерно через 5 минут |
| Путь отвечает, но теряет пакеты | уходит на другой путь, если тот чист | 10 минут наблюдения |
| Не отвечают оба EXIT | маршрут не меняется: зарубежный трафик отклоняется и не выходит с адреса ENTRY | сразу |
| AmneziaWG заблокирован у клиента | клиент подключается по VLESS к FRONT, в режиме белых списков - через облачный CDN | профиль выдаётся заранее |
| WARP на EXIT перестал отвечать или данные через него идут с задержкой | новые соединения выходят с адреса EXIT, открытые остаются на своём пути; на WARP трафик возвращается после 90 секунд проверок без задержек, при частых перебоях - через 2-3 минуты. О затяжных перебоях - одно сообщение в Telegram в начале и одно в конце | 10-20 секунд |
| Cloudflare не отвечает серверу по WireGuard или WARP по нему не возвращается | сторож переподключает туннель и через 5 минут на прямом выходе пробует второй протокол WARP - MASQUE | около 5 минут |
| WARP работает только на одном EXIT | `cascade-check` и сообщение в Telegram называют команду, которая делает этот сервер предпочитаемым: `exit-path prefer standby` | одна команда |
| Сервер завис или упало ядро | после сбоя ядра сервер перезагружается сам; зависший перезагружает сторож ядра, если он есть на сервере | от 10 секунд до 2 минут |
| Остановилась служба, пропало правило | сервер сам перезапускает службу или возвращает правило | проверка раз в 5 минут |
| Потерян ENTRY | восстанавливается на новом сервере из зашифрованной копии: `./deploy --restore-entry ФАЙЛ` | вручную |

Строки о резервном EXIT, запасном транспорте, FRONT и выходе через WARP
относятся к каскаду, где они установлены или включены. Резервный EXIT не заменяет ENTRY и не поможет, если протокол
туннеля заблокирован на обоих путях сразу: для этого есть запасной транспорт.
FRONT закрывает другой случай - блокировку AmneziaWG между клиентом и ENTRY.
Подробнее: [docs/standby-exit.md](docs/standby-exit.md),
[docs/fallback-transport.md](docs/fallback-transport.md).

### Обратная проверка: односторонняя ли блокировка

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/reverse-probe-ru-mobile.svg">
    <img src="assets/reverse-probe-ru.svg" alt="Обратная проверка: адрес EXIT закрыт для соединений из России, EXIT сам шлёт запросы на ENTRY, ответы возвращаются - блокировка односторонняя" width="760">
  </picture>
</p>

Когда адрес EXIT заблокирован, соединения из России до него не доходят. Но
блокировка бывает односторонней: соединения, которые начинает сам EXIT,
проходят. Обратная проверка это измеряет и записывает итог в описание отказа.

```bash
kalimera-deploy --resume --enable-reverse-probe
```

- Нужен резервный EXIT. При чистой установке это отдельный вопрос установщика,
  по умолчанию «нет».
- Пока EXIT слышит ENTRY, он молчит. Через 90 секунд тишины он шлёт на ENTRY
  короткие запросы TCP и UDP: первые 10 минут раз в 30-60 секунд, затем раз в
  3-9 минут.
- ENTRY отвечает на запросы и считает их. По второму порту EXIT сообщает, что
  ответ до него дошёл.
- Итог попадает в `exit-path status`, `cascade-check` и сообщение в Telegram:
  запросы доходят и ответы возвращаются; доходят без подтверждения; ничего не
  приходило.
- На EXIT состояние показывает `reverse-probe status`.

Это измерение: маршруты и транспорт оно не меняет. Подробнее:
[docs/reverse-probe.md](docs/reverse-probe.md).

## Возможности

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/features-ru-mobile.svg">
    <img src="assets/features-ru.svg" alt="Шесть главных возможностей KalimeraWG: резервный EXIT, холодный резерв, туннель внутри TLS, маскировка, вход через CDN, секреты только в памяти" width="760">
  </picture>
</p>

| Область | Что вы получаете |
|---|---|
| **Установка** | Один запуск ставит каскад со всем, что защищает от блокировок: резервным EXIT, запасным транспортом, маскировкой размеров пакетов, зарубежным DNS через EXIT. Экран установки показывает шаги, текущую задачу, счёт по серверам, процент выполнения и оставшееся время |
| **Устойчивость к блокировкам** | Резервный EXIT с автоматическим переходом и возвратом, холодный резерв, запасной транспорт внутри TLS, смена исходного порта туннеля, замена основного EXIT одной командой. При отказе пути ENTRY называет причину: блокировка адреса, блокировка туннеля при доступном адресе или сбой сервера |
| **Маскировка** | Полный набор полей AmneziaWG 3.1, своя структура профиля у каждой установки, маскировка размеров пакетов, первый пакет в форме ответа DNS |
| **Резервный вход** | FRONT принимает VLESS/XHTTP напрямую или через облачный CDN. Клиент VLESS подключается только к FRONT или CDN: адреса ENTRY в его профиле нет. В корне домена FRONT может отдавать сайт вместо ответа 404 |
| **Выход в интернет** | По желанию трафик клиентов выходит с EXIT через Cloudflare WARP: сайты видят адрес Cloudflare, а не адрес, с которым соединяется ENTRY. При отказе WARP сторож сам возвращает прямой выход, а если Cloudflare не отвечает по WireGuard - включает второй протокол, MASQUE |
| **Маршрутизация** | Российские сети и домены выходят напрямую с ENTRY или через ваш SOCKS5-прокси, остальное - через EXIT. Списки доменов и адресов меняются одной командой. Если прокси отказал, трафик сам идёт напрямую |
| **DNS без утечек** | Клиентам отвечает только резолвер ENTRY внутри туннеля. Российские имена разрешает российский резолвер по DoT или DoH, зарубежные - резолвер EXIT внутри туннеля или зарубежные серверы DoT |
| **Клиенты** | Профили `balanced`, `performance`, `masking`, `mobile/AWG3+` и `old` для KeeneticOS 4.2-5.0. Внешний порт профиля открыт, только пока у него есть клиенты. MTU всех сегментов и клиентских конфигов согласуется автоматически |
| **Секреты и доступ** | Shamir 2-of-N и AES-256-GCM: открытые конфигурации живут только в RAM. Вход по SSH только по ключу отдельным администратором. Команды, которые раскрывают секреты или передают учётную запись новому серверу, требуют пароль sudo |
| **Без журналов посещений** | journald, Fail2Ban и учёт входов хранятся только в RAM; логи UFW и DNS-запросов, история shell и coredump отключены |
| **Работа без присмотра** | Ночные обновления Ubuntu, еженедельная перезагрузка серверов по одному с предохранителями, самовосстановление, сторож зависания, зашифрованная копия состояния ENTRY на других серверах, сводка и уведомления в Telegram |
| **Контроль** | `cascade-check` проверяет весь каскад одной командой с итогом OK / WARN / FAIL. `awg-health`, `server-audit` и `kalimera-updates` показывают состояние сервера и новые версии с командой установки. Все команды выводят состояние в одном стиле: разделы и итог одной рамкой внизу |

Что включено сразу, а что включается командой `kalimera-deploy --resume` с
флагом. «Общий вопрос» - один вопрос установщика сразу о нескольких функциях:

| Функция | Чистая установка | Работающий каскад |
|---|---|---|
| Резервный EXIT | вопрос установщика, по умолчанию «да» | `--enable-standby-exit` |
| Третий EXIT: ещё один резерв, выбор из трёх серверов | вопрос установщика после резервного, по умолчанию «нет» | `--enable-third-exit` |
| Холодный резерв | вместе с резервным EXIT; отказаться можно в общем вопросе | включается сам; выключить: `--disable-cold-standby` |
| Запасной транспорт внутри TLS | вопрос установщика, по умолчанию «да» | `--enable-fallback-transport` |
| Уход с пути, который теряет пакеты | общий вопрос установщика, по умолчанию «да»; только с резервным EXIT | `--enable-loss-switch` |
| Выбор самого быстрого и устойчивого пути до EXIT | тот же общий вопрос, по умолчанию «да»; только с резервным EXIT | `--enable-fastest-path` |
| Маскировка размеров пакетов | тот же общий вопрос, по умолчанию «да» | `--enable-size-masking` |
| Зарубежный DNS через резолвер EXIT | тот же общий вопрос, по умолчанию «да» | `--enable-dns-via-exit` |
| Первый пакет в форме ответа DNS | всегда | `--enable-dns-signature` |
| Выход EXIT в интернет через Cloudflare WARP | отдельный вопрос установщика, по умолчанию «нет»: нужно согласие с условиями Cloudflare | `--enable-exit-warp` |
| Zero Trust для WARP: WireGuard через вашу организацию Cloudflare, запасной - MASQUE (`exit-warp account` на EXIT) | только командой, с согласием и сервисным токеном организации | `--enable-warp-zero-trust` |
| Обратная проверка: запросы EXIT к ENTRY, пока ENTRY не слышен (команда `reverse-probe status` на EXIT) | отдельный вопрос установщика, по умолчанию «нет»; только с резервным EXIT | `--enable-reverse-probe` |
| Обход отказов SOAX: сайт, которому SOAX отказывает, идёт напрямую с ENTRY (команда `ru-proxy refused`) | вместе с RU-прокси | включается сам; выключить: `--disable-proxy-refusal-fallback` |

### Чего KalimeraWG не делает

- Не обещает анонимность и не защищает от целевой слежки.
- Не гарантирует обход любой блокировки. Оператор может сменить политику в
  любой момент, а FRONT остаётся аварийным путём, а не универсальным решением.
- Не ставит веб-панель и не открывает лишних портов. Управление только по SSH.
- Не хранит журналы посещений и не кладёт клиентские конфиги в Git или CI.
- Не обновляет AmneziaWG, Xray и sing-box сам. Он сообщает о новых версиях, но
  ставит их только по вашей команде.

## Быстрый старт

### 1. Подготовьте серверы

| | Что нужно |
|---|---|
| **ENTRY** | VPS в вашей стране с публичным IPv4. На нём запускается установщик |
| **EXIT** | зарубежная VPS с публичным IPv4 |
| **Резервный EXIT** | по желанию: вторая зарубежная VPS у другого хостера. Для запасного транспорта - по одному доменному имени с A-записью на адрес каждого EXIT |
| **FRONT** | по желанию: VPS с публичным IPv4 и доменом, A-запись которого указывает на этот сервер |
| **Система** | чистая Ubuntu 24.04 LTS на всех серверах |
| **Доступ** | к EXIT и FRONT: SSH-вход **по паролю** под root или под пользователем с `sudo` |
| **Время** | 20-40 минут для ENTRY + EXIT + FRONT; с резервным EXIT и запасным транспортом дольше, пока не измерялось |

Установщик ставит свой ключ на EXIT и FRONT через вход по паролю, а в конце сам
закрывает и root, и пароли. На ENTRY пароль не нужен: установка идёт локально
от root.

<details>
<summary><b>У сервера только пользователь с ключом, без пароля (типично для облаков)</b></summary>

Временно разрешите root вход по паролю. Под своим пользователем выполните:

```bash
sudo passwd root
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' | sudo tee /etc/ssh/sshd_config.d/01-bootstrap.conf
sudo sshd -t && sudo systemctl restart ssh
```

Не закрывая сессию, проверьте вход `ssh root@IP` по паролю с другого
компьютера. После установки удалите временный файл:

```bash
sudo rm /etc/ssh/sshd_config.d/01-bootstrap.conf && sudo systemctl restart ssh
```

Настройки установщика к тому времени уже действуют и перекрывают этот файл.

</details>

<details>
<summary><b>Подготовка CDN (только для FRONT через CDN)</b></summary>

1. A-запись домена источника, например `example.com`, указывает на FRONT.
2. CDN-ресурс: источник по HTTPS на этот домен, заголовок Host и SNI равны
   домену источника, кеширование выключено, разрешён метод GET.
3. Публичный домен CDN-ресурса, например `cdn.example.com`, указан в DNS по
   инструкции провайдера CDN.

</details>

### 2. Запустите установщик

На ENTRY от root (`sudo -i`, если вы вошли обычным пользователем):

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v3.12.1/install.sh | bash
```

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/terminal-install-mobile.svg">
    <img src="assets/terminal-install.svg" alt="Терминал: установщик запущен одной командой, экран показывает шаги, текущую задачу, серверы, процент и оставшееся время" width="760">
  </picture>
</p>

Команда устанавливает закреплённый выпуск `v3.12.1`, а не текущее состояние
ветки `main`. Установщик спросит адреса и SSH-порты серверов, ваш публичный
SSH-ключ, режим маршрута для российского трафика, DNS, а также нужны ли
резервный EXIT, запасной транспорт, FRONT, SOCKS5 и Telegram. Адреса EXIT и
FRONT указывайте как IPv4, а не DNS-имена. Закрытый ключ вводить нельзя. Всё
выбранное ставится этим же запуском. Подробнее:
[docs/interactive-deploy.md](docs/interactive-deploy.md).

<details>
<summary><b>Установка через Git с предварительным просмотром кода</b></summary>

```bash
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y git
git clone --branch v3.12.1 --depth 1 \
  https://github.com/FujitaKinzoku/KalimeraWG.git /root/KalimeraWG
cd /root/KalimeraWG
./deploy
```

</details>

Если установка прервалась, продолжите её с того же места:

```bash
cd /root/KalimeraWG && ./deploy --resume
```

### 3. Подключитесь

В конце установщик один раз покажет постоянные пароли учётных записей
`kalimera` и `root` каждого сервера. Сохраните их в менеджере паролей: повторно
они не показываются, а пароль `kalimera` спрашивает `sudo`.

Первого клиента установщик уже создал под именем, которое вы указали (по
умолчанию `vpn-user`). Конфиг AmneziaWG импортируется в приложение AmneziaVPN
или AmneziaWG и в роутер KeeneticOS, профиль VLESS - в клиент на Xray-core.

```bash
vpn-user list              # клиенты и порты профилей
vpn-user export ИМЯ        # конфиг клиента
vpn-user phone mobile      # новый клиент с профилем mobile/AWG3+
vless-user export initial  # первый VLESS-профиль; на ENTRY команда выполняется на FRONT
```

### 4. Проверьте

На ENTRY одна команда проверяет весь каскад: серверы, связи, DNS и CDN.

```bash
cascade-check
```

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/terminal-check-mobile.svg">
    <img src="assets/terminal-check.svg" alt="Терминал: cascade-check показывает итог по каждому серверу и по каскаду - OK, WARN и FAIL" width="760">
  </picture>
</p>

Ожидаемый итог: `FAIL 0`. На отдельном сервере то же показывают
`awg-health --strict` и `server-audit`.

### 5. Сохраните ключ восстановления

> [!IMPORTANT]
> Сохраните ключ восстановления вне серверов каскада: на ENTRY
> `controller-backup key`. Без него зашифрованную копию состояния не открыть
> никому, и потерянный ENTRY придётся ставить заново.

## Повседневная работа

После установки входите на серверы как `kalimera`. Команды проекта работают
без `sudo` и без пароля; пароль sudo спросят только команды, которые раскрывают
секреты или передают учётную запись новому серверу. При входе каждый сервер
показывает короткий экран состояния: серверы каскада, пути и итог
самодиагностики; полный экран - `kalimera-status`.

Команды помнить не нужно: `kalimera` открывает меню действий. Задача выбирается
из списка (устройства, сайты и маршруты, выход в интернет, обновления, функции
каскада), параметры меню спрашивает само и показывает команду, которую
выполняет. Весь каскад управляется с ENTRY: команды FRONT и EXIT (`vless-user`,
`exit-warp`, `kalimera-on front|exit КОМАНДА`) вводятся там же и выполняются на
нужном сервере - просмотр без пароля, изменения и выдача профилей с паролем
sudo. Подробно: [docs/terminal.md](docs/terminal.md).

Установщик после установки вызывается на ENTRY командой `kalimera-deploy`: это
тот же `./deploy`, запущенный через `sudo`. Полная справка: `kalimera-help`.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/terminal-status-mobile.svg">
    <img src="assets/terminal-status.svg" alt="Терминал: команда kalimera показывает место сервера в каскаде, выход в интернет, схему работы, защиту и итог самодиагностики одной рамкой внизу" width="760">
  </picture>
</p>

Набор строк и команд зависит от роли сервера и включённых функций: на ENTRY,
EXIT и FRONT экран свой.

| Задача | Команды |
|---|---|
| Проверить весь каскад (на ENTRY) | `cascade-check` |
| Состояние сервера | `kalimera-status`, `awg-health --strict`, `server-audit` |
| Клиенты AmneziaWG | `vpn-user ИМЯ ПРОФИЛЬ`, `vpn-user list`, `vpn-user export ИМЯ`, `vpn-user delete ИМЯ` |
| Клиенты VLESS (на FRONT) | `vless-user create ИМЯ... cdn`, `list`, `export`, `delete ИМЯ... --yes`; профиль обновляется сам: `vless-user subscription ИМЯ...`; резерв многим устройствам: `vless-user bundle` / `bundle-import`; кто скачал нынешнюю версию подписки: `vless-user status`; набор профилей: `vless-user profiles` |
| Маршруты доменов | `ru-domain add`, `se-domain add`, `entry-domain add` (и для клиентов VLESS) |
| Пути до EXIT (на ENTRY) | `exit-path status`, `exit-path check`, `exit-path drill` |
| Выход через WARP (на EXIT) | `exit-warp status`, `exit-warp check`, `exit-warp off`, `exit-warp on`, `exit-warp transport masque|wireguard|auto` |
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

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/terminal-warp-mobile.svg">
    <img src="assets/terminal-warp.svg" alt="Терминал: exit-warp status показывает, что трафик выходит через WARP, проверки туннеля, последние переключения и итог в рамке" width="760">
  </picture>
</p>

<details>
<summary><b>Остальные команды</b></summary>

| Задача | Команды |
|---|---|
| Самовосстановление | `self-heal status`: итог за неделю, что исправлено и что нет; `self-heal run`, `self-heal off`, `self-heal on` |
| Клиенты VLESS (на FRONT) | один профиль на несколько каскадов: `vless-user auto ИМЯ ФАЙЛ`, см. [docs/front-relay.md](docs/front-relay.md); домены напрямую с телефона, мимо каскада (госуслуги, банки, объёмный трафик): `vless-user export ИМЯ --direct gov,banks`, список ведёт `client-direct` на ENTRY (`add`, `exclude`), см. [docs/interactive-deploy.md](docs/interactive-deploy.md#сайты-напрямую-с-телефона-client-direct); свой список одного устройства: `vless-user direct ИМЯ`; подписка внутри туннеля, см. [docs/front-relay.md](docs/front-relay.md#подписка-профиль-обновляется-сам) |
| Сайты мимо WARP (на ENTRY) | `warp-bypass add ДОМЕН`: EXIT выпускает сайт со своего адреса, мимо Cloudflare WARP, см. [docs/exit-warp.md](docs/exit-warp.md) |
| Российский прокси | `ru-proxy`, `ru-proxy-set`, `ru-direct-ports`; только выбранные адреса через прокси: `proxy-domain add`, `proxy-address add`; трекеры и проверки адреса одной командой: `proxy-trackers apply`, см. [docs/interactive-deploy.md](docs/interactive-deploy.md#трекеры-и-проверки-адреса-proxy-trackers); трафик через прокси по доменам: `ru-proxy traffic`, см. [docs/proxy-traffic.md](docs/proxy-traffic.md); сайты, которым SOAX отказывает по своим правилам, сами идут напрямую с ENTRY: `ru-proxy refused`, проверка без изменений: `proxy-trackers check`, см. [docs/proxy-refusals.md](docs/proxy-refusals.md) |
| Автонастройка SOAX | `kalimera-deploy --resume --enable-soax-auto`: постоянная сессия SOAX с городом и оператором и запасными уровнями; `soax-auto status`, `soax-auto locations`; баланс аккаунта и на сколько хватит: `soax-auto balance`, о низком остатке - сообщение в Telegram; отдельный пакет SOAX для каждого каскада - тот же запуск с ключом администратора, см. [docs/soax-auto.md](docs/soax-auto.md) и [docs/soax-package.md](docs/soax-package.md) |
| Включение функций | флаги устойчивости - в таблице раздела «Возможности»; кроме них `kalimera-deploy --resume --enable-ru-proxy`, `--enable-telegram`, `--enable-front-site`. Выключение: те же имена с `--disable-`. `--enable-standby-exit` спросит пароль sudo. Несколько флагов можно указать в одном запуске: `kalimera-deploy --resume --enable-exit-warp --enable-reverse-probe`; что включено и что можно включить, показывает раздел «КОМПОНЕНТЫ» на экране `kalimera-status` и раздел «Функции каскада» меню `kalimera` |
| Пути до EXIT (на ENTRY) | `exit-path use standby`, `exit-path use primary`, `exit-path auto`, `exit-path speed`; поменять серверы ролями без выключения автоматики: `exit-path prefer standby`, обратно `exit-path prefer primary`; запасной транспорт: `exit-path transport-drill`, `exit-path retest` |
| Замена основного EXIT | `kalimera-deploy --resume --replace-exit` (спросит пароль sudo) |
| Замена FRONT | `kalimera-deploy --resume --replace-front` (спросит пароль sudo), затем `--commit-front-replacement` |
| DNS | `dns-status`, `dot-switch`, `doh-switch` |
| Безопасность | `fail2ban-client status sshd`, `f2b-reset`, `ssh-key-audit status`, `telegram-test` |
| Обслуживание | `maintenance`, `update-all` |
| Время обслуживания (только ENTRY) | `maintenance-time 02:20 Asia/Manila`, `maintenance-time show` |
| Перезагрузка каскада (только ENTRY) | `cascade-reboot`: проверка без перезагрузки; `cascade-reboot --yes`; `cascade-reboot status`; `cascade-reboot auto on`, `auto off` |
| Плановые работы на сервере | на ENTRY: `cascade-maintenance start exit --minutes 45` (проверка, увод трафика с EXIT, пауза оповещений; спросит пароль sudo), `cascade-maintenance`, `cascade-maintenance finish`; см. [docs/operations.md](docs/operations.md#плановые-работы-на-сервере) |
| Что действует и откуда | `kalimera-settings`: значения конфигурации каскада и местные изменения на сервере; на ENTRY `kalimera-settings layers` - настройки по слоям «каскад, роль, сервер»; см. [docs/settings.md](docs/settings.md) |
| Копия состояния контроллера | на ENTRY: `controller-backup`, `controller-backup key` (спросит пароль sudo); на EXIT или FRONT: `controller-backup export > controller.kbk` |
| Обновления компонентов | `kalimera-updates install kernel`, `kalimera-deploy --resume --update-amneziawg`, `--update-xray`, `--update-sing-box` |

Прокси и Telegram-уведомления можно включить позже, на работающем каскаде:
`kalimera-deploy --resume --enable-ru-proxy` спросит адрес SOCKS5 и что через
него направлять - весь российский трафик или только списки `proxy-domain` и
`proxy-address`. Ключи и клиентские конфиги при этом не меняются.

</details>

### Клиентские профили

| Профиль | Для чего | Интерфейс |
|---|---|---|
| `balanced` | рекомендуемый вариант для большинства устройств | `awg0`, UDP/443 |
| `performance` | минимум накладных расходов, максимум скорости | `awg0` |
| `masking` | максимальный набор параметров маскировки | `awg0` |
| `mobile/AWG3+` | полный профиль AWG 3.1 для AmneziaVPN 5.0.1.5 и новее и для AmneziaWG с поддержкой AWG 3.1 (iOS и macOS 3.1.4+) | `awg-mobile`, UDP/8443 |
| `old` | KeeneticOS 4.2-5.0 | `awg-old` |

### Обновление выпуска

```bash
sudo git --no-pager -C /root/KalimeraWG fetch origin --tags --force
sudo git --no-pager -C /root/KalimeraWG switch --detach v3.12.1
kalimera-deploy --resume
```

Перед обновлением прочитайте
[описание выпуска](https://github.com/FujitaKinzoku/KalimeraWG/releases): в
некоторых выпусках нужно заново выдать клиентские профили. AmneziaWG, Xray и
sing-box обновляются отдельными командами с проверкой и откатом.
`sudo` спросит пароль `kalimera`, показанный в конце установки.

## Безопасность

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/secrets-ru-mobile.svg">
    <img src="assets/secrets-ru.svg" alt="Секреты открываются только в памяти: на диске зашифрованный пакет и одна доля ключа, вторая доля приходит от другого сервера при загрузке" width="760">
  </picture>
</p>

| Область | Как защищено |
|---|---|
| Секреты | Ansible Vault, `no_log`, права `0600`; на серверах Shamir 2-of-N и AES-256-GCM, открытые данные только в `/run` |
| Загрузка | службы ждут кворума долей и проверяют закреплённые SSH host keys; изменённый пакет секретов не запускается |
| SSH | `kalimera` по ключу, root закрыт, проверка нового доступа до закрытия старого порта |
| Привилегии | команды проекта через ограниченный список без пароля; `controller-backup key`, `--replace-exit`, `--replace-front`, `--enable-standby-exit` и полный `sudo` требуют пароль |
| Firewall | UFW с запретом по умолчанию; порт туннеля EXIT открыт только для адреса ENTRY, а из двух транспортов туннеля открыт один |
| Утечки | зарубежный трафик не выходит с адреса ENTRY, даже если туннель до EXIT пропал; клиенты не имеют доступа друг к другу и к частным сетям за серверами |
| Память | подкачка на диске выключается сама, если серверу хватает памяти (от 900 МБ): через неё секреты из RAM попали бы на диск |
| Обновления | проверка кандидатов, фиксация версий и автоматический откат |
| Репозиторий | Gitleaks, собственный поиск секретов, проверки YAML, Ansible, Shell и Python в CI |

Модель угроз и правила сообщения об уязвимостях: [SECURITY.md](SECURITY.md),
[docs/security-boundary.md](docs/security-boundary.md) и
[docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md).

## Работа без присмотра

Каскад рассчитан на то, чтобы месяцами работать без входа на серверы.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/autopilot-ru-mobile.svg">
    <img src="assets/autopilot-ru.svg" alt="Что каскад делает сам: проверка пути каждые 10 секунд, сердцебиение резерва, самовосстановление, ночные обновления, еженедельная перезагрузка и сводка" width="760">
  </picture>
</p>

| Что | Когда | Как |
|---|---|---|
| Путь до EXIT | каждые 10 секунд | ENTRY проверяет туннель и сам меняет путь или транспорт |
| Резервный EXIT | сердцебиение раз в 3-9 минут, проверка туннеля раз в 2-6 часов | холодный резерв: интервалы случайные, туннель открывается сам при отказе действующего пути |
| Локальные неисправности | каждые 5 минут | самовосстановление: исправление для той проверки, которая не прошла |
| Обновления Ubuntu и новое ядро | каждую ночь | прерванная установка пакетов завершается сама |
| Перезагрузка после обновления | раз в неделю | ENTRY перезагружает серверы по одному и проверяет каскад после каждого; перезагрузка не начинается, если сервер может после неё не подняться |
| Сбой или зависание ядра | от 10 секунд до 2 минут | после сбоя ядра сервер перезагружается сам; зависшую систему перезагружает сторож, если он есть в ядре |
| Копия состояния ENTRY | раз в сутки и после deploy | зашифрованный файл на EXIT и FRONT: по нему ENTRY восстанавливается на новом сервере |
| Сертификаты и домен FRONT | раз в сутки | срок виден в `cascade-check`; заранее приходит сообщение в Telegram |
| Сводка в Telegram | раз в неделю | состояние каскада, счёт самовосстановления, новые версии |

Предохранители перезагрузки, обновление компонентов, отказы самого сервера и
восстановление ENTRY на новом сервере описаны в
[docs/operations.md](docs/operations.md).


## Что проверено

| Контур | Что проверено |
|---|---|
| Ubuntu 24.04 LTS | чистая установка ENTRY + EXIT + FRONT на реальных VPS, перезагрузка, строгий аудит |
| ENTRY-EXIT | handshake AWG 3.1 на модуле ядра, согласованный MTU, восстановление после перезагрузки |
| Резервный EXIT | переход на резервный сервер и возврат при настоящем отказе прямого транспорта; холодный резерв: закрытие и открытие туннеля, сердцебиение |
| Запасной транспорт | учебный переход туннеля внутрь TLS и обратно |
| mobile/AWG3+ | полный профиль AWG 3.1, реальные подключения клиентов, роутер KeeneticOS |
| KeeneticOS | профили `balanced` и `old` |
| Российский SOCKS5 | TCP/UDP, watchdog, автоматический переход на прямой маршрут и восстановление |
| Облачный CDN | чистая установка и рабочие VLESS-подключения через CDN у двух провайдеров |
| Белые списки | новая сессия через облачный CDN → FRONT → ENTRY |
| Выход через WARP | включение на работающем каскаде, туннель WireGuard на обоих EXIT, перебор запасных адресов Cloudflare (одному серверу ответил только запасной), ручное выключение и включение |
| Экран deploy и команды | новый экран deploy и единый стиль вывода команд на работающем каскаде |

На настоящих серверах пока не выполнялись: чистая установка со всеми функциями
одним запуском, замена основного EXIT, восстановление ENTRY целиком, переход на
холодный резерв при настоящем отказе, определение причины отказа и смена
исходного порта, уход с пути при настоящих потерях пакетов, команды отключения
функций (`--disable-...`), переход на второй протокол WARP (MASQUE), отказ WARP
под трафиком, команда `exit-path prefer`, обратная проверка при настоящем отказе
пути. Таблица фиксирует пройденные сценарии и не гарантирует
одинаковое поведение у всех операторов, хостингов и версий клиентов.

## Документация

| Документ | О чём |
|---|---|
| [docs/interactive-deploy.md](docs/interactive-deploy.md) | этапы установки и ответы установщику |
| [docs/standby-exit.md](docs/standby-exit.md) | резервный EXIT, холодный резерв, причина отказа пути, замена основного EXIT |
| [docs/fallback-transport.md](docs/fallback-transport.md) | запасной транспорт туннеля внутри TLS |
| [docs/exit-warp.md](docs/exit-warp.md) | выход EXIT в интернет через Cloudflare WARP и возврат на прямой выход при его отказе |
| [docs/reverse-probe.md](docs/reverse-probe.md) | обратная проверка: доходят ли до ENTRY соединения, которые начинает EXIT, когда его адрес заблокирован |
| [docs/front-relay.md](docs/front-relay.md) | FRONT, CDN и режим белых списков |
| [docs/awg3.md](docs/awg3.md) | туннель ENTRY-EXIT на AWG 3.1, маскировка размеров пакетов и первый пакет перед рукопожатием |
| [docs/dns.md](docs/dns.md) | DNS каскада и зарубежные имена через резолвер EXIT |
| [docs/operations.md](docs/operations.md) | обновления, работа без присмотра, отказы сервера, восстановление ENTRY |
| [docs/security-boundary.md](docs/security-boundary.md) | секреты, firewall и границы доверия |
| [docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md) | хранилище секретов на серверах |
| [docs/terminal.md](docs/terminal.md) | интерфейс терминала и справка |
| [docs/acceptance.md](docs/acceptance.md) | приёмочная проверка |
| [docs/upstream.md](docs/upstream.md) | закреплённые версии сторонних компонентов |
| [CHANGELOG.md](CHANGELOG.md) | история выпусков |

## Выпуски

Текущий выпуск - **v3.12.1**: выход в интернет через Cloudflare WARP с
автоматическим возвратом на прямой, предпочитаемый путь до EXIT, обратная
проверка, новый экран deploy и единый стиль вывода команд.
Описания всех выпусков - на странице
[Releases](https://github.com/FujitaKinzoku/KalimeraWG/releases), полная
история - в [CHANGELOG.md](CHANGELOG.md).

## Ответственное использование

KalimeraWG не гарантирует анонимность, репутацию IP-адресов, доступность
внешнего прокси или отсутствие блокировок. После выхода из VPN незашифрованный
протокол остаётся незашифрованным. Вы отвечаете за законность использования и
соблюдение правил хостинга, прокси-провайдера и сетей, к которым подключаетесь.

KalimeraWG не является официальным проектом Amnezia VPN. Сторонние компоненты и
их лицензии перечислены в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Проект распространяется по лицензии [MIT](LICENSE).
