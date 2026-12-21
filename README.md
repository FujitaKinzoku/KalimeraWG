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
  <b>Свои серверы, маршрут и транспорт под условия сети,<br>
  управление всей цепочкой из одного меню.</b>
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
  <a href="#быстрый-старт">Быстрый старт</a> ·
  <a href="#модули-под-ваши-условия">Модули</a> ·
  <a href="#архитектура">Архитектура</a> ·
  <a href="#отказоустойчивость-смена-маршрута-и-транспорта">Отказоустойчивость</a> ·
  <a href="#выход-в-интернет-warp-и-zero-trust">WARP и Zero Trust</a> ·
  <a href="#российский-трафик-прокси-soax">SOAX</a> ·
  <a href="#централизованное-управление">Управление</a> ·
  <a href="#документация">Документация</a>
</p>

---

KalimeraWG - специализированная платформа управления распределённой сетевой
инфраструктурой. Она объединяет от двух до пяти ваших серверов в одну систему и
ведёт её после установки: выбирает маршрут и транспорт, замечает и устраняет
неисправности, применяет одну конфигурацию ко всем серверам и показывает
состояние всей цепочки в одном меню.

Это не каскад с раз и навсегда заданной схемой. Основа - вход в своей стране
(ENTRY) и выход за рубежом (EXIT). Остальное - модули, которые включаются под
конкретные условия: до трёх EXIT с выбором самого быстрого пути, туннель внутри
TLS, запасной вход через облачный CDN, выход через Cloudflare WARP или свою
организацию Zero Trust, российский прокси SOAX. Модуль добавляется на работающей
системе одной командой, без переустановки.

Устройства подключаются по AmneziaWG 3.1 или VLESS. Российские сайты открываются
напрямую, остальной трафик идёт через EXIT. Веб-панели и агентов на серверах нет:
управление идёт по SSH с ENTRY.

## Быстрый старт

| | Что нужно |
|---|---|
| **ENTRY** | VPS в вашей стране с публичным IPv4. С него запускается установщик и ведётся управление |
| **EXIT** | зарубежная VPS с публичным IPv4; по желанию ещё одна или две у других хостеров |
| **FRONT** | по желанию: VPS с доменом для запасного входа по TLS |
| **Система** | чистая Ubuntu 24.04 LTS на всех серверах |
| **Доступ** | к EXIT и FRONT - SSH **по паролю** под root или пользователем с `sudo`; в конце установщик оставляет только вход по ключу |

### Если на сервере только ключ или закрыт вход root

Облачные VPS часто пускают только обычного пользователя по ключу. Установщику на
время установки нужен вход по паролю. На таком EXIT или FRONT выполните под своим
пользователем:

```bash
sudo passwd root
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' | sudo tee /etc/ssh/sshd_config.d/01-bootstrap.conf
sudo sshd -t && sudo systemctl restart ssh
```

Не закрывая сессию, проверьте вход `ssh root@IP` по паролю с другого компьютера.
После установки удалите временный файл (настройки установщика к тому времени уже
перекрывают его, вход по паролю закрыт):

```bash
sudo rm /etc/ssh/sshd_config.d/01-bootstrap.conf && sudo systemctl restart ssh
```

На ENTRY это не нужно: установка идёт там локально, от root (`sudo -i`, если вы
вошли обычным пользователем).

### Запуск

На ENTRY от root:

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v4.0.0/install.sh | bash
```

Команда ставит закреплённый выпуск `v4.0.0`. Установщик спрашивает адреса
серверов, ваш публичный SSH-ключ и состав каскада, затем настраивает все серверы
одним запуском: 20-40 минут для ENTRY, EXIT и FRONT. Если SSH оборвался, deploy
продолжается сам: вернуться к нему - `kalimera-deploy --attach`, продолжить
прерванную установку - `./deploy --resume`.

<details>
<summary><b>Установка через Git с предварительным просмотром кода</b></summary>

```bash
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y git
git clone --branch v4.0.0 --depth 1 \
  https://github.com/FujitaKinzoku/KalimeraWG.git /root/KalimeraWG
cd /root/KalimeraWG
./deploy
```

</details>

<details>
<summary><b>Подготовка CDN (только для FRONT через CDN)</b></summary>

1. A-запись домена источника, например `example.com`, указывает на FRONT.
2. CDN-ресурс: источник по HTTPS на этот домен, заголовок Host и SNI равны
   домену источника, кеширование выключено, разрешён метод GET.
3. Публичный домен CDN-ресурса, например `cdn.example.com`, указан в DNS по
   инструкции провайдера CDN.

</details>

### После установки

Войдите на ENTRY как `kalimera`:

```bash
kalimera               # меню: состояние каскада и все действия
cascade-check          # проверка всех серверов; ожидаемый итог - FAIL 0
vpn-user phone mobile  # новое устройство AmneziaWG
controller-backup key  # ключ восстановления: сохраните его вне серверов
```

> [!IMPORTANT]
> Без ключа восстановления зашифрованную копию состояния не открыть никому, и
> потерянный ENTRY придётся ставить заново.

Подробнее: [docs/install.md](docs/install.md) - подготовка и первые устройства,
[docs/interactive-deploy.md](docs/interactive-deploy.md) - вопросы установщика.

## Особенности

| Особенность | Что это даёт |
|---|---|
| **Маршрут выбирается по измерениям** | Переключатель сравнивает задержку, потери и скорость до трёх EXIT и держит трафик на самом быстром из устойчивых. Решение принимается по нескольким кругам замеров, поэтому трафик не мечется |
| **Отказ не останавливает связь** | У каждого звена есть замена: другой EXIT, другой транспорт, другой протокол WARP, прямой выход, другой вход. Переход идёт сам, возврат - тоже |
| **Утечек при отказе нет** | Если не отвечает ни один EXIT, зарубежный трафик отклоняется, а не выходит с адреса ENTRY. DNS клиентам отвечает только резолвер каскада |
| **Запасной вход выглядит как обычный сайт** | FRONT принимает VLESS поверх TLS напрямую или через облачный CDN, в корне домена может открываться сайт |
| **Серверы работают как одна система** | Одна конфигурация с ревизией, одна карта каскада, команды любого сервера вводятся на ENTRY, журнал операций |
| **Каскад обслуживает себя сам** | Самовосстановление, ночные обновления, перезагрузка серверов по одному с предохранителями, диагноз отказа в Telegram |
| **Профили обновляются без участия человека** | Подписка VLESS внутри туннеля: наборы AUTO, MAIN и RESERVE, второй каскад как запасной, свой список «напрямую» у устройства |
| **Серверы не хранят лишнего** | Открытые секреты только в памяти, журналы посещений не ведутся, вход по SSH только по ключу |

Чего KalimeraWG не делает: не обещает анонимность и обход любой блокировки, не
ставит веб-панель и не обновляет AmneziaWG, Xray и sing-box без вашей команды.

## Модули под ваши условия

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/modules-ru-mobile.svg">
    <img src="assets/modules-ru.svg" alt="Модули KalimeraWG: вход устройств, пути до EXIT, выход в интернет, российский трафик, DNS и маскировка, управление и обслуживание; часть есть сразу, остальное включается по желанию" width="760">
  </picture>
</p>

| Ваши условия | Что включить |
|---|---|
| Нужен свой выход за рубежом, российские сайты - напрямую | основа: ENTRY и один EXIT |
| Вечером скорость падает, хостер ненадёжен | резервный и третий EXIT у других хостеров, самый быстрый путь |
| UDP между серверами блокируют | запасной транспорт: тот же туннель внутри TLS |
| Оператор связи блокирует AmneziaWG | FRONT: вход по VLESS поверх TLS |
| Режим белых списков | FRONT за облачным CDN |
| Сайты не должны видеть адрес EXIT | выход через WARP или свою организацию Zero Trust |
| Российские сервисы не принимают адрес дата-центра | прокси SOAX или другой SOCKS5 |
| Приложение должно видеть адрес самого телефона | домены напрямую с устройства в профиле VLESS (`client-direct`) |
| Нужен запас на случай потери всего каскада | второй каскад как RESERVE в тех же подписках |

Каждый модуль включается при установке или позже: `kalimera-deploy --resume` с
флагом, несколько флагов за один запуск. «Общий вопрос» - один вопрос установщика
сразу о нескольких модулях.

| Модуль | Чистая установка | Работающий каскад |
|---|---|---|
| **Резервный EXIT** и холодный резерв: второй сервер, туннель до него закрыт, пока не нужен | вопрос, по умолчанию «да» | `--enable-standby-exit` |
| **Третий EXIT**: выбор из трёх серверов | вопрос, по умолчанию «нет» | `--enable-third-exit` |
| **Самый быстрый путь**: маршрут по задержке, потерям и скорости | общий вопрос, «да» | `--enable-fastest-path` |
| **Уход с теряющего пути**: то же для каскада с постоянным основным EXIT | общий вопрос, «да» | `--enable-loss-switch` |
| **Запасной транспорт**: туннель внутри TLS по TCP | вопрос, по умолчанию «да» | `--enable-fallback-transport` |
| **Обратная проверка**: не односторонняя ли блокировка (`reverse-probe status` на EXIT) | вопрос, по умолчанию «нет» | `--enable-reverse-probe` |
| **Выход через WARP**: WireGuard и запасной MASQUE | вопрос, по умолчанию «нет»: нужно согласие с условиями Cloudflare | `--enable-exit-warp` |
| **Zero Trust**: WireGuard через вашу организацию Cloudflare | только командой, с сервисным токеном | `--enable-warp-zero-trust` |
| **Российский прокси**: SOAX или другой SOCKS5 | вопрос | `--enable-ru-proxy` |
| **Автонастройка SOAX**: постоянная сессия, город, оператор, запасные уровни | только командой, с ключом API | `--enable-soax-auto` |
| **Обход отказов SOAX** | вместе с прокси | включается сам; выключить: `--disable-proxy-refusal-fallback` |
| **FRONT**: вход по VLESS напрямую или через CDN | вопрос | `--enable-front` |
| **Сайт в корне FRONT** вместо ответа 404 | вопрос | `--enable-front-site` |
| **Запасной CDN**: ещё один ресурс CDN с тем же источником, в AUTO или в холодном резерве | только командой | `--enable-spare-cdn` |
| **Аварийный канал через бакет S3** (Xray XDRIVE): холодный резерв, включается командой или «стуком» телефона | только командой | `--enable-bucket-channel` |
| **Маскировка размеров пакетов** | общий вопрос, «да» | `--enable-size-masking` |
| **Зарубежный DNS через резолвер EXIT** | общий вопрос, «да» | `--enable-dns-via-exit` |
| **Уведомления в Telegram** | вопрос, по умолчанию «нет» | `--enable-telegram` |

Что включено и что можно включить, показывает раздел «Функции каскада» меню
`kalimera`. Порядок и совместимость флагов:
[docs/interactive-deploy.md](docs/interactive-deploy.md#несколько-функций-одним-запуском).

## Архитектура

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/architecture-ru-mobile.svg">
    <img src="assets/architecture-ru.svg" alt="Архитектура KalimeraWG: устройства подключаются к ENTRY по AmneziaWG или по VLESS через FRONT и облачный CDN; ENTRY ведёт DNS, политику маршрутов, выбор пути и служит контроллером; три EXIT за рубежом, один несёт трафик, два в холодном резерве; оператор работает только с ENTRY" width="760">
  </picture>
</p>

| Сервер | Роль | Нужен |
|---|---|---|
| **ENTRY** | Принимает устройства, отвечает на DNS, делит трафик по политике, выбирает путь до EXIT. Здесь же контроллер: установщик, меню и проверки | всегда |
| **EXIT основной** | Выпускает зарубежный трафик в интернет. Порт туннеля открыт только для адреса ENTRY | всегда |
| **EXIT резервный, EXIT третий** | Серверы у других хостеров. Туннель закрыт, пока сервер не несёт трафик: это холодный резерв | по желанию |
| **FRONT** | Запасной вход по VLESS поверх TLS: снаружи это обычный HTTPS. Передаёт трафик на ENTRY по закрытому служебному соединению | по желанию |

Способов подключиться три, а после ENTRY маршрут определяет назначение:

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/traffic-flow-ru-mobile.svg">
    <img src="assets/traffic-flow-ru.svg" alt="Потоки трафика: устройство подключается к ENTRY по AmneziaWG, по VLESS через FRONT или через CDN и FRONT; зарубежный трафик идёт на действующий EXIT, российские сети и домены напрямую с ENTRY, выбранные списки через SOCKS5-прокси" width="760">
  </picture>
</p>

Каскад как единая система, границы и то, чего в платформе нет:
[docs/architecture.md](docs/architecture.md).

## Отказоустойчивость: смена маршрута и транспорта

Каскад сам уводит трафик с неисправного участка. На схемах время идёт слева
направо: зелёная полоса несёт трафик, синяя стрелка - переход.

| Что случилось | Что делает каскад | Сколько занимает |
|---|---|---|
| EXIT перестал отвечать | переводит трафик на другой EXIT; возвращает после 15 минут устойчивых ответов | 30-40 секунд |
| Путь отвечает, но медленно или с потерями | сравнивает пути и переводит трафик на лучший из устойчивых | от 3 минут сравнения |
| Туннель по UDP заблокирован | ведёт тот же туннель внутри TLS по TCP и меняет исходный порт | около 1,5 минуты |
| Адрес EXIT заблокирован | трафик уже на другом EXIT; ENTRY называет причину, сервер заменяется одной командой | диагноз - около 5 минут |
| Не отвечает ни один EXIT | зарубежный трафик отклоняется, российский идёт напрямую | сразу |
| AmneziaWG заблокирован у клиента | устройство подключается по VLESS к FRONT или через CDN | профиль выдаётся заранее |
| WARP или Zero Trust не отвечает | прямой выход с адреса EXIT, затем второй протокол, MASQUE | 10-20 секунд; MASQUE - через 5 минут |
| Прокси SOAX не отвечает | новый адрес, следующий уровень; списки временно идут напрямую с ENTRY | около минуты |
| Остановилась служба, пропало правило | сервер сам перезапускает службу или возвращает правило | проверка раз в 5 минут |
| Сервер завис или упало ядро | перезагружается сам | от 10 секунд до 2 минут |
| Потерян ENTRY | восстанавливается на новом сервере из зашифрованной копии | вручную |

Строки относятся к каскаду, где соответствующий модуль включён.

### Пути до EXIT

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/route-failover-ru-mobile.svg">
    <img src="assets/route-failover-ru.svg" alt="EXIT перестал отвечать: оба резерва открываются и проверяются, через 30-40 секунд трафик идёт через резервный, после 15 минут устойчивых ответов возвращается на основной" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-slow-ru-mobile.svg">
    <img src="assets/fail-slow-ru.svg" alt="Путь замедлился или теряет пакеты: открывается кандидат, через 3 минуты трафик переходит на него, через 30 минут все пути измеряются заново" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-transport-ru-mobile.svg">
    <img src="assets/fail-transport-ru.svg" alt="UDP заблокирован: примерно через полторы минуты тот же туннель идёт внутри TLS по TCP, раз в сутки прямой путь проверяется снова" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-address-ru-mobile.svg">
    <img src="assets/fail-address-ru.svg" alt="Адрес EXIT заблокирован: через 30-40 секунд трафик на резервном, через 5 минут известна причина, сервер заменяется одной командой" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-none-ru-mobile.svg">
    <img src="assets/fail-none-ru.svg" alt="Не отвечает ни один EXIT: зарубежный трафик отклоняется на ENTRY, российский идёт напрямую без перерыва" width="760">
  </picture>
</p>

Состояние путей показывает `exit-path status`:

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-paths-mobile.svg">
    <img src="assets/screen-paths.svg" alt="Терминал: exit-path status показывает три пути до EXIT, действующий путь, измеренные скорости и последний выбор" width="760">
  </picture>
</p>

### Вход устройства

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-client-ru-mobile.svg">
    <img src="assets/fail-client-ru.svg" alt="AmneziaWG заблокирован у устройства: включается профиль VLESS через FRONT, в режиме белых списков - через облачный CDN" width="760">
  </picture>
</p>

Полевой тест подтвердил: при активном режиме белых списков новая сессия
устанавливается через облачный CDN и FRONT. Результат относится к проверенным
сетям, CDN и моменту проверки.

Подробнее: [docs/standby-exit.md](docs/standby-exit.md) - пути, самый быстрый
путь, третий EXIT, причина отказа;
[docs/fallback-transport.md](docs/fallback-transport.md) - туннель внутри TLS;
[docs/reverse-probe.md](docs/reverse-probe.md) - обратная проверка;
[docs/front-relay.md](docs/front-relay.md) - FRONT, CDN и подписки.

## Выход в интернет: WARP и Zero Trust

Обычно сайты видят адрес EXIT - тот же, с которым соединяется ENTRY. Выход через
Cloudflare разводит эти два адреса: жалобы и списки нежелательных адресов
получает адрес Cloudflare, а не ваш сервер.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/warp-ru-mobile.svg">
    <img src="assets/warp-ru.svg" alt="Выход в интернет: сторож на EXIT ведёт трафик через WireGuard с учётной записью Zero Trust или обычной регистрацией WARP, запасной протокол MASQUE, а пока WARP неисправен - напрямую с адреса EXIT" width="760">
  </picture>
</p>

| Вариант | Когда выбирать |
|---|---|
| **Напрямую с EXIT** | так работает каскад без модуля; меньше звеньев, наибольшая скорость |
| **WARP** | бесплатная регистрация на каждом EXIT, ничего настраивать не нужно |
| **Zero Trust** | WireGuard идёт через вашу организацию Cloudflare: нужны организация, сервисный токен и правило регистрации устройств. Обычный WARP остаётся запасным |

```bash
kalimera-deploy --resume --enable-exit-warp         # выход через WARP
kalimera-deploy --resume --enable-warp-zero-trust   # WireGuard через вашу организацию
```

Пока Cloudflare отвечает с задержками, каскад не ждёт: меняются выход и протокол.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-warp-ru-mobile.svg">
    <img src="assets/fail-warp-ru.svg" alt="WARP отвечает с задержками: через 10-20 секунд новые соединения выходят с адреса EXIT, после 90 секунд проверок без задержек возвращаются на WARP" width="760">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-zero-trust-ru-mobile.svg">
    <img src="assets/fail-zero-trust-ru.svg" alt="Zero Trust перестал отвечать: прямой выход, через 5 минут MASQUE на обычной регистрации WARP, через 30 минут WireGuard проверяется отдельно и после 15 минут без задержек возвращает трафик" width="760">
  </picture>
</p>

WARP и Zero Trust - сторонние службы. Их условия ограничивают такое использование,
и Cloudflare может отключить службу: установщик показывает условия и спрашивает
согласие, а при отключении каскад сам переходит на прямой выход. Часть сайтов
показывает адресам Cloudflare проверку «вы не робот»; такой сайт выпускает мимо
WARP команда `warp-bypass add ДОМЕН`. Подробнее: [docs/exit-warp.md](docs/exit-warp.md).

## Российский трафик: прокси SOAX

Часть российских сервисов не принимает адреса дата-центров или ищет признаки VPN.
Для них ENTRY ведёт выбранные сайты через прокси с адресом российского
провайдера, а остальной российский трафик по-прежнему идёт напрямую.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/soax-ru-mobile.svg">
    <img src="assets/soax-ru.svg" alt="Российский трафик через SOAX: списки доменов и сетей, трекеры и проверки адреса идут через сессию SOAX с уровнями город и оператор, город, регион, вся Россия; при отказе - напрямую с ENTRY" width="760">
  </picture>
</p>

```bash
kalimera-deploy --resume --enable-ru-proxy --enable-soax-auto   # прокси и автонастройка
proxy-domain add example.ru    # сайт через прокси
proxy-trackers apply           # трекеры и проверки адреса - одной командой
ru-proxy traffic               # сколько трафика ушло через прокси и куда
```

- **Что направлять** - выбираете вы: только списки или весь российский трафик.
  Известные трекеры и проверки адреса переносит `proxy-trackers apply`.
- **Автонастройка** держит одну сессию SOAX с выбранными регионом, городом и
  оператором и сама расширяет правила, если подходящего узла нет.
- **Отдельный пакет** SOAX для каждого каскада создаёт тот же запуск с ключом
  администратора.
- **Другой SOCKS5** подключается так же, без автонастройки.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/fail-proxy-ru-mobile.svg">
    <img src="assets/fail-proxy-ru.svg" alt="SOAX перестал отвечать: автонастройка меняет адрес и уровень, через минуту списки идут напрямую с ENTRY, после трёх удачных проверок возвращаются на прокси" width="760">
  </picture>
</p>

Подробнее: [docs/soax-auto.md](docs/soax-auto.md) - автонастройка и баланс,
[docs/soax-package.md](docs/soax-package.md) - пакет для каскада,
[docs/proxy-refusals.md](docs/proxy-refusals.md) - отказы SOAX,
[docs/proxy-traffic.md](docs/proxy-traffic.md) - трафик по доменам.

## Централизованное управление

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/control-plane-ru-mobile.svg">
    <img src="assets/control-plane-ru.svg" alt="Управляющий контур: оператор входит по SSH на ENTRY, где находятся меню kalimera, kalimera-deploy, cascade-check, ревизия и журнал; ENTRY применяет конфигурацию и выполняет команды на FRONT и трёх EXIT по SSH" width="760">
  </picture>
</p>

Весь каскад управляется с ENTRY. Команды помнить не нужно: `kalimera` открывает
меню, где задача выбирается из списка, а меню показывает команду, которую
выполнит.

- **Карта каскада.** Путь трафика, строка на каждый сервер и итог:
  `kalimera-status --cascade` или первый экран меню.
- **Команды других серверов.** `vless-user`, `exit-warp` и
  `kalimera-on front|exit|exit2|exit3 КОМАНДА` вводятся на ENTRY. Просмотр идёт
  без пароля, изменения - с паролем sudo.
- **Одна конфигурация.** Каждое применение получает ревизию, каждый сервер
  хранит её отметку: отставший сервер виден в `cascade-check` и на карте.
  `kalimera-deploy --journal` показывает, что и когда применялось,
  `kalimera-settings` - какое значение действует и откуда оно взято.
- **Плановые работы.** `cascade-maintenance start exit` уводит трафик с сервера
  и приостанавливает оповещения; `cascade-reboot` перезагружает серверы по
  одному.
- **Трафик не зависит от контроллера.** Туннели, переключатель путей и сторожа -
  службы на самих серверах: они работают, когда deploy и меню не запущены.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/screen-cascade-map-mobile.svg">
    <img src="assets/screen-cascade-map.svg" alt="Терминал: карта каскада показывает путь трафика, связи между серверами и состояние каждого сервера с ревизией конфигурации" width="760">
  </picture>
</p>

Интерфейс и все экраны: [docs/terminal.md](docs/terminal.md). Команды по
задачам: [docs/commands.md](docs/commands.md).

## Безопасность

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/secrets-ru-mobile.svg">
    <img src="assets/secrets-ru.svg" alt="Секреты открываются только в памяти: на диске зашифрованный пакет и одна доля ключа, вторая доля приходит от другого сервера при загрузке" width="760">
  </picture>
</p>

| Область | Как защищено |
|---|---|
| Секреты | на серверах Shamir 2-of-N и AES-256-GCM, открытые данные только в памяти; в репозитории и на контроллере - Ansible Vault |
| Загрузка | службы ждут кворума долей ключа и проверяют закреплённые SSH host keys; изменённый пакет секретов не запускается |
| Доступ | вход по SSH только по ключу отдельным администратором, root закрыт; команды, которые раскрывают секреты или меняют состав каскада, требуют пароль sudo |
| Сеть | UFW с запретом по умолчанию; порт туннеля EXIT открыт только для адреса ENTRY; клиенты не видят друг друга и частные сети за серверами |
| Утечки | зарубежный трафик не выходит с адреса ENTRY, даже если не отвечает ни один EXIT; DNS клиентам отвечает только резолвер каскада |
| Журналы | journald, Fail2Ban и учёт входов только в памяти; журналы UFW и DNS, история shell и coredump отключены |
| Обновления | закреплённые версии и контрольные суммы сторонних компонентов, проверка и автоматический откат |

Модель угроз и сообщение об уязвимостях: [SECURITY.md](SECURITY.md),
[docs/security-boundary.md](docs/security-boundary.md),
[docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md).

## Поддерживаемые конфигурации и требования

**Серверы.** Ubuntu 24.04 LTS, публичный IPv4. Обязательны ENTRY и один EXIT;
резервный и третий EXIT, FRONT, облачный CDN, SOCKS5-прокси, выход через WARP и
Telegram подключаются по желанию - при установке или позже.

**Устройства.** AmneziaVPN и AmneziaWG на телефонах и компьютерах, роутеры
KeeneticOS; для VLESS - клиенты на Xray-core. Профили AmneziaWG: `balanced`,
`performance`, `masking`, `mobile/AWG3+` и `old` для KeeneticOS 4.2-5.0.

**Модули.** Что ставится сразу и что включается позже:
[«Модули под ваши условия»](#модули-под-ваши-условия).

Что проверено на настоящих серверах, а что только тестами:
[docs/acceptance.md](docs/acceptance.md#что-проверено-на-настоящих-серверах).

## Документация

| Документ | О чём |
|---|---|
| [docs/install.md](docs/install.md) | подготовка серверов, установка, первые устройства |
| [docs/architecture.md](docs/architecture.md) | каскад как единая система: роли, потоки трафика, управление, восстановление |
| [docs/commands.md](docs/commands.md) | команды по задачам |
| [docs/terminal.md](docs/terminal.md) | меню, карта каскада, экраны состояния |
| [docs/interactive-deploy.md](docs/interactive-deploy.md) | вопросы установщика, политика доменов, повторное применение, ревизия и журнал |
| [docs/standby-exit.md](docs/standby-exit.md) | пути до EXIT: резервный и третий сервер, самый быстрый путь, холодный резерв |
| [docs/fallback-transport.md](docs/fallback-transport.md) | запасной транспорт туннеля внутри TLS |
| [docs/exit-warp.md](docs/exit-warp.md) | выход в интернет через Cloudflare WARP и Zero Trust |
| [docs/reverse-probe.md](docs/reverse-probe.md) | обратная проверка при блокировке адреса EXIT |
| [docs/front-relay.md](docs/front-relay.md) | FRONT, CDN, профили и подписки VLESS |
| [docs/bucket-channel.md](docs/bucket-channel.md) | Аварийный канал VLESS через бакет S3: холодный резерв, включение, «стук» |
| [docs/dns-api.md](docs/dns-api.md) | ключ API провайдера DNS: A-записи при замене сервера меняет установщик |
| [docs/soax-auto.md](docs/soax-auto.md), [docs/soax-package.md](docs/soax-package.md) | автонастройка SOAX, баланс, пакет для каскада |
| [docs/proxy-refusals.md](docs/proxy-refusals.md), [docs/proxy-traffic.md](docs/proxy-traffic.md) | сайты, которым SOAX отказывает; трафик через прокси по доменам |
| [docs/dns.md](docs/dns.md) | DNS каскада |
| [docs/settings.md](docs/settings.md) | слои настроек: что действует и откуда |
| [docs/operations.md](docs/operations.md) | обновления, работа без присмотра, плановые работы, восстановление ENTRY |
| [docs/security-boundary.md](docs/security-boundary.md), [docs/RUNTIME-SECRETS.md](docs/RUNTIME-SECRETS.md) | границы доверия и хранилище секретов |
| [docs/acceptance.md](docs/acceptance.md) | приёмочная проверка и проверенные сценарии |
| [CHANGELOG.md](CHANGELOG.md) | история выпусков |

## Обновление и обслуживание

Переход на новый выпуск, на ENTRY:

```bash
sudo git --no-pager -C /root/KalimeraWG fetch origin --tags --force
sudo git --no-pager -C /root/KalimeraWG switch --detach v4.0.0
kalimera-deploy --resume
```

Перед обновлением прочитайте
[описание выпуска](https://github.com/FujitaKinzoku/KalimeraWG/releases): в
некоторых выпусках нужно заново выдать профили устройств. AmneziaWG, Xray и
sing-box обновляются отдельными командами с проверкой и откатом:
`--update-amneziawg`, `--update-xray`, `--update-sing-box`. Прежние выпуски
остаются доступны по своим тегам.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/recovery-ru-mobile.svg">
    <img src="assets/recovery-ru.svg" alt="Логика восстановления: четыре уровня - путь до EXIT, выход в интернет, сервер, каскад - каждый замечает неисправность, определяет причину, действует и возвращается к обычной работе" width="760">
  </picture>
</p>

Без участия человека каскад ставит обновления Ubuntu, раз в неделю
перезагружает серверы по одному, следит за сертификатами и сохраняет
зашифрованную копию состояния ENTRY на других серверах. Что именно и когда:
[docs/operations.md](docs/operations.md).

## Лицензия

[MIT](LICENSE). Сторонние компоненты и их лицензии:
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). KalimeraWG не является
официальным проектом Amnezia VPN.

Вы отвечаете за законность использования и за соблюдение правил хостинга,
прокси-провайдера и сетей, к которым подключаетесь. Проект не гарантирует
анонимность, репутацию IP-адресов и отсутствие блокировок.
