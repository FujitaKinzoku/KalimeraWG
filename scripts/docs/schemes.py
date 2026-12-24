"""Схемы модулей: из чего собирается каскад, выход через WARP и Zero Trust, прокси SOAX."""

from __future__ import annotations

from svgkit import SIZES, Svg, text_width

# Группы модулей: (название, [(модуль, есть сразу после чистой установки)]).
MODULES = [
    (("ВХОД УСТРОЙСТВ", "DEVICE ENTRY"), [
        (("AmneziaWG 3.1", "AmneziaWG 3.1"), True),
        (("mobile/AWG3+", "mobile/AWG3+"), True),
        (("FRONT: VLESS по TLS", "FRONT: VLESS over TLS"), False),
        (("облачный CDN", "cloud CDN"), False),
        (("запасной CDN", "spare CDN"), False),
        (("аварийный канал через бакет S3", "emergency channel through an S3 bucket"), False),
        (("подписки: AUTO, MAIN, SPARE, RESERVE, BUCKET", "subscriptions: AUTO, MAIN, SPARE, RESERVE, BUCKET"), False),
        (("сайт в корне FRONT", "site at the FRONT root"), False),
    ]),
    (("ПУТИ ДО EXIT", "PATHS TO EXIT"), [
        (("EXIT основной", "EXIT primary"), True),
        (("EXIT резервный", "EXIT standby"), False),
        (("EXIT третий", "EXIT third"), False),
        (("самый быстрый путь", "fastest path"), False),
        (("холодный резерв", "cold standby"), False),
        (("туннель внутри TLS", "tunnel inside TLS"), False),
        (("обратная проверка", "reverse probe"), False),
    ]),
    (("ВЫХОД В ИНТЕРНЕТ", "INTERNET EXIT"), [
        (("с адреса EXIT", "from the EXIT address"), True),
        (("Cloudflare WARP", "Cloudflare WARP"), False),
        (("своя организация Zero Trust", "your Zero Trust organization"), False),
        (("запасной протокол MASQUE", "MASQUE fallback protocol"), False),
        (("сайты мимо WARP", "sites bypassing WARP"), False),
    ]),
    (("РОССИЙСКИЙ ТРАФИК", "RUSSIAN TRAFFIC"), [
        (("напрямую с ENTRY", "directly from ENTRY"), True),
        (("прокси SOCKS5", "SOCKS5 proxy"), False),
        (("автонастройка SOAX", "SOAX auto-tuning"), False),
        (("обход отказов SOAX", "SOAX refusal bypass"), False),
        (("трекеры через прокси", "trackers via the proxy"), False),
        (("домены прямо с устройства", "domains from the device"), False),
    ]),
    (("DNS И МАСКИРОВКА", "DNS AND MASKING"), [
        (("резолвер каскада", "cascade resolver"), True),
        (("списки доменов", "domain lists"), True),
        (("DNS через EXIT", "DNS through EXIT"), False),
        (("маскировка размеров пакетов", "packet-size masking"), False),
        (("первый пакет как ответ DNS", "first packet as a DNS reply"), True),
    ]),
    (("УПРАВЛЕНИЕ И ОБСЛУЖИВАНИЕ", "MANAGEMENT AND OPERATIONS"), [
        (("меню и карта каскада", "menu and cascade map"), True),
        (("ревизия и журнал", "revision and journal"), True),
        (("самовосстановление", "self-healing"), True),
        (("обновления по расписанию", "scheduled updates"), True),
        (("уведомления в Telegram", "Telegram notices"), False),
    ]),
]


def _chips(s: Svg, x: float, y: float, width: float, chips: list[tuple[str, bool]], draw: bool = True) -> float:
    """Модули карточки: плотные строки, перенос у правого края. Возвращает нижний край."""
    cursor, height, gap = x, 26.0, 6.0
    for label, base in chips:
        w = text_width(label, SIZES["t-chip"]) + 20
        if cursor > x and cursor + w > x + width:
            cursor, y = x, y + height + gap
        if draw:
            s.rect(cursor, y, w, height, "core-chip" if base else "opt", 13)
            s.text(cursor + w / 2, y + 17.5, label, "t-chip", "middle")
        cursor += w + gap
    return y + height


def modules(lang: str, narrow: bool) -> Svg:
    index = 0 if lang == "ru" else 1
    title = ("Модули платформы", "Platform modules")[index]
    sub = ("Каскад собирается под условия: основа одна, остальное включается командой, когда понадобится.",
           "A cascade is assembled for the conditions: one base, the rest is switched on when it is needed.")[index]
    desc = sub + " " + " ".join(
        f"{group[index]}: " + ", ".join(label[index] for label, _base in chips) + "." for group, chips in MODULES)
    legend = [("box:core-chip", ("есть сразу после установки", "there right after installation")[index]),
              ("box:opt", ("включается по желанию, в том числе позже", "optional, can be added later")[index])]
    columns, width, left, gap = (1, 370.0, 10.0, 10.0) if narrow else (2, 361.0, 14.0, 10.0)
    s = Svg(390 if narrow else 760, 400, title, desc)
    s.text(left + 6, 30 if not narrow else 28, title, "t-title")
    y = s.block(left + 6, 50 if not narrow else 48, sub, s.width - 2 * left - 12, "t-sub") + 2
    for start in range(0, len(MODULES), columns):
        row = MODULES[start:start + columns]
        bottoms = [_chips(s, 0, y + 30, width - 24, [(label[index], base) for label, base in chips], draw=False)
                   for _group, chips in row]
        height = max(bottoms) - y + 12
        for column, (group, chips) in enumerate(row):
            x = left + column * (width + gap)
            s.zone(x, y, width, height, group[index])
            _chips(s, x + 12, y + 30, width - 24, [(label[index], base) for label, base in chips])
        y += height + gap
    s.height = int(s.legend(left + 6, y + 14, legend) + 2)
    return s


def warp(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: ru if lang == "ru" else en  # noqa: E731
    title = t("Выход в интернет: WARP, Zero Trust, напрямую", "Internet exit: WARP, Zero Trust, direct")
    sub = t("Сторож на каждом EXIT сам выбирает, через что идёт трафик клиентов.",
            "A watchdog on every EXIT decides how client traffic leaves.")
    desc = t(
        "Трафик клиентов приходит от ENTRY на EXIT. Сторож проверяет выход каждые 10 секунд. Основной протокол - "
        "WireGuard: через вашу организацию Cloudflare Zero Trust или на обычной регистрации WARP. Запасной - "
        "MASQUE. Через Cloudflare сайты видят адрес Cloudflare. Пока ни один протокол не исправен, трафик выходит "
        "с адреса EXIT.",
        "Client traffic arrives from ENTRY at EXIT. The watchdog checks the exit every 10 seconds. The main protocol "
        "is WireGuard, through your Cloudflare Zero Trust organization or on the ordinary WARP registration. MASQUE "
        "is the fallback. Through Cloudflare websites see a Cloudflare address. While no protocol is healthy, traffic "
        "leaves from the EXIT address.",
    )
    exit_box = ("EXIT", t("сторож проверяет выход каждые 10 с", "the watchdog checks the exit every 10 s"))
    ways = [
        ("exit", "tun", t("WireGuard · Zero Trust", "WireGuard · Zero Trust"),
         t("основной: ваша организация", "main: your organization")),
        ("exit", "tun", "WireGuard · WARP", t("основной без Zero Trust", "main without Zero Trust")),
        ("res", "res", "MASQUE", t("запасной: HTTP/3, UDP 443", "fallback: HTTP/3, UDP 443")),
        ("node", "plain", t("Напрямую", "Direct"), t("пока WARP неисправен", "while WARP is unhealthy")),
    ]
    cloud = ("Cloudflare", t("сайты видят адрес Cloudflare", "websites see a Cloudflare address"))
    net = (t("Адрес EXIT", "EXIT address"), t("его видят сайты", "seen by websites"))
    notes = [
        (t("Через WARP", "Through WARP"),
         t("Трафик клиентов и запросы резолвера EXIT. Адрес, с которым соединяется ENTRY, сайтам не виден.",
           "Client traffic and the queries of the EXIT resolver. Websites do not see the address ENTRY connects to.")),
        (t("Всегда напрямую", "Always direct"),
         t("SSH, туннель до ENTRY, обновления, Telegram и сайты из списка warp-bypass.",
           "SSH, the tunnel to ENTRY, updates, Telegram and the sites on the warp-bypass list.")),
        (t("Выбор на EXIT", "Choice on EXIT"),
         t("exit-warp account:\nzerotrust, consumer, auto\nexit-warp transport:\nwireguard, masque, auto",
           "exit-warp account:\nzerotrust, consumer, auto\nexit-warp transport:\nwireguard, masque, auto")),
    ]
    if not narrow:
        s = Svg(760, 460, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        s.box(14, 146, 104, 60, "core", "ENTRY", t("трафик клиентов", "client traffic"), pad=5)
        s.line([(118, 176), (156, 176)], "tun")
        s.box(156, 130, 140, 92, "exit", *exit_box, pad=8)
        starts = (148, 166, 186, 204)
        for number, (cls, kind, name, detail) in enumerate(ways):
            y = 68 + number * 58
            s.box(338, y, 208, 50, cls, name, detail, pad=5)
            lane = 310 + (number if number < 2 else 3 - number) * 8
            s.line([(296, starts[number]), (lane, starts[number]), (lane, y + 25), (338, y + 25)], kind)
            s.line([(546, y + 25), (588, y + 25)], kind)
        s.box(588, 68, 158, 166, "opt", *cloud, pad=8)
        s.box(588, 242, 158, 50, "node", *net, pad=3)
        height = max(s.note_height(238, name, body) for name, body in notes)
        for number, (name, body) in enumerate(notes):
            s.note(14 + number * 247, 310, 238, name, body, h=height)
        s.height = int(310 + height + 14)
        return s
    s = Svg(390, 800, title, desc)
    y = s.block(16, 28, title, 358, "t-title")
    y = s.block(16, y - 4, sub, 358, "t-sub") + 2
    s.box(10, y, 120, 58, "core", "ENTRY", t("трафик клиентов", "client traffic"), pad=5)
    s.line([(130, y + 29), (160, y + 29)], "tun")
    s.box(160, y, 220, 58, "exit", *exit_box, pad=6)
    s.line([(270, y + 58), (270, y + 82)], "tun")
    top = y + 82
    s.zone(10, top, 370, 28 + 4 * 58 + 4, t("ЧТО ВЫБИРАЕТ СТОРОЖ", "WHAT THE WATCHDOG PICKS"))
    for number, (cls, kind, name, detail) in enumerate(ways):
        wy = top + 28 + number * 58
        s.box(20, wy, 196, 50, cls, name, detail, pad=4)
        s.line([(216, wy + 25), (240, wy + 25)], kind)
    s.box(240, top + 28, 130, 166, "opt", *cloud, pad=8)
    s.box(240, top + 28 + 3 * 58, 130, 50, "node", *net, pad=3)
    y = top + 28 + 4 * 58 + 4 + 12
    for name, body in notes:
        y = s.note(10, y, 370, name, body) + 10
    s.height = int(y + 4)
    return s


def soax(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: ru if lang == "ru" else en  # noqa: E731
    title = t("Российский трафик через SOAX", "Russian traffic through SOAX")
    sub = t("Сайты, которым не подходит адрес дата-центра, видят адрес российского провайдера.",
            "Sites that reject a data-center address see the address of a Russian ISP.")
    desc = t(
        "ENTRY по спискам решает, что идёт через прокси: домены proxy-domain, сети proxy-address, трекеры и "
        "проверки адреса; по желанию - весь российский трафик. Автонастройка держит одну сессию SOAX и при "
        "неисправности расширяет правила: город и оператор, город, регион, вся Россия. Сайты, которым SOAX "
        "отказывает, и весь список при отказе прокси идут напрямую с ENTRY.",
        "ENTRY decides by lists what goes through the proxy: proxy-domain domains, proxy-address networks, trackers "
        "and address checkers; optionally all Russian traffic. Auto-tuning keeps one SOAX session and widens its "
        "rules on a fault: city and carrier, city, region, all of Russia. Sites that SOAX refuses, and the whole "
        "list when the proxy fails, go directly from ENTRY.",
    )
    zone_lists = t("ЧТО ИДЁТ ЧЕРЕЗ ПРОКСИ", "WHAT GOES THROUGH THE PROXY")
    zone_session = t("СЕССИЯ SOAX: УРОВНИ ПОДБОРА", "SOAX SESSION: SELECTION LEVELS")
    lists = [
        (t("ваши списки", "your lists"), t("proxy-domain, proxy-address", "proxy-domain, proxy-address")),
        (t("трекеры и проверки адреса", "trackers, address checkers"), "proxy-trackers apply"),
        (t("весь российский трафик", "all Russian traffic"), t("по желанию", "optional")),
    ]
    levels = [
        (t("город и оператор", "city and carrier"), t("например, Москва, МТС", "for example, Moscow, MTS")),
        (t("тот же город", "the same city"), t("любой оператор", "any carrier")),
        (t("регион", "region"), t("любой город", "any city")),
        (t("вся Россия", "all of Russia"), t("любой адрес", "any address")),
    ]
    seen = (t("Сайт", "Website"), t("видит адрес российского провайдера", "sees a Russian ISP address"))
    direct = (t("Напрямую с ENTRY", "Directly from ENTRY"),
              t("прокси не отвечает или SOAX отказал сайту", "the proxy is down or SOAX refuses the site"))
    notes = [
        (t("Сессия чинит себя сама", "The session repairs itself"),
         t("Проверка раз в 30 секунд: сначала новый адрес, затем следующий уровень. Через 6 часов исправной работы - "
           "попытка вернуться на первый.",
           "Checked every 30 seconds: a new address first, then the next level. After 6 hours of healthy work it tries "
           "to return to the first.")),
        (t("Отказы SOAX", "SOAX refusals"),
         t("Финансовые и государственные сайты SOAX не пропускает. Каскад замечает это сам и ведёт такой сайт "
           "напрямую.",
           "SOAX does not serve financial and government sites. The cascade notices it and sends such a site "
           "directly.")),
        (t("Расход под контролем", "Usage under control"),
         t("ru-proxy traffic показывает трафик по доменам, soax-auto balance - остаток. О низком балансе приходит "
           "сообщение в Telegram.",
           "ru-proxy traffic shows usage by domain, soax-auto balance the remaining credit. A low balance brings a "
           "Telegram message.")),
    ]
    if not narrow:
        s = Svg(760, 480, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        s.zone(14, 66, 226, 250, zone_lists)
        for number, (name, detail) in enumerate(lists):
            s.box(24, 96 + number * 72, 206, 60, "core" if number < 2 else "opt", name, detail, pad=4)
        s.zone(276, 66, 284, 250, zone_session)
        for number, (name, detail) in enumerate(levels):
            y = 96 + number * 54
            s.rect(288 + number * 10, y, 260 - number * 20, 44, "exit" if number == 0 else "cold")
            s.text(418, y + 19, name, "t-name", "middle")
            s.text(418, y + 35, detail, "t-det", "middle")
            if number:
                s.line([(418, y - 10), (418, y)], "tun", width=1.8)
        s.line([(240, 150), (276, 150)], "opt")
        s.box(596, 96, 150, 78, "node", *seen, pad=6)
        s.line([(560, 135), (596, 135)], "tun")
        s.box(596, 208, 150, 98, "res", *direct, pad=6)
        s.line([(560, 257), (596, 257)], "res")
        height = max(s.note_height(238, name, body) for name, body in notes)
        for number, (name, body) in enumerate(notes):
            s.note(14 + number * 247, 330, 238, name, body, h=height)
        s.height = int(330 + height + 14)
        return s
    s = Svg(390, 900, title, desc)
    y = s.block(16, 28, title, 358, "t-title")
    y = s.block(16, y - 4, sub, 358, "t-sub") + 2
    s.zone(10, y, 370, 28 + 3 * 54 + 4, zone_lists)
    for number, (name, detail) in enumerate(lists):
        s.box(20, y + 28 + number * 54, 350, 46, "core" if number < 2 else "opt", name, detail, pad=4)
    y += 28 + 3 * 54 + 4
    s.line([(195, y), (195, y + 24)], "opt")
    y += 24
    s.zone(10, y, 370, 28 + 4 * 54 + 2, zone_session)
    for number, (name, detail) in enumerate(levels):
        ly = y + 28 + number * 54
        s.rect(24 + number * 14, ly, 342 - number * 28, 44, "exit" if number == 0 else "cold")
        s.text(195, ly + 19, name, "t-name", "middle")
        s.text(195, ly + 35, detail, "t-det", "middle")
        if number:
            s.line([(195, ly - 10), (195, ly)], "tun", width=1.8)
    y += 28 + 4 * 54 + 2
    s.line([(98, y), (98, y + 24)], "tun")
    s.line([(292, y), (292, y + 24)], "res")
    y += 24
    s.box(10, y, 180, 78, "node", *seen, pad=6)
    s.box(200, y, 180, 78, "res", *direct, pad=6)
    y += 78 + 12
    for name, body in notes:
        y = s.note(10, y, 370, name, body) + 10
    s.height = int(y + 4)
    return s
