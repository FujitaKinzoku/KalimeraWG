#!/usr/bin/env python3
"""Схемы главной страницы и docs/architecture: пять схем, два языка, две ширины.

Запуск из корня репозитория: python scripts/docs/make_diagrams.py
Файлы пишутся в assets/: ИМЯ-{ru,en}.svg (760 px) и ИМЯ-{ru,en}-mobile.svg (390 px).
Содержание схем описывает работу каскада так, как она изложена в docs/ и
проверена тестами; при изменении поведения правятся тексты здесь и схемы
пересобираются.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from svgkit import Svg  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "assets"


def pick(lang: str, ru: str, en: str) -> str:
    return ru if lang == "ru" else en


# --------------------------------------------------------------------------- архитектура

def architecture(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: pick(lang, ru, en)  # noqa: E731
    title = t("Архитектура платформы", "System architecture")
    sub = t("Один вход, до трёх выходов и запасной вход по TLS. Управление всеми серверами - с ENTRY.",
            "One entry node, up to three exit nodes and a fallback TLS entry. Every server is managed from ENTRY.")
    desc = t(
        "Устройства подключаются к ENTRY по AmneziaWG или, как запасной вход, по VLESS через FRONT - напрямую "
        "или через облачный CDN. ENTRY отвечает на DNS, делит трафик по политике, выбирает путь до одного из "
        "трёх EXIT и служит контроллером каскада. Российские сайты открываются напрямую с ENTRY или через "
        "SOCKS5-прокси, остальное идёт по туннелю на действующий EXIT и в интернет - с адреса EXIT или через "
        "Cloudflare WARP. Оператор работает только с ENTRY.",
        "Devices connect to ENTRY over AmneziaWG or, as a fallback entry, over VLESS through FRONT, directly or "
        "via a cloud CDN. ENTRY answers DNS, splits traffic by policy, selects the path to one of three EXIT "
        "servers and acts as the cascade controller. Russian sites are reached directly from ENTRY or through a "
        "SOCKS5 proxy; everything else goes through a tunnel to the active EXIT and on to the internet, from the "
        "EXIT address or through Cloudflare WARP. The operator works on ENTRY only.",
    )
    names = {
        "awg": ("AmneziaWG", t("телефон, ноутбук, роутер", "phone, laptop, router")),
        "vless": ("VLESS", t("если AmneziaWG заблокирован", "when AmneziaWG is blocked")),
        "op": (t("Оператор", "Operator"), t("терминал, SSH-ключ", "terminal, SSH key")),
        "front": ("FRONT", t("вход по TLS: VLESS/XHTTP", "TLS entry: VLESS/XHTTP")),
        "ru": (t("Российские сайты", "Russian sites"), t("напрямую с ENTRY", "directly from ENTRY")),
        "socks": ("SOCKS5", t("выбранные списки", "selected lists")),
        "e1": (t("EXIT основной", "EXIT primary"), t("несёт трафик", "carries traffic")),
        "e2": (t("EXIT резервный", "EXIT standby"), t("холодный резерв", "cold standby")),
        "e3": (t("EXIT третий", "EXIT third"), t("холодный резерв, по желанию", "cold standby, optional")),
    }
    entry_lines = (
        t("AmneziaWG для клиентов", "AmneziaWG for clients"),
        t("DNS и политика маршрутов", "DNS and routing policy"),
        t("переключатель путей", "path selector"),
        t("контроллер каскада", "cascade controller"),
    )
    note_tunnel = t("Туннели AmneziaWG 3.1 от ENTRY. Если UDP заблокирован, тот же туннель идёт внутри TLS.",
                    "AmneziaWG 3.1 tunnels from ENTRY. If UDP is blocked, the same tunnel runs inside TLS.")
    note_warp = t("Выход в интернет - с адреса EXIT или через Cloudflare WARP (по желанию).",
                  "Internet exit: from the EXIT address or through Cloudflare WARP (optional).")
    legend = [
        ("main", t("клиенты AmneziaWG", "AmneziaWG clients")),
        ("res", t("запасной вход VLESS", "fallback VLESS entry")),
        ("tun", t("туннель несёт трафик", "tunnel carrying traffic")),
        ("cold", t("туннель в резерве", "standby tunnel")),
        ("opt", t("по желанию", "optional")),
        ("ctl", t("управление", "management")),
        ("dot", t("сервер управляется с ENTRY", "server managed from ENTRY")),
    ]
    internet = t("Интернет", "Internet")
    direct_or_cdn = t("напрямую или через CDN", "directly or via a CDN")

    if not narrow:
        s = Svg(760, 532, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        s.zone(14, 66, 144, 400, t("УСТРОЙСТВА", "DEVICES"))
        s.zone(168, 66, 318, 400, t("В СВОЕЙ СТРАНЕ", "IN YOUR COUNTRY"))
        s.zone(496, 66, 250, 400, t("ЗА РУБЕЖОМ", "ABROAD"))
        # устройства
        s.box(24, 96, 124, 60, "node", *names["vless"], pad=6)
        s.box(24, 196, 124, 56, "node", *names["awg"], pad=6)
        s.box(24, 292, 124, 56, "ctl", *names["op"], pad=6)
        # вход по TLS
        s.line([(148, 112), (190, 112)], "res")
        s.rect(190, 97, 100, 30, "opt", 6)
        s.text(240, 117, "CDN", "t-name", "middle")
        s.line([(290, 112), (330, 112)], "res")
        s.line([(148, 142), (330, 142)], "res")
        s.text(239, 160, direct_or_cdn, "t-res", "middle")
        s.box(330, 96, 148, 60, "res", *names["front"], pad=6)
        s.line([(404, 156), (404, 196)], "res")
        s.text(412, 181, "REALITY", "t-res")
        # ENTRY
        s.rect(300, 196, 178, 144, "core")
        s.text(389, 222, "ENTRY", "t-name", "middle")
        for index, value in enumerate(entry_lines):
            s.text(389, 246 + index * 21, value, "t-txt", "middle")
        s.line([(148, 224), (300, 224)], "main")
        s.text(224, 216, t("AmneziaWG 3.1, UDP", "AmneziaWG 3.1, UDP"), "t-main", "middle")
        s.line([(148, 320), (300, 320)], "ctl")
        s.text(224, 312, "SSH", "t-ctl", "middle")
        s.text(224, 336, t("меню и deploy", "menu and deploy"), "t-det", "middle")
        # российская ветка
        s.box(186, 392, 118, 58, "opt", *names["socks"], pad=6)
        s.box(338, 392, 140, 58, "node", *names["ru"], pad=6)
        s.line([(408, 340), (408, 392)], "plain")
        s.line([(330, 340), (330, 366), (245, 366), (245, 392)], "opt")
        s.line([(304, 421), (338, 421)], "opt")
        # EXIT
        for index, key in enumerate(("e1", "e2", "e3")):
            y = 96 + index * 100
            s.box(508, y, 136, 62, "exit" if index == 0 else "cold", *names[key], pad=6)
            s.dot(644, y, "dot-ctl")
            s.line([(644, y + 31), (664, y + 31)], "tun" if index == 0 else "cold")
        s.dot(478, 96, "dot-ctl")
        s.line([(478, 240), (488, 240), (488, 127), (508, 127)], "tun")
        s.line([(478, 268), (498, 268), (498, 227), (508, 227)], "cold")
        s.line([(478, 296), (488, 296), (488, 327), (508, 327)], "cold")
        s.rect(664, 96, 72, 262, "node")
        s.text(700, 232, internet, "t-lab", "middle")
        y = s.block(508, 386, note_tunnel, 228, "t-det")
        s.block(508, y + 5, note_warp, 228, "t-det")
        s.legend(20, 492, legend)
        return s

    s = Svg(390, 860, title, desc)
    s.text(16, 28, title, "t-title")
    y = s.block(16, 48, sub, 358, "t-sub")
    top = y + 2
    s.zone(10, top, 370, 92, t("УСТРОЙСТВА", "DEVICES"))
    by = top + 28
    s.box(20, by, 112, 54, "node", *names["awg"], pad=4)
    s.box(139, by, 112, 54, "node", *names["vless"], pad=4)
    s.box(258, by, 112, 54, "ctl", *names["op"], pad=4)
    dev_bottom = by + 54
    z2 = top + 102
    s.zone(10, z2, 370, 330, t("В СВОЕЙ СТРАНЕ", "IN YOUR COUNTRY"))
    # запасной вход
    front_y = z2 + 66
    s.line([(172, dev_bottom), (172, front_y)], "res")
    s.line([(222, dev_bottom), (222, z2 + 28)], "res", arrow=False)
    s.rect(196, z2 + 28, 52, 24, "opt", 6)
    s.text(222, z2 + 45, "CDN", "t-lab", "middle")
    s.line([(222, z2 + 52), (222, front_y)], "res")
    s.box(120, front_y, 150, 52, "res", *names["front"], pad=4)
    s.dot(270, front_y, "dot-ctl")
    entry_y = front_y + 86
    s.line([(195, front_y + 52), (195, entry_y)], "res")
    s.text(203, front_y + 74, "REALITY", "t-res")
    # ENTRY
    s.rect(20, entry_y, 350, 96, "core")
    s.text(195, entry_y + 24, "ENTRY", "t-name", "middle")
    s.text(195, entry_y + 46, f"{entry_lines[0]} · {entry_lines[1]}", "t-txt", "middle")
    s.text(195, entry_y + 66, f"{entry_lines[2]} · {entry_lines[3]}", "t-txt", "middle")
    s.line([(76, dev_bottom), (76, entry_y)], "main")
    s.text(84, z2 + 40, "AmneziaWG", "t-main")
    s.text(84, z2 + 55, "3.1, UDP", "t-main")
    s.line([(314, dev_bottom), (314, entry_y)], "ctl")
    s.text(322, front_y + 74, "SSH", "t-ctl")
    # российская ветка внутри зоны
    ru_y = entry_y + 126
    s.box(20, ru_y, 168, 56, "node", *names["ru"], pad=4)
    s.box(214, ru_y, 142, 56, "opt", *names["socks"], pad=4)
    s.line([(104, entry_y + 96), (104, ru_y)], "plain")
    s.line([(285, entry_y + 96), (285, ru_y)], "opt")
    s.line([(214, ru_y + 28), (188, ru_y + 28)], "opt")
    # EXIT
    z3 = z2 + 340
    s.zone(10, z3, 370, 264, t("ЗА РУБЕЖОМ", "ABROAD"))
    ex_y = z3 + 46
    for index, key in enumerate(("e1", "e2", "e3")):
        x = 20 + index * 119
        s.box(x, ex_y, 112, 76, "exit" if index == 0 else "cold", *names[key], pad=4)
        s.dot(x + 112, ex_y, "dot-ctl")
        s.line([(x + 56, ex_y + 76), (x + 56, ex_y + 100)], "tun" if index == 0 else "cold")
    s.rect(20, ex_y + 100, 350, 30, "node")
    s.text(195, ex_y + 120, internet, "t-lab", "middle")
    y = s.block(20, ex_y + 152, note_tunnel, 350, "t-det")
    s.block(20, y + 4, note_warp, 350, "t-det")
    # туннели от ENTRY: вдоль правого края зоны мимо российской ветки
    s.line([(346, entry_y + 96), (346, ru_y - 14), (368, ru_y - 14), (368, ex_y - 14), (76, ex_y - 14), (76, ex_y)], "tun")
    s.line([(195, ex_y - 14), (195, ex_y)], "cold")
    s.line([(314, ex_y - 14), (314, ex_y)], "cold")
    end = s.legend(16, z3 + 288, legend, gap=14)
    s.height = int(end)
    return s


# --------------------------------------------------------------------------- потоки трафика

def traffic_flow(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: pick(lang, ru, en)  # noqa: E731
    title = t("Потоки трафика", "Traffic flow")
    sub = t("После ENTRY маршрут определяет назначение, а не способ подключения.",
            "After ENTRY the route depends on the destination, not on how the device connected.")
    desc = t(
        "Устройство подключается к ENTRY по AmneziaWG напрямую либо по VLESS через FRONT или через облачный CDN и "
        "FRONT. Дальше зарубежный трафик идёт по туннелю на действующий EXIT, российские сети и домены - напрямую "
        "с ENTRY, выбранные списки - через SOCKS5-прокси. Домены, отмеченные в профиле VLESS как «напрямую», идут "
        "с самого устройства. DNS отвечает только резолвер ENTRY. Без исправного EXIT зарубежный трафик "
        "отклоняется.",
        "A device reaches ENTRY over AmneziaWG directly, or over VLESS through FRONT, or through a cloud CDN and "
        "FRONT. From there foreign traffic goes through the tunnel to the active EXIT, Russian networks and "
        "domains leave directly from ENTRY, and selected lists go through a SOCKS5 proxy. Domains marked direct "
        "in a VLESS profile leave from the device itself. DNS is answered only by the ENTRY resolver. Without a "
        "working EXIT foreign traffic is rejected.",
    )
    ways = [
        ("node", "main", "AmneziaWG", t("напрямую на ENTRY, UDP", "straight to ENTRY, UDP")),
        ("res", "res", "VLESS → FRONT", t("по TLS, если AmneziaWG заблокирован", "over TLS when AmneziaWG is blocked")),
        ("res", "res", "VLESS → CDN → FRONT", t("в режиме белых списков", "in allowlist mode")),
    ]
    routes = [
        ("exit", "tun", t("Действующий EXIT", "Active EXIT"), t("туннель AmneziaWG", "AmneziaWG tunnel"),
         t("Зарубежные сайты", "Foreign sites"), t("видят адрес EXIT или Cloudflare", "see the EXIT or Cloudflare address")),
        ("node", "plain", t("Напрямую с ENTRY", "Direct from ENTRY"),
         t("российские сети и домены", "Russian networks and domains"),
         t("Российские сайты", "Russian sites"), t("видят адрес ENTRY", "see the ENTRY address")),
        ("opt", "opt", t("SOCKS5-прокси", "SOCKS5 proxy"),
         t("по желанию: списки или весь российский трафик", "optional: lists or all Russian traffic"),
         t("Выбранные сайты", "Selected sites"), t("видят адрес прокси", "see the proxy address")),
    ]
    notes = [
        (t("Мимо каскада", "Bypassing the cascade"),
         t("Домены, отмеченные в профиле VLESS как «напрямую», идут с самого устройства: сайт видит его адрес.",
           "Domains marked “direct” in a VLESS profile leave from the device itself: the site sees the device's "
           "address.")),
        ("DNS",
         t("Устройство спрашивает только резолвер ENTRY внутри туннеля. Российские имена разрешает российский "
           "резолвер, остальные - резолвер EXIT или серверы DoT.",
           "A device asks only the ENTRY resolver inside the tunnel. Russian names go to a Russian resolver, the "
           "rest to the EXIT resolver or DoT servers.")),
        (t("Нет исправного EXIT", "No working EXIT"),
         t("Зарубежный трафик отклоняется на ENTRY и с его адреса в интернет не выходит.",
           "Foreign traffic is rejected at ENTRY and never leaves from the ENTRY address.")),
    ]
    entry_lines = (t("DNS каскада", "cascade DNS"), t("списки доменов", "domain lists"),
                   t("выбор пути", "path choice"))

    if not narrow:
        s = Svg(760, 480, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        s.zone(14, 66, 206, 264, t("КАК ПОДКЛЮЧАЮТСЯ", "HOW DEVICES CONNECT"))
        s.zone(376, 66, 370, 264, t("КУДА ИДЁТ ТРАФИК", "WHERE TRAFFIC GOES"))
        s.rect(240, 132, 118, 136, "core")
        s.text(299, 162, "ENTRY", "t-name", "middle")
        for index, value in enumerate(entry_lines):
            s.text(299, 190 + index * 24, value, "t-txt", "middle")
        targets = (170, 200, 230)
        for index, (cls, kind, name, detail) in enumerate(ways):
            y = 92 + index * 76
            s.box(24, y, 186, 62, cls, name, detail, pad=4)
            mid = y + 31
            if mid == targets[index]:
                s.line([(210, mid), (240, mid)], kind)
            else:
                s.line([(210, mid), (226, mid), (226, targets[index]), (240, targets[index])], kind)
        for index, (cls, kind, name, detail, dest, dest_detail) in enumerate(routes):
            y = 92 + index * 76
            mid = y + 31
            s.box(388, y, 160, 62, cls, name, detail, pad=5)
            s.box(570, y, 166, 62, "node", dest, dest_detail, pad=5)
            if mid == targets[index]:
                s.line([(358, mid), (388, mid)], kind)
            else:
                s.line([(358, targets[index]), (368, targets[index]), (368, mid), (388, mid)], kind)
            s.line([(548, mid), (570, mid)], kind)
        height = max(s.note_height(238, name, body) for name, body in notes)
        for index, (name, body) in enumerate(notes):
            s.note(14 + index * 247, 346, 238, name, body, h=height)
        s.height = int(346 + height + 14)
        return s

    s = Svg(390, 900, title, desc)
    s.text(16, 28, title, "t-title")
    y = s.block(16, 48, sub, 358, "t-sub")
    top = y + 2
    s.zone(10, top, 370, 28 + 3 * 60 + 2, t("КАК ПОДКЛЮЧАЮТСЯ", "HOW DEVICES CONNECT"))
    for index, (cls, kind, name, detail) in enumerate(ways):
        s.box(20, top + 28 + index * 60, 350, 52, cls, name, detail, pad=6)
    zone_bottom = top + 28 + 3 * 60 + 2
    entry_y = zone_bottom + 26
    s.line([(195, zone_bottom), (195, entry_y)], "main")
    s.rect(20, entry_y, 350, 60, "core")
    s.text(195, entry_y + 24, "ENTRY", "t-name", "middle")
    s.text(195, entry_y + 45, " · ".join(entry_lines), "t-txt", "middle")
    out = entry_y + 86
    s.line([(195, entry_y + 60), (195, out)], "plain")
    s.zone(10, out, 370, 28 + 3 * 80 + 2, t("КУДА ИДЁТ ТРАФИК", "WHERE TRAFFIC GOES"))
    for index, (cls, kind, name, detail, dest, dest_detail) in enumerate(routes):
        ry = out + 28 + index * 80
        s.box(20, ry, 164, 72, cls, name, detail, pad=5)
        s.box(206, ry, 164, 72, "node", dest, dest_detail, pad=5)
        s.line([(184, ry + 36), (206, ry + 36)], kind)
    y = out + 28 + 3 * 80 + 2 + 12
    for name, body in notes:
        y = s.note(10, y, 370, name, body) + 10
    s.height = int(y + 4)
    return s


# --------------------------------------------------------------------------- переключение путей

def route_failover(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: pick(lang, ru, en)  # noqa: E731
    title = t("Переключение путей", "Route failover")
    sub = t("Пример: три EXIT, основной перестал отвечать. Время идёт слева направо.",
            "Example: three EXIT servers, the primary stops responding. Time runs left to right.")
    desc = t(
        "Трафик идёт через основной EXIT, туннели резервного и третьего закрыты. Когда основной не отвечает на "
        "проверку, оба резерва открываются и проверяются одновременно. Через 30-40 секунд трафик переходит на "
        "резервный, третий снова закрывается. Когда основной 15 минут отвечает без сбоев, трафик возвращается. "
        "В режиме самого быстрого пути постоянного основного нет, а если не отвечает ни один EXIT, зарубежный "
        "трафик отклоняется на ENTRY.",
        "Traffic runs through the primary EXIT while the standby and third tunnels are closed. When the primary "
        "fails a check, both standbys are opened and checked at once. After 30-40 seconds traffic moves to the "
        "standby and the third closes again. Once the primary has answered for 15 minutes without failures, "
        "traffic returns. In fastest-path mode there is no fixed primary, and if no EXIT responds, foreign "
        "traffic is rejected at ENTRY.",
    )
    lanes = [t("EXIT основной", "EXIT primary"), t("EXIT резервный", "EXIT standby"), t("EXIT третий", "EXIT third")]
    # состояние дорожки в каждой из пяти фаз: run, open, bad, idle
    states = [
        ("run", "bad", "bad", "open", "run"),
        ("idle", "open", "run", "run", "idle"),
        ("idle", "open", "idle", "idle", "idle"),
    ]
    captions = [
        t("Обычная работа: трафик через основной, резервы закрыты.",
          "Normal operation: traffic through the primary, standbys closed."),
        t("Основной не отвечает: оба резерва открыты и проверяются.",
          "The primary is silent: both standbys are opened and checked."),
        t("Через 30-40 с трафик на резервном, третий снова закрыт.",
          "After 30-40 s traffic is on the standby; the third closes again."),
        t("Основной снова отвечает, за ним идёт наблюдение.",
          "The primary answers again and is being watched."),
        t("15 минут без сбоев: трафик возвращён на основной.",
          "15 minutes without failures: traffic returns to the primary."),
    ]
    legend = [
        ("box:b-run", t("несёт трафик", "carries traffic")),
        ("box:b-open", t("туннель открыт, проверяется", "tunnel open, being checked")),
        ("box:b-bad", t("не отвечает", "not responding")),
        ("idle", t("туннель закрыт (холодный резерв)", "tunnel closed (cold standby)")),
        ("main", t("переход трафика", "traffic moves")),
    ]
    fastest = t(
        "В режиме самого быстрого пути постоянного основного нет. Переключатель измеряет задержку, потери и "
        "скорость всех путей и держит трафик на лучшем из устойчивых; ради одной скорости он переходит, только "
        "когда другой путь выиграл два круга замеров.",
        "In fastest-path mode there is no fixed primary. The selector measures delay, loss and speed of every "
        "path and keeps traffic on the best stable one; for speed alone it moves only after another path has won "
        "two measurement rounds.",
    )
    none = t("Если не отвечает ни один EXIT, зарубежный трафик отклоняется на ENTRY и с его адреса не выходит.",
             "If no EXIT responds, foreign traffic is rejected at ENTRY and never leaves from its address.")

    def bars(s: Svg, edges: list[float], rows: list[float], height: float) -> None:
        for lane, y in enumerate(rows):
            phase = 0
            while phase < 5:
                state, last = states[lane][phase], phase
                while last + 1 < 5 and states[lane][last + 1] == state:
                    last += 1
                x0, x1 = edges[phase], edges[last + 1]
                if state == "idle":
                    s.line([(x0 + 4, y + height / 2), (x1 - 4, y + height / 2)], "idle", arrow=False)
                else:
                    s.rect(x0 + 2, y, x1 - x0 - 4, height, f"b-{state}", 5)
                phase = last + 1

    if not narrow:
        s = Svg(760, 470, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        edges = [170.0, 290.0, 404.0, 520.0, 640.0, 744.0]
        rows = [92.0, 144.0, 196.0]
        depth = max(s.lines_of(caption, edges[phase + 1] - edges[phase] - 10, "t-det")
                    for phase, caption in enumerate(captions)) * 16.5
        s.rect(14, 72, 732, 176 + depth, "zone", 10)
        for edge in edges[1:-1]:
            s.parts.append(f'<path d="M{edge:g},80 L{edge:g},{238 + depth:g}" class="tick" fill="none"/>')
        for lane, y in enumerate(rows):
            s.text(26, y + 17, lanes[lane], "t-name")
        bars(s, edges, rows, 26)
        s.line([(404, 118), (404, 144)], "main", width=2.6)
        s.line([(640, 144), (640, 118)], "main", width=2.6)
        for phase, caption in enumerate(captions):
            width = edges[phase + 1] - edges[phase] - 10
            s.block((edges[phase] + edges[phase + 1]) / 2, 252, caption, width, "t-det", "middle")
        y = s.legend(20, 272 + depth, legend)
        y = s.block(20, y + 8, fastest, 720, "t-det")
        y = s.block(20, y + 6, none, 720, "t-det")
        s.height = int(y + 4)
        return s

    s = Svg(390, 700, title, desc)
    s.text(16, 28, title, "t-title")
    y = s.block(16, 48, sub, 358, "t-sub")
    top = y + 4
    edges = [20.0, 90.0, 160.0, 230.0, 300.0, 370.0]
    rows = [top + 62, top + 122, top + 182]
    s.rect(10, top, 370, 226, "zone", 10)
    for phase in range(5):
        s.number((edges[phase] + edges[phase + 1]) / 2, top + 22, phase + 1)
    for edge in edges[1:-1]:
        s.parts.append(f'<path d="M{edge:g},{top + 10:g} L{edge:g},{top + 216:g}" class="tick" fill="none"/>')
    for lane, row in enumerate(rows):
        s.text(22, row - 7, lanes[lane], "t-lab")
    bars(s, edges, rows, 22)
    s.line([(160, rows[0] + 22), (160, rows[1])], "main", width=2.6)
    s.line([(300, rows[1]), (300, rows[0] + 22)], "main", width=2.6)
    y = top + 248
    for phase, caption in enumerate(captions):
        s.number(26, y - 4, phase + 1)
        y = s.block(44, y, caption, 330, "t-det") + 5
    y = s.legend(16, y + 12, legend, gap=14)
    y = s.block(16, y + 6, fastest, 358, "t-det")
    y = s.block(16, y + 6, none, 358, "t-det")
    s.height = int(y + 4)
    return s


# --------------------------------------------------------------------------- управляющий контур

def control_plane(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: pick(lang, ru, en)  # noqa: E731
    title = t("Управляющий контур", "Control plane")
    sub = t("Вся работа ведётся с ENTRY. Трафик пользователей от контроллера не зависит.",
            "All work is done on ENTRY. User traffic does not depend on the controller.")
    desc = t(
        "Оператор входит по SSH только на ENTRY. Там находятся меню kalimera с картой каскада, установщик "
        "kalimera-deploy с inventory и Vault, проверка cascade-check, ревизия конфигурации и журнал операций. "
        "ENTRY применяет конфигурацию и выполняет команды на FRONT и на каждом EXIT по SSH. У каждого сервера "
        "своя отметка ревизии и свои сторожа, которые работают без контроллера.",
        "The operator logs in over SSH to ENTRY only. ENTRY holds the kalimera menu with the cascade map, the "
        "kalimera-deploy installer with the inventory and Vault, cascade-check, the configuration revision and "
        "the operations journal. ENTRY applies configuration and runs commands on FRONT and on every EXIT over "
        "SSH. Each server keeps its own revision mark and its own watchdogs, which work without the controller.",
    )
    tools = [
        ("kalimera", t("меню и карта каскада", "menu and cascade map")),
        ("kalimera-deploy", t("Ansible, inventory, Vault", "Ansible, inventory, Vault")),
        ("cascade-check", t("проверка всех серверов", "checks every server")),
        (t("ревизия и журнал", "revision and journal"), t("что и когда применено", "what was applied and when")),
    ]
    mark = t("ревизия · свои сторожа", "revision · own watchdogs")
    servers = [
        ("res", "FRONT"),
        ("exit", t("EXIT основной", "EXIT primary")),
        ("cold", t("EXIT резервный", "EXIT standby")),
        ("cold", t("EXIT третий", "EXIT third")),
    ]
    channel = t("по SSH: применение конфигурации, команды, проверки", "over SSH: configuration, commands, checks")
    notes = [
        (t("Два уровня доступа", "Two access levels"),
         t("Состояние и проверки - без пароля. Изменения, профили и ссылки - с паролем sudo.",
           "Status and checks need no password. Changes, profiles and links ask for the sudo password.")),
        (t("Без агентов", "Agentless"),
         t("На FRONT и EXIT нет управляющих служб: ENTRY входит по SSH ключом, который принят только с его "
           "адреса. Если публичный адрес EXIT закрыт, им управляют через туннель.",
           "FRONT and EXIT run no management service: ENTRY logs in over SSH with a key accepted only from its "
           "address. If the public address of an EXIT is closed, it is managed through the tunnel.")),
        (t("Одна конфигурация", "One configuration"),
         t("Inventory и Vault лежат на ENTRY. Каждое применение получает ревизию, каждый сервер хранит её "
           "отметку: отставший сервер виден сразу.",
           "The inventory and Vault live on ENTRY. Every run gets a revision and every server keeps its mark, so "
           "a server that is behind shows up at once.")),
        (t("Трафик не зависит от контроллера", "Traffic does not depend on the controller"),
         t("Туннели, переключатель путей и сторожа - службы на самих серверах. Они работают, когда deploy и "
           "меню не запущены.",
           "Tunnels, the path selector and the watchdogs are services on the servers themselves. They keep "
           "working while no deploy or menu is running.")),
    ]
    operator = (t("Оператор", "Operator"), t("терминал, SSH-ключ", "terminal, SSH key"))
    controller = t("контроллер каскада", "cascade controller")

    if not narrow:
        s = Svg(760, 520, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        s.box(20, 168, 120, 64, "ctl", *operator, pad=6)
        s.line([(140, 200), (184, 200)], "ctl")
        s.text(162, 192, "SSH", "t-ctl", "middle")
        s.rect(184, 72, 236, 256, "core")
        s.text(302, 98, "ENTRY", "t-name", "middle")
        s.text(302, 116, controller, "t-det", "middle")
        for index, (name, detail) in enumerate(tools):
            y = 130 + index * 48
            s.rect(196, y, 212, 40, "node", 6)
            s.text(208, y + 17, name, "t-cmd")
            s.text(208, y + 33, detail, "t-det")
        starts = (150, 185, 220, 255)
        for index, (cls, name) in enumerate(servers):
            y = 72 + index * 64
            s.box(560, y, 186, 52, cls, name, mark, pad=6)
            s.line([(420, starts[index]), (490, starts[index]), (490, y + 26), (560, y + 26)], "ctl")
        s.text(490, 344, channel, "t-ctl", "middle")
        height = max(s.note_height(362, name, body) for name, body in notes)
        for index, (name, body) in enumerate(notes):
            s.note(14 + (index % 2) * 370, 362 + (index // 2) * (height + 8), 362, name, body, h=height)
        s.height = int(362 + 2 * height + 8 + 14)
        return s

    s = Svg(390, 900, title, desc)
    s.text(16, 28, title, "t-title")
    y = s.block(16, 48, sub, 358, "t-sub")
    top = y + 2
    s.box(125, top, 140, 54, "ctl", *operator, pad=6)
    s.line([(195, top + 54), (195, top + 84)], "ctl")
    s.text(203, top + 73, "SSH", "t-ctl")
    ey = top + 84
    s.rect(10, ey, 370, 250, "core")
    s.text(195, ey + 26, "ENTRY", "t-name", "middle")
    s.text(195, ey + 44, controller, "t-det", "middle")
    for index, (name, detail) in enumerate(tools):
        ty = ey + 58 + index * 46
        s.rect(22, ty, 346, 40, "node", 6)
        s.text(34, ty + 17, name, "t-cmd")
        s.text(34, ty + 33, detail, "t-det")
    zy = ey + 250 + 26
    s.line([(195, ey + 250), (195, zy)], "ctl")
    s.zone(10, zy, 370, 28 + 2 * 70 + 2, t("ПО SSH: КОНФИГУРАЦИЯ, КОМАНДЫ, ПРОВЕРКИ", "OVER SSH: CONFIGURATION, COMMANDS, CHECKS"))
    sy = zy + 28
    for index, (cls, name) in enumerate(servers):
        s.box(20 + (index % 2) * 178, sy + (index // 2) * 70, 172, 62, cls, name, mark, pad=6)
    y = sy + 2 * 70 + 2 + 12
    for name, body in notes:
        y = s.note(10, y, 370, name, body) + 10
    s.height = int(y + 4)
    return s


# --------------------------------------------------------------------------- восстановление

def recovery(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: pick(lang, ru, en)  # noqa: E731
    title = t("Логика восстановления", "Recovery logic")
    sub = t("Каждый уровень сам замечает неисправность, действует и возвращается к обычной работе.",
            "Each layer detects a fault, acts and returns to normal operation on its own.")
    desc = t(
        "Четыре уровня восстановления. Путь до EXIT: переключатель на ENTRY раз в 10 секунд. Выход в интернет: "
        "сторож WARP на каждом EXIT раз в 10 секунд. Сервер: самовосстановление раз в 5 минут и сторож ядра. "
        "Каскад: ночные обновления и еженедельная перезагрузка серверов по одному. Вручную восстанавливается "
        "только потерянный ENTRY.",
        "Four recovery layers. Path to EXIT: the selector on ENTRY every 10 seconds. Internet exit: the WARP "
        "watchdog on each EXIT every 10 seconds. Server: self-heal every 5 minutes and the kernel watchdog. "
        "Cascade: nightly updates and a weekly one-by-one reboot. Only a lost ENTRY is restored by hand.",
    )
    heads = [t("Замечает", "Detects"), t("Определяет причину", "Finds the cause"), t("Действует", "Acts"),
             t("Возвращает", "Returns")]
    rows = [
        ("core", t("Путь до EXIT", "Path to EXIT"), t("переключатель на ENTRY, каждые 10 с", "selector on ENTRY, every 10 s"), [
            t("нет ответа, потери пакетов, выросшая задержка", "no answer, packet loss, growing delay"),
            t("адрес заблокирован, туннель заблокирован или отказал сервер",
              "address blocked, tunnel blocked, or server failure"),
            t("туннель внутри TLS, новый исходный порт, трафик на другой EXIT",
              "tunnel inside TLS, new source port, traffic to another EXIT"),
            t("после 15 минут устойчивых ответов или при следующем выборе по скорости",
              "after 15 min of stable answers, or at the next speed-based choice"),
        ]),
        ("exit", t("Выход в интернет", "Internet exit"), t("сторож WARP на каждом EXIT, каждые 10 с", "WARP watchdog on each EXIT, every 10 s"), [
            t("две неудачные проверки подряд или задержка данных", "two failed checks in a row, or delayed data"),
            t("не отвечает узел Cloudflare или сам протокол", "the Cloudflare endpoint or the protocol itself is silent"),
            t("прямой выход с адреса EXIT, запасные адреса, через 5 минут - MASQUE",
              "direct exit from the EXIT address, spare endpoints, MASQUE after 5 min"),
            t("на WARP после 90 с чистых проверок, на WireGuard после 15 минут",
              "to WARP after 90 s of clean checks, to WireGuard after 15 min"),
        ]),
        ("node", t("Сервер", "Server"), t("самовосстановление каждые 5 минут, сторож ядра", "self-heal every 5 min, kernel watchdog"), [
            t("не прошла проверка службы или правила; сбой или зависание ядра",
              "a service or rule check failed; kernel panic or hang"),
            t("какая именно проверка не прошла", "which exact check failed"),
            t("действие для этой проверки: перезапуск службы, возврат правила; перезагрузка",
              "the fix for that check: restart the service, restore the rule; reboot"),
            t("следующая проверка подтверждает; счёт - в недельной сводке",
              "the next check confirms it; totals go into the weekly summary"),
        ]),
        ("ctl", t("Каскад", "Cascade"), t("ENTRY, каждую ночь и раз в неделю", "ENTRY, nightly and weekly"), [
            t("обновления Ubuntu, новое ядро, срок сертификатов", "Ubuntu updates, a new kernel, certificate expiry"),
            t("предохранители: поднимется ли сервер после перезагрузки",
              "guards: will the server come back after a reboot"),
            t("перезагрузка серверов по одному с проверкой каскада после каждого",
              "reboots servers one by one and checks the cascade after each"),
            t("если сервер не вернулся - остановка и сообщение в Telegram",
              "if a server does not return, it stops and sends a Telegram notice"),
        ]),
    ]
    manual = t(
        "Вручную остаётся одно: потерянный ENTRY восстанавливается на новом сервере из зашифрованной копии, "
        "которая раз в сутки сохраняется на EXIT и FRONT.",
        "One thing stays manual: a lost ENTRY is restored on a new server from the encrypted copy that is saved "
        "to EXIT and FRONT once a day.",
    )

    if not narrow:
        s = Svg(760, 560, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        col_w, gap, x0 = 133.0, 14.0, 172.0
        xs = [x0 + index * (col_w + gap) for index in range(4)]
        for index, head in enumerate(heads):
            s.rect(xs[index], 66, col_w, 28, "head", 6)
            s.text(xs[index] + col_w / 2, 85, head, "t-lab", "middle")
            if index:
                s.line([(xs[index] - gap + 2, 80), (xs[index] - 2, 80)], "plain", width=1.8)
        y = 104.0
        for cls, name, detail, cells in rows:
            lines = max(s.lines_of(cell, col_w - 16, "t-det") for cell in cells)
            head_lines = s.lines_of(name, 134, "t-name") * 19 + s.lines_of(detail, 134, "t-det") * 16.5
            height = max(lines * 16.5 + 22, head_lines + 22)
            s.box(14, y, 150, height, cls, name, detail, pad=8)
            for index, cell in enumerate(cells):
                s.rect(xs[index], y, col_w, height, "node", 6)
                s.block(xs[index] + 8, y + 20, cell, col_w - 16, "t-det")
            y += height + 8
        y = s.block(20, y + 14, manual, 720, "t-det")
        s.height = int(y + 4)
        return s

    s = Svg(390, 1200, title, desc)
    s.text(16, 28, title, "t-title")
    y = s.block(16, 48, sub, 358, "t-sub") + 2
    for cls, name, detail, cells in rows:
        inner = 370 - 24
        body = sum(max(s.lines_of(cell, inner - 110, "t-det") * 16.5, len(wrap_label(heads[index])) * 14)
                   for index, cell in enumerate(cells)) + len(cells) * 8
        head_h = 46
        s.rect(10, y, 370, head_h + body + 12, "node")
        s.rect(10, y, 370, head_h, cls)
        s.text(22, y + 20, name, "t-name")
        s.text(22, y + 37, detail, "t-det")
        cy = y + head_h + 20
        for index, cell in enumerate(cells):
            for line_index, piece in enumerate(wrap_label(heads[index])):
                s.text(22, cy + line_index * 14, piece, "t-lab")
            end = s.block(132, cy, cell, inner - 110, "t-det")
            cy = max(end, cy + len(wrap_label(heads[index])) * 14) + 8
        y = cy - 8 + 14
    y = s.block(16, y + 6, manual, 358, "t-det")
    s.height = int(y + 4)
    return s


def wrap_label(value: str) -> list[str]:
    from svgkit import wrap
    return wrap(value, 104, 12, True)




DIAGRAMS = {
    "architecture": architecture,
    "traffic-flow": traffic_flow,
    "route-failover": route_failover,
    "control-plane": control_plane,
    "recovery": recovery,
}


def build(target: Path = ASSETS) -> list[Path]:
    written = []
    for name, maker in DIAGRAMS.items():
        for lang in ("ru", "en"):
            for narrow in (False, True):
                path = target / f"{name}-{lang}{'-mobile' if narrow else ''}.svg"
                path.write_text(maker(lang, narrow).render(), encoding="utf-8", newline="\n")
                written.append(path)
    return written


if __name__ == "__main__":
    for item in build():
        print(item.relative_to(ROOT).as_posix())
