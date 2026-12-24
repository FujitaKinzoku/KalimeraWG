"""Схемы входа по VLESS: аварийный канал через бакет S3, режимы его работы, пути входа устройства.

Команды, сроки и порядок путей взяты из docs/bucket-channel.md, docs/front-relay.md,
roles/front/files/kalimera-bucket.py и roles/front/templates/vless-user.py.j2; при
изменении поведения правятся тексты здесь и схемы пересобираются.
"""

from __future__ import annotations

from svgkit import SIZES, Svg, text_width, wrap

CHIP = 28.0
# Знак моноширинного шрифта в долях кегля, с запасом: у Menlo и SF Mono - 0,6.
MONO = 0.61


def _fit(s: Svg, width: float, name: str, detail: str, pad: float) -> float:
    """Высота блока, в который помещаются название и пояснение."""
    inner = width - 2 * pad
    return s.lines_of(name, inner, "t-name") * 19 + (s.lines_of(detail, inner, "t-det") * 16.5 if detail else 0) + 16


def _mono_width(text: str) -> float:
    return len(text) * MONO * SIZES["t-cmd"]


def _mono_wrap(text: str, width: float) -> list[str]:
    """Перенос команды по словам: знаки моноширинного шрифта одной ширины. Ключ не отрывается от значения."""
    words: list[str] = []
    for word in text.split(" "):
        if words and words[-1].startswith("--") and " " not in words[-1] and not word.startswith("-"):
            words[-1] += f" {word}"
        else:
            words.append(word)
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = f"{current} {word}".strip()
        if current and _mono_width(candidate) > width:
            lines.append(current)
            current = word
        else:
            current = candidate
    lines.append(current)
    return lines


def _parts(s: Svg, x: float, y: float, width: float, parts: list[tuple[str, str]], draw: bool = True) -> float:
    """Абзацы ячейки: команда - моноширинным шрифтом, пояснение - обычным. Возвращает y следующей строки."""
    for cls, value in parts:
        if cls == "t-cmd":
            for line in _mono_wrap(value, width):
                if draw:
                    s.text(x, y, line, cls)
                y += 17
            y += 2
        else:
            for line in wrap(value, width, SIZES[cls], False):
                if draw:
                    s.text(x, y, line, cls)
                y += 16.5
    return y


def _chip(s: Svg, x: float, y: float, width: float, label: str, cls: str) -> None:
    s.rect(x, y, width, CHIP, cls, 14)
    s.text(x + width / 2, y + 18.5, label, "t-chip", "middle")


def _profile(s: Svg, x: float, y: float, width: float, label: str) -> None:
    """Профиль в приложении: то, что выбирает человек."""
    s.rect(x, y, width, CHIP, "head", 6)
    s.text(x + width / 2, y + 18.5, label, "t-cmd", "middle")


# --------------------------------------------------------------------------- как работает канал

def bucket(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: ru if lang == "ru" else en  # noqa: E731
    title = t("Аварийный канал через бакет S3", "Emergency channel through an S3 bucket")
    sub = t("Телефон и FRONT не соединяются друг с другом: оба обращаются только к хранилищу.",
            "The phone and FRONT never connect to each other: both talk to the storage only.")
    desc = t(
        "Обычный вход по VLESS: телефон с профилем -MAIN или -AUTO сам открывает соединение с облачным CDN или "
        "прямо с FRONT, где Nginx и Xray принимают соединения на TCP 443. Аварийный канал: телефон с профилем "
        "-BUCKET и отдельная служба Xray на FRONT, kalimera-bucket.service, обращаются только к бакету S3. Обе "
        "стороны пишут в него объекты и читают их, служба порт не открывает и сама опрашивает бакет. Прямого "
        "соединения между телефоном и FRONT нет. От FRONT трафик идёт на ENTRY и дальше как обычно. Ключ доступа "
        "к бакету лежит в Vault на ENTRY, в конфигурации службы на FRONT и в профиле -BUCKET каждого устройства. "
        "Хранилище видит только зашифрованные объекты. Пока канал не включён, служба остановлена, и FRONT к "
        "хранилищу не обращается; в режиме «стук» он раз в минуту читает список папки.",
        "Ordinary VLESS entry: a phone with the -MAIN or -AUTO profile opens a connection to the cloud CDN or "
        "straight to FRONT, where Nginx and Xray accept connections on TCP 443. Emergency channel: a phone with "
        "the -BUCKET profile and a separate Xray service on FRONT, kalimera-bucket.service, talk to the S3 bucket "
        "only. Both sides write objects to it and read them; the service opens no port and polls the bucket "
        "itself. There is no direct connection between the phone and FRONT. From FRONT traffic goes to ENTRY and "
        "on as usual. The bucket access key is stored in the Vault on ENTRY, in the service configuration on "
        "FRONT and in the -BUCKET profile of every device. The storage sees only encrypted objects. Until the "
        "channel is switched on, the service is stopped and FRONT does not touch the storage; in “knock” mode it "
        "reads the folder list once a minute.",
    )
    zones = [t("ОБЫЧНЫЙ ВХОД ПО VLESS", "ORDINARY VLESS ENTRY"),
             t("АВАРИЙНЫЙ КАНАЛ ЧЕРЕЗ БАКЕТ", "EMERGENCY CHANNEL THROUGH THE BUCKET")]
    phone_ord = (t("Телефон", "Phone"), t("профили -MAIN, -AUTO", "profiles -MAIN, -AUTO"))
    cloud_ord = (t("Облачный CDN", "Cloud CDN"), t("или напрямую", "or directly"))
    front_ord = ("FRONT", t("Nginx и Xray принимают соединения: TCP 443", "Nginx and Xray accept connections: TCP 443"))
    phone_bkt = (t("Телефон", "Phone"), t("профиль -BUCKET: Xray, транспорт XDRIVE", "profile -BUCKET: Xray, XDRIVE transport"))
    cloud_bkt = (t("Бакет S3", "S3 bucket"), t("оба пишут и читают объекты", "both write and read objects"))
    front_bkt = ("FRONT", t("kalimera-bucket.service: отдельный Xray, порт не открывает, сам опрашивает бакет",
                            "kalimera-bucket.service: a separate Xray, opens no port, polls the bucket itself"))
    entry = ("ENTRY", t("дальше как обычно: EXIT и интернет", "then as usual: EXIT and the internet"))
    none = t("прямого соединения нет", "no direct connection")
    legend = [
        ("res", t("стрелка: кто открывает соединение", "arrow: who opens the connection")),
        ("bad", t("соединения нет", "no connection")),
        ("dot", t("здесь лежит ключ доступа к бакету", "the bucket access key is stored here")),
    ]
    notes = [
        (t("Ключ доступа", "Access key"),
         t("Один ключ с правами только на этот бакет: в Vault на ENTRY, в конфигурации службы на FRONT и в профиле "
           "-BUCKET каждого устройства.",
           "One key with rights to this bucket only: in the Vault on ENTRY, in the service configuration on FRONT "
           "and in the -BUCKET profile of every device.")),
        (t("Что видит хранилище", "What the storage sees"),
         t("Только зашифрованные объекты: каналу обязателен VLESS Encryption. Со стороны сети телефон обращается "
           "только к хранилищу.",
           "Only encrypted objects: the channel requires VLESS Encryption. On the network the phone talks to the "
           "storage only.")),
        (t("Холодный резерв", "Cold reserve"),
         t("Пока канал не включён, служба остановлена, и FRONT не шлёт в хранилище ни одного запроса (в режиме "
           "«стук» - один запрос списка в минуту). В профиль -AUTO канал не входит.",
           "Until the channel is switched on, the service is stopped and FRONT sends no request to the storage (in "
           "“knock” mode, one list request a minute). The channel is not part of the -AUTO profile.")),
    ]

    if not narrow:
        s = Svg(760, 600, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        h1 = max(_fit(s, 150, *phone_ord, 6), _fit(s, 160, *cloud_ord, 6), _fit(s, 194, *front_ord, 6))
        h2 = max(_fit(s, 150, *phone_bkt, 6), _fit(s, 160, *cloud_bkt, 6), _fit(s, 194, *front_bkt, 6))
        first = 30 + h1 + 14
        second = 30 + h2 + 40
        y1, y2 = 96.0, 66 + first + 10 + 30
        bottom = y2 + h2
        s.zone(14, 66, 612, first, zones[0])
        s.zone(14, 66 + first + 10, 612, second, zones[1])
        for y, height, phone, cloud, front in ((y1, h1, phone_ord, cloud_ord, front_ord),
                                               (y2, h2, phone_bkt, cloud_bkt, front_bkt)):
            s.box(24, y, 150, height, "node", *phone, pad=6)
            s.box(218, y, 160, height, "opt", *cloud, pad=6)
            s.box(422, y, 194, height, "res", *front, pad=6)
        s.box(648, 66, 98, first + 10 + second, "core", *entry, pad=6)
        m1, m2 = y1 + h1 / 2, y2 + h2 / 2
        # Стрелка идёт от того, кто открывает соединение: к бакету - с обеих сторон.
        s.line([(174, m1), (218, m1)], "res")
        s.line([(378, m1), (422, m1)], "res")
        s.line([(616, m1), (648, m1)], "res")
        s.line([(174, m2), (218, m2)], "res")
        s.line([(422, m2), (378, m2)], "res")
        s.line([(616, m2), (648, m2)], "res")
        half = text_width(none, SIZES["t-bad"], True) / 2 + 10
        rail = bottom + 20
        s.line([(99, bottom), (99, rail), (298 - half, rail)], "bad", arrow=False)
        s.line([(298 + half, rail), (519, rail), (519, bottom)], "bad", arrow=False)
        s.text(298, rail + 4, none, "t-bad", "middle")
        for x, y in ((174, y2), (616, y2), (746, 66)):
            s.dot(x, y)
        y = s.legend(20, 66 + first + 10 + second + 24, legend) - 4
        height = max(s.note_height(238, name, body) for name, body in notes)
        for number, (name, body) in enumerate(notes):
            s.note(14 + number * 247, y, 238, name, body, h=height)
        s.height = int(y + height + 14)
        return s

    s = Svg(390, 1000, title, desc)
    y = s.block(16, 28, title, 358, "t-title")
    y = s.block(16, y - 4, sub, 358, "t-sub") + 2
    # В узком блоке имена профилей остаются на одной строке.
    row = (("node", (phone_ord[0], phone_ord[1].replace(" ", "\n", 1))), ("opt", cloud_ord), ("res", front_ord))
    h1 = max(_fit(s, 102, *box, 4) for _cls, box in row)
    s.zone(10, y, 370, 28 + h1 + 10, zones[0])
    for number, (cls, box) in enumerate(row):
        s.box(20 + number * 124, y + 28, 102, h1, cls, *box, pad=4)
    for x in (122, 246):
        s.line([(x, y + 28 + h1 / 2), (x + 22, y + 28 + h1 / 2)], "res")
    y += 28 + h1 + 10 + 10
    hp, hb = _fit(s, 350, *phone_bkt, 6), _fit(s, 250, *cloud_bkt, 6)
    hf, he = _fit(s, 350, *front_bkt, 6), _fit(s, 350, *entry, 6)
    py = y + 28
    by = py + hp + 30
    fy = by + hb + 30
    ey = fy + hf + 26
    s.zone(10, y, 370, ey + he + 10 - y, zones[1])
    s.box(20, py, 350, hp, "node", *phone_bkt, pad=6)
    s.box(120, by, 250, hb, "opt", *cloud_bkt, pad=6)
    s.box(20, fy, 350, hf, "res", *front_bkt, pad=6)
    s.box(20, ey, 350, he, "core", *entry, pad=6)
    s.line([(245, py + hp), (245, by)], "res")
    s.line([(245, fy), (245, by + hb)], "res")
    s.line([(195, fy + hf), (195, ey)], "res")
    # Слева мимо бакета - соединение, которого нет.
    words = wrap(none, 92, SIZES["t-bad"], True)
    centre, span = (py + hp + fy) / 2, len(words) * 15 / 2
    s.line([(70, py + hp), (70, centre - span - 5)], "bad", arrow=False)
    s.line([(70, centre + span + 5), (70, fy)], "bad", arrow=False)
    for number, word in enumerate(words):
        s.text(70, centre - span + 11 + number * 15, word, "t-bad", "middle")
    for dot_y in (py, fy, ey):
        s.dot(370, dot_y)
    y = s.legend(16, ey + he + 10 + 24, legend, gap=14) - 4
    for name, body in notes:
        y = s.note(10, y, 370, name, body) + 10
    s.height = int(y + 4)
    return s


# --------------------------------------------------------------------------- режимы работы канала

def bucket_modes(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: ru if lang == "ru" else en  # noqa: E731
    title = t("Аварийный канал: режимы работы", "Emergency channel: modes of use")
    sub = t("Канал работает, только пока включён: командой, на срок или «стуком» телефона.",
            "The channel works only while it is switched on: by command, for a set time, or by a phone “knock”.")
    heads = [t("По команде", "By command"), t("На срок", "For a set time"), t("«Стук» телефона", "Phone “knock”")]
    cold = t("Служба kalimera-bucket.service остановлена и не включена в автозапуск. FRONT не шлёт в хранилище ни "
             "одного запроса.",
             "The kalimera-bucket.service unit is stopped and not enabled at boot. FRONT sends no request to the "
             "storage.")
    cold_knock = t("Служба остановлена. Раз в 60 секунд FRONT одним запросом читает список папки sessions/.",
                   "The service is stopped. Every 60 seconds FRONT reads the list of the sessions/ folder with one "
                   "request.")
    on_command = t("Убирает объекты прежних подключений и запускает службу.",
                   "Removes the objects of earlier connections and starts the service.")
    on_hours = t("То же на срок: от 1 до 720 часов.", "The same for a set time: 1 to 720 hours.")
    on_knock = t("Телефон подключается профилем -BUCKET и оставляет запись в sessions/. Служба запускается сама в "
                 "течение минуты.",
                 "A phone connects with the -BUCKET profile and leaves a record in sessions/. The service starts by "
                 "itself within a minute.")
    run_command = t("Работает, пока не выключат. Служба перезапускается сама: не чаще раза в 6 часов, в первую паузу "
                    "в 3 минуты без трафика; без паузы - через 24 часа.",
                    "Runs until it is switched off. The service restarts itself: at most once in 6 hours, at the "
                    "first 3-minute pause without traffic; with no pause, after 24 hours.")
    run_hours = t("Когда срок выйдет, канал выключится сам.", "When the time is up, the channel switches itself off.")
    run_knock = t("После 30 минут без трафика канал засыпает сам и ждёт следующего «стука».",
                  "After 30 minutes without traffic the channel goes back to sleep and waits for the next “knock”.")
    off = t("Служба остановлена, папка бакета очищена. Так же канал выключается сам: когда выходит срок и когда он "
            "засыпает после «стука».",
            "The service is stopped and the bucket folder is cleaned. The channel switches itself off the same way: "
            "when the time is up and when it goes to sleep after a “knock”.")
    # Этап: (класс блока, класс подписи, название, пояснение, [(первый столбец, последний, абзацы)]).
    rows = [
        ("cold", "t-lab", t("Холодный резерв", "Cold reserve"), t("настроен и ждёт", "set up and waiting"),
         [(0, 1, [("t-det", cold)]), (2, 2, [("t-det", cold_knock)])]),
        ("ctl", "t-ctl", t("Включение", "Switching on"), t("команда или телефон", "a command or the phone"),
         [(0, 0, [("t-cmd", "vless-user bucket on"), ("t-det", on_command)]),
          (1, 1, [("t-cmd", "vless-user bucket on --hours 12"), ("t-det", on_hours)]),
          (2, 2, [("t-det", on_knock)])]),
        ("exit", "t-tun", t("Канал включён", "Channel on"),
         t("-BUCKET подключается", "-BUCKET connects"),
         [(0, 0, [("t-det", run_command)]), (1, 1, [("t-det", run_hours)]), (2, 2, [("t-det", run_knock)])]),
        ("ctl", "t-ctl", t("Выключение", "Switching off"), t("снова холодный резерв", "cold reserve again"),
         [(0, 2, [("t-cmd", "vless-user bucket off"), ("t-det", off)])]),
    ]
    notes = [
        t("Команды выполняются на FRONT. С ENTRY - те же команды через kalimera-on front, например kalimera-on front "
          "vless-user bucket on. Состояние канала показывает vless-user bucket: к хранилищу эта команда не "
          "обращается.",
          "The commands run on FRONT. From ENTRY the same commands go through kalimera-on front, for example "
          "kalimera-on front vless-user bucket on. vless-user bucket shows the channel state without touching the "
          "storage."),
        t("Пока канал включён, FRONT опрашивает хранилище несколько раз в секунду: выключайте его, когда основной "
          "путь вернулся. На устройстве выбирают профиль -BUCKET.",
          "While the channel is on, FRONT polls the storage several times a second: switch it off when the main path "
          "is back. On the device the -BUCKET profile is selected."),
        t("«Стук» выбирают при подключении канала: он нужен, когда до FRONT и ENTRY не добраться и по SSH. Его цена - "
          "один запрос к хранилищу раз в минуту.",
          "The “knock” is chosen when the channel is connected: it is for the case when FRONT and ENTRY cannot be "
          "reached even over SSH. It costs one storage request a minute."),
    ]
    desc = t(
        "После подключения канал лежит в холодном резерве: служба kalimera-bucket.service остановлена, и без режима "
        "«стук» FRONT не шлёт в хранилище ни одного запроса. По команде: vless-user bucket on убирает объекты прежних "
        "подключений и "
        "запускает службу; канал работает, пока его не выключат, а служба сама перезапускается не чаще раза в 6 "
        "часов в первую паузу в 3 минуты без трафика, без паузы - через 24 часа. На срок: vless-user bucket on "
        "--hours 12 включает канал на срок от 1 до 720 часов, потом он выключается сам. «Стук» телефона: раз в 60 "
        "секунд FRONT одним запросом читает список папки sessions/; телефон, который подключается профилем "
        "-BUCKET, оставляет там запись, служба запускается сама в течение минуты, а после 30 минут без трафика "
        "канал засыпает. Выключение: vless-user bucket off останавливает службу и очищает папку бакета. С ENTRY те "
        "же команды идут через kalimera-on front.",
        "After it is connected the channel lies in cold reserve: the kalimera-bucket.service unit is stopped and, "
        "without the “knock” mode, FRONT sends no request to the storage. By command: vless-user bucket on removes "
        "the objects of earlier "
        "connections and starts the service; the channel runs until it is switched off, and the service restarts "
        "itself at most once in 6 hours at the first 3-minute pause without traffic, or after 24 hours with no "
        "pause. For a set time: vless-user bucket on --hours 12 switches the channel on for 1 to 720 hours, then it "
        "switches itself off. Phone “knock”: every 60 seconds FRONT reads the list of the sessions/ folder with one "
        "request; a phone connecting with the -BUCKET profile leaves a record there, the service starts by itself "
        "within a minute, and after 30 minutes without traffic the channel goes back to sleep. Switching off: "
        "vless-user bucket off stops the service and cleans the bucket folder. From ENTRY the same commands go "
        "through kalimera-on front.",
    )

    if not narrow:
        s = Svg(760, 600, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        head_w, col_w, gap = 124.0, 192.0, 10.0
        xs = [14 + head_w + gap + number * (col_w + gap) for number in range(3)]
        for number, head in enumerate(heads):
            s.rect(xs[number], 66, col_w, 28, "head", 6)
            s.text(xs[number] + col_w / 2, 85, head, "t-lab", "middle")
        y, previous = 104.0, None
        for cls, _label, name, detail, cells in rows:
            spans = [(xs[start], xs[end] + col_w - xs[start], parts) for start, end, parts in cells]
            body = max(_parts(s, 0, 0, width - 16, parts, draw=False) for _x, width, parts in spans)
            height = max(body + 22, _fit(s, head_w, name, detail, 8))
            s.box(14, y, head_w, height, cls, name, detail, pad=8)
            for x, width, parts in spans:
                s.rect(x, y, width, height, "node", 6)
                _parts(s, x + 8, y + 20, width - 16, parts)
            if previous is not None:
                for x in xs:
                    s.line([(x + col_w / 2, previous + 2), (x + col_w / 2, y - 2)], "plain", width=1.8)
            previous = y + height
            y += height + 14
        y += 4
        for note in notes:
            y = s.block(20, y + 4, note, 720, "t-det")
        s.height = int(y + 4)
        return s

    s = Svg(390, 1200, title, desc)
    y = s.block(16, 28, title, 358, "t-title")
    y = s.block(16, y - 4, sub, 358, "t-sub") + 2
    inner, head_h = 370 - 24, 34
    for column, head in enumerate(heads):
        items = [(label, wrap(name, 104, 12, True), next(parts for start, end, parts in cells if start <= column <= end))
                 for _cls, label, name, _detail, cells in rows]
        body = sum(max(_parts(s, 0, 0, inner - 110, parts, draw=False), len(pieces) * 14) + 8
                   for _label, pieces, parts in items)
        s.rect(10, y, 370, head_h + body + 12, "node")
        s.rect(10, y, 370, head_h, "head")
        s.text(22, y + 22, head, "t-name")
        cy = y + head_h + 20
        for label, pieces, parts in items:
            for number, piece in enumerate(pieces):
                s.text(22, cy + number * 14, piece, label)
            end = _parts(s, 132, cy, inner - 110, parts)
            cy = max(end, cy + len(pieces) * 14) + 8
        y = cy - 8 + 14
    for note in notes:
        y = s.block(16, y + 6, note, 358, "t-det")
    s.height = int(y + 4)
    return s


# --------------------------------------------------------------------------- пути входа

def entry_paths(lang: str, narrow: bool) -> Svg:
    t = lambda ru, en: ru if lang == "ru" else en  # noqa: E731
    title = t("Пути входа устройства", "Device entry paths")
    sub = t("Что выбирают в приложении, что -AUTO переключает сам и что остаётся на случай аварии.",
            "What is picked in the app, what -AUTO switches by itself, and what is kept for an emergency.")
    hop = {
        "cdn": (t("облачный CDN", "cloud CDN"), "opt"),
        "spare": (t("запасной CDN", "spare CDN"), "opt"),
        "bucket": (t("бакет S3", "S3 bucket"), "opt"),
        "front": ("FRONT", "res"),
        "entry": ("ENTRY", "core-chip"),
        "reserve": (t("резервный каскад", "reserve cascade"), "cold"),
        "cascade": (t("резервный каскад: свои FRONT и ENTRY", "reserve cascade: its own FRONT and ENTRY"), "cold"),
    }
    # Путь: (профиль, вид линии, подпись первой линии, [(узел, место, стрелка идёт к предыдущему узлу)], когда).
    groups = [
        (t("ВЫБИРАЮТ В ПРИЛОЖЕНИИ", "PICKED IN THE APP"), False, [
            ("AmneziaWG", "main", "UDP", [("entry", "entry", False)],
             t("Обычная работа: напрямую на ENTRY.", "Normal operation: straight to ENTRY.")),
            ("-MAIN", "res", "TLS", [("front", "front", False), ("entry", "entry", False)],
             t("AmneziaWG заблокирован. Профиль устройства в режиме direct или FRONT без CDN.",
               "AmneziaWG is blocked. The profile of a device in direct mode, or of a FRONT without a CDN.")),
        ]),
        (t("-AUTO ПЕРЕКЛЮЧАЕТ САМ, ПО ПОРЯДКУ", "-AUTO SWITCHES BY ITSELF, IN THIS ORDER"), True, [
            ("-MAIN", "res", "", [("cdn", "cloud", False), ("front", "front", False), ("entry", "entry", False)],
             t("Основной путь: проходит и там, где открываются только разрешённые сайты.",
               "The main path: it also works where only approved sites open.")),
            ("-SPARE", "res", "", [("spare", "cloud", False), ("front", "front", False), ("entry", "entry", False)],
             t("Основной CDN исключён: обычно через 15-30 секунд. FRONT и внешний адрес те же.",
               "The main CDN is excluded, usually within 15-30 seconds. The same FRONT and external address.")),
            ("-RESERVE", "res", "", [("cascade", "wide", False)],
             t("Исключены все пути этого каскада. Внешний адрес другой.",
               "Every path of this cascade is excluded. The external address is different.")),
        ]),
        (t("АВАРИЙНЫЙ КАНАЛ: ТОЛЬКО ВРУЧНУЮ", "EMERGENCY CHANNEL: BY HAND ONLY"), False, [
            ("-BUCKET", "res", "", [("bucket", "cloud", False), ("front", "front", True), ("entry", "entry", False)],
             t("Недоступны и CDN, и прямой адрес FRONT, а хранилище открыто. Работает, пока канал включён.",
               "Neither the CDN nor the direct FRONT address is reachable, but the storage is. Works while the "
               "channel is on.")),
            ("-RESERVE-BUCKET", "res", "", [("bucket", "cloud", False), ("reserve", "tail", True)],
             t("То же через резервный каскад: канал включают на его FRONT.",
               "The same through the reserve cascade: the channel is switched on at its FRONT.")),
        ]),
    ]
    legend = [
        ("num:1", t("порядок, в котором пути перебирает -AUTO", "the order in which -AUTO tries the paths")),
        ("box:head", t("профиль, который выбирают в приложении", "a profile picked in the app")),
        ("res", t("VLESS, стрелка: кто открывает соединение", "VLESS, arrow: who opens the connection")),
        ("main", "AmneziaWG"),
    ]
    notes = [
        t("-AUTO проверяет свои пути каждые 10 секунд и исключает путь после двух неудачных проверок из трёх. "
          "Следующий путь включается, только когда исключены все перед ним; когда прежний снова отвечает, -AUTO "
          "возвращается на него сам.",
          "-AUTO checks its paths every 10 seconds and excludes a path after two failed checks out of three. The "
          "next path is used only when all before it are excluded; when an earlier one answers again, -AUTO returns "
          "to it by itself."),
        t("Профиль -AUTO есть в подписке, когда у каскада есть запасной CDN в -AUTO или резервный каскад. Его пути "
          "можно выбрать и вручную: второй и третий - профилями -SPARE и -RESERVE, первый - профилем -MAIN "
          "устройства в режиме cdn. У устройства в режиме direct профиль -MAIN ведёт прямо на FRONT, а первый путь "
          "его -AUTO всё равно идёт через облачный CDN. У FRONT без CDN первым путём служит прямой адрес FRONT.",
          "The -AUTO profile is in the subscription when the cascade has a spare CDN in -AUTO or a reserve cascade. "
          "Its paths can also be picked by hand: the second and the third with the -SPARE and -RESERVE profiles, "
          "the first with the -MAIN profile of a device in cdn mode. For a device in direct mode -MAIN goes "
          "straight to FRONT, while the first path of its -AUTO still goes through the cloud CDN. For a FRONT "
          "without a CDN the first path is the direct FRONT address."),
        t("Запасной CDN, оставленный в холодном резерве, и аварийный канал в -AUTO не входят. Профили -BUCKET и "
          "-RESERVE-BUCKET лежат в подписке заранее и подключаются, только пока канал включён на FRONT своего "
          "каскада.",
          "A spare CDN kept in cold reserve and the emergency channel are not part of -AUTO. The -BUCKET and "
          "-RESERVE-BUCKET profiles are in the subscription in advance and connect only while the channel is on at "
          "the FRONT of their cascade."),
    ]
    desc = t(
        "В приложении выбирают: AmneziaWG - напрямую на ENTRY по UDP, обычная работа; профиль -MAIN устройства в "
        "режиме direct или FRONT без CDN - по TLS на FRONT, когда AmneziaWG заблокирован. Профиль -AUTO "
        "переключает сам, по порядку: первый путь - через облачный CDN на FRONT, вручную это профиль -MAIN "
        "устройства в режиме cdn; второй "
        "- через запасной CDN на тот же FRONT, профиль -SPARE; третий - резервный каскад со своими FRONT и ENTRY, "
        "профиль -RESERVE. Аварийный канал выбирают только вручную: профиль -BUCKET - через бакет S3, к которому "
        "обращаются и устройство, и FRONT; профиль -RESERVE-BUCKET - через бакет резервного каскада. -AUTO "
        "проверяет пути каждые 10 секунд, исключает путь после двух неудачных проверок из трёх и сам возвращается "
        "на прежний, когда тот снова отвечает.",
        "Picked in the app: AmneziaWG goes straight to ENTRY over UDP in normal operation; the -MAIN profile of a "
        "device in direct mode, or of a FRONT without a CDN, goes over TLS to FRONT when AmneziaWG is blocked. The "
        "-AUTO profile switches by itself, in this order: the first path is through the cloud CDN to FRONT, by hand "
        "it is the -MAIN profile of a device in cdn mode; the second is through the spare CDN to the same FRONT, "
        "the -SPARE profile; the "
        "third is the reserve cascade with its own FRONT and ENTRY, the -RESERVE profile. The emergency channel is "
        "picked by hand only: the -BUCKET profile goes through the S3 bucket that both the device and FRONT talk "
        "to; the -RESERVE-BUCKET profile goes through the bucket of the reserve cascade. -AUTO checks the paths "
        "every 10 seconds, excludes a path after two failed checks out of three and returns to an earlier one by "
        "itself when it answers again.",
    )

    if not narrow:
        s = Svg(760, 800, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        slots = {"cloud": (206.0, 108.0), "front": (336.0, 58.0), "entry": (416.0, 58.0), "wide": (206.0, 268.0),
                 "tail": (336.0, 138.0)}
        y, told = 66.0, 238.0
        for label, numbered, rows in groups:
            heights = [max(CHIP, s.lines_of(when, told, "t-det") * 16.5 + 4) for *_rest, when in rows]
            zone = 30 + sum(heights) + 12 * (len(rows) - 1) + 14
            s.zone(14, y, 732, zone, label)
            top = y + 30
            for number, ((profile, kind, tag, hops, when), height) in enumerate(zip(rows, heights), 1):
                mid = top + height / 2
                if numbered:
                    s.number(34, mid, number)
                _profile(s, 50, mid - CHIP / 2, 132, profile)
                right = 182.0
                for position, (key, slot, back) in enumerate(hops):
                    x, width = slots[slot]
                    s.line([(x, mid), (right, mid)] if back else [(right, mid), (x, mid)], kind)
                    if position == 0 and tag:
                        s.text((right + x) / 2, mid - 7, tag, f"t-{kind}", "middle")
                    _chip(s, x, mid - CHIP / 2, width, *hop[key])
                    right = x + width
                lines = s.lines_of(when, told, "t-det")
                s.block(490, mid - lines * 16.5 / 2 + 12, when, told, "t-det")
                top += height + 12
            y += zone + 10
        y = s.legend(20, y + 14, legend)
        for note in notes:
            y = s.block(20, y + 4, note, 720, "t-det")
        s.height = int(y + 4)
        return s

    s = Svg(390, 1200, title, desc)
    y = s.block(16, 28, title, 358, "t-title")
    y = s.block(16, y - 4, sub, 358, "t-sub") + 2
    # Узлы одного вида одной ширины: FRONT и ENTRY стоят в соседних строках друг под другом.
    fixed = {"cloud": 112.0, "front": 64.0, "entry": 64.0}
    for label, numbered, rows in groups:
        heights = [90 + (s.lines_of(when, 342, "t-det") - 1) * 16.5 for *_rest, when in rows]
        zone = 30 + sum(heights) + 14 * (len(rows) - 1) + 10
        s.zone(10, y, 370, zone, label)
        top = y + 30
        for number, ((profile, kind, tag, hops, when), height) in enumerate(zip(rows, heights), 1):
            if number > 1:
                s.parts.append(f'<path d="M20,{top - 7:g} L370,{top - 7:g}" class="tick" fill="none"/>')
            width = _mono_width(profile) + 20
            _profile(s, 20, top, width, profile)
            if numbered:
                s.number(20 + width + 18, top + CHIP / 2, number)
            mid = top + CHIP + 10 + CHIP / 2
            right = 56.0
            s.line([(32, top + CHIP), (32, mid), (right, mid)], kind)
            for position, (key, slot, back) in enumerate(hops):
                name, cls = hop[key]
                x = right if position == 0 else right + 22
                if position:
                    s.line([(x, mid), (right, mid)] if back else [(right, mid), (x, mid)], kind)
                width = fixed.get(slot, text_width(name, SIZES["t-chip"]) + 24)
                _chip(s, x, mid - CHIP / 2, width, name, cls)
                right = x + width
            if tag:
                s.text(right + 10, mid + 4, tag, f"t-{kind}")
            s.block(20, top + 85, when, 342, "t-det")
            top += height + 14
        y += zone + 10
    y = s.legend(16, y + 14, legend, gap=14)
    for note in notes:
        y = s.block(16, y + 5, note, 358, "t-det")
    s.height = int(y + 4)
    return s
