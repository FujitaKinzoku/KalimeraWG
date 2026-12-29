#!/usr/bin/env python3
"""kalimera: меню действий каскада KalimeraWG.

Задача выбирается из списка, параметры меню спрашивает само, показывает команду
и выполняет её на нужном сервере. На ENTRY в меню есть действия всех серверов:
команды FRONT и EXIT уходят туда через шлюз (kalimera-on). Прежние команды
остаются и работают как раньше; меню вызывает их же.

Программа работает от имени администратора и сама прав root не имеет. Каждое
действие она запускает так же, как это делает оболочка: через шлюз администратора
без пароля или через его второе имя, где sudo спрашивает пароль. Запусти меню
целиком от root - и действия с паролем шли бы без него.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
from dataclasses import dataclass, field

# >>> kalimera-ui: общий блок оформления вывода программ KalimeraWG.
# Блок одинаков во всех Python-программах проекта, совпадение проверяет
# tests/test_ui_style.py. Оформление (цвет, разделы, итоговая рамка) выводится
# только в терминал; в файл, журнал и другим программам уходит текст без
# управляющих символов. KALIMERA_REPORT_STYLE=fancy|plain нужен тестам. Блок
# вставляется и в шаблоны Jinja, поэтому в нём нет двойных фигурных скобок.
import os as _ui_os
import shutil as _ui_shutil
import sys as _ui_sys
import textwrap as _ui_textwrap


class KalimeraUi:
    """Заголовок, разделы, строки «метка - значение», таблицы и итоговая рамка."""

    RESET = "\033[0m"
    TONES = {
        "brand": "\033[1;35m",
        "title": "\033[1;36m",
        "strong": "\033[1;37m",
        "muted": "\033[90m",
        "OK": "\033[32m",
        "WARN": "\033[33m",
        "FAIL": "\033[31m",
        "INFO": "\033[36m",
        "UPD": "\033[36m",
        "OFF": "\033[90m",
        "REBOOT": "\033[35m",
    }
    FRAMES = {"OK": "\033[1;32m", "WARN": "\033[1;33m", "FAIL": "\033[1;31m", "INFO": "\033[1;36m"}
    # Отметка состояния: в терминале цветная точка, без цвета - знак.
    MARKS = {"OK": "✓", "WARN": "!", "FAIL": "✗", "INFO": "·", "UPD": "↑", "OFF": "○", "REBOOT": "!"}

    def __init__(self, stream=None, fancy=None, width=None):
        self.stream = stream if stream is not None else _ui_sys.stdout
        if fancy is None:
            style = _ui_os.environ.get("KALIMERA_REPORT_STYLE", "auto")
            if style in ("fancy", "plain"):
                fancy = style == "fancy"
            else:
                try:
                    terminal = self.stream.isatty()
                except (AttributeError, ValueError):
                    terminal = False
                fancy = (
                    terminal
                    and not _ui_os.environ.get("NO_COLOR")
                    and _ui_os.environ.get("TERM", "dumb") != "dumb"
                )
        self.fancy = bool(fancy)
        if width is None:
            # Ширина - у того потока, куда идёт вывод: при stdout в файл или
            # конвейер пояснения в stderr иначе получали бы ширину по умолчанию.
            columns = 0
            if not _ui_os.environ.get("COLUMNS", "").isdigit():
                try:
                    columns = _ui_os.get_terminal_size(self.stream.fileno()).columns
                except (AttributeError, OSError, ValueError):
                    columns = 0
            width = (columns or _ui_shutil.get_terminal_size((100, 24)).columns) - 1
        self.width = max(48, min(100, int(width)))

    def paint(self, text, tone):
        code = self.TONES.get(tone, "") if self.fancy else ""
        return f"{code}{text}{self.RESET}" if code else str(text)

    @staticmethod
    def fit(text, width):
        """Обрезать строку до ширины. Только для строк, которые обязаны занять
        одну строку экрана (перерисовка на месте); сведения так не выводятся:
        для них есть wrap() и перенос в rows() и table()."""
        text = str(text)
        if width <= 0:
            return ""
        return text if len(text) <= width else text[: max(0, width - 1)] + "…"

    @staticmethod
    def wrap(text, width):
        """Разбить текст на строки не шире width. Ничего не отбрасывается:
        слова переносятся целиком, слово длиннее строки делится."""
        text = str(text)
        width = max(1, int(width))
        if len(text) <= width and "\n" not in text:
            return [text]
        chunks = []
        for part in text.split("\n"):
            chunks += _ui_textwrap.wrap(part, width=width, break_on_hyphens=False) or [""]
        return chunks

    def mark(self, status):
        if status not in self.MARKS:
            return ""
        if not self.fancy:
            return self.MARKS[status]
        sign = "○" if status == "OFF" else "↑" if status == "UPD" else "●"
        return self.paint(sign, status)

    def header(self, title, right=""):
        """Первая строка программы: название проекта, что показано и где."""
        title = self.fit(title, self.width - 13)
        gap = self.width - 13 - len(title) - len(right)
        line = self.paint("KalimeraWG", "brand") + self.paint(" · ", "muted") + self.paint(title, "strong")
        if right and gap >= 2:
            line += " " * gap + self.paint(right, "muted")
        return [line, self.paint("━" * self.width, "muted")]

    def section(self, title, note="", tone="muted"):
        """Заголовок раздела: пустая строка, название и линия до правого края.

        Заметка стоит справа на линии; если она там не помещается, то идёт
        целиком отдельными строками под названием раздела.
        """
        title = self.fit(title, self.width - 5)
        note = str(note)
        below = []
        if len(note) > max(0, self.width - len(title) - 8):
            below = ["  " + self.paint(chunk, tone) for chunk in self.wrap(note, max(16, self.width - 2))]
            note = ""
        tail = f" {note}" if note else ""
        fill = max(2, self.width - len(title) - len(tail) - 3)
        line = self.paint("▌ ", "brand") + self.paint(title, "title") + " " + self.paint("─" * fill, "muted")
        if note:
            line += " " + self.paint(note, tone)
        return ["", line] + below

    def rows(self, items, label_width=None):
        """Строки «метка - значение». items: (метка, значение[, состояние]).

        Длинное значение переносится под свой столбец. Метка длиннее своего
        столбца занимает отдельную строку, значение идёт под ней.
        """
        items = [(tuple(item) + ("", ""))[:3] for item in items]
        if label_width is None:
            label_width = min(24, max((len(str(item[0])) for item in items), default=0))
        lines = []
        for label, value, status in items:
            sign = self.mark(status)
            lead = 2 if sign else 0
            width = max(16, self.width - label_width - 4 - lead)
            chunks = _ui_textwrap.wrap(str(value), width=width, break_on_hyphens=False) or [""]
            label = str(label)
            if len(label) > label_width:
                for piece in self.wrap(label, max(16, self.width - 2)):
                    lines.append("  " + self.paint(piece, "muted"))
                label = ""
            for index, chunk in enumerate(chunks):
                name = label if index == 0 else ""
                prefix = (sign + " ") if sign and index == 0 else " " * lead
                text = self.paint(chunk, status) if status in ("WARN", "FAIL", "REBOOT", "OFF") else chunk
                lines.append("  " + self.paint(name.ljust(label_width), "muted") + "  " + prefix + text)
        return lines

    def table(self, headers, rows, after=None):
        """Таблица без рамок. Ячейка - текст или пара (текст, состояние).

        Таблица шире экрана не обрезается, и короткие столбцы (дата, имя,
        число) не сужаются. Место уступает самый широкий столбец:

        - если рядом с остальными ему хватает места, его текст переносится по
          словам на следующие строки под тот же столбец; остальные столбцы в
          строках продолжения пусты, и начало записи видно по первому столбцу;
        - если места рядом мало, столбец выходит из сетки: его значение идёт
          под записью отдельной строкой с отступом и названием столбца.

        Запись может занять несколько строк экрана, поэтому пояснения под
        записью передаются в after - по списку готовых строк на запись.
        """
        count = len(headers)
        heads = [str(head) for head in headers]
        cells = [
            ([cell if isinstance(cell, tuple) else (cell, "") for cell in row] + [("", "")] * count)[:count]
            for row in rows
        ]
        widths = [len(head) for head in heads]
        words = [max((len(word) for word in head.split()), default=0) for head in heads]
        for row in cells:
            for index, (text, _status) in enumerate(row):
                widths[index] = max(widths[index], len(str(text)))
                words[index] = max(words[index], max((len(word) for word in str(text).split()), default=0))
        natural = list(widths)
        limit = self.width - 2
        grid, below = list(range(count)), []

        def taken(columns):
            return sum(widths[index] for index in columns) + 2 * (len(columns) - 1)

        while len(grid) > 1 and taken(grid) > limit:
            widest = max(grid, key=lambda index: (widths[index], index))
            room = limit - (taken(grid) - widths[widest])
            # Рядом с остальными столбец остаётся, если ни одно его слово не
            # придётся делить, а самая длинная ячейка займёт до трёх строк.
            if room >= 24 and room >= words[widest] and natural[widest] <= 3 * room:
                widths[widest] = room
                break
            grid.remove(widest)
            below.append(widest)
        if grid and taken(grid) > limit:
            widths[grid[0]] = max(1, limit)
        below.sort()

        def physical(texts, tones, whole):
            # Одна строка экрана на каждый уровень переноса ячеек записи.
            wrapped = [self.wrap(texts[index], widths[index]) for index in grid]
            result = []
            for level in range(max((len(chunks) for chunks in wrapped), default=1)):
                parts = []
                for chunks, index in zip(wrapped, grid):
                    shown = (chunks[level] if level < len(chunks) else "").ljust(widths[index])
                    tone = tones[index]
                    parts.append(self.paint(shown, tone) if tone and (level == 0 or shown.strip()) else shown)
                line = "  ".join(parts)
                result.append("  " + (self.paint(line.rstrip(), whole) if whole else line))
            return result

        def under(texts, tones):
            # Столбцы вне сетки: под записью, с названием столбца.
            result = []
            for index in below:
                text = str(texts[index])
                if not text.strip():
                    continue
                label = heads[index] + ":"
                lead = 6 + len(label) + 1
                if self.width - lead < 16:
                    result.append("      " + self.paint(label, "muted"))
                    lead = 8
                    chunks = [""] + self.wrap(text, max(8, self.width - lead))
                else:
                    chunks = self.wrap(text, self.width - lead)
                for level, chunk in enumerate(chunks):
                    if level == 0 and not chunk:
                        continue
                    start = "      " + self.paint(label, "muted") + " " if level == 0 else " " * lead
                    result.append(start + (self.paint(chunk, tones[index]) if tones[index] else chunk))
            return result

        lines = physical(heads, [""] * count, "muted")
        for number, row in enumerate(cells):
            texts = [text for text, _status in row]
            tones = [status for _text, status in row]
            lines += physical(texts, tones, "") + under(texts, tones)
            if after is not None and number < len(after):
                lines += list(after[number])
        return lines

    def box(self, status, title, lines=()):
        """Итоговая рамка цветом состояния. Строка None - разделитель."""
        code = self.FRAMES.get(status, self.FRAMES["INFO"]) if self.fancy else ""
        reset = self.RESET if code else ""
        inner = self.width - 4
        rule = "─" * (self.width - 2)
        result = [f"{code}┌{rule}┐{reset}"]
        for chunk in _ui_textwrap.wrap(f"{status}  {title}", width=inner) or [""]:
            result.append(f"{code}│ {chunk.ljust(inner)} │{reset}")
        if lines:
            result.append(f"{code}├{rule}┤{reset}")
        for line in lines:
            if line is None:
                result.append(f"{code}├{rule}┤{reset}")
                continue
            text, tone = line if isinstance(line, tuple) else (line, "")
            indent = " " * (len(text) - len(text.lstrip(" ")))
            chunks = _ui_textwrap.wrap(
                text, width=inner, subsequent_indent=indent + "  ", break_on_hyphens=False
            ) or [""]
            for chunk in chunks:
                body = self.paint(chunk.ljust(inner), tone) if tone else chunk.ljust(inner)
                result.append(f"{code}│{reset} {body} {code}│{reset}")
        result.append(f"{code}└{rule}┘{reset}")
        return result

    def bar(self, percent, width):
        filled = max(0, min(width, int(round(percent * width / 100))))
        return self.paint("█" * filled, "brand") + self.paint("░" * (width - filled), "muted")

    def hint(self, text):
        chunks = self.wrap("→ " + str(text), max(16, self.width - 4))
        return ["  " + self.paint(chunks[0], "muted")] + ["    " + self.paint(chunk, "muted") for chunk in chunks[1:]]

    def note(self, status, text):
        """Одна мысль с отметкой состояния: итог действия, предупреждение, пояснение."""
        sign = self.mark(status) or " "
        tone = status if status in ("WARN", "FAIL", "REBOOT", "OFF") else ""
        chunks = []
        # Перевод строки в сообщении сохраняется: отметка стоит у первой строки.
        for part in str(text).split("\n"):
            chunks += _ui_textwrap.wrap(part, width=max(16, self.width - 4), break_on_hyphens=False) or [""]
        lines = []
        for index, chunk in enumerate(chunks):
            lead = sign if index == 0 else " "
            lines.append("  " + lead + " " + (self.paint(chunk, tone) if tone else chunk))
        return lines

    def steps(self, items):
        """Что делать дальше, по порядку: номер и действие."""
        lines = []
        for number, item in enumerate(items, 1):
            label = str(number) + "."
            width = max(16, self.width - 3 - len(label))
            chunks = _ui_textwrap.wrap(str(item), width=width, break_on_hyphens=False) or [""]
            for index, chunk in enumerate(chunks):
                lead = self.paint(label, "title") if index == 0 else " " * len(label)
                lines.append("  " + lead + " " + chunk)
        return lines

    def out(self, lines):
        for line in lines:
            print(line, file=self.stream)
# <<< kalimera-ui

REMOTE_MISSING = ("Команды других серверов с ENTRY ещё не установлены: выполните kalimera-deploy --resume "
                  "(обновление только терминала их не ставит).")
GATEWAY = "/usr/local/libexec/kalimera-admin-command"
PASSWORD_GATEWAY = "/usr/local/libexec/kalimera-admin-password"
REMOTE = "/usr/local/libexec/kalimera-remote"
STATUS = "/usr/local/sbin/kalimera-status"

VLESS_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
AWG_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$")
# Слова, которые vpn-user принимает за свои действия: именем устройства они быть не могут.
AWG_RESERVED_NAMES = ("list", "export", "show", "delete", "del", "remove")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
IPV4_RE = re.compile(r"^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}$")
NETWORK_RE = re.compile(r"^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}(/([0-9]|[12][0-9]|3[0-2]))?$")
TLS_NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
TIME_RE = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
ZONE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)+$")
SOAX_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
DIRECT_GROUPS = (
    ("gov", "Госуслуги, ЕСИА, ФНС, госорганы"),
    ("banks", "банки, платёжные шлюзы и их CDN"),
    ("heavy", "видео, звонки, карты, облако, RuStore"),
    ("ip-check", "проверки внешнего адреса"),
    ("telemetry", "телеметрия и счётчики приложений"),
    ("max", "мессенджер MAX"),
    ("apps", "приложения, которые определяют VPN"),
    ("auto", "сайты, которым SOAX отказывает"),
    ("custom", "свои домены (client-direct add)"),
)
MAX_PASTE_BYTES = 262144
MAX_RESERVES = 5
# Устройств VLESS в одной команде: столько принимают vless-user и канал с ENTRY.
MAX_VLESS_NAMES = 50
# Имена через запятую (vless-user direct и profiles) - один аргумент команды, а
# канал с ENTRY принимает аргумент до 512 байт.
MAX_JOINED_NAMES_BYTES = 500
BUNDLE_BEGIN = "-----BEGIN KALIMERA VLESS RESERVES-----"
BUNDLE_END = "-----END KALIMERA VLESS RESERVES-----"
# Свой текст объявления подписки одной строкой (vless-user announce set ТЕКСТ):
# слова уходят аргументами команды, поэтому ни одно не начинается с дефиса.
# Предел - тот, что принимает канал с ENTRY; 200 знаков самого объявления
# проверяет vless-user.
ANNOUNCE_TEXT_RE = re.compile(r"(?=.{1,400}$)\s*[^\s-]\S*(?:\s+[^\s-]\S*){0,59}\s*")
# Профили подписки устройства (vless-user profiles) в постоянном порядке.
PROFILE_KINDS = (
    ("auto", "AUTO - этот каскад и резервный, переключение само при отказе"),
    ("main", "MAIN - только этот каскад"),
    ("reserve", "RESERVE - только резервный каскад"),
)
# Виды, которые есть только с включённой функцией: признак сессии и вариант меню.
# Команде виды передаются в порядке vless-user: auto, main, spare, reserve, bucket.
PROFILE_KINDS_OPTIONAL = (
    ("spare", "spare_cdn", "SPARE - этот каскад через запасной CDN"),
    ("bucket", "bucket_channel", "BUCKET - аварийный канал через бакет S3"),
)
PROFILE_ORDER = ("auto", "main", "spare", "reserve", "bucket")
PROFILE_ALL = ("all", "все виды профилей этого каскада (тогда другие отметки не нужны)")
BACK = object()
# Код «действие не подтверждено»: команда не запускалась.
DECLINED = -1
# Наборы адресов ENTRY в словах списков (как печатает domain-route).
SET_NAMES = {
    "force_entry_bank": "entry-domain", "force_exit": "se-domain", "force_proxy": "proxy-domain",
    "force_proxy_net": "proxy-address", "force_ru": "ru-domain", "ru": "российские сети",
    "warp_bypass": "warp-bypass",
}
# Как параметры команд называются в справочнике.
PLACEHOLDERS = {
    "domain": "ДОМЕН", "domains": "ДОМЕН...", "name": "ИМЯ", "hours": "ЧАСЫ", "group": "ГРУППА",
    "groups": "ГРУППА...", "path": "primary|standby", "address": "АДРЕС", "port": "ПОРТ", "time": "ЧЧ:ММ",
    "zone": "ЗОНА", "transport": "wireguard|masque|auto", "region": "КОД", "city": "КОД", "tls": "TLS-ИМЯ",
    "servers": "IP[,IP]", "pairs": "IP:TLS-ИМЯ[,IP:TLS-ИМЯ]", "urlpath": "ПУТЬ", "fingerprint": "SHA256:…",
}


# --- Описание меню ---


@dataclass
class Ask:
    """Вопрос перед действием."""

    key: str
    prompt: str
    kind: str = "text"
    options: object = None
    default: object = None
    optional: bool = False
    pattern: object = None
    hint: str = ""
    low: int = 0
    high: int = 0
    forbidden: tuple = ()


@dataclass
class Node:
    """Пункт меню: раздел, действие (команда), сценарий или справка."""

    title: str
    note: str = ""
    children: list = field(default_factory=list)
    command: object = None
    where: str = "local"
    ask: tuple = ()
    confirm: str = ""
    flow: object = None
    text: str = ""
    preview: str = ""
    everywhere: bool = False
    # Сервер действия задан разделом (раздел «Серверы каскада»): выбор не спрашивается.
    at: str = ""

    def shown_command(self) -> str:
        """Команда пункта так, как её пишут в справочнике: для поиска и для подсказки."""
        if self.preview:
            return self.preview
        if not isinstance(self.command, str):
            return ""

        def shown(match: re.Match) -> str:
            key, kind, extra = match.group(1), match.group(2), match.group(3)
            if kind == "?":
                return f"[{extra}]"
            if kind == ":":
                return f"[{extra} N]"
            return PLACEHOLDERS.get(key, key.upper())

        return re.sub(r"\{(\w+)(?:([?:])(\S+?))?\}", shown, self.command)


def section(title: str, *children: object, note: str = "") -> Node | None:
    kept = [child for child in children if child is not None]
    return Node(title, note, children=kept) if kept else None


def act(title: str, command: object, note: str = "", where: str = "local", ask: tuple = (), confirm: str = "",
        show: bool = True, preview: str = "", everywhere: bool = False, at: str = "") -> Node | None:
    if not show:
        return None
    return Node(title, note, command=command, where=where, ask=tuple(ask), confirm=confirm, preview=preview,
                everywhere=everywhere, at=at)


def scenario(title: str, function: object, note: str = "", show: bool = True, preview: str = "") -> Node | None:
    return Node(title, note, flow=function, preview=preview) if show else None


def info(title: str, text: str, note: str = "", show: bool = True) -> Node | None:
    return Node(title, note, text=text) if show else None


def expand(template: str, answers: dict) -> list:
    """Командная строка из шаблона: {ключ} - значение или список, {ключ?--флаг}, {ключ:--параметр}."""
    argv: list = []
    for token in template.split():
        match = re.fullmatch(r"\{(\w+)(?:([?:])(\S+))?\}", token)
        if not match:
            argv.append(token)
            continue
        value = answers.get(match.group(1))
        if match.group(2) == "?":
            if value:
                argv.append(match.group(3))
        elif value is None or value is False or (isinstance(value, (str, list, tuple)) and len(value) == 0):
            # Число 0 - значение, а не «не задано»: ru-proxy traffic --top 0.
            continue
        elif match.group(2) == ":":
            argv.extend([match.group(3), str(value)])
        elif isinstance(value, (list, tuple)):
            argv.extend(str(item) for item in value)
        else:
            argv.append(str(value))
    return argv


# --- Сервер и запуск команд ---


def needs_password(argv: list, entry: bool = True) -> bool:
    """Местные команды, которые выполнял только с паролем sudo шлюз прежнего выпуска.

    Шлюз нынешнего выпуска называет уровень формы сам (Runner.tier): без пароля
    он выполняет только просмотр. Этот список остаётся для сервера, где меню уже
    обновлено (kalimera-deploy --terminal-only), а шлюз ещё прежний.
    """
    if argv == ["controller-backup", "key"]:
        return True
    # Начало и конец плановых работ приостанавливают сообщения сервера в Telegram
    # и его самовосстановление: на любом сервере - только с паролем sudo.
    if argv[:1] == ["cascade-maintenance"] and argv[1:2] in (["start"], ["finish"]):
        return True
    if argv[:2] == ["kalimera-deploy", "--dns-api"]:
        return argv[2:3] in (["set"], ["remove"])
    if argv[:2] in (["kalimera-deploy", "--domains"], ["kalimera-deploy", "--spares"]):
        return argv[2:3] in (["add"], ["remove"])
    if argv[:2] == ["kalimera-deploy", "--resume"]:
        return any(flag in ("--replace-front", "--restore-front", "--enable-standby-exit", "--enable-third-exit",
                            "--replace-exit")
                   for flag in argv[2:])
    return False


class Runner:
    """Запуск команд. В тестах заменяется записывающим двойником."""

    def run(self, line: list, capture: bool = False, data: bytes | None = None, timeout: float | None = None) -> tuple:
        try:
            if capture:
                # Вывод читает меню, вопросов такая команда не задаёт: stdin закрыт.
                options = {"input": data} if data is not None else {"stdin": subprocess.DEVNULL}
                try:
                    result = subprocess.run(line, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                                            timeout=timeout, **options)
                except KeyboardInterrupt:
                    return 130, "", "Прервано."
                except subprocess.TimeoutExpired:
                    return 124, "", f"нет ответа за {timeout:g} с"
                return (result.returncode, result.stdout.decode("utf-8", "replace"),
                        result.stderr.decode("utf-8", "replace"))
            process = subprocess.Popen(line, stdin=subprocess.PIPE if data is not None else None)
            if data is not None:
                try:
                    process.stdin.write(data)
                    process.stdin.close()
                except (BrokenPipeError, OSError, KeyboardInterrupt):
                    pass
            while True:
                # Ctrl+C получает и команда: меню ждёт, пока она закончится сама.
                try:
                    return process.wait(), "", ""
                except KeyboardInterrupt:
                    continue
        except OSError as error:
            return 127, "", f"Команда не запустилась: {type(error).__name__}"

    def classify(self, argv: list) -> str:
        """Уровень команды другого сервера: view, admin или refused."""
        try:
            result = subprocess.run([REMOTE, "classify", *argv], capture_output=True, check=False)
        except OSError:
            return "refused"
        return result.stdout.decode("utf-8", "replace").strip() or "refused"

    def tier(self, argv: list) -> str:
        """Уровень местной команды по ответу шлюза: open, password, refused или пусто - шлюз прежнего выпуска.

        refused - шлюз не выполнит форму ни под одним именем: пароль sudo для неё
        не спрашивается, отказ печатает сам шлюз.
        """
        try:
            result = subprocess.run([GATEWAY, "--tier", *argv], stdin=subprocess.DEVNULL, capture_output=True,
                                    check=False, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return ""
        answer = result.stdout.decode("utf-8", "replace").strip()
        return answer if answer in ("open", "password", "refused") else ""

    def root(self) -> bool:
        return os.geteuid() == 0

    def password_gateway(self) -> bool:
        """Есть ли второе имя шлюза, под которым sudo спрашивает пароль."""
        return os.access(PASSWORD_GATEWAY, os.X_OK)

    def remote_installed(self) -> bool:
        """Установлена ли программа команд других серверов (её ставит полный deploy)."""
        return os.access(REMOTE, os.X_OK)


class Session:
    """Что есть на этом сервере и в каскаде: сведения даёт kalimera-status --menu-data."""

    def __init__(self, data: dict, runner: Runner | None = None) -> None:
        self.config = data.get("config", {}) if isinstance(data.get("config"), dict) else {}
        self.catalogue = data.get("catalogue", []) if isinstance(data.get("catalogue"), list) else []
        self.role = str(self.config.get("role", ""))
        self.runner = runner or Runner()

    def flag(self, key: str) -> bool:
        return bool(self.config.get(key))

    @property
    def entry(self) -> bool:
        return self.role == "entry"

    @property
    def exit_(self) -> bool:
        return self.role == "exit"

    @property
    def front(self) -> bool:
        return self.role == "front"

    @property
    def has_front(self) -> bool:
        return self.entry and self.flag("front_present")

    @property
    def standby(self) -> bool:
        return self.entry and self.flag("standby_exit")

    @property
    def third(self) -> bool:
        """Третий EXIT: только вместе с резервным."""
        return self.standby and bool(self.config.get("third_exit_host"))

    @property
    def proxy(self) -> bool:
        return self.entry and self.flag("proxy_configured")

    @property
    def vless(self) -> bool:
        """VLESS-устройствами управляют на FRONT и с ENTRY каскада, где FRONT есть."""
        return self.front or self.has_front

    @property
    def on_exit(self) -> bool:
        return self.exit_ or self.entry

    def server_title(self, where: str) -> str:
        if where == "local":
            return self.role.upper()
        if where == "front":
            return "FRONT"
        if where == "exit2":
            return "резервный EXIT"
        if where == "exit3":
            return "третий EXIT"
        return "основной EXIT" if self.standby else "EXIT"

    def exits(self) -> list:
        """EXIT, до которых дотягивается этот сервер: [(код, название)]."""
        if self.exit_:
            return [("local", "этот EXIT")]
        found = [("exit", self.server_title("exit"))]
        if self.standby:
            found.append(("exit2", "резервный EXIT"))
        if self.third:
            found.append(("exit3", "третий EXIT"))
        return found

    def servers(self) -> list:
        """Серверы, на которых отсюда выполняются общие команды."""
        if not self.entry:
            return [("local", f"{self.role.upper()} (этот сервер)")]
        found = [("local", "ENTRY (этот сервер)")]
        if self.has_front:
            found.append(("front", "FRONT"))
        return found + self.exits()

    def local(self, where: str) -> bool:
        return where == "local" or (where == "front" and self.front) or (where == "exit" and self.exit_)

    def command_line(self, argv: list, where: str) -> tuple:
        """(что запустить, нужен ли пароль sudo)."""
        if self.local(where):
            gateway_arguments = list(argv)
            # Раньше меню знало только несколько команд с паролем, а шлюз без пароля
            # выполнял и изменения. Теперь уровень формы называет сам шлюз.
            tier = self.runner.tier(argv)
            password = tier == "password" if tier else needs_password(argv, self.entry)
        else:
            gateway_arguments = ["kalimera-on", where, *argv]
            password = self.runner.classify(argv) == "admin"
        gateway = PASSWORD_GATEWAY if password and self.runner.password_gateway() else GATEWAY
        if self.runner.root():
            return [gateway, *gateway_arguments], False
        if password and gateway == PASSWORD_GATEWAY:
            return ["sudo", gateway, *gateway_arguments], True
        return ["sudo", "-n", GATEWAY, *gateway_arguments], False


def load_data(runner: Runner) -> dict:
    code, out, _err = runner.run([STATUS, "--menu-data"], capture=True)
    if code != 0:
        return {}
    try:
        data = json.loads(out)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


# --- Разбор ответов ---


def clean_domain(value: str) -> str | None:
    """Домен из того, что ввёл человек: адрес страницы, имя с точкой на конце."""
    name = value.strip().lower()
    name = re.sub(r"^[a-z][a-z0-9+.-]*://", "", name)
    name = name.split("/", 1)[0].split("?", 1)[0]
    name = re.sub(r"^[^@]*@", "", name)
    name = re.sub(r":[0-9]{1,5}$", "", name).rstrip(".")
    return name if DOMAIN_RE.fullmatch(name) else None


def picked(answer: str | None, count: int) -> int | None:
    """Номер из ответа: только обычные цифры и только в пределах списка."""
    if answer and answer.isascii() and answer.isdigit() and 1 <= int(answer) <= count:
        return int(answer)
    return None


def split_words(value: str) -> list:
    return [word for word in re.split(r"[\s,;]+", value.strip()) if word]


def read_json_paste(read_line: object, limit: int = MAX_PASTE_BYTES) -> object:
    """Многострочный JSON, вставленный в терминал: ввод кончается, когда JSON сложился.

    Пустая строка до начала отменяет ввод; после неё незаконченный JSON считается ошибкой.
    """
    lines: list = []
    size = 0
    while True:
        try:
            line = read_line("")
        except (EOFError, KeyboardInterrupt, UnicodeError):
            line = None
        if line is None or (not line.strip() and not lines):
            return None
        if not line.strip():
            return ValueError("JSON не закончен")
        lines.append(line)
        size += len(line.encode("utf-8", "replace")) + 1
        if size > limit:
            return ValueError("текст слишком большой для профиля")
        if line.rstrip().endswith(("}", "]")):
            try:
                return json.loads("\n".join(lines))
            except ValueError:
                continue


def drop_pending_input() -> None:
    """Очистить ввод терминала: остаток вставки не достаётся следующим вопросам меню."""
    try:
        import termios

        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except Exception:  # noqa: BLE001 - очистка ввода необязательна
        pass


def read_block_paste(read_line: object, limit: int = MAX_PASTE_BYTES) -> object:
    """Пакет резервов, вставленный в терминал: ввод кончается строкой END.

    Пустая строка до начала отменяет ввод (None); строки до BEGIN не учитываются.
    Ошибка ввода - ValueError с пояснением.
    """
    lines: list = []
    size = 0
    while True:
        try:
            line = read_line("")
        except (EOFError, KeyboardInterrupt, UnicodeError):
            line = None
        if line is None or (not line.strip() and not lines):
            return None if not lines else ValueError("блок не закончен: нет строки END")
        lines.append(line)
        size += len(line.encode("utf-8", "replace")) + 1
        if size > limit:
            return ValueError("текст слишком большой для пакета")
        if BUNDLE_END in line:
            text = "\n".join(lines) + "\n"
            return text if BUNDLE_BEGIN in text else ValueError("нет строки BEGIN")


# --- Меню ---


class Menu:
    def __init__(self, session: Session, ui: KalimeraUi | None = None, reader: object = None,
                 reload: object = None) -> None:
        self.session = session
        self.ui = ui or KalimeraUi()
        self.reader = reader or input
        self.reload = reload
        self.finished = False
        # Выдаёт ли FRONT ссылки подписки: известно после первого списка устройств VLESS.
        self.subscription = True
        # Карта каскада. Запрашивается, когда её показывают: на первом экране и
        # в разделе серверов, после действия и не чаще раза в CASCADE_SECONDS.
        # В остальных разделах меню обходится прежней: запрос проверяет связь с
        # серверами и при молчащем сервере занимает секунды.
        self.cascade: dict | None = None
        self.cascade_time: float | None = None
        self.cascade_note = ""
        # Высота терминала; None - спросить у терминала.
        self.height: int | None = None

    # Ввод и вывод.

    def tree(self, reload: bool = True) -> Node:
        """Дерево меню с картой каскада; reload - можно ли запросить карту заново."""
        now = time.monotonic()
        # Неудачный запрос (сервер ещё без карты) тоже запоминается: меню не
        # повторяет его при каждой перерисовке.
        if reload and (self.cascade_time is None or now - self.cascade_time > CASCADE_SECONDS):
            self.cascade, self.cascade_note = load_cascade(self.session)
            self.cascade_time = now
        self.session.cascade = self.cascade
        return build_tree(self.session)

    def lines(self) -> int:
        return self.height if self.height is not None else shutil.get_terminal_size((100, 50)).lines

    def out(self, *lines: str) -> None:
        self.ui.out(list(lines))

    def say(self, text: str, tone: str = "") -> None:
        for chunk in textwrap.wrap(text, width=max(20, self.ui.width - 2), break_on_hyphens=False) or [""]:
            self.out("  " + (self.ui.paint(chunk, tone) if tone else chunk))

    def read(self, prompt: str) -> str | None:
        """Строка ответа; None - Ctrl+D или Ctrl+C: шаг назад."""
        try:
            return self.reader(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            self.out("")
            return None
        except UnicodeError:
            # Байты не в UTF-8: ответ не разобран, вопрос будет задан снова.
            return "\ufffd"

    def pause(self) -> None:
        self.read("  " + self.ui.paint("Enter - вернуться в меню ", "muted"))

    def yes(self, question: str, default: bool = False) -> bool:
        answer = self.read(f"  {question} [{'Д/н' if default else 'д/Н'}]: ")
        if answer is None or answer == "":
            return default if answer == "" else False
        return answer.lower() in ("д", "да", "y", "yes")

    def choose(self, title: str, options: list, note: str = "") -> object:
        """Выбор из списка [(значение, подпись)]; BACK - отказ."""
        if not options:
            return BACK
        self.out(*self.ui.section(title, note))
        for index, (_value, label) in enumerate(options, 1):
            self.option_line(index, label, "")
        while True:
            answer = self.read("  Номер (Enter - назад): ")
            if answer in (None, "", "0"):
                return BACK
            number = picked(answer, len(options))
            if number is not None:
                return options[number - 1][0]
            self.say("Введите номер из списка.", "WARN")

    def option_line(self, index: int, label: str, note: str) -> None:
        number = self.ui.paint(f"{index:>3}", "brand")
        width = max(20, self.ui.width - 7)
        chunks = textwrap.wrap(label, width=width, break_on_hyphens=False) or [""]
        self.out(f" {number}  {self.ui.paint(chunks[0], 'strong')}")
        for chunk in chunks[1:]:
            self.out("      " + self.ui.paint(chunk, "strong"))
        for chunk in textwrap.wrap(note, width=width, break_on_hyphens=False) if note else []:
            self.out("      " + self.ui.paint(chunk, "muted"))

    # Вопросы.

    def ask(self, question: Ask, answers: dict) -> object:
        kind = question.kind
        if kind in ("choice", "multi"):
            options = question.options(self, answers) if callable(question.options) else list(question.options or [])
            if not options:
                self.say("Выбирать не из чего.", "WARN")
                return BACK
            if kind == "choice":
                return self.choose(question.prompt, options, question.hint)
            return self.choose_many(question, options)
        if kind == "yes":
            return self.yes(question.prompt, bool(question.default))
        if kind in ("vless", "awg"):
            return self.pick_device(kind, question.prompt)
        while True:
            suffix = f" [{question.default}]" if question.default not in (None, "") else ""
            hint = f" ({question.hint})" if question.hint else ""
            answer = self.read(f"  {question.prompt}{hint}{suffix}: ")
            if answer is None:
                return BACK
            if answer == "":
                if question.default not in (None, ""):
                    answer = str(question.default)
                elif question.optional:
                    return ""
                else:
                    return BACK
            value = self.parse(question, answer)
            if value is not None:
                return value

    def parse(self, question: Ask, answer: str) -> object:
        kind = question.kind
        if kind == "domain":
            name = clean_domain(answer)
            if name is None:
                self.say("Нужен домен, например example.com.", "WARN")
            return name
        if kind == "domains":
            names = []
            for word in split_words(answer):
                name = clean_domain(word)
                if name is None:
                    self.say(f"Не домен: {word}. Нужны домены через пробел, например example.com mail.example.com.",
                             "WARN")
                    return None
                if name not in names:
                    names.append(name)
            if not 1 <= len(names) <= (question.high or 200):
                self.say(f"Доменов за раз: от 1 до {question.high or 200}.", "WARN")
                return None
            return names
        if kind == "names":
            names = []
            for word in split_words(answer):
                if not VLESS_NAME_RE.fullmatch(word):
                    self.say(f"Не имя устройства: {word}. Имена через пробел: латиница, цифры, _ и -, до 32 знаков.",
                             "WARN")
                    return None
                if word in names:
                    self.say(f"Имя {word} названо дважды.", "WARN")
                    return None
                names.append(word)
            if not 1 <= len(names) <= MAX_VLESS_NAMES:
                self.say(f"Устройств за раз: от 1 до {MAX_VLESS_NAMES}.", "WARN")
                return None
            if question.high and len(",".join(names).encode("utf-8")) > question.high:
                self.say(f"Имена вместе - не длиннее {question.high} знаков: разделите устройства на две команды.",
                         "WARN")
                return None
            return names
        if kind == "number":
            if not (answer.isascii() and answer.isdigit()) or not question.low <= int(answer) <= question.high:
                self.say(f"Нужно число от {question.low} до {question.high}.", "WARN")
                return None
            if int(answer) in question.forbidden:
                self.say(f"Значение {answer} команда не принимает.", "WARN")
                return None
            return int(answer)
        if question.pattern is not None and not question.pattern.fullmatch(answer):
            self.say("Значение не подходит" + (f": {question.hint}." if question.hint else "."), "WARN")
            return None
        if answer.lower() in question.forbidden:
            self.say(f"«{answer}» - слово команды, так назвать нельзя.", "WARN")
            return None
        return answer

    def choose_many(self, question: Ask, options: list) -> object:
        self.out(*self.ui.section(question.prompt, question.hint))
        for index, (_value, label) in enumerate(options, 1):
            self.option_line(index, label, "")
        while True:
            answer = self.read("  Номера через пробел (Enter - назад): ")
            if answer in (None, ""):
                return BACK
            words = split_words(answer)
            if words and all(picked(word, len(options)) is not None for word in words):
                chosen = []
                for word in words:
                    value = options[int(word) - 1][0]
                    if value not in chosen:
                        chosen.append(value)
                return chosen
            self.say("Введите номера из списка через пробел.", "WARN")

    # Выполнение.

    def capture(self, argv: list, where: str) -> tuple:
        """Вывод команды просмотра: (код, stdout, stderr). Пароль такие команды не спрашивают."""
        if not self.session.local(where) and not self.session.runner.remote_installed():
            return 127, "", REMOTE_MISSING
        line, _password = self.session.command_line(argv, where)
        return self.session.runner.run(line, capture=True)

    def execute(self, argv: list, where: str = "local", confirm: str = "", data: bytes | None = None,
                pause: bool = True) -> int:
        session = self.session
        line, password = session.command_line(argv, where)
        place = "" if session.local(where) else f"  ·  на сервере {session.server_title(where)}"
        self.out("", "  " + self.ui.paint("Команда: ", "muted") + self.ui.paint(" ".join(argv), "strong")
                 + self.ui.paint(place, "muted"))
        if not session.local(where) and not session.runner.remote_installed():
            self.say(REMOTE_MISSING, "WARN")
            return 127
        if confirm and not self.yes(confirm):
            self.say("Отменено.", "muted")
            return DECLINED
        if password:
            self.say("Действие требует пароль sudo учётной записи администратора.", "muted")
        self.out("")
        code, _out, error = session.runner.run(line, data=data)
        if error:
            self.say(error, "FAIL")
        self.out("")
        if code == 0:
            self.out("  " + self.ui.paint("✓ готово", "OK"))
        else:
            self.out("  " + self.ui.paint(f"✗ команда завершилась с кодом {code}", "FAIL"))
        if self.reload is not None:
            fresh = self.reload()
            if fresh:
                self.session = Session(fresh, session.runner)
        # После действия карта каскада запрашивается заново: состояние могло измениться.
        self.cascade_time = None
        if pause:
            self.pause()
        return code

    def place(self, node: Node) -> list | None:
        """На каких серверах выполнить действие: список кодов; None - отказ."""
        session = self.session
        if node.at:
            return [node.at]
        if node.where in ("local", "front"):
            return [node.where]
        options = session.exits() if node.where == "exit" else session.servers()
        if len(options) == 1:
            return [options[0][0]]
        if node.everywhere:
            options = options + [("*", "все серверы по очереди")]
        chosen = self.choose("На каком сервере", options)
        if chosen is BACK:
            return None
        return [code for code, _title in options if code != "*"] if chosen == "*" else [chosen]

    def perform(self, node: Node) -> None:
        if node.text:
            self.out(*self.ui.section(node.title))
            for paragraph in node.text.split("\n"):
                self.say(paragraph)
            self.pause()
            return
        if node.flow is not None:
            node.flow(self)
            return
        places = self.place(node)
        if places is None:
            return
        answers: dict = {}
        for question in node.ask:
            value = self.ask(question, answers)
            if value is BACK:
                self.say("Отменено.", "muted")
                return
            answers[question.key] = value
        argv = node.command(answers) if callable(node.command) else expand(node.command, answers)
        if not argv:
            return
        for index, where in enumerate(places):
            if len(places) > 1:
                self.out(*self.ui.section(self.session.server_title(where)))
            code = self.execute(argv, where, confirm=node.confirm if index == 0 else "",
                                pause=index == len(places) - 1)
            if code == DECLINED:
                # Отказ от действия относится ко всем серверам, а не к первому.
                return

    def open(self, node: Node, path: tuple = ()) -> None:
        """Показать раздел и выполнять выбранное, пока не выбран выход."""
        while not self.finished:
            # Раздел собирается заново: после действия состав меню мог измениться.
            current = self.find(path) if path else self.tree()
            if current is None or not current.children:
                return
            release = self.session.config.get("release", "")
            self.out("", *self.ui.header("меню" + "".join(f" › {title}" for title in path),
                                         self.session.role.upper() + (f" · v{release}" if release else "")))
            if not path and self.cascade is not None:
                # На низком терминале полная сводка ушла бы за верх экрана: остаётся итог.
                need = len(self.cascade["nodes"]) + 2 * len(current.children) + 12
                self.out(*cascade_brief(self.ui, self.cascade, compact=self.lines() < need))
            elif not path and self.cascade_note:
                self.say("Карта каскада не получена: " + self.cascade_note, "WARN")
            self.out("")
            for index, child in enumerate(current.children, 1):
                mark = " ›" if child.children else ""
                self.option_line(index, child.title + mark, child.note)
            self.out("")
            if not path and self.session.entry and not self.session.runner.remote_installed():
                # Меню ставит и обновление только терминала, а команды других серверов и
                # новые команды ENTRY - полный deploy: без него часть действий ответит отказом.
                self.say("Сервер обновлён не полностью: действия других серверов и «куда идёт сайт» заработают "
                         "после kalimera-deploy --resume.", "WARN")
            self.say("номер - выбрать · /слово - поиск · Enter - назад · q - выход", "muted")
            answer = self.read("  > ")
            if answer is None or answer.lower() in ("q", "й", "exit", "quit", "выход"):
                self.finished = True
                return
            if answer in ("", "0"):
                if not path:
                    self.finished = True
                return
            number = picked(answer, len(current.children))
            if number is None:
                if answer.startswith("/") or (len(answer) > 1 and not answer.isdigit()):
                    self.search(answer.lstrip("/"))
                else:
                    self.say("Введите номер пункта.", "WARN")
                continue
            child = current.children[number - 1]
            if child.children:
                self.open(child, path + (child.title,))
            else:
                self.perform(child)

    def find(self, path: tuple) -> Node | None:
        node = self.tree(reload=not path or path[0] == CASCADE_TITLE)
        for title in path:
            node = next((child for child in node.children if child.title == title), None)
            if node is None:
                return None
        return node

    def search(self, text: str) -> None:
        words = [stem(word) for word in text.split()]
        if not words:
            return
        # Действия с устройством в общем дереве не стоят: у них есть имя устройства.
        # В поиске они показаны с именем «ИМЯ», устройство меню спросит после выбора.
        candidates = [(path, node, "") for path, node in walk(self.tree(reload=False))]
        # Действия раздела серверов повторяют действия других разделов для
        # каждого сервера: в найденном они идут после основных.
        candidates.sort(key=lambda item: item[0][:1] == (CASCADE_TITLE,))
        if self.session.vless:
            candidates += [(path, node, "vless") for path, node in
                           walk(vless_device_menu("ИМЯ", self.session), ("Устройства", "устройство VLESS"))]
        if self.session.entry:
            candidates += [(path, node, "awg") for path, node in
                           walk(awg_device_menu("ИМЯ", self.session), ("Устройства", "устройство AmneziaWG"))]
        found = []
        for path, node, kind in candidates:
            hay = " ".join((node.title, node.note, node.shown_command(), " ".join(path))).lower()
            if all(word in hay for word in words):
                found.append((path, node, kind))
        commands = [
            (command, note) for _title, rows in self.session.catalogue for command, note in rows
            if all(word in f"{command} {note}".lower() for word in words)
        ]
        found.sort(key=lambda item: not all(word in item[1].title.lower() for word in words))
        if not found and not commands:
            self.say(f"По запросу «{text}» ничего не найдено. Попробуйте другое слово или kalimera-help.", "WARN")
            return
        self.out(*self.ui.section(f"НАЙДЕНО: {text}"))
        for index, (path, node, _kind) in enumerate(found[:30], 1):
            self.option_line(index, node.title, " › ".join(path) + (f"  ·  {node.shown_command()}"
                                                                    if node.shown_command() else ""))
        if commands:
            self.out(*self.ui.section("В СПРАВОЧНИКЕ КОМАНД", "kalimera-help"))
            for command, note in commands[:12]:
                self.out("  " + self.ui.paint(command, "strong"))
                self.say("  " + note, "muted")
        if not found:
            self.pause()
            return
        answer = self.read("  Номер действия (Enter - назад): ")
        number = picked(answer, min(len(found), 30))
        if number is not None:
            path, node, kind = found[number - 1]
            if kind:
                name = self.pick_device(kind, "Устройство")
                if name is BACK:
                    return
                real = vless_device_menu(name, self.session, self.subscription) if kind == "vless" \
                    else awg_device_menu(name, self.session)
                node = next((item for way, item in walk(real, path[:2])
                             if way[2:] == path[2:] and item.title == node.title), None)
                if node is None:
                    return
            self.perform(node)

    # Устройства.

    def devices(self, kinds: tuple = ("awg", "vless")) -> tuple:
        """Устройства обоих видов: ([{"name", "kind", "link", "state", "status"}], замечания)."""
        session = self.session
        found: list = []
        notes: list = []
        if "awg" in kinds and session.entry:
            code, out, error = self.capture(["vpn-user", "list"], "local")
            if code == 0:
                found += parse_vpn_users(out)
            else:
                notes.append("Список AmneziaWG не получен: " + first_line(error or out))
        if "vless" in kinds and session.vless:
            code, out, error = self.capture(["vless-user", "list", "--json"], "front")
            users = parse_vless_users(out) if code == 0 else None
            if users is None:
                notes.append("Список VLESS с FRONT не получен: " + first_line(error or out))
            else:
                found += users
                self.subscription = subscription_enabled(out)
        return found, notes

    def device_table(self, devices: list) -> None:
        marks = {"OK": "OK", "WARN": "WARN", "INFO": "INFO"}
        rows = [
            [str(index), device["name"], device["link"], (device["state"], marks.get(device["status"], ""))]
            for index, device in enumerate(devices, 1)
        ]
        self.out(*self.ui.table(["№", "Устройство", "Подключение", "Состояние"], rows))

    def pick_device(self, kind: str, prompt: str) -> object:
        devices, notes = self.devices((kind,))
        for note in notes:
            self.say(note, "WARN")
        if not devices:
            pattern = VLESS_NAME_RE if kind == "vless" else AWG_NAME_RE
            return self.ask(Ask("name", prompt, pattern=pattern, hint="латиница, цифры, _ и -"), {})
        return self.choose(prompt, [(device["name"], f"{device['name']}  ·  {device['link']}  ·  {device['state']}")
                                    for device in devices])


def stem(word: str) -> str:
    """Слово для поиска без окончания: «подписка» находит «подписки», «открыть» - «открытую»."""
    word = word.lower()
    if len(word) > 5:
        return word[:-2]
    return word[:-1] if len(word) > 3 else word


def first_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[0][:200] if lines else "причина не названа"


def parse_vpn_users(text: str) -> list:
    """Таблица vpn-user list: имя, профиль, адрес, источник, состояние."""
    lines = text.splitlines()
    start = next((index for index, line in enumerate(lines) if line.startswith("---")), None)
    found = []
    if start is None:
        return found
    for line in lines[start + 1:]:
        if not line.strip():
            break
        parts = line.split(None, 4)
        if len(parts) < 4 or not AWG_NAME_RE.fullmatch(parts[0]):
            continue
        state = parts[4].strip() if len(parts) > 4 else ""
        found.append({"name": parts[0], "kind": "awg", "link": f"AmneziaWG · {parts[1]}", "state": state,
                      "status": "OK" if state == "активен" else ""})
    return found


def parse_vless_users(text: str) -> list | None:
    try:
        document = json.loads(text)
        users = document["users"]
    except (ValueError, KeyError, TypeError):
        return None
    words = {"direct": "напрямую", "cdn": "через CDN"}
    found = []
    for user in users if isinstance(users, list) else []:
        if not isinstance(user, dict) or not VLESS_NAME_RE.fullmatch(str(user.get("name", ""))):
            continue
        state, status = "профиль: " + str(user.get("profile", "")), str(user.get("status", ""))
        delivery = user.get("delivery")
        # Ссылка, открытая из интернета, важнее: о ней владелец должен помнить.
        if user.get("subscribed") is True and isinstance(delivery, dict) and delivery.get("state") not in (None, "none") \
                and not str(user.get("profile", "")).startswith("ссылка открыта"):
            state, status = "подписка: " + str(delivery.get("text", "")), str(delivery.get("status", ""))
        found.append({"name": user["name"], "kind": "vless",
                      "link": f"VLESS · {words.get(user.get('mode'), str(user.get('mode', '')))}",
                      "state": state, "status": status})
    return found


def profile_options(session: "Session", common: bool = False) -> list:
    """Варианты вопроса о наборе профилей: виды, которые есть в этом каскаде.

    Раньше меню знало только AUTO, MAIN и RESERVE. На каскаде с запасным CDN или
    каналом через бакет оператор отмечал всё предложенное, команда получала
    auto,main,reserve, и устройства молча теряли профили -SPARE и -BUCKET.
    """
    # Прежние варианты остаются под прежними номерами (1 AUTO, 2 MAIN, 3 RESERVE,
    # 4 «как у всех»): оператор набирает номера по памяти. Новое добавляется в конец.
    options = list(PROFILE_KINDS)
    if common:
        options.append(("common", "как у всех - общий набор (тогда другие отметки не нужны)"))
    for kind, flag, label in PROFILE_KINDS_OPTIONAL:
        if session.flag(flag):
            options.append((kind, label))
    options.append(PROFILE_ALL)
    return options


def profile_choice(answers: dict) -> str:
    """НАБОР для vless-user profiles из ответа: виды через запятую, all - все, common - как у всех."""
    chosen = answers.get("profiles") or []
    if "common" in chosen:
        return "common"
    if "all" in chosen:
        return "all"
    return ",".join(kind for kind in PROFILE_ORDER if kind in chosen)


def joined_names(answers: dict) -> str:
    """Несколько устройств одним словом: vless-user direct и profiles принимают ИМЯ,ИМЯ."""
    return ",".join(answers.get("names") or [])


def subscription_enabled(text: str) -> bool:
    """Выдаёт ли FRONT ссылки подписки (поле subscription ответа vless-user list --json)."""
    try:
        return bool(json.loads(text).get("subscription", True))
    except (ValueError, AttributeError):
        return True


def walk(node: Node, path: tuple = ()) -> list:
    found = []
    for child in node.children:
        if child.children:
            found += walk(child, path + (child.title,))
        else:
            found.append((path, child))
    return found


# --- Сценарии: устройства ---


def vless_device_menu(name: str, session: Session, subscription: bool = True) -> Node:
    """Действия с устройством VLESS: все формы vless-user для одного имени.

    subscription=False - FRONT ссылок подписки не выдаёт: вместо действий со
    ссылкой стоит пояснение, профиль переносится файлом.
    """
    groups = Ask("groups", "Группы «напрямую с телефона»", "multi", options=[
        ("all", "все группы"), ("none", "без групп: всё через каскад"), *DIRECT_GROUPS])
    domains = Ask("domains", "Домены", "domains", hint="через пробел")

    def selection(answers: dict) -> str:
        chosen = answers.get("groups") or []
        for whole in ("all", "none"):
            if whole in chosen:
                return whole
        return ",".join(chosen)

    links = subscription
    return Node(name, children=[item for item in (
        info("Подписка на этом FRONT выключена",
             "Ссылки подписки FRONT не выдаёт: подписка выключена (front_tunnel_subscription_enabled) или у FRONT "
             "нет домена. Профиль переносится файлом: «Профиль JSON для импорта вручную».", show=not links),
        act("Ссылка подписки и её состояние", f"vless-user subscription {name}", where="front", show=links,
            note="приложение само получает нынешний профиль; ссылка отвечает только через туннель"),
        act("Открыть ссылку подписки для настройки нового телефона",
            f"vless-user subscription {name} --open {{hours}}",
            where="front", ask=(Ask("hours", "На сколько часов открыть", "number", default=1, low=1, high=24),),
            show=links,
            note="та же ссылка на время отвечает и из интернета, одному устройству; после скачивания закрывается"),
        act("Закрыть открытую ссылку подписки сейчас", f"vless-user subscription {name} --close", where="front",
            show=links),
        act("Заменить ссылку подписки", f"vless-user subscription {name} --new", where="front", show=links,
            confirm="Прежняя ссылка перестанет отвечать, в приложении её придётся заменить. Продолжить?"),
        act("Отозвать ссылку подписки", f"vless-user subscription {name} --off", where="front", show=links,
            confirm="Приложение перестанет получать обновления профиля. Продолжить?"),
        act("Профиль JSON для импорта вручную", f"vless-user export {name}", where="front",
            note="для приложения без подписки; в профиле ключи устройства"),
        act("Профиль JSON со своим выбором групп «напрямую»",
            lambda answers: ["vless-user", "export", name, "--direct", selection(answers)], where="front",
            ask=(groups,), preview=f"vless-user export {name} --direct ГРУППЫ"),
        scenario("Резервный каскад: профили -AUTO и -RESERVE", lambda menu: reserve_flow(menu, name),
                 note="нужен JSON с FRONT другого каскада; подписка устройства получит -AUTO, -MAIN и -RESERVE",
                 preview=f"vless-user auto {name} -"),
        act("Забыть резервные каскады устройства", f"vless-user auto {name} --forget", where="front"),
        act("Набор профилей подписки этого устройства",
            lambda answers: ["vless-user", "profiles", name, profile_choice(answers)], where="front",
            ask=(Ask("profiles", "Какие профили получит устройство", "multi",
                     options=profile_options(session, common=True)),),
            show=links, preview=f"vless-user profiles {name} НАБОР|common",
            note="виды профилей этого каскада; приложение получит набор при обновлении подписки"),
        section(
            "Свой список «напрямую» этого устройства",
            act("Показать", f"vless-user direct {name}", where="front"),
            act("Каким путём пойдут домены с этого устройства", f"vless-user direct {name} check {{domains}}",
                where="front", ask=(domains,)),
            act("Открывать домены напрямую с этого устройства", f"vless-user direct {name} add {{domains}}",
                where="front", ask=(domains,)),
            act("Вести домены через каскад с этого устройства", f"vless-user direct {name} exclude {{domains}}",
                where="front", ask=(domains,)),
            act("Забыть своё решение о доменах", f"vless-user direct {name} restore {{domains}}", where="front",
                ask=(domains,), note="снова действует общий список"),
            act("Свой выбор групп", lambda answers: ["vless-user", "direct", name, "groups", selection(answers)],
                where="front", ask=(groups,), preview=f"vless-user direct {name} groups ГРУППЫ"),
            act("Вернуть общие группы с ENTRY", f"vless-user direct {name} groups default", where="front"),
            act("Убрать все свои правки", f"vless-user direct {name} reset", where="front",
                confirm="Устройство получит общий список. Продолжить?"),
            note="группы и домены только для него",
        ),
        act("Удалить устройство", f"vless-user delete {name} --yes", where="front",
            confirm=f"Устройство {name} потеряет доступ, Xray перезапустится (соединения прервутся на секунду). "
                    "Удалить?"),
    ) if item is not None])


def awg_device_menu(name: str, session: Session) -> Node:
    return Node(name, children=[item for item in (
        act("Показать конфиг для импорта", f"vpn-user export {name}", note="в конфиге ключи устройства"),
        act("Показать запасной профиль с именем вместо адреса", f"vpn-user export {name} --domain",
            note="те же ключи; включают один из двух, запасной - когда ENTRY сменит адрес")
        if session.flag("named_profile") else None,
        act("Удалить устройство", f"vpn-user delete {name} --yes",
            confirm=f"Устройство {name} потеряет доступ. Удалить?"),
    ) if item is not None])


def devices_flow(menu: Menu) -> None:
    """Единый список устройств AmneziaWG и VLESS и действия с выбранным."""
    while True:
        devices, notes = menu.devices()
        menu.out(*menu.ui.section("УСТРОЙСТВА", "AmneziaWG на ENTRY и VLESS на FRONT" if menu.session.entry else ""))
        if devices:
            menu.device_table(devices)
        else:
            menu.say("Устройств нет.", "muted")
        for note in notes:
            menu.say(note, "WARN")
        answer = menu.read("  Номер устройства - действия · + - добавить · Enter - назад: ")
        if answer in (None, "", "0"):
            return
        if answer == "+":
            add_device_flow(menu)
            continue
        number = picked(answer, len(devices))
        if number is None:
            menu.say("Введите номер устройства из таблицы.", "WARN")
            continue
        device = devices[number - 1]
        node = vless_device_menu(device["name"], menu.session, menu.subscription) if device["kind"] == "vless" \
            else awg_device_menu(device["name"], menu.session)
        device_actions(menu, node, device)
        if menu.finished:
            return


def device_actions(menu: Menu, node: Node, device: dict) -> None:
    while not menu.finished:
        menu.out(*menu.ui.section(f"{device['name']}", device["link"]))
        for index, child in enumerate(node.children, 1):
            menu.option_line(index, child.title + (" ›" if child.children else ""), child.note)
        answer = menu.read("  Номер (Enter - назад): ")
        if answer in (None, "", "0"):
            return
        number = picked(answer, len(node.children))
        if number is None:
            menu.say("Введите номер пункта.", "WARN")
            continue
        child = node.children[number - 1]
        if child.children:
            device_actions(menu, child, device)
        else:
            menu.perform(child)
            if child.title == "Удалить устройство":
                return


def add_device_flow(menu: Menu) -> None:
    session = menu.session
    kinds = []
    if session.entry:
        kinds.append(("awg", "AmneziaWG - приложения AmneziaVPN и AmneziaWG"))
    if session.vless:
        kinds.append(("vless", "VLESS через FRONT - приложение Happ и другие на Xray; профиль обновляется сам"))
    kind = kinds[0][0] if len(kinds) == 1 else menu.choose("Какое подключение", kinds)
    if kind is BACK:
        return
    if kind == "awg":
        name = menu.ask(Ask("name", "Имя устройства", pattern=AWG_NAME_RE, hint="латиница, цифры, _ и -",
                            forbidden=AWG_RESERVED_NAMES), {})
        if name is BACK:
            return
        profiles = [
            ("balanced", "balanced - обычный выбор"),
            ("performance", "performance - быстрее, маскировка слабее"),
            ("masking", "masking - сильнее маскировка, медленнее"),
        ]
        if session.flag("mobile_available"):
            profiles.append(("mobile", "mobile/AWG3+ - для мобильных сетей, клиент AmneziaWG 3.1"))
        if session.flag("legacy_available"):
            profiles.append(("old", "old - для старых клиентов"))
        profile = menu.choose("Профиль", profiles)
        if profile is BACK:
            return
        menu.execute(["vpn-user", name, profile], "local")
        return
    name = menu.ask(Ask("name", "Имя устройства", pattern=VLESS_NAME_RE, hint="латиница, цифры, _ и -, до 32 знаков"),
                    {})
    if name is BACK:
        return
    argv = ["vless-user", "create", name]
    if session.flag("front_direct_enabled") and session.flag("front_cdn_enabled"):
        mode = menu.choose("Как устройство входит на FRONT", [
            ("cdn", "через CDN - обычный выбор"), ("direct", "напрямую на адрес FRONT")])
        if mode is BACK:
            return
        argv.append(mode)
    menu.say("Создание устройства перезапускает Xray: соединения других устройств прервутся на секунду.", "muted")
    if menu.execute(argv, "front", pause=False) != 0:
        menu.pause()
        return
    # Выдаёт ли FRONT подписки, говорит его список; заодно видно, что устройство создано.
    menu.devices(("vless",))
    if not menu.subscription:
        menu.say("Подписка на этом FRONT выключена: профиль переносится файлом (JSON выше).", "muted")
        menu.pause()
        return
    # По умолчанию «нет»: Enter после вывода команды не должен открывать ссылку в интернет.
    if menu.yes("Открыть ссылку подписки на час, чтобы настроить телефон по ней?"):
        menu.execute(["vless-user", "subscription", name, "--open", "1"], "front")
    else:
        menu.pause()


def bundle_import_flow(menu: Menu) -> None:
    """Пакет резервов с другого каскада: вставляется здесь и уходит в stdin vless-user bundle-import."""
    menu.out(*menu.ui.section("ПАКЕТ РЕЗЕРВОВ С РЕЗЕРВНОГО КАСКАДА"))
    menu.say("На резервном каскаде выполните vless-user bundle ИМЯ... (или возьмите пакет в его меню) и скопируйте "
             "блок целиком, от строки BEGIN до строки END. Вставьте его сюда; пустая строка - отмена.")
    while True:
        pasted = read_block_paste(menu.reader)
        # Остаток вставки (строки после END или весь блок после отмены пустой
        # первой строкой) не должен стать ответом на следующий вопрос.
        drop_pending_input()
        if pasted is None:
            menu.say("Отменено.", "muted")
            return
        if isinstance(pasted, str):
            break
        menu.say(f"Пакет не принят: {pasted}. Скопируйте блок заново целиком.", "WARN")
    hours = menu.ask(Ask("hours", "На сколько часов открыть ссылки для устройств без профиля (0 - не открывать)",
                         "number", default=24, low=0, high=24), {})
    if hours is BACK:
        menu.say("Отменено.", "muted")
        return
    argv = ["vless-user", "bundle-import"] + (["--open", str(hours)] if hours else [])
    menu.execute(argv, "front", data=pasted.encode("utf-8"),
                 confirm="Недостающие устройства будут созданы (Xray перезапустится один раз), резервы и ссылки "
                         "подписки - выданы. Продолжить?")


def reserve_flow(menu: Menu, name: str) -> None:
    """Профиль с резервными каскадами: JSON резервов вставляется здесь и уходит в stdin команды."""
    menu.out(*menu.ui.section("ПРОФИЛЬ С РЕЗЕРВНЫМ КАСКАДОМ"))
    menu.say("На FRONT резервного каскада выполните vless-user export ИМЯ (или возьмите JSON в его меню) и "
             "скопируйте JSON целиком. Вставьте его сюда и нажмите Enter; пустая строка - отмена.")
    reserves: list = []
    while len(reserves) < MAX_RESERVES:
        menu.say(f"JSON резерва {len(reserves) + 1}:", "strong")
        pasted = read_json_paste(menu.reader)
        if pasted is None:
            break
        if isinstance(pasted, ValueError) or not isinstance(pasted, dict):
            menu.say("Это не JSON профиля: " + (str(pasted) if isinstance(pasted, ValueError) else "нужен объект")
                     + ". Скопируйте вывод vless-user export целиком.", "WARN")
            continue
        reserves.append(pasted)
        if len(reserves) == MAX_RESERVES or not menu.yes("Добавить ещё один резервный каскад?"):
            break
    if not reserves:
        menu.say("Отменено.", "muted")
        return
    argv = ["vless-user", "auto", name, "-"]
    if menu.yes("Задать для этого профиля свой выбор групп «напрямую с телефона»?"):
        chosen = menu.ask(Ask("groups", "Группы «напрямую с телефона»", "multi", options=[
            ("all", "все группы"), ("none", "без групп: всё через каскад"), *DIRECT_GROUPS]), {})
        if chosen is BACK:
            menu.say("Отменено.", "muted")
            return
        whole = next((item for item in ("all", "none") if item in chosen), "")
        argv += ["--direct", whole or ",".join(chosen)]
    menu.execute(argv, "front", data=json.dumps(reserves, ensure_ascii=False).encode("utf-8"))


# --- Сценарии: сайты ---

AWG_PATHS = {
    "entry": "напрямую с ENTRY",
    "exit": "через EXIT",
    "proxy": "через RU-прокси",
}


def route_answer(menu: Menu, domain: str) -> dict | None:
    code, out, error = menu.capture(["domain-route", "--json", domain], "local")
    try:
        document = json.loads(out) if code == 0 else {}
        answer = document["answers"][0]
    except (ValueError, KeyError, IndexError, TypeError):
        answer = None
    if not isinstance(answer, dict):
        menu.say("Путь сайта не получен: " + first_line(error or out), "FAIL")
        return None
    answer["assumptions"] = [text for text in document.get("assumptions", []) if isinstance(text, str)]
    return answer


def device_routes(menu: Menu, domain: str) -> tuple:
    """Путь домена у каждого устройства VLESS: ({имя: {...}}, замечание)."""
    if not menu.session.has_front:
        return {}, ""
    code, out, error = menu.capture(["vless-user", "route", "--json", domain], "front")
    try:
        devices = json.loads(out)["devices"] if code == 0 else None
    except (ValueError, KeyError, TypeError):
        devices = None
    if not isinstance(devices, dict):
        return {}, "Пути по устройствам VLESS с FRONT не получены: " + first_line(error or out)
    return devices, ""


def show_route(menu: Menu, domain: str, answer: dict, devices: dict, note: str) -> None:
    ui = menu.ui
    menu.out(*ui.section(f"КУДА ИДЁТ {domain}"))
    rows = [("AmneziaWG", answer["awg"]["text"], ""), ("", "почему: " + answer["awg"]["why"], "")]
    if answer.get("vless"):
        rows += [("VLESS через каскад", answer["vless"]["text"], ""), ("", "почему: " + answer["vless"]["why"], "")]
    if answer.get("phone"):
        rows.append(("VLESS на телефоне", answer["phone"]["text"],
                     "INFO" if answer["phone"].get("way") == "direct" else ""))
    if answer.get("addresses"):
        shown = []
        for item in answer["addresses"]:
            names = [SET_NAMES[name] for name in item.get("sets", []) if name in SET_NAMES]
            shown.append(item["address"] + (f" ({', '.join(names)})" if names else ""))
        rows.append(("Адреса", ", ".join(shown), ""))
    menu.out(*ui.rows(rows, label_width=20))
    for child in answer.get("children", []):
        menu.say(f"Под ним: {child['name']} - список {child['list']}, идёт своим путём.", "muted")
    for text in answer.get("notes", []):
        menu.say("Учтите: " + text + ".", "WARN")
    if devices:
        menu.out(*ui.section("УСТРОЙСТВА VLESS"))
        words = {"stale": "профиль устарел: на устройстве прежний список",
                 "never": "профиль выпущен до списка или не выпускался"}
        rows = []
        for name, device in devices.items():
            way, rule = (device.get("routes", {}).get(domain) or ["cascade", ""])[:2]
            text = f"напрямую с телефона ({rule})" if way == "direct" else "через каскад" + (
                f" (исключение {rule})" if rule else "")
            tail = words.get(device.get("profile"), "")
            rows.append((name, text + (f" · {tail}" if tail else ""), "INFO" if way == "direct" else ""))
        menu.out(*ui.rows(rows, label_width=20))
    if note:
        menu.say(note, "WARN")
    for text in answer.get("assumptions", []):
        menu.say(text, "muted")


def route_flow(menu: Menu) -> None:
    """Куда идёт сайт и почему; затем - направить иначе."""
    domain = menu.ask(Ask("domain", "Сайт", "domain", hint="домен или адрес страницы"), {})
    if domain is BACK:
        return
    while not menu.finished:
        answer = route_answer(menu, domain)
        if answer is None:
            menu.pause()
            return
        devices, note = device_routes(menu, domain)
        show_route(menu, domain, answer, devices, note)
        options = redirect_options(menu.session, domain, answer, devices)
        chosen = menu.choose("НАПРАВИТЬ ИНАЧЕ", [(index, label) for index, (label, _steps, _confirm)
                                                 in enumerate(options)], "Enter - ничего не менять")
        if chosen is BACK:
            return
        _label, steps, confirm = options[chosen]
        if callable(steps):
            steps = steps(menu)
            if not steps:
                continue
        failed = False
        for index, (argv, where) in enumerate(steps):
            if menu.execute(argv, where, confirm=confirm if index == 0 else "", pause=False) != 0:
                failed = True
                break
        if not failed and answer.get("phone", {}) and (answer["phone"] or {}).get("way") == "direct" \
                and all(where == "local" and argv[0] != "client-direct" for argv, where in steps):
            menu.say("Устройства VLESS с общим списком открывают этот сайт с телефона, и серверный список на них "
                     "не подействует. Чтобы сайт шёл через каскад и у них, выберите «Через каскад у всех "
                     "устройств VLESS».", "WARN")
        menu.pause()


def redirect_options(session: Session, domain: str, answer: dict, devices: dict) -> list:
    """Что можно сделать с сайтом: [(подпись, [(команда, сервер)] или сценарий, подтверждение)]."""
    owner = answer.get("owner") or {}
    phone = answer.get("phone") or {}
    options: list = []

    def add(label: str, steps: object, confirm: str = "") -> None:
        options.append((label, steps, confirm))

    current = owner.get("list", "") if owner.get("name") == domain else ""
    both = " - AmneziaWG и VLESS" if session.has_front else ""
    moves = (
        ("se-domain", "Через EXIT (зарубежный адрес)" + both),
        ("entry-domain", "Напрямую с ENTRY (адрес ENTRY" + (", мимо RU-прокси" if session.proxy else "")
         + ")" + both),
        ("ru-domain", "Российским маршрутом" + (" (через RU-прокси, пока он работает)"
                                                if session.proxy and not session.flag("proxy_selected") else "")),
    )
    for policy, label in moves:
        if current != policy:
            add(label, [([policy, "add", domain], "local")])
    if session.proxy and current != "proxy-domain":
        add("Через RU-прокси (российский адрес прокси); сайт сначала проверяется через SOAX",
            [(["proxy-domain", "add", domain], "local")])
    if session.flag("exit_warp"):
        if answer.get("warp_bypass") == domain:
            add("Снова выпускать через WARP (убрать из warp-bypass)", [(["warp-bypass", "del", domain], "local")])
        elif not answer.get("warp_bypass"):
            steps = [(["warp-bypass", "add", domain], "local")]
            label = "С адреса EXIT, мимо WARP"
            if answer["awg"].get("path") != "exit":
                # Пометка действует только на то, что идёт через EXIT.
                steps.insert(0, (["se-domain", "add", domain], "local"))
                label += " (сайт заодно направляется через EXIT)"
            add(label, steps)
    if current:
        add(f"Убрать из списка {current}: сайт пойдёт по общим правилам",
            [([current, "del", domain], "local")])
    elif owner:
        add(f"Правило задано выше, записью {owner['name']} в {owner['list']}: убрать её "
            f"(изменит путь всех её поддоменов)", [([owner["list"], "del", owner["name"]], "local")],
            f"Запись {owner['name']} будет убрана из {owner['list']}. Продолжить?")
    if session.has_front:
        if phone.get("way") == "direct":
            own = phone.get("group") == "custom" and phone.get("rule") == domain
            add("Через каскад у всех устройств VLESS (убрать из «напрямую с телефона»)",
                [(["client-direct", "del" if own else "exclude", domain], "local")])
        else:
            add("Напрямую с телефона у всех устройств VLESS (сайт видит адрес телефона, каскад не участвует)",
                lambda menu: [(["client-direct", "add", domain]
                               + (["--server"] if not owner and menu.yes(
                                   "Открывать его напрямую с ENTRY и у устройств AmneziaWG?") else []), "local")])
        if devices:
            def one_device(menu: Menu) -> list:
                name = menu.choose("Устройство", [(name, name) for name in devices])
                if name is BACK:
                    return []
                action = menu.choose("Что сделать", [
                    ("add", "открывать напрямую с этого устройства"),
                    ("exclude", "вести через каскад с этого устройства"),
                    ("restore", "забыть своё решение: действует общий список"),
                ])
                return [] if action is BACK else [(["vless-user", "direct", name, action, domain], "front")]

            add("Иначе только для одного устройства VLESS", one_device)
    return options


# --- Функции каскада ---

FEATURES = (
    # флаг deploy, название, ключ состояния, что нужно, повторное включение меняет параметры
    ("standby-exit", "Резервный EXIT", "standby_exit", "", False),
    ("third-exit", "Третий EXIT: ещё один резерв", "cascade_third_exit", "standby", False),
    ("cold-standby", "Холодный резерв: туннель запасного пути закрыт", "cold_standby", "standby", False),
    ("loss-switch", "Уход с пути, который теряет пакеты", "loss_switch", "standby", False),
    ("fastest-path", "Выбор самого быстрого и устойчивого пути", "fastest_path", "standby", False),
    ("reverse-probe", "Обратная проверка: запросы EXIT к ENTRY", "reverse_probe", "standby", False),
    ("fallback-transport", "Запасной транспорт туннеля внутри TLS", "fallback_transport", "standby", False),
    ("ssh-transport", "Третий транспорт туннеля внутри SSH", "ssh_transport", "fallback", False),
    ("size-masking", "Маскировка размеров пакетов", "size_masking", "", False),
    ("dns-signature", "Первый пакет в форме ответа DNS", "dns_signature", "", False),
    ("dns-via-exit", "Зарубежный DNS через резолвер EXIT", "dns_via_exit", "", False),
    ("exit-warp", "Выход EXIT в интернет через Cloudflare WARP", "exit_warp", "", False),
    ("warp-zero-trust", "Zero Trust для WARP: WireGuard через вашу организацию", "warp_zero_trust", "warp", True),
    ("ru-proxy", "Российский SOCKS5-прокси", "proxy_configured", "", True),
    ("soax-auto", "Автонастройка SOAX: город и оператор с запасными уровнями", "soax_auto", "proxy", False),
    ("proxy-refusal-fallback", "Обход отказов SOAX: такие сайты напрямую с ENTRY", "proxy_refusal_fallback",
     "proxy", False),
    ("telegram", "Уведомления и сводка в Telegram", "telegram", "", True),
    ("front-site", "Сайт в корне домена FRONT вместо ответа 404", "front_site", "front", False),
    ("spare-cdn", "Запасной CDN: ещё один ресурс CDN с тем же источником", "spare_cdn", "front", False),
    ("bucket-channel", "Аварийный канал VLESS через бакет S3 (холодный резерв)", "bucket_channel", "front", False),
    ("named-profile", "Запасной профиль AmneziaWG: имя вместо адреса ENTRY", "named_profile", "", True),
)
DEPLOY_CONFIRM = "Запустится deploy на все серверы каскада: несколько минут. Продолжить?"


def feature_available(session: Session, needs: str) -> bool:
    return {"": True, "standby": session.standby, "proxy": session.proxy, "front": session.has_front,
            "warp": session.flag("exit_warp"),
            "fallback": session.standby and session.flag("fallback_transport")}[needs]


def feature_nodes(session: Session) -> list:
    nodes = []
    for flag, title, key, needs, again in FEATURES:
        if not feature_available(session, needs):
            continue
        enabled = session.flag(key)
        children = []
        if not enabled or again:
            children.append(act(
                "Заменить параметры" if enabled else "Включить", f"kalimera-deploy --resume --enable-{flag}",
                confirm=DEPLOY_CONFIRM,
                note="мастер спросит параметры" + ("; нужен пароль sudo" if flag == "standby-exit" else "")))
        if enabled:
            children.append(act("Выключить", f"kalimera-deploy --resume --disable-{flag}", confirm=DEPLOY_CONFIRM))
        nodes.append(Node(title, "сейчас: " + ("включено" if enabled else "выключено"), children=children))
    return nodes


def several_features_flow(menu: Menu) -> None:
    """Несколько функций одним запуском deploy."""
    session = menu.session
    options = []
    for flag, title, key, needs, _again in FEATURES:
        if not feature_available(session, needs):
            continue
        enabled = session.flag(key)
        options.append((f"--{'disable' if enabled else 'enable'}-{flag}",
                        ("Выключить: " if enabled else "Включить: ") + title))
    chosen = menu.ask(Ask("flags", "Что изменить одним запуском", "multi", options=options,
                          hint="сочетаются ли действия, проверит установщик"), {})
    if chosen is BACK or len(chosen) < 1:
        return
    menu.execute(["kalimera-deploy", "--resume", *chosen], "local", confirm=DEPLOY_CONFIRM)


# --- Дерево меню ---


def list_nodes(command: str, what: str, many: bool = True) -> list:
    """Показать, добавить, убрать - для списка доменов или адресов."""
    if many:
        value = Ask("domains", "Домены", "domains", hint="через пробел")
        add, remove = f"{command} add {{domains}}", f"{command} del {{domains}}"
    else:
        value = Ask("address", "Адрес или сеть", pattern=NETWORK_RE, hint="например 203.0.113.7 или 203.0.113.0/24")
        add, remove = f"{command} add {{address}}", f"{command} del {{address}}"
    return [
        act("Показать", f"{command} list"),
        act("Добавить", add, ask=(value,)),
        act("Убрать", remove, ask=(value,)),
        act("Заново применить списки", f"{command} sync", note="если правило не действует после сбоя"),
        act("Очистить список", f"{command} clear", confirm=f"Все записи списка {what} будут удалены. Продолжить?"),
    ]


def build_tree(s: Session) -> Node:
    entry, front = s.entry, s.front
    standby, proxy, has_front = s.standby, s.proxy, s.has_front
    warp, fallback, reverse = s.flag("exit_warp"), s.flag("fallback_transport"), s.flag("reverse_probe")
    refusal = proxy and s.flag("proxy_refusal_fallback")
    soax = proxy and s.flag("soax_auto")
    domains = Ask("domains", "Домены", "domains", hint="через пробел")
    domain = Ask("domain", "Домен", "domain")
    group_choice = Ask("groups", "Группы", "multi", options=[*DIRECT_GROUPS, ("all", "все группы")])
    # Пути до EXIT этого каскада: третий - только когда он подключён.
    path_options = [("primary", "основной EXIT"), ("standby", "резервный EXIT")] + (
        [("third", "третий EXIT")] if s.third else [])
    path_choice = Ask("path", "Путь", "choice", options=list(path_options))
    # Обычный путь - один из EXIT либо самый быстрый и устойчивый (exit-path prefer auto).
    prefer_choice = Ask("path", "Обычный путь", "choice", options=[
        *path_options, ("auto", "самый быстрый и устойчивый, без постоянного пути")])
    warp_mode = Ask("mode", "Режим", "choice", options=[
        ("advise", "советовать: сообщать, что сделал бы"), ("act", "действовать: переводить трафик самому"),
        ("off", "выключить")])
    domain_mode = Ask("mode", "Режим", "choice", options=[
        ("advise", "советовать: сообщать причину и команду замены"),
        ("act", "действовать: через час заменить закрытый домен самому")])
    # Без имени пути программа берёт путь сама: проверка и учебный переход - тот, что в резерве.
    spare_path = Ask("path", "Путь", "choice", options=[
        ("", "по выбору программы: путь, который сейчас в резерве"), *path_options])
    server_too = "Сделать то же в entry-domain для устройств AmneziaWG (--server)?"
    banks = Ask("banks", "Включить домены банков (--banks)?", "yes")
    heavy = Ask("heavy", "Включить видео, карты и облака (--heavy)?", "yes")

    state = section(
        "Состояние и проверка",
        act("Сводный экран этого сервера", "kalimera-status", note="серверы, пути, компоненты, защита, итог"),
        act("Проверить весь каскад", "cascade-check", show=entry, note="все серверы и связи; итог OK / WARN / FAIL"),
        act("Сводный экран сервера", "kalimera-status", where="any", show=entry,
            note="тот же экран на FRONT или EXIT"),
        act("Полная проверка сервера", "kalimera-test", where="any", everywhere=True,
            note="строгая проверка, аудит и службы с учётом роли"),
        act("Строгая проверка туннелей, маршрутов, DNS и UFW", "awg-health --strict", where="any", everywhere=True),
        act("Аудит: службы, диск, Fail2Ban, целостность файлов", "server-audit", where="any", everywhere=True),
        section(
            "Самовосстановление",
            act("Что исправлено само и что нет", "self-heal status", where="any", everywhere=True),
            act("Проверить и исправить сейчас", "self-heal run", where="any"),
            act("Включить", "self-heal on", where="any"),
            act("Выключить до включения вручную", "self-heal off", where="any",
                confirm="Сервер перестанет исправлять сбои сам. Продолжить?"),
            note="сервер сам возвращает службы и правила",
        ),
        section(
            "Домены CDN у телефонов",
            act("Какой домен замолчал и почему", "kalimera-domains"),
            act("Проверить сейчас", "kalimera-domains check", note="молчащий домен - с ENTRY и через туннель EXIT"),
            act("Приходы телефонов по доменам", "vless-user domains", where="front"),
            act("Заменить закрытый домен готовым из запаса", "vless-user domains replace {domain}", where="front",
                ask=(domain,), note="без deploy; нужен пароль sudo"),
            act("Вернуть заменённый домен в запас", "vless-user domains restore {domain}", where="front", ask=(domain,)),
            act("Заменять закрытый домен без вас", "kalimera-domains {mode}", ask=(domain_mode,),
                note="не больше одной замены в сутки; последний готовый домен остаётся вам"),
            act("Включить наблюдение", "kalimera-domains on"),
            act("Выключить наблюдение до включения вручную", "kalimera-domains off",
                confirm="О молчащем домене каскад больше не сообщит. Продолжить?"),
            note="по телефонам с профилем AUTO: закрыт домен или сломан",
        ) if entry and s.flag("spare_cdn") else None,
        act("Приходы телефонов по доменам CDN", "vless-user domains",
            note="через какие домены приходят телефоны, какой замолчал") if s.role == "front" and s.flag("spare_cdn") else None,
        act("Заменить закрытый домен CDN готовым из запаса", "vless-user domains replace {domain}", ask=(domain,),
            note="телефоны возьмут новый набор при обновлении подписки") if s.role == "front" and s.flag("spare_cdn") else None,
        act("Настройки сервера: что действует и откуда", "kalimera-settings", where="any", everywhere=True,
            note="значения конфигурации каскада и местные изменения, которые действуют вместо них"),
        act("Плановые работы: идут ли и на каком сервере", "cascade-maintenance",
            note="начать и закончить работы - в разделе сервера, «Серверы каскада»"),
        act("Ход идущего deploy и его итог", "kalimera-deploy --attach", show=entry,
            note="в том числе после обрыва SSH; Ctrl+C - перестать следить"),
        act("Итоговая сводка установки", "kalimera-deploy --summary", show=entry),
        act("Журнал операций и ревизия конфигурации", "kalimera-deploy --journal", show=entry,
            note="что и когда применялось к каскаду, чем кончилось"),
        note="экраны состояния и проверки, ничего не меняют",
    )

    names = Ask("names", "Имена устройств", "names", hint="через пробел")
    joined = Ask("names", "Имена устройств", "names", hint="через пробел", high=MAX_JOINED_NAMES_BYTES)
    hours = Ask("hours", "На сколько часов открыть", "number", default=24, low=1, high=24)
    devices = section(
        "Устройства",
        scenario("Все устройства и действия с ними", devices_flow, show=entry or front,
                 note="единый список AmneziaWG и VLESS: конфиг, подписка, свой список, удаление",
                 preview=" · ".join(filter(None, ("vpn-user list" if entry else "",
                                                  "vless-user list" if s.vless else "")))),
        scenario("Добавить устройство", add_device_flow, show=entry or front,
                 note="имя, вид подключения и профиль; для VLESS - ссылка подписки на час",
                 preview=" · ".join(filter(None, ("vpn-user ИМЯ ПРОФИЛЬ" if entry else "",
                                                  "vless-user create ИМЯ" if s.vless else "")))),
        section(
            "Несколько VLESS-устройств сразу",
            act("Создать несколько устройств", "vless-user create {names}", where="front", ask=(names,),
                confirm="Xray перезапустится один раз: соединения других устройств прервутся на секунду. "
                        "Продолжить?",
                note="одна команда, один перезапуск Xray; ссылки - следующим пунктом"),
            act("Ссылки подписки нескольких устройств, открытые для настройки",
                "vless-user subscription {names} --open {hours}", where="front", ask=(names, hours),
                note="каждая ссылка на время отвечает и из интернета, одному устройству"),
            act("Пакет резервов для подписок основного каскада", "vless-user bundle {names}", where="front",
                ask=(names,),
                confirm="Недостающие устройства будут созданы (Xray перезапустится один раз), профили напечатаны. "
                        "Продолжить?",
                note="на РЕЗЕРВНОМ каскаде: недостающие устройства создаются, профили - одним блоком текста"),
            scenario("Принять пакет резервов с резервного каскада", bundle_import_flow,
                     note="на ОСНОВНОМ каскаде: устройства, профили AUTO, MAIN и RESERVE, ссылки - одной командой",
                     preview="vless-user bundle-import --open ЧАСЫ"),
            act("Удалить несколько устройств", "vless-user delete {names} --yes", where="front", ask=(names,),
                confirm="Эти устройства потеряют доступ, Xray перезапустится один раз. Удалить?"),
            note="создать, раздать ссылки, перенести резервы между каскадами, удалить",
        ) if s.vless else None,
        section(
            "Конфиги по подписке: общие и свои настройки",
            act("Кто скачал нынешнюю версию подписки", "vless-user status", where="front",
                note="у каждого устройства: обновлено, ждёт обновления или не скачивало"),
            act("Набор профилей: общий и у каждого устройства", "vless-user profiles", where="front"),
            act("Набор профилей для всех устройств",
                lambda answers: ["vless-user", "profiles", "--all", profile_choice(answers)], where="front",
                ask=(Ask("profiles", "Какие профили получат устройства", "multi", options=profile_options(s)),),
                preview="vless-user profiles --all НАБОР", note="устройства со своим набором его сохраняют"),
            act("Набор профилей нескольких устройств",
                lambda answers: ["vless-user", "profiles", joined_names(answers), profile_choice(answers)],
                where="front", ask=(joined, Ask("profiles", "Какие профили получат эти устройства", "multi",
                                               options=profile_options(s, common=True))),
                preview="vless-user profiles ИМЯ,ИМЯ НАБОР|common"),
            section(
                "Объявление подписки в приложении",
                act("Что приложение показывает сейчас", "vless-user announce", where="front"),
                act("Задать свой текст",
                    lambda answers: ["vless-user", "announce", "set", *answers["announce"].split()], where="front",
                    ask=(Ask("announce", "Текст объявления", pattern=ANNOUNCE_TEXT_RE,
                             hint="до 200 знаков; \\n - новая строка; слова не начинаются с дефиса"),),
                    preview="vless-user announce set ТЕКСТ", note="увидят все устройства при обновлении подписки"),
                act("Вернуть начальный текст", "vless-user announce preset", where="front"),
                act("Убрать объявление", "vless-user announce off", where="front"),
                note="текст под названием подписки: показать, задать свой, вернуть начальный, убрать",
            ),
            section(
                "Список «напрямую» нескольких устройств",
                act("Открывать домены напрямую с этих устройств",
                    lambda answers: ["vless-user", "direct", joined_names(answers), "add", *answers["domains"]],
                    where="front", ask=(joined, domains), preview="vless-user direct ИМЯ,ИМЯ add ДОМЕН..."),
                act("Вести домены через каскад с этих устройств",
                    lambda answers: ["vless-user", "direct", joined_names(answers), "exclude", *answers["domains"]],
                    where="front", ask=(joined, domains), preview="vless-user direct ИМЯ,ИМЯ exclude ДОМЕН..."),
                act("Забыть их решение о доменах",
                    lambda answers: ["vless-user", "direct", joined_names(answers), "restore", *answers["domains"]],
                    where="front", ask=(joined, domains), preview="vless-user direct ИМЯ,ИМЯ restore ДОМЕН...",
                    note="снова действует общий список"),
                act("Свой выбор групп этих устройств",
                    lambda answers: ["vless-user", "direct", joined_names(answers), "groups",
                                     "all" if "all" in answers["groups"] else ",".join(answers["groups"])],
                    where="front", ask=(joined, group_choice), preview="vless-user direct ИМЯ,ИМЯ groups ГРУППЫ"),
                act("Вернуть этим устройствам общие группы",
                    lambda answers: ["vless-user", "direct", joined_names(answers), "groups", "default"],
                    where="front", ask=(joined,), preview="vless-user direct ИМЯ,ИМЯ groups default"),
                act("Убрать все свои правки этих устройств",
                    lambda answers: ["vless-user", "direct", joined_names(answers), "reset"],
                    where="front", ask=(joined,), preview="vless-user direct ИМЯ,ИМЯ reset",
                    confirm="Эти устройства получат общий список. Продолжить?"),
                note="одна правка - всем названным; у остальных ничего не меняется",
            ),
            section(
                "Список «напрямую» всех устройств: client-direct",
                act("Показать общий список", "client-direct list"),
                act("Вести домены через каскад у всех устройств", "client-direct exclude {domains}", ask=(domains,)),
                act("Вернуть исключённый домен", "client-direct restore {domains}", ask=(domains,)),
                act("Открывать свои домены напрямую у всех устройств", "client-direct add {domains}",
                    ask=(domains,)),
                act("Убрать свои домены из общего списка", "client-direct del {domains}", ask=(domains,)),
                note="все действия со списком - в разделе «Сайты и маршруты»",
            ) if entry and has_front else None,
            note="правка - сразу в подписках, устройства получают её при обновлении; кто получил - видно здесь",
        ) if s.vless else None,
        section(
            "Профиль mobile/AWG3+",
            act("Состояние", "awg-mobile status"),
            act("Включить интерфейс", "awg-mobile on"),
            act("Выключить интерфейс", "awg-mobile off", confirm="Клиенты mobile/AWG3+ отключатся. Продолжить?"),
        ) if entry and s.flag("mobile_available") else None,
        section(
            "Профиль old (старые клиенты)",
            act("Состояние", "awg-old status"),
            act("Включить интерфейс", "awg-old on"),
            act("Выключить интерфейс", "awg-old off", confirm="Клиенты old отключатся. Продолжить?"),
        ) if entry and s.flag("legacy_available") else None,
        note="телефоны и компьютеры: добавить, выдать профиль или ссылку, удалить",
    ) if entry or front else None

    sites = section(
        "Сайты и маршруты",
        scenario("Куда идёт сайт и как направить его иначе", route_flow,
                 note="путь у AmneziaWG и у VLESS, какое правило его решило, и одно действие, чтобы изменить",
                 preview="domain-route ДОМЕН"),
        act("Куда идут несколько сайтов", "domain-route {domains}",
            ask=(Ask("domains", "Домены", "domains", hint="через пробел, до 20", high=20),)),
        section("Через EXIT: список se-domain", *list_nodes("se-domain", "se-domain"),
                note="сайты, которые всегда идут через EXIT"),
        section("Напрямую с ENTRY: список entry-domain", *list_nodes("entry-domain", "entry-domain"),
                note="сайты, которые выходят с адреса ENTRY, мимо RU-прокси"),
        section("Российский маршрут: список ru-domain", *list_nodes("ru-domain", "ru-domain"),
                note="сайты, которые идут как российские"),
        section("Через RU-прокси: список proxy-domain", *list_nodes("proxy-domain", "proxy-domain"),
                act("Добавить без проверки через SOAX", "proxy-domain add {domains} --no-check", ask=(domains,)),
                act("Добавить, даже если SOAX отказывает", "proxy-domain add {domains} --force", ask=(domains,)),
                note="сайты, которым нужен российский адрес прокси") if proxy else None,
        section("Через RU-прокси по адресу: список proxy-address",
                *list_nodes("proxy-address", "proxy-address", many=False),
                note="адреса и сети, а не домены") if proxy else None,
        section("Мимо WARP: список warp-bypass", *list_nodes("warp-bypass", "warp-bypass"),
                note="сайты, которые EXIT выпускает со своего адреса") if warp else None,
        section(
            "Напрямую с телефона (VLESS): client-direct",
            act("Показать список и устаревшие профили", "client-direct list"),
            act("Состав группы", "client-direct show {group}",
                ask=(Ask("group", "Группа", "choice", options=list(DIRECT_GROUPS)),)),
            act("Добавить свои домены", "client-direct add {domains} {server?--server}",
                ask=(domains, Ask("server", "Открывать их напрямую с ENTRY и у устройств AmneziaWG (--server)?", "yes"))),
            act("Убрать свои домены", "client-direct del {domains} {server?--server}",
                ask=(domains, Ask("server", "Убрать их и из entry-domain, если их добавил client-direct (--server)?",
                                  "yes"))),
            act("Оставить на каскаде домен готовой группы", "client-direct exclude {domains}", ask=(domains,),
                note="у всех устройств"),
            act("Вернуть исключённый домен", "client-direct restore {domains}", ask=(domains,)),
            act("Добавить группы в выбор по умолчанию", "client-direct apply {groups} {server?--server}",
                ask=(group_choice, Ask("server", server_too, "yes"))),
            act("Убрать группы из выбора по умолчанию", "client-direct remove {groups} {server?--server}",
                ask=(group_choice, Ask("server", server_too, "yes"))),
            act("Передать список на FRONT сейчас", "client-direct push"),
            note="сайты, которые телефон открывает сам, мимо каскада",
        ) if has_front else None,
        section(
            "Трекеры и проверки адреса: proxy-trackers",
            act("Показать домены и в каком они списке", "proxy-trackers list"),
            act("Проверить их через SOAX без изменений", "proxy-trackers check {banks?--banks} {heavy?--heavy}",
                ask=(banks, heavy), show=refusal),
            act("Показать, что будет сделано", "proxy-trackers apply {banks?--banks} {heavy?--heavy} --dry-run",
                ask=(banks, heavy)),
            act("Направить их через RU-прокси", "proxy-trackers apply {banks?--banks} {heavy?--heavy}",
                ask=(banks, heavy)),
            act("Направить без проверки через SOAX",
                "proxy-trackers apply {banks?--banks} {heavy?--heavy} --no-check", ask=(banks, heavy)),
            act("Убрать их из proxy-domain", "proxy-trackers remove {banks?--banks} {heavy?--heavy}",
                ask=(banks, heavy)),
            note="домены, по которым приложения узнают адрес",
        ) if proxy else None,
        note="каким путём идут сайты и как это изменить",
    ) if entry else None

    proxy_menu = section(
        "Российский прокси (RU-прокси)",
        act("Состояние", "ru-proxy status"),
        act("Включить", "ru-proxy on"),
        act("Выключить вручную", "ru-proxy off",
            confirm="Российский трафик пойдёт напрямую с адреса ENTRY. Продолжить?"),
        act("Трафик через прокси по доменам", "ru-proxy traffic {hosts?--hosts} {top:--top}",
            ask=(Ask("hosts", "Показывать отдельные имена, а не домены (--hosts)?", "yes"),
                 Ask("top", "Сколько строк показать", "number", default=20, low=0, high=10000, hint="0 - все"))),
        section(
            "Сайты, которым SOAX отказывает",
            act("Показать", "ru-proxy refused"),
            act("Проверить сайт через SOAX и напрямую", "ru-proxy refused check {domains}", ask=(domains,)),
            act("Проверить записи автоматического списка", "ru-proxy refused check"),
            act("Проверить все домены proxy-domain", "ru-proxy refused check --lists"),
            act("Убрать сайт из списка", "ru-proxy refused forget {domain}", ask=(domain,)),
            act("Всегда вести сайт через прокси", "ru-proxy refused keep-proxy {domain}", ask=(domain,)),
            act("Снять «всегда через прокси»", "ru-proxy refused unkeep {domain}", ask=(domain,)),
            note="они идут напрямую с ENTRY",
        ) if refusal else None,
        act("Заменить параметры SOCKS5", "ru-proxy-set",
            note="команда спросит адрес, порт, имя и пароль; с проверкой и откатом"),
        act("Вернуть параметры из inventory", "ru-proxy-set reset",
            confirm="Локальная замена параметров будет удалена. Продолжить?"),
        section(
            "TCP-порты мимо прокси: ru-direct-ports",
            act("Показать", "ru-direct-ports list"),
            act("Добавить порт", "ru-direct-ports add {port}",
                ask=(Ask("port", "Порт TCP", "number", low=1, high=65535, forbidden=(25,), hint="кроме 25"),)),
            act("Убрать порт", "ru-direct-ports del {port}",
                ask=(Ask("port", "Порт TCP", "number", low=1, high=65535),)),
            act("Очистить", "ru-direct-ports clear", confirm="Все порты будут убраны из списка. Продолжить?"),
            act("Применить отложенные изменения", "ru-direct-ports apply"),
        ),
        section(
            "Автонастройка SOAX",
            act("Состояние", "soax-auto status"),
            act("Проверить и подстроить сейчас", "soax-auto run"),
            act("Новый адрес SOAX на том же уровне", "soax-auto rotate"),
            act("Регионы SOAX", "soax-auto locations"),
            act("Города региона", "soax-auto locations --region {region}",
                ask=(Ask("region", "Код региона", pattern=SOAX_CODE_RE),)),
            act("Операторы города", "soax-auto locations --region {region} --city {city}",
                ask=(Ask("region", "Код региона", pattern=SOAX_CODE_RE),
                     Ask("city", "Код города", pattern=SOAX_CODE_RE))),
            act("Баланс аккаунта SOAX", "soax-auto balance"),
            act("Обновить сведения о балансе", "soax-auto balance --refresh"),
        ) if soax else None,
        note="российский адрес для российских сайтов",
    ) if proxy else None

    internet = section(
        "Выход в интернет",
        section(
            "Пути до EXIT",
            act("Через какой EXIT идёт трафик", "exit-path status"),
            act("Проверить туннель холодного резерва", "exit-path check {path} {hold:--hold}",
                ask=(spare_path, Ask("hold", "Держать туннель открытым, секунд", "number", optional=True, low=0,
                                      high=900, hint="Enter - не держать")),
                show=s.flag("cold_standby")),
            act("Учебное переключение на резервный путь", "exit-path drill {minutes:--minutes}",
                ask=(Ask("minutes", "На сколько минут", "number", default=5, low=1, high=240),)),
            act("Закрепить путь на время работ", "exit-path use {path}", ask=(path_choice,)),
            act("Выбрать обычный EXIT", "exit-path prefer {path}", ask=(prefer_choice,),
                note="трафик идёт и возвращается на него; или самый быстрый путь"),
            act("Вернуть автоматический выбор пути", "exit-path auto"),
            act("На каком EXIT работает WARP", "exit-path warp", show=warp),
            act("Выбор пути по WARP", "exit-path warp {mode}", ask=(warp_mode,), show=warp,
                note="уходить с EXIT, где WARP не работает дольше 10 минут"),
            act("Что в карантине", "exit-path quarantine"),
            act("Дать отдых заблокированному адресу EXIT", "exit-path quarantine {path}", ask=(path_choice,),
                note="неделю ENTRY к нему не обращается, затем одна проба в сутки"),
            act("Снять карантин", "exit-path quarantine off"),
            act("Скорость через пути", "exit-path speed {path} {mb:--mb}",
                ask=(Ask("path", "Путь", "choice", options=[("", "все пути" if s.third else "оба пути"),
                                                             *path_options]),
                     Ask("mb", "Наибольший объём замера, МБ", "number", default=100, low=20, high=200))),
            act("Учебный переход на запасной транспорт", "exit-path transport-drill {path} {minutes:--minutes}",
                ask=(spare_path, Ask("minutes", "На сколько минут", "number", default=5, low=3, high=240,
                                     hint="не меньше 3")),
                show=fallback),
            act("Учебный переход на третий транспорт (SSH)",
                "exit-path transport-drill {path} {minutes:--minutes} --transport ssh",
                ask=(spare_path, Ask("minutes", "На сколько минут", "number", default=5, low=3, high=240,
                                     hint="не меньше 3")),
                show=fallback and s.flag("ssh_transport")),
            act("Проверить прямой транспорт пути, идущего запасным", "exit-path retest", show=fallback),
            note="основной, резервный и третий EXIT" if s.third else "основной и резервный EXIT",
        ) if standby else None,
        section(
            "Выход EXIT через Cloudflare WARP",
            act("Как трафик выходит в интернет и почему", "exit-warp status", where="exit"),
            act("Выполнить проверки туннеля WARP", "exit-warp check", where="exit"),
            act("Выходить напрямую, мимо WARP", "exit-warp off", where="exit",
                confirm="Сайты увидят адрес EXIT, пока не выполнено «Вернуть выход через WARP». Продолжить?"),
            act("Вернуть выход через WARP", "exit-warp on", where="exit"),
            act("Закрепить протокол WARP или вернуть автовыбор", "exit-warp transport {transport}", where="exit",
                ask=(Ask("transport", "Протокол", "choice", options=[
                    ("auto", "автовыбор"), ("wireguard", "WireGuard"), ("masque", "MASQUE")]),)),
            act("Учётная запись WireGuard: Zero Trust или обычная WARP", "exit-warp account {account}",
                where="exit",
                ask=(Ask("account", "Учётная запись", "choice", options=[
                    ("auto", "по настройкам deploy"), ("zerotrust", "Zero Trust"),
                    ("consumer", "обычная регистрация WARP")]),),
                show=s.flag("warp_zero_trust")),
        ) if warp and s.on_exit else None,
        act("Какой транспорт туннеля открыт на EXIT", "transport-guard status", where="exit",
            show=fallback and s.on_exit),
        act("Обратная проверка: слышен ли ENTRY с EXIT", "reverse-probe status", where="exit",
            show=reverse and s.on_exit),
        proxy_menu,
        note="пути до EXIT, WARP и российский прокси",
    )

    dns = section(
        "DNS",
        act("Состояние DNS: серверы, источники, тесты", "dns-status"),
        section(
            "Основной DNS-over-TLS",
            act("Показать", "dot-switch status"),
            act("Задать свои серверы", "dot-switch custom {servers} {tls}",
                ask=(Ask("servers", "Адреса серверов", pattern=re.compile(r"^[0-9.,]{7,200}$"),
                         hint="через запятую, например 1.1.1.1,1.0.0.1"),
                     Ask("tls", "TLS-имя серверов", pattern=TLS_NAME_RE, hint="например cloudflare-dns.com"))),
            act("Задать серверы, у каждого своё TLS-имя", "dot-switch custom {pairs}",
                ask=(Ask("pairs", "Серверы", pattern=re.compile(
                    r"^[0-9.]{7,15}:[A-Za-z0-9.-]{1,253}(,[0-9.]{7,15}:[A-Za-z0-9.-]{1,253}){0,7}$"),
                    hint="через запятую, например 1.1.1.1:cloudflare-dns.com,9.9.9.9:dns.quad9.net"),)),
            act("Вернуть серверы из inventory", "dot-switch reset"),
        ),
        section(
            "Российский DNS-over-HTTPS",
            act("Показать", "doh-switch status"),
            act("DoH Яндекса", "doh-switch yandex"),
            act("Свой сервер", "doh-switch custom {address} {tls} {urlpath}",
                ask=(Ask("address", "Адрес IPv4", pattern=IPV4_RE),
                     Ask("tls", "TLS-имя", pattern=TLS_NAME_RE),
                     Ask("urlpath", "Путь", pattern=re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$"),
                         default="/dns-query"))),
            act("Вернуть сервер из inventory", "doh-switch reset"),
        ) if proxy else None,
        note="резолверы каскада",
    ) if entry else None

    reboot = section(
        "Перезагрузка каскада",
        act("Порядок и проверка без перезагрузки", "cascade-reboot"),
        act("Перезагрузить FRONT, EXIT и ENTRY по очереди", "cascade-reboot --yes",
            confirm="Серверы перезагрузятся по очереди, связь прервётся на несколько минут. Продолжить?"),
        act("Перезагрузить, несмотря на ошибки проверки", "cascade-reboot --yes --force",
            confirm="Перезагрузка продолжится, даже если проверка после шага найдёт ошибки. Продолжить?"),
        act("Автоматическая перезагрузка: состояние", "cascade-reboot status"),
        act("Включить автоматическую перезагрузку", "cascade-reboot auto on"),
        act("Выключить автоматическую перезагрузку", "cascade-reboot auto off"),
    ) if entry else None

    updates = section(
        "Обновление и обслуживание",
        act("Проверить обновления ядра и компонентов", "kalimera-updates", where="any", everywhere=True),
        act("Установить новое ядро", "kalimera-updates install kernel", where="any",
            confirm="Ядро установится, перезагрузка - вручную. Продолжить?"),
        act("Обновления ОС и подготовка DKMS", "update-all", where="any",
            confirm="Установка обновлений ОС может занять десятки минут. Продолжить?"),
        act("Проверка обновлений и восстановление DKMS", "maintenance", where="any"),
        section(
            "Выпуск и компоненты каскада (deploy)",
            act("Повторно применить текущий выпуск ко всем серверам", "kalimera-deploy --resume",
                confirm=DEPLOY_CONFIRM),
            act("То же без сервера, который не отвечает по SSH", "kalimera-deploy --resume --skip-unreachable",
                confirm=DEPLOY_CONFIRM,
                note="пропустить можно только резервный EXIT и FRONT; он получит конфигурацию при следующем запуске"),
            act("То же через туннель: публичный адрес EXIT по SSH не отвечает", "kalimera-deploy --resume --via-tunnel",
                confirm=DEPLOY_CONFIRM,
                note="EXIT управляется по адресу внутри туннеля; конфигурация самого туннеля не меняется"),
            act("То же и поднять общий MTU до измеренного", "kalimera-deploy --resume --raise-mtu",
                confirm="Если путь между серверами позволяет MTU больше действующего, он будет поднят: интерфейсы "
                        "AmneziaWG на ENTRY и туннель на EXIT перезапустятся, клиенты на секунды потеряют связь. "
                        "Без этого пункта MTU сам меняется только вниз. Продолжить?",
                note="нужен, когда deploy сообщил, что путь позволяет MTU больше действующего"),
            act("Пакеты AmneziaWG на ENTRY и EXIT", "kalimera-deploy --resume --update-amneziawg",
                confirm=DEPLOY_CONFIRM, note="клиенты не меняются"),
            act("Xray на FRONT", "kalimera-deploy --resume --update-xray", confirm=DEPLOY_CONFIRM, show=has_front,
                note="последний стабильный, с откатом"),
            act("sing-box на ENTRY и EXIT", "kalimera-deploy --resume --update-sing-box", confirm=DEPLOY_CONFIRM),
            act("Все компоненты и новые профили", "kalimera-deploy --resume --update-components",
                confirm="Клиентов AmneziaWG потребуется удалить и создать заново "
                        "(vpn-user export не поможет). " + DEPLOY_CONFIRM),
            act("Только терминал, меню и справка", "kalimera-deploy --terminal-only"),
            act("Ход идущего deploy", "kalimera-deploy --attach"),
        ) if entry else None,
        reboot,
        section(
            "Время ночного обслуживания",
            act("Показать", "maintenance-time show"),
            act("Изменить", "maintenance-time {time} {zone}",
                ask=(Ask("time", "Время", pattern=TIME_RE, hint="ЧЧ:ММ, например 02:20"),
                     Ask("zone", "Часовой пояс", pattern=ZONE_RE, hint="например Asia/Manila")),
                confirm="После изменения пойдёт обычный deploy на все серверы. Продолжить?"),
        ) if entry else None,
        section(
            "Копия состояния контроллера",
            act("Создать копию и сохранить на EXIT и FRONT", "controller-backup"),
            act("Показать ключ восстановления", "controller-backup key",
                note="нужен пароль sudo; ключ хранится вне серверов"),
        ) if entry else None,
        section(
            "Запас доменов CDN",
            act("Домены: какие в профилях, какие готовы", "kalimera-deploy --domains"),
            act("Проверить все домены", "kalimera-deploy --domains check",
                note="ведут ли на этот FRONT, сертификат, ответ из-за рубежа"),
            act("Принять новый домен", "kalimera-deploy --domains add {domain}",
                ask=(Ask("domain", "Домен", pattern=DOMAIN_RE, hint="например cdn2.example.com"),),
                note="нужен пароль sudo; ресурс CDN создайте заранее"),
            act("Убрать домен", "kalimera-deploy --domains remove {domain}",
                ask=(Ask("domain", "Домен", pattern=DOMAIN_RE),), note="нужен пароль sudo"),
            note="замена домену, который закрыли у абонентов",
        ) if entry and s.flag("front_cdn_enabled") else None,
        section(
            "Запас серверов EXIT",
            act("Серверы: какие готовы", "kalimera-deploy --spares"),
            act("Проверить все серверы", "kalimera-deploy --spares check",
                note="вход, система, маршрут от ENTRY; на серверах ничего не меняет"),
            act("Принять новый сервер", "kalimera-deploy --spares add",
                note="нужен пароль sudo; чистая Ubuntu 24.04 в другой сети"),
            act("Убрать сервер", "kalimera-deploy --spares remove {address}",
                ask=(Ask("address", "Адрес", pattern=IPV4_RE),), note="нужен пароль sudo"),
            act("Поставить сервер из запаса на место EXIT", "kalimera-deploy --resume --replace-exit {place} --from-spares",
                ask=(Ask("place", "Какой EXIT заменить", "choice", options=[("primary", "основной EXIT")]
                         + ([("standby", "резервный EXIT")] if s.standby else [])
                         + ([("third", "третий EXIT")] if s.third else [])),),
                confirm="Вопросов о новом сервере не будет; нужен пароль sudo. " + DEPLOY_CONFIRM),
            note="замена EXIT, адрес которого заблокировали",
        ) if entry else None,
        section(
            "Ключ API провайдера DNS",
            act("Состояние: какие A-записи меняет установщик", "kalimera-deploy --dns-api"),
            act("Сохранить или заменить ключ Cloudflare", "kalimera-deploy --dns-api set",
                note="нужен пароль sudo; ключ вводится скрыто"),
            act("Проверить ключ и записи", "kalimera-deploy --dns-api check",
                note="у провайдера ничего не меняет"),
            act("Удалить ключ с этого сервера", "kalimera-deploy --dns-api remove",
                confirm="A-записи при замене сервера снова будет менять владелец. Продолжить?",
                note="нужен пароль sudo"),
            note="замена сервера без ручной смены A-записи",
        ) if entry else None,
        info("Забрать копию состояния ENTRY с этого сервера",
             "Копия зашифрована ключом восстановления, которого на серверах нет. Она забирается со своего "
             "компьютера одной командой, вывод перенаправляется в файл:\n"
             "ssh -p ПОРТ kalimera@ЭТОТ_СЕРВЕР 'sudo -n /usr/local/libexec/kalimera-admin-command "
             "controller-backup export' > controller.kbk", show=not entry),
        note="обновления, deploy, перезагрузка, копия контроллера",
    )

    features = section(
        "Функции каскада",
        *feature_nodes(s),
        scenario("Несколько функций одним запуском", several_features_flow,
                 preview="kalimera-deploy --resume --enable-… --disable-…"),
        act("Заменить EXIT новым сервером", "kalimera-deploy --resume --replace-exit",
            confirm="Мастер спросит, какой EXIT заменяется, и адрес нового сервера; нужен пароль sudo. "
                    + DEPLOY_CONFIRM),
        act("Что включено сейчас", "kalimera-status", note="раздел «КОМПОНЕНТЫ» сводного экрана"),
        note="включить или выключить возможности каскада; каждое действие - deploy",
    ) if entry else None

    front_menu = section(
        "FRONT",
        act("Строгая проверка FRONT", "awg-health --strict", where="front"),
        act("Сводный экран FRONT", "kalimera-status", where="front"),
        section(
            "Замена FRONT новым сервером",
            act("Подготовить новый FRONT", "kalimera-deploy --resume --replace-front",
                confirm="Мастер спросит адрес нового сервера; нужен пароль sudo. " + DEPLOY_CONFIRM,
                note="прежний FRONT сохраняется до подтверждения"),
            act("Подтвердить проверенную замену", "kalimera-deploy --resume --commit-front-replacement",
                confirm="Доступ прежнего FRONT будет удалён. Продолжить?"),
            act("Вернуть прежний FRONT", "kalimera-deploy --resume --rollback-front-replacement",
                confirm=DEPLOY_CONFIRM),
            act("Восстановить погибший FRONT на новом сервере", "kalimera-deploy --resume --restore-front",
                confirm="Мастер спросит адрес нового сервера; нужен пароль sudo. Домен, пользователи, ссылки "
                        "подписки и сертификат берутся из копии на ENTRY. " + DEPLOY_CONFIRM,
                note="прежний FRONT не нужен; A-запись домена указывает на новый сервер"),
        ),
        act("Сменить маскировку XHTTP", "kalimera-deploy --resume --rotate-front-disguise",
            confirm="Все профили VLESS потребуется выпустить заново. " + DEPLOY_CONFIRM),
        section(
            "Адрес-образец REALITY",
            act("Показать", "reality-dest-switch status"),
            act("Проверить кандидатов", "reality-dest-switch list"),
            act("Задать", "reality-dest-switch set {domain} {port}",
                ask=(domain, Ask("port", "Порт", "number", default=443, low=1, high=65535))),
            act("Вернуть из inventory", "reality-dest-switch reset"),
        ),
        note="проверка, замена сервера, маскировка",
    ) if has_front else None

    security = section(
        "Безопасность и уведомления",
        act("Защита SSH: состояние Fail2Ban", "fail2ban-client status sshd", where="any", everywhere=True),
        act("Блокировки Fail2Ban", "f2b-reset status", where="any", everywhere=True),
        act("Снять блокировку адреса", "f2b-reset {address}", where="any",
            ask=(Ask("address", "Адрес IPv4", pattern=IPV4_RE),)),
        act("Снять все блокировки", "f2b-reset --all", where="any",
            confirm="Все заблокированные адреса снова смогут подключаться. Продолжить?"),
        act("Посторонние ключи SSH root", "ssh-key-audit status", where="any", everywhere=True),
        act("Удалить ключ SSH root по fingerprint", "ssh-key-audit delete {fingerprint}",
            ask=(Ask("fingerprint", "Fingerprint", pattern=re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$"),
                     hint="SHA256:… из списка ключей"),),
            note="только на этом сервере: команда попросит набрать DELETE"),
        section(
            "Новый адрес ENTRY",
            act("С каких адресов сервер принимает ключи ENTRY", "entry-address status"),
            act("Допустить новый адрес", "entry-address allow {address}",
                ask=(Ask("address", "Новый адрес ENTRY", pattern=IPV4_RE, hint="публичный IPv4 из панели облака"),),
                note="нужен, когда облако сменило адрес ENTRY; то же - на остальных EXIT и FRONT"),
            act("Отменить допуск", "entry-address cancel",
                confirm="ENTRY, который уже работает с этого адреса, потеряет доступ к серверу. Продолжить?"),
            note="доступ ENTRY после смены его адреса",
        ) if not entry else section(
            "Смена адреса ENTRY",
            act("Проверить готовность и показать порядок", "kalimera-deploy --entry-move-check",
                note="заранее, пока связь есть; ничего не меняет"),
            act("Перевести каскад на новый адрес", "kalimera-deploy --resume --entry-move",
                confirm="До этого на EXIT и FRONT нужен entry-address allow НОВЫЙ_АДРЕС. " + DEPLOY_CONFIRM,
                note="когда облако уже сменило адрес; нужен пароль sudo"),
            note="облако меняет адрес ENTRY целиком, прежний пропадает сразу",
        ),
        section(
            "Хранилище секретов",
            act("Кворум долей и целостность пакета", "kalimera-secretctl check", where="any", everywhere=True),
            act("Открыто ли хранилище", "kalimera-secretctl status", where="any", everywhere=True),
            act("Проверить, что открытых копий вне /run нет", "kalimera-secretctl verify", where="any"),
            act("Сохранить нынешнее состояние в пакет", "kalimera-secretctl seal", where="any"),
        ),
        act("Проверить доставку Telegram", "telegram-test", where="any", show=s.flag("telegram")),
        act("Ключ восстановления контроллера", "controller-backup key", show=entry, note="нужен пароль sudo"),
        note="Fail2Ban, ключи SSH, хранилище секретов, Telegram",
    )

    reference = info(
        "Как устроено меню",
        "Каждое действие - обычная команда KalimeraWG: меню показывает её перед запуском, и её же можно ввести "
        "вручную. Полный список команд - kalimera-help.\n"
        "Состояние, списки и проверки идут без пароля. Изменения, профили и ссылки спрашивают пароль sudo "
        "администратора - на любом сервере.\n"
        + ("Команды FRONT и EXIT вводятся и здесь, на ENTRY: vless-user, exit-warp или "
           "kalimera-on front|exit|exit2|exit3 КОМАНДА.\n" if entry else "")
        + "Поиск: введите слово или /слово, например /подписка, /warp, /домен.")

    return Node("меню", children=[item for item in (
        cascade_section(s), state, devices, sites, internet, dns, updates, features, front_menu, security, reference,
    ) if item is not None])


# --- Карта каскада ---
#
# Первый экран меню показывает всю цепочку: путь трафика, серверы с их связью,
# трафиком и ревизией, число проблем. Сведения даёт kalimera-status --cascade
# --json; раздел «Серверы каскада» ведёт к каждому серверу и его действиям.
CASCADE_SECONDS = 60
CASCADE_REQUEST_SECONDS = 30
CASCADE_TITLE = "Серверы каскада"
CASCADE_PLACES = {"entry": "local", "front": "front", "exit": "exit", "exit2": "exit2", "exit3": "exit3"}
# Путь переключателя для каждого EXIT карты.
CASCADE_PATHS = {"exit": "primary", "exit2": "standby", "exit3": "third"}


def cascade_valid(document: object) -> bool:
    """Тот ли это документ, который меню умеет показывать."""
    if not isinstance(document, dict) or document.get("schema") != 1:
        return False
    nodes = document.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        return False
    for node in nodes:
        if not isinstance(node, dict) or not all(isinstance(node.get(key), dict)
                                                 for key in ("management", "traffic", "revision")):
            return False
        if not isinstance(node.get("title"), str) or not isinstance(node.get("id"), str):
            return False
    verdict = document.get("verdict")
    if not isinstance(verdict, dict) or not isinstance(verdict.get("text"), str) or not isinstance(verdict.get("level"), str):
        return False
    problems = document.get("problems")
    return isinstance(problems, list) and all(isinstance(problem, dict) for problem in problems) \
        and isinstance(document.get("path"), dict)


def load_cascade(session: Session) -> tuple:
    """Карта каскада от kalimera-status: (документ, причина отказа).

    Сервер без карты (прежняя программа отвечает кодом 2) - не отказ: меню
    остаётся прежним и ничего не сообщает.
    """
    line, _password = session.command_line(["kalimera-status", "--cascade", "--json"], "local")
    code, out, error = session.runner.run(line, capture=True, timeout=CASCADE_REQUEST_SECONDS)
    if code == 2:
        return None, ""
    if code != 0:
        reason = (error or "").strip().splitlines()[-1:] or [f"код {code}"]
        return None, reason[0][:200]
    try:
        document = json.loads(out)
    except ValueError:
        return None, "ответ не разобран"
    if not cascade_valid(document):
        return None, "ответ не того вида: обновите сервер (kalimera-deploy --terminal-only)"
    return document, ""


def node_place(session: Session, node: dict) -> str:
    """Код сервера для запуска команд: этот сервер или адрес канала с ENTRY."""
    return "local" if node.get("local") else CASCADE_PLACES.get(str(node.get("id")), "local")


def node_summary(node: dict) -> tuple[str, str]:
    """Одна строка о сервере для списка и её состояние; пустое состояние - сведений нет."""
    management = node["management"]
    traffic = node["traffic"]
    revision = node["revision"]
    state = management.get("state")
    parts = []
    level = "OK"
    if state == "down":
        parts.append("НЕ ОТВЕЧАЕТ по SSH")
        level = "FAIL"
    elif state == "up":
        parts.append(f"SSH отвечает {management.get('ms', '?')} мс")
    elif state == "local":
        parts.append("этот сервер")
    else:
        # С EXIT и FRONT другие серверы не опрашиваются: о них сведений нет.
        level = ""
    text = str(traffic.get("text", ""))
    if text and not (state == "local" and text.startswith("этот сервер")):
        parts.append(("трафик: " if state in ("up", "down") else "") + text)
    if traffic.get("level") == "FAIL":
        level = "FAIL"
    elif traffic.get("level") == "WARN" and level in ("OK", ""):
        level = "WARN"
    elif traffic.get("level") == "OK" and level == "":
        level = "OK"
    if revision.get("applied"):
        parts.append("ревизия " + str(revision["applied"])[:12] + (" (отстаёт)" if revision.get("aligned") is False else ""))
    elif state == "local":
        parts.append("ревизия: нет отметки")
    elif state in ("up", "down"):
        parts.append("ревизия не сверена")
    if revision.get("aligned") is False and level == "OK":
        level = "WARN"
    problems = int(node.get("problems") or 0)
    if problems and level in ("OK", ""):
        level = "WARN"
    if problems:
        parts.append(f"замечаний: {problems}")
    return " · ".join(parts), level


def cascade_brief(ui: KalimeraUi, document: dict, compact: bool = False) -> list:
    """Сводка каскада для первого экрана меню; compact - только итог."""
    entry = document.get("role") == "entry"
    lines = ui.section("КАСКАД", "связь проверена " + str(document.get("generated", ""))[11:] if entry else "этот сервер")
    verdict = document["verdict"]
    if compact:
        return lines + ui.rows([("Итог", verdict["text"] + f". Подробно: «{CASCADE_TITLE}»", verdict["level"])])
    path = document["path"]
    rows = [("Путь трафика", " → ".join(str(step) for step in path.get("foreign", [])), "")]
    for node in document["nodes"]:
        text, level = node_summary(node)
        rows.append((node["title"], text, level))
    controller = document.get("controller", {})
    if controller.get("available") is False:
        rows.append(("Управление", "контроллер НЕДОСТУПЕН: нет " + ", ".join(controller.get("missing", []))
                     + ". Трафик от него не зависит; изменения применить нельзя", "FAIL"))
    elif controller.get("deploying"):
        rows.append(("Управление", "идёт deploy: kalimera-deploy --attach", "INFO"))
    # Итог - тот же, что на подробной карте: его считает kalimera-status.
    rows.append(("Итог", verdict["text"], verdict["level"]))
    return lines + ui.rows(rows)


def server_problems_text(document: dict, node: dict) -> str:
    found = [problem for problem in document["problems"] if problem.get("node") == node.get("id")]
    if not found:
        return "Замечаний к этому серверу нет."
    lines = []
    for problem in found:
        line = f"{problem.get('level', '')}: {problem.get('what', '')}"
        if problem.get("detail"):
            line += f" - {problem['detail']}"
        if problem.get("seen"):
            line += f" (замечено {problem['seen']}" + (", с тех пор не проверялось)" if problem.get("stale") else ")")
        lines.append(line)
        if problem.get("advice"):
            lines.append(f"   что сделать: {problem['advice']}")
    return "\n".join(lines)


def server_node(s: Session, document: dict, node: dict) -> Node | None:
    """Раздел одного сервера: его состояние и действия, которые на нём поддерживаются."""
    place = node_place(s, node)
    if not s.entry and not node.get("local"):
        return None
    summary, _level = node_summary(node)
    identity = node["id"]
    is_exit = identity.startswith("exit")
    warp = s.flag("exit_warp")
    # Уводить трафик можно только на путь, который отвечает: закрепление на
    # молчащем EXIT остановило бы зарубежный трафик, а автоматика его не вернула бы.
    # Другой EXIT, на который можно увести трафик: первый отвечающий из остальных.
    others = [item for item in document["nodes"] if item["id"] in CASCADE_PATHS and item["id"] != identity]
    other = next((item for item in others if item["traffic"].get("level") not in ("WARN", "FAIL")),
                 others[0] if others else None)
    other_ready = other is not None and other["traffic"].get("level") not in ("WARN", "FAIL")
    pinned = document["path"].get("mode") in CASCADE_PATHS.values()
    # Плановые работы: что произойдёт с трафиком, меню говорит до начала.
    works = document.get("maintenance") if isinstance(document.get("maintenance"), dict) else None
    working = bool(works) and works.get("node") == identity
    if is_exit and s.entry and s.standby:
        effect = ("Зарубежный трафик заранее перейдёт на другой EXIT, если тот отвечает: открытые соединения "
                  "разорвутся, внешний адрес сменится. Если другой EXIT не отвечает, работы не начнутся.")
    elif is_exit:
        effect = "Второго EXIT нет: пока сервер не работает, зарубежный трафик каскада стоит."
    elif identity == "front":
        effect = "Пока FRONT не работает, клиенты VLESS этого каскада без связи; клиенты AmneziaWG работают."
    else:
        effect = "ENTRY несёт весь трафик каскада: пока он не работает, клиенты без связи."
    start_command = "cascade-maintenance start" + (f" {identity}" if s.entry else "") + " {minutes:--minutes}"
    # На ENTRY команда работ выполняется на нём самом и называет сервер; на EXIT
    # и FRONT она относится к этому серверу.
    works_at = "" if s.entry else "local"
    children = [
        info("Замечания к серверу", server_problems_text(document, node),
             note=f"замечаний: {int(node.get('problems') or 0)}"),
        act("Сводный экран сервера", "kalimera-status", at=place, note="серверы, пути, защита, итог самодиагностики"),
        act("Строгая проверка туннелей, маршрутов, DNS и UFW", "awg-health --strict", at=place),
        act("Службы, диск, systemd и целостность файлов", "server-audit", at=place),
        act("Полная проверка сервера", "kalimera-test", at=place),
        act("Самовосстановление: что исправлено и что нет", "self-heal status", at=place),
        act("Проверить и исправить сейчас", "self-heal run", at=place,
            note="запускает проверки и возвращает службы и правила"),
        act("Обновления: что доступно", "kalimera-updates", at=place),
        act("Выход через WARP: состояние", "exit-warp status", at=place, show=is_exit and warp),
        act("Пользователи VLESS", "vless-user list", at=place, show=identity == "front"),
        act("Закрепить трафик на другом EXIT без срока",
            "exit-path use " + CASCADE_PATHS.get((other or {}).get("id", ""), "primary"),
            show=s.entry and s.standby and is_exit and other_ready,
            confirm="Зарубежный трафик перейдёт на другой EXIT и останется на нём, пока вы не вернёте автоматический "
                    "выбор: автопереключение выключается. Открытые соединения разорвутся, внешний адрес сменится. "
                    "Продолжить?",
            note="путь закрепляется до команды «вернуть автоматический выбор»"),
        info("Увести трафик с этого EXIT нельзя",
             "Другой EXIT сейчас не в порядке: " + str((other or {}).get("traffic", {}).get("text", "нет сведений"))
             + ".\nЗакрепление пути на нём остановило бы зарубежный трафик. Сначала верните его в строй: "
               "exit-path status, awg-health --strict.",
             note="другой EXIT не отвечает") if s.entry and s.standby and is_exit and other is not None and not other_ready
        else None,
        act("Вернуть автоматический выбор пути", "exit-path auto", show=s.entry and s.standby and is_exit,
            note="сейчас путь закреплён вручную" if pinned else "путь выбирает переключатель путей"),
        act("Настройки сервера: что действует и откуда", "kalimera-settings", at=place,
            # По последней полной проверке: что на сервере действует вместо конфигурации.
            note=str(node.get("overrides") or "значения конфигурации каскада и местные изменения, которые "
                                              "действуют вместо них")[:200]),
        act("Начать плановые работы на этом сервере" if not working else "Продлить срок плановых работ",
            start_command, show=s.entry or bool(node.get("local")), at=works_at,
            ask=(Ask("minutes", "На сколько минут", "number", default=60, low=1, high=720),),
            confirm=("" if working else effect + " На время работ сервер не шлёт свои сообщения в Telegram, "
                     "самовосстановление на нём ничего не исправляет. По истечении срока работы кончаются сами. "
                     "Начать?"),
            note="проверка сервера, увод трафика с EXIT, пауза его оповещений; срок обязателен"),
        act("Закончить плановые работы и проверить сервер", "cascade-maintenance finish", at=works_at,
            show=working and (s.entry or bool(node.get("local"))),
            note="сравнивает проверку сервера с той, что была до работ; при новых ошибках работы не заканчиваются"),
        act("Закончить работы несмотря на ошибки", "cascade-maintenance finish --force", at=works_at,
            show=working and (s.entry or bool(node.get("local"))),
            confirm="Проверка после работ могла найти ошибки, которых не было до них. Закончить работы всё равно: "
                    "отметка снимется, выбор пути вернётся к обычным правилам?",
            note="когда ошибки известны и будут исправляться отдельно"),
    ]
    return Node(node["title"], summary, children=[child for child in children if child is not None])


def cascade_section(s: Session) -> Node | None:
    """Раздел «Серверы каскада»: карта, полная проверка и переход к серверу."""
    document = getattr(s, "cascade", None)
    if not isinstance(document, dict):
        return None
    servers = [server_node(s, document, node) for node in document["nodes"]]
    return section(
        CASCADE_TITLE,
        act("Карта каскада подробно", "kalimera-status --cascade",
            note="путь трафика, связи, серверы, управление, проблемы с названием сервера"),
        act("Полная проверка каскада и обновление карты", "kalimera-status --cascade --refresh", show=s.entry,
            note="опрашивает каждый сервер по SSH: ревизии и замечания; занимает до нескольких минут"),
        *servers,
        act("Плановые работы: состояние", "cascade-maintenance",
            note="идут ли работы, на каком сервере и сколько осталось"),
        act("Настройки каскада по слоям", "kalimera-settings layers", show=s.entry,
            note="что задано для каскада, роли и отдельного сервера; исключения и повторы"),
        act("Одна настройка подробно", "kalimera-settings layers {name}", show=s.entry,
            ask=(Ask("name", "Имя настройки", pattern=re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,80}$"),
                     hint="как в inventory, например awg_maintenance_calendar"),),
            note="значение на каждом сервере, слой и файл, откуда оно взято"),
        note="состояние всей цепочки и действия на каждом сервере",
    )


def main() -> int:
    if sys.argv[1:] in (["-h"], ["--help"]):
        print("Использование: kalimera (меню действий каскада; без терминала - сводный экран kalimera-status)")
        return 0
    if sys.argv[1:]:
        print("Меню запускается без аргументов: kalimera", file=sys.stderr)
        return 2
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("Меню работает только в терминале. Сводный экран: kalimera-status, команды: kalimera-help.",
              file=sys.stderr)
        return 2
    runner = Runner()
    data = load_data(runner)
    if not data.get("config"):
        print("Сведения о сервере не получены (kalimera-status --menu-data): обновите сервер командой "
              "kalimera-deploy --terminal-only на ENTRY.", file=sys.stderr)
        return 1
    menu = Menu(Session(data, runner), reload=lambda: load_data(runner))
    try:
        menu.open(menu.tree())
    except KeyboardInterrupt:
        print("")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
