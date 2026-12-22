#!/usr/bin/env python3
"""Статистика трафика через RU-прокси по доменам.

На ENTRY трафик для RU-прокси (списки proxy-domain и proxy-address, а в области
all и российские сети) проходит через sing-box: вход ru-tun, выход ru-socks в
SOCKS5-прокси. Эта программа считает, сколько байт ушло через прокси к каждому
сайту, и показывает итог командой ru-proxy traffic.

Как считается. sing-box отдаёт список открытых соединений через clash_api на
локальном адресе, с ключом, который знает только root. У каждого соединения есть
постоянный идентификатор, счётчики принятых и отправленных байт, цепочка выходов
и имя сайта: sing-box берёт его из TLS SNI или заголовка Host (правило sniff на
входе ru-tun), а если имени нет - остаётся адрес назначения. Сборщик раз в
несколько секунд забирает список и прибавляет к сайту прирост счётчиков его
соединений с выходом ru-socks. Байты соединения, которое открылось и закрылось
между двумя опросами, или последние байты закрывшегося соединения в списке уже
не видны; их видно только в общих счётчиках sing-box, и программа показывает их
отдельной строкой «не распределено по доменам».

Сайты складываются по домену второго уровня (mail.yandex.ru -> yandex.ru), для
известных зон вроде com.ru или co.uk - третьего. Полные имена тоже хранятся:
ru-proxy traffic --hosts. Адреса клиентов программа не читает и нигде не хранит.
Итог лежит только в /run (файл доступен только root): после перезагрузки счёт
начинается заново, на диск ничего не пишется. Перезапуск самой службы счёт не
сбрасывает: при запуске она продолжает записанный итог текущей загрузки.

Команды: run - служба сборщика; show [--hosts] [--top N] - итог (его печатает
ru-proxy traffic).
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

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

CONFIG_PATH = Path("/etc/kalimera-proxy-stats/config.json")
BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
STATS_NAME = "stats.json"
FORMAT_VERSION = 1
# Ответ clash_api со многими тысячами соединений всё равно меньше этого.
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
API_TIMEOUT_SECONDS = 4.0
# Память службы ограничена: имён и доменов больше этого не заводится, их трафик
# идёт в строку «прочие».
MAX_HOSTS = 5000
MAX_DOMAINS = 2000
OVERFLOW = "(прочие)"
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
HOST_PATTERN = re.compile(r"^[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9_])?$")
# Зоны, в которых сайт регистрируется на третьем уровне: в них домен второго
# уровня общий для многих владельцев.
SECOND_LEVEL_SUFFIXES = frozenset(
    {
        "com.ru", "net.ru", "org.ru", "pp.ru", "msk.ru", "spb.ru", "nov.ru", "msk.su", "spb.su",
        "com.ua", "net.ua", "org.ua", "kiev.ua", "com.by", "net.by", "com.kz", "org.kz",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.tr", "net.tr", "org.tr", "gov.tr",
        "com.au", "net.au", "co.jp", "ne.jp", "co.kr", "com.cn", "com.br", "co.il", "co.in",
    }
)


class CollectorError(Exception):
    """Ошибка опроса sing-box; текст показывается владельцу и не содержит ключа."""


class Config:
    def __init__(self, document: dict) -> None:
        self.api = str(document["api"])
        host, _, port = self.api.rpartition(":")
        host = host.strip("[]")
        if host not in LOOPBACK_HOSTS or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError(f"адрес clash_api должен быть локальным: {self.api}")
        self.secret_path = Path(document["secret_path"])
        self.state_dir = Path(document["state_dir"])
        self.outbound = str(document.get("outbound") or "ru-socks")
        self.service = str(document.get("service") or "kalimera-proxy-stats.service")
        self.poll_seconds = max(1, int(document.get("poll_seconds", 5)))
        self.write_seconds = max(self.poll_seconds, int(document.get("write_seconds", 30)))

    @property
    def stats_path(self) -> Path:
        return self.state_dir / STATS_NAME


def load_config(path: Path = CONFIG_PATH) -> Config:
    return Config(json.loads(path.read_text(encoding="utf-8")))


def log(message: str) -> None:
    # Журнал systemd на серверах KalimeraWG только в памяти. Имена сайтов в него
    # не пишутся: только смена состояния опроса.
    print(message, file=sys.stderr, flush=True)


def boot_id(path: Path = BOOT_ID_PATH) -> str:
    try:
        return path.read_text(encoding="ascii").strip()
    except OSError:
        return ""


# --- Имена и домены ---


def is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def clean_host(value: object) -> str:
    """Имя сайта в нижнем регистре или пустая строка, если имя недопустимо.

    Имя приходит от клиента (SNI, Host) и потом печатается в терминал: всё, что
    не похоже на DNS-имя, отбрасывается, управляющие символы до экрана не доходят.
    """
    text = str(value or "").strip().lower().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if is_address(text):
        return str(ipaddress.ip_address(text))
    return text if HOST_PATTERN.match(text) else ""


def host_of(connection: dict) -> str:
    metadata = connection.get("metadata") or {}
    host = clean_host(metadata.get("host"))
    if host:
        return host
    address = clean_host(metadata.get("destinationIP"))
    return address if address and is_address(address) else "(неизвестно)"


def registrable_domain(host: str) -> str:
    """Домен, по которому складываются имена сайта. Адрес остаётся адресом."""
    if not host or host.startswith("(") or is_address(host):
        return host
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in SECOND_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


# --- Подсчёт ---


def counter() -> dict:
    return {"download": 0, "upload": 0, "connections": 0}


def pair() -> dict:
    return {"download": 0, "upload": 0}


def empty_stats(cfg: Config, now: int, boot: str) -> dict:
    return {
        "version": FORMAT_VERSION,
        "boot_id": boot,
        "started_at": now,
        "updated_at": now,
        "last_poll_at": None,
        "outbound": cfg.outbound,
        "poll_seconds": cfg.poll_seconds,
        "sing_box": {"reachable": False, "error": "", "download": 0, "upload": 0, "restarts": 0},
        "proxy": counter(),
        "unattributed": pair(),
        "other": pair(),
        "domains": {},
        "hosts": {},
    }


def valid_stats(document: object, boot: str) -> bool:
    if not isinstance(document, dict) or document.get("version") != FORMAT_VERSION:
        return False
    if boot and document.get("boot_id") != boot:
        return False
    try:
        int(document["started_at"])
        for key in ("sing_box", "proxy", "unattributed", "other"):
            for field in ("download", "upload"):
                int(document[key][field])
        for key in ("domains", "hosts"):
            if not isinstance(document[key], dict):
                return False
            for entry in document[key].values():
                int(entry["download"]), int(entry["upload"]), int(entry["connections"])
    except (KeyError, TypeError, ValueError):
        return False
    return True


def number(value: object) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def growth(current: int, previous: int) -> int:
    """Прирост счётчика. Меньшее значение - счётчик начался заново."""
    return current - previous if current >= previous else current


class Collector:
    """Складывает приросты счётчиков соединений по доменам.

    Первый удачный опрос после запуска только запоминает счётчики: байты,
    переданные до запуска сборщика, в итог не входят.
    """

    def __init__(self, cfg: Config, stats: dict) -> None:
        self.cfg = cfg
        self.stats = stats
        self.seen: dict[str, tuple[int, int]] = {}
        self.totals: tuple[int, int] | None = None

    def bucket(self, table: str, name: str, limit: int) -> dict:
        entries = self.stats[table]
        if name not in entries:
            if len(entries) >= limit:
                name = OVERFLOW
            entries.setdefault(name, counter())
        return entries[name]

    def attribute(self, host: str, upload: int, download: int, new: bool) -> None:
        domain = registrable_domain(host)
        for entry in (self.bucket("hosts", host, MAX_HOSTS), self.bucket("domains", domain, MAX_DOMAINS),
                      self.stats["proxy"]):
            entry["upload"] += upload
            entry["download"] += download
            entry["connections"] += 1 if new else 0
        host_entry = self.stats["hosts"].get(host)
        if host_entry is not None:
            host_entry["domain"] = domain

    def apply(self, snapshot: dict, now: int) -> None:
        upload_total = number(snapshot.get("uploadTotal"))
        download_total = number(snapshot.get("downloadTotal"))
        baseline = self.totals is None
        current: dict[str, tuple[int, int]] = {}
        seen_upload = seen_download = 0
        for connection in snapshot.get("connections") or []:
            if not isinstance(connection, dict):
                continue
            identifier = str(connection.get("id") or "")
            if not identifier:
                continue
            upload, download = number(connection.get("upload")), number(connection.get("download"))
            current[identifier] = (upload, download)
            if baseline:
                continue
            previous = self.seen.get(identifier)
            if previous is None:
                delta_upload, delta_download = upload, download
            else:
                delta_upload, delta_download = growth(upload, previous[0]), growth(download, previous[1])
            seen_upload += delta_upload
            seen_download += delta_download
            chains = connection.get("chains") or []
            if self.cfg.outbound in chains:
                if delta_upload or delta_download or previous is None:
                    self.attribute(host_of(connection), delta_upload, delta_download, previous is None)
            else:
                self.stats["other"]["upload"] += delta_upload
                self.stats["other"]["download"] += delta_download
        self.seen = current
        sing_box = self.stats["sing_box"]
        if not baseline:
            previous_upload, previous_download = self.totals
            if upload_total < previous_upload or download_total < previous_download:
                sing_box["restarts"] += 1
            total_upload = growth(upload_total, previous_upload)
            total_download = growth(download_total, previous_download)
            sing_box["upload"] += total_upload
            sing_box["download"] += total_download
            self.stats["unattributed"]["upload"] += max(0, total_upload - seen_upload)
            self.stats["unattributed"]["download"] += max(0, total_download - seen_download)
        self.totals = (upload_total, download_total)
        sing_box["reachable"] = True
        sing_box["error"] = ""
        self.stats["last_poll_at"] = now

    def fail(self, error: str, now: int) -> None:
        # Счётчики и список соединений остаются: если sing-box не перезапускался,
        # следующий удачный опрос продолжит счёт с того же места.
        self.stats["sing_box"]["reachable"] = False
        self.stats["sing_box"]["error"] = error


# --- Опрос sing-box и файл итога ---


def fetch(cfg: Config, timeout: float = API_TIMEOUT_SECONDS) -> dict:
    try:
        secret = cfg.secret_path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        raise CollectorError(f"нет файла ключа clash_api {cfg.secret_path}") from None
    except (OSError, UnicodeDecodeError) as error:
        raise CollectorError(f"файл ключа clash_api не читается: {error.__class__.__name__}") from None
    if not secret:
        raise CollectorError(f"файл ключа clash_api {cfg.secret_path} пуст")
    request = urllib.request.Request(
        f"http://{cfg.api}/connections", headers={"Authorization": f"Bearer {secret}"}
    )
    # Переменные окружения с прокси к локальному адресу отношения не имеют.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        if error.code == 401:
            raise CollectorError("sing-box не принял ключ clash_api (HTTP 401)") from None
        raise CollectorError(f"sing-box ответил HTTP {error.code}") from None
    except urllib.error.URLError as error:
        reason = error.reason
        if isinstance(reason, ConnectionRefusedError):
            raise CollectorError(f"sing-box не принимает соединения на {cfg.api}: служба остановлена") from None
        raise CollectorError(f"sing-box недоступен на {cfg.api}: {reason}") from None
    except (TimeoutError, OSError, http.client.HTTPException) as error:
        # HTTPException: ответ оборвался на полуслове (IncompleteRead) - sing-box
        # перезапускался, пока отдавал список. Это не OSError; без него сборщик
        # падал, и счётчики за время до перезапуска службы терялись.
        raise CollectorError(f"sing-box не ответил на {cfg.api}: {error.__class__.__name__}") from None
    if len(body) > MAX_RESPONSE_BYTES:
        raise CollectorError("ответ sing-box слишком большой")
    try:
        document = json.loads(body)
    except ValueError:
        raise CollectorError("ответ sing-box не разобран") from None
    if not isinstance(document, dict):
        raise CollectorError("ответ sing-box не разобран")
    return document


def atomic_write(path: Path, text: str) -> None:
    """Файл только для root; читатель видит прежний итог или новый целиком."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def write_stats(cfg: Config, stats: dict, now: int) -> None:
    stats["updated_at"] = now
    atomic_write(cfg.stats_path, json.dumps(stats, ensure_ascii=False, sort_keys=True) + "\n")


def read_stats(path: Path) -> dict | None:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except ValueError:
        return None
    return document if isinstance(document, dict) else None


def load_previous(cfg: Config, now: int, boot: str) -> dict:
    """Итог текущей загрузки, если служба уже работала; иначе новый."""
    try:
        document = read_stats(cfg.stats_path)
    except OSError:
        document = None
    if document is not None and valid_stats(document, boot):
        document["outbound"] = cfg.outbound
        document["poll_seconds"] = cfg.poll_seconds
        document["sing_box"]["reachable"] = False
        return document
    return empty_stats(cfg, now, boot)


def command_run(cfg: Config, clock=None) -> int:
    clock = clock or time.time
    if os.geteuid() != 0:
        print("Сборщик работает от root: ключ clash_api доступен только root.", file=sys.stderr)
        return 2
    cfg.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(cfg.state_dir, 0o700)
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, lambda *_args: stop.set())
    now = int(clock())
    collector = Collector(cfg, load_previous(cfg, now, boot_id()))
    reachable: bool | None = None
    next_write = 0.0
    while True:
        now = int(clock())
        try:
            collector.apply(fetch(cfg), now)
            if reachable is not True:
                log(f"Сборщик статистики RU-прокси: sing-box отвечает на {cfg.api}.")
            reachable = True
        except CollectorError as error:
            collector.fail(str(error), now)
            if reachable is not False:
                log(f"Сборщик статистики RU-прокси: {error}. Повтор каждые {cfg.poll_seconds} с.")
            reachable = False
        if stop.is_set() or clock() >= next_write:
            write_stats(cfg, collector.stats, int(clock()))
            next_write = clock() + cfg.write_seconds
        if stop.is_set() or stop.wait(cfg.poll_seconds):
            break
    write_stats(cfg, collector.stats, int(clock()))
    return 0


# --- Вывод ---


def format_bytes(value: int) -> str:
    value = max(0, int(value))
    if value < 1024:
        return f"{value} Б"
    amount = float(value)
    for unit in ("КБ", "МБ", "ГБ", "ТБ"):
        amount /= 1024
        if amount < 1024 or unit == "ТБ":
            return f"{amount:.1f} {unit}"
    return f"{value} Б"


def format_period(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} с"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} мин"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} ч {minutes} мин" if minutes else f"{hours} ч"
    days, hours = divmod(hours, 24)
    return f"{days} дн {hours} ч" if hours else f"{days} дн"


def format_time(stamp: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(stamp)))


def share(part: int, whole: int) -> str:
    return f"{100.0 * part / whole:.1f}%" if whole > 0 else "-"


def service_state(name: str) -> str:
    try:
        result = subprocess.run(
            ["systemctl", "is-active", name], capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return (result.stdout.strip() or "unknown").splitlines()[0]


def top_entries(stats: dict, hosts: bool, top: int) -> tuple[list[tuple[str, dict]], int]:
    table = stats["hosts"] if hosts else stats["domains"]
    ordered = sorted(
        table.items(), key=lambda item: (-(int(item[1]["download"]) + int(item[1]["upload"])), item[0])
    )
    total = len(ordered)
    return (ordered if top <= 0 else ordered[:top]), total


def collector_status(cfg: Config, stats: dict, state: str, now: int) -> tuple[str, str, str]:
    """Состояние сборщика: уровень, фраза и что сделать."""
    start = f"sudo systemctl enable --now {cfg.service}; если службы нет - на ENTRY: kalimera-deploy --resume"
    if state != "active":
        return "WARN", f"сборщик не запущен (служба: {state}); показан последний записанный итог", start
    stale_after = max(3 * cfg.write_seconds, 90)
    if now - int(stats.get("updated_at") or 0) > stale_after:
        return "WARN", "итог давно не обновлялся", f"sudo systemctl restart {cfg.service}"
    sing_box = stats.get("sing_box") or {}
    if not sing_box.get("reachable"):
        error = str(sing_box.get("error") or "sing-box не отвечает")
        return "WARN", f"счёт остановлен: {error}", "ru-proxy status"
    return "OK", "сборщик работает", ""


def summary_rows(stats: dict, now: int) -> list[tuple[str, str, str]]:
    started = int(stats["started_at"])
    sing_box = stats["sing_box"]
    proxy = stats["proxy"]
    unattributed = stats["unattributed"]
    other = stats["other"]
    rows = [
        ("Счёт идёт с", f"{format_time(started)}, {format_period(now - started)}", ""),
        ("Обновлено", f"{format_period(now - int(stats['updated_at']))} назад", ""),
        (
            "Весь трафик sing-box",
            f"получено {format_bytes(sing_box['download'])}, отправлено {format_bytes(sing_box['upload'])}",
            "",
        ),
        (
            "Через прокси по сайтам",
            f"получено {format_bytes(proxy['download'])}, отправлено {format_bytes(proxy['upload'])}, "
            f"соединений: {int(proxy['connections'])}",
            "",
        ),
        (
            "Не распределено",
            f"получено {format_bytes(unattributed['download'])}, отправлено "
            f"{format_bytes(unattributed['upload'])}: соединения, закрывшиеся между опросами",
            "",
        ),
    ]
    if int(other["download"]) or int(other["upload"]):
        rows.append((
            "Мимо RU-прокси",
            f"получено {format_bytes(other['download'])}, отправлено {format_bytes(other['upload'])}: "
            "соединения sing-box с другим выходом",
            "",
        ))
    if int(sing_box.get("restarts") or 0):
        rows.append(("Перезапуски sing-box", str(int(sing_box["restarts"])), ""))
    return rows


def table_rows(stats: dict, hosts: bool, top: int) -> tuple[list[list[str]], int, int]:
    entries, total = top_entries(stats, hosts, top)
    table = stats["hosts"] if hosts else stats["domains"]
    whole = sum(int(entry["download"]) + int(entry["upload"]) for entry in table.values())
    rows = [
        [name, format_bytes(entry["download"]), format_bytes(entry["upload"]),
         share(int(entry["download"]) + int(entry["upload"]), whole)]
        for name, entry in entries
    ]
    return rows, len(entries), total


def more_hint(shown: int, total: int, hosts: bool) -> str:
    parts = []
    if shown < total:
        parts.append(f"показано {shown} из {total}; все: ru-proxy traffic{' --hosts' if hosts else ''} --top 0")
    if not hosts:
        parts.append("полные имена сайтов: ru-proxy traffic --hosts")
    return "; ".join(parts)


def plain_lines(cfg: Config, stats: dict, args: argparse.Namespace, state: str, now: int) -> list[str]:
    _level, phrase, action = collector_status(cfg, stats, state, now)
    lines = ["Трафик через RU-прокси с запуска сборщика (после перезагрузки ENTRY счёт начинается заново)"]
    lines += [f"{label}: {value}" for label, value, _status in summary_rows(stats, now)]
    lines.append(f"Состояние: {phrase}" + (f"; {action}" if action else ""))
    rows, shown, total = table_rows(stats, args.hosts, args.top)
    lines.append("")
    if not rows:
        lines.append("Через RU-прокси ещё ничего не прошло.")
        return lines
    headers = ["Имя" if args.hosts else "Домен", "Получено", "Отправлено", "Доля"]
    widths = [max(len(headers[index]), *(len(row[index]) for row in rows)) for index in range(4)]
    lines.append("  ".join(head.ljust(width) for head, width in zip(headers, widths)).rstrip())
    lines.append("  ".join("-" * width for width in widths))
    for row in rows:
        lines.append("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
    hint = more_hint(shown, total, args.hosts)
    if hint:
        lines += ["", hint[0].upper() + hint[1:] + "."]
    return lines


def screen_lines(
    cfg: Config, stats: dict, args: argparse.Namespace, state: str, now: int, ui: KalimeraUi
) -> list[str]:
    level, phrase, action = collector_status(cfg, stats, state, now)
    out = ui.header("трафик через RU-прокси", "ENTRY")
    out += ui.section("ИТОГ", "с запуска сборщика, после перезагрузки заново")
    out += ui.rows(summary_rows(stats, now), label_width=24)
    rows, shown, total = table_rows(stats, args.hosts, args.top)
    out += ui.section("ПОЛНЫЕ ИМЕНА" if args.hosts else "ДОМЕНЫ", f"{shown} из {total}")
    if rows:
        out += ui.table(["Имя" if args.hosts else "Домен", "Получено", "Отправлено", "Доля"], rows)
    else:
        out += ["  Через RU-прокси ещё ничего не прошло."]
    hint = more_hint(shown, total, args.hosts)
    if hint:
        out += [""] + ui.hint(hint)
    box = [f"→ {action}"] if action else []
    return out + [""] + ui.box(level, f"ru-proxy traffic: {phrase}", box)


def command_show(cfg: Config, args: argparse.Namespace, clock=None) -> int:
    now = int((clock or time.time)())
    state = service_state(cfg.service)
    try:
        stats = read_stats(cfg.stats_path)
    except PermissionError:
        print("Статистика доступна только root: sudo ru-proxy traffic", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Файл статистики не читается: {error}", file=sys.stderr)
        return 1
    if stats is None or not valid_stats(stats, ""):
        if state == "active":
            print("Сборщик статистики запущен, но ещё не записал итог: повторите через минуту.")
        else:
            print(
                f"Сборщик статистики RU-прокси не запущен (служба {cfg.service}: {state}). "
                f"Запустить: sudo systemctl enable --now {cfg.service}; "
                "если службы нет - на ENTRY: kalimera-deploy --resume"
            )
        return 1
    ui = KalimeraUi()
    # Разделы и итоговая рамка - только в терминале. В файл, по конвейеру и
    # другим программам уходит простой текст.
    if ui.fancy:
        ui.out(screen_lines(cfg, stats, args, state, now, ui))
    else:
        print("\n".join(plain_lines(cfg, stats, args, state, now)))
    return 0


def top_value(text: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", text or ""):
        raise argparse.ArgumentTypeError("нужно целое число от 0; 0 - показать все")
    return int(text)


def main(argv: list[str] | None = None, config_path: Path = CONFIG_PATH) -> int:
    # Путь к настройкам задаётся только в коде (тестами), а не командной строкой:
    # из настроек берутся путь к ключу clash_api и каталог, куда пишет root.
    parser = argparse.ArgumentParser(
        prog="ru-proxy traffic",
        description="Трафик через RU-прокси по доменам с запуска сборщика.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("run", help=argparse.SUPPRESS)
    show = commands.add_parser("show", help="итог по доменам", allow_abbrev=False)
    show.add_argument("--hosts", action="store_true", help="полные имена сайтов вместо доменов")
    show.add_argument("--top", type=top_value, default=20, metavar="N", help="сколько строк показать; 0 - все")
    args = parser.parse_args(argv)
    if args.command is None:
        args = parser.parse_args(["show"])
    try:
        cfg = load_config(config_path)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Настройки сборщика статистики не читаются: {error}", file=sys.stderr)
        return 2
    if args.command == "run":
        return command_run(cfg)
    return command_show(cfg, args)


if __name__ == "__main__":
    raise SystemExit(main())
