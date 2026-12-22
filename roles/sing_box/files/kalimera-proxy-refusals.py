#!/usr/bin/env python3
"""Сайты, которым RU-прокси (SOAX) отказывает, идут напрямую с ENTRY.

SOAX по своим правилам отказывает части назначений: по его документации это
финансовые сервисы, государственные зоны и другие категории. Смена адреса выхода
не помогает. Через прокси такой сайт не открывается, а приложение видит
оборванные соединения и может решить, что включён VPN. Эта программа находит
такие сайты и отправляет их тем же путём, что и без proxy-domain: напрямую с
ENTRY. Списки владельца она не меняет: у неё свой автоматический список.

Как находит. Через прокси идёт всё только через одну службу: sing-box на ENTRY
(вход ru-tun, выход ru-socks), и клиенты AmneziaWG, и клиенты VLESS. sing-box
отдаёт сведения о своих соединениях через clash_api на локальном адресе с
ключом, который знает только root:

  * поток журнала: отказ SOAX по правилам виден как ответ SOCKS5 с кодом 2
    («запрещено правилами»), имя сайта - из строки sniff того же соединения;
  * список соединений: соединение через прокси, которое отправило данные и
    не получило ни байта, - SOAX принял соединение, но сайт не отвечает.

Отказ по правилам учитывается сразу (точным именем). «Нет ответа» - только
после двух своих проверок с паузой: программа сама соединяется через SOAX,
сначала по имени, затем по адресу с TLS, и напрямую с ENTRY для сравнения.
Сайт попадает в список, только если через прокси он не отвечает, а напрямую
отвечает; обрыв через прокси отказом не считается. Каждая проверка, по которой
что-то запоминается, заканчивается проверкой самого SOAX (checker.soax.com)
тем же входом, что и проверка сайта. Пока RU-прокси выключен, сторож RU-прокси
видит сбои или SOAX не проходит проверку, программа ничего не запоминает: сбой
SOAX не должен выглядеть отказом по правилам. Больше 10 новых сайтов за 10
минут - предохранитель на час.

Каким входом проверяет. Вход sing-box в постоянную сессию SOAX - это один
домашний или мобильный узел, через который идут все клиенты. Проверки его не
нагружают: отказы SOAX по правилам действуют на весь пакет, одинаково на любом
узле, поэтому вопросы о правилах идут отдельным входом того же пакета без
сессии (тот же пароль, имя только с правилами: страна и тип сети). Каждое
соединение такого входа получает случайный узел пула, узел клиентов он не
трогает. Отдельный вход сначала проверяется на checker.soax.com; если SOAX его
не принимает или имя входа sing-box не разбирается, проверки идут входом
клиентов. Вопрос «молчит ли сайт через узел клиентов» задаётся только входом
клиентов. Все проверки всех процессов идут через общую очередь: не больше двух
соединений через SOAX сразу, входом клиентов - не больше одного и с паузой
между проверками. Пока сторож RU-прокси видит сбои или прокси выключен,
проверки ждут или останавливаются.

Как отправляет. Список превращается в локальный rule-set sing-box (имена из TLS
SNI или заголовка Host): правило ведёт такие соединения в выход
ru-refused-direct, напрямую с ENTRY. sing-box перечитывает rule-set сам за доли
секунды, остальные соединения не трогаются. Соединения к сайту, которые ещё
висят в прокси, программа закрывает: приложение повторяет их, и повтор идёт
напрямую.

Записи проверяются заново раз в сутки; запись убирается после двух удачных
проверок через прокси подряд или через 30 дней без соединений. Владелец
управляет списком командой ru-proxy refused: forget - убрать запись,
keep-proxy - никогда не отправлять сайт напрямую.

Где лежит. Рабочее состояние - в /run (только root); копия списка - в каталоге
runtime-секретов /etc/awg (tmpfs из зашифрованного пакета), её пишет и
запечатывает отдельная служба. Адресов клиентов программа не читает и нигде не
хранит; в журнал не пишутся ни имена сайтов, ни адреса.

Команды: run - служба; restore - rule-set из сохранённого списка (перед запуском
sing-box); persist - копия списка в /etc/awg; probe ИМЯ... [--sites]
[--progress] [--skip-checked] - проверка через SOAX; status, report, list,
entries, check, forget, keep-proxy, unkeep, learn, overlap. Ctrl+C во время
проверки останавливает её сразу и ничего не печатает в стандартный вывод.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import contextlib
import fcntl
import hashlib
import inspect
import ipaddress
import json
import os
import queue
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import weakref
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

CONFIG_PATH = Path("/etc/kalimera-proxy-refusals/config.json")
FORMAT_VERSION = 1
RULE_SET_VERSION = 3
STATE_NAME = "state.json"
STATUS_NAME = "status.json"
CHECKS_NAME = "checks.json"
PERSIST_NAME = "persist.json"
LOCK_NAME = "state.lock"
# Сохранённый список больше этого не читается: испорченный файл не должен
# занимать память службы, которую запускает sing-box перед стартом.
MAX_LIST_BYTES = 1024 * 1024
# Наибольшее число записей списка, при котором его файл заведомо меньше
# MAX_LIST_BYTES (запись - около 420 байт).
MAX_ENTRIES_LIMIT = 2000
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
API_TIMEOUT_SECONDS = 4.0
# Поток журнала без строк дольше этого переоткрывается.
STREAM_IDLE_SECONDS = 300
# Имена соединений из строк sniff помнятся столько секунд, не больше LOG_IDS.
LOG_ID_TTL = 60
LOG_IDS = 20000
# Соединение через прокси без ответа: отправлено не больше STALL_UPLOAD байт,
# принято 0, открыто не меньше STALL_SECONDS.
STALL_SECONDS = 3
STALL_UPLOAD = 64 * 1024
TLS_PORTS = frozenset({443, 8443})
WEB_PORTS = frozenset({80, 443})
# Сколько сигналов «нет ответа» за сколько секунд нужно для своей проверки.
SILENT_SIGNALS = 2
SILENT_WINDOW = 120
# Соединение к сайту через прокси с принятыми байтами: сигналы «нет ответа»
# для него не учитываются столько секунд.
HEALTHY_VETO = 600
# Один сайт проверяется не чаще раза в столько секунд.
PROBE_COOLDOWN = 600
# Удачная проверка SOAX через checker.soax.com годится столько секунд.
CONTROL_FRESH = 600
# Проверки сторожа RU-прокси: файл не старше этого. Срок задаёт роль по периоду
# сторожа (watch_fresh_seconds); здесь - наименьший срок и срок для настроек без
# него. Раньше срок был только этим числом: с периодом сторожа от 45 секунд его
# файл почти всегда был «старым», и служба переставала запоминать отказы.
WATCH_FRESH_SECONDS = 60
WATCH_SILENT = "сторож RU-прокси давно не проверял прокси"
BREAKER_WINDOW = 600
BREAKER_SECONDS = 3600
# Повторные проверки записей и проверки списка proxy-domain: не больше в час.
RECHECKS_PER_HOUR = 20
LIST_CHECKS_PER_HOUR = 20
# Сколько проверок имён списка ставится в очередь за один проход и сколько их
# может ждать одновременно. Очередь у службы общая: отказ SOAX клиенту ждёт
# своей проверки позади уже поставленных. Весь часовой запас за один проход -
# это шесть десятков проверок впереди: отказ ждал больше минуты, а со входом
# клиентов - дольше, чем его помнят (SILENT_WINDOW), и терялся.
LIST_CHECKS_PER_TICK = 2
LIST_RECHECK_SECONDS = 7 * 86400
OK_RETRY_SECONDS = 3600
OK_STREAK_TO_REMOVE = 2
SEAL_INTERVAL = 6 * 3600
STATUS_EVERY = 15
HOUSEKEEPING_EVERY = 60
PROBE_TIMEOUT = 6.0
SOCKS_TIMEOUT = 8.0
# Имена команды overlap разрешаются параллельно: это локальный резолвер, не SOAX.
OVERLAP_WORKERS = 8
# Общая очередь проверок через SOAX всех процессов (CLI и служба): столько
# соединений сразу. Вход клиентов (сессия sing-box) берёт только первое место,
# поэтому на узле клиентов не больше одной проверки. Пауза между проверками на
# одном месте, секунд: входом клиентов и отдельным входом без сессии.
PROBE_SLOTS = 2
PROBE_SPACING_LIVE = 1.0
PROBE_SPACING_RULES = 0.25
# Проверки одновременно в одной команде: отдельным входом и входом клиентов.
RULES_WORKERS = 2
LIVE_WORKERS = 1
# Служба ждёт места в очереди не дольше этого и тогда ничего не запоминает.
SLOT_WAIT_DAEMON = 60
# Сторож RU-прокси видит сбои: команда ждёт столько секунд, затем останавливается.
WATCH_PAUSE = 30
# Столько проверок подряд без ответа шлюза - пауза и одна проверка за раз;
# вторая такая серия останавливает команду.
NO_ANSWER_STREAK = 3
STREAK_PAUSE = 20
# Адреса без ответа проверяются ещё раз по одному после паузы, если их не больше RETRY_MAX.
RETRY_PAUSE = 15
RETRY_MAX = 40
# Сколько секунд помнится проверка отдельного входа: принят, не принят, шлюз молчал.
RULES_LOGIN_TTL = 600
RULES_BAD_TTL = 3600
RULES_SHAKY_TTL = 300
PROBE_LOGIN_NAME = "probe-login.json"
DAY = 86400
# «Нет ответа через прокси» запоминается только после второй проверки через
# столько секунд и с ожиданием ответа подольше: один медленный узел SOAX или
# короткий сбой не должен отправлять сайт напрямую на сутки.
CONFIRM_DELAY = 5
CONFIRM_TIMEOUT = 12.0
# Поток журнала sing-box недоступен дольше этого - предупреждение в состоянии.
STREAM_GRACE_SECONDS = 120
CLI_LEARN_NAME = "cli-learn.json"
SEAL_LOCK_NAME = "seal.lock"
# Путь rule-set по умолчанию: restore пишет пустой rule-set сюда, если настройки
# службы испорчены, - sing-box без файла rule-set не запускается.
DEFAULT_RULE_SET = Path("/run/kalimera-proxy-refusals/rule-set.json")
# Объёмные службы для предупреждения proxy-trackers check: адрес, общий с ними,
# у клиентов AmneziaWG уведёт в платный прокси и их трафик.
HEAVY_REFERENCES = ("yastatic.net", "strm.yandex.ru", "vkvideo.ru", "userapi.com", "okcdn.ru", "mycdn.me",
                    "rutube.ru")
VERDICTS = ("refused", "ok", "down", "no-address", "unknown")
REASONS = ("policy", "silent")
# Причина вердикта unknown в выводе probe: шлюз не ответил, проверка остановлена,
# SOAX не принял вход, ошибка проверки. skipped (только с --skip-checked):
# проверен недавно или уже в автоматическом списке. Служба их не хранит.
UNKNOWN_CAUSES = ("no-answer", "stopped", "login", "error")
SKIP_REASONS = ("recent", "listed")
SOURCES = ("clients", "list-check", "proxy-trackers", "proxy-domain")
SOURCE_WORDS = {
    "clients": "соединения клиентов",
    "list-check": "проверка списка",
    "proxy-trackers": "proxy-trackers",
    "proxy-domain": "proxy-domain",
}
REASON_WORDS = {"policy": "SOAX запрещает правилами", "silent": "нет ответа через прокси"}
SOCKS_REPLIES = {
    1: "общий отказ", 2: "запрещено правилами", 3: "сеть недоступна", 4: "узел недоступен",
    5: "в соединении отказано", 6: "истекло время", 7: "команда не поддерживается",
    8: "тип адреса не поддерживается",
}

# >>> общие функции имён: копия из kalimera-proxy-stats.py, совпадение проверяет
# tests/test_proxy_refusals.py.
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
# <<< общие функции имён


class ProgramError(Exception):
    """Ошибка, текст которой показывается владельцу; ключей и паролей в нём нет."""


def site_name(value: object) -> str:
    """Имя сайта, которое может быть записью списка: DNS-имя с точкой, не адрес."""
    host = clean_host(value)
    if not host or is_address(host) or "." not in host or len(host) > 253 or "_" in host:
        return ""
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
           for label in host.split(".")):
        return ""
    return host


def under(host: str, name: str) -> bool:
    """host - это name или его поддомен."""
    return host == name or host.endswith("." + name)


class Config:
    def __init__(self, document: dict) -> None:
        self.api = str(document["api"])
        host, _, port = self.api.rpartition(":")
        host = host.strip("[]")
        if host not in LOOPBACK_HOSTS or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError(f"адрес clash_api должен быть локальным: {self.api}")
        self.secret_path = Path(document["secret_path"])
        self.singbox_config = Path(document["singbox_config"])
        self.outbound = str(document.get("outbound") or "ru-socks")
        self.direct_outbound = str(document.get("direct_outbound") or "ru-refused-direct")
        self.state_dir = Path(document["state_dir"])
        self.rule_set = Path(document["rule_set"])
        if self.rule_set.parent != self.state_dir:
            raise ValueError("rule-set должен лежать в каталоге состояния")
        self.list_path = Path(document["list_path"])
        self.policy_dir = Path(document["policy_dir"])
        self.disabled_flag = Path(document["disabled_flag"])
        self.manual_off_flag = Path(document["manual_off_flag"])
        self.watch_dir = Path(document["watch_dir"])
        self.watch_fresh = max(
            WATCH_FRESH_SECONDS, int(document.get("watch_fresh_seconds", WATCH_FRESH_SECONDS))
        )
        self.watch_timer = str(document.get("watch_timer") or "awg-ru-proxy-watch.timer")
        self.sing_box_binary = Path(document.get("sing_box_binary") or "/usr/bin/sing-box")
        self.never_learn = tuple(sorted({clean_host(item) for item in document.get("never_learn") or []} - {""}))
        self.recheck_seconds = max(3600, int(document.get("recheck_hours", 24)) * 3600)
        self.idle_seconds = max(DAY, int(document.get("idle_days", 30)) * DAY)
        # Не больше MAX_ENTRIES_LIMIT: запись занимает около 420 байт, а список
        # читается, только пока он не больше MAX_LIST_BYTES. Со значением выше
        # файл перерастал предел, читался как пустой, и следующее изменение
        # записывало поверх него список из одной записи.
        self.max_entries = max(1, min(MAX_ENTRIES_LIMIT, int(document.get("max_entries", 500))))
        self.learn_limit = max(1, int(document.get("learn_limit", 10)))
        self.control_host = clean_host(document.get("control_host") or "checker.soax.com")
        if not self.control_host:
            raise ValueError("control_host - не имя и не адрес")
        self.control_port = int(document.get("control_port", 443))
        self.service = str(document.get("service") or "kalimera-proxy-refusals.service")
        self.seal = bool(document.get("seal", False))
        self.seal_pending = Path(document.get("seal_pending") or "/run/kalimera-lists.seal-pending")
        self.secretctl = Path(document.get("secretctl") or "/usr/local/sbin/kalimera-secretctl")
        # Отдельный вход для проверок (без сессии SOAX): правила для входа в
        # постоянную сессию, где их в имени нет. Испорченное значение - вход
        # клиентов, а не остановка службы.
        rules = document.get("probe_rules")
        rules = rules.strip() if isinstance(rules, str) else ""
        self.probe_rules = rules if len(rules) <= 128 and RULES_PATTERN.fullmatch(rules) else ""
        self.probe_login = "session" if document.get("probe_login") == "session" else "auto"
        servers = document.get("soax_servers")
        names = {clean_host(item) for item in servers} if isinstance(servers, list) else {"proxy.soax.com"}
        self.soax_servers = tuple(sorted(names - {""}))

    def path(self, name: str) -> Path:
        return self.state_dir / name


def load_config(path: Path = CONFIG_PATH) -> Config:
    return Config(json.loads(path.read_text(encoding="utf-8")))


def log(message: str) -> None:
    # Журнал systemd на серверах KalimeraWG только в памяти, но и в нём нет имён
    # сайтов и адресов: только смена состояния и счёт.
    print(message, file=sys.stderr, flush=True)


# --- Записи списка ---


def plural(count: int, one: str, few: str, many: str) -> str:
    count = abs(int(count))
    if count % 10 == 1 and count % 100 != 11:
        return one
    if 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
        return few
    return many


def whole(value: object, default: int | None = 0) -> int | None:
    if isinstance(value, bool):
        return default
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def clean_evidence(value: object) -> dict:
    result: dict = {}
    if not isinstance(value, dict):
        return result
    for key in ("name_rep", "ip_rep"):
        code = value.get(key)
        if isinstance(code, int) and not isinstance(code, bool) and 0 <= code <= 255:
            result[key] = code
    for key in ("name_tls", "proxy_tls", "direct_tls"):
        word = value.get(key)
        if word in ("ok", "silent", "closed", "skipped"):
            result[key] = word
    return result


def clean_entry(raw: object) -> dict | None:
    """Запись списка в проверенном виде или None: имя, правило, порт, причина."""
    if not isinstance(raw, dict):
        return None
    name = site_name(raw.get("name"))
    match = raw.get("match")
    if not name or match not in ("suffix", "exact"):
        return None
    if match == "suffix" and name in SECOND_LEVEL_SUFFIXES:
        # Правило не поднимается выше домена, который регистрирует владелец сайта.
        return None
    port = raw.get("port")
    if port is not None:
        port = whole(port, None)
        if port is None or not 1 <= port <= 65535:
            return None
        if port in WEB_PORTS:
            port = None
    reason = raw.get("reason") if raw.get("reason") in REASONS else "policy"
    source = raw.get("source") if raw.get("source") in SOURCES else "clients"
    learned = whole(raw.get("learned_at")) or 0
    return {
        "name": name,
        "match": match,
        "port": port,
        "reason": reason,
        "source": source,
        "learned_at": learned,
        "confirmed_at": whole(raw.get("confirmed_at")) or learned,
        "next_check_at": whole(raw.get("next_check_at")) or 0,
        "ok_streak": min(10, whole(raw.get("ok_streak")) or 0),
        "last_hit_at": whole(raw.get("last_hit_at")) or 0,
        "evidence": clean_evidence(raw.get("evidence")),
    }


def entry_key(entry: dict) -> tuple:
    return (entry["name"], entry["match"], entry["port"] or 0)


def entry_matches(entry: dict, host: str, port: int | None = None, keep: list[str] | tuple = ()) -> bool:
    """host попадает под запись. keep - имена keep-proxy: они и их поддомены
    исключены из записи домена целиком (так же исключает rule-set)."""
    name = entry["name"]
    found = under(host, name) if entry["match"] == "suffix" else host == name
    if found and any(under(host, kept) for kept in keep):
        return False
    return found and (entry["port"] is None or entry["port"] == port)


def document_covers(document: dict, host: str, port: int | None = None) -> dict | None:
    """Запись списка, по которой host идёт напрямую, или None."""
    for entry in document["entries"]:
        if entry_matches(entry, host, port, document["keep_proxy"]):
            return entry
    return None


def kept_under(entry: dict, keep: list[str] | tuple) -> list[str]:
    """Имена keep-proxy внутри записи домена целиком: исключения из неё."""
    if entry["match"] != "suffix":
        return []
    return sorted(kept for kept in keep if kept != entry["name"] and under(kept, entry["name"]))


def entry_rule(entry: dict) -> str:
    text = f"{entry['name']} и поддомены" if entry["match"] == "suffix" else entry["name"]
    return f"{text}, порт {entry['port']}" if entry["port"] else text


def empty_document() -> dict:
    return {"version": FORMAT_VERSION, "entries": [], "keep_proxy": []}


def clean_document(raw: object, limit: int = 100000) -> dict | None:
    """Список в проверенном виде; None - документ не похож на список."""
    if not isinstance(raw, dict) or raw.get("version") != FORMAT_VERSION:
        return None
    entries: dict[tuple, dict] = {}
    for item in raw.get("entries") or []:
        entry = clean_entry(item)
        if entry and len(entries) < limit:
            entries.setdefault(entry_key(entry), entry)
    keep = sorted({site_name(item) for item in raw.get("keep_proxy") or []} - {""})
    # Запись на имени keep-proxy или под ним не нужна. Запись домена выше имени
    # keep-proxy остаётся: rule-set исключает из неё это имя и его поддомены.
    kept = [entry for entry in entries.values() if not any(under(entry["name"], name) for name in keep)]
    kept.sort(key=entry_key)
    return {"version": FORMAT_VERSION, "entries": kept, "keep_proxy": keep}


def canonical(document: dict) -> str:
    return json.dumps(document, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def durable_view(document: dict) -> dict:
    """То, что хранится в /etc/awg: время последнего соединения - с точностью до суток.

    Копия меняется и запечатывается не на каждом соединении клиента.
    """
    entries = []
    for entry in document["entries"]:
        copy = dict(entry)
        copy["last_hit_at"] = (int(entry["last_hit_at"]) // DAY) * DAY
        entries.append(copy)
    return {"version": FORMAT_VERSION, "entries": entries, "keep_proxy": list(document["keep_proxy"])}


# --- Файлы ---


def atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    """Файл только для root; читатель видит прежнее содержимое или новое целиком."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise


def read_json(path: Path, limit: int = MAX_LIST_BYTES) -> object:
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("файл слишком большой")
    return json.loads(data.decode("utf-8"))


def ensure_state_dir(cfg: Config) -> None:
    cfg.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(cfg.state_dir, 0o700)


@contextlib.contextmanager
def state_lock(cfg: Config):
    ensure_state_dir(cfg)
    descriptor = os.open(cfg.path(LOCK_NAME), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def read_list_file(path: Path) -> dict | None:
    try:
        return clean_document(read_json(path))
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def load_state(cfg: Config) -> dict:
    """Рабочий список: из /run, иначе сохранённая копия, иначе пустой."""
    for path in (cfg.path(STATE_NAME), cfg.list_path):
        document = read_list_file(path)
        if document is not None:
            return document
    return empty_document()


def save_state(cfg: Config, document: dict) -> bool:
    """Записать рабочий список, если он изменился. Запись запускает службу копии."""
    text = json.dumps(document, ensure_ascii=False, sort_keys=True, indent=1) + "\n"
    path = cfg.path(STATE_NAME)
    try:
        if path.read_text(encoding="utf-8") == text:
            return False
    except (OSError, UnicodeDecodeError):
        pass
    atomic_write(path, text)
    return True


def read_aux(cfg: Config, name: str) -> dict:
    try:
        document = read_json(cfg.path(name), MAX_RESPONSE_BYTES)
    except (OSError, ValueError, UnicodeDecodeError):
        return {}
    return document if isinstance(document, dict) else {}


def write_aux(cfg: Config, name: str, document: dict) -> None:
    atomic_write(cfg.path(name), json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n")


def read_checks(cfg: Config) -> dict[str, int]:
    """Когда сайт из proxy-domain проверен (служба или команда): {имя: время}."""
    checks = {}
    for name, stamp in read_aux(cfg, CHECKS_NAME).items():
        value = whole(stamp, None)
        if site_name(name) == name and value is not None:
            checks[name] = value
    return checks


def merge_checks(cfg: Config, updates: dict[str, int]) -> dict[str, int]:
    """Дописать проверенные сайты под замком: служба и команды не затирают друг друга.

    Записи старше четырёх сроков повторной проверки убираются: файл не растёт.
    """
    with state_lock(cfg):
        checks = read_checks(cfg)
        for name, stamp in updates.items():
            if site_name(name) == name:
                checks[name] = max(int(stamp), checks.get(name, 0))
        newest = max(checks.values(), default=0)
        checks = {name: stamp for name, stamp in checks.items() if stamp >= newest - 4 * LIST_RECHECK_SECONDS}
        write_aux(cfg, CHECKS_NAME, checks)
    return checks


# --- rule-set для sing-box ---


def rule_set_document(entries: list[dict], keep: list[str] | tuple = ()) -> dict:
    """Локальный rule-set sing-box: domain_suffix для доменов, domain для имён, порт отдельно.

    Домен, внутри которого есть имена keep-proxy, - отдельное логическое
    правило «домен и не эти имена» (проверено на sing-box 1.14.7: rule-set match).
    """
    groups: dict[int | None, dict[str, set[str]]] = {}
    excluded: list[dict] = []
    for entry in entries:
        exceptions = kept_under(entry, keep)
        if exceptions:
            excluded.append({"entry": entry, "exceptions": exceptions})
            continue
        field = "domain_suffix" if entry["match"] == "suffix" else "domain"
        groups.setdefault(entry["port"], {}).setdefault(field, set()).add(entry["name"])
    rules = []
    for port in sorted(groups, key=lambda value: (value is not None, value or 0)):
        for field in ("domain_suffix", "domain"):
            names = groups[port].get(field)
            if not names:
                continue
            rule: dict = {field: sorted(names)}
            if port is not None:
                rule["port"] = [port]
            rules.append(rule)
    for item in sorted(excluded, key=lambda value: entry_key(value["entry"])):
        entry = item["entry"]
        match: dict = {"domain_suffix": [entry["name"]]}
        if entry["port"] is not None:
            match["port"] = [entry["port"]]
        rules.append({"type": "logical", "mode": "and",
                      "rules": [match, {"domain_suffix": item["exceptions"], "invert": True}]})
    return {"version": RULE_SET_VERSION, "rules": rules}


def rule_set_text(entries: list[dict], keep: list[str] | tuple = ()) -> str:
    return json.dumps(rule_set_document(entries, keep), ensure_ascii=True, sort_keys=True) + "\n"


def validate_rule_set(cfg: Config, path: Path) -> bool:
    """Проверка настоящим sing-box: rule-set compile разбирает файл, как sing-box при запуске."""
    if not os.access(cfg.sing_box_binary, os.X_OK):
        # Без sing-box проверить нечем; файл строит только эта программа из
        # проверенных имён.
        return True
    try:
        result = subprocess.run(
            [str(cfg.sing_box_binary), "rule-set", "compile", "--output", os.devnull, str(path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def write_rule_set(cfg: Config, entries: list[dict], validate=None, keep: list[str] | tuple = ()) -> bool:
    """rule-set заменяется целиком и только проверенным; False - прежний файл оставлен."""
    validate = validate or validate_rule_set
    text = rule_set_text(entries, keep)
    try:
        if cfg.rule_set.read_text(encoding="utf-8") == text:
            return True
    except (OSError, UnicodeDecodeError):
        pass
    temporary = cfg.state_dir / f".rule-set.{os.getpid()}.{threading.get_ident()}.json"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if not validate(cfg, temporary):
            temporary.unlink()
            return False
        os.replace(temporary, cfg.rule_set)
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise
    return True


def mutate(cfg: Config, change, validate=None):
    """Изменить список под замком: rule-set и рабочий список меняются вместе.

    change(document) меняет документ и возвращает результат для вызывающего.
    Если sing-box не принял бы новый rule-set, ничего не меняется.
    """
    with state_lock(cfg):
        document = load_state(cfg)
        before = canonical(document)
        result = change(document)
        cleaned = clean_document(document)
        if cleaned is None:
            raise ProgramError("список испорчен изменением")
        # rule-set пишется и при неизменном списке, если он отстал от списка
        # (restore не смог его записать): write_rule_set сам не трогает
        # совпадающий файл.
        if not write_rule_set(cfg, cleaned["entries"], validate, cleaned["keep_proxy"]):
            raise ProgramError("sing-box не принял бы новый rule-set; список не изменён")
        if canonical(cleaned) != before:
            save_state(cfg, cleaned)
        return result


def sync_rule_set(cfg: Config, validate=None) -> bool:
    """Догнать rule-set до рабочего списка (после неудачного restore); True - совпадает."""
    with state_lock(cfg):
        document = load_state(cfg)
        return write_rule_set(cfg, document["entries"], validate, document["keep_proxy"])


def command_restore(cfg: Config, validate=None) -> int:
    """rule-set из сохранённого списка. Никогда не мешает запуску sing-box.

    Любая ошибка (нет файла, испорчен, слишком большой, sing-box не принял
    rule-set) даёт пустой rule-set: sing-box без файла rule-set не запускается.
    Рабочий список restore не пишет: пустой список, прочитанный до открытия
    хранилища или после неудачной проверки rule-set, не должен заслонить
    сохранённую копию в /etc/awg. rule-set догоняет список служба (sync_rule_set).
    """
    try:
        ensure_state_dir(cfg)
        with state_lock(cfg):
            document = load_state(cfg)
            if not write_rule_set(cfg, document["entries"], validate, document["keep_proxy"]):
                log("Отказы RU-прокси: sing-box не принял rule-set из списка; пустой rule-set, список сохранён.")
                write_rule_set(cfg, [], lambda *_args: True)
    except Exception as error:  # noqa: BLE001 - запуск sing-box важнее
        log(f"Отказы RU-прокси: rule-set не восстановлен ({error.__class__.__name__}); пустой rule-set.")
        with contextlib.suppress(Exception):
            ensure_state_dir(cfg)
            atomic_write(cfg.rule_set, rule_set_text([]))
    return 0


def restore_without_config(config_path: Path) -> int:
    """restore при испорченных настройках службы: пустой rule-set по пути из
    настроек (если он читается) или по пути по умолчанию. Без файла настроек
    обход выключен, и sing-box rule-set не ждёт."""
    if not config_path.exists():
        return 0
    path = DEFAULT_RULE_SET
    with contextlib.suppress(Exception):
        document = json.loads(config_path.read_text(encoding="utf-8"))
        candidate = Path(str(document["rule_set"]))
        if candidate.is_absolute() and candidate.name.endswith(".json"):
            path = candidate
    try:
        if not path.exists():
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            atomic_write(path, rule_set_text([]))
        log("Отказы RU-прокси: настройки службы не читаются; rule-set оставлен или пустой.")
    except Exception as error:  # noqa: BLE001 - запуск sing-box важнее
        log(f"Отказы RU-прокси: пустой rule-set не записан ({error.__class__.__name__}).")
    return 0


def seal_marker_present(cfg: Config) -> bool:
    return cfg.seal and cfg.seal_pending.exists()


def command_persist(cfg: Config, now: int | None = None, runner=None) -> int:
    """Копия списка в /etc/awg и запечатывание пакета не чаще раза в 6 часов."""
    now = int(now if now is not None else time.time())
    runner = runner or subprocess.run
    if not cfg.list_path.parent.is_dir():
        return 0
    # Замок списка держится только на чтение и запись файлов. Запечатывание
    # (секунды, а без связи с соседом - дольше) идёт без него: restore перед
    # запуском sing-box берёт тот же замок и не должен ждать kalimera-secretctl.
    with state_lock(cfg):
        document = read_list_file(cfg.path(STATE_NAME))
        if document is None:
            # Рабочего списка нет: сохранённую копию пустым не заменять.
            return 0
        wanted = durable_view(document)
        current = read_list_file(cfg.list_path)
        changed = current is None or canonical(durable_view(current)) != canonical(wanted)
        if changed:
            atomic_write(cfg.list_path, json.dumps(wanted, ensure_ascii=False, sort_keys=True, indent=1) + "\n")
        record = read_aux(cfg, PERSIST_NAME)
        if not cfg.seal:
            write_aux(cfg, PERSIST_NAME, {"pending_since": 0, "last_attempt": 0, "sealed_at": now})
            return 0
        pending_since = int(record.get("pending_since") or 0)
        if changed:
            cfg.seal_pending.touch()
            pending_since = pending_since or now
        if pending_since and not cfg.seal_pending.exists():
            # Пакет обновила другая команда (например, proxy-domain add).
            pending_since = 0
        last_attempt = int(record.get("last_attempt") or 0)
        sealed_at = int(record.get("sealed_at") or 0)
        attempt = bool(pending_since) and now - last_attempt >= SEAL_INTERVAL
        if attempt:
            last_attempt = now
        write_aux(cfg, PERSIST_NAME, {"pending_since": pending_since, "last_attempt": last_attempt,
                                      "sealed_at": sealed_at})
    if not attempt:
        return 0
    descriptor = os.open(cfg.path(SEAL_LOCK_NAME), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 0  # пакет уже запечатывает другой запуск
        try:
            result = runner([str(cfg.secretctl), "seal"], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=300, check=False)
            sealed = result.returncode == 0
        except (OSError, subprocess.SubprocessError):
            sealed = False
    finally:
        os.close(descriptor)
    if sealed:
        with contextlib.suppress(OSError):
            cfg.seal_pending.unlink()
        log("Отказы RU-прокси: список сохранён в зашифрованном пакете.")
    else:
        log("Отказы RU-прокси: список не сохранён в зашифрованном пакете; повтор через 6 ч.")
    with state_lock(cfg):
        record = read_aux(cfg, PERSIST_NAME)
        if sealed:
            # Список, изменённый во время запечатывания, снова поставит отметку:
            # служба копии запустится заново по изменению state.json.
            record.update(pending_since=0, sealed_at=now)
        write_aux(cfg, PERSIST_NAME, {"pending_since": int(record.get("pending_since") or 0),
                                      "last_attempt": int(record.get("last_attempt") or last_attempt),
                                      "sealed_at": int(record.get("sealed_at") or 0)})
    return 0


# --- Проверка через SOAX ---


def read_login(cfg: Config) -> dict | None:
    """Вход sing-box в SOAX из его действующих настроек (файл только для root).

    Пароль возвращается только вызывающему: в состояние, журнал и вывод он не
    попадает.
    """
    try:
        document = json.loads(cfg.singbox_config.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    outbounds = document.get("outbounds") if isinstance(document, dict) else None
    for outbound in outbounds if isinstance(outbounds, list) else []:
        if isinstance(outbound, dict) and outbound.get("tag") == cfg.outbound:
            try:
                port = int(outbound.get("server_port"))
            except (TypeError, ValueError):
                return None
            server = str(outbound.get("server") or "")
            if not server or not 1 <= port <= 65535:
                return None
            return {
                "server": server,
                "port": port,
                "username": str(outbound.get("username") or ""),
                "password": str(outbound.get("password") or ""),
            }
    return None


class SocksFailure(Exception):
    """Отказ шлюза до ответа на CONNECT: о сайте ничего не известно.

    kind: no-answer - шлюз не ответил или оборвал соединение (так выглядит и
    перегруженный узел); login - не принят вход; error - ошибка самой проверки.
    """

    def __init__(self, why: str, kind: str = "no-answer") -> None:
        super().__init__(why)
        self.why = why
        self.kind = kind


def _read_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise SocksFailure("шлюз SOAX закрыл соединение")
        data += chunk
    return data


def socks_open(login: dict, target: str, port: int, timeout: float | None = None,
               gate: ProbeGate | None = None) -> tuple[int, socket.socket | None]:
    """CONNECT через SOCKS5, как sing-box: (код ответа, сокет при коде 0).

    target - имя (ATYP 3) или IPv4-адрес (ATYP 1). SocksFailure - шлюз
    недоступен, не принял вход или ответил не по протоколу. gate - очередь
    проверок: она закрывает свои сокеты, когда проверку прерывают.
    """
    timeout = SOCKS_TIMEOUT if timeout is None else timeout
    username = login.get("username", "").encode("utf-8")
    password = login.get("password", "").encode("utf-8")
    no_auth = not username and not password
    if not no_auth and not (0 < len(username) < 256 and 0 < len(password) < 256):
        raise SocksFailure("в настройках sing-box нет имени или пароля SOAX", "login")
    if gate is not None and gate.stop.is_set():
        raise SocksFailure("проверка остановлена", "stopped")
    try:
        sock = socket.create_connection((login["server"], int(login["port"])), timeout=timeout)
    except OSError as error:
        raise SocksFailure(f"шлюз SOAX недоступен: {type(error).__name__}") from None
    if gate is not None:
        gate.track(sock)
    keep = False
    try:
        sock.settimeout(timeout)
        try:
            if no_auth:
                sock.sendall(b"\x05\x01\x00")
                if _read_exact(sock, 2) != b"\x05\x00":
                    raise SocksFailure("прокси не пускает без имени и пароля", "login")
            else:
                sock.sendall(b"\x05\x01\x02")
                if _read_exact(sock, 2) != b"\x05\x02":
                    raise SocksFailure("шлюз SOAX не принял вход по имени и паролю", "login")
                sock.sendall(b"\x01" + bytes([len(username)]) + username + bytes([len(password)]) + password)
                if _read_exact(sock, 2)[1] != 0:
                    raise SocksFailure("SOAX не принял имя или пароль", "login")
            if is_address(target):
                address = ipaddress.ip_address(target)
                if address.version != 4:
                    raise SocksFailure("адрес не IPv4", "error")
                request = b"\x05\x01\x00\x01" + address.packed
            else:
                name = target.encode("idna")
                request = b"\x05\x01\x00\x03" + bytes([len(name)]) + name
            sock.sendall(request + int(port).to_bytes(2, "big"))
            head = _read_exact(sock, 4)
            if head[0] != 5:
                raise SocksFailure("непонятный ответ шлюза SOAX", "error")
            code = head[1]
            if code != 0:
                return code, None
            kind = head[3]
            size = 4 if kind == 1 else 16 if kind == 4 else _read_exact(sock, 1)[0] if kind == 3 else -1
            if size < 0:
                raise SocksFailure("непонятный ответ шлюза SOAX", "error")
            _read_exact(sock, size + 2)
        except (TimeoutError, socket.timeout):
            raise SocksFailure("шлюз SOAX не ответил вовремя") from None
        except UnicodeError:
            raise SocksFailure("имя не кодируется в IDNA", "error") from None
        except OSError as error:
            if gate is not None and gate.stop.is_set():
                raise SocksFailure("проверка остановлена", "stopped") from None
            raise SocksFailure(f"шлюз SOAX оборвал соединение: {type(error).__name__}") from None
        keep = True
        return 0, sock
    finally:
        if not keep:
            sock.close()


def tls_hello(sock: socket.socket, server_name: str, timeout: float = PROBE_TIMEOUT) -> str:
    """TLS ClientHello с SNI: ok - сервер ответил, silent - тишина, closed - оборвал."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    sock.settimeout(timeout)
    try:
        tls = context.wrap_socket(sock, server_hostname=server_name if not is_address(server_name) else None,
                                  do_handshake_on_connect=False)
        try:
            tls.do_handshake()
        finally:
            with contextlib.suppress(OSError):
                tls.close()
        return "ok"
    except (TimeoutError, socket.timeout):
        return "silent"
    except ssl.SSLError as error:
        # Предупреждение TLS (alert) - тоже ответ сервера: сайт доступен.
        text = f"{getattr(error, 'reason', '')} {error}".upper()
        return "ok" if "ALERT" in text else "closed"
    except OSError:
        return "closed"
    finally:
        with contextlib.suppress(OSError):
            sock.close()


def system_resolve(host: str, timeout: float = 5.0) -> list[str]:
    """IPv4-адреса имени через системный резолвер ENTRY (Unbound), не дольше timeout."""
    if is_address(host):
        return [host] if ipaddress.ip_address(host).version == 4 else []
    result: list[str] = []

    def work() -> None:
        try:
            for item in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM):
                address = item[4][0]
                if address not in result:
                    result.append(address)
        except (OSError, UnicodeError):
            pass

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(timeout)
    return list(result)


def direct_tls(address: str, port: int, server_name: str, timeout: float = PROBE_TIMEOUT) -> str:
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
    except (TimeoutError, socket.timeout):
        return "silent"
    except OSError:
        return "closed"
    return tls_hello(sock, server_name, timeout)


def rep_text(code: int | None) -> str:
    return f"код {code} «{SOCKS_REPLIES.get(code, 'неизвестный ответ')}»"


def probe_host(login: dict | None, host: str, port: int = 443, resolver=None, direct=None,
               timeout: float = PROBE_TIMEOUT, gate: ProbeGate | None = None, kind: str = "live") -> dict:
    """Проверка сайта через вход в SOAX и напрямую с ENTRY.

    1. По имени: SOCKS5 CONNECT с именем. Код 2 - SOAX запрещает правилами,
       дальше не проверяется (по документации SOAX это решение постоянное).
    2. По адресу, как sing-box: CONNECT с адресом из резолвера ENTRY, затем TLS.
    3. Напрямую с ENTRY к тому же адресу - для сравнения.

    gate - общая очередь проверок: шаги через SOAX идут на одном её месте
    (kind: live - вход клиентов, rules - отдельный вход), прямая проверка - вне
    очереди. У вердикта unknown в reason - причина (UNKNOWN_CAUSES).
    """
    resolver = resolver or system_resolve
    direct = direct or direct_tls
    result = {"host": host, "port": port, "verdict": "unknown", "reason": "", "name_rep": None, "ip_rep": None,
              "name_tls": "skipped", "proxy_tls": "skipped", "direct_tls": "skipped", "why": ""}

    def finish(verdict: str, why: str, reason: str = "") -> dict:
        result.update(verdict=verdict, why=why, reason=reason)
        return result

    if login is None:
        return finish("unknown", "нет настроек входа sing-box в SOAX", "login")
    refused = "SOAX отказывает по своим правилам (SOCKS5 код 2 «запрещено правилами»)"
    try:
        with gate.slot(kind) if gate is not None else contextlib.nullcontext():
            sock = None
            if not is_address(host):
                code, sock = socks_open(login, host, port, gate=gate)
                result["name_rep"] = code
                if code == 2:
                    return finish("refused", refused, "policy")
            # Адрес ищется после ответа по имени: отказ по правилам виден за доли
            # секунды, без ожидания резолвера.
            addresses = resolver(host)
            if sock is not None:
                if addresses:
                    sock.close()
                else:
                    result["name_tls"] = tls_hello(sock, host, timeout)
            if not addresses:
                if result["name_tls"] == "ok":
                    return finish("ok", "через прокси сайт отвечает (имя не разрешается с ENTRY)")
                return finish("no-address", "имя не разрешается с ENTRY")
            address = addresses[0]
            code, sock = socks_open(login, address, port, gate=gate)
            result["ip_rep"] = code
            if code == 2:
                return finish("refused", refused, "policy")
            if sock is not None:
                result["proxy_tls"] = tls_hello(sock, host, timeout)
    except SocksFailure as error:
        return finish("unknown", error.why, error.kind)
    except SlotBusy as error:
        return finish("unknown", error.why, error.cause)
    if gate is not None and gate.stop.is_set():
        return finish("unknown", "проверка остановлена", "stopped")
    result["direct_tls"] = direct(address, port, host, timeout)
    if result["proxy_tls"] == "ok":
        return finish("ok", "через прокси сайт отвечает")
    if result["ip_rep"] != 0:
        if result["direct_tls"] != "ok":
            return finish("down", f"SOAX не соединил ({rep_text(result['ip_rep'])}), и напрямую сайт не отвечает")
        return finish("unknown", f"SOAX не соединил: {rep_text(result['ip_rep'])}", "no-answer")
    if result["direct_tls"] != "ok":
        return finish("down", "сайт не отвечает и напрямую с ENTRY: дело не в прокси")
    if result["proxy_tls"] == "silent":
        return finish("refused", "через прокси соединение принимается, но сайт не отвечает; напрямую с ENTRY "
                      "отвечает", "silent")
    # Обрыв через прокси - не отказ: так выглядит и сбой узла SOAX.
    return finish("unknown", "через прокси соединение оборвано, напрямую сайт отвечает: один обрыв - не отказ SOAX",
                  "no-answer")


def accepts_gate(prober) -> bool:
    """Проверка сама держит место в очереди (probe_host): ей передаётся gate."""
    try:
        parameters = inspect.signature(prober).parameters
    except (TypeError, ValueError):
        return False
    return "gate" in parameters or any(item.kind == item.VAR_KEYWORD for item in parameters.values())


def call_prober(prober, login: dict | None, host: str, port: int, timeout: float | None = None,
                gate: ProbeGate | None = None, kind: str = "live") -> dict:
    """Проверить имя; с gate - через общую очередь: probe_host держит место сам,
    другая проверка (подставная в тестах) - целиком на месте очереди."""
    extra = {} if timeout is None else {"timeout": timeout}
    if gate is None:
        return prober(login, host, port, **extra)
    if accepts_gate(prober):
        return prober(login, host, port, gate=gate, kind=kind, **extra)
    try:
        with gate.slot(kind):
            return prober(login, host, port, **extra)
    except SlotBusy as error:
        return {"host": host, "port": port, "verdict": "unknown", "reason": error.cause, "name_rep": None,
                "ip_rep": None, "name_tls": "skipped", "proxy_tls": "skipped", "direct_tls": "skipped",
                "why": error.why}


def unknown_cause(result: dict) -> str:
    """Причина вердикта unknown: из reason, иначе по пояснению (подставные проверки)."""
    reason = result.get("reason")
    if reason in UNKNOWN_CAUSES:
        return reason
    why = str(result.get("why") or "")
    if any(text in why for text in ("не принял", "нет имени или пароля", "без имени и пароля", "нет настроек входа")):
        return "login"
    if any(text in why for text in ("проверка не выполнена", "IDNA", "не IPv4", "непонятный ответ")):
        return "error"
    if "остановлена" in why:
        return "stopped"
    return "no-answer"


def stalled(result: dict) -> bool:
    """Шлюз SOAX не ответил или оборвал соединение: так выглядит перегруженный узел.
    Отказ шлюза с кодом (узел недоступен и т.п.) - ответ, а не тишина."""
    if result.get("verdict") != "unknown" or unknown_cause(result) != "no-answer":
        return False
    code = result.get("ip_rep")
    return not (isinstance(code, int) and code not in (0, 2))


# --- Вход для проверок и общая очередь ---


# Имя входа SOAX (новая платформа: пары «имя-значение» через дефис; прежняя:
# package-N, sessionid, sessionlength). Правила выхода остаются, признаки сессии
# (привязка к одному узлу) убираются: так получается вход того же пакета без
# сессии. Любое другое имя - не разбирается, проверки идут входом клиентов.
RULES_PATTERN = re.compile(r"[a-z0-9_]+(?:-[a-z0-9_]+)*")
RULE_TOKENS_KEPT = frozenset({"country", "c", "region", "r", "city", "ci", "isp", "i", "asn", "a", "zip", "z",
                              "network", "n", "subaccount", "sa", "package"})
RULE_TOKENS_STICKY = frozenset({"session", "s", "rotate", "onerror", "oe", "prefer", "bind", "sessionid",
                                "sessionlength"})
_RULES_LOCK = threading.Lock()


def derive_rules_username(cfg: Config, username: str, server: str) -> tuple[str, str]:
    """Имя входа без сессии того же пакета: (имя, "") или ("", почему нельзя).

    Пароль пакета SOAX - единственный ключ: любое имя с правилами и тем же
    паролем - вход того же пакета. Вход в постоянную сессию (stateful-ИМЯ)
    правил в имени не несёт: они приходят из настроек (probe_rules).
    """
    if clean_host(server) not in cfg.soax_servers:
        return "", "прокси - не шлюз SOAX"
    if username.startswith("stateful-"):
        if cfg.probe_rules:
            return cfg.probe_rules, ""
        return "", "для входа в сессию SOAX не заданы правила отдельного входа"
    if not username or len(username) > 255 or not RULES_PATTERN.fullmatch(username):
        return "", "имя входа SOAX не разобрано"
    tokens = username.split("-")
    if len(tokens) % 2:
        return "", "имя входа SOAX не разобрано"
    pairs = list(zip(tokens[::2], tokens[1::2]))
    names = [name for name, _value in pairs]
    if len(set(names)) != len(names) or any(name not in RULE_TOKENS_KEPT | RULE_TOKENS_STICKY for name in names):
        return "", "имя входа SOAX не разобрано"
    if not {"country", "c"} & set(names):
        return "", "в имени входа SOAX нет страны"
    return "-".join(f"{name}-{value}" for name, value in pairs if name in RULE_TOKENS_KEPT), ""


def login_fingerprint(login: dict) -> str:
    """Отпечаток входа без пароля: по нему запоминается проверка отдельного входа."""
    text = f"{login.get('server')}|{login.get('port')}|{login.get('username')}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def remember_rules_login(cfg: Config, login: dict, ok: bool, why: str, ttl: int, now: float) -> None:
    with contextlib.suppress(OSError):
        ensure_state_dir(cfg)
        write_aux(cfg, PROBE_LOGIN_NAME, {"fingerprint": login_fingerprint(login), "ok": ok, "at": int(now),
                                          "ttl": int(ttl), "why": why})


def rules_login_state(cfg: Config, login: dict, prober=None, gate: ProbeGate | None = None,
                      clock=time.time) -> tuple[bool, str]:
    """Принимает ли SOAX отдельный вход: проверка checker.soax.com этим входом.

    Итог помнится в /run (без пароля): принят - RULES_LOGIN_TTL; не принят
    (вход отвергнут, код SOCKS5 не 0, ошибка ответа) - RULES_BAD_TTL; шлюз
    молчал, оборвал TLS или сайт проверки недоступен и напрямую -
    RULES_SHAKY_TTL: случайный узел пула бывает медленным, это не ответ о входе.
    Проверка не выполнялась (остановлена, очередь занята) - не запоминается.
    """
    with _RULES_LOCK:
        now = clock()
        cached = read_aux(cfg, PROBE_LOGIN_NAME)
        if cached.get("fingerprint") == login_fingerprint(login):
            age = now - float(cached.get("at") or 0)
            if 0 <= age < float(cached.get("ttl") or 0):
                return bool(cached.get("ok")), str(cached.get("why") or "")
        try:
            result = call_prober(prober or probe_host, login, cfg.control_host, cfg.control_port, gate=gate,
                                 kind="rules")
        except Exception as error:  # noqa: BLE001 - отдельный вход не обязателен
            result = {"verdict": "unknown", "reason": "error", "why": f"проверка не выполнена: {type(error).__name__}"}
        verdict = result.get("verdict")
        why = str(result.get("why") or "")
        if verdict == "ok":
            remember_rules_login(cfg, login, True, "", RULES_LOGIN_TTL, now)
            return True, ""
        cause = unknown_cause(result) if verdict == "unknown" else ""
        if cause == "stopped":
            return False, why
        code = result.get("ip_rep")
        answered = isinstance(code, int) and code != 0
        if cause == "login":
            why = f"SOAX не принял отдельный вход ({why})"
            remember_rules_login(cfg, login, False, why, RULES_BAD_TTL, now)
        elif not answered and (cause == "no-answer" or verdict in ("down", "no-address")
                               or (verdict == "refused" and result.get("reason") == "silent")):
            why = f"шлюз SOAX не ответил на проверку отдельного входа ({why or verdict})"
            remember_rules_login(cfg, login, False, why, RULES_SHAKY_TTL, now)
        else:
            why = f"отдельный вход не прошёл проверку {cfg.control_host} ({why or verdict})"
            remember_rules_login(cfg, login, False, why, RULES_BAD_TTL, now)
        return False, why


def mark_rules_bad(cfg: Config, login: dict, why: str, clock=time.time) -> None:
    with _RULES_LOCK:
        remember_rules_login(cfg, login, False, why, RULES_BAD_TTL, clock())


def probe_logins(cfg: Config, prober=None, gate: ProbeGate | None = None, clock=time.time) -> dict:
    """Входы для проверок: live - вход sing-box (клиентов), rules - вход без сессии.

    rules - None, если его нет (why - почему), и тот же словарь, что live, если
    вход sing-box и так без сессии. Пароль в why не попадает.
    """
    live = read_login(cfg)
    plan = {"live": live, "rules": None, "why": ""}
    if live is None:
        plan["why"] = "нет настроек входа sing-box в SOAX"
        return plan
    if cfg.probe_login == "session":
        plan["why"] = "отдельный вход выключен (entry_proxy_refusals_probe_login: session)"
        return plan
    if not live.get("username") or not live.get("password"):
        plan["why"] = "вход SOAX без имени и пароля"
        return plan
    username, why = derive_rules_username(cfg, live["username"], live["server"])
    if not username:
        plan["why"] = why
        return plan
    if username == live["username"]:
        plan["rules"] = live
        return plan
    candidate = dict(live, username=username)
    ok, why = rules_login_state(cfg, candidate, prober, gate, clock)
    if ok:
        plan["rules"] = candidate
    else:
        plan["why"] = why
    return plan


def proxy_health(cfg: Config, now: float) -> tuple[str, str]:
    """Можно ли сейчас проверять через SOAX: ("", "") - да; ("stop", почему) -
    прокси выключен; ("pause", почему) - сторож свежей проверкой видит сбои.

    Нет файла сторожа или он давно не обновлялся - проверки идут: сторож может
    быть не установлен, а очередь проверок действует и без него.
    """
    if cfg.manual_off_flag.exists():
        return "stop", "RU-прокси выключен вручную: проверка остановлена"
    if cfg.disabled_flag.exists():
        return "stop", "RU-прокси выключен (fail-open сторожа): проверка остановлена"
    path = cfg.watch_dir / "failure.count"
    try:
        text = path.read_text(encoding="utf-8").strip()
        mtime = path.stat().st_mtime
    except OSError:
        return "", ""
    if now - mtime > cfg.watch_fresh:
        return "", ""
    if not text.isdigit() or int(text) > 0:
        return "pause", "сторож RU-прокси видит сбои"
    return "", ""


class SlotBusy(Exception):
    """Место в очереди проверок не получено: проверка не выполнялась."""

    def __init__(self, why: str, cause: str) -> None:
        super().__init__(why)
        self.why = why
        self.cause = cause


class ProbeGate:
    """Общая очередь проверок через SOAX для всех процессов на ENTRY.

    Места - файлы probe-slot.N в каталоге состояния под flock: замок снимает
    ядро, когда процесс завершается, так что зависших мест не бывает. Вход
    клиентов берёт только место 0: на узле клиентов не больше одной проверки.
    В файле места - время последнего освобождения: следующая проверка ждёт
    паузу PROBE_SPACING_*. wait_limit - сколько ждать места (служба), None -
    сколько нужно (команда, Ctrl+C прерывает ожидание).
    """

    def __init__(self, cfg: Config, wait_limit: float | None = None) -> None:
        self.cfg = cfg
        self.wait_limit = wait_limit
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.sockets: weakref.WeakSet = weakref.WeakSet()
        self.waiting = 0

    def __repr__(self) -> str:
        return f"ProbeGate({self.cfg.state_dir})"

    @contextlib.contextmanager
    def slot(self, kind: str):
        indexes = (0,) if kind == "live" else tuple(range(PROBE_SLOTS))
        spacing = PROBE_SPACING_LIVE if kind == "live" else PROBE_SPACING_RULES
        descriptor = self.acquire(indexes)
        try:
            try:
                last = float(os.pread(descriptor, 32, 0).decode("ascii").strip() or 0)
            except (OSError, ValueError, UnicodeDecodeError):
                last = 0.0
            delay = min(spacing, last + spacing - time.time())
            if delay > 0 and self.stop.wait(delay):
                raise SlotBusy("проверка остановлена", "stopped")
            yield
        finally:
            with contextlib.suppress(OSError):
                stamp = f"{time.time():.3f}".encode("ascii")
                os.ftruncate(descriptor, 0)
                os.pwrite(descriptor, stamp, 0)
            os.close(descriptor)

    def acquire(self, indexes: tuple[int, ...]) -> int:
        ensure_state_dir(self.cfg)
        started = time.monotonic()
        counted = False
        try:
            while True:
                if self.stop.is_set():
                    raise SlotBusy("проверка остановлена", "stopped")
                for index in indexes:
                    descriptor = os.open(self.cfg.path(f"probe-slot.{index}"),
                                         os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                    try:
                        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError:
                        os.close(descriptor)
                        continue
                    return descriptor
                if not counted:
                    counted = True
                    with self.lock:
                        self.waiting += 1
                if self.wait_limit is not None and time.monotonic() - started > self.wait_limit:
                    raise SlotBusy("проверка не выполнялась: очередь проверок SOAX занята", "stopped")
                self.stop.wait(0.05)
        finally:
            if counted:
                with self.lock:
                    self.waiting -= 1

    def track(self, sock: socket.socket) -> None:
        with self.lock:
            self.sockets.add(sock)

    def abort(self) -> None:
        """Остановить проверки: ожидание места кончается, открытые сокеты закрываются."""
        self.stop.set()
        with self.lock:
            sockets = list(self.sockets)
        for sock in sockets:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()


def refusal_target(domain: str, results: list[dict]) -> tuple[str, str, dict] | None:
    """Что записать по проверке домена и его www.: (имя, правило, результат) или None.

    Домен целиком - только если SOAX отказывает самому домену. Если отказывает
    только www., записывается точное имя www.: остальные поддомены через прокси
    работают.
    """
    for result in results:
        if result["host"] == domain and result["verdict"] == "refused":
            return domain, "suffix", result
    for result in results:
        if result["host"] != domain and result["verdict"] == "refused":
            return result["host"], "exact", result
    return None


def combine(results: list[dict]) -> dict:
    """Итог по имени и www.имени для показа: отказ одного - отказ сайта."""
    for verdict in ("refused", "ok", "down", "unknown", "no-address", "skipped"):
        for result in results:
            if result["verdict"] == verdict:
                return result
    return results[0]


def site_hosts(name: str) -> list[str]:
    """Имена проверки сайта: сам домен и www. (не для www.* и слишком длинных)."""
    return [name] if name.startswith("www.") or len(name) > 249 else [name, "www." + name]


class ProbeInterrupted(BaseException):
    """Проверку прервали (Ctrl+C, SIGTERM, SIGHUP): процесс завершается этим сигналом.

    BaseException, как KeyboardInterrupt: широкое «except Exception» (проверка
    отдельного входа, разбор ответа) не должно глотать сигнал и продолжать
    проверку без терминала.
    """

    def __init__(self, signum: int = signal.SIGINT) -> None:
        super().__init__(signum)
        self.signum = signum


def unknown_result(host: str, port: int, cause: str, why: str) -> dict:
    return {"host": host, "port": port, "verdict": "unknown", "reason": cause, "name_rep": None, "ip_rep": None,
            "name_tls": "skipped", "proxy_tls": "skipped", "direct_tls": "skipped", "why": why}


def format_left(seconds: float) -> str:
    seconds = max(0, int(seconds))
    return f"{seconds} с" if seconds < 90 else f"{(seconds + 59) // 60} мин"


class ProbeRun:
    """Проверка списка имён командой (probe, check, learn, keep-proxy).

    Через SOAX - общей очередью проверок (ProbeGate): отдельным входом без
    сессии по две проверки, входом клиентов - по одной с паузой. Перед каждой
    проверкой смотрит на сторожа RU-прокси: прокси выключен - остановка,
    сторож видит сбои - пауза до WATCH_PAUSE, затем остановка. Три ответа
    «шлюз молчит» подряд - пауза STREAK_PAUSE и одна проверка за раз; вторая
    такая серия - остановка. Адреса без ответа проверяются ещё раз по одному
    после паузы RETRY_PAUSE. «Нет ответа через прокси» отдельного входа
    подтверждается входом клиентов: случайный узел - не узел клиентов.

    groups - списки номеров имён одного сайта (имя и www.): по ним считается
    ход «проверено N из M». preset - готовые результаты (skipped), не
    проверяются. Ход выводится в stream, только если это терминал.
    """

    def __init__(self, cfg: Config, hosts: list[str], port: int = 443, prober=None, timeout: float | None = None,
                 groups: list[list[int]] | None = None, preset: dict[int, dict] | None = None, stream=None,
                 progress: bool = False, retry: bool = True, notes: bool = True, gate: ProbeGate | None = None,
                 clock=time.time) -> None:
        self.cfg = cfg
        self.hosts = list(hosts)
        self.port = port
        self.prober = prober or probe_host
        self.timeout = timeout
        self.groups = groups if groups is not None else [[index] for index in range(len(self.hosts))]
        self.results: list[dict | None] = [None] * len(self.hosts)
        for index, result in (preset or {}).items():
            self.results[index] = result
        self.stream = stream if stream is not None else sys.stderr
        try:
            terminal = bool(self.stream.isatty())
        except (AttributeError, ValueError):
            terminal = False
        # Шлюз команд ставит оформитель итогов между программой и экраном
        # (kalimera-status --decorate): поток тогда не терминал, но идёт на экран.
        terminal = terminal or (stream is None and os.environ.get("KALIMERA_UI_PROGRESS") == "1")
        self.progress = progress and terminal
        self.notes_enabled = notes and terminal
        self.retry = retry
        self.gate = gate or ProbeGate(cfg)
        self.clock = clock
        self.plan: dict = {"live": None, "rules": None, "why": ""}
        self.kind = "live"
        self.workers = LIVE_WORKERS
        self.stopped = ""
        self.rules_rejected = False
        self.notes: list[str] = []
        self.stage = ""
        self.retrying: tuple[int, int] | None = None
        self.started = time.monotonic()
        self.last_render = 0.0
        self.shown = False

    # Входы

    def login(self, kind: str) -> dict | None:
        if kind == "rules" and self.plan["rules"] is not None:
            return self.plan["rules"]
        return self.plan["live"]

    def separate(self) -> bool:
        """Отдельный вход есть и он не вход клиентов."""
        return self.plan["rules"] is not None and self.plan["rules"] is not self.plan["live"]

    def use(self, kind: str) -> None:
        self.kind = kind if kind == "live" or self.plan["rules"] is not None else "live"
        self.workers = RULES_WORKERS if self.kind == "rules" else LIVE_WORKERS

    # Вывод хода

    def done_groups(self) -> int:
        return sum(1 for group in self.groups if all(self.results[index] is not None for index in group))

    def counts(self) -> tuple[int, int]:
        refused = noanswer = 0
        for group in self.groups:
            found = [self.results[index] for index in group if self.results[index] is not None]
            if len(found) != len(group) or not found:
                continue
            result = combine(found)
            if result["verdict"] == "refused":
                refused += 1
            elif result["verdict"] == "unknown" and unknown_cause(result) == "no-answer":
                noanswer += 1
        return refused, noanswer

    def progress_text(self) -> str:
        total = len(self.groups)
        done = self.done_groups()
        refused, noanswer = self.counts()
        parts = [f"проверено {done} из {total}"]
        if self.retrying is not None:
            parts = [f"повтор без ответа: {self.retrying[0]} из {self.retrying[1]}"]
        if refused:
            parts.append(f"SOAX отказывает {refused}")
        if noanswer:
            parts.append(f"не ответил {noanswer}")
        elapsed = time.monotonic() - self.started
        if 0 < done < total and elapsed > 3 and self.retrying is None:
            parts.append(f"осталось ~{format_left(elapsed / done * (total - done))}")
        if self.stage:
            parts.append(self.stage)
        elif self.gate.waiting:
            parts.append("ждёт очереди проверок")
        return " · ".join(parts)

    def render(self, force: bool = False) -> None:
        if not self.progress:
            return
        now = time.monotonic()
        if not force and now - self.last_render < 0.25:
            return
        self.last_render = now
        width = max(20, shutil.get_terminal_size((100, 24)).columns - 1)
        text = self.progress_text()
        text = text if len(text) <= width else text[: width - 1] + "…"
        with contextlib.suppress(OSError, ValueError):
            self.stream.write("\r\033[K" + text)
            self.stream.flush()
            self.shown = True

    def clear(self) -> None:
        if self.shown:
            with contextlib.suppress(OSError, ValueError):
                self.stream.write("\r\033[K")
                self.stream.flush()
            self.shown = False

    def note(self, text: str) -> None:
        if self.notes_enabled:
            self.clear()
            with contextlib.suppress(OSError, ValueError):
                print(text, file=self.stream, flush=True)

    # Проверка

    def run(self) -> list[dict]:
        try:
            self.execute()
        except (KeyboardInterrupt, ProbeInterrupted) as error:
            self.gate.abort()
            self.clear()
            with contextlib.suppress(OSError, ValueError):
                print(f"Проверка прервана: проверено {self.done_groups()} из {len(self.groups)}.", file=sys.stderr,
                      flush=True)
            raise ProbeInterrupted(getattr(error, "signum", signal.SIGINT)) from None
        finally:
            self.clear()
        return [result if result is not None else
                unknown_result(self.hosts[index], self.port, "error", "проверка не выполнена")
                for index, result in enumerate(self.results)]

    def execute(self) -> None:
        todo = [index for index, result in enumerate(self.results) if result is None]
        if not todo:
            return
        self.render(force=True)
        state, why = proxy_health(self.cfg, self.clock())
        if state == "stop":
            self.stop_rest(collections.deque(todo), why)
            return
        self.plan = probe_logins(self.cfg, self.prober, self.gate, self.clock)
        if self.plan["live"] is None:
            self.stop_rest(collections.deque(todo), "нет настроек входа sing-box в SOAX", "login")
            return
        if self.separate():
            self.note("Проверка идёт отдельным входом SOAX: узел клиентов не затрагивается.")
            self.use("rules")
        elif self.plan["rules"] is not None:
            self.note("Проверка идёт входом SOAX без сессии: не больше двух проверок сразу, с паузами.")
            self.use("rules")
        else:
            self.note(f"Проверка идёт входом клиентов: по одной, с паузами (отдельный вход SOAX недоступен: "
                      f"{self.plan['why']}).")
            self.use("live")
        self.probe_pass(todo, self.timeout, lambda _index: self.kind, streak_pause=True)
        self.second_pass()

    def stop_rest(self, pending: collections.deque, why: str, cause: str = "stopped") -> None:
        if not self.stopped:
            self.stopped = why
        while pending:
            index = pending.popleft()
            self.results[index] = unknown_result(self.hosts[index], self.port, cause, why)

    def worker(self, index: int, kind: str, timeout: float | None, outbox: queue.Queue) -> None:
        host = self.hosts[index]
        try:
            result = dict(call_prober(self.prober, self.login(kind), host, self.port, timeout, gate=self.gate,
                                      kind=kind))
        except Exception as error:  # noqa: BLE001 - результат проверки, а не падение команды
            result = unknown_result(host, self.port, "error", f"проверка не выполнена: {error.__class__.__name__}")
        if result.get("verdict") == "unknown":
            result["reason"] = unknown_cause(result)
        result["login"] = kind
        outbox.put((index, result))

    def probe_pass(self, indexes: list[int], timeout: float | None, kind_of, streak_pause: bool,
                   keep_on_stop: bool = False) -> None:
        """Один проход по именам. keep_on_stop - при остановке прежние результаты
        остаются (повторный проход)."""
        pending = collections.deque(indexes)
        outbox: queue.Queue = queue.Queue()
        active = 0
        streak = streaks = 0
        hold_until = 0.0
        pause_started: float | None = None
        while pending or active:
            now = time.monotonic()
            if pending and active < self.workers and not self.stopped and now >= hold_until:
                state, why = proxy_health(self.cfg, self.clock())
                if state == "stop" or (state == "pause" and pause_started is not None
                                       and now - pause_started >= WATCH_PAUSE):
                    if state == "pause":
                        why = "сторож RU-прокси видит сбои: проверка остановлена, чтобы не мешать клиентам"
                    if keep_on_stop:
                        self.stopped = why
                        pending.clear()
                    else:
                        self.stop_rest(pending, why)
                    continue
                if state == "pause":
                    if pause_started is None:
                        pause_started = now
                    self.stage = f"пауза: сторож RU-прокси видит сбои ({format_left(WATCH_PAUSE - (now - pause_started))})"
                else:
                    pause_started = None
                    self.stage = ""
                    index = pending.popleft()
                    kind = kind_of(index)
                    active += 1
                    threading.Thread(target=self.worker, args=(index, kind, timeout, outbox), daemon=True).start()
                    continue
            elif now < hold_until and pending and not self.stopped:
                self.stage = f"пауза: SOAX не отвечает ({format_left(hold_until - now)})"
            try:
                index, result = outbox.get(timeout=0.2)
            except queue.Empty:
                self.render()
                continue
            active -= 1
            if result.get("verdict") == "unknown" and unknown_cause(result) == "login":
                if result.get("login") == "rules" and (self.separate() or self.rules_rejected):
                    # Отдельный вход не принят: дальше входом клиентов, это имя - заново.
                    if not self.rules_rejected:
                        self.rules_rejected = True
                        mark_rules_bad(self.cfg, self.plan["rules"],
                                       f"SOAX не принял отдельный вход ({result.get('why')})", self.clock)
                        self.plan = dict(self.plan, rules=None, why="SOAX не принял отдельный вход")
                        self.use("live")
                        self.note("Отдельный вход SOAX не принят: проверка продолжается входом клиентов, по одной.")
                    kind_of = lambda _index: "live"  # noqa: E731 - дальше только вход клиентов
                    if self.stopped:
                        # Проверка уже остановлена (прокси выключили или сторож
                        # видит сбои), и очередь никто не разбирает: имя, вернувшееся
                        # в неё, осталось бы без результата, а цикл не закончился бы
                        # никогда. Оно получает тот же итог, что и остальные.
                        if self.results[index] is None or not keep_on_stop:
                            self.results[index] = unknown_result(
                                self.hosts[index], self.port, "stopped", self.stopped)
                        continue
                    pending.appendleft(index)
                    continue
                result["reason"] = "login"
                self.results[index] = result
                if not self.stopped:
                    self.stop_rest(pending, "SOAX не принял имя или пароль: проверка остановлена", "login")
                continue
            if self.results[index] is None or not keep_on_stop or result.get("verdict") != "unknown" or \
                    unknown_cause(result) != "stopped":
                self.results[index] = result
            if self.retrying is not None:
                self.retrying = (self.retrying[0] + 1, self.retrying[1])
            streak = streak + 1 if stalled(result) else 0
            if streak >= NO_ANSWER_STREAK and pending and not self.stopped:
                streak = 0
                streaks += 1
                if streaks >= 2 or not streak_pause:
                    why = "SOAX перестал отвечать: проверка остановлена"
                    if keep_on_stop:
                        self.stopped = why
                        pending.clear()
                    else:
                        self.stop_rest(pending, why)
                else:
                    hold_until = time.monotonic() + STREAK_PAUSE
                    self.workers = 1
            self.render()
        self.stage = ""

    def second_pass(self) -> None:
        """Повтор адресов без ответа и подтверждение «нет ответа» входом клиентов."""
        noanswer = [index for index, result in enumerate(self.results)
                    if result is not None and result["verdict"] == "unknown" and unknown_cause(result) == "no-answer"
                    and result.get("login")]
        silent = [index for index, result in enumerate(self.results)
                  if result is not None and result["verdict"] == "refused" and result.get("reason") == "silent"
                  and result.get("login") == "rules" and self.separate()]
        if self.stopped or not self.retry:
            noanswer = []
        elif len(noanswer) > RETRY_MAX:
            self.notes.append(f"без ответа SOAX {len(noanswer)} {plural(len(noanswer), 'адрес', 'адреса', 'адресов')}: "
                              "повтор не делался, похоже на сбой SOAX; повторите проверку позже")
            noanswer = []
        if noanswer and not self.wait_retry():
            noanswer = []
        todo = sorted(set(noanswer) | set(silent)) if not self.stopped else []
        if todo:
            self.retrying = (0, len(todo))
            silent_set = set(silent)
            self.workers = 1
            self.probe_pass(todo, CONFIRM_TIMEOUT, lambda index: "live" if index in silent_set else self.kind,
                            streak_pause=False, keep_on_stop=True)
            self.retrying = None
        # «Нет ответа» отдельного входа без подтверждения входом клиентов отказом не считается.
        for index in silent:
            result = self.results[index]
            if result is not None and result.get("login") == "rules" and result["verdict"] == "refused":
                self.results[index] = dict(result, verdict="unknown", reason="no-answer",
                                           why="через отдельный вход SOAX сайт молчит; входом клиентов не проверен")

    def wait_retry(self) -> bool:
        """Пауза перед повтором; False - повтора не будет (прокси выключен или сторож видит сбои)."""
        deadline = time.monotonic() + RETRY_PAUSE
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            self.stage = f"повтор без ответа через {format_left(left)}"
            self.render()
            time.sleep(min(0.2, left))
        self.stage = ""
        state, why = proxy_health(self.cfg, self.clock())
        if state:
            self.stopped = why if state == "stop" else "сторож RU-прокси видит сбои: повтор не делался"
            return False
        return True


def summary_counts(groups: list[list[dict]]) -> dict:
    """Счёт по сайтам: работает, отказ (правилами, нет ответа), шлюз не ответил,
    не проверено, сайт не отвечает, имя не разрешается, пропущено."""
    counts = dict.fromkeys(("ok", "refused", "policy", "silent", "noanswer", "unchecked", "down", "noaddr",
                            "skipped"), 0)
    for results in groups:
        if not results:
            continue
        result = combine(results)
        verdict = result["verdict"]
        if verdict == "refused":
            counts["refused"] += 1
            counts["silent" if result.get("reason") == "silent" else "policy"] += 1
        elif verdict == "ok":
            counts["ok"] += 1
        elif verdict == "down":
            counts["down"] += 1
        elif verdict == "no-address":
            counts["noaddr"] += 1
        elif verdict == "skipped":
            counts["skipped"] += 1
        elif unknown_cause(result) == "no-answer":
            counts["noanswer"] += 1
        else:
            counts["unchecked"] += 1
    return counts


def summary_text(counts: dict) -> str:
    text = (f"Итог: работает через SOAX {counts['ok']} · SOAX отказывает {counts['refused']} (правилами "
            f"{counts['policy']}, нет ответа {counts['silent']}) · SOAX не ответил {counts['noanswer']} · не проверено "
            f"{counts['unchecked']} · сайт не отвечает {counts['down']} · имя не разрешается {counts['noaddr']}")
    if counts["skipped"]:
        text += f" · пропущено (проверен недавно или уже в списке) {counts['skipped']}"
    return text


def evidence_of(result: dict) -> dict:
    return clean_evidence(result)


def public_result(result: dict) -> dict:
    return {key: result.get(key) for key in ("host", "port", "verdict", "reason", "name_rep", "ip_rep", "name_tls",
                                             "proxy_tls", "direct_tls", "why")}


# --- clash_api ---


class ApiError(Exception):
    """Ошибка обращения к sing-box; текст без ключа."""


class ClashApi:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def __repr__(self) -> str:  # ключ не должен попасть в вывод даже случайно
        return f"ClashApi({self.cfg.api})"

    def secret(self) -> str:
        try:
            secret = self.cfg.secret_path.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            raise ApiError(f"нет файла ключа clash_api {self.cfg.secret_path}") from None
        except (OSError, UnicodeDecodeError) as error:
            raise ApiError(f"файл ключа clash_api не читается: {error.__class__.__name__}") from None
        if not secret:
            raise ApiError("файл ключа clash_api пуст")
        return secret

    def request(self, method: str, path: str, timeout: float = API_TIMEOUT_SECONDS):
        request = urllib.request.Request(f"http://{self.cfg.api}{path}", method=method,
                                         headers={"Authorization": f"Bearer {self.secret()}"})
        try:
            return self.opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            raise ApiError(f"sing-box ответил HTTP {error.code}") from None
        except urllib.error.URLError as error:
            reason = error.reason
            if isinstance(reason, ConnectionRefusedError):
                raise ApiError(f"sing-box не принимает соединения на {self.cfg.api}") from None
            raise ApiError(f"sing-box недоступен на {self.cfg.api}: {type(reason).__name__}") from None
        except (TimeoutError, OSError) as error:
            raise ApiError(f"sing-box не ответил на {self.cfg.api}: {error.__class__.__name__}") from None

    def connections(self) -> list[dict]:
        with self.request("GET", "/connections") as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ApiError("ответ sing-box слишком большой")
        try:
            document = json.loads(body)
        except ValueError:
            raise ApiError("ответ sing-box не разобран") from None
        if not isinstance(document, dict):
            raise ApiError("ответ sing-box не разобран")
        return [item for item in document.get("connections") or [] if isinstance(item, dict)]

    def close(self, identifier: str) -> bool:
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", identifier):
            return False
        try:
            with self.request("DELETE", f"/connections/{identifier}") as response:
                return 200 <= response.status < 300
        except ApiError:
            return False

    def stream_logs(self, stop: threading.Event, deliver, opened=None) -> None:
        """Строки журнала sing-box до обрыва потока; deliver(payload) на каждую.

        opened() - поток открыт (sing-box ответил на запрос)."""
        with self.request("GET", "/logs?level=debug", timeout=STREAM_IDLE_SECONDS) as response:
            if opened is not None:
                opened()
            while not stop.is_set():
                line = response.readline(65536)
                if not line:
                    break
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict) and isinstance(item.get("payload"), str):
                    deliver(item["payload"])


# --- Сигналы ---


class LogParser:
    """Отказы SOAX из потока журнала sing-box.

    Строка отказа знает только адрес; имя сайта даёт строка sniff того же
    соединения (тот же номер в скобках). Номера помнятся LOG_ID_TTL секунд.
    """

    SNIFF = re.compile(r"^\[(\d{1,20}) [^\]]{0,32}\] router: sniffed protocol: [a-z0-9]{1,16}, domain: ([^,\s]{1,253})")
    REFUSED = re.compile(
        r"^\[(\d{1,20}) [^\]]{0,32}\] connection: open connection to (\S{1,300}):(\d{1,5}) using "
        r"outbound/socks\[([^\]]{1,64})\]: socks5: request rejected, code=(\d{1,3})"
    )

    def __init__(self, outbound: str, ttl: int = LOG_ID_TTL, limit: int = LOG_IDS) -> None:
        self.outbound = outbound
        self.ttl = ttl
        self.limit = limit
        self.names: collections.OrderedDict[str, tuple[str, float]] = collections.OrderedDict()

    def feed(self, payload: str, now: float) -> tuple | None:
        """("policy", имя, порт) - отказ по правилам с именем; ("infra", код) -
        другой отказ; ("noname", код) - отказ без имени сайта; None - не отказ."""
        match = self.SNIFF.match(payload)
        if match:
            host = site_name(match.group(2))
            if host:
                self.names[match.group(1)] = (host, now)
                self.names.move_to_end(match.group(1))
                while len(self.names) > self.limit:
                    self.names.popitem(last=False)
            return None
        match = self.REFUSED.match(payload)
        if not match or match.group(4) != self.outbound:
            return None
        self.expire(now)
        code = int(match.group(5))
        port = int(match.group(3))
        known = self.names.pop(match.group(1), None)
        if code != 2:
            return ("infra", code)
        if known is None:
            return ("noname", code)
        return ("policy", known[0], port)

    def expire(self, now: float) -> None:
        while self.names:
            identifier, (_host, stamp) = next(iter(self.names.items()))
            if now - stamp <= self.ttl:
                break
            self.names.pop(identifier)


def connection_view(connection: dict) -> dict | None:
    metadata = connection.get("metadata") or {}
    identifier = str(connection.get("id") or "")
    if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", identifier):
        return None
    chains = [str(item) for item in connection.get("chains") or []]
    try:
        port = int(metadata.get("destinationPort") or 0)
    except (TypeError, ValueError):
        port = 0
    return {
        "id": identifier,
        "host": site_name(metadata.get("host")),
        "port": port,
        "network": str(metadata.get("network") or ""),
        "chains": chains,
        "upload": whole(connection.get("upload")) or 0,
        "download": whole(connection.get("download")) or 0,
    }


class ConnTracker:
    """Соединения через прокси без ответа и соединения напрямую по списку."""

    def __init__(self, outbound: str, direct_outbound: str) -> None:
        self.outbound = outbound
        self.direct_outbound = direct_outbound
        self.tracked: dict[str, dict] = {}
        self.direct_seen: set[str] = set()

    def update(self, connections: list[dict], now: float) -> dict:
        signals = {"stall": [], "silent_closed": [], "healthy": set(), "direct": []}
        current: dict[str, dict] = {}
        direct_now: set[str] = set()
        for raw in connections:
            view = connection_view(raw)
            if view is None or not view["host"]:
                continue
            if self.direct_outbound in view["chains"]:
                direct_now.add(view["id"])
                if view["id"] not in self.direct_seen:
                    signals["direct"].append((view["host"], view["port"]))
                continue
            if self.outbound not in view["chains"] or view["network"] != "tcp":
                continue
            previous = self.tracked.get(view["id"])
            view["first_seen"] = previous["first_seen"] if previous else now
            view["reported"] = previous["reported"] if previous else False
            if view["download"] > 0:
                signals["healthy"].add(view["host"])
            elif (view["port"] in TLS_PORTS and not view["reported"] and 0 < view["upload"] <= STALL_UPLOAD
                  and now - view["first_seen"] >= STALL_SECONDS):
                view["reported"] = True
                signals["stall"].append((view["host"], view["port"]))
            current[view["id"]] = view
        for identifier, view in self.tracked.items():
            if identifier in current:
                continue
            if (view["port"] in TLS_PORTS and not view["reported"] and view["download"] == 0
                    and view["upload"] > 0):
                signals["silent_closed"].append((view["host"], view["port"]))
        self.tracked = current
        self.direct_seen = direct_now
        return signals

    def stuck(self, entry: dict, keep: list[str] | tuple = ()) -> list[str]:
        """Соединения через прокси к сайту записи, которые ещё ничего не получили."""
        return [view["id"] for view in self.tracked.values()
                if view["download"] == 0 and entry_matches(entry, view["host"], view["port"], keep)]


# --- Служба ---


def new_entry(name: str, match: str, port: int | None, reason: str, source: str, now: int,
              cfg: Config, evidence: dict | None = None) -> dict:
    return {
        "name": name, "match": match, "port": None if port in WEB_PORTS else port, "reason": reason,
        "source": source, "learned_at": now, "confirmed_at": now, "next_check_at": now + cfg.recheck_seconds,
        "ok_streak": 0, "last_hit_at": 0, "evidence": clean_evidence(evidence or {}),
    }


def protected(cfg: Config, document: dict, name: str, match: str) -> str:
    """Почему запись для name нельзя завести; пусто - можно."""
    for host in cfg.never_learn:
        if under(host, name) if match == "suffix" else host == name:
            return f"{host} - проверочный адрес сторожа RU-прокси или SOAX"
    # Имя keep-proxy внутри нового домена записи не мешает: rule-set исключает
    # его из домена.
    for kept in document["keep_proxy"]:
        if under(name, kept):
            return f"{kept} в keep-proxy: владелец оставил сайт на прокси"
    return ""


def add_entry(cfg: Config, document: dict, entry: dict) -> str:
    """Добавить запись; вернуть added, covered, protected:<почему> или cap."""
    why = protected(cfg, document, entry["name"], entry["match"])
    if why:
        return "protected:" + why
    entries = document["entries"]
    for existing in entries:
        if existing["match"] == "suffix" and under(entry["name"], existing["name"]) and \
                existing["port"] in (None, entry["port"]):
            return "covered"
        if entry_key(existing) == entry_key(entry):
            return "covered"
    if entry["match"] == "suffix":
        # Точные записи под новым доменом с тем же портом больше не нужны.
        document["entries"] = [existing for existing in entries if not (
            under(existing["name"], entry["name"]) and existing["port"] == entry["port"])]
    if len(document["entries"]) >= cfg.max_entries:
        return "cap"
    document["entries"].append(entry)
    return "added"


CONTROL_RUNNING = "идёт проверка SOAX"


class Detector:
    """Решения службы: что считать отказом и когда запоминать.

    Всё состояние меняется только в главном цикле; проверки идут в пуле потоков
    и возвращают результат через очередь. Проверки, по которым что-то
    запоминается, заканчиваются свежей проверкой самого SOAX (checker.soax.com)
    тем же входом: сбой SOAX не должен выглядеть отказом сайтам.

    Проверки идут общей очередью (ProbeGate) с командами: вопросы о правилах
    SOAX (список proxy-domain, повторная проверка отказа по правилам, домен
    целиком) - отдельным входом без сессии, вопросы об узле клиентов («нет
    ответа», подтверждение, проверка SOAX для сигналов клиентов) - входом
    клиентов. Перед каждым именем проверяется, не выключен ли прокси и не
    видит ли сторож сбоев: тогда остальные имена группы не проверяются.
    """

    def __init__(self, cfg: Config, api=None, prober=None, clock=time.time, validate=None,
                 gate: ProbeGate | None = None) -> None:
        self.cfg = cfg
        self.api = api or ClashApi(cfg)
        self.prober = prober or probe_host
        self.gate = gate or ProbeGate(cfg, wait_limit=SLOT_WAIT_DAEMON)
        self.clock = clock
        self.validate = validate
        self.parser = LogParser(cfg.outbound)
        self.tracker = ConnTracker(cfg.outbound, cfg.direct_outbound)
        self.events: queue.Queue = queue.Queue()
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        self.silent: dict[str, collections.deque] = {}
        self.veto: dict[str, float] = {}
        self.cooldown: dict[str, float] = {}
        self.pending: set[tuple] = set()
        self.waiting: dict[tuple, tuple] = {}
        self.delayed: dict[tuple, tuple] = {}
        self.learned_times: collections.deque = collections.deque()
        self.recheck_times: collections.deque = collections.deque()
        self.list_times: collections.deque = collections.deque()
        self.infra: collections.deque = collections.deque()
        self.noname: collections.deque = collections.deque()
        self.counts = {"policy": 0, "silent": 0, "learned": 0, "closed": 0}
        self.hits: dict[str, int] = {}
        self.breaker_until = 0.0
        self.capped = False
        self.control = {"ok": None, "at": 0.0, "why": ""}
        self.control_pending = False
        self.api_state = {"reachable": False, "error": "ещё не опрошен"}
        self.started_at = int(clock())
        self.stream_state = {"connected": False, "error": "", "reconnects": 0, "since": self.started_at}
        self.inbox: collections.deque = collections.deque()
        self.blocked = ""
        self.rule_set_lag = False
        self.doc_cache: tuple = (None, None)
        self.checks = read_checks(cfg)

    # Список

    def document(self) -> dict:
        """Рабочий список; перечитывается, только если файл изменился."""
        key = []
        for path in (self.cfg.path(STATE_NAME), self.cfg.list_path):
            try:
                stat = path.stat()
                key.append((stat.st_ino, stat.st_mtime_ns, stat.st_size))
            except OSError:
                key.append(None)
        if self.doc_cache[0] != tuple(key) or self.doc_cache[1] is None:
            self.doc_cache = (tuple(key), load_state(self.cfg))
        return self.doc_cache[1]

    # Предусловия

    def watch_problem(self, now: float) -> str:
        return watch_problem(self.cfg, now)

    def probe_block(self, now: float) -> str:
        """Почему проверкам через SOAX сейчас нельзя верить; пусто - можно."""
        if self.cfg.manual_off_flag.exists():
            return "RU-прокси выключен вручную"
        if self.cfg.disabled_flag.exists():
            return "RU-прокси выключен сторожем (fail-open)"
        if not self.api_state["reachable"]:
            return "sing-box не отвечает"
        return self.watch_problem(now)

    def learning_block(self, now: float, need_control: bool = True) -> str:
        """Почему сейчас нельзя запоминать; пусто - можно."""
        problem = self.probe_block(now)
        if problem:
            return problem
        if now < self.breaker_until:
            return "предохранитель: слишком много новых сайтов за 10 минут, похоже на сбой SOAX"
        if need_control and not self.control_fresh(now):
            if self.control["ok"] is False and now - self.control["at"] < 60:
                return f"SOAX не прошёл проверку {self.cfg.control_host}"
            self.start_control(now)
            return CONTROL_RUNNING
        return ""

    def control_fresh(self, now: float) -> bool:
        return bool(self.control["ok"]) and now - self.control["at"] < CONTROL_FRESH

    def note_control(self, result: dict, now: float) -> bool:
        ok = result.get("verdict") == "ok"
        self.control = {"ok": ok, "at": now, "why": "" if ok else str(result.get("why") or "")}
        return ok

    def start_control(self, now: float) -> None:  # noqa: ARG002
        if self.control_pending:
            return
        self.control_pending = True
        self.submit(("control",), self.cfg.control_host, self.cfg.control_port)

    def submit(self, job: tuple, host: str, port: int, control: bool = False, timeout: float | None = None,
               kind: str = "live") -> None:
        self.submit_group(job, [host], port, control, timeout, kind)

    def probe_login(self, kind: str) -> tuple[dict | None, str]:
        """Вход для проверки: rules - отдельный вход без сессии, если он есть и
        SOAX его принимает, иначе вход клиентов."""
        if kind == "rules":
            plan = probe_logins(self.cfg, self.prober, self.gate, self.clock)
            if plan["rules"] is not None:
                return plan["rules"], "rules"
            return plan["live"], "live"
        return read_login(self.cfg), "live"

    def submit_group(self, job: tuple, names: list[str], port: int, control: bool = False,
                     timeout: float | None = None, kind: str = "live") -> None:
        """Проверить имена; control - затем проверить сам SOAX тем же входом.

        Проверка SOAX идёт после проверки сайтов: сбой, начавшийся во время
        проверки сайта, виден и в ней, а не прячется за удачной проверкой
        десятиминутной давности. kind - каким входом (см. probe_login).
        """
        def one(login: dict | None, host: str, port_: int, wait: float | None, used: str) -> dict:
            try:
                return call_prober(self.prober, login, host, port_, wait, gate=self.gate, kind=used)
            except Exception as error:  # noqa: BLE001 - результат проверки, а не падение службы
                return unknown_result(host, port_, "error", f"проверка не выполнена: {error.__class__.__name__}")

        def work() -> None:
            login, used = self.probe_login(kind)
            results = []
            stop = ""
            for name in names:
                if not stop:
                    state, why = proxy_health(self.cfg, self.clock())
                    stop = (why if state == "stop" else f"{why}: проверка остановлена") if state else ""
                results.append(unknown_result(name, port, "stopped", stop) if stop
                               else one(login, name, port, timeout, used))
            checked = None
            if control:
                checked = unknown_result(self.cfg.control_host, self.cfg.control_port, "stopped", stop) if stop \
                    else one(login, self.cfg.control_host, self.cfg.control_port, None, used)
            self.events.put(("probe", job, results, checked, used))

        self.pool.submit(work)

    def delay(self, job: tuple, due: float, names: list[str], port: int) -> None:
        if job not in self.pending:
            self.delayed.setdefault(job, (due, names, port))

    def run_delayed(self, now: float) -> None:
        for job, (due, names, port) in list(self.delayed.items()):
            if now < due:
                continue
            self.delayed.pop(job)
            if job in self.pending or self.probe_block(now):
                continue
            self.pending.add(job)
            self.submit_group(job, names, port, control=True, timeout=CONFIRM_TIMEOUT)

    # Сигналы

    def on_log(self, payload: str) -> None:
        event = self.parser.feed(payload, self.clock())
        if event is not None:
            self.events.put(("log", event))

    def handle_log_event(self, event: tuple, now: float) -> None:
        kind = event[0]
        if kind == "infra":
            self.infra.append((now, event[1]))
            return
        if kind == "noname":
            self.noname.append(now)
            return
        _kind, host, port = event
        self.counts["policy"] += 1
        lookup = None if port in WEB_PORTS else port
        if self.covered(host, lookup):
            return

        def learn_policy(moment: float) -> None:
            # Отказ по правилам - явный ответ SOAX: запоминается сразу, точным
            # именем и под предохранителем. Домен целиком - только после своей
            # проверки домена и SOAX (queue_upgrade).
            self.learn_client(host, lookup, "policy", {"ip_rep": 2}, moment)

        self.when_allowed(("policy", host, lookup or 0), now, learn_policy)

    def when_allowed(self, key: tuple, now: float, action) -> None:
        """Выполнить action, если запоминать можно; ждать, пока идёт проверка SOAX."""
        block = self.learning_block(now)
        if block == CONTROL_RUNNING:
            self.waiting.setdefault(key, (now, action))
        elif not block:
            action(now)

    def flush_waiting(self, now: float) -> None:
        for key, (stamp, action) in list(self.waiting.items()):
            if now - stamp > SILENT_WINDOW:
                self.waiting.pop(key)
                continue
            block = self.learning_block(now)
            if block == CONTROL_RUNNING:
                continue
            self.waiting.pop(key)
            if not block:
                action(now)

    def handle_connections(self, connections: list[dict], now: float) -> None:
        signals = self.tracker.update(connections, now)
        for host in signals["healthy"]:
            self.veto[host] = now + HEALTHY_VETO
            self.silent.pop(host, None)
        for host, port in signals["direct"]:
            self.count_hit(host, port, now)
        for host, port in signals["stall"] + signals["silent_closed"]:
            self.counts["silent"] += 1
            if self.veto.get(host, 0) > now or self.covered(host, port if port not in WEB_PORTS else None):
                continue
            stamps = self.silent.setdefault(host, collections.deque())
            stamps.append(now)
            while stamps and now - stamps[0] > SILENT_WINDOW:
                stamps.popleft()
            if len(stamps) < SILENT_SIGNALS or self.cooldown.get(host, 0) > now:
                continue
            key = ("silent", host, port)
            if key in self.pending:
                continue

            def probe_silent(moment: float, key=key, host=host, port=port) -> None:
                if key in self.pending:
                    return
                self.pending.add(key)
                self.cooldown[host] = moment + PROBE_COOLDOWN
                self.submit(key, host, port, control=True)

            self.when_allowed(key, now, probe_silent)

    def covered(self, host: str, port: int | None) -> bool:
        try:
            return document_covers(self.document(), host, port) is not None
        except OSError:
            return False

    def count_hit(self, host: str, port: int, now: float) -> None:
        lookup = None if port in WEB_PORTS else port
        entry = document_covers(self.document(), host, lookup)
        if entry is None:
            return
        key = entry_rule(entry)
        self.hits[key] = self.hits.get(key, 0) + 1
        if int(now) // DAY != int(entry["last_hit_at"]) // DAY:
            self.touch_hit(entry, int(now))

    def touch_hit(self, target: dict, now: int) -> None:
        def change(document: dict) -> None:
            for entry in document["entries"]:
                if entry_key(entry) == entry_key(target):
                    entry["last_hit_at"] = now

        with contextlib.suppress(ProgramError, OSError):
            mutate(self.cfg, change, self.validate)

    # Запоминание

    def learn_client(self, host: str, port: int | None, reason: str, evidence: dict, now: float) -> bool:
        entry = new_entry(host, "exact", port, reason, "clients", int(now), self.cfg, evidence)
        if not self.learn(entry, now, breaker=True):
            return False
        self.queue_upgrade(host, port, now)
        return True

    def learn(self, entry: dict, now: float, breaker: bool) -> bool:
        if breaker:
            while self.learned_times and now - self.learned_times[0] > BREAKER_WINDOW:
                self.learned_times.popleft()
            if len(self.learned_times) >= self.cfg.learn_limit:
                if now >= self.breaker_until:
                    log("Отказы RU-прокси: предохранитель - слишком много новых сайтов за 10 минут; "
                        "запоминание остановлено на час.")
                    self.expedite_recent(now)
                self.breaker_until = now + BREAKER_SECONDS
                return False
        try:
            outcome = mutate(self.cfg, lambda document: add_entry(self.cfg, document, entry), self.validate)
        except (ProgramError, OSError) as error:
            log(f"Отказы RU-прокси: запись не добавлена ({error}).")
            return False
        if outcome == "cap":
            if not self.capped:
                log("Отказы RU-прокси: список заполнен, новые сайты не запоминаются.")
            self.capped = True
            return False
        if outcome != "added":
            return False
        self.capped = False
        if breaker:
            self.learned_times.append(now)
        self.counts["learned"] += 1
        log("Отказы RU-прокси: запомнен 1 сайт.")
        self.close_stuck(entry)
        return True

    def expedite_recent(self, now: float) -> None:
        """Предохранитель сработал: записи от клиентов за последние 10 минут могли
        появиться из-за сбоя SOAX. Они остаются (связь важнее), но проверяются
        заново уже после паузы предохранителя, а не через сутки."""
        soon = int(now + BREAKER_SECONDS)

        def change(document: dict) -> None:
            for entry in document["entries"]:
                if entry["source"] == "clients" and entry["learned_at"] >= now - BREAKER_WINDOW:
                    entry["next_check_at"] = min(entry["next_check_at"], soon)

        with contextlib.suppress(ProgramError, OSError):
            mutate(self.cfg, change, self.validate)

    def close_stuck(self, entry: dict) -> None:
        closed = 0
        for identifier in self.tracker.stuck(entry, self.document()["keep_proxy"]):
            if self.api.close(identifier):
                closed += 1
        if closed:
            self.counts["closed"] += closed
            log(f"Отказы RU-прокси: закрыто зависших соединений: {closed}.")

    def queue_upgrade(self, host: str, port: int | None, now: float) -> None:  # noqa: ARG002
        """Проверить, отказывает ли SOAX домену целиком: по имени самого домена,
        затем проверка SOAX. www. для расширения не годится: отказ одному имени -
        не отказ домену."""
        domain = registrable_domain(host)
        if not site_name(domain) or domain in SECOND_LEVEL_SUFFIXES:
            return
        key = ("upgrade", domain, port or 0)
        if key in self.pending:
            return
        self.pending.add(key)
        self.submit(key, domain, port or 443, control=True, kind="rules")

    def handle_probe(self, job: tuple, results: list[dict], checked: dict | None, now: float,
                     login: str = "live") -> None:
        """Итог группы проверок. login - каким входом она шла: проверка SOAX
        отдельным входом решает только за свою группу, а состояние control
        (разрешение сразу запоминать сигналы клиентов) - только о входе клиентов."""
        self.pending.discard(job)
        kind = job[0]
        if kind == "control":
            self.control_pending = False
            self.note_control(results[0], now)
            self.flush_waiting(now)
            return
        if checked is None:
            control_ok = False
        elif login == "live":
            control_ok = self.note_control(checked, now)
        else:
            control_ok = checked.get("verdict") == "ok"
        if kind == "silent":
            _kind, host, port = job
            result = results[0]
            if result.get("verdict") != "refused" or not control_ok:
                return
            lookup = None if port in WEB_PORTS else port
            if result.get("reason") == "policy":
                self.when_allowed(("learn",) + job, now,
                                  lambda moment: self.learn_client(host, lookup, "policy", result, moment))
            else:
                self.delay(("confirm", host, port, "clients", host, "exact"), now + CONFIRM_DELAY, [host], port)
            return
        if kind == "confirm":
            _kind, host, port, source, name, match = job
            result = results[0]
            if result.get("verdict") != "refused" or not control_ok:
                return
            reason = result.get("reason") or "silent"
            lookup = None if port in WEB_PORTS else port
            if source == "clients":
                self.when_allowed(("learn",) + job, now,
                                  lambda moment: self.learn_client(host, lookup, reason, result, moment))
            else:
                entry = new_entry(name, match, None, reason, source, int(now), self.cfg, result)
                self.when_allowed(("learn",) + job, now, lambda moment: self.learn(entry, moment, breaker=False))
            return
        if kind == "upgrade":
            # Расширение идёт только за точной записью, а их предохранитель
            # ограничивает learn_limit за 10 минут: расширений не больше. Сбой
            # SOAX с кодом 2 для всего ловит проверка SOAX после проверки домена.
            _kind, domain, port = job
            result = results[0]
            if result.get("verdict") == "refused" and result.get("name_rep") == 2 and control_ok:
                entry = new_entry(domain, "suffix", port or None, "policy", "clients", int(now), self.cfg, result)
                self.when_allowed(("learn",) + job, now, lambda moment: self.learn(entry, moment, breaker=False))
            return
        if kind == "recheck":
            if control_ok:
                result = combine(results)
            else:
                result = {"verdict": "unknown", "reason": "", "why": "SOAX не прошёл проверку после сайта"}
            self.finish_recheck(job, result, now)
            return
        if kind == "list" and control_ok:
            self.finish_list_check(job, results, now)

    # Повторные проверки, список proxy-domain, уборка

    def budget(self, times: collections.deque, limit: int, now: float) -> bool:
        while times and now - times[0] > 3600:
            times.popleft()
        if len(times) >= limit:
            return False
        times.append(now)
        return True

    def prune(self, now: float) -> None:
        """Память службы не растёт с каждым именем, прошедшим через прокси."""
        self.veto = {host: until for host, until in self.veto.items() if until > now}
        self.cooldown = {host: until for host, until in self.cooldown.items() if until > now}
        self.silent = {host: stamps for host, stamps in self.silent.items()
                       if stamps and now - stamps[-1] <= SILENT_WINDOW}
        rules = {entry_rule(entry) for entry in self.document()["entries"]}
        self.hits = {rule: count for rule, count in self.hits.items() if rule in rules}

    def housekeeping(self, now: float) -> None:
        if self.cfg.manual_off_flag.exists():
            return
        self.prune(now)
        try:
            synced = sync_rule_set(self.cfg, self.validate)
        except OSError:
            synced = False
        if synced != (not self.rule_set_lag):
            log("Отказы RU-прокси: rule-set снова совпадает со списком." if synced
                else "Отказы RU-прокси: sing-box не принимает rule-set из списка; действует прежний.")
        self.rule_set_lag = not synced
        document = self.document()
        idle = [entry for entry in document["entries"]
                if max(entry["last_hit_at"], entry["learned_at"]) < now - self.cfg.idle_seconds]
        keys = {entry_key(entry) for entry in idle}
        if idle:
            with contextlib.suppress(ProgramError, OSError):
                mutate(self.cfg, lambda doc: doc.update(entries=[e for e in doc["entries"]
                                                                  if entry_key(e) not in keys]), self.validate)
                log(f"Отказы RU-прокси: убрано записей без соединений за {self.cfg.idle_seconds // DAY} дн: "
                    f"{len(idle)}.")
        # Пока RU-прокси выключен или сторож видит сбои, повторные проверки
        # ждут: удачная «проверка отказа» во время сбоя продлила бы запись на сутки.
        if not self.probe_block(now):
            for entry in document["entries"]:
                if entry["next_check_at"] > now or entry_key(entry) in keys:
                    continue
                names = [entry["name"]] + (["www." + entry["name"]] if entry["match"] == "suffix" else [])
                key = ("recheck",) + entry_key(entry)
                if key in self.pending or not self.budget(self.recheck_times, RECHECKS_PER_HOUR, now):
                    continue
                self.pending.add(key)
                # Отказ по правилам действует на весь пакет: его проверяет
                # отдельный вход; «нет ответа» - вопрос об узле клиентов.
                self.submit_group(key, names, entry["port"] or 443, control=True,
                                  kind="rules" if entry["reason"] == "policy" else "live")
        self.check_list(now, document)
        self.nudge_persist(now)

    def finish_recheck(self, job: tuple, result: dict, now: float) -> None:
        key = job[1:]
        verdict = result.get("verdict")
        if verdict == "refused" and self.probe_block(now):
            verdict = "unknown"

        def change(document: dict) -> str:
            for entry in document["entries"]:
                if entry_key(entry) != key:
                    continue
                if verdict == "refused":
                    entry.update(confirmed_at=int(now), next_check_at=int(now) + self.cfg.recheck_seconds,
                                 ok_streak=0, reason=result.get("reason") or entry["reason"],
                                 evidence=clean_evidence(result))
                    return "confirmed"
                if verdict == "ok":
                    entry["ok_streak"] += 1
                    if entry["ok_streak"] >= OK_STREAK_TO_REMOVE:
                        document["entries"].remove(entry)
                        return "removed"
                entry["next_check_at"] = int(now) + OK_RETRY_SECONDS
                return "retry"
            return "gone"

        with contextlib.suppress(ProgramError, OSError):
            if mutate(self.cfg, change, self.validate) == "removed":
                log("Отказы RU-прокси: 1 сайт снова работает через прокси, запись убрана.")

    def proxy_domain_names(self) -> list[str]:
        try:
            text = (self.cfg.policy_dir / "proxy-domain").read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        names = []
        for line in text.splitlines():
            name = site_name(line.split("#", 1)[0].strip())
            if name:
                names.append(name)
        return names

    def check_list(self, now: float, document: dict) -> None:
        if self.learning_block(now, need_control=False):
            return
        # Файл читается заново: команды probe --sites и check тоже записывают в него
        # проверенные сайты.
        self.checks = read_checks(self.cfg)
        waiting = sum(1 for key in self.pending if key[0] == "list")
        for name in self.proxy_domain_names():
            if waiting >= LIST_CHECKS_PER_TICK:
                break
            if now - float(self.checks.get(name) or 0) < LIST_RECHECK_SECONDS:
                continue
            if protected(self.cfg, document, name, "suffix") or document_covers(document, name) is not None:
                continue
            key = ("list", name)
            if key in self.pending:
                continue
            if not self.budget(self.list_times, LIST_CHECKS_PER_HOUR, now):
                break
            waiting += 1
            self.pending.add(key)
            self.submit_group(key, [name, "www." + name], 443, control=True, kind="rules")

    def finish_list_check(self, job: tuple, results: list[dict], now: float) -> None:
        name = job[1]
        if combine(results).get("verdict") in ("refused", "ok", "down", "no-address"):
            with contextlib.suppress(OSError):
                self.checks = merge_checks(self.cfg, {name: int(now)})
        target = refusal_target(name, results)
        if target is None:
            return
        host, match, result = target
        if result.get("reason") != "policy":
            # «Нет ответа» - только после второй проверки.
            self.delay(("confirm", host, 443, "list-check", host, match), now + CONFIRM_DELAY, [host], 443)
            return
        entry = new_entry(host, match, None, "policy", "list-check", int(now), self.cfg, result)
        self.when_allowed(("learn",) + job, now, lambda moment: self.learn(entry, moment, breaker=False))

    def nudge_persist(self, now: float) -> None:
        """Список не запечатан дольше 6 часов: заново записать рабочий список, чтобы
        служба копии попробовала запечатать пакет ещё раз."""
        if not self.cfg.seal:
            return
        record = read_aux(self.cfg, PERSIST_NAME)
        pending = int(record.get("pending_since") or 0)
        if pending and self.cfg.seal_pending.exists() and now - int(record.get("last_attempt") or 0) >= SEAL_INTERVAL:
            with contextlib.suppress(OSError), state_lock(self.cfg):
                path = self.cfg.path(STATE_NAME)
                text = path.read_text(encoding="utf-8")
                atomic_write(path, text)

    # Состояние

    def status(self, now: float) -> dict:
        while self.infra and now - self.infra[0][0] > 3600:
            self.infra.popleft()
        while self.noname and now - self.noname[0] > 3600:
            self.noname.popleft()
        infra: dict[str, int] = {}
        for _stamp, code in self.infra:
            infra[str(code)] = infra.get(str(code), 0) + 1
        return {
            "version": FORMAT_VERSION,
            "started_at": self.started_at,
            "updated_at": int(now),
            "api": dict(self.api_state),
            "stream": dict(self.stream_state),
            "learning": self.blocked,
            "breaker_until": int(self.breaker_until),
            "capped": self.capped,
            "rule_set_lag": self.rule_set_lag,
            "infra_last_hour": infra,
            "noname_last_hour": len(self.noname),
            "counts": dict(self.counts),
            "hits": dict(self.hits),
            "control": {"ok": self.control["ok"], "at": int(self.control["at"]), "why": self.control["why"]},
        }

    def write_status(self, now: float) -> None:
        with contextlib.suppress(OSError):
            ensure_state_dir(self.cfg)
            write_aux(self.cfg, STATUS_NAME, self.status(now))

    # Цикл

    def wait_event(self, timeout: float) -> None:
        """Ждать событие не дольше timeout: отказ из журнала обрабатывается сразу."""
        try:
            self.inbox.append(self.events.get(timeout=max(0.0, timeout)))
        except queue.Empty:
            pass

    def drain(self, now: float) -> None:
        while True:
            if self.inbox:
                item = self.inbox.popleft()
            else:
                try:
                    item = self.events.get_nowait()
                except queue.Empty:
                    break
            if item[0] == "log":
                self.handle_log_event(item[1], now)
            elif item[0] == "probe":
                self.handle_probe(item[1], item[2], item[3], now, *item[4:])

    def step(self, now: float, poll: bool = True) -> None:
        """Одна итерация главного цикла: события, опрос соединений, решения."""
        self.drain(now)
        if not poll:
            return
        try:
            connections = self.api.connections()
        except ApiError as error:
            if self.api_state["reachable"] or self.api_state["error"] != str(error):
                log(f"Отказы RU-прокси: {error}.")
            self.api_state = {"reachable": False, "error": str(error)}
            return
        if not self.api_state["reachable"]:
            log(f"Отказы RU-прокси: sing-box отвечает на {self.cfg.api}.")
        self.api_state = {"reachable": True, "error": ""}
        self.handle_connections(connections, now)
        if self.waiting:
            self.flush_waiting(now)
        if self.delayed:
            self.run_delayed(now)
        self.blocked = self.learning_block(now, need_control=False)
        if not self.blocked and self.control["ok"] is False and now - self.control["at"] < CONTROL_FRESH:
            self.blocked = f"SOAX не прошёл проверку {self.cfg.control_host}"

    def set_stream(self, connected: bool, error: str) -> None:
        if connected != self.stream_state["connected"]:
            self.stream_state["since"] = int(self.clock())
        self.stream_state.update(connected=connected, error=error)

    def stream_loop(self, stop: threading.Event) -> None:
        delay = 1.0
        while not stop.is_set():
            started = time.monotonic()
            try:
                self.api.stream_logs(stop, self.on_log, lambda: self.set_stream(True, ""))
                error = "поток журнала закрыт"
            except ApiError as failure:
                error = str(failure)
            except (OSError, ValueError) as failure:
                error = f"поток журнала оборван: {failure.__class__.__name__}"
            self.set_stream(False, error)
            self.stream_state["reconnects"] += 1
            if time.monotonic() - started > 60:
                delay = 1.0
            if stop.wait(delay):
                break
            # Не дольше 5 с без потока: пока его нет, отказы по правилам не видны.
            delay = min(5.0, delay * 2)


def command_run(cfg: Config, stop: threading.Event | None = None, detector: Detector | None = None,
                poll_seconds: float = 1.0) -> int:
    if os.geteuid() != 0:
        print("Служба работает от root: ключ clash_api и вход sing-box доступны только root.", file=sys.stderr)
        return 2
    command_restore(cfg)
    stop = stop or threading.Event()
    if threading.current_thread() is threading.main_thread():
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(signum, lambda *_args: stop.set())
    detector = detector or Detector(cfg)
    log("Отказы RU-прокси: служба запущена.")
    stream = threading.Thread(target=detector.stream_loop, args=(stop,), daemon=True)
    stream.start()
    last_status = last_house = last_poll = 0.0
    while not stop.is_set():
        now = detector.clock()
        # Часы перевели назад (синхронизация времени после загрузки): отметки «из
        # будущего» сбрасываются. Иначе до тех пор, пока часы их не догонят, служба
        # не опрашивала бы sing-box, не вела список и не обновляла состояние.
        if last_poll > now or last_house > now or last_status > now:
            last_status = last_house = last_poll = 0.0
        poll = now - last_poll >= poll_seconds
        if poll:
            last_poll = now
        detector.step(now, poll)
        if now - last_house >= HOUSEKEEPING_EVERY:
            last_house = now
            detector.housekeeping(now)
        if now - last_status >= STATUS_EVERY:
            last_status = now
            detector.write_status(now)
        detector.wait_event(max(0.05, poll_seconds - (detector.clock() - last_poll)))
    detector.write_status(detector.clock())
    detector.pool.shutdown(wait=False, cancel_futures=True)
    return 0


# --- Вывод ---


def format_age(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} с"
    if seconds < 5400:
        return f"{seconds // 60} мин"
    if seconds < 172800:
        return f"{seconds // 3600} ч"
    return f"{seconds // 86400} дн"


def format_time(stamp: int) -> str:
    try:
        return time.strftime("%m-%d %H:%M UTC", time.gmtime(int(stamp)))
    except (TypeError, ValueError, OverflowError, OSError):
        return "время неизвестно"


def service_state(name: str) -> str:
    try:
        result = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=10,
                                check=False)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return (result.stdout.strip() or "unknown").splitlines()[0]


def sites_text(count: int) -> str:
    return f"{count} {plural(count, 'сайт', 'сайта', 'сайтов')}"


def singbox_log_problem(cfg: Config) -> str:
    """Журнал sing-box выключен или не подробный: отказов по правилам служба не
    увидит (например, после отката к настройкам без обхода). Пусто - в порядке
    или настройки не читаются."""
    try:
        document = json.loads(cfg.singbox_config.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return ""
    section = document.get("log") if isinstance(document, dict) else None
    if not isinstance(section, dict) or section.get("disabled") or \
            str(section.get("level") or "info") not in ("debug", "trace"):
        return "журнал sing-box выключен: отказы SOAX по правилам не видны"
    return ""


def overview(cfg: Config, now: int, state: str | None = None) -> dict:
    """Сводка для status, report и list: записи, служба, предохранитель, копия."""
    state = state if state is not None else service_state(cfg.service)
    document = load_state(cfg)
    status = read_aux(cfg, STATUS_NAME)
    persist = read_aux(cfg, PERSIST_NAME)
    fresh = state == "active" and now - int(status.get("updated_at") or 0) <= 3 * STATUS_EVERY + 30
    breaker = int(status.get("breaker_until") or 0) > now
    pending_since = int(persist.get("pending_since") or 0) if seal_marker_present(cfg) else 0
    stream = status.get("stream") if isinstance(status.get("stream"), dict) else {}
    stream_since = int(stream.get("since") or status.get("started_at") or now)
    stream_down = fresh and not stream.get("connected") and now - stream_since > STREAM_GRACE_SECONDS
    log_problem = singbox_log_problem(cfg) if state == "active" else ""
    level, phrase, action = "OK", "служба работает", ""
    if state == "active" and cfg.manual_off_flag.exists():
        # RU-прокси выключен командой ru-proxy off: sing-box остановлен нарочно,
        # потока его журнала нет, и это не неисправность. Раньше статус в этом
        # состоянии советовал перезапустить службу и повторить deploy.
        level, phrase = "OK", "RU-прокси выключен вручную: обход отказов ждёт его включения"
    elif state != "active":
        level, phrase = "WARN", f"служба не работает ({state}): отказы SOAX не обходятся"
        action = f"sudo systemctl restart {cfg.service}; если не помогло - kalimera-deploy --resume"
    elif not fresh:
        level, phrase, action = "WARN", "служба давно не обновляла состояние", f"sudo systemctl restart {cfg.service}"
    elif log_problem:
        level, phrase, action = "WARN", log_problem, "kalimera-deploy --resume"
    elif stream_down:
        error = str(stream.get("error") or "нет связи")
        level = "WARN"
        phrase = f"нет потока журнала sing-box ({error}): отказы SOAX по правилам не видны"
        action = f"sudo systemctl restart {cfg.service}; если не помогло - kalimera-deploy --resume"
    elif watch_problem(cfg, now) == WATCH_SILENT:
        # Сторож RU-прокси остановлен или завис: без его свежей проверки служба
        # ничего не запоминает. Раньше итог при этом оставался «OK служба
        # работает», а пауза была видна только в строке «Служба».
        level = "WARN"
        phrase = f"{WATCH_SILENT}: новые отказы SOAX не запоминаются"
        action = f"sudo systemctl restart {cfg.watch_timer}; если не помогло - kalimera-deploy --resume"
    elif breaker:
        level = "WARN"
        phrase = "предохранитель: слишком много новых сайтов за 10 минут, похоже на сбой SOAX, а не на отказ по правилам"
        action = "soax-auto status; ru-proxy status"
    elif status.get("capped"):
        level, phrase = "WARN", f"список заполнен ({cfg.max_entries}): новые сайты не запоминаются"
        action = "ru-proxy refused forget ДОМЕН"
    elif pending_since and now - pending_since > DAY:
        level, phrase = "WARN", "список не сохранён в зашифрованном пакете больше суток"
        action = "sudo kalimera-secretctl seal"
    return {"document": document, "status": status, "state": state, "fresh": fresh, "breaker": breaker,
            "pending_since": pending_since, "level": level, "phrase": phrase, "action": action}


def learning_text(info: dict) -> str:
    if info["state"] != "active":
        return "служба не работает"
    learning = str(info["status"].get("learning") or "")
    return f"пауза: {learning}" if learning else "работает"


def proxy_domain_names(cfg: Config) -> set[str]:
    try:
        text = (cfg.policy_dir / "proxy-domain").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return set()
    return {site_name(line.split("#", 1)[0].strip()) for line in text.splitlines()} - {""}


def entry_rows(cfg: Config, info: dict, now: int) -> list[list]:
    hits = info["status"].get("hits") or {}
    listed = proxy_domain_names(cfg)
    rows = []
    for entry in info["document"]["entries"]:
        rule = {"suffix": "суффикс", "exact": "имя"}[entry["match"]] + (f", :{entry['port']}" if entry["port"] else "")
        mark = " (в proxy-domain)" if entry["name"] in listed else ""
        rows.append([entry["name"] + mark, rule, REASON_WORDS[entry["reason"]], SOURCE_WORDS[entry["source"]],
                     f"{format_age(now - entry['confirmed_at'])} назад", str(int(hits.get(entry_rule(entry), 0)))])
    return rows


LIST_HEADERS = ["Сайт", "Правило", "Причина", "Откуда", "Проверен", "Напрямую"]


def list_lines_plain(cfg: Config, info: dict, now: int) -> list[str]:
    document = info["document"]
    lines = [f"Отказы SOAX: {sites_text(len(document['entries']))} напрямую с ENTRY (автоматический список)"]
    rows = entry_rows(cfg, info, now)
    if rows:
        widths = [max(len(LIST_HEADERS[i]), *(len(row[i]) for row in rows)) for i in range(len(LIST_HEADERS))]
        lines.append("")
        lines.append("  ".join(head.ljust(width) for head, width in zip(LIST_HEADERS, widths)).rstrip())
        lines.append("  ".join("-" * width for width in widths))
        lines += ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows]
        lines.append("")
        lines.append("Напрямую - соединений клиентов по записи с запуска службы.")
    else:
        lines.append("Список пуст: SOAX пока никому не отказывал.")
    lines += detail_lines(cfg, info, now)
    return lines


def detail_lines(cfg: Config, info: dict, now: int) -> list[str]:
    document = info["document"]
    status = info["status"]
    lines = []
    if document["keep_proxy"]:
        lines.append("Оставлены на прокси (keep-proxy): " + ", ".join(document["keep_proxy"]))
    lines.append(f"Служба: {learning_text(info)}")
    infra = status.get("infra_last_hour") or {}
    if infra:
        parts = [f"{rep_text(int(code))}: {count}" for code, count in sorted(infra.items())]
        lines.append("Другие отказы SOAX за час (не запоминаются): " + "; ".join(parts))
    noname = int(status.get("noname_last_hour") or 0)
    if noname:
        lines.append(f"Отказы без имени сайта за час (не запоминаются): {noname}")
    listed = proxy_domain_names(cfg)
    doubled = [entry["name"] for entry in document["entries"] if entry["name"] in listed]
    for name in doubled:
        lines.append(f"{name} в proxy-domain, но SOAX отказывает: идёт напрямую; убрать из списка: "
                     f"proxy-domain del {name}")
    if info["pending_since"]:
        lines.append("Список не сохранён в зашифрованном пакете: сохранит любая команда списков или "
                     "sudo kalimera-secretctl seal")
    lines.append(f"Состояние: {info['phrase']}" + (f"; {info['action']}" if info["action"] else ""))
    return lines


def list_screen(cfg: Config, info: dict, now: int, ui: KalimeraUi) -> list[str]:
    document = info["document"]
    out = ui.header("отказы SOAX: сайты напрямую с ENTRY", "ENTRY")
    rows = entry_rows(cfg, info, now)
    out += ui.section("АВТОМАТИЧЕСКИЙ СПИСОК", sites_text(len(rows)))
    if rows:
        out += ui.table(LIST_HEADERS, rows)
        out += ui.hint("Напрямую - соединений клиентов по записи с запуска службы")
    else:
        out += ["  Список пуст: SOAX пока никому не отказывал."]
    out += ui.section("СЛУЖБА")
    extra = [(line.split(": ", 1) + [""])[:2] for line in detail_lines(cfg, info, now)[:-1]]
    out += ui.rows([(label, value) for label, value in extra], label_width=24)
    box = [f"→ {info['action']}"] if info["action"] else []
    return out + [""] + ui.box(info["level"], f"ru-proxy refused: {info['phrase']}; {sites_text(len(document['entries']))} напрямую", box)


def command_list(cfg: Config, now: int | None = None) -> int:
    now = int(now if now is not None else time.time())
    info = overview(cfg, now)
    ui = KalimeraUi()
    if ui.fancy:
        ui.out(list_screen(cfg, info, now, ui))
    else:
        print("\n".join(list_lines_plain(cfg, info, now)))
    return 0


def command_status(cfg: Config, line: bool, as_json: bool, now: int | None = None) -> int:
    now = int(now if now is not None else time.time())
    info = overview(cfg, now)
    count = len(info["document"]["entries"])
    if as_json:
        print(json.dumps({"entries": count, "level": info["level"], "phrase": info["phrase"],
                          "learning": learning_text(info), "state": info["state"],
                          "names": [entry["name"] for entry in info["document"]["entries"]]},
                         ensure_ascii=False, sort_keys=True))
        return 0
    text = f"Отказы SOAX: {sites_text(count)} напрямую с ENTRY (ru-proxy refused)"
    if info["level"] != "OK":
        text += f"; {info['phrase']}"
    print(text)
    if not line:
        print(f"Служба: {learning_text(info)}")
    return 0


def command_report(cfg: Config, now: int | None = None) -> int:
    """Одна строка для cascade-check: состояние, метка, значение, рекомендация через US."""
    now = int(now if now is not None else time.time())
    info = overview(cfg, now)
    count = len(info["document"]["entries"])
    if info["level"] == "OK":
        label = f"отказы SOAX: {sites_text(count)} напрямую" if count else "отказы SOAX: нет"
        print("\x1f".join(("OK", label, learning_text(info), "")))
    else:
        print("\x1f".join(("WARN", f"отказы SOAX: {info['phrase']}", sites_text(count) + " напрямую",
                           info["action"])))
    return 0


def command_entries(cfg: Config) -> int:
    for entry in load_state(cfg)["entries"]:
        print("\t".join((entry["name"], entry["match"], str(entry["port"] or ""), entry["reason"])))
    return 0


def verdict_text(result: dict) -> str:
    words = {
        "refused": "SOAX отказывает", "ok": "через прокси работает", "down": "сайт не отвечает",
        "no-address": "имя не разрешается",
    }
    if result["verdict"] == "unknown":
        return {"no-answer": "SOAX не ответил", "stopped": "проверка остановлена", "login": "SOAX не принял вход",
                "error": "проверить не удалось"}[unknown_cause(result)]
    if result["verdict"] == "skipped":
        return "уже в автоматическом списке" if result.get("reason") == "listed" else "проверен недавно"
    return words.get(result["verdict"], result["verdict"])


def direct_text(result: dict) -> str:
    return {"ok": "отвечает", "silent": "нет ответа", "closed": "обрыв"}.get(result.get("direct_tls"), "-")


def print_results(results: list[dict], fmt: str, groups: list[list[int]] | None = None,
                  notes: list[str] | tuple = ()) -> None:
    """Вывод проверки. groups - номера результатов одного сайта: по ним итог в тексте."""
    if fmt == "json":
        for result in results:
            print(json.dumps(public_result(result), ensure_ascii=False, sort_keys=True))
        return
    if fmt == "tsv":
        for result in results:
            print("\t".join(str(item).replace("\t", " ") for item in (
                result["host"], result["verdict"], result.get("reason") or "-", result.get("proxy_tls") or "-",
                result.get("direct_tls") or "-", result.get("why") or "-")))
        return
    groups = groups if groups is not None else [[index] for index in range(len(results))]
    summary = summary_text(summary_counts([[results[index] for index in group] for group in groups]))
    ui = KalimeraUi()
    rows = [[result["host"], verdict_text(result), direct_text(result), result.get("why") or ""] for result in results]
    if ui.fancy:
        out = ui.header("проверка сайтов через SOAX", "ENTRY")
        out += ui.section("ПРОВЕРКА", f"{len(rows)}")
        out += ui.table(["Сайт", "Через SOAX", "Напрямую", "Пояснение"], rows)
        out += ["", "  " + summary] + ["  " + note for note in notes]
        ui.out(out)
        return
    for row in rows:
        print(f"{row[0]}: {row[1]}; напрямую: {row[2]}; {row[3]}")
    print(summary)
    for note in notes:
        print(note)


def plan_sites(names: list[str]) -> tuple[list[str], list[list[int]]]:
    """Имена проверки и группы по сайтам: сам домен и www.; повторы убираются."""
    hosts: list[str] = []
    groups: list[list[int]] = []
    for name in dict.fromkeys(names):
        group = []
        for host in site_hosts(name):
            if host not in hosts:
                hosts.append(host)
            group.append(hosts.index(host))
        groups.append(group)
    return hosts, groups


def skipped_results(cfg: Config, hosts: list[str], groups: list[list[int]], now: int) -> dict[int, dict]:
    """--skip-checked: сайт уже в автоматическом списке или проверен за неделю - не проверяется."""
    document = load_state(cfg)
    checks = read_checks(cfg)
    preset: dict[int, dict] = {}
    for group in groups:
        site = hosts[group[0]]
        covered = document_covers(document, site)
        stamp = checks.get(site, 0)
        if covered is not None:
            reason, why = "listed", f"уже в автоматическом списке: {entry_rule(covered)} (ru-proxy refused)"
        elif 0 <= now - stamp < LIST_RECHECK_SECONDS:
            reason, why = "recent", f"проверен службой или командой {format_age(now - stamp)} назад"
        else:
            continue
        for index in group:
            preset[index] = {"host": hosts[index], "port": 443, "verdict": "skipped", "reason": reason,
                             "name_rep": None, "ip_rep": None, "name_tls": "skipped", "proxy_tls": "skipped",
                             "direct_tls": "skipped", "why": why}
    return preset


def record_checks(cfg: Config, hosts: list[str], groups: list[list[int]], results: list[dict], now: int) -> None:
    """Сайты с ответом (работает, сайт не отвечает, имя не разрешается) служба не
    проверяет неделю. Отказ не записывается: его служба должна найти и запомнить сама."""
    updates = {}
    for group in groups:
        result = combine([results[index] for index in group])
        if result["verdict"] in ("ok", "down", "no-address") and site_name(hosts[group[0]]):
            updates[hosts[group[0]]] = now
    if updates:
        with contextlib.suppress(OSError):
            merge_checks(cfg, updates)


def command_probe(cfg: Config, hosts: list[str], port: int, fmt: str, prober=None, sites: bool = False,
                  progress: bool = False, skip_checked: bool = False, stream=None, now: int | None = None) -> int:
    """Проверить имена через SOAX. sites - каждое имя - сайт: проверяются он и
    www.; progress - ход «проверено N из M» в терминал (stderr); skip_checked -
    сайты из автоматического списка и проверенные за неделю не проверяются."""
    names = []
    for host in hosts:
        name = site_name(host) if sites else clean_host(host)
        if not name or (not is_address(name) and "." not in name):
            print(f"Не имя сайта{'' if sites else ' и не адрес'}: {host!r}", file=sys.stderr)
            return 2
        names.append(name)
    if read_login(cfg) is None:
        print("Настройки входа sing-box в SOAX не читаются: проверить через прокси нечем.", file=sys.stderr)
        return 3
    now = int(now if now is not None else time.time())
    if sites:
        targets, groups = plan_sites(names)
    else:
        targets = list(dict.fromkeys(names))
        groups = [[index] for index in range(len(targets))]
    preset = skipped_results(cfg, targets, groups, now) if sites and skip_checked else {}
    run = ProbeRun(cfg, targets, port, prober, groups=groups, preset=preset, stream=stream, progress=progress)
    results = run.run()
    if sites:
        record_checks(cfg, targets, groups, results, now)
    notes = run.notes + ([f"Проверка остановлена: {run.stopped}."] if run.stopped else [])
    print_results(results, fmt, groups, notes)
    return 0


def command_check(cfg: Config, names: list[str], lists: bool, prober=None, now: int | None = None,
                  stream=None) -> int:
    """Проверить сайты (или записи списка, или proxy-domain) и показать вердикты.

    Записи по итогу не меняются: их меняет служба по своим правилам повторной
    проверки и команды forget и keep-proxy.
    """
    now = int(now if now is not None else time.time())
    sites = True
    if names:
        clean = []
        for raw in names:
            name = site_name(raw)
            if not name:
                print(f"Не имя сайта: {raw!r}", file=sys.stderr)
                return 2
            clean.append(name)
        hosts, groups = plan_sites(clean)
    elif lists:
        hosts, groups = plan_sites(sorted(proxy_domain_names(cfg)))
    else:
        sites = False
        hosts, groups = [], []
        for entry in load_state(cfg)["entries"]:
            group = []
            for host in [entry["name"]] + (["www." + entry["name"]] if entry["match"] == "suffix" else []):
                if host not in hosts:
                    hosts.append(host)
                group.append(hosts.index(host))
            groups.append(group)
    if not hosts:
        print("Проверять нечего: автоматический список пуст. Проверить сайт: ru-proxy refused check ДОМЕН")
        return 0
    if read_login(cfg) is None:
        print("Настройки входа sing-box в SOAX не читаются: проверить через прокси нечем.", file=sys.stderr)
        return 3
    run = ProbeRun(cfg, hosts, 443, prober, groups=groups, stream=stream, progress=True)
    results = run.run()
    if sites:
        record_checks(cfg, hosts, groups, results, now)
    notes = run.notes + ([f"Проверка остановлена: {run.stopped}."] if run.stopped else [])
    print_results(results, "text", groups, notes)
    return 0


def parent_entry(document: dict, name: str) -> dict | None:
    """Запись домена выше name (любой порт), под которую name попадает."""
    for entry in document["entries"]:
        if entry["match"] == "suffix" and entry["name"] != name and under(name, entry["name"]) and \
                not any(under(name, kept) for kept in document["keep_proxy"]):
            return entry
    return None


def command_forget(cfg: Config, raw: str) -> int:
    name = site_name(raw)
    if not name:
        print(f"Не имя сайта: {raw!r}", file=sys.stderr)
        return 2

    def change(document: dict) -> int:
        before = len(document["entries"])
        document["entries"] = [entry for entry in document["entries"] if not under(entry["name"], name)]
        return before - len(document["entries"])

    removed = mutate(cfg, change)
    parent = parent_entry(load_state(cfg), name)
    if not removed:
        if parent is not None:
            print(f"Отдельной записи для {name} нет: он идёт напрямую по записи «{entry_rule(parent)}». "
                  f"Убрать её: ru-proxy refused forget {parent['name']}; оставить на прокси только {name}: "
                  f"ru-proxy refused keep-proxy {name}")
            return 0
        print(f"{name} нет в автоматическом списке.")
        return 0
    if parent is not None:
        print(f"{name}: записей убрано {removed}, но сайт по-прежнему идёт напрямую по записи "
              f"«{entry_rule(parent)}». Убрать её: ru-proxy refused forget {parent['name']}")
        return 0
    print(f"{name}: записей убрано {removed}; сайт снова идёт через прокси.")
    print("Если SOAX по-прежнему отказывает, служба запомнит сайт заново после первого отказа. "
          f"Оставить сайт на прокси навсегда: ru-proxy refused keep-proxy {name}")
    return 0


def command_keep(cfg: Config, raw: str, keep: bool, prober=None) -> int:
    name = site_name(raw)
    if not name:
        print(f"Не имя сайта: {raw!r}", file=sys.stderr)
        return 2

    def change(document: dict) -> bool:
        kept = set(document["keep_proxy"])
        if keep:
            if name in kept:
                return False
            kept.add(name)
            # Записи на этом имени и под ним убираются. Запись домена выше
            # остаётся: rule-set исключает из неё это имя (и его поддомены).
            document["entries"] = [entry for entry in document["entries"] if not under(entry["name"], name)]
        else:
            if name not in kept:
                return False
            kept.discard(name)
        document["keep_proxy"] = sorted(kept)
        return True

    changed = mutate(cfg, change)
    if not keep:
        print(f"{name} убран из keep-proxy: если SOAX откажет, сайт пойдёт напрямую с ENTRY." if changed
              else f"{name} нет в keep-proxy.")
        return 0
    if not changed:
        print(f"{name} уже в keep-proxy.")
        return 0
    print(f"{name} в keep-proxy: сайт всегда идёт через прокси, даже если SOAX ему отказывает.")
    document = load_state(cfg)
    parents = [entry for entry in document["entries"] if name in kept_under(entry, document["keep_proxy"])]
    for entry in parents:
        print(f"Запись «{entry_rule(entry)}» остаётся: остальные имена домена идут напрямую, кроме {name}.")
    if read_login(cfg) is not None:
        result = combine(ProbeRun(cfg, site_hosts(name), 443, prober, retry=False, notes=False).run())
        if result["verdict"] == "refused":
            print(f"Внимание: SOAX сейчас отказывает {result['host']}: {result['why']}. Через прокси сайт "
                  f"не откроется. Вернуть обход: ru-proxy refused unkeep {name}")
    return 0


def watch_problem(cfg: Config, now: float) -> str:
    """Что видит сторож RU-прокси; пусто - прокси исправен по его свежей проверке."""
    path = cfg.watch_dir / "failure.count"
    try:
        text = path.read_text(encoding="utf-8").strip()
        mtime = path.stat().st_mtime
    except OSError:
        return "сторож RU-прокси ещё не проверял прокси"
    if now - mtime > cfg.watch_fresh:
        return WATCH_SILENT
    if not text.isdigit() or int(text) > 0:
        return "сторож RU-прокси видит сбои прокси"
    return ""


def cli_learn_times(cfg: Config, now: float) -> list[int]:
    times = read_aux(cfg, CLI_LEARN_NAME).get("times")
    return [int(stamp) for stamp in times if isinstance(stamp, int) and not isinstance(stamp, bool)
            and 0 <= now - stamp <= BREAKER_WINDOW] if isinstance(times, list) else []


def cli_learning_block(cfg: Config, now: float) -> str:
    """Почему команда learn сейчас не записывает; те же условия, что у службы."""
    if cfg.manual_off_flag.exists():
        return "RU-прокси выключен вручную"
    if cfg.disabled_flag.exists():
        return "RU-прокси выключен сторожем (fail-open)"
    problem = watch_problem(cfg, now)
    if problem:
        return problem
    if int(read_aux(cfg, STATUS_NAME).get("breaker_until") or 0) > now:
        return "у службы сработал предохранитель: похоже на сбой SOAX"
    if len(cli_learn_times(cfg, now)) >= cfg.learn_limit:
        return f"командами записано {cfg.learn_limit} сайтов за 10 минут: похоже на сбой SOAX, а не на отказы по правилам"
    return ""


def command_learn(cfg: Config, raw: str, source: str, reason: str, port: int | None, prober=None,
                  now: int | None = None) -> int:
    """Записать сайт, которому SOAX отказывает (из proxy-domain add --force и proxy-trackers).

    Команда не верит чужой проверке: она проверяет сайт сама (сам домен и www.,
    с ожиданием ответа подольше), затем сам SOAX тем же входом, и пишет, только
    если отказ подтвердился, SOAX исправен, RU-прокси включён и сторож не видит
    сбоев. 0 - записан или уже в списке, 1 - не записан (причина в выводе).
    """
    name = site_name(raw)
    if not name:
        print(f"Не имя сайта: {raw!r}", file=sys.stderr)
        return 2
    if name in SECOND_LEVEL_SUFFIXES:
        print(f"{name} - общая зона, а не сайт.", file=sys.stderr)
        return 2
    now = int(now if now is not None else time.time())
    prober = prober or probe_host
    lead = f"{name} не записан в автоматический список"
    block = cli_learning_block(cfg, now)
    if block:
        print(f"{lead}: {block}.")
        return 1
    if read_login(cfg) is None:
        print(f"{lead}: настройки входа sing-box в SOAX не читаются.")
        return 1
    # Отказ по правилам проверяет отдельный вход без сессии, «нет ответа» -
    # вход клиентов; проверка SOAX - тем же входом, что дал отказ.
    run = ProbeRun(cfg, site_hosts(name), port or 443, prober, timeout=CONFIRM_TIMEOUT, retry=False, notes=False)
    results = run.run()
    target = refusal_target(name, results)
    if target is None:
        result = combine(results)
        print(f"{lead}: повторная проверка не подтвердила отказ SOAX ({verdict_text(result)}"
              f"{': ' + result['why'] if result.get('why') else ''}).")
        return 1
    host, match, result = target
    used = result.get("login") or "live"
    control = call_prober(prober, run.login(used), cfg.control_host, cfg.control_port, gate=run.gate, kind=used)
    if control.get("verdict") != "ok":
        print(f"{lead}: SOAX не прошёл проверку {cfg.control_host} - похоже на сбой SOAX, а не на отказ по правилам.")
        return 1
    # Записи proxy-domain действуют и на поддомены: запись домена - тоже, если
    # SOAX отказывает самому домену.
    entry = new_entry(host, match, port, result.get("reason") or reason, source, now, cfg, result)
    outcome = mutate(cfg, lambda document: add_entry(cfg, document, entry))
    if outcome.startswith("protected:"):
        print(f"{host} не записан в автоматический список: {outcome.split(':', 1)[1]}.")
        return 1
    if outcome == "cap":
        print(f"{host} не записан в автоматический список: список заполнен ({cfg.max_entries}).")
        return 1
    if outcome == "covered":
        print(f"{host} уже в автоматическом списке: идёт напрямую с ENTRY (ru-proxy refused).")
        return 0
    with state_lock(cfg):
        write_aux(cfg, CLI_LEARN_NAME, {"times": cli_learn_times(cfg, now) + [now]})
    print(f"{entry_rule(entry)}: записан в автоматический список, идёт напрямую с ENTRY, пока SOAX отказывает "
          "(ru-proxy refused).")
    return 0


def resolve_many(resolver, names: list[str], workers: int = OVERLAP_WORKERS) -> list[list[str]]:
    """Адреса имён параллельно, потоками-демонами: Ctrl+C не ждёт резолвер."""
    results: list[list[str]] = [[] for _name in names]
    pending: queue.Queue = queue.Queue()
    for index in range(len(names)):
        pending.put(index)
    finished: queue.Queue = queue.Queue()

    def work() -> None:
        while True:
            try:
                index = pending.get_nowait()
            except queue.Empty:
                return
            try:
                results[index] = list(resolver(names[index]))
            except Exception:  # noqa: BLE001 - имя без адреса
                results[index] = []
            finished.put(index)

    for _worker in range(max(1, min(workers, len(names)))):
        threading.Thread(target=work, daemon=True).start()
    for _index in range(len(names)):
        finished.get()
    return results


def command_overlap(names: list[str], resolver=None) -> int:
    """Имена, у которых адрес общий с объёмной службой: «имя<TAB>служба<TAB>адрес»."""
    resolver = resolver or system_resolve
    hosts = [name for name in (site_name(item) for item in names) if name]
    references = dict(zip(HEAVY_REFERENCES, resolve_many(resolver, list(HEAVY_REFERENCES))))
    addresses = dict(zip(hosts, resolve_many(resolver, hosts)))
    for host in hosts:
        for reference, known in references.items():
            if under(host, reference) or under(reference, host):
                continue
            common = sorted(set(addresses[host]) & set(known))
            if common:
                print(f"{host}\t{reference}\t{common[0]}")
    return 0


# --- Командная строка ---


def port_value(text: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", text or "") or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError("порт - число от 1 до 65535")
    return int(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ru-proxy refused",
        description="Сайты, которым SOAX отказывает: напрямую с ENTRY.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command")
    for hidden in ("run", "restore", "persist", "report", "entries"):
        commands.add_parser(hidden, help=argparse.SUPPRESS)
    commands.add_parser("list", help="автоматический список и состояние службы")
    status = commands.add_parser("status", help="одна строка состояния")
    status.add_argument("--line", action="store_true")
    status.add_argument("--json", action="store_true")
    probe = commands.add_parser("probe", help="проверить имена через SOAX")
    probe.add_argument("hosts", nargs="+")
    probe.add_argument("--port", type=port_value, default=443)
    probe.add_argument("--sites", action="store_true", help="каждое имя - сайт: проверяются он и www.")
    probe.add_argument("--progress", action="store_true", help="ход проверки в терминал (stderr)")
    probe.add_argument("--skip-checked", action="store_true",
                       help="не проверять сайты из автоматического списка и проверенные за неделю (с --sites)")
    group = probe.add_mutually_exclusive_group()
    group.add_argument("--json", dest="fmt", action="store_const", const="json", default="text")
    group.add_argument("--tsv", dest="fmt", action="store_const", const="tsv")
    check = commands.add_parser("check", help="проверить записи, сайты или proxy-domain")
    check.add_argument("names", nargs="*")
    check.add_argument("--lists", action="store_true")
    for name in ("forget", "keep-proxy", "unkeep"):
        sub = commands.add_parser(name)
        sub.add_argument("name")
    learn = commands.add_parser("learn", help=argparse.SUPPRESS)
    learn.add_argument("name")
    learn.add_argument("--source", choices=SOURCES[1:], required=True)
    learn.add_argument("--reason", choices=REASONS, default="policy")
    learn.add_argument("--port", type=port_value, default=None)
    overlap = commands.add_parser("overlap", help=argparse.SUPPRESS)
    overlap.add_argument("names", nargs="*")
    return parser


def die_by_signal(signum: int) -> None:
    """Завершиться тем же сигналом: вызвавший скрипт bash тоже останавливается."""
    with contextlib.suppress(OSError, ValueError):
        sys.stderr.flush()
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)
    time.sleep(1)
    os._exit(128 + signum)


def interrupt_handler(signum: int, _frame) -> None:
    raise ProbeInterrupted(signum)


PROBING_COMMANDS = ("probe", "check", "learn", "keep-proxy")


def main(argv: list[str] | None = None, config_path: Path = CONFIG_PATH) -> int:
    # Путь к настройкам задаётся только в коде (тестами), а не командной строкой:
    # из настроек берутся путь к ключу clash_api, вход в SOAX и каталог, куда пишет root.
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        args = parser.parse_args(["list"])
    if args.command == "probe" and args.skip_checked and not args.sites:
        parser.error("--skip-checked работает только с --sites")
    if args.command not in PROBING_COMMANDS:
        return dispatch(args, config_path)
    # Проверка через SOAX прерывается первым Ctrl+C (а также SIGTERM и SIGHUP):
    # потоки проверок - демоны, сокеты закрываются, в стандартный вывод ничего не
    # печатается, и процесс завершается тем же сигналом.
    if threading.current_thread() is threading.main_thread():
        for signum in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, interrupt_handler)
    try:
        return dispatch(args, config_path)
    except ProbeInterrupted as interrupt:
        die_by_signal(interrupt.signum)
    except KeyboardInterrupt:
        with contextlib.suppress(OSError, ValueError):
            print("Проверка прервана.", file=sys.stderr, flush=True)
        die_by_signal(signal.SIGINT)
    return 130


def dispatch(args: argparse.Namespace, config_path: Path) -> int:
    if args.command == "overlap":
        return command_overlap(args.names)
    try:
        cfg = load_config(config_path)
    except (OSError, ValueError, KeyError, TypeError) as error:
        if args.command == "restore":
            # Без настроек функция выключена: sing-box запускается как обычно.
            # Испорченные настройки - пустой rule-set, иначе sing-box не запустится.
            return restore_without_config(config_path)
        print(f"Настройки обхода отказов RU-прокси не читаются: {error}", file=sys.stderr)
        return 2
    if args.command == "restore":
        return command_restore(cfg)
    if os.geteuid() != 0:
        print("Команда работает от root: sudo ru-proxy refused", file=sys.stderr)
        return 1
    try:
        if args.command == "run":
            return command_run(cfg)
        if args.command == "persist":
            return command_persist(cfg)
        if args.command == "report":
            return command_report(cfg)
        if args.command == "status":
            return command_status(cfg, args.line, args.json)
        if args.command == "entries":
            return command_entries(cfg)
        if args.command == "list":
            return command_list(cfg)
        if args.command == "probe":
            return command_probe(cfg, args.hosts, args.port, args.fmt, sites=args.sites, progress=args.progress,
                                 skip_checked=args.skip_checked)
        if args.command == "check":
            return command_check(cfg, args.names, args.lists)
        if args.command == "forget":
            return command_forget(cfg, args.name)
        if args.command == "keep-proxy":
            return command_keep(cfg, args.name, True)
        if args.command == "unkeep":
            return command_keep(cfg, args.name, False)
        if args.command == "learn":
            return command_learn(cfg, args.name, args.source, args.reason, args.port)
    except ProgramError as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
