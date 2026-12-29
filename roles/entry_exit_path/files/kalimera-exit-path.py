#!/usr/bin/env python3
"""Переключатель путей до EXIT на ENTRY.

Каскад держит два туннеля: до основного EXIT и до резервного. Скрипт раз в
несколько секунд проверяет оба и решает, в какой из них ведёт маршрут таблицы
EXIT. Проверка - TCP-соединения через сам туннель к нескольким независимым
адресам: туннель считается живым, пока отвечает заданное их число. Одного
свежего handshake мало: он есть и тогда, когда сам EXIT потерял выход в интернет.

Правила:
  * на резервный путь - после нескольких неудачных проверок основного подряд и
    только если резервный отвечает;
  * обратно на основной - когда он непрерывно отвечает заданное время: внешний
    адрес клиентов не должен меняться туда-сюда при каждом сбое связи;
  * если не отвечают оба, маршрут не меняется: пакеты уходят в неработающий
    туннель и теряются, но с адреса ENTRY зарубежный трафик не выходит.

Кроме «отвечает или нет» по каждому пути ведётся счёт проверок, прошедших со
второй попытки, пока путь отвечает: это потери пакетов в туннеле. Минуты, когда
путь не отвечал совсем, считаются отдельно. На выбор пути счёт не влияет, его
показывают exit-path status и cascade-check.

Когда путь не отвечает, переключатель определяет причину - блокировка адреса
сервера, фильтр по протоколу, сбой сервера или потеря им выхода в интернет - и
меняет исходный порт туннеля (раздел "Причина отказа и исходный порт" ниже).

Холодный резерв (cold_standby): туннель пути, который не несёт трафик, закрыт.
О сервере сообщает сердцебиение - TCP-соединение мимо туннеля в случайные
моменты, - а сам туннель открывается для проверки раз в несколько часов, тоже в
случайное время (раздел "Холодный резерв" ниже).

Обратная проверка (reverse_probe): EXIT, который перестал слышать ENTRY,
отправляет на адрес ENTRY короткие запросы. Переключатель считает их правилами
межсетевого экрана, отвечает на них отказом и записывает в отказ пути, дошли ли
запросы и вернулись ли ответы. Это измерение: на выбор пути оно не влияет (раздел
"Обратная проверка" ниже).

Предпочитаемый путь (команда prefer): какой из двух путей обычный, а какой -
резерв. По умолчанию обычный - основной, и правила выше написаны для этого
случая. После exit-path prefer standby роли меняются: трафик идёт через резервный
EXIT и возвращается на него, а основной EXIT становится резервом (раздел
"Предпочитаемый путь" ниже).

Плановые работы (команда works): перед работами на EXIT трафик заранее уходит с
его пути на второй, если тот отвечает, и до конца срока на него не возвращается;
простой пути под работами отказом не считается (раздел "Плановые работы" ниже).

Выход через WARP (команда warp): переключатель раз в минуту узнаёт через туннель,
работает ли WARP на EXIT, и советует перейти туда, где он работает, либо переходит
сам (раздел "Выход через WARP" ниже).

Состояние лежит в /run и после перезагрузки начинается с предпочитаемого пути.
Закрепление пути командой use, предпочитаемый путь, отметка плановых работ и
журнал отказов хранятся в /var/lib и перезагрузку переживают.
"""

from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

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

CONFIG_PATH = Path("/etc/kalimera-exit-path/config.json")
PRIMARY = "primary"
STANDBY = "standby"
THIRD = "third"
# Все имена путей, которые знает программа, по порядку. Какие из них есть в этом
# каскаде, говорят настройки: Config.names. Основной путь есть всегда, к нему -
# один или два резерва.
PATH_NAMES = (PRIMARY, STANDBY, THIRD)
# Слова для причин переключения и для отчётов. Они называют сам путь и сам
# сервер, а не роль: после команды prefer обычным может быть и резервный путь.
PATH_SUBJECT = {PRIMARY: "основной путь", STANDBY: "резервный путь", THIRD: "третий путь"}
SERVER_WORDS = {PRIMARY: "основной EXIT", STANDBY: "резервный EXIT", THIRD: "третий EXIT"}
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
# Счёт потерь ведётся по минутам за последний час; вывод о потерях делается не
# раньше, чем наберётся столько проверок.
QUALITY_MINUTES = 60
QUALITY_MIN_PROBES = 60
# История задержки пути: по минутам за последний час и по часам за сутки. Час
# годится в «обычную задержку», если в нём столько измерений.
LATENCY_HOURS = 24
LATENCY_HOUR_MIN_SAMPLES = 30
REASON_FAILBACK = "основной путь снова устойчиво отвечает"
REASON_DRILL_END = "учебное переключение завершено"
REASON_WORKS_END = "плановые работы закончены"
# Начало причины перехода, который вызвали сами работы: за ним - сервер.
REASON_WORKS_PREFIX = "плановые работы: "
# Срок плановых работ: по умолчанию и наибольший, минут. Срок обязателен:
# забытая отметка перестаёт действовать сама.
WORKS_DEFAULT_MINUTES = 60
WORKS_MAX_MINUTES = 720
WORKS_CLOCK_SLACK_SECONDS = 300
# Начало причины перехода из-за WARP.
REASON_WARP_PREFIX = "выход через WARP: "
REASON_RETEST = "проверка прямого транспорта"
# Проверка пути с трафиком раньше назначенного часа (см. early_retest).
REASON_EARLY_RETEST = "проверка прямого транспорта: на другом сервере он снова работает"
REASON_TRANSPORT_DRILL = "учебный переход на запасной транспорт"
REASON_TRANSPORT_DRILL_END = "учебный переход на запасной транспорт завершён"
IPTABLES = ("iptables", "-w", "10")
# Цепочка, закрывающая прямой транспорт, подключается в начало обеих цепочек.
TRANSPORT_HOOKS = ("INPUT", "OUTPUT")


class Config:
    def __init__(self, document: dict) -> None:
        self.paths: dict[str, dict] = {}
        for item in document["paths"]:
            if item["name"] not in PATH_NAMES:
                raise ValueError(f"неизвестный путь: {item['name']}")
            if item["name"] in self.paths:
                raise ValueError(f"путь задан дважды: {item['name']}")
            self.paths[item["name"]] = item
        # Пути этого каскада по порядку: основной и один или два резерва.
        self.names: tuple[str, ...] = tuple(name for name in PATH_NAMES if name in self.paths)
        if PRIMARY not in self.paths or len(self.names) < 2:
            raise ValueError("нужны основной путь primary и хотя бы один резерв: standby или third")
        self.targets = [(str(host), int(port)) for host, port in document["probe_targets"]]
        self.quorum = int(document["probe_quorum"])
        self.probe_timeout = float(document["probe_timeout_seconds"])
        self.fail_threshold = int(document["fail_threshold"])
        self.failback_seconds = int(document["failback_seconds"])
        self.drill_seconds = int(document.get("drill_seconds", 300))
        # Первый пакет TCP-соединения ядро повторяет через 1 с. Подключение,
        # занявшее столько, прошло со второй попытки: пакет или ответ потерян.
        self.slow_probe_seconds = float(document.get("slow_probe_seconds", 0.9))
        self.loss_warn_percent = float(document.get("loss_warn_percent", 2))
        # Откуда exit-path speed загружает файл через туннель; {bytes} - размер.
        self.speed_url = str(
            document.get("speed_url", "https://speed.cloudflare.com/__down?bytes={bytes}")
        )
        # Уход с пути, который отвечает, но теряет пакеты (см. раздел "Потери"
        # ниже). 0 - выключено: путь меняется, только когда перестал отвечать.
        self.loss_switch_percent = float(document.get("loss_switch_percent", 0))
        self.loss_switch_minutes = int(document.get("loss_switch_minutes", 10))
        self.loss_clean_percent = float(document.get("loss_clean_percent", 1))
        self.loss_return_minutes = int(document.get("loss_return_minutes", 30))
        if self.loss_switch_percent < 0 or self.loss_clean_percent < 0:
            raise ValueError("пороги потерь не могут быть отрицательными")
        if self.loss_switch_percent > 0 and not (
            self.loss_clean_percent < self.loss_switch_percent
            and 2 <= self.loss_switch_minutes <= QUALITY_MINUTES
            and 2 <= self.loss_return_minutes <= QUALITY_MINUTES
        ):
            raise ValueError(
                "уход с теряющего пути: порог чистого пути должен быть ниже порога ухода, "
                "а окна - от 2 до 60 минут"
            )
        self.table = int(document["table"])
        self.state_dir = Path(document["state_dir"])
        self.mode_file = Path(document["mode_file"])
        # Предпочитаемый путь (см. раздел "Предпочитаемый путь" ниже). Файл лежит
        # рядом с закреплением пути; значение читается при загрузке настроек и
        # перед каждой проверкой. prefer_now - команда prefer только что сменила
        # предпочитаемый путь и переводит трафик на него сразу.
        self.prefer_file = self.mode_file.with_name("prefer")
        self.preferred = PRIMARY
        self.prefer_now = False
        # Плановые работы на сервере пути (см. раздел "Плановые работы" ниже):
        # отметка лежит там же; путь под работами читается перед каждой проверкой.
        self.works_file = self.mode_file.with_name("works")
        self.works = ""
        self.hold_file = Path(document["hold_file"]) if document.get("hold_file") else None
        self.dns_via_exit = bool(document.get("dns_via_exit", False))
        # Пересылать зарубежные имена резолверам обоих EXIT, а не одному -
        # действующего пути (см. sync_dns).
        self.dns_both_exits = bool(document.get("dns_both_exits", False))
        # Резолверы каких ещё путей спрашивать вместе с действующим; None - всех.
        # При холодном резерве это пути, туннель которых сейчас открыт и отвечает
        # (см. reserve_resolvers): до резолвера закрытого туннеля запрос не дойдёт.
        self.dns_names: list[str] | None = None
        self.notify_command = [str(part) for part in document.get("notify_command", [])]
        # Сообщения, которые проверка отправит после записи состояния, и срок
        # (time.monotonic), до которого служба успевает их отправить; None - срока
        # нет: команду запустил оператор (см. notify_within).
        self.pending_notices: list[str] = []
        self.notify_deadline: float | None = None
        # Проверку запустил таймер службы (command_tick), а не команда оператора.
        self.scheduled = False
        # Транспорты туннеля (см. раздел "Транспорт" ниже). Работавший транспорт
        # меняется после стольких секунд без ответа; только что выбранному даётся
        # больше: сторож на EXIT открывает его не сразу. Сторожу нужно 75 с
        # молчания прежнего транспорта, и считает он их своими проверками раз в
        # 10 с - до 95 с; затем handshake туннеля и ближайшая проверка здесь. При
        # 110 с запаса не оставалось вовсе, и одна потерянная секунда возвращала бы
        # путь на прежний транспорт.
        self.transport_fail_seconds = int(document.get("transport_fail_seconds", 60))
        self.transport_trial_seconds = int(document.get("transport_trial_seconds", 150))
        # Как часто путь на запасном транспорте проверяет прямой, пока не несёт
        # трафик, и в какой час по UTC это делает путь, который трафик несёт.
        self.transport_retest_seconds = int(document.get("transport_retest_seconds", 1800))
        hour = document.get("transport_retest_hour_utc")
        self.transport_retest_hour = None if hour is None else int(hour)
        # Цепочка межсетевого экрана, которой ENTRY закрывает у себя прямой
        # транспорт пути, пока тот идёт запасным.
        self.transport_chain = str(document.get("transport_chain", "KALIMERA-TRANSIT"))
        # Причина отказа пути и смена исходного порта (см. раздел "Причина отказа"
        # ниже). Без этих ключей оба правила выключены.
        # Неверное значение выключает только своё правило: переключение путей
        # важнее, и из-за опечатки в необязательной настройке оно стоять не должно.
        # Что именно выключено, показывает exit-path status.
        self.problems: list[str] = []
        self.source_port_range: tuple[int, int] | None = None
        ports = document.get("source_port_range") or []
        if ports:
            try:
                low, high = (int(value) for value in ports)
                if not 1024 <= low < high <= 65535:
                    raise ValueError
                self.source_port_range = (low, high)
            except (TypeError, ValueError):
                self.problems.append(
                    "диапазон исходных портов туннеля задан неверно: смена порта выключена"
                )
        self.source_port_after_seconds = int(document.get("source_port_after_seconds", 30))
        self.source_port_retry_seconds = int(document.get("source_port_retry_seconds", 480))
        # Порт, на котором EXIT отвечает отказом только ENTRY и второму EXIT; 0 -
        # причина отказа не определяется.
        self.liveness_port = int(document.get("liveness_port", 0))
        if not 0 <= self.liveness_port <= 65535:
            self.liveness_port = 0
            self.problems.append(
                "порт проверки адреса сервера задан неверно: причина отказа не определяется"
            )
        self.liveness_check_seconds = int(document.get("liveness_check_seconds", 3600))
        # Ответ проверки старше этого срока до начала отказа ничего не доказывает.
        self.liveness_valid_seconds = int(document.get("liveness_valid_seconds", 10800))
        # Запасной транспорт ведёт на тот же адрес сервера и помогает, только когда
        # не проходит сам туннель. Путь, у которого вместе с туннелем молчит и адрес
        # сервера, остаётся на прямом транспорте до этого срока (см. раздел
        # "Транспорт туннеля"). Срок не больше transport_fail_seconds - адрес перед
        # сменой транспорта не проверяется, как раньше.
        self.transport_unreachable_seconds = self._load_seconds(
            document, "transport_unreachable_seconds", 300, self.transport_fail_seconds,
            "срок прямого транспорта при молчащем адресе сервера задан неверно: адрес перед "
            "сменой транспорта не проверяется",
        )
        # Путь с трафиком на запасном транспорте проверяет прямой раньше назначенного
        # часа, когда другой путь вернулся на прямой и отвечает на нём столько секунд
        # подряд (см. early_retest). 0 - только в назначенный час, как раньше.
        # Без настройки ранней проверки нет: она прерывает связь днём, и включает
        # её владелец каскада.
        self.transport_early_retest_seconds = self._load_seconds(
            document, "transport_early_retest_seconds", 0, 0,
            "срок ранней проверки прямого транспорта задан неверно: путь с трафиком "
            "проверяет прямой только в назначенный час",
            zero=True,
        )
        self.diagnosis_after_seconds = int(document.get("diagnosis_after_seconds", 120))
        # Через сколько секунд причина проверяется повторно, пока не подтверждена,
        # и как часто потом.
        self.diagnosis_confirm_seconds = int(document.get("diagnosis_confirm_seconds", 180))
        self.diagnosis_interval_seconds = int(document.get("diagnosis_interval_seconds", 300))
        self.episodes_file = (
            Path(document["episodes_file"]) if document.get("episodes_file") else None
        )
        # Холодный резерв (см. раздел "Холодный резерв" ниже). Без ключа выключен.
        # Сроки - диапазоны: каждый следующий срок выбирается из диапазона заново.
        self.cold_heartbeat_range = (180, 540)
        self.cold_check_range = (7200, 21600)
        self.cold_standby = bool(document.get("cold_standby")) and self._load_cold(document)
        # Что задано в настройках: при холодном резерве оба резолвера нужны только
        # на время, пока действующий путь не отвечает (см. reserve_resolvers).
        self.dns_both_configured = self.dns_both_exits
        if self.cold_standby:
            # Туннель до резолвера отдыхающего пути закрыт: зарубежные имена
            # пересылаются только резолверу пути, который несёт трафик.
            self.dns_both_exits = False
            # Ответ проверки адреса из-за рубежа обновляется вместе с проверкой
            # туннеля отдыхающего пути и не должен устареть до следующей.
            self.liveness_valid_seconds = max(
                self.liveness_valid_seconds, self.cold_check_range[1] + 3600
            )
        # Обратная проверка (см. раздел "Обратная проверка" ниже). Без ключа
        # выключена; неверное значение выключает только её.
        self.reverse: dict | None = None
        if document.get("reverse_probe") is not None:
            self.reverse = self._load_reverse(document["reverse_probe"])
        # Самый быстрый путь (см. раздел "Самый быстрый путь" ниже). fastest - выбор
        # по умолчанию, команда exit-path prefer его меняет; действующий выбор
        # читается перед каждой проверкой (apply_selection). last - путь, который
        # нёс трафик последним: с него режим начинает после перезагрузки ENTRY;
        # boot - туннель, в который служба маршрутизации ставит маршрут после
        # перезагрузки, пока переключатель ещё не работал.
        self.fastest_default = bool(document.get("fastest", False))
        self.fastest = self.fastest_default
        self.last_file = self.mode_file.with_name("last")
        self.boot_file = self.mode_file.with_name("boot")
        self.fast = self._load_fastest(document)
        # Скорость загрузки в выборе самого быстрого пути и начальный выбор (см.
        # раздел "Скорость пути" ниже). Без ключа выключена.
        self.speed_on = bool(document.get("fastest_speed", False))
        self.speed = self._load_speed(document)
        # Правило задержки в выборе пути (там же, latency_step). Без ключа включено;
        # false - выбор решает только скорость, как раньше. Неверное значение
        # выключает правило: о нём говорит exit-path status.
        self.choice_latency = document.get("fastest_choice_latency", True)
        if not isinstance(self.choice_latency, bool):
            self.choice_latency = False
            self.problems.append("правило задержки в выборе пути задано неверно: оно выключено")
        # Выход через WARP (см. раздел "Выход через WARP" ниже). Без ключа правила
        # нет. Режим читается перед каждой проверкой: его меняет команда warp.
        self.warp = self._load_warp(document.get("warp"))
        self.warp_file = self.mode_file.with_name("warp")
        self.warp_log = self.mode_file.with_name("warp-log.json")
        self.warp_mode = "off"
        self.warp_notice = ""
        # Карантин адреса EXIT (см. раздел "Карантин адреса" ниже): записи лежат там
        # же, действующие загружаются перед каждой проверкой.
        self.quarantine_file = self.mode_file.with_name("quarantine.json")
        self.quarantine: dict[str, dict] = {}
        if not self.targets or not (1 <= self.quorum <= len(self.targets)):
            raise ValueError("число ответивших адресов должно быть от 1 до числа адресов")
        if self.fail_threshold < 1 or self.failback_seconds < 0:
            raise ValueError("порог неудач и время возврата заданы неверно")

    def others(self, name: str) -> list[str]:
        """Остальные пути каскада по порядку."""
        return [item for item in self.names if item != name]

    @property
    def reserves(self) -> list[str]:
        """Пути, которые сейчас служат резервом: все, кроме предпочитаемого, по порядку."""
        return self.others(self.preferred)

    @property
    def reserve(self) -> str:
        """Первый резерв после предпочитаемого пути; при двух путях он единственный."""
        return self.reserves[0]

    def interface(self, name: str) -> str:
        return str(self.paths[name]["interface"])

    def label(self, name: str) -> str:
        item = self.paths.get(name)
        if item is None:
            # Сервер отключён от каскада, а запись о нём осталась: в журнале
            # отказов или в последнем переключении.
            return SERVER_WORDS.get(name, name)
        return str(item.get("label", name))

    def transports(self, name: str) -> list[dict]:
        """Транспорты пути по порядку предпочтения; пусто, если транспорт один."""
        items = self.paths[name].get("transports") or []
        return items if len(items) >= 2 else []

    def transport_names(self, name: str) -> list[str]:
        return [str(item["name"]) for item in self.transports(name)]

    def transport(self, name: str, transport: str) -> dict:
        return next(item for item in self.transports(name) if item["name"] == transport)

    def transport_label(self, name: str, transport: str) -> str:
        return str(self.transport(name, transport).get("label", transport))

    def direct_endpoint(self, name: str) -> str:
        """Адрес и порт сервера, куда туннель пути идёт напрямую; пусто, если не задан."""
        items = self.transports(name)
        if items:
            return str(items[0]["endpoint"])
        return str(self.paths[name].get("endpoint") or "")

    def keepalive(self, name: str) -> int:
        """Keepalive туннеля пути из его конфигурации; 0 - переключатель его не трогает."""
        try:
            return max(0, int(self.paths[name].get("keepalive") or 0))
        except (TypeError, ValueError):
            return 0

    def _load_seconds(
        self, document: dict, key: str, default: int, off: int, problem: str, zero: bool = False
    ) -> int:
        """Необязательный срок в секундах; неверное значение выключает только своё правило.

        Границы те же, что проверяет роль: от минуты до часа; zero - допустим и
        ноль. Роль другое значение не пропустит, но config.json могли править
        вручную. Без этих границ срок в миллиард секунд навсегда оставил бы путь
        с молчащим адресом на прямом транспорте, а срок в секунду начинал бы
        раннюю проверку по первому же ответу другого пути.
        """
        raw = document.get(key, default)
        try:
            if isinstance(raw, bool):
                raise ValueError
            value = int(raw)
            if not (60 <= value <= 3600 or (zero and value == 0)):
                raise ValueError
        except (TypeError, ValueError, OverflowError):
            self.problems.append(problem)
            return off
        return value

    def _load_cold(self, document: dict) -> bool:
        """Прочитать сроки холодного резерва; False, если включить его нельзя."""
        try:
            beat = [int(value) for value in document.get("cold_heartbeat_seconds", [180, 540])]
            check = [int(value) for value in document.get("cold_check_seconds", [7200, 21600])]
            if len(beat) != 2 or len(check) != 2:
                raise ValueError
            if not (30 <= beat[0] <= beat[1] and 600 <= check[0] <= check[1]):
                raise ValueError
        except (TypeError, ValueError):
            self.problems.append("сроки холодного резерва заданы неверно: холодный резерв выключен")
            return False
        # Сердцебиение - проверка адреса сервера; закрыть туннель можно, только
        # зная, куда он идёт.
        if self.liveness_port <= 0 or any(
            not self.paths[name].get("server_address") or ":" not in self.direct_endpoint(name)
            for name in self.names
        ):
            self.problems.append(
                "холодному резерву нужны проверка адреса сервера и адрес туннеля каждого "
                "пути: холодный резерв выключен"
            )
            return False
        self.cold_heartbeat_range = (beat[0], beat[1])
        self.cold_check_range = (check[0], check[1])
        return True

    def _load_fastest(self, document: dict) -> dict:
        """Пороги и сроки самого быстрого пути; неверные значения заменяются прежними."""
        values = dict(FASTEST_DEFAULTS)
        try:
            for key, default in FASTEST_DEFAULTS.items():
                raw = document.get(f"fastest_{key}", default)
                if isinstance(raw, bool):
                    raise ValueError
                values[key] = float(raw) if isinstance(default, float) else int(raw)
            if not (
                0 < values["early_loss_percent"] < 100
                and 0 < values["early_latency_percent"] < 1000
                and 0 < values["better_percent"] < 100
                and values["early_latency_ms"] >= 0
                and values["better_ms"] >= 0
                and 2 <= values["loss_minutes"] <= QUALITY_MINUTES
                and 2 <= values["latency_minutes"] <= QUALITY_MINUTES
                and 30 <= values["confirm_seconds"] <= values["measure_seconds"] <= 3600
                and 30 <= values["check_seconds"] <= 900
                and min(values[key] for key in ("calm_seconds", "embargo_seconds")) >= 0
                and min(values[key] for key in ("retry_seconds", "review_seconds")) >= 60
                # Срок удваивается до четырёх раз, а история проверок - час.
                and 0 <= values["probation_minutes"] <= QUALITY_MINUTES // 4
            ):
                raise ValueError
        except (TypeError, ValueError):
            self.problems.append(
                "пороги выбора самого быстрого пути заданы неверно: действуют значения по умолчанию"
            )
            return dict(FASTEST_DEFAULTS)
        return values

    def _load_speed(self, document: dict) -> dict:
        """Пороги скорости пути; неверные значения заменяются прежними."""
        values = dict(SPEED_DEFAULTS)
        try:
            for key, default in SPEED_DEFAULTS.items():
                raw = document.get(f"fastest_speed_{key}", default)
                if isinstance(raw, bool):
                    raise ValueError
                values[key] = float(raw) if isinstance(default, float) else int(raw)
            # Адрес проверки по умолчанию отдаёт до 75 МБ за запрос: на одно
            # соединение приходится не больше 50 МБ.
            if not (
                1 <= values["streams"] <= 8
                and 1 <= values["seconds"] <= 10
                and 20 <= values["limit_megabytes"] <= 50 * values["streams"]
                and 10 <= values["active_minutes"] <= 1440
                and 1 < values["better_ratio"] <= 10
                and values["better_mbit"] >= 0
                and values["enough_mbit"] >= 0
                and (values["choice_minutes"] == 0 or 10 <= values["choice_minutes"] <= 1440)
            ):
                raise ValueError
        except (TypeError, ValueError):
            self.problems.append(
                "пороги скорости в выборе самого быстрого пути заданы неверно: действуют значения "
                "по умолчанию"
            )
            return dict(SPEED_DEFAULTS)
        return values

    def _load_warp(self, document: object) -> dict | None:
        """Прочитать настройки правила WARP; None, если его нет или оно задано неверно."""
        if document is None:
            return None
        try:
            values = {
                "after_seconds": int(document["after_seconds"]),
                "return_seconds": int(document["return_seconds"]),
            }
            if not 120 <= values["after_seconds"] <= values["return_seconds"] <= 86400:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            self.problems.append("выбор пути по WARP задан неверно: он выключен")
            return None
        return values

    def _load_reverse(self, document: object) -> dict | None:
        """Прочитать настройки обратной проверки; None, если включить её нельзя."""
        try:
            if not isinstance(document, dict):
                raise ValueError
            chain = str(document.get("chain", "KALIMERA-REVERSE"))
            port = int(document["port"])
            confirm_port = int(document["confirm_port"])
            quiet = int(document.get("quiet_seconds", 90))
            fast = [int(value) for value in document.get("fast_interval_seconds", [30, 60])]
            slow = [int(value) for value in document.get("slow_interval_seconds", [180, 540])]
            period = int(document.get("tick_seconds", 30))
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,28}", chain) or chain == self.transport_chain:
                raise ValueError
            if not (1 <= port <= 65535 and 1 <= confirm_port <= 65535 and port != confirm_port):
                raise ValueError
            if len(fast) != 2 or len(slow) != 2 or quiet < 1 or period < 1:
                raise ValueError
            if not (1 <= fast[0] <= fast[1] and 1 <= slow[0] <= slow[1]):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            self.problems.append("обратная проверка задана неверно: она выключена")
            return None
        return {
            "chain": chain,
            "port": port,
            "confirm_port": confirm_port,
            # Сроки программы на EXIT: по ним видно, сколько должен длиться отказ,
            # чтобы молчание EXIT что-то значило.
            "quiet_seconds": quiet,
            "fast_interval": (fast[0], fast[1]),
            "slow_interval": (slow[0], slow[1]),
            "tick_seconds": period,
        }


def load_config(path: Path = CONFIG_PATH) -> Config:
    cfg = Config(json.loads(path.read_text(encoding="utf-8")))
    apply_selection(cfg)
    return cfg


def empty_state(names: tuple[str, ...] = (PRIMARY, STANDBY)) -> dict:
    return {
        "active": PRIMARY,
        "since": 0,
        "reason": "",
        "drill_until": 0,
        # На какой путь идёт учебное переключение; пусто - на первый резерв.
        "drill_to": "",
        # Какой путь нёс трафик до учения: в режиме самого быстрого пути трафик
        # возвращается на него.
        "drill_from": "",
        # Самый быстрый путь: идущее сравнение кандидата с действующим путём, когда
        # не подошедшие кандидаты снова пробуются, когда трафик ушёл с каждого пути
        # и когда без холодного резерва следующее плановое сравнение.
        "candidate": None,
        "candidate_retry": {},
        "left": {},
        "next_review": 0,
        # Скорость пути: идущий замер, номер последнего, когда мерить действующий
        # путь, сколько его замеров подряд низкие; начальный выбор пути и был ли
        # режим включён на прошлой проверке.
        "speed_request": None,
        "speed_seq": 0,
        "speed_due": 0,
        "speed_low": 0,
        "initial": None,
        "fastest_on": False,
        # Следующий выбор пути: когда, а после вынужденного ухода - с какого пути
        # ушёл трафик и из-за чего (пусто - плановый выбор).
        "rechoice": None,
        # Чем кончился последний выбор пути: когда и строка для exit-path status.
        "last_choice": None,
        # Испытательный срок: путь -> [сколько раз трафик уходил с него вынужденно,
        # когда в последний раз]; когда действующий путь мерился вне очереди.
        "probation": {},
        "speed_extra_at": 0,
        # Правило задержки в выборе пути: когда трафик последний раз перешёл по
        # этому правилу (0 - особого счёта нет); путь, который тогда взял трафик и
        # паузу за этот переход ещё не получал (пусто - такого нет); путь, на
        # котором трафик стоял, когда особый счёт начался (пусто - счёта нет);
        # пауза правила для путей, не удержавших трафик: путь -> [сколько раз
        # подряд, когда в последний].
        "latency_seat": 0,
        "latency_taker": "",
        "latency_from": "",
        "latency_hold": {},
        # Когда последний раз шёл deploy: сразу после него пути не выбираются и
        # не сравниваются (DEPLOY_SETTLE_SECONDS).
        "held_at": 0,
        # Трафик стоит на резервном пути после учения или плановых работ, а не
        # из-за потерь.
        "drill_return": False,
        # Плановые работы: путь и срок, какими их видела последняя проверка, и
        # ждёт ли трафик планового увода с этого пути (отметка появилась, а
        # трафик ещё на нём).
        "works": "",
        "works_until": 0,
        "works_pending": False,
        # Трафик с пути увели именно плановые работы, а не отказ или потери.
        "works_moved": False,
        # Выход через WARP: данный за этот перебой совет, путь, с которого трафик
        # ушёл из-за WARP, и когда снова открывать туннели холодного резерва.
        "warp_advice": None,
        "warp_left": "",
        "warp_wake_at": 0,
        "paths": {
            name: {
                "fail": 0,
                "healthy_since": None,
                "reached": None,
                "checked": 0,
                "rtt_ms": None,
                "quality": [],
                # Транспорт туннеля: какой выбран, с какого времени, отвечал ли путь
                # с тех пор, когда начались неудачи и когда проверять прямой.
                "transport": None,
                "transport_since": 0,
                "transport_ok": True,
                "fail_since": None,
                "retest_at": 0,
                "retest_now": False,
                "transport_drill_until": 0,
                # Какой транспорт проверяет учение и с какого путь ушёл проверять
                # прямой (choose_transport).
                "transport_drill": "",
                "retest_from": "",
                # Когда проверка адреса сервера напрямую в последний раз молчала,
                # пока путь не отвечал на прямом транспорте (молчанием считаются
                # две проверки подряд), и когда молчала последняя, если после неё
                # адрес ещё не отвечал; когда путь ушёл с прямого транспорта, на
                # котором работал; когда путь с трафиком в последний раз прерывал
                # связь проверкой прямого: ранней, плановой или по команде.
                "address_silent_at": 0,
                "address_miss_at": 0,
                "direct_lost_at": 0,
                "early_retest_at": 0,
                # Адрес прямого транспорта, с которым путь работал: по его смене
                # видно, что сервер заменён.
                "direct_endpoint": None,
                # Исходный порт туннеля, заданный переключателем, когда, и до какого
                # времени не повторять неудавшуюся смену.
                "source_port": None,
                "port_changed_at": 0,
                "port_retry_at": 0,
                # До какого времени идёт плановая проверка прямого транспорта.
                "trial_until": 0,
                # Проверки адреса сервера из России и из-за рубежа: к какому адресу
                # относятся, когда следующая проверка впрок, чем ответили последние
                # и когда каждая в последний раз ответила (0 - молчит).
                "evidence_address": None,
                "address_check_due": 0,
                "address_answers": None,
                "direct_ok_at": 0,
                "outside_ok_at": 0,
                # Последняя проверка причины текущего отказа, подтверждённая
                # причина, о какой уже сообщено, и сам отказ.
                "diagnosis": None,
                "confirmed": None,
                "diagnosis_notified": "",
                "notice_retry_at": 0,
                "episode": None,
                # Холодный резерв. Закрыт ли туннель сейчас, зачем открыт и когда
                # открыт в последний раз.
                "cold": False,
                "warm_reason": "",
                "woken_at": 0,
                # Проверка туннеля: до какого времени идёт, запрошена ли командой, до
                # какого времени туннель открыт командой, когда следующая, когда и
                # чем кончилась последняя, сколько проверок подряд не прошли.
                "check_until": 0,
                "check_now": False,
                "hold_until": 0,
                "check_due": 0,
                "check_at": 0,
                "check_ok": None,
                "check_failures": 0,
                # Сердцебиение: когда следующее, когда и чем ответило последнее
                # (None - ещё не было), сколько раз подряд молчало.
                "beat_due": 0,
                "beat_at": 0,
                "beat_ok": None,
                "beat_misses": 0,
                # Обратная проверка: к какому адресу сервера относятся отметки и
                # когда от него в последний раз пришёл запрос каждого вида - на порт
                # запроса и на порт подтверждения, по TCP и по UDP (0 - не приходил).
                "reverse_address": None,
                "reverse_tcp_probe_at": 0,
                "reverse_udp_probe_at": 0,
                "reverse_tcp_confirm_at": 0,
                "reverse_udp_confirm_at": 0,
                # Задержка: по минутам за час и по часам за сутки, записи
                # [время, измерений, сумма мс]; измерение последней проверки
                # [время, ответил, задержка мс или -1, подключений, из них с потерей];
                # началась ли идущая проверка туннеля по расписанию.
                "latency": [],
                "latency_hours": [],
                "sample": None,
                "check_planned": False,
                # Скорость загрузки: замеры [время, кбит/с, прошла ли загрузка] и по
                # часам за сутки [час, замеров, сумма кбит/с] - только прошедшие.
                "speed": [],
                "speed_hours": [],
                # Выход через WARP: последний ответ (on, off или пусто), когда он
                # получен, с какого времени WARP не работает, когда в последний раз
                # не работал и когда спросить снова.
                "warp": "",
                "warp_at": 0,
                "warp_off_since": 0,
                "warp_off_at": 0,
                "warp_due": 0,
            }
            for name in names
        },
        "last_switch": None,
        # Время последней проверки и стоят ли на ENTRY правила, закрывающие туннель.
        "tick_at": 0,
        "closed": False,
        # Обратная проверка: имя цепочки, которую переключатель создал на ENTRY
        # (пусто - цепочки нет), её правила и не удалось ли их применить.
        "reverse_chain": "",
        "reverse_rules": [],
        "reverse_failed": False,
    }


def read_state(cfg: Config) -> dict:
    state = empty_state(cfg.names)
    # Пока состояния нет (после перезагрузки), трафик идёт предпочитаемым путём; если
    # его адрес в карантине - первым из остальных.
    resting = read_quarantine(cfg)
    state["active"] = next(
        (name for name in (cfg.preferred, *cfg.names) if name not in resting), cfg.preferred
    )
    try:
        saved = json.loads((cfg.state_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return state
    # Путь из состояния, которого в каскаде больше нет (сервер отключён): состояние
    # начинается заново.
    if not isinstance(saved, dict) or saved.get("active") not in cfg.names:
        return state
    for key in (
        "active", "since", "reason", "drill_until", "drill_return", "last_switch",
        "tick_at", "closed", "reverse_chain", "reverse_rules", "reverse_failed",
        "works", "works_until", "works_pending", "works_moved", "drill_to", "drill_from",
        "candidate", "candidate_retry", "left", "next_review",
        "speed_request", "speed_seq", "speed_due", "speed_low", "initial", "fastest_on",
        "rechoice", "held_at", "last_choice", "probation", "speed_extra_at",
        "latency_seat", "latency_taker", "latency_from", "latency_hold",
        "warp_advice", "warp_left", "warp_wake_at",
    ):
        if key in saved:
            state[key] = saved[key]
    for name in cfg.names:
        entry = (saved.get("paths") or {}).get(name)
        if isinstance(entry, dict):
            state["paths"][name].update(
                {key: entry[key] for key in state["paths"][name] if key in entry}
            )
    if cfg.fastest:
        cfg.preferred = home_path(cfg, state)
    return state


def atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8")
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def write_state(cfg: Config, state: dict) -> None:
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(cfg.state_dir / "state.json", json.dumps(state, ensure_ascii=False) + "\n")
    # Отдельный файл с именем интерфейса читают скрипт маршрутизации, сторож
    # RU-прокси и awg-health: им не нужен разбор JSON.
    atomic_write(cfg.state_dir / "active", cfg.interface(state["active"]) + "\n")
    # Туннели путей холодного резерва, которые не несут трафик и на последней
    # проверке отвечали, и путей в карантине: awg-health не ждёт от них свежего
    # рукопожатия.
    resting = [
        cfg.interface(name)
        for name in cfg.names
        if name != state["active"]
        and (name in cfg.quarantine or (cfg.cold_standby and int(state["paths"][name]["fail"]) == 0))
    ]
    atomic_write(cfg.state_dir / "resting", "".join(f"{item}\n" for item in resting))
    write_boot(cfg, state)


def write_boot(cfg: Config, state: dict) -> None:
    """Запомнить туннель, в который ставить маршрут после перезагрузки ENTRY.

    Предпочитаемый путь, а в режиме самого быстрого пути и пока адрес
    предпочитаемого в карантине - тот, что несёт трафик.
    Файл читают служба маршрутизации, awg-health и awg-self-heal, пока
    переключатель после перезагрузки ещё не работал. Пишется, только когда
    меняется.
    """
    carries = cfg.fastest or cfg.preferred in cfg.quarantine
    wanted = cfg.interface(state["active"] if carries else cfg.preferred)
    try:
        current = cfg.boot_file.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        current = ""
    if current == wanted:
        return
    try:
        cfg.boot_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_write(cfg.boot_file, wanted + "\n")
    except OSError:
        log("файл пути после перезагрузки записать не удалось")


def read_mode(cfg: Config) -> str:
    try:
        value = cfg.mode_file.read_text(encoding="utf-8").strip()
    except OSError:
        return "auto"
    return value if value in cfg.names else "auto"


def write_mode(cfg: Config, mode: str) -> None:
    if mode == "auto":
        cfg.mode_file.unlink(missing_ok=True)
        return
    cfg.mode_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(cfg.mode_file, mode + "\n")


# --- Предпочитаемый путь ---
#
# У переключателя две роли: обычный путь, по которому трафик идёт, пока всё
# исправно, и на который он возвращается, и резерв, куда трафик уходит при отказе
# и который отдыхает в холодном резерве. По умолчанию обычный путь - основной
# EXIT. Команда exit-path prefer standby меняет роли местами: обычным становится
# резервный EXIT, резервом - основной. Нужно это, когда серверы неравноценны:
# например, выход через WARP работает только на резервном.
#
# Это не закрепление пути (exit-path use): автоматика работает как прежде, и при
# отказе предпочитаемого пути трафик уходит на второй и возвращается обратно по
# тем же правилам и срокам. Меняется только то, какой путь считается обычным:
#
#   * правила выбора пути (decide), возврат, уход из-за потерь, сравнение
#     транспортов и учебное переключение - оно идёт на резерв;
#   * холодный резерв: отдыхает путь, который не несёт трафик, то есть резерв;
#   * замечание «трафик идёт через резервный EXIT» в exit-path status и
#     cascade-check: при предпочитаемом резервном EXIT это обычное состояние, а
#     замечанием становится трафик на основном.
#
# Имена путей, подписи серверов, состояние и журнал отказов остаются прежними:
# основной EXIT по-прежнему называется основным, записи не переименовываются.
#
# Команда prefer переводит трафик на новый предпочитаемый путь сразу, как учебное
# переключение, если путь отвечает сейчас: он не отказывал, и ждать срока
# возврата незачем. Если не отвечает, действует обычное правило возврата.


def read_prefer(cfg: Config) -> str:
    """Предпочитаемый путь; без файла или с неверным значением - основной."""
    try:
        value = cfg.prefer_file.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        # ValueError - файл не в UTF-8: повреждён или записан вручную иначе.
        return PRIMARY
    return value if value in cfg.names else PRIMARY


def write_prefer(cfg: Config, name: str) -> None:
    """Записать выбор: имя пути или auto. Выбор по умолчанию хранится отсутствием файла."""
    if name == (SELECTION_AUTO if cfg.fastest_default else PRIMARY):
        cfg.prefer_file.unlink(missing_ok=True)
        return
    cfg.prefer_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(cfg.prefer_file, name + "\n")


def read_selection(cfg: Config) -> tuple[bool, str]:
    """Действующий выбор: самый быстрый путь или нет, и названный путь (пусто - не назван)."""
    try:
        value = cfg.prefer_file.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        value = ""
    if value in cfg.names:
        return False, value
    if value == SELECTION_AUTO:
        return True, ""
    return cfg.fastest_default, ""


def read_last(cfg: Config) -> str:
    """Путь, который нёс трафик последним; пусто, если неизвестен."""
    try:
        value = cfg.last_file.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return ""
    return value if value in cfg.names else ""


def write_last(cfg: Config, name: str) -> None:
    try:
        cfg.last_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_write(cfg.last_file, name + "\n")
    except OSError:
        log("файл последнего пути записать не удалось")


def apply_selection(cfg: Config) -> None:
    """Прочитать выбор перед проверкой или командой.

    В режиме самого быстрого пути обычного пути нет: до чтения состояния им
    считается путь, который нёс трафик последним, после - тот, что несёт сейчас
    (read_state, home_path).
    """
    cfg.fastest, named = read_selection(cfg)
    cfg.preferred = named or (read_last(cfg) if cfg.fastest else "") or PRIMARY


def home_path(cfg: Config, state: dict) -> str:
    """Обычный путь в режиме самого быстрого пути.

    Тот, что несёт трафик; во время учения - тот, что нёс его до учения: на него
    трафик вернётся.
    """
    source = str(state.get("drill_from") or "")
    if source in cfg.names and (int(state.get("drill_until") or 0) or state.get("drill_return")):
        return source
    return state["active"]


def prefer_text(cfg: Config) -> str:
    """Предпочитаемый путь для строк состояния: сервер и команда, которой он назначен."""
    return f"{cfg.label(cfg.preferred)} (exit-path prefer {cfg.preferred})"


def prefer_reason(name: str) -> str:
    return f"{SERVER_WORDS[name]} назначен предпочитаемым путём командой exit-path prefer {name}"


def failback_reason(name: str) -> str:
    """Причина возврата на обычный путь; для основного совпадает с REASON_FAILBACK."""
    return f"{PATH_SUBJECT[name]} снова устойчиво отвечает"


# --- Плановые работы ---
#
# Перед работами на EXIT (перезагрузка, обновление, правка настроек) трафик
# заранее уводится с его пути: одно запланированное переключение вместо обрыва на
# то время, пока переключатель замечает отказ. Отметка работ называет путь и срок.
# Пока срок не вышел:
#
#   * трафик уходит с этого пути, если второй путь отвечает, и не возвращается на
#     него ни по сроку возврата, ни из-за потерь, ни учебным переключением;
#   * если второй путь перестал отвечать, а путь под работами отвечает, трафик
#     идёт на него: отметка - не закрепление, без выхода каскад не остаётся.
#     Обратно на второй путь он уходит, когда тот устойчиво отвечает, как при
#     обычном возврате, - иначе трафик метался бы между путями;
#   * простой пути под работами отказом не считается: причина не определяется,
#     записи в журнале отказов и сообщения нет, исходный порт туннеля не меняется.
#
# Срок обязателен: забытая отметка перестаёт действовать сама, и выбор пути
# возвращается к обычным правилам. Закрепление пути командой use сильнее отметки.
# Трафик, который работы увели, возвращается на обычный путь как после учения:
# когда тот устойчиво отвечает; проверка потерь для этого не нужна.
#
# В режиме самого быстрого пути обычного пути нет. Работы уводят трафик на самый
# быстрый из отвечающих путей (fastest_order), а после работ, с которых его увели,
# пути выбираются заново, как при включении режима (начальный выбор). Без замеров
# скорости трафик возвращается на путь, который нёс его до работ, как после учения;
# если тот отказал, возврат не ждётся.


def read_works(cfg: Config, now: int) -> tuple[str, int]:
    """Путь, на сервере которого идут плановые работы, и их срок; ("", 0) - работ нет.

    Отметка с истёкшим сроком, неверная или записанная вручную иначе не действует.
    """
    try:
        words = cfg.works_file.read_text(encoding="utf-8").split()
    except (OSError, ValueError):
        return "", 0
    if len(words) != 2 or words[0] not in cfg.names or not re.fullmatch(r"[0-9]{1,12}", words[1]):
        return "", 0
    until = int(words[1])
    # Срок дальше наибольшего не действует: так выглядит отметка, записанная при
    # убежавших вперёд часах ENTRY, и без этой границы она держалась бы сутками.
    if not now < until <= now + WORKS_MAX_MINUTES * 60 + WORKS_CLOCK_SLACK_SECONDS:
        return "", 0
    return words[0], until


def write_works(cfg: Config, name: str, until: int) -> None:
    if not name:
        cfg.works_file.unlink(missing_ok=True)
        return
    cfg.works_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(cfg.works_file, f"{name} {until}\n")


def planned_silence(cfg: Config, state: dict, name: str) -> bool:
    """Молчит ли путь намеренно: на его сервере идут плановые работы, и трафика он не несёт.

    То же - путь, адрес которого в карантине.

    Пока трафик идёт через сервер под работами (второй путь отказывал), его отказ
    настоящий: он записывается в журнал, а транспорт туннеля и исходный порт
    меняются, как у любого пути с трафиком.
    """
    return state.get("active") != name and (
        bool(cfg.works) and cfg.works == name or name in cfg.quarantine
    )


def other_words(cfg: Config, two: str, more: str) -> str:
    """Слова о других путях: при двух путях другой путь один, и он называется вторым."""
    return two if len(cfg.names) == 2 else more


def works_text(cfg: Config, name: str, until: int, now: int) -> str:
    """Строка состояния о плановых работах: сервер, сколько осталось, как закончить."""
    return (
        f"{cfg.label(name)}, ещё {format_age(max(0, until - now))}; трафик на него не "
        f"переводится, пока {other_words(cfg, 'второй путь', 'другой путь')} отвечает. "
        "Закончить: exit-path works off"
    )


def probe_target(interface: str, host: str, port: int, timeout: float) -> float | None:
    """Открыть TCP-соединение через указанный интерфейс и сразу закрыть его.

    Возвращает время подключения в секундах; None, если адрес не ответил.
    """
    started = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.setsockopt(
                socket.SOL_SOCKET, SO_BINDTODEVICE, interface.encode("ascii") + b"\0"
            )
            connection.settimeout(timeout)
            connection.connect((host, port))
    except OSError:
        return None
    return time.monotonic() - started


def probe_path(cfg: Config, name: str) -> list[float | None]:
    """Время подключения к каждому проверочному адресу через туннель этого пути."""
    interface = cfg.interface(name)
    if not Path("/sys/class/net", interface).exists():
        return [None] * len(cfg.targets)
    with ThreadPoolExecutor(max_workers=len(cfg.targets)) as pool:
        return list(
            pool.map(
                lambda target: probe_target(interface, target[0], target[1], cfg.probe_timeout),
                cfg.targets,
            )
        )


def quality_items(history: object, now: int) -> list[list[int]]:
    """Записи счёта за последний час.

    Запись: [минута, проверок при отвечающем пути, из них с потерей, проверок,
    когда путь не отвечал совсем]. Записи прежней версии из трёх чисел
    отбрасываются: в них минуты отказа пути считались потерями.
    """
    minute = now // 60
    kept: list[list[int]] = []
    if not isinstance(history, list):
        return kept
    for item in history:
        if (
            isinstance(item, list)
            and len(item) == 4
            and all(isinstance(value, int) for value in item)
            and minute - QUALITY_MINUTES < item[0] <= minute
        ):
            kept.append(item)
    return kept


def quality_counts(entry: dict, now: int) -> tuple[int, int, int]:
    """Проверки пути за последний час: при отвечающем пути, из них с потерей,
    и проверки, когда путь не отвечал совсем."""
    items = quality_items(entry.get("quality"), now)
    return (
        sum(item[1] for item in items),
        sum(item[2] for item in items),
        sum(item[3] for item in items),
    )


def path_is_lossy(cfg: Config, entry: dict, now: int) -> bool:
    total, lost, _down = quality_counts(entry, now)
    return total >= QUALITY_MIN_PROBES and lost * 100 >= cfg.loss_warn_percent * total


def record_probe(
    state: dict, name: str, times: list[float | None], cfg: Config, now: int
) -> None:
    entry = state["paths"][name]
    answered = [value for value in times if value is not None]
    entry["reached"] = len(answered)
    entry["checked"] = now
    if len(answered) >= cfg.quorum:
        entry["fail"] = 0
        entry["fail_since"] = None
        entry["transport_ok"] = True
        if entry["healthy_since"] is None:
            entry["healthy_since"] = now
    else:
        if int(entry["fail"]) == 0:
            entry["fail_since"] = now
        entry["fail"] = int(entry["fail"]) + 1
        entry["healthy_since"] = None
    # Задержка пути - самое быстрое подключение без повторной отправки.
    clean = [value for value in answered if value < cfg.slow_probe_seconds]
    if clean:
        entry["rtt_ms"] = int(min(clean) * 1000)
    # Измерение этой проверки для сравнения путей и история задержки.
    reached = len(answered) >= cfg.quorum
    tick_ms = int(min(clean) * 1000) if clean else None
    entry["sample"] = [now, int(reached), -1 if tick_ms is None else tick_ms, len(times), len(times) - len(clean)]
    if reached and tick_ms is not None:
        minute, hour = now // 60, now // 3600
        entry["latency"] = add_to_bucket(
            bucket_items(entry.get("latency"), minute, QUALITY_MINUTES), minute, tick_ms
        )
        entry["latency_hours"] = add_to_bucket(
            bucket_items(entry.get("latency_hours"), hour, LATENCY_HOURS), hour, tick_ms
        )
    # Плановая проверка прямого транспорта прерывает путь намеренно. Молчание за
    # её время в счёт потерь не идёт: иначе 15 проверок без ответа давали бы 25%
    # «потерь» за десять минут, и правило ухода с теряющего пути уводило бы
    # трафик с исправного пути вслед за каждой ночной проверкой.
    if len(answered) < cfg.quorum and trial_silence(entry, now):
        return
    # Потери считаются только пока путь отвечает. Проверка, на которой путь не
    # ответил совсем, - отказ: его показывает счётчик неудач. Найдено на рабочем
    # каскаде: пока deploy настраивал новый резервный EXIT, туннель на ENTRY уже
    # был, но не отвечал, и шесть минут установки дали «23% потерь» на час.
    if len(answered) >= cfg.quorum:
        sample = [len(times), len(times) - len(clean), 0]
    else:
        sample = [0, 0, len(times)]
    history = quality_items(entry.get("quality"), now)
    minute = now // 60
    if history and history[-1][0] == minute:
        last = history[-1]
        history[-1] = [minute, last[1] + sample[0], last[2] + sample[1], last[3] + sample[2]]
    else:
        history.append([minute, *sample])
    entry["quality"] = history


def path_is_healthy(state: dict, name: str) -> bool:
    entry = state["paths"][name]
    return entry["healthy_since"] is not None and int(entry["fail"]) == 0


# --- Потери ---
#
# Путь может отвечать и при этом терять пакеты: проверки проходят со второй
# попытки, а скорость через него падает в разы. По умолчанию на выбор пути это не
# влияет. Если задан loss_switch_percent, действует ещё одно правило:
#
#   * трафик уходит с пути, когда за loss_switch_minutes доля проверок с потерей
#     на нём не ниже порога, а другой путь всё это время отвечал и чист
#     (не выше loss_clean_percent);
#   * обратно на основной - только когда он чист в течение loss_return_minutes:
#     иначе трафик вернулся бы сразу, ведь теряющий путь «устойчиво отвечает».
#
# Каждый переход меняет внешний адрес клиентов и обрывает их соединения, поэтому
# окна длинные, а возврат строже ухода. Найдено на рабочем каскаде: основной путь
# несколько часов терял до 7,6% проверок при чистом резервном, и переключатель
# ничего не делал.


def window_counts(entry: dict, now: int, minutes: int) -> tuple[int, int, int, int]:
    """Проверки пути за последние minutes минут.

    Возвращает число минут с данными, проверки при отвечающем пути, из них с
    потерей, и проверки, когда путь не отвечал совсем.
    """
    minute = now // 60
    items = [item for item in quality_items(entry.get("quality"), now) if item[0] > minute - minutes]
    return (
        len(items),
        sum(item[1] for item in items),
        sum(item[2] for item in items),
        sum(item[3] for item in items),
    )


def loss_share(entry: dict, now: int, minutes: int) -> float | None:
    """Доля проверок с потерей за окно в процентах; None, пока окно не заполнено.

    Проверка, на которую путь не ответил совсем, считается потерянной целиком:
    путь, который то и дело замолкает на одну проверку, хуже теряющего пакеты.
    """
    covered, total, lost, down = window_counts(entry, now, minutes)
    # Данные должны быть за каждую минуту окна: после перезагрузки ENTRY или
    # простоя переключателя по обрывку истории о потерях не судят.
    if covered < minutes or total + down < QUALITY_MIN_PROBES:
        return None
    return (lost + down) * 100 / (total + down)


def path_is_clean(cfg: Config, state: dict, name: str, now: int, minutes: int) -> bool:
    """Путь всё окно отвечал, и доля потерь на нём не выше порога чистого пути."""
    if not path_is_healthy(state, name):
        return False
    covered, total, lost, down = window_counts(state["paths"][name], now, minutes)
    if covered < minutes or total < QUALITY_MIN_PROBES or down:
        return False
    return lost * 100 <= cfg.loss_clean_percent * total


def loss_move_reason(cfg: Config, state: dict, active: str, other: str, now: int) -> str:
    """Причина увести трафик с пути active из-за потерь; пусто, если причины нет."""
    if cfg.loss_switch_percent <= 0:
        return ""
    share = loss_share(state["paths"][active], now, cfg.loss_switch_minutes)
    if share is None or share < cfg.loss_switch_percent:
        return ""
    # Уходить есть смысл только на путь, который заведомо лучше: чистый и не на
    # запасном транспорте, если этот идёт прямым.
    if transport_rank(cfg, state, other) > transport_rank(cfg, state, active):
        return ""
    if not path_is_clean(cfg, state, other, now, cfg.loss_switch_minutes):
        return ""
    return (
        f"{PATH_SUBJECT[active]} теряет пакеты: за {cfg.loss_switch_minutes} мин "
        f"{format_number(share)}% проверок прошли со второй попытки или без ответа"
    )


def primary_may_return(cfg: Config, state: dict, now: int) -> bool:
    """Можно ли вернуть трафик на обычный путь с точки зрения потерь.

    Обычный путь - предпочитаемый, по умолчанию основной: отсюда имя функции.
    Считаются только проверки, на которые путь отвечал: после отказа сервера
    минуты отказа возврат не задерживают, как и раньше.
    """
    if cfg.loss_switch_percent <= 0:
        return True
    _covered, total, lost, _down = window_counts(
        state["paths"][cfg.preferred], now, cfg.loss_return_minutes
    )
    return total >= QUALITY_MIN_PROBES and lost * 100 <= cfg.loss_clean_percent * total


# --- Выход через WARP ---
#
# На EXIT зарубежный трафик выходит через WARP. Когда WARP там не отвечает, сторож
# на EXIT сам возвращает прямой выход: связь есть, но сайты видят адрес сервера.
# ENTRY об этом не знал и вёл трафик по-прежнему, хотя на другом EXIT WARP работал.
#
# Раз в минуту ENTRY через туннель пути, который проверяется, открывает
# проверочную страницу Cloudflare: она говорит, пришёл ли запрос через WARP. Нет
# ответа - нет и вывода. Порядок выбора: путь отвечает и не теряет пакеты, затем
# выход через WARP, затем скорость. Правило:
#
#   * трафик уходит с пути, где WARP не работает дольше warp_after_seconds, на путь,
#     где он работает; на запасной транспорт и на теряющий пакеты путь - не уходит;
#   * на путь, где WARP не работает или заработал недавно (warp_return_seconds),
#     трафик с работающего WARP не переходит ни возвратом, ни ради скорости. Отказ
#     и потери сильнее: тогда трафик уходит на любой отвечающий путь;
#   * если WARP не работает нигде, всё остаётся как есть: выход прямой.
#
# Режимы команды exit-path warp: off - выключено; advise - переключатель только
# сообщает, что сделал бы, и записывает это в журнал; act - делает сам. По
# умолчанию advise: каждый переход рвёт соединения клиентов и меняет их внешний
# адрес, и включать это решает владелец, посмотрев журнал.
WARP_MODES = ("off", "advise", "act")
WARP_DEFAULT_MODE = "advise"
WARP_HOSTS = ("1.1.1.1", "1.0.0.1")
WARP_ASK_SECONDS = 60
# Сколько длится один вопрос с обоими адресами и сколько в нём ждёт одно действие:
# следующая проверка путей - через десять секунд и опаздывать не должна.
WARP_TIMEOUT_SECONDS = 4.0
WARP_STEP_SECONDS = 2.0
# Ответ старше этого срока о пути уже не говорит; после такого перерыва и время
# без WARP считается заново.
WARP_FRESH_SECONDS = 180
# Холодный резерв: пока на действующем пути нет WARP, туннели остальных путей
# открываются на проверку не чаще этого срока.
WARP_RESERVE_SECONDS = 3600
WARP_LOG_KEEP = 30
WARP_MODE_TEXT = {
    "off": "выключено",
    "advise": "советует: сообщает, что сделал бы, путь не меняет",
    "act": "действует: сам ведёт трафик через EXIT, где WARP работает",
}


def read_warp_mode(cfg: Config) -> str:
    """Действующий режим: выбор команды exit-path warp, без него - advise."""
    if not cfg.warp:
        return "off"
    try:
        value = cfg.warp_file.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        value = ""
    return value if value in WARP_MODES else WARP_DEFAULT_MODE


def write_warp_mode(cfg: Config, mode: str) -> None:
    """Записать выбор; режим по умолчанию хранится отсутствием файла."""
    if mode == WARP_DEFAULT_MODE:
        cfg.warp_file.unlink(missing_ok=True)
        return
    cfg.warp_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(cfg.warp_file, mode + "\n")


def ask_warp(interface: str) -> str:
    """Выходит ли этот туннель через WARP: on, off или пусто, если ответа нет.

    Сертификат проверяется: он выдан на сам адрес. Иначе ответ мог бы подставить
    кто угодно на пути.
    """
    deadline = time.monotonic() + WARP_TIMEOUT_SECONDS

    def left() -> float:
        return max(0.05, min(WARP_STEP_SECONDS, deadline - time.monotonic()))

    for host in WARP_HOSTS:
        if time.monotonic() >= deadline:
            break
        request = f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        received = b""
        try:
            context = ssl.create_default_context()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                raw.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, interface.encode("ascii") + b"\0")
                raw.settimeout(left())
                raw.connect((host, 443))
                raw.settimeout(left())
                with context.wrap_socket(raw, server_hostname=host) as secured:
                    secured.sendall(request.encode("ascii"))
                    while len(received) < 16384 and time.monotonic() < deadline:
                        secured.settimeout(left())
                        chunk = secured.recv(4096)
                        if not chunk:
                            break
                        received += chunk
        except (OSError, ValueError):
            continue
        for line in received.decode("utf-8", "replace").splitlines():
            if line.startswith("warp="):
                return "on" if line[5:].strip() in ("on", "plus") else "off"
    return ""


def record_warp(entry: dict, value: str, now: int) -> None:
    if value == "off":
        if entry["warp"] != "off" or now - int(entry["warp_at"]) > WARP_FRESH_SECONDS:
            entry["warp_off_since"] = now
        entry["warp_off_at"] = now
    if value:
        entry["warp"], entry["warp_at"] = value, now


def warp_fresh(entry: dict, now: int) -> str:
    """Последний ответ о WARP, если он ещё годится: on, off или пусто."""
    return str(entry["warp"]) if 0 <= now - int(entry["warp_at"]) <= WARP_FRESH_SECONDS else ""


def warp_lost(cfg: Config, entry: dict, now: int) -> bool:
    """WARP на этом пути не работает дольше срока."""
    return bool(cfg.warp) and warp_fresh(entry, now) == "off" and (
        int(entry["warp_off_at"]) - int(entry["warp_off_since"]) >= int(cfg.warp["after_seconds"])
    )


def warp_missed(cfg: Config, state: dict, name: str, now: int) -> bool:
    """Переход на путь name лишил бы трафик выхода через WARP.

    Действующий путь выходит через WARP, а на том WARP не работает или заработал
    недавно. Действует только в режиме act: в остальных выбор пути прежний.

    На путь, с которого трафик ушёл из-за WARP, он не возвращается и пока о WARP
    на действующем пути ничего не известно: страница молчит или после deploy ещё
    не спрошена. Раньше трафик сразу после каждого deploy возвращался на EXIT без
    WARP, а через десять минут уходил обратно.
    """
    entry = state["paths"][name]
    mine = warp_fresh(state["paths"][state["active"]], now)
    return (
        cfg.warp_mode == "act"
        and name != state["active"]
        and (mine == "on" or (not mine and state.get("warp_left") == name))
        and int(entry["warp_off_at"]) > 0
        and now - int(entry["warp_off_at"]) < int(cfg.warp["return_seconds"])
    )


def warp_last(cfg: Config, state: dict, names: list[str], now: int) -> list[str]:
    """Те же пути в том же порядке, но без WARP - после остальных."""
    if cfg.warp_mode != "act":
        return names
    return sorted(names, key=lambda name: warp_fresh(state["paths"][name], now) == "off")


def warp_move(cfg: Config, state: dict, names: list[str], now: int) -> tuple[str, str]:
    """Куда и почему увести трафик с пути без WARP; пусто, если уводить не нужно."""
    active = state["active"]
    mine = state["paths"][active]
    if not warp_lost(cfg, mine, now):
        return "", ""
    for name in names:
        entry = state["paths"][name]
        if (
            name != active
            and path_is_healthy(state, name)
            and warp_fresh(entry, now) == "on"
            and (not int(entry["warp_off_at"]) or now - int(entry["warp_off_at"]) >= int(cfg.warp["after_seconds"]))
            and transport_rank(cfg, state, name) <= transport_rank(cfg, state, active)
            and not path_is_lossy(cfg, entry, now)
        ):
            return name, (
                f"{REASON_WARP_PREFIX}{SERVER_WORDS[active]} выходит напрямую уже "
                f"{format_age(now - int(mine['warp_off_since']))}, {SERVER_WORDS[name]} - через WARP"
            )
    return "", ""


def warp_quiet(cfg: Config, state: dict, mode: str, now: int, held: bool) -> bool:
    """Решений о WARP сейчас нет: идёт deploy, работы, учение или путь закреплён."""
    return (
        held
        or mode != "auto"
        or bool(cfg.works)
        or int(state.get("drill_until") or 0) > now
        or bool(state.get("drill_return"))
    )


def wake_for_warp(cfg: Config, state: dict, mode: str, now: int, held: bool) -> None:
    """До проверки: на действующем пути нет WARP - открыть отдыхающие туннели и спросить их."""
    if (
        cfg.warp_mode == "off"
        or not cfg.cold_standby
        or warp_quiet(cfg, state, mode, now, held)
        or not warp_lost(cfg, state["paths"][state["active"]], now)
        or now < int(state.get("warp_wake_at") or 0)
    ):
        return
    state["warp_wake_at"] = now + WARP_RESERVE_SECONDS
    for name in cfg.others(state["active"]):
        if state["paths"][name].get("cold"):
            state["paths"][name]["check_now"] = True


def watch_warp(cfg: Config, state: dict, now: int, probed: set[str], held: bool) -> None:
    """После проверки: спросить о WARP через туннели путей, которые сейчас ответили."""
    if cfg.warp_mode == "off":
        return
    if held:
        # Deploy перезапускает WARP на EXIT: время без него считается после deploy.
        for name in cfg.names:
            state["paths"][name].update({"warp": "", "warp_at": 0, "warp_off_since": 0})
        # Срок возврата тоже: на пути, который трафик покинул из-за WARP, он должен
        # снова проработать положенное время уже после deploy.
        left = state["paths"].get(state.get("warp_left") or "")
        if left:
            left["warp_off_at"] = now
        return
    # Действующий путь не ответил: сначала решение об отказе, страница подождёт.
    if int(state["paths"][state["active"]]["fail"]) > 0:
        return
    due = [
        name
        for name in cfg.names
        if name in probed
        and path_is_healthy(state, name)
        and now >= int(state["paths"][name]["warp_due"] or 0)
    ]
    if not due:
        return
    with ThreadPoolExecutor(max_workers=len(due)) as pool:
        answers = list(pool.map(lambda name: ask_warp(cfg.interface(name)), due))
    for name, value in zip(due, answers):
        entry = state["paths"][name]
        record_warp(entry, value, now)
        # Срок чуть меньше минуты: проверки идут раз в десять секунд и немного плавают.
        entry["warp_due"] = now + WARP_ASK_SECONDS - 5


def read_warp_log(cfg: Config) -> list[dict]:
    try:
        items = json.loads(cfg.warp_log.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [
        item for item in (items if isinstance(items, list) else [])
        if isinstance(item, dict) and isinstance(item.get("at"), int)
        and item.get("from") in PATH_NAMES and item.get("to") in PATH_NAMES
    ][-WARP_LOG_KEEP:]


def log_warp(cfg: Config, item: dict | None = None, ended: int = 0) -> None:
    """Записать совет или переход; ended - закрыть последнюю открытую запись."""
    items = read_warp_log(cfg)
    if ended and (not items or items[-1].get("ended")):
        return
    if ended:
        items[-1]["ended"] = ended
    if item:
        items.append(item)
    try:
        cfg.warp_log.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_write(cfg.warp_log, json.dumps(items[-WARP_LOG_KEEP:], ensure_ascii=False) + "\n")
    except OSError:
        log("журнал выбора пути по WARP записать не удалось")


def advise_warp(cfg: Config, state: dict, mode: str, now: int, held: bool) -> None:
    """Режим advise: один раз за перебой сказать, что переключатель сделал бы."""
    active = state["active"]
    told = state.get("warp_advice") if isinstance(state.get("warp_advice"), dict) else None
    if told and (told.get("from") != active or warp_fresh(state["paths"][active], now) == "on"):
        state["warp_advice"] = told = None
        log_warp(cfg, ended=now)
    if cfg.warp_mode != "advise" or told or warp_quiet(cfg, state, mode, now, held):
        return
    order = fastest_order(cfg, state, cfg.others(active)) if cfg.fastest else cfg.others(active)
    target, reason = warp_move(cfg, state, order, now)
    if not target:
        return
    state["warp_advice"] = {"from": active, "to": target, "at": now}
    log_warp(cfg, {"at": now, "from": active, "to": target, "mode": "advise", "ended": 0})
    log(f"{reason}: режим advise, путь не меняется")
    # prefer назначает путь насовсем: режим самого быстрого пути при этом выключается.
    price = (
        " (выбор самого быстрого пути при этом выключится, вернуть его: exit-path prefer auto)"
        if cfg.fastest else ""
    )
    cfg.warp_notice = (
        f"{reason[0].upper()}{reason[1:]}. Переключатель перевёл бы трафик на {SERVER_WORDS[target]}, "
        "но пока только советует. Чтобы он делал это сам и возвращал трафик обратно: exit-path warp act. "
        f"Перевести сейчас вручную: exit-path prefer {target}{price}. Обе команды - на ENTRY."
    )


def warp_text(cfg: Config, entry: dict, now: int) -> str:
    """Строка состояния пути о WARP; пусто, если о нём ничего не известно."""
    if cfg.warp_mode == "off" or not int(entry["warp_at"]):
        return ""
    if entry["warp"] == "on":
        text = "выход в интернет: через WARP"
    else:
        text = f"выход в интернет: напрямую, WARP не работает {format_age(max(0, int(entry['warp_at']) - int(entry['warp_off_since'])))}"
    return text if warp_fresh(entry, now) else f"{text} (проверено {format_age(now - int(entry['warp_at']))} назад)"


def command_warp(cfg: Config, args: argparse.Namespace) -> int:
    """exit-path warp [off|advise|act]: режим, состояние путей и журнал."""
    if not cfg.warp:
        print("Выход через WARP в этом каскаде не включён: выбирать по нему нечего.")
        return 0 if args.mode is None else 2
    now = int(time.time())
    cfg.warp_mode = read_warp_mode(cfg)
    if args.mode is not None:
        if args.mode == cfg.warp_mode:
            print(f"Режим уже такой: {WARP_MODE_TEXT[args.mode]}. Ничего не изменено.")
            return 0
        write_warp_mode(cfg, args.mode)
        log(f"выбор пути по WARP: {cfg.warp_mode} → {args.mode} (команда exit-path warp {args.mode})")
        cfg.warp_mode = args.mode
        print(f"Выбор пути по WARP: {WARP_MODE_TEXT[args.mode]}.")
        if args.mode == "act":
            print("Если на действующем EXIT WARP не работает, а на другом работает, трафик перейдёт сам.")
        return 0
    state = read_state(cfg)
    rows = [("Режим", WARP_MODE_TEXT[cfg.warp_mode], "OFF" if cfg.warp_mode == "off" else "OK")]
    for name in cfg.names:
        entry = state["paths"][name]
        carries = ", несёт трафик" if name == state["active"] else ""
        text = warp_text(cfg, entry, now).removeprefix("выход в интернет: ") or "ещё не проверялся"
        level = "INFO" if not int(entry["warp_at"]) else "OK" if entry["warp"] == "on" else "WARN"
        rows.append((cfg.label(name), text + carries, level))
    lines = []
    for item in reversed(read_warp_log(cfg)[-5:]):
        acted = item.get("mode") == "act"
        what = "перевёл трафик" if acted else "перевёл бы трафик"
        ended = item.get("ended")
        closing = "вернул через" if acted else "WARP заработал через"
        lasted = f"; {closing} {format_age(ended - item['at'])}" if isinstance(ended, int) and ended else ""
        lines.append(
            f"{format_age(max(0, now - item['at']))} назад: {what}, {SERVER_WORDS[item['from']]} → "
            f"{SERVER_WORDS[item['to']]}{lasted}"
        )
    ui = KalimeraUi()
    if ui.fancy:
        out = ui.header("Выход через WARP", "выбор пути до EXIT") + ui.section("Состояние") + ui.rows(rows)
        out += ui.section("Журнал", "последние пять") + [ui.note("INFO", line) for line in lines or ["записей нет"]]
        ui.out(out + [ui.hint("режим: exit-path warp off, advise или act")])
    else:
        print("\n".join([f"{label}: {text}" for label, text, _level in rows] + ["Журнал:"] + [f"  {line}" for line in lines or ["записей нет"]]))
    return 0


# --- Транспорт туннеля ---
#
# Туннель до EXIT идёт одним из транспортов: напрямую по UDP, внутри TLS по TCP
# или, если он включён, внутри SSH. На EXIT открыт только один; сторож транспорта
# открывает тот, в который ENTRY стучится, когда открытый молчит. Поэтому ENTRY
# достаточно направить туннель в нужный транспорт и подождать.
#
#   * путь перестал отвечать - через transport_fail_seconds пробуется следующий
#     транспорт; только что выбранному даётся transport_trial_seconds;
#   * с прямого транспорта, на котором путь работал, он уходит не вслепую.
#     Запасной транспорт ведёт на тот же адрес сервера и помогает, только когда
#     не проходит сам туннель. Поэтому адрес сервера проверяется напрямую, тем
#     же соединением, что и для причины отказа. Отвечает - транспорт меняется,
#     как раньше. Молчит, хотя до отказа отвечал, - путь остаётся на прямом до
#     transport_unreachable_seconds и только потом пробует запасной: молчание
#     порта проверки ещё не значит, что закрыт и порт запасного транспорта.
#     Раньше минута без связи у ENTRY или у хостера EXIT переводила туннель в
#     TLS: сторож на EXIT шёл за стуком ENTRY, и каскад оставался на запасном
#     транспорте, хотя UDP никто не закрывал;
#   * путь на запасном транспорте время от времени проверяет прямой: пока не
#     несёт трафик - каждые transport_retest_seconds, иначе в назначенный час
#     или по команде exit-path retest, потому что проверка прерывает связь.
#     Прямой не ответил - путь возвращается на тот транспорт, с которого ушёл;
#   * путь с трафиком проверяет прямой и раньше назначенного часа, когда прямой
#     транспорт снова заработал у другого пути, потерявшего его в то же время
#     (см. early_retest);
#   * прямой транспорт на любом сервере предпочтительнее запасного;
#   * пока путь идёт запасным транспортом, прямой закрыт и на ENTRY: иначе
#     пакеты EXIT возвращали бы туннель на прямой (см. closed_transport_rules).

# Пути, которые ушли с прямого транспорта не дальше стольких секунд друг от
# друга, потеряли его по общей причине: сбой сети ENTRY или блокировка UDP.
COMMON_LOSS_SECONDS = 600
# Ранняя проверка прямого транспорта у пути с трафиком - не раньше этого срока
# после предыдущей проверки, прервавшей его связь, будь то ранняя, плановая или
# по команде: она прерывает связь, а неудачная - на несколько минут.
EARLY_RETEST_SPACING_SECONDS = 6 * 3600


def transport_rank(cfg: Config, state: dict, name: str) -> int:
    """0 - путь на прямом транспорте (или транспорт у него один), больше - на запасном."""
    names = cfg.transport_names(name)
    current = state["paths"][name].get("transport")
    return names.index(current) if current in names else 0


def retest_due(cfg: Config, state: dict, name: str, now: int) -> bool:
    entry = state["paths"][name]
    if entry.get("retest_now"):
        return True
    if state["active"] != name:
        return now >= int(entry.get("retest_at") or 0)
    # Путь несёт трафик: проверка прямого транспорта прерывает связь, поэтому она
    # идёт в назначенный час и не чаще раза за него.
    return (
        cfg.transport_retest_hour is not None
        and time.gmtime(now).tm_hour == cfg.transport_retest_hour
        and now - int(entry.get("transport_since") or 0) >= 3600
    )


def early_retest(cfg: Config, state: dict, name: str, now: int) -> tuple[int, str] | None:
    """Ранняя проверка прямого транспорта у пути, который несёт трафик на запасном.

    Возвращает, через сколько секунд она начнётся и какой путь дал для неё повод;
    None - ранней проверки не будет, прямой проверится в назначенный час.

    Путь с трафиком проверял прямой только в назначенный час: проверка прерывает
    связь. После сбоя, который увёл на запасной транспорт все пути сразу, каскад
    оставался на нём до ночи, а при резерве около часа шёл через TLS и дважды
    менял путь: резерв возвращался на прямой через полчаса, трафик уходил на
    него и потом обратно. Теперь возврат другого пути на прямой транспорт -
    повод проверить его и здесь, не дожидаясь ночи. Повод действует, только если
    оба пути ушли с прямого транспорта в одно время, то есть по общей причине: у
    пути, прямой транспорт которого закрыт только ему, проверка оборвала бы связь
    зря. Трафик на время проверки остаётся на пути, как и в назначенный час.
    """
    wait = cfg.transport_early_retest_seconds
    entry = state["paths"][name]
    lost = int(entry.get("direct_lost_at") or 0)
    if (
        wait <= 0
        # Час не задан: проверку пути с трафиком оператор оставил за командой.
        or cfg.transport_retest_hour is None
        # Самый быстрый путь: трафик сам уходит на путь с прямым транспортом.
        or cfg.fastest
        or state["active"] != name
        or transport_rank(cfg, state, name) == 0
        or int(entry["fail"]) > 0
        or not lost
        or now - int(entry.get("early_retest_at") or 0) < EARLY_RETEST_SPACING_SECONDS
        # Идут плановые работы на сервере другого пути: запаса сейчас нет, и
        # перерыв связи на пути с трафиком некстати.
        or cfg.works
    ):
        return None
    best: tuple[int, str] | None = None
    for other in cfg.others(name):
        there = state["paths"][other]
        names = cfg.transport_names(other)
        # Трафик стоит на резерве, а на прямой вернулся обычный путь: трафик уйдёт
        # на него по правилу возврата, прерывать связь здесь незачем.
        if other == cfg.preferred:
            continue
        if (
            not names
            or there.get("transport") != names[0]
            or not there.get("transport_ok")
            or there.get("cold")
            or not path_is_healthy(state, other)
        ):
            continue
        its_lost = int(there.get("direct_lost_at") or 0)
        # Общая причина: оба пути ушли с прямого транспорта в одно время. И другой
        # путь вернулся на прямой уже после того, как этот в последний раз менял
        # транспорт: после неудачной проверки тот же повод второй раз не действует.
        if (
            not its_lost
            or abs(its_lost - lost) > COMMON_LOSS_SECONDS
            or int(there.get("transport_since") or 0) <= int(entry.get("transport_since") or 0)
        ):
            continue
        left = max(0, int(there["healthy_since"]) + wait - now)
        if best is None or left < best[0]:
            best = (left, other)
    # До плановой проверки меньше часа: она пройдёт в назначенный час. Ранняя
    # перед самой плановой дала бы два перерыва связи с разницей в час, если
    # прямой транспорт этому пути ещё закрыт. Час считается от времени, когда
    # ранняя началась бы: статус не обещает проверку, которая не начнётся.
    if best is not None and (
        time.gmtime(now + best[0] + 3600).tm_hour == cfg.transport_retest_hour
    ):
        return None
    return best


def unreachable_limit(cfg: Config, entry: dict, now: int) -> int:
    """Сколько секунд путь с молчащим адресом сервера остаётся на прямом транспорте."""
    limit = cfg.transport_unreachable_seconds
    # В окне проверки туннеля холодного резерва - не дольше одной попытки. Окно
    # рассчитано на попытку на каждом транспорте и возврат на первый: с полным
    # сроком запасной не получал бы своей попытки, путь заканчивал бы окно на
    # нём, и проверка вернувшегося сервера начиналась бы с запасного транспорта.
    if int(entry.get("check_until") or 0) > now:
        limit = min(limit, cfg.transport_trial_seconds)
    return limit


def held_transports(cfg: Config, name: str) -> list[str]:
    """Транспорты, на которых путь пережидает молчание адреса сервера.

    Все, кроме последнего: следующий по порядку хуже нынешнего и ведёт на тот же
    адрес. С последнего путь уходит на прямой, и это не хуже ожидания.
    """
    return cfg.transport_names(name)[:-1]


def address_watched(cfg: Config, state: dict, name: str, now: int) -> bool:
    """Спрашивать ли на этой проверке адрес сервера пути напрямую (см. watch_addresses)."""
    entry = state["paths"][name]
    since, started = failing_since(entry), entry.get("fail_since")
    if (
        entry.get("transport") not in held_transports(cfg, name)
        or not entry.get("transport_ok")
        or int(entry["fail"]) == 0
        or since is None
        or started is None
        or entry.get("cold")
        or int(entry.get("transport_drill_until") or 0)
        or planned_silence(cfg, state, name)
        or not diagnosis_enabled(cfg, name)
        or cfg.transport_unreachable_seconds <= cfg.transport_fail_seconds
    ):
        return False
    # Молчание проверки что-то значит, только если до отказа она отвечала: порт
    # мог закрыть межсетевой экран хостера. Без прежнего ответа адрес не
    # спрашивается, и транспорт меняется, как раньше.
    seen = int(entry.get("direct_ok_at") or 0)
    if (
        entry.get("evidence_address") != str(cfg.paths[name]["server_address"])
        or seen <= 0
        or int(started) - seen > cfg.liveness_valid_seconds
    ):
        return False
    # Начиная с половины срока: к решению уже известно, молчал ли адрес. Иначе
    # сбой, который кончился за секунды до решения, выглядел бы как «адрес
    # отвечает, туннель нет».
    return cfg.transport_fail_seconds // 2 <= now - since < unreachable_limit(cfg, entry, now)


def watch_addresses(cfg: Config, state: dict, now: int) -> None:
    """Проверить напрямую адреса серверов путей, которые перестали отвечать.

    Записывается только молчание: по нему choose_transport оставляет путь на
    нынешнем транспорте (direct_hold_left).
    """
    names = [name for name in cfg.names if address_watched(cfg, state, name, now)]
    if not names:
        return
    # Все сразу: молчащий адрес ждёт весь срок, а проверка путей идёт раз в 10 с.
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        answers = list(
            pool.map(
                lambda name: tcp_answer(
                    None, str(cfg.paths[name]["server_address"]), cfg.liveness_port, cfg.probe_timeout
                ),
                names,
            )
        )
    for name, answer in zip(names, answers):
        entry = state["paths"][name]
        since = int(failing_since(entry) or 0)
        if answer != "silent":
            entry["address_miss_at"] = 0
            continue
        # Одна молчащая проверка - ещё не молчание адреса: на линии с потерями
        # так выглядят два потерянных подряд пакета. Молчанием считаются две
        # проверки подряд, как у сердцебиения холодного резерва. Если считать и
        # одну, то при закрытом UDP и потерях она раз за разом оставляла бы путь
        # на прямом ещё на минуту: запасной транспорт пробовался бы через пять
        # минут вместо одной, хотя адрес большей частью отвечает.
        repeated = int(entry.get("address_miss_at") or 0) >= since
        entry["address_miss_at"] = now
        if not repeated:
            continue
        if int(entry.get("address_silent_at") or 0) < since:
            direct = entry["transport"] == cfg.transport_names(name)[0]
            log(
                f"{cfg.label(name)}: вместе с туннелем не отвечает и адрес сервера; "
                f"{'запасной' if direct else 'следующий'} транспорт ведёт на тот же адрес, туннель "
                f"остаётся на {'прямом' if direct else 'прежнем'} до "
                f"{format_age(unreachable_limit(cfg, entry, now))} без ответа"
            )
        entry["address_silent_at"] = now


def direct_hold_left(cfg: Config, state: dict, name: str, now: int) -> int:
    """Сколько ещё секунд неотвечающий путь остаётся на прежнем транспорте, потому
    что молчит и адрес его сервера; 0 - не остаётся."""
    entry = state["paths"][name]
    since = failing_since(entry)
    if (
        entry.get("transport") not in held_transports(cfg, name)
        or not entry.get("transport_ok")
        or int(entry["fail"]) == 0
        or since is None
        or entry.get("cold")
    ):
        return 0
    silent = int(entry.get("address_silent_at") or 0)
    # Адрес молчал на этой самой проверке, и молчание ещё не подтверждено
    # (watch_addresses): это не молчание адреса, но и не ответ. Решение ждёт
    # следующей проверки. Так бывает, когда адрес впервые спрошен уже после
    # срока, например сразу после deploy.
    unconfirmed = int(entry.get("address_miss_at") or 0) == now
    # Молчание, замеченное до этого отказа, к нему не относится. Адрес, который
    # снова отвечает, ещё минуту считается молчавшим: связь вернулась, и туннель
    # поднимется сам. Без этого срока путь уходил бы на запасной транспорт в ту
    # самую проверку, когда сбой кончился: туннель проверяется раньше адреса.
    if not unconfirmed and (silent < int(since) or now - silent >= cfg.transport_fail_seconds):
        return 0
    return max(0, int(since) + unreachable_limit(cfg, entry, now) - now)


def choose_transport(cfg: Config, state: dict, name: str, now: int) -> tuple[str, str]:
    """Каким транспортом идти пути. Причина пуста, если транспорт прежний."""
    entry = state["paths"][name]
    names = cfg.transport_names(name)
    current = entry["transport"]
    # Учебный переход держит запасной транспорт до конца учения, даже если тот
    # не отвечает: иначе учение не показало бы, что он не работает.
    if int(entry.get("transport_drill_until") or 0) > now:
        drilled = entry.get("transport_drill")
        wanted = drilled if drilled in names[1:] else names[1]
        return wanted, (REASON_TRANSPORT_DRILL if current != wanted else "")
    if int(entry["fail"]) > 0:
        # Сроки считаются по проверкам, которые действительно шли: у пути
        # холодного резерва - с момента, когда его туннель снова открыли.
        if entry.get("transport_ok"):
            since, limit = failing_since(entry), cfg.transport_fail_seconds
        else:
            since = entry.get("transport_since")
            if since is not None:
                since = max(int(since), int(entry.get("woken_at") or 0))
            limit = cfg.transport_trial_seconds
        if since is not None and now - int(since) >= limit:
            # Адрес сервера тоже молчит: запасной транспорт до него не дойдёт.
            if direct_hold_left(cfg, state, name, now) > 0:
                return current, ""
            # Ранняя проверка прямого не удалась: путь возвращается на тот
            # транспорт, на котором работал. После плановой транспорты пробуются
            # по порядку (retest_from пуст): иначе путь, ушедший на третий из-за
            # долгого сбоя сети, не вернулся бы на второй, хотя тот давно проходит.
            origin = entry.get("retest_from")
            if current == names[0] and not entry.get("transport_ok") and origin in names[1:]:
                return origin, "путь не отвечает"
            return names[(names.index(current) + 1) % len(names)], "путь не отвечает"
        return current, ""
    if current != names[0]:
        if retest_due(cfg, state, name, now):
            return names[0], REASON_RETEST
        early = early_retest(cfg, state, name, now)
        if early is not None and early[0] <= 0:
            return names[0], REASON_EARLY_RETEST
    return current, ""


def tunnel_endpoint(cfg: Config, name: str) -> tuple[str, str]:
    """Ключ пира туннеля и адрес, на который интерфейс отправляет пакеты."""
    try:
        output = subprocess.run(
            ["awg", "show", cfg.interface(name), "endpoints"],
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return "", ""
    for line in output.splitlines():
        words = line.split()
        if len(words) == 2:
            return words[0], words[1]
    return "", ""


def ensure_transport(cfg: Config, name: str, transport: str) -> None:
    """Привести туннель пути к выбранному транспорту: служба и адрес пира.

    Выполняется при каждой проверке: адрес пира возвращает к значению из
    конфигурации любой перезапуск интерфейса, например во время deploy.

    Пустой транспорт - путь отдыхает в холодном резерве: службы запасного
    транспорта останавливаются, адрес пира не трогается.
    """
    for item in cfg.transports(name):
        unit = str(item.get("service") or "")
        if not unit:
            continue
        running = run_quiet(["systemctl", "is-active", "--quiet", unit]) == 0
        # Срок короче срока самой проверки (TimeoutStartSec=60): systemctl, который
        # не вернулся, не должен обрывать проверку до записи состояния. Задание
        # systemd при этом не отменяется и доходит до конца само.
        if item["name"] == transport and not running:
            run_quiet(["systemctl", "start", unit], timeout=TRANSPORT_UNIT_TIMEOUT_SECONDS)
        elif item["name"] != transport and running:
            run_quiet(["systemctl", "stop", unit], timeout=TRANSPORT_UNIT_TIMEOUT_SECONDS)
    if not transport:
        return
    key, endpoint = tunnel_endpoint(cfg, name)
    wanted = str(cfg.transport(name, transport)["endpoint"])
    if key and endpoint != wanted:
        run_quiet(["awg", "set", cfg.interface(name), "peer", key, "endpoint", wanted])


def closed_transport_rules(cfg: Config, state: dict) -> list[list[str]]:
    """Правила, которыми ENTRY закрывает у себя прямой транспорт путей на запасном.

    Туннель отправляет пакеты туда, откуда пришёл последний подлинный пакет пира.
    Пока сторож на EXIT не открыл запасной транспорт, EXIT продолжает слать пакеты
    напрямую - хвосты прежних соединений, keepalive, - и каждый такой пакет
    возвращал адрес пира на прямой транспорт. Найдено на рабочем каскаде: во
    время учебного перехода путь всё время отвечал напрямую, ENTRY показывал
    запасной транспорт, а сторож на EXIT так и не увидел, что открытый молчит.

    Поэтому прямой транспорт пути закрыт здесь в обе стороны, пока путь идёт
    запасным: входящие пакеты не трогают адрес пира, а исходящие не уходят на
    EXIT двумя транспортами сразу, даже в секунды после перезапуска интерфейса.

    Теми же правилами закрыт туннель пути, который отдыхает в холодном резерве:
    что бы ни попало в его интерфейс, наружу не уходит ни одного пакета.

    К адресу в карантине закрыто всё, а не только туннель: SSH, проверки адреса,
    ответы на его запросы. Отказ, а не молчание: команда, которой нужен этот
    сервер, узнаёт о нём сразу и не ждёт весь срок соединения.
    """
    rules: list[list[str]] = []
    for name in cfg.names:
        names = cfg.transport_names(name)
        entry = state["paths"][name]
        if name in cfg.quarantine and entry.get("cold"):
            rules.append(
                ["-d", server_address(cfg, name), "-j", "REJECT", "--reject-with", "icmp-admin-prohibited"]
            )
        current = entry.get("transport")
        on_fallback = bool(names) and current in names and current != names[0]
        if not on_fallback and not entry.get("cold"):
            continue
        host, _, port = cfg.direct_endpoint(name).rpartition(":")
        if not host or not port:
            continue
        rules.append(["-s", host, "-p", "udp", "--sport", port, "-j", "DROP"])
        rules.append(["-d", host, "-p", "udp", "--dport", port, "-j", "DROP"])
    return rules


def chain_rules(chain: str) -> list[str] | None:
    """Правила цепочки межсетевого экрана; None, если цепочки нет."""
    try:
        result = subprocess.run(
            [*IPTABLES, "-S", chain], capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return [line for line in result.stdout.splitlines() if line.startswith("-A ")]


def unhook_chain(hook: str, chain: str) -> None:
    for _ in range(8):
        if run_quiet([*IPTABLES, "-D", hook, "-j", chain]) != 0:
            return


def transport_firewall_matches(cfg: Config, rules: list[list[str]]) -> bool:
    chain = cfg.transport_chain
    present = chain_rules(chain)
    if present is None or len(present) != len(rules):
        return False
    if any(run_quiet([*IPTABLES, "-C", chain, *rule]) != 0 for rule in rules):
        return False
    # Цепочка стоит первой: раньше правил UFW, которые принимают ответные пакеты.
    for hook in TRANSPORT_HOOKS:
        hooked = chain_rules(hook)
        if not hooked or hooked[0].split() != ["-A", hook, "-j", chain]:
            return False
    return True


def sync_transport_firewall(cfg: Config, state: dict) -> bool:
    """Привести правила ENTRY к транспортам путей.

    Выполняется при каждой проверке: цепочку могла сбросить пересборка
    межсетевого экрана. Когда все пути идут прямым транспортом, цепочки нет.
    Возвращает False, если правила применить не удалось.
    """
    chain = cfg.transport_chain
    rules = closed_transport_rules(cfg, state)
    if not rules:
        if chain_rules(chain) is not None:
            for hook in TRANSPORT_HOOKS:
                unhook_chain(hook, chain)
            run_quiet([*IPTABLES, "-F", chain])
            run_quiet([*IPTABLES, "-X", chain])
        return True
    if transport_firewall_matches(cfg, rules):
        return True
    run_quiet([*IPTABLES, "-N", chain])
    done = run_quiet([*IPTABLES, "-F", chain]) == 0
    for rule in rules:
        done = run_quiet([*IPTABLES, "-A", chain, *rule]) == 0 and done
    for hook in TRANSPORT_HOOKS:
        unhook_chain(hook, chain)
        done = run_quiet([*IPTABLES, "-I", hook, "1", "-j", chain]) == 0 and done
    return done


def manage_transports(cfg: Config, state: dict, now: int) -> None:
    held = deploy_in_progress(cfg, now)
    managed: list[str] = []
    # До решений о транспорте: отвечает ли адрес сервера у путей, которые молчат
    # на прямом. Во время deploy транспорт не меняется, и спрашивать незачем.
    if not held:
        watch_addresses(cfg, state, now)
    for name in cfg.names:
        names = cfg.transport_names(name)
        if not names:
            continue
        managed.append(name)
        entry = state["paths"][name]
        if entry.get("transport") not in names:
            entry.update({"transport": names[0], "transport_since": now, "transport_ok": True})
        # Адрес прямого транспорта сменился: сервер заменён. Сторож на только что
        # установленном EXIT держит открытым прямой транспорт и первые минуты
        # запасной не откроет, поэтому путь начинает с прямого - и во время deploy,
        # который транспорт в остальном не меняет. Иначе путь, застрявший на
        # запасном транспорте прежнего сервера, до нового не достучался бы.
        direct = str(cfg.transport(name, names[0])["endpoint"])
        if entry.get("direct_endpoint") not in (None, direct):
            if entry["transport"] != names[0]:
                log(
                    f"{cfg.label(name)}: адрес сервера сменился, туннель возвращён на "
                    f"транспорт «{cfg.transport_label(name, names[0])}»"
                )
            entry.update(
                {
                    "transport": names[0],
                    "transport_since": now,
                    "transport_ok": False,
                    "retest_now": False,
                    "healthy_since": None,
                    "transport_drill_until": 0,
                    # Когда прямой транспорт потерял прежний сервер, к новому не
                    # относится (early_retest).
                    "direct_lost_at": 0,
                }
            )
        entry["direct_endpoint"] = direct
        # Учебный переход закончился: путь сразу проверяет прямой транспорт.
        drill_ended = 0 < int(entry.get("transport_drill_until") or 0) <= now
        if drill_ended:
            entry["transport_drill_until"] = 0
            entry["retest_now"] = True
        # Просьба проверить прямой транспорт относится к пути на запасном. Путь
        # уже на прямом (учение не успело его перевести: шёл deploy или путь
        # отдыхал) проверять нечем, а неснятая отметка считалась бы идущей
        # проверкой транспорта и не давала закрыть туннель холодного резерва.
        if entry["transport"] == names[0]:
            entry["retest_now"] = False
        # Во время deploy интерфейсы перезапускаются: транспорт не меняется, только
        # восстанавливается. Не меняется он и у пути, который отдыхает в холодном
        # резерве: его туннель не проверяется, и судить о транспорте не по чему.
        if entry.get("cold"):
            target, reason = entry["transport"], ""
        elif (
            planned_silence(cfg, state, name)
            and not int(entry.get("transport_drill_until") or 0)
            # Проба адреса из карантина судит о сервере, а не об одном транспорте:
            # за её окно пробуются все, иначе адрес, открытый только для TLS,
            # остался бы в карантине навсегда.
            and not (name in cfg.quarantine and int(entry.get("check_until") or 0) > now)
        ):
            # На сервере пути идут плановые работы: он молчит намеренно, и по этому
            # молчанию о транспорте судить нельзя. Иначе путь весь срок работ
            # перебирал бы транспорты, сообщал об этом и после работ ждал бы
            # проверки прямого транспорта вместо обычного возврата.
            target, reason = entry["transport"], ""
        elif held:
            target, reason = entry["transport"], ""
            # Deploy застал путь на плановой проверке прямого транспорта: путь
            # только что переведён на прямой, и отвечает ли тот, ещё неизвестно.
            # Замереть на нём до конца deploy нельзя: если прямой заблокирован,
            # путь молчал бы весь deploy, проверка handshake останавливала бы
            # установку, а после неё путь уходил бы в холодный резерв на
            # неработающем транспорте. Разрешено закончить проверку: пока её срок
            # идёт, а путь ещё ни на чём не ответил, он уходит на следующий
            # транспорт, вплоть до того, на котором работал. По кругу, снова на
            # прямой, во время deploy он не идёт.
            if trial_silence(entry, now) and len(names) > 1:
                candidate, why = choose_transport(cfg, state, name, now)
                if candidate != names[0]:
                    target, reason = candidate, why
        else:
            target, reason = choose_transport(cfg, state, name, now)
        if drill_ended and reason == REASON_RETEST:
            reason = REASON_TRANSPORT_DRILL_END
        if target != entry["transport"]:
            previous = entry["transport"]
            # Отвечал ли путь на прежнем транспорте. Когда сервер выключен, путь
            # по кругу пробует все транспорты и ни на одном не отвечает: такие
            # смены в Telegram не идут, иначе уведомление приходило бы каждые
            # одну-три минуты, пока сервер не вернётся.
            previous_worked = bool(entry.get("transport_ok"))
            # Возврат на прямой транспорт идёт с нового исходного порта: прежняя
            # четвёрка адресов и портов могла остаться заблокированной. Правила,
            # закрывающие прямой транспорт, снимаются ниже, уже после смены порта.
            if target == names[0]:
                renew_source_port(cfg, state, name, now)
            # Путь ушёл с прямого транспорта, на котором работал: по этому времени
            # видно, какие пути потеряли прямой вместе (early_retest). Учение -
            # не потеря: отметка снимается, и возврат с учения поводом не станет.
            if previous == names[0] and reason == REASON_TRANSPORT_DRILL:
                entry["direct_lost_at"] = 0
            elif previous == names[0] and previous_worked:
                entry["direct_lost_at"] = now
            # Отметку ставит любая проверка, прервавшая связь пути с трафиком:
            # ранняя, плановая и по команде. Если бы её ставила только ранняя,
            # через полчаса после неудачной плановой проверки в 01:00 шла бы ещё
            # и ранняя: два перерыва связи за сорок минут.
            if reason == REASON_EARLY_RETEST or (
                reason == REASON_RETEST and state["active"] == name
            ):
                entry["early_retest_at"] = now
            # Плановая проверка прямого транспорта и конец учения прерывают путь
            # намеренно. Срок - попытка на каждом транспорте до прежнего и время,
            # за которое сторож на EXIT снова его откроет.
            if reason in (REASON_RETEST, REASON_EARLY_RETEST, REASON_TRANSPORT_DRILL_END):
                tries = 2 if reason == REASON_EARLY_RETEST else names.index(previous) + 1
                entry["trial_until"] = now + tries * cfg.transport_trial_seconds + 60
            entry["retest_from"] = previous if reason == REASON_EARLY_RETEST else ""
            # Устойчивость пути считается заново: на новом транспорте он ещё не отвечал.
            entry.update(
                {
                    "transport": target,
                    "transport_since": now,
                    "transport_ok": False,
                    "retest_now": False,
                    "healthy_since": None,
                }
            )
            if target != names[0]:
                entry["retest_at"] = now + cfg.transport_retest_seconds
            message = (
                f"{cfg.label(name)}: транспорт туннеля {cfg.transport_label(name, previous)} → "
                f"{cfg.transport_label(name, target)}. Причина: {reason}."
            )
            log(message)
            # О плановой проверке прямого транспорта и об учениях не сообщается.
            # Сообщение уходит после того, как транспорт применён и состояние
            # записано (send_notices): отправка отсюда при молчащем Telegram
            # занимала весь срок службы, проверку обрывал systemd, и транспорт так
            # и не менялся - на каждой следующей проверке всё повторялось.
            if previous_worked and reason not in (
                REASON_RETEST, REASON_EARLY_RETEST, REASON_TRANSPORT_DRILL, REASON_TRANSPORT_DRILL_END
            ):
                cfg.pending_notices.append(message)
    # Сначала правила, потом адрес пира: пакет EXIT, пришедший между ними, вернул
    # бы туннель на прямой транспорт до следующей проверки. Правила нужны и без
    # запасного транспорта: ими закрыт туннель пути холодного резерва; после его
    # выключения они снимаются той же сверкой.
    if managed or cfg.cold_standby or cfg.quarantine or state.get("closed"):
        if not sync_transport_firewall(cfg, state):
            log("правила, закрывающие прямой транспорт на ENTRY, применить не удалось")
        state["closed"] = bool(closed_transport_rules(cfg, state))
    for name in managed:
        entry = state["paths"][name]
        ensure_transport(cfg, name, "" if entry.get("cold") else entry["transport"])
    # Перезапуск интерфейса возвращает keepalive из его конфигурации.
    for name in cfg.names:
        if state["paths"][name].get("cold"):
            ensure_keepalive(cfg, name, True)


# --- Карантин адреса ---
#
# Когда адрес EXIT заблокирован, переключатель и дальше обращается к нему: туннель
# открывается на проверку, сердцебиение стучится в порт, программы каскада - в
# SSH. По сообщениям владельцев серверов, адрес, который не трогают, через
# несколько дней иногда снова начинает отвечать. Причина не доказана, но и пользы
# от этих обращений нет. Поэтому адресу можно дать отдых:
#
#   * неделю ENTRY не отправляет на него ничего, даже ответов на запросы самого
#     EXIT. Действует и во время deploy: сервер для него недоступен, как любой
#     заблокированный;
#   * затем раз в сутки, в случайное время, туннель открывается на одну пробу.
#     Ответил - карантин снят, путь снова служит как раньше;
#   * путь, который несёт трафик, в карантин не ставится. Если перестали отвечать
#     все остальные, карантин не действует: последний сервер лучше пробовать;
#   * запись относится к адресу. Сервер заменён - карантина у нового нет.
#
# Ставит карантин команда exit-path quarantine. Сам переключатель только советует
# её, когда подтвердил блокировку по адресу.
QUARANTINE_SECONDS = 7 * 86400
QUARANTINE_PROBE_RANGE = (20 * 3600, 28 * 3600)
QUARANTINE_PROBE_TEXT = "проба адреса из карантина"


def server_address(cfg: Config, name: str) -> str:
    """Публичный адрес сервера пути."""
    return str(cfg.paths[name].get("server_address") or cfg.direct_endpoint(name).rpartition(":")[0])


def read_quarantine(cfg: Config) -> dict[str, dict]:
    """Записи карантина: путь -> с какого времени и когда проба.

    Запись о прежнем сервере пути и испорченная запись не действуют.
    """
    try:
        document = json.loads(cfg.quarantine_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    found: dict[str, dict] = {}
    for name, item in document.items() if isinstance(document, dict) else ():
        if (
            name in cfg.names
            and isinstance(item, dict)
            and item.get("address") == server_address(cfg, name)
            and all(isinstance(item.get(key), int) and item[key] >= 0 for key in ("since", "due"))
        ):
            found[name] = {key: item[key] for key in ("address", "since", "due")}
    return found


def quarantined_names(cfg: Config) -> set[str]:
    """Пути, которые названы в файле карантина, вместе с недействующими записями."""
    try:
        document = json.loads(cfg.quarantine_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {""}
    return set(document) if isinstance(document, dict) and document else {""}


def write_quarantine(cfg: Config, records: dict[str, dict]) -> None:
    if not records:
        cfg.quarantine_file.unlink(missing_ok=True)
        return
    cfg.quarantine_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(cfg.quarantine_file, json.dumps(records, ensure_ascii=False) + "\n")


def load_quarantine(cfg: Config, state: dict) -> None:
    """Какие записи карантина действуют сейчас."""
    records = read_quarantine(cfg)
    # Пока путь несёт трафик или остальные не отвечают, отдыхать ему нельзя.
    others = [name for name in cfg.names if name not in records]
    if not any(int(state["paths"][name]["fail"]) < cfg.fail_threshold for name in others):
        records = {}
    records.pop(state["active"], None)
    cfg.quarantine = records


def apply_quarantine(cfg: Config, state: dict, now: int) -> None:
    """До проверки путей: путь в карантине считается неотвечающим, выбирать его нельзя."""
    if cfg.quarantine_file.exists():
        records = read_quarantine(cfg)
        # Карантин начали при часах, убежавших вперёд: сроки отсчитываются заново.
        late = [item for item in records.values() if item["since"] > now or item["due"] > now + QUARANTINE_SECONDS]
        for item in late:
            item.update({"since": min(item["since"], now), "due": min(item["due"], now + QUARANTINE_SECONDS)})
        # Сервер пути заменён или отключён либо файл испорчен: такие записи
        # убираются, иначе они ожили бы, если тот же адрес подключат снова.
        if late or quarantined_names(cfg) != set(records):
            write_quarantine(cfg, records)
    load_quarantine(cfg, state)
    for name, record in cfg.quarantine.items():
        entry = state["paths"][name]
        if int(entry["fail"]) < cfg.fail_threshold:
            entry.update(
                {
                    "fail": cfg.fail_threshold,
                    "fail_since": entry.get("fail_since") or min(now, record["since"]),
                    "healthy_since": None,
                }
            )


def quarantine_probe_due(cfg: Config, name: str, now: int) -> bool:
    """Пора ли пробовать адрес из карантина; срок следующей пробы записывается сразу."""
    if now < cfg.quarantine[name]["due"]:
        return False
    records = read_quarantine(cfg)
    if name in records:
        records[name]["due"] = now + spread(*QUARANTINE_PROBE_RANGE)
        write_quarantine(cfg, records)
        cfg.quarantine[name] = records[name]
    log(f"{cfg.label(name)}: {QUARANTINE_PROBE_TEXT}")
    return True


def finish_quarantine(cfg: Config, state: dict, now: int, probed: set[str]) -> None:
    """После проверки: путь из карантина ответил - карантин снят."""
    records = read_quarantine(cfg)
    for name in [name for name in records if name in probed and path_is_healthy(state, name)]:
        rested = format_days(now - records.pop(name)["since"])
        write_quarantine(cfg, records)
        cfg.quarantine.pop(name, None)
        message = f"{cfg.label(name)}: адрес снова отвечает, карантин снят через {rested}."
        log(message)
        cfg.pending_notices.append(message)


def format_days(seconds: int) -> str:
    return f"{seconds // 86400} сут" if seconds >= 2 * 86400 else format_age(seconds)


def quarantine_text(cfg: Config, name: str, now: int) -> str:
    """Сколько длится карантин и когда проба; снимает его команда."""
    record = cfg.quarantine[name]
    left = record["due"] - now
    when = "при ближайшей проверке путей" if left <= 0 else f"через {format_days(left)}"
    return (
        f"карантин {format_days(max(0, now - record['since']))}, ENTRY к адресу не обращается; "
        f"проба {when}; снять: exit-path quarantine off"
    )


def quarantine_refusal(cfg: Config, state: dict, mode: str, name: str) -> str:
    """Почему этот путь нельзя поставить в карантин; пусто - можно."""
    label = cfg.label(name)
    if not server_address(cfg, name):
        return f"адрес сервера ({label}) в настройках пути не записан. Сначала: kalimera-deploy --resume"
    if mode == name:
        return f"{label} закреплён командой exit-path use. Сначала: exit-path auto"
    if state["active"] == name:
        return f"{label} несёт трафик: его адресу отдыхать нельзя. Состояние: exit-path status"
    if int(state["paths"][state["active"]]["fail"]) > 0:
        return f"{cfg.label(state['active'])}, через который идёт трафик, не отвечает: резерв сейчас нужен"
    if cfg.works == state["active"]:
        return "на сервере, через который идёт трафик, начались плановые работы: резерв сейчас нужен"
    return ""


def start_quarantine(cfg: Config, state: dict, name: str, now: int) -> None:
    """Записать карантин и прекратить всё, что держит туннель пути открытым."""
    records = read_quarantine(cfg)
    records[name] = {"address": server_address(cfg, name), "since": now, "due": now + QUARANTINE_SECONDS}
    write_quarantine(cfg, records)
    state["paths"][name].update(
        {
            "check_until": 0, "hold_until": 0, "check_now": False, "retest_now": False,
            "trial_until": 0, "transport_drill_until": 0,
        }
    )
    write_state(cfg, state)
    log(f"{cfg.label(name)}: адрес в карантине на {format_days(QUARANTINE_SECONDS)}")


def command_quarantine(cfg: Config, args: argparse.Namespace) -> int:
    """exit-path quarantine [ПУТЬ|off]: дать отдых заблокированному адресу EXIT."""
    now = int(time.time())
    if args.path is None:
        load_quarantine(cfg, read_state(cfg))
        records = read_quarantine(cfg)
        for name in records:
            print(
                f"{cfg.label(name)}: {quarantine_text(cfg, name, now)}"
                if name in cfg.quarantine
                else f"{cfg.label(name)}: карантин приостановлен, остальные пути не отвечают"
            )
        if not records:
            print("В карантине нет ни одного адреса. Поставить: exit-path quarantine ПУТЬ")
        return 0
    if args.path == "off":
        names = list(read_quarantine(cfg))
        write_quarantine(cfg, {})
        if not names:
            print("В карантине нет ни одного адреса: ничего не изменено.")
            return 0
        state = read_state(cfg)
        for name in names:
            # Холодный резерв: туннель проверяется сразу, а не через несколько часов.
            state["paths"][name]["check_now"] = True
        write_state(cfg, state)
        tick(cfg)
        servers = ", ".join(cfg.label(name) for name in names)
        log(f"карантин снят командой: {servers}")
        print(f"Карантин снят: {servers}. Туннель проверяется, итог: exit-path status")
        return 0
    state = tick(cfg)
    if args.path in read_quarantine(cfg):
        print(f"{cfg.label(args.path)} уже в карантине. Состояние: exit-path quarantine")
        return 0
    problem = quarantine_refusal(cfg, state, read_mode(cfg), args.path)
    if problem:
        print(f"{problem}. Ничего не изменено.", file=sys.stderr)
        return 1
    start_quarantine(cfg, state, args.path, now)
    tick(cfg)
    print(
        f"{cfg.label(args.path)}: адрес в карантине. {format_days(QUARANTINE_SECONDS)} ENTRY к нему не "
        "обращается: туннель закрыт, SSH с ENTRY на этот сервер не работает. Затем одна проба в "
        "сутки; ответит - карантин снимется сам. Снять раньше: exit-path quarantine off"
    )
    return 0


# --- Причина отказа и исходный порт туннеля ---
#
# Когда путь перестал отвечать, по проверке туннеля не видно почему, а от причины
# зависит, что делать: ждать, менять транспорт или заменять сервер. Переключатель
# различает случаи двумя проверками адреса сервера. Обе - TCP-соединение с
# портом, на котором EXIT отвечает отказом только ENTRY и второму EXIT, а
# остальным не отвечает вовсе:
#
#   * из России напрямую, мимо туннеля;
#   * из-за рубежа: через туннель другого пути, то есть с адреса другого EXIT.
#     Когда других путей два, берётся первый, который сейчас открыт и отвечает.
#
#   напрямую ответил                      - адрес доступен, не проходит сам туннель;
#   напрямую молчит, из-за рубежа ответил - сервер работает, а из России его адрес
#                                           недоступен: блокировка по адресу;
#   молчит и из-за рубежа                 - сбой сервера или хостера.
#
# До проверок адреса смотрится сам туннель: если он обменялся ключами уже после
# начала отказа, туннель работает, а не отвечают проверочные адреса за ним -
# сервер потерял выход в интернет, и ни блокировка, ни фильтр тут ни при чём.
#
# «Адрес доступен, туннель не проходит» - это не только фильтр: так же выглядит
# сервер, на котором туннель не запущен, например пока он после перезагрузки
# открывает хранилище секретов. Отличить одно от другого с ENTRY нельзя, это
# показывает cascade-check, который спрашивает сам сервер.
#
# Пинг для проверки адреса не годится: серверы каскада на него не отвечают, а к
# заблокированному адресу он, по измерениям 2026 года, проходит в обе стороны.
#
# Молчание проверки что-то значит, только если до отказа она отвечала: порт мог
# закрыть межсетевой экран хостера. Поэтому, пока путь отвечает, обе проверки раз
# в час выполняются впрок. Проверка, которая молчит у работающего сервера,
# считается неисправной: её прежний ответ забывается, а повтор идёт через пять
# минут. Ответы относятся к адресу сервера и забываются, когда сервер заменён.
#
# Причина сообщается не сразу. Первая проверка идёт через
# diagnosis_after_seconds после начала отказа, вторая - ещё через
# diagnosis_confirm_seconds; в Telegram, в cascade-check и в журнал причина
# попадает, только когда обе дали один ответ. Иначе каждая перезагрузка EXIT
# приходила бы сообщением «сбой сервера». Подтверждённая причина остаётся, пока
# другая не подтверждена так же: одна проверка с иным ответом её не отменяет.
#
# Исходный порт. ТСПУ запоминает заблокированное соединение по четвёрке адресов и
# портов на 420 секунд, и каждый следующий пакет продлевает срок (измерено для
# QUIC, FOCI 2026). Туннель шлёт пакеты с одного порта и повторяет попытки каждые
# несколько секунд: такая блокировка для него не кончилась бы никогда. Поэтому
# путь, который не отвечает на прямом транспорте, меняет исходный порт: через
# source_port_after_seconds после начала отказа, затем не чаще раза в
# source_port_retry_seconds и каждый раз перед возвратом на прямой транспорт.
# Прежняя четвёрка после этого молчит. EXIT принимает пакеты ENTRY с любого порта
# и переходит на новый адрес по первому подлинному пакету.
#
# Плановая проверка прямого транспорта и конец учения - не отказ: на это время
# (trial_until) причина не определяется, порт сверх возврата не меняется, а в
# журнал ничего не пишется. Иначе журнал заполняли бы одни проверки.
#
# Каждый отказ с подтверждённой причиной и числом смен порта записывается в
# episodes_file: по нескольким отказам видно, чем они были и помогала ли смена
# порта.

DIAGNOSIS_TEXT = {
    "uplink": (
        "туннель до сервера работает, но через него не отвечают проверочные адреса: "
        "сервер потерял выход в интернет"
    ),
    "protocol": (
        "адрес сервера из России доступен, а туннель до него не проходит: туннель не "
        "работает на самом сервере либо его пакеты отбрасывает фильтр по протоколу "
        "или порту"
    ),
    "address": (
        "сервер работает и отвечает из-за рубежа, а из России его адрес недоступен: "
        "похоже на блокировку по адресу"
    ),
    "alive": (
        "сервер работает и отвечает из-за рубежа, а из России туннель до него не "
        "проходит; проверка адреса из России до отказа не отвечала, поэтому блокировку "
        "по адресу нельзя отличить от фильтра по протоколу"
    ),
    "server": "сервер не отвечает ни из России, ни из-за рубежа: сбой сервера или хостера",
    "unknown": "причину установить не удалось",
}
REPLACE_ADVICE = {
    PRIMARY: "kalimera-deploy --resume --replace-exit primary",
    STANDBY: "kalimera-deploy --resume --replace-exit standby",
    THIRD: "kalimera-deploy --resume --replace-exit third",
}
EPISODES_KEPT = 50
# Рукопожатие туннеля моложе этого срока - туннель работает: стороны обновляют
# ключ не реже раза в две минуты, а без ответа ключ живёт три.
HANDSHAKE_FRESH_SECONDS = 180
# Через сколько секунд повторяется проверка впрок, которая не ответила.
LIVENESS_RECHECK_SECONDS = 300
# В пределах скольких секунд после смены порта ответ пути связывается с ней.
PORT_CREDIT_SECONDS = 120
# Сообщение о причине: срок отправки и через сколько повторять неотправленное.
NOTICE_TIMEOUT_SECONDS = 20
NOTICE_RETRY_SECONDS = 300
# Сколько секунд от начала проверки служба может тратить на отправку сообщений.
# У проверки минута (TimeoutStartSec=60); отправка идёт после записи состояния,
# но оборванная по сроку проверка оставляет службу в состоянии failed.
NOTIFY_BUDGET_SECONDS = 40
# Меньше стольких секунд на отправку - сообщение не отправляется совсем.
NOTIFY_MIN_SECONDS = 3
# Сообщение о переводе трафика получает столько секунд и сверх бюджета проверки.
NOTIFY_FLOOR_SECONDS = 10
# Срок systemctl start/stop службы запасного транспорта.
TRANSPORT_UNIT_TIMEOUT_SECONDS = 20


def first_healthy(state: dict, names: list[str]) -> str:
    """Первый по порядку путь из названных, который отвечает; пусто, если таких нет."""
    return next((name for name in names if path_is_healthy(state, name)), "")


def open_witness(cfg: Config, state: dict, name: str) -> str:
    """Другой путь, через туннель которого сейчас можно проверять; пусто, если такого нет.

    Проверять можно, только пока путь сам отвечает и его туннель открыт: путь,
    который отдыхает в холодном резерве, ради этого не будят.
    """
    return next(
        (
            other
            for other in cfg.others(name)
            if path_is_healthy(state, other) and not state["paths"][other].get("cold")
        ),
        "",
    )


def drill_target(cfg: Config, state: dict) -> str:
    """На какой путь идёт учебное переключение: названный командой либо первый резерв."""
    name = str(state.get("drill_to") or "")
    return name if name in cfg.reserves else cfg.reserve


def interface_exists(interface: str) -> bool:
    return Path("/sys/class/net", interface).exists()


def failing_since(entry: dict) -> int | None:
    """С какого времени путь не отвечает на проверках, которые действительно шли.

    Путь холодного резерва между проверками туннеля не проверяется: для него
    срок считается с момента, когда туннель снова открыли, а не с начала отказа.
    Иначе к каждой новой проверке «прошло» бы несколько часов, и транспорт с
    исходным портом менялись бы на первой же секунде.
    """
    since = entry.get("fail_since")
    if since is None:
        return None
    return max(int(since), int(entry.get("woken_at") or 0))


def handshake_age(cfg: Config, name: str, now: int) -> int | None:
    """Сколько секунд назад туннель пути обменялся ключами; None, если ни разу."""
    try:
        output = subprocess.run(
            ["awg", "show", cfg.interface(name), "latest-handshakes"],
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    stamps = [
        int(words[1])
        for words in (line.split() for line in output.splitlines())
        if len(words) == 2 and words[1].isdigit() and int(words[1]) > 0
    ]
    return max(0, now - max(stamps)) if stamps else None


def tcp_answer(interface: str | None, host: str, port: int, timeout: float) -> str:
    """Чем адрес ответил на TCP-соединение: open, refused или silent.

    С интерфейсом соединение идёт через его туннель, без интерфейса - напрямую.
    Отказ (RST) - тоже ответ: пакет дошёл до сервера и вернулся.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            if interface:
                connection.setsockopt(
                    socket.SOL_SOCKET, SO_BINDTODEVICE, interface.encode("ascii") + b"\0"
                )
            connection.settimeout(timeout)
            connection.connect((host, port))
    except ConnectionRefusedError:
        return "refused"
    except (OSError, OverflowError, ValueError):
        # Неверный адрес или порт из настроек проверку не останавливает.
        return "silent"
    return "open"


def diagnosis_enabled(cfg: Config, name: str) -> bool:
    return cfg.liveness_port > 0 and bool(cfg.paths[name].get("server_address"))


def forget_evidence(entry: dict, address: str) -> None:
    """Забыть ответы проверок адреса: они относились к другому серверу."""
    entry.update(
        {
            "evidence_address": address,
            "address_check_due": 0,
            "address_answers": None,
            "direct_ok_at": 0,
            "outside_ok_at": 0,
        }
    )


def check_address(
    cfg: Config, state: dict, name: str, now: int, healthy: bool
) -> tuple[str, str]:
    """Проверить адрес сервера пути из России и из-за рубежа.

    Возвращает два ответа: reached или silent; для проверки из-за рубежа ещё
    unknown, когда другие пути сами не отвечают и проверять неоткуда. healthy -
    путь сейчас отвечает: тогда молчащая проверка неисправна сама, и её прежний
    ответ забывается.
    """
    entry = state["paths"][name]
    address = str(cfg.paths[name]["server_address"])
    if entry.get("evidence_address") != address:
        forget_evidence(entry, address)
    witness = open_witness(cfg, state, name)
    through = [None] + ([cfg.interface(witness)] if witness else [])
    # Обе проверки сразу: молчащая ждёт весь срок, а проверка путей идёт раз в 10 с.
    with ThreadPoolExecutor(max_workers=len(through)) as pool:
        answers = list(
            pool.map(
                lambda interface: tcp_answer(interface, address, cfg.liveness_port, cfg.probe_timeout),
                through,
            )
        )
    direct = "silent" if answers[0] == "silent" else "reached"
    outside = "unknown"
    if len(answers) > 1:
        outside = "silent" if answers[1] == "silent" else "reached"
    if direct == "reached":
        entry["direct_ok_at"] = now
    elif healthy:
        entry["direct_ok_at"] = 0
    if outside == "reached":
        entry["outside_ok_at"] = now
    elif outside == "silent" and healthy:
        entry["outside_ok_at"] = 0
    return direct, outside


def classify_failure(cfg: Config, entry: dict, direct: str, outside: str, since: int) -> str:
    """Причина отказа по двум проверкам адреса (см. таблицу в начале раздела).

    since - начало отказа: давность прежних ответов считается от него, а не от
    текущего времени, иначе причина долгого отказа со временем менялась бы сама.
    """

    def answered_before(key: str) -> bool:
        seen = int(entry.get(key) or 0)
        return seen > 0 and since - seen <= cfg.liveness_valid_seconds

    if direct == "reached":
        return "protocol"
    if outside == "reached":
        return "address" if answered_before("direct_ok_at") else "alive"
    if outside == "silent" and answered_before("outside_ok_at"):
        return "server"
    return "unknown"


def replace_advice(cfg: Config, name: str) -> str:
    """Команда замены сервера; есть готовый сервер в запасе - сразу с ним.

    Число готовых серверов рядом с настройками пути оставляет kalimera-deploy
    --spares: сам список лежит в каталоге root, службе он не виден.
    """
    try:
        ready = int(cfg.mode_file.with_name("spare-exits").read_text(encoding="ascii"))
    except (OSError, ValueError):
        ready = 0
    return REPLACE_ADVICE[name] + (" --from-spares" if ready > 0 else "")


def diagnosis_message(
    cfg: Config, name: str, code: str, reverse: object = None, spare: bool = False
) -> str:
    """Сообщение о подтверждённой причине отказа пути.

    reverse - итог обратной проверки к этому моменту; без неё сообщение прежнее.
    spare - трафик идёт другим путём: адресу этого можно дать отдых.
    """
    text = f"{cfg.label(name)}: {DIAGNOSIS_TEXT[code]}."
    if code == "uplink":
        text = f"{text} Проверьте сервер: awg-health --strict на нём и его сеть в панели хостера"
    elif code == "protocol":
        text = (
            f"{text} Запустите cascade-check: если проверки самого сервера в порядке, это "
            "фильтр, и переключатель сам пробует другой транспорт и новый исходный порт"
        )
    elif code == "address":
        text = f"{text} Сервер нужно заменить: {replace_advice(cfg, name)}"
        if spare:
            text += f". Пока замены нет, дайте адресу отдых: exit-path quarantine {name}"
    elif code == "alive":
        text = f"{text} Если связь не вернётся, сервер нужно заменить: {replace_advice(cfg, name)}"
    elif code == "server":
        text = f"{text} Проверьте сервер в панели хостера"
    measured = reverse_text(reverse)
    if measured:
        text = f"{text.rstrip('.')}. Обратная проверка: {measured}"
        if reverse_one_way(code, reverse):
            text += f". {REVERSE_ONE_WAY[:1].upper()}{REVERSE_ONE_WAY[1:]}"
    return text


def read_episodes(cfg: Config) -> list[dict]:
    if cfg.episodes_file is None:
        return []
    try:
        saved = json.loads(cfg.episodes_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [item for item in saved if isinstance(item, dict)] if isinstance(saved, list) else []


def record_episode(cfg: Config, episode: dict) -> None:
    if cfg.episodes_file is None:
        return
    episodes = (read_episodes(cfg) + [episode])[-EPISODES_KEPT:]
    try:
        cfg.episodes_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_write(cfg.episodes_file, json.dumps(episodes, ensure_ascii=False) + "\n")
    except OSError:
        log("журнал отказов путей записать не удалось")


def renew_source_port(cfg: Config, state: dict, name: str, now: int) -> bool:
    """Перевести туннель пути на новый исходный порт; False, если не удалось."""
    if cfg.source_port_range is None or not interface_exists(cfg.interface(name)):
        return False
    entry = state["paths"][name]
    low, high = cfg.source_port_range
    chooser = random.SystemRandom()
    # Занятый порт интерфейс не примет: пробуется другой.
    for _ in range(6):
        port = chooser.randint(low, high)
        if port == entry.get("source_port"):
            continue
        if run_quiet(["awg", "set", cfg.interface(name), "listen-port", str(port)]) == 0:
            entry["source_port"] = port
            entry["port_changed_at"] = now
            if isinstance(entry.get("episode"), dict):
                entry["episode"]["ports"] = int(entry["episode"].get("ports") or 0) + 1
            return True
    # Следующая попытка не раньше обычного срока: иначе команда и запись в журнал
    # повторялись бы на каждой проверке, пока интерфейс её не принимает.
    entry["port_retry_at"] = now + cfg.source_port_retry_seconds
    log(f"{cfg.label(name)}: сменить исходный порт туннеля не удалось")
    return False


def on_trial(entry: dict, now: int) -> bool:
    """Идёт ли плановая проверка прямого транспорта (см. начало раздела)."""
    return int(entry.get("trial_until") or 0) > now


def trial_silence(entry: dict, now: int) -> bool:
    """Молчит ли путь из-за идущей плановой проверки прямого транспорта.

    Проверка идёт, и на нынешнем транспорте путь ещё не отвечал: это намеренный
    перерыв, а не отказ. Путь, который после смены транспорта уже ответил и
    замолчал снова, отказал по-настоящему, хотя срок проверки ещё не вышел.
    """
    return on_trial(entry, now) and not entry.get("transport_ok")


def manage_source_ports(cfg: Config, state: dict, now: int, held: bool) -> None:
    """Сменить исходный порт путям, которые не отвечают на прямом транспорте."""
    # Во время deploy туннели останавливаются намеренно.
    if cfg.source_port_range is None or held:
        return
    for name in cfg.names:
        entry = state["paths"][name]
        since = entry.get("fail_since")
        # Туннель пути, который отдыхает в холодном резерве, закрыт: менять нечего.
        # На сервере пути идут плановые работы: он молчит не из-за блокировки.
        if int(entry["fail"]) == 0 or since is None or entry.get("cold") or planned_silence(cfg, state, name):
            continue
        # Учение, плановая проверка и запасной транспорт: порт прямого ни при чём.
        if (
            int(entry.get("transport_drill_until") or 0)
            or on_trial(entry, now)
            or transport_rank(cfg, state, name) > 0
        ):
            continue
        if now - int(failing_since(entry) or since) < cfg.source_port_after_seconds:
            continue
        changed = int(entry.get("port_changed_at") or 0)
        if changed and now - changed < cfg.source_port_retry_seconds:
            continue
        if now < int(entry.get("port_retry_at") or 0):
            continue
        if renew_source_port(cfg, state, name, now):
            log(
                f"{cfg.label(name)}: путь не отвечает {format_age(now - int(since))}, "
                "исходный порт туннеля сменён"
            )


def close_episode(cfg: Config, state: dict, name: str, now: int) -> str:
    """Путь снова отвечает: записать закончившийся отказ и забыть его причину.

    Возвращает сообщение о восстановлении, если о причине отказа сообщалось:
    иначе последним словом об этом сервере осталось бы «нужно заменить».
    """
    entry = state["paths"][name]
    episode = entry.get("episode")
    farewell = ""
    if isinstance(episode, dict):
        started = int(episode.get("started") or now)
        changed = int(entry.get("port_changed_at") or 0)
        ports = int(episode.get("ports") or 0)
        codes = [code for code in episode.get("codes") or [] if code in DIAGNOSIS_TEXT]
        direct = transport_rank(cfg, state, name) == 0
        # Итог обратной проверки за весь отказ; без неё поля в записи нет.
        reverse = reverse_verdict(cfg, episode, now)
        # Короткий сбой без подтверждённой причины в журнал не идёт: такие бывают
        # при каждой перезагрузке сервера.
        if codes or episode.get("unknown") or now - started >= cfg.diagnosis_after_seconds:
            record_episode(
                cfg,
                {
                    **({"reverse": reverse} if reverse is not None else {}),
                    "path": name,
                    "started": started,
                    "ended": now,
                    "codes": codes,
                    "unknown": bool(episode.get("unknown")),
                    "ports": ports,
                    # Через сколько секунд после смены исходного порта путь ответил:
                    # только если ответил прямым транспортом и вскоре после смены.
                    # Совпадение ещё не причина: сервер мог вернуться и сам.
                    "after_port": (
                        now - changed
                        if ports and direct and changed >= started
                        and now - changed <= PORT_CREDIT_SECONDS
                        else None
                    ),
                    "direct": direct,
                },
            )
        notified = entry.get("diagnosis_notified")
        if notified in EPISODE_CAUSE:
            farewell = (
                f"{cfg.label(name)}: путь снова отвечает, отказ длился "
                f"{format_age(now - started)}. Причина была: {EPISODE_CAUSE[notified]}."
            )
            measured = reverse_text(reverse, past=True)
            if measured:
                farewell += f" Обратная проверка за время отказа: {measured}."
    entry.update(
        {
            "episode": None,
            "diagnosis": None,
            "confirmed": None,
            "diagnosis_notified": "",
            "notice_retry_at": 0,
        }
    )
    return farewell


def diagnose_paths(cfg: Config, state: dict, now: int, held: bool) -> list[str]:
    """Определить причину отказа путей и вести журнал отказов.

    Возвращает сообщения о восстановлении: их отправляет send_notices, когда
    состояние уже записано.
    """
    farewells: list[str] = []
    for name in cfg.names:
        entry = state["paths"][name]
        if int(entry["fail"]) == 0:
            # Плановая проверка кончилась, когда путь ответил на выбранном
            # транспорте. В ту проверку, что её начала, путь ещё «отвечает» по
            # результату на прежнем транспорте.
            if entry.get("transport_ok"):
                entry["trial_until"] = 0
            if entry.get("episode") or entry.get("diagnosis") or entry.get("confirmed"):
                farewell = close_episode(cfg, state, name, now)
                if farewell:
                    farewells.append(farewell)
            # Путь, который отдыхает в холодном резерве, сейчас не проверяется: о
            # нём говорит сердцебиение, а ответы обновляются при проверке туннеля.
            if (
                not diagnosis_enabled(cfg, name)
                or held
                or entry["healthy_since"] is None
                or entry.get("cold")
            ):
                continue
            # Сервер заменён: ответы прежнего забываются, новый проверяется сразу.
            if entry.get("evidence_address") != str(cfg.paths[name]["server_address"]):
                forget_evidence(entry, str(cfg.paths[name]["server_address"]))
            # Проверки впрок: без них молчание при отказе ничего не значило бы.
            if now >= int(entry.get("address_check_due") or 0):
                answers = check_address(cfg, state, name, now, healthy=True)
                shown = list(answers)
                # Другой путь отдыхает: из-за рубежа адрес проверится вместе с его
                # туннелем. До тех пор остаётся прежний ответ, а проверка не
                # считается неудачной и не повторяется каждые пять минут.
                resting = answers[1] == "unknown" and any(
                    state["paths"][other].get("cold") for other in cfg.others(name)
                )
                if resting:
                    previous = entry.get("address_answers")
                    known = isinstance(previous, list) and len(previous) == 2
                    shown[1] = previous[1] if known and previous[1] != "unknown" else "resting"
                entry["address_answers"] = shown
                entry["address_check_due"] = now + (
                    cfg.liveness_check_seconds
                    if answers == ("reached", "reached") or (resting and answers[0] == "reached")
                    else LIVENESS_RECHECK_SECONDS
                )
            continue
        since = entry.get("fail_since")
        # Deploy, учение, плановая проверка прямого транспорта и плановые работы
        # на сервере останавливают туннель намеренно: это не отказ.
        if (
            since is None
            or held
            or int(entry.get("transport_drill_until") or 0)
            or on_trial(entry, now)
            or planned_silence(cfg, state, name)
        ):
            continue
        if int(entry["fail"]) < cfg.fail_threshold:
            continue
        if not isinstance(entry.get("episode"), dict):
            entry["episode"] = {"started": int(since), "codes": [], "ports": 0}
            # Запросы EXIT, пришедшие до того, как отказ был открыт, уже записаны
            # в состоянии пути: они входят в счёт этого отказа.
            track_reverse(cfg, state, name, now, opened=True)
        episode = entry["episode"]
        if not diagnosis_enabled(cfg, name) or now - int(since) < cfg.diagnosis_after_seconds:
            continue
        last = entry.get("diagnosis") if isinstance(entry.get("diagnosis"), dict) else None
        if last is not None:
            wait = (
                cfg.diagnosis_interval_seconds
                if int(last.get("seen") or 0) >= 2
                else cfg.diagnosis_confirm_seconds
            )
            if now - int(last.get("at") or 0) < wait:
                continue
        age = handshake_age(cfg, name, now)
        # Обмен ключами после начала отказа: туннель жив. Рукопожатие, которое
        # было до отказа, ничего не доказывает, хотя и выглядит свежим. У пути,
        # который отдыхает в холодном резерве, рукопожатие не обновляется: о туннеле
        # говорит то, что прошло при последней его проверке.
        if (
            age is not None
            and (age <= HANDSHAKE_FRESH_SECONDS or entry.get("cold"))
            and now - age >= int(failing_since(entry) or since)
        ):
            code, direct, outside = "uplink", "", ""
        else:
            direct, outside = check_address(cfg, state, name, now, healthy=False)
            code = classify_failure(cfg, entry, direct, outside, int(since))
        seen = int(last.get("seen") or 0) + 1 if last is not None and last.get("code") == code else 1
        entry["diagnosis"] = {
            "code": code, "at": now, "direct": direct, "outside": outside, "seen": seen,
        }
        # Причина подтверждена второй проверкой: только такая идёт в журнал,
        # cascade-check и Telegram.
        if seen < 2:
            continue
        if code == "unknown":
            # «Установить не удалось» уже подтверждённую причину не отменяет.
            episode["unknown"] = True
            continue
        entry["confirmed"] = {"code": code, "at": now}
        # Состояние читается из файла: список причин мог оказаться не списком.
        known = episode.get("codes") if isinstance(episode.get("codes"), list) else []
        # Последняя подтверждённая причина стоит последней.
        episode["codes"] = [item for item in known if item != code] + [code]
    return farewells


def notify_cause(cfg: Config, message: str) -> bool:
    """Отправить сообщение о причине отказа; True, если оно ушло.

    Срок короче обычного: сообщений за одну проверку может быть несколько, а на
    всю проверку у службы минута.
    """
    return notify_within(cfg, message, NOTICE_TIMEOUT_SECONDS)


def send_notices(cfg: Config, state: dict, now: int, farewells: list[str]) -> None:
    """Отправить сообщения о смене транспорта, о причинах отказа и о восстановлении.

    Вызывается после записи состояния: если Telegram отвечает медленно и служба
    по сроку прервёт проверку, решения переключателя уже сохранены. Неотправленное
    сообщение о причине повторяется через NOTICE_RETRY_SECONDS.
    """
    pending, cfg.pending_notices = cfg.pending_notices, []
    for message in pending:
        notify(cfg, message)
    for message in farewells:
        log(message)
        notify_cause(cfg, message)
    for name in cfg.names:
        entry = state["paths"][name]
        confirmed = entry.get("confirmed")
        if (
            int(entry["fail"]) == 0
            or not isinstance(confirmed, dict)
            or confirmed.get("code") not in DIAGNOSIS_TEXT
            or confirmed["code"] == entry.get("diagnosis_notified")
            or now < int(entry.get("notice_retry_at") or 0)
        ):
            continue
        episode = entry.get("episode")
        message = diagnosis_message(
            cfg, name, confirmed["code"],
            episode.get("reverse") if isinstance(episode, dict) else None,
            spare=name != state["active"] and name not in cfg.quarantine,
        )
        log(message)
        if notify_cause(cfg, message):
            entry["diagnosis_notified"] = confirmed["code"]
        else:
            entry["notice_retry_at"] = now + NOTICE_RETRY_SECONDS
        write_state(cfg, state)
        # Не больше одного сообщения о причине за проверку.
        return


# --- Обратная проверка ---
#
# Туннель всегда начинает ENTRY, и все проверки выше идут от ENTRY к EXIT. Когда
# адрес EXIT заблокирован, по ним не видно, закрыто ли обратное направление:
# проходят ли соединения, которые начинает сам EXIT. От этого зависит, поможет
# ли обратный туннель. При reverse_probe это измеряется.
#
# Программа на EXIT (reverse-probe), перестав слышать ENTRY, отправляет на его
# адрес короткие запросы по TCP и UDP. На ENTRY их никто не слушает: запросы
# считают правила отдельной цепочки межсетевого экрана, которая стоит раньше
# правил UFW. Правило отвечает отказом, и только адресу своего EXIT, чтобы EXIT
# получил ответ: на TCP - сбросом соединения, на UDP - сообщением «порт
# недоступен». Остальные правила ENTRY не меняются.
#
# Портов два. Запрос идёт на порт запроса; когда на предыдущий запрос того же
# протокола ENTRY ответил, следующий идёт на порт подтверждения. Пакет на порту
# подтверждения означает, что ответ ENTRY дошёл до EXIT. Подтверждением для
# отказа пути считается только пакет, перед которым в этом же отказе уже
# приходил запрос: первый пакет на порту подтверждения говорит об ответе,
# полученном ещё до отказа.
#
# Счётчики правил читаются и обнуляются при каждой проверке. Время последнего
# прихода каждого из четырёх видов пакетов хранится в состоянии пути. В запись
# об отказе пути попадает итог по каждому протоколу:
#
#   confirmed - пришло подтверждение: запросы доходят, и ответы возвращаются;
#   reached   - запросы приходили, подтверждения не было;
#   silent    - не пришло ничего, хотя отказ длился дольше, чем EXIT нужно на
#               несколько запросов (reverse_minimum);
#   unknown   - отказ слишком короткий, либо EXIT всё это время слышал ENTRY и
#               запросов не отправлял (причина «сервер потерял выход в интернет»).
#
# Для UDP «запросы приходили, подтверждения не было» потерю ответов не
# доказывает: сообщения «порт недоступен» часто отбрасывают по дороге.
#
# Сервер холодного резерва не слышит ENTRY часами и шлёт запросы всё это время,
# редко: время последнего запроса от него - постоянная проверка обратного
# направления.
#
# Это только измерение: ни путь, ни транспорт, ни исходный порт от него не
# зависят.

REVERSE_PROTOCOLS = ("tcp", "udp")
REVERSE_KINDS = ("probe", "confirm")
REVERSE_HOOK = "INPUT"
REVERSE_VERDICTS = ("confirmed", "reached", "silent", "unknown")
# Итог обратной проверки словами: пока отказ длится и когда он закончился.
REVERSE_TEXT = {
    "confirmed": (
        "обратное направление работает: запросы EXIT доходят до ENTRY, и ответы возвращаются",
        "обратное направление работало: запросы EXIT доходили до ENTRY, и ответы возвращались",
    ),
    "reached": (
        "запросы EXIT доходят до ENTRY, подтверждения ответов нет",
        "запросы EXIT доходили до ENTRY, подтверждения ответов не было",
    ),
    "silent": ("от EXIT ничего не приходит", "от EXIT ничего не приходило"),
}
REVERSE_ONE_WAY = (
    "блокировка похожа на одностороннюю: соединения, начатые с адреса сервера, проходят"
)
# Итог одним словом для таблицы отказов.
REVERSE_SHORT = {"confirmed": "работает", "reached": "доходит", "silent": "молчит"}


def reverse_key(protocol: str, kind: str) -> str:
    """Ключ состояния пути: когда пришёл последний пакет этого вида."""
    return f"reverse_{protocol}_{kind}_at"


def reverse_address(cfg: Config, name: str) -> str:
    """Адрес сервера пути, от которого ждут запросы; пусто, если он не задан."""
    address = str(cfg.paths[name].get("server_address") or "")
    try:
        return str(ipaddress.IPv4Address(address))
    except ValueError:
        return ""


def reverse_rules(cfg: Config) -> list[tuple[str, list[str]]]:
    """Правила цепочки обратной проверки: метка счётчика и само правило."""
    rules: list[tuple[str, list[str]]] = []
    if cfg.reverse is None:
        return rules
    for name in cfg.names:
        address = reverse_address(cfg, name)
        if not address:
            continue
        for kind in REVERSE_KINDS:
            port = cfg.reverse["confirm_port" if kind == "confirm" else "port"]
            for protocol in REVERSE_PROTOCOLS:
                marker = f"reverse:{name}:{protocol}:{kind}"
                answer = "tcp-reset" if protocol == "tcp" else "icmp-port-unreachable"
                rules.append(
                    (
                        marker,
                        [
                            "-s", address, "-p", protocol, "--dport", str(port),
                            "-m", "comment", "--comment", marker,
                            "-j", "REJECT", "--reject-with", answer,
                        ],
                    )
                )
    return rules


def read_reverse_counters(chain: str) -> tuple[dict[str, int], int] | None:
    """Счётчики пакетов правил цепочки по меткам и число правил; None, если цепочки нет."""
    try:
        result = subprocess.run(
            [*IPTABLES, "-nvxL", chain], capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    counters: dict[str, int] = {}
    count = 0
    for line in result.stdout.splitlines():
        words = line.split()
        if not words or not words[0].isdigit():
            continue
        count += 1
        # В выводе метка окружена "/* ... */".
        marker = next((word for word in words if word.startswith("reverse:")), "")
        if marker:
            counters[marker] = counters.get(marker, 0) + int(words[0])
    return counters, count


def reverse_hook_matches(cfg: Config, chain: str) -> bool:
    """Подключена ли цепочка один раз и раньше правил UFW.

    Перед ней может стоять только цепочка, которой переключатель закрывает
    прямой транспорт: та требует первого места, и спор двух цепочек за него
    пересобирал бы обе при каждой проверке.
    """
    hooked = chain_rules(REVERSE_HOOK)
    if not hooked:
        return False
    jump = ["-A", REVERSE_HOOK, "-j", chain]
    places = [index for index, line in enumerate(hooked) if line.split() == jump]
    if len(places) != 1:
        return False
    return places[0] == 0 or (
        places[0] == 1 and hooked[0].split() == ["-A", REVERSE_HOOK, "-j", cfg.transport_chain]
    )


def apply_reverse_firewall(cfg: Config, chain: str, rules: list[tuple[str, list[str]]]) -> bool:
    """Собрать цепочку заново. Счётчики при этом начинаются с нуля."""
    run_quiet([*IPTABLES, "-N", chain])
    done = run_quiet([*IPTABLES, "-F", chain]) == 0
    for _marker, rule in rules:
        done = run_quiet([*IPTABLES, "-A", chain, *rule]) == 0 and done
    unhook_chain(REVERSE_HOOK, chain)
    hooked = chain_rules(REVERSE_HOOK) or []
    behind = bool(hooked) and hooked[0].split() == ["-A", REVERSE_HOOK, "-j", cfg.transport_chain]
    place = "2" if behind else "1"
    return run_quiet([*IPTABLES, "-I", REVERSE_HOOK, place, "-j", chain]) == 0 and done


def remove_reverse_firewall(chain: str) -> None:
    unhook_chain(REVERSE_HOOK, chain)
    run_quiet([*IPTABLES, "-F", chain])
    run_quiet([*IPTABLES, "-X", chain])


def sync_reverse_firewall(cfg: Config, state: dict) -> dict[str, int] | None:
    """Привести цепочку обратной проверки к настройкам и прочитать её счётчики.

    Возвращает число пакетов по меткам правил, пришедших с прошлой проверки;
    None, если правила применить не удалось. Выполняется при каждой проверке:
    цепочку могла сбросить пересборка межсетевого экрана. Когда функция
    выключена, цепочка удаляется. Имя созданной цепочки хранится в состоянии:
    удаляется именно она, даже если в настройках имя уже другое.
    """
    rules = reverse_rules(cfg)
    chain = cfg.reverse["chain"] if cfg.reverse is not None else ""
    built = str(state.get("reverse_chain") or "")
    if built and (not rules or built != chain):
        remove_reverse_firewall(built)
        state.update({"reverse_chain": "", "reverse_rules": []})
    if not rules:
        return {}
    signature = [" ".join(rule) for _marker, rule in rules]
    listing = read_reverse_counters(chain)
    same_rules = state.get("reverse_rules") == signature
    # Счётчики читаются до сверки: пакеты, пришедшие к цепочке, которую сейчас
    # придётся собрать заново, не теряются. Счётчики правил для прежнего адреса
    # сервера к новому не относятся.
    counters = dict(listing[0]) if listing is not None and same_rules else {}
    intact = (
        listing is not None
        and same_rules
        and listing[1] == len(rules)
        and set(listing[0]) == {marker for marker, _rule in rules}
        and reverse_hook_matches(cfg, chain)
    )
    if intact:
        # Счётчики обнуляются, только когда в них что-то есть.
        if any(counters.values()):
            run_quiet([*IPTABLES, "-Z", chain])
        return counters
    # Отметка ставится до сборки: цепочку, собранную наполовину, тоже нужно
    # уметь удалить.
    state["reverse_chain"] = chain
    if not apply_reverse_firewall(cfg, chain, rules):
        state["reverse_rules"] = []
        return None
    state["reverse_rules"] = signature
    return counters


def reverse_minimum(cfg: Config, resting: bool) -> int:
    """Сколько секунд должен длиться отказ, чтобы молчание EXIT что-то значило.

    За это время EXIT успевает отправить не меньше двух запросов. Сервер, который
    до отказа нёс трафик, начинает после quiet_seconds молчания ENTRY и шлёт
    запросы часто. Сервер, который отдыхал в холодном резерве, не слышит ENTRY
    давно и шлёт их редко.
    """
    reverse = cfg.reverse or {}
    period = int(reverse.get("tick_seconds", 30))
    if resting:
        return 2 * (int(reverse.get("slow_interval", (180, 540))[1]) + period)
    return int(reverse.get("quiet_seconds", 90)) + 2 * (
        int(reverse.get("fast_interval", (30, 60))[1]) + period
    )


def reverse_verdict(cfg: Config, episode: dict, ended: int) -> dict[str, str] | None:
    """Итог обратной проверки за отказ по каждому протоколу; None, если её не было."""
    seen = episode.get("reverse_seen")
    if cfg.reverse is None or not isinstance(seen, dict):
        return None
    # Срок считается с начала отказа либо с момента, когда обратную проверку
    # включили посреди него: до этого запросы никто не считал.
    started = max(int(episode.get("started") or ended), int(episode.get("reverse_from") or 0))
    long_enough = ended - started >= reverse_minimum(cfg, bool(episode.get("resting")))
    # Туннель работал, а сервер был без выхода в интернет: EXIT слышал ENTRY и
    # запросов не отправлял. Их отсутствие тогда ничего не значит.
    codes = episode.get("codes") if isinstance(episode.get("codes"), list) else []
    heard = bool(codes) and codes[-1] == "uplink"
    verdict: dict[str, str] = {}
    for protocol in REVERSE_PROTOCOLS:
        item = seen.get(protocol) if isinstance(seen.get(protocol), dict) else {}
        if int(item.get("confirmed") or 0):
            verdict[protocol] = "confirmed"
        elif int(item.get("first") or 0):
            verdict[protocol] = "reached"
        else:
            verdict[protocol] = "silent" if long_enough and not heard else "unknown"
    return verdict


def track_reverse(cfg: Config, state: dict, name: str, now: int, opened: bool = False) -> None:
    """Вести в открытом отказе пути счёт запросов, пришедших от его сервера.

    opened - отказ открыт этой же проверкой: запросы считались с самого его
    начала. Иначе счёт начат позже, например функцию включили посреди отказа.
    """
    entry = state["paths"][name]
    episode = entry.get("episode")
    if cfg.reverse is None or not isinstance(episode, dict) or not reverse_address(cfg, name):
        return
    seen = episode.get("reverse_seen")
    if not isinstance(seen, dict):
        seen = episode["reverse_seen"] = {}
        if not opened:
            episode["reverse_from"] = now
        # Отдыхал ли сервер в холодном резерве, когда отказ начался: от этого
        # зависит, как часто он шлёт запросы.
        episode["resting"] = bool(cfg.cold_standby and name != state["active"])
    started = int(episode.get("started") or now)
    for protocol in REVERSE_PROTOCOLS:
        item = seen.get(protocol)
        if not isinstance(item, dict):
            item = seen[protocol] = {"first": 0, "confirmed": 0}
        confirm = int(entry.get(reverse_key(protocol, "confirm")) or 0)
        arrived = [
            stamp
            for stamp in (int(entry.get(reverse_key(protocol, "probe")) or 0), confirm)
            if stamp >= started
        ]
        if arrived and not int(item.get("first") or 0):
            item["first"] = min(arrived)
        # Подтверждение - пакет на порту подтверждения, пришедший позже первого
        # запроса этого отказа: он говорит об ответе, отправленном уже в отказе.
        first = int(item.get("first") or 0)
        if first and confirm > first:
            item["confirmed"] = confirm
    episode["reverse"] = reverse_verdict(cfg, episode, now)


def forget_reverse(entry: dict, address: str) -> None:
    """Забыть запросы прежнего сервера: к новому адресу они не относятся."""
    entry["reverse_address"] = address
    for protocol in REVERSE_PROTOCOLS:
        for kind in REVERSE_KINDS:
            entry[reverse_key(protocol, kind)] = 0


def manage_reverse(cfg: Config, state: dict, now: int) -> None:
    """Обратная проверка: правила на ENTRY и время прихода запросов от каждого EXIT."""
    if cfg.reverse is None and not state.get("reverse_chain"):
        return
    counters = sync_reverse_firewall(cfg, state)
    if cfg.reverse is None:
        state["reverse_failed"] = False
        return
    failed = counters is None
    # В журнал - один раз, а не при каждой проверке, пока правила не применяются.
    if failed and not state.get("reverse_failed"):
        log("правила обратной проверки на ENTRY применить не удалось")
    state["reverse_failed"] = failed
    for name in cfg.names:
        entry = state["paths"][name]
        address = reverse_address(cfg, name)
        if entry.get("reverse_address") != address:
            forget_reverse(entry, address)
        for protocol in REVERSE_PROTOCOLS:
            for kind in REVERSE_KINDS:
                if (counters or {}).get(f"reverse:{name}:{protocol}:{kind}", 0) > 0:
                    entry[reverse_key(protocol, kind)] = now
        track_reverse(cfg, state, name, now)


def reverse_text(reverse: object, past: bool = False) -> str:
    """Итог обратной проверки одной фразой; пусто, если сказать нечего."""
    if not isinstance(reverse, dict):
        return ""
    tense = 1 if past else 0
    groups = {
        verdict: [name.upper() for name in REVERSE_PROTOCOLS if reverse.get(name) == verdict]
        for verdict in REVERSE_TEXT
    }
    parts: list[str] = []
    if groups["confirmed"]:
        parts.append(f"{REVERSE_TEXT['confirmed'][tense]} ({' и '.join(groups['confirmed'])})")
    if groups["reached"]:
        names = " и ".join(groups["reached"])
        if parts:
            tail = "подтверждения ответов не было" if past else "подтверждения ответов нет"
            verb = "доходили" if past else "доходят"
            parts.append(f"по {names} запросы {verb}, {tail}")
        else:
            both = len(groups["reached"]) == len(REVERSE_PROTOCOLS)
            parts.append(REVERSE_TEXT["reached"][tense] + ("" if both else f" ({names})"))
    if groups["silent"]:
        names = " и ".join(groups["silent"])
        if parts:
            parts.append(f"по {names} " + ("ничего не приходило" if past else "ничего не приходит"))
        else:
            both = len(groups["silent"]) == len(REVERSE_PROTOCOLS)
            parts.append(REVERSE_TEXT["silent"][tense] + ("" if both else f" ({names})"))
    return "; ".join(parts)


def reverse_confirmed(reverse: object) -> bool:
    return isinstance(reverse, dict) and "confirmed" in reverse.values()


def reverse_one_way(code: object, reverse: object) -> bool:
    """Адрес из России закрыт, а соединения, начатые сервером, проходят в обе стороны."""
    return code == "address" and reverse_confirmed(reverse)


def reverse_short(reverse: object) -> str:
    """Лучший из итогов по двум протоколам одним словом для таблицы отказов."""
    if isinstance(reverse, dict):
        for verdict, word in REVERSE_SHORT.items():
            if verdict in reverse.values():
                return word
    return "-"


def reverse_quiet_window(cfg: Config) -> int:
    """Сколько секунд после начала устойчивой работы пути ещё могут прийти запросы.

    EXIT начинает их после quiet_seconds молчания ENTRY; запрос, отправленный
    перед самым возвратом связи, ENTRY засчитывает при следующей проверке.
    """
    reverse = cfg.reverse or {}
    period = int(reverse.get("tick_seconds", 30))
    return int(reverse.get("quiet_seconds", 90)) + int(reverse.get("fast_interval", (30, 60))[1]) + 2 * period


def reverse_arrival_text(cfg: Config, state: dict, name: str, now: int) -> str:
    """Что сейчас значат запросы обратной проверки от сервера пути.

    Продолжение фразы «запросы от сервера: ...». Пусто, если обратная проверка
    выключена или адрес сервера не задан.

    EXIT отправляет запросы, только когда 90 секунд не слышит ENTRY. У пути,
    который отвечает, их нет - и это обычное состояние, а не отказ: строка
    говорит это прямо, а не «последний 4 ч назад». Запросы, которые приходят,
    хотя путь давно отвечает, - не отказ каскада, а признак того, что EXIT не
    видит пакетов туннеля (счётчик интерфейса не растёт или не читается).
    Путь, который отдыхает в холодном резерве, ENTRY не слышит часами: его
    запросы - обычная проверка обратного направления.
    """
    if cfg.reverse is None or not reverse_address(cfg, name):
        return ""
    if state.get("reverse_failed"):
        return "правила на ENTRY применить не удалось, запросы не считаются"
    entry = state["paths"][name]
    stamps = {
        (protocol, kind): int(entry.get(reverse_key(protocol, kind)) or 0)
        for protocol in REVERSE_PROTOCOLS
        for kind in REVERSE_KINDS
    }
    latest = max(stamps.values())
    confirmed = max(stamps[(protocol, "confirm")] for protocol in REVERSE_PROTOCOLS)
    cold = bool(entry.get("cold"))
    healthy = path_is_healthy(state, name) and not cold

    def last_part() -> str:
        names = " и ".join(
            protocol.upper()
            for protocol in REVERSE_PROTOCOLS
            if latest - max(stamps[(protocol, kind)] for kind in REVERSE_KINDS) <= 15
        )
        return f"последний {format_age(now - latest)} назад ({names})"

    def confirm_part() -> str:
        if confirmed:
            return f"ответ ENTRY до сервера дошёл, подтверждение {format_age(now - confirmed)} назад"
        return "подтверждений ответа ENTRY не было"

    if healthy:
        steady = int(entry["healthy_since"]) + reverse_quiet_window(cfg)
        # Только пока запросы продолжают приходить. Раньше одна случайная пара
        # запросов оставляла это замечание в exit-path status и cascade-check на
        # всё время, пока путь работал без сбоев, - хоть на сутки.
        if latest > steady and now - latest <= reverse_quiet_window(cfg):
            return (
                f"приходят, хотя путь отвечает: {last_part()}; EXIT не видит пакетов туннеля от ENTRY "
                "(счётчик интерфейса не растёт или не читается) - reverse-probe status на этом EXIT"
            )
        text = "запросов нет: EXIT слышит ENTRY и не отправляет их"
        if latest:
            text += f"; {last_part()}, когда ENTRY молчал"
            if confirmed >= latest - 15:
                text += "; ответ ENTRY тогда дошёл"
        return text
    if not latest:
        if cold:
            return "не приходили; сервер отдыхает в холодном резерве, запросы начнутся, когда он не услышит ENTRY"
        return "не приходили"
    text = f"{last_part()}; {confirm_part()}"
    if cold:
        return (
            f"сервер отдыхает в холодном резерве и ENTRY не слышит: запросы - обычная проверка обратного "
            f"направления; {text}"
        )
    since = entry.get("fail_since")
    if int(entry["fail"]) > 0 and since is not None:
        # Запросы этого отказа дошли, а подтверждения после них нет, хотя EXIT
        # успел бы его отправить: ответы ENTRY до сервера не доходят.
        first = min((stamp for stamp in stamps.values() if stamp >= int(since)), default=0)
        reverse = cfg.reverse or {}
        enough = int(reverse.get("fast_interval", (30, 60))[1]) + 2 * int(reverse.get("tick_seconds", 30))
        if first and confirmed <= first and now - first >= enough:
            text += "; ответы ENTRY до сервера не доходят: похоже на блокировку направления ENTRY → EXIT"
    return text


# --- Холодный резерв ---
#
# Обычно оба туннеля работают постоянно: каждый проверяется раз в 10 секунд, и с
# адреса ENTRY на адрес резервного сервера круглые сутки идёт тот же поток
# пакетов, что и на основной. Наблюдателю виден второй такой же канал, и адрес
# резерва известен задолго до того, как резерв понадобится.
#
# При cold_standby туннель пути, который не несёт трафик, закрыт: его пакеты не
# покидают ENTRY (правила closed_transport_rules), keepalive выключен, служба
# запасного транспорта остановлена, а зарубежные имена пересылаются только
# резолверу действующего пути. О сервере сообщают две проверки:
#
#   * сердцебиение - TCP-соединение с адресом сервера мимо туннеля, на порт, где
#     сервер отвечает отказом только ENTRY и второму EXIT. В нём нет ни одного
#     байта данных и ничего от туннеля. Срок до следующего каждый раз выбирается
#     заново из cold_heartbeat_seconds;
#   * проверка туннеля - туннель открывается, проходит обычные проверки и
#     закрывается с первым ответом. Срок до следующей выбирается из
#     cold_check_seconds. Проверка не дольше окна (cold_window): за него путь с
#     запасным транспортом успевает попробовать оба.
#
# Сердцебиение начинает ENTRY: туннель тоже начинает он, и проверять нужно это
# направление. Замолчавшее сердцебиение, которое до того отвечало, сразу
# запускает проверку туннеля: она покажет, отказал сервер или только проверка
# адреса. Вернувшееся - тоже: сервер снова доступен.
#
# Отдыхающий путь открывается не только по расписанию (warm_reason):
#
#   * действующий путь не ответил на проверку - резерв проверяется сразу и к
#     третьей неудаче уже известно, отвечает ли он. Переход занимает столько же,
#     сколько с постоянно открытым резервом. Когда резервов два, открываются оба:
#     отказ редок, а выбирать нужно из тех, кто отвечает сейчас;
#   * трафик стоит на резервном пути, а основной на последней проверке ответил -
#     основной открыт и проверяется непрерывно, пока трафик на него не вернётся:
#     правило возврата прежнее и требует непрерывных ответов. Адрес основного и
#     так несёт весь трафик, скрывать тут нечего;
#   * так же, когда действующий путь теряет пакеты или идёт запасным транспортом,
#     а другой путь на последней проверке был лучше;
#   * deploy, учения, команда check и команды, которые сами идут через туннель.
#
# Роли симметричны: после перехода на резервный сервер отдыхает основной и
# проверяется так же. Так же и после exit-path prefer standby: обычным путём
# становится резервный EXIT, и отдыхает основной (раздел "Предпочитаемый путь").
# Пока отдыхающий путь не отвечает, его туннель открывается всё реже:
# через несколько минут, затем с удвоением срока до обычного. Попыток
# рукопожатия к недоступному адресу между проверками нет совсем.
#
# Трафик никогда не переводится на путь, который не проверен в эту же проверку.
#
# Устойчивость пути (healthy_since) после каждого открытия туннеля считается
# заново: по одной проверке раз в несколько часов о непрерывной работе судить
# нельзя.

# Окно проверки туннеля у пути без запасного транспорта.
COLD_WINDOW_SECONDS = 60
# Сердцебиение: сколько молчаний подряд считаются молчанием и через сколько
# секунд повторяется первое неответившее.
COLD_BEAT_MISSES = 2
COLD_BEAT_RETRY_RANGE = (30, 90)
# Через сколько секунд проверяется туннель, когда сердцебиение замолчало или
# вернулось, и как часто такая внеочередная проверка допустима.
COLD_PROMPT_RANGE = (30, 120)
COLD_PROMPT_SPACING_SECONDS = 600
# Путь перестал отвечать: первая проверка туннеля и основа срока следующих.
COLD_FIRST_RETRY_RANGE = (120, 300)
COLD_RETRY_RANGE = (900, 1800)
# Сколько команда ждёт ответа открытого ею пути и как часто его проверяет.
COMMAND_WAIT_SECONDS = 45
COMMAND_POLL_SECONDS = 5


def spread(low: int, high: int) -> int:
    """Срок из диапазона: каждый раз другой, чтобы проверки не шли по часам."""
    return random.SystemRandom().randint(int(low), int(high))


def cold_window(cfg: Config, name: str) -> int:
    """Сколько секунд длится проверка туннеля, если путь не отвечает."""
    transports = cfg.transports(name)
    if transports:
        # Попытка на каждом транспорте и время, за которое сторож на EXIT его
        # откроет.
        return len(transports) * cfg.transport_trial_seconds + 60
    return COLD_WINDOW_SECONDS


def tunnel_keepalive(cfg: Config, name: str) -> tuple[str, str]:
    """Ключ пира туннеля и его keepalive: число секунд или off."""
    try:
        output = subprocess.run(
            ["awg", "show", cfg.interface(name), "persistent-keepalive"],
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return "", ""
    for line in output.splitlines():
        words = line.split()
        if len(words) == 2:
            return words[0], words[1]
    return "", ""


def ensure_keepalive(cfg: Config, name: str, cold: bool) -> None:
    """Выключить keepalive туннеля у отдыхающего пути и вернуть его открытому.

    Правила на ENTRY и так не выпускают пакеты закрытого туннеля. Без keepalive
    интерфейс их и не создаёт: тишина сохраняется, даже если правила на секунды
    сбросит пересборка межсетевого экрана.
    """
    seconds = cfg.keepalive(name)
    if seconds <= 0 or not interface_exists(cfg.interface(name)):
        return
    key, current = tunnel_keepalive(cfg, name)
    wanted = "off" if cold else str(seconds)
    if key and current != wanted:
        run_quiet(
            ["awg", "set", cfg.interface(name), "peer", key,
             "persistent-keepalive", "0" if cold else str(seconds)]
        )


def warm_reason(cfg: Config, state: dict, mode: str, name: str, now: int, held: bool) -> str:
    """Зачем туннель пути открыт на этой проверке; пусто - путь отдыхает."""
    active = state["active"]
    if name == active:
        return "несёт трафик"
    # Адрес в карантине: открыт только на пробу, и во время deploy тоже закрыт.
    if name in cfg.quarantine:
        until = int(state["paths"][name].get("check_until") or 0)
        return QUARANTINE_PROBE_TEXT if until > now else ""
    if not cfg.cold_standby:
        return "холодный резерв выключен"
    # Deploy перезапускает интерфейсы и проверяет серверы: оба туннеля работают.
    if held:
        return "идёт deploy"
    entry = state["paths"][name]
    mine = state["paths"][active]
    if mode == name:
        return "путь закреплён командой exit-path use"
    # Учение: открыты путь, на который оно идёт, и обычный путь, на который трафик
    # вернётся. Третий путь в учении не участвует и отдыхает.
    if int(state.get("drill_until") or 0) > now and name in (
        drill_target(cfg, state), cfg.preferred
    ):
        return "учебное переключение"
    if (
        int(entry.get("transport_drill_until") or 0)
        or entry.get("retest_now")
        or on_trial(entry, now)
    ):
        return "проверка транспорта туннеля"
    if int(entry.get("hold_until") or 0) > now:
        return "открыт командой"
    if int(entry.get("check_until") or 0) > now:
        return "проверка туннеля"
    # Путь закреплён командой: трафик на другой не уйдёт, готовить его незачем.
    if mode != "auto":
        return ""
    # Трафик вынужденно идёт через сервер под работами (второй путь отказывал).
    # Второй путь проверяется каждый раз, как без холодного резерва: у пути,
    # который отдыхает, срок устойчивых ответов не набирается, и трафик не ушёл
    # бы с сервера, который оператор собирается выключить.
    if cfg.works and cfg.works == active:
        return "трафик ждёт увода с сервера под работами"
    if int(mine["fail"]) > 0:
        return "действующий путь не отвечает"
    # Выбор самого быстрого пути: открыты все пути, которые не отказали. Одна
    # неудачная проверка - ещё не отказ: путь остаётся открытым и, если дальше
    # отвечает, участвует в выборе. Найдено на рабочем каскаде: резервный EXIT не
    # ответил на одной проверке сразу после deploy, его туннель закрылся, и выбор
    # прошёл без него.
    if (
        cfg.fastest
        and isinstance(state.get("initial"), dict)
        and int(entry["fail"]) < cfg.fail_threshold
    ):
        return initial_title(state.get("initial"))
    # Испытательный срок: перед выбором пути туннель открыт заранее, чтобы к
    # выбору набрались чистые проверки. Путь, который не отвечает, не держится.
    if (
        cfg.fastest
        and int(entry["fail"]) < cfg.fail_threshold
        and probation_open(cfg, state, name, now)
    ):
        return PROBATION_TEXT
    if not path_is_healthy(state, name):
        return ""
    # Самый быстрый путь: открыт только кандидат, который измеряется рядом с
    # действующим путём. Возврата на обычный путь в этом режиме нет.
    if cfg.fastest:
        candidate = state.get("candidate")
        if isinstance(candidate, dict) and candidate.get("name") == name:
            return CANDIDATE_TEXT.get(str(candidate.get("kind")), CANDIDATE_TEXT["check"])
        # Возврат после плановых работ без замеров скорости: путь, на который
        # вернётся трафик, отдыхал всё время работ и проверяется заново.
        if state.get("drill_return") and name == str(state.get("drill_from") or ""):
            return "проверяется перед возвратом трафика"
        return ""
    # На сервере этого пути идут плановые работы: пока действующий путь отвечает,
    # трафик сюда не вернётся, и держать туннель открытым незачем.
    if cfg.works == name:
        return ""
    my_rank = transport_rank(cfg, state, active)
    its_rank = transport_rank(cfg, state, name)
    if name == cfg.preferred:
        if state.get("drill_return") or its_rank <= my_rank:
            return "проверяется перед возвратом трафика"
    elif my_rank > its_rank:
        return f"{PATH_SUBJECT[active]} идёт запасным транспортом"
    if cfg.loss_switch_percent > 0 and its_rank <= my_rank:
        share = loss_share(mine, now, cfg.loss_switch_minutes)
        if share is not None and share >= cfg.loss_switch_percent:
            return "действующий путь теряет пакеты"
    return ""


def next_check_delay(cfg: Config, state: dict, name: str, now: int) -> int:
    """Через сколько секунд проверять туннель пути, который сейчас закрывается."""
    entry = state["paths"][name]
    if entry.get("reached") is None:
        # Путь ещё ни разу не проверялся, например после перезагрузки ENTRY.
        return 0
    low, high = cfg.cold_check_range
    if int(entry["fail"]) == 0:
        delay = spread(low, high)
        # Путь отвечает запасным транспортом: прямой проверяется, как и без
        # холодного резерва, раз в transport_retest_seconds, а проверить его можно
        # только открыв туннель. Найдено на рабочем каскаде: прямой транспорт
        # основного пути пропал на минуту, путь ушёл на запасной, и без этого
        # правила трафик ждал бы возврата на основной сервер несколько часов.
        if transport_rank(cfg, state, name) > 0:
            delay = min(delay, max(0, int(entry.get("retest_at") or 0) - now))
        return delay
    failures = int(entry.get("check_failures") or 0)
    if failures == 0:
        return spread(*COLD_FIRST_RETRY_RANGE)
    # Чем дольше путь не отвечает, тем реже открывается его туннель.
    return min(spread(*COLD_RETRY_RANGE) * 2 ** min(failures - 1, 5), spread(low, high))


def apply_temperature(cfg: Config, state: dict, name: str) -> None:
    """Открыть или закрыть туннель пути сразу, до его проверки."""
    entry = state["paths"][name]
    cold = bool(entry.get("cold"))
    # Сначала правила: при открытии служба и keepalive должны застать путь
    # открытым, при закрытии - уже закрытым.
    if not sync_transport_firewall(cfg, state):
        log("правила, закрывающие прямой транспорт на ENTRY, применить не удалось")
    state["closed"] = bool(closed_transport_rules(cfg, state))
    if entry.get("transport") in cfg.transport_names(name):
        ensure_transport(cfg, name, "" if cold else str(entry["transport"]))
    ensure_keepalive(cfg, name, cold)
    log(
        f"{cfg.label(name)}: туннель закрыт, холодный резерв"
        if cold
        else f"{cfg.label(name)}: туннель открыт, {entry.get('warm_reason')}"
    )


def settle_path(cfg: Config, state: dict, mode: str, name: str, now: int, held: bool) -> bool:
    """Решить, проверяется ли путь на этой проверке, и открыть или закрыть его туннель."""
    entry = state["paths"][name]
    until = int(entry.get("check_until") or 0)
    if name == state["active"]:
        entry.update({"check_until": 0, "hold_until": 0})
    elif until and now >= until:
        # Окно проверки туннеля вышло, а путь так и не ответил. Итог записывается
        # здесь: в эту проверку туннель уже закрывается и больше не проверяется.
        entry.update(
            {
                "check_until": 0,
                "check_at": now,
                "check_ok": False,
                "check_failures": int(entry.get("check_failures") or 0) + 1,
                "check_planned": False,
            }
        )
    elif name in cfg.quarantine:
        # Проба - по своему сроку; проверки по расписанию и по команде её не заменяют.
        if not held and not until and quarantine_probe_due(cfg, name, now):
            entry.update({"check_planned": False, "check_until": now + cold_window(cfg, name)})
    elif (
        cfg.cold_standby
        and not held
        and not until
        and (
            entry.get("check_now")
            or (entry.get("cold") and now >= int(entry.get("check_due") or 0))
        )
    ):
        # Проверка по расписанию, а не по команде: в режиме самого быстрого пути
        # после ответа пути она сравнивает его с действующим.
        entry["check_planned"] = not entry.get("check_now")
        entry["check_until"] = now + cold_window(cfg, name)
    entry["check_now"] = False
    reason = warm_reason(cfg, state, mode, name, now, held)
    was_cold = bool(entry.get("cold"))
    entry["warm_reason"] = reason
    entry["cold"] = not reason
    if was_cold and reason:
        # Устойчивость пути считается заново, по проверкам, которые сейчас пойдут.
        entry.update({"healthy_since": None, "woken_at": now})
        apply_temperature(cfg, state, name)
    elif not was_cold and not reason:
        entry.update(
            {
                "check_due": now + next_check_delay(cfg, state, name, now),
                "beat_due": now + spread(*cfg.cold_heartbeat_range),
            }
        )
        apply_temperature(cfg, state, name)
    return bool(reason)


def probe_and_record(cfg: Config, state: dict, names: list[str], now: int) -> None:
    """Проверить названные пути и записать их ответы.

    В каскаде с тремя путями несколько путей проверяются одновременно: проверка
    пути, который не отвечает, ждёт весь срок, а на все проверки вместе есть
    десять секунд до следующего запуска.
    """
    if len(cfg.names) <= 2 or len(names) < 2:
        for name in names:
            record_probe(state, name, probe_path(cfg, name), cfg, now)
        return
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        answers = list(pool.map(lambda name: probe_path(cfg, name), names))
    for name, times in zip(names, answers):
        record_probe(state, name, times, cfg, now)


def probe_by_temperature(cfg: Config, state: dict, mode: str, now: int, held: bool) -> set[str]:
    """Проверить пути с учётом холодного резерва; вернуть проверенные.

    Сначала путь, который несёт трафик: если он не ответил, остальные открываются
    и проверяются в эту же проверку.
    """
    probed: set[str] = set()
    active = state["active"]
    if settle_path(cfg, state, mode, active, now, held):
        probe_and_record(cfg, state, [active], now)
        probed.add(active)
    waiting = [
        name for name in cfg.others(active) if settle_path(cfg, state, mode, name, now, held)
    ]
    probe_and_record(cfg, state, waiting, now)
    probed.update(waiting)
    return probed


def finish_checks(cfg: Config, state: dict, now: int, probed: set[str]) -> list[str]:
    """Записать ответ пути, который не несёт трафик, и закончить проверку его туннеля.

    Окно, за которое путь не ответил, закрывает settle_path. Возвращает пути,
    плановая проверка которых ответила в эту проверку.
    """
    answered: list[str] = []
    for name in cfg.names:
        if name == state["active"] or name not in probed:
            continue
        entry = state["paths"][name]
        # Путь, который только что сменил транспорт, на новом ещё не отвечал.
        if int(entry["fail"]) != 0 or not entry.get("transport_ok"):
            continue
        entry.update({"check_at": now, "check_ok": True, "check_failures": 0})
        if int(entry.get("check_until") or 0):
            entry["check_until"] = 0
            if entry.get("check_planned"):
                answered.append(name)
            entry["check_planned"] = False
            # Сервер заведомо работает, его туннель открыт: ответы проверок адреса
            # обновляются сейчас - и его самого, и других путей, адрес которых
            # проверяется из-за рубежа через этот туннель.
            for item in cfg.names:
                state["paths"][item]["address_check_due"] = 0
    return answered


def beat_paths(cfg: Config, state: dict, now: int) -> None:
    """Сердцебиение путей, которые отдыхают: соединение с адресом сервера мимо туннеля."""
    for name in cfg.names:
        entry = state["paths"][name]
        if not entry.get("cold") or name in cfg.quarantine or now < int(entry.get("beat_due") or 0):
            continue
        address = str(cfg.paths[name]["server_address"])
        # Сервер заменён: ответы прежнего к новому не относятся.
        if entry.get("evidence_address") != address:
            forget_evidence(entry, address)
            entry.update({"beat_ok": None, "beat_misses": 0})
        answered = tcp_answer(None, address, cfg.liveness_port, cfg.probe_timeout) != "silent"
        entry["beat_at"] = now
        # Внеочередная проверка туннеля не чаще раза в десять минут: иначе порт,
        # который то отвечает, то нет, открывал бы туннель при каждой смене.
        prompt = now - int(entry.get("checked") or 0) >= COLD_PROMPT_SPACING_SECONDS
        if answered:
            returned = entry.get("beat_ok") is False
            entry.update(
                {
                    "beat_ok": True,
                    "beat_misses": 0,
                    "direct_ok_at": now,
                    "beat_due": now + spread(*cfg.cold_heartbeat_range),
                }
            )
            if returned and prompt:
                entry["check_due"] = min(
                    int(entry.get("check_due") or 0), now + spread(*COLD_PROMPT_RANGE)
                )
            continue
        entry["beat_misses"] = int(entry.get("beat_misses") or 0) + 1
        if int(entry["beat_misses"]) < COLD_BEAT_MISSES:
            # Один потерянный пакет - ещё не молчание: повтор вскоре.
            entry["beat_due"] = now + spread(*COLD_BEAT_RETRY_RANGE)
            continue
        went_silent = entry.get("beat_ok") is True
        entry.update({"beat_ok": False, "beat_due": now + spread(*cfg.cold_heartbeat_range)})
        # Сердцебиение отвечало и замолчало: туннель покажет, отказал сервер или
        # только проверка адреса. Путь, который и так не отвечает, проверяется
        # по своему расписанию.
        if went_silent and prompt and int(entry["fail"]) == 0:
            entry["check_due"] = now


def reserve_resolvers(cfg: Config, state: dict) -> list[str]:
    """Резолверы каких ещё путей спрашивать о зарубежных именах, кроме действующего.

    При холодном резерве резолвер один - действующего пути: туннели до остальных
    закрыты. Но когда действующий путь перестал отвечать, резерв уже открыт и
    проверен. До перевода трафика остаётся до двадцати секунд, и всё это время
    резолвер действующего пути молчит: Unbound получает адреса и сам обходит тот,
    что не отвечает. После перевода или восстановления резолвер снова один.
    Называются только пути, туннель которых открыт и отвечает.
    """
    if not cfg.cold_standby or not cfg.dns_both_configured:
        return []
    active = state["active"]
    if int(state["paths"][active]["fail"]) == 0:
        return []
    return [
        other
        for other in cfg.others(active)
        if not state["paths"][other].get("cold") and path_is_healthy(state, other)
    ]


def open_path(cfg: Config, name: str, hold: int = 0) -> dict:
    """Проверить туннель отдыхающего пути сейчас и дождаться ответа; вернуть состояние.

    hold - сколько секунд держать туннель открытым: для команд, которые сами идут
    через него. Без hold туннель закрывается с первым ответом. Вызывается под
    блокировкой переключателя: проверки по таймеру на это время уступают место.
    """
    state = read_state(cfg)
    entry = state["paths"][name]
    started = int(time.time())
    entry["check_now"] = True
    if hold > 0:
        entry["hold_until"] = max(int(entry.get("hold_until") or 0), started + hold)
    write_state(cfg, state)
    deadline = time.monotonic() + COMMAND_WAIT_SECONDS
    state = tick(cfg)
    while time.monotonic() < deadline:
        entry = state["paths"][name]
        answered = path_is_healthy(state, name) and int(entry.get("checked") or 0) >= started
        # Ждать нечего: путь ответил либо его туннель уже снова закрыт.
        if answered or entry.get("cold"):
            break
        time.sleep(COMMAND_POLL_SECONDS)
        state = tick(cfg)
    return state


def cold_lines(cfg: Config, state: dict, name: str, now: int) -> list[str]:
    """Строки exit-path status о пути, который отдыхает в холодном резерве."""
    entry = state["paths"][name]
    lines: list[str] = []
    if name in cfg.quarantine:
        return ["карантин: " + quarantine_text(cfg, name, now).removeprefix("карантин ")]
    checked = int(entry.get("checked") or 0)
    if entry.get("reached") is None or not checked:
        lines.append("туннель ещё не проверялся")
    elif int(entry["fail"]) == 0:
        rtt = f", задержка {int(entry['rtt_ms'])} мс" if entry.get("rtt_ms") is not None else ""
        lines.append(
            f"последняя проверка туннеля: {format_age(now - checked)} назад, отвечает "
            f"({entry['reached']} из {len(cfg.targets)}){rtt}"
        )
    else:
        lines.append(
            f"последняя проверка туннеля: {format_age(now - checked)} назад, НЕ ОТВЕЧАЕТ "
            f"({entry['reached']} из {len(cfg.targets)})"
        )
    wait = int(entry.get("check_due") or 0) - now
    lines.append(
        "следующая проверка туннеля: "
        + ("при ближайшей проверке путей" if wait <= 0 else f"через {format_age(wait)}")
        + "; сейчас: exit-path check"
    )
    beat_at = int(entry.get("beat_at") or 0)
    if not beat_at:
        lines.append("сердцебиение: ещё не отправлялось")
    elif entry.get("beat_ok") is False:
        text = f"сердцебиение: адрес сервера НЕ ОТВЕЧАЕТ, проверено {format_age(now - beat_at)} назад"
        if int(entry["fail"]) == 0:
            # Туннель на последней проверке работал: молчит, скорее всего, сама
            # проверка адреса - порт закрыт у хостера.
            text += "; между проверками туннеля отказ сервера замечен не будет"
        lines.append(text)
    else:
        misses = int(entry.get("beat_misses") or 0)
        lines.append(
            f"сердцебиение: адрес сервера отвечает, проверено {format_age(now - beat_at)} назад"
            if not misses
            else f"сердцебиение: адрес сервера не ответил {format_age(now - beat_at)} назад, "
            "повтор вскоре"
        )
    return lines


def cold_rows(cfg: Config, state: dict, name: str, now: int) -> list[tuple[str, str]]:
    """Строки cascade-check о пути, который отдыхает в холодном резерве."""
    entry = state["paths"][name]
    label = cfg.label(name)
    checked = int(entry.get("checked") or 0)
    rows: list[tuple[str, str]] = []
    if name in cfg.quarantine:
        return [("WARN", f"{label}: {quarantine_text(cfg, name, now)}")]
    if entry.get("reached") is None or not checked:
        rows.append(("WARN", f"{label}: холодный резерв, туннель ещё не проверялся"))
    elif int(entry["fail"]) > 0:
        rows.append(
            (
                "WARN",
                f"{label}: холодный резерв; на последней проверке туннеля, "
                f"{format_age(now - checked)} назад, не отвечает",
            )
        )
        confirmed = entry.get("confirmed")
        if isinstance(confirmed, dict) and confirmed.get("code") in DIAGNOSIS_TEXT:
            rows.append(("WARN", f"{label}: {DIAGNOSIS_TEXT[confirmed['code']]}"))
    else:
        # Проверки идут по расписанию самого переключателя: просроченная значит,
        # что расписание не выполняется.
        overdue = now - checked > cfg.cold_check_range[1] + cold_window(cfg, name) + 600
        text = (
            f"{label}: холодный резерв, туннель закрыт; последняя проверка туннеля "
            f"{format_age(now - checked)} назад: отвечает {entry['reached']} из "
            f"{len(cfg.targets)} проверочных адресов"
        )
        rows.append(
            ("WARN", f"{text}; следующая проверка просрочена") if overdue else ("OK", text)
        )
    if entry.get("beat_ok") is False and int(entry["fail"]) == 0:
        rows.append(
            (
                "WARN",
                f"{label}: сердцебиение не отвечает, хотя туннель на последней проверке "
                "работал: похоже, порт проверки адреса закрыт у хостера. Между проверками "
                "туннеля отказ сервера замечен не будет",
            )
        )
    return rows


# --- Самый быстрый путь ---
#
# Обычно у переключателя постоянный обычный путь (предпочитаемый) и резерв: при
# отказе трафик уходит на резерв и возвращается на обычный путь. В режиме самого
# быстрого пути (fastest в настройках или команда exit-path prefer auto)
# постоянного обычного пути нет: трафик несёт путь, который сейчас отвечает
# быстрее и без потерь, а остальные отдыхают в холодном резерве, как обычно.
#
#   * отказ - как всегда, три-четыре неудачные проверки подряд; трафик уходит на
#     отвечающий путь с наименьшей задержкой: при первой неудаче открываются все;
#   * признаки деградации действующего пути: задержка за последние минуты
#     заметно выше обычной для него (средняя за лучший час последних суток),
#     потери проверок или запасной транспорт. Тогда открывается один кандидат, и
#     оба пути измеряются рядом, в одни и те же проверки. Кандидат, который за
#     fastest_confirm_seconds отвечал без потерь и был заметно лучше, получает
#     трафик сразу, не дожидаясь, пока деградация станет отказом. Не оказавшийся
#     лучше за fastest_measure_seconds закрывается и не пробуется
#     fastest_retry_seconds, с удвоением срока; тогда пробуется следующий;
#   * без признаков: плановая проверка туннеля отдыхающего пути длится
#     fastest_check_seconds, и пути сравниваются рядом. Если отдыхающий путь
#     заметно лучше, сравнение продолжается до fastest_measure_seconds с начала
#     проверки, и подтвердилось - трафик переходит на него. Такой переход - не раньше
#     fastest_calm_seconds после прошлого и не на путь, с которого трафик ушёл
#     меньше fastest_embargo_seconds назад. Уход с отказавшего или деградирующего
#     пути этими сроками не ограничен; после него, если скорость мерится, пути
#     через fastest_embargo_seconds выбираются заново (раздел «Скорость пути»).
#
# «Заметно лучше» - задержка меньше на fastest_better_percent процентов и не меньше
# чем на fastest_better_ms; либо действующий путь теряет проверки, а кандидат нет;
# либо кандидат идёт прямым транспортом, а действующий запасным. Кандидат при этом
# отвечал на каждой проверке. Каждый переход обрывает соединения клиентов: отсюда
# запас и сроки.
#
# Задержка - время TCP-подключения через туннель к проверочным адресам. Оно
# проходит EXIT и его выход в интернет (WARP), то есть то, что получают клиенты.
# Из двух-трёх подключений проверки берётся самое быстрое без повторной отправки.

# Порядок по умолчанию для настроек режима: ключ настроек - fastest_ и имя.
FASTEST_DEFAULTS: dict[str, float | int] = {
    "early_loss_percent": 2.5,
    "loss_minutes": 10,
    "early_latency_percent": 30.0,
    "early_latency_ms": 20,
    "latency_minutes": 5,
    "confirm_seconds": 180,
    "measure_seconds": 600,
    "check_seconds": 120,
    "better_percent": 20.0,
    "better_ms": 20,
    "calm_seconds": 600,
    "embargo_seconds": 1800,
    "retry_seconds": 1800,
    "review_seconds": 1800,
    # Испытательный срок пути, с которого трафик ушёл вынужденно: столько минут
    # чистых проверок перед выбором, чтобы получить трафик обратно; 0 - без срока.
    "probation_minutes": 10,
}
SELECTION_AUTO = "auto"
# Зачем открыт туннель кандидата: строка exit-path status.
CANDIDATE_TEXT = {
    "degraded": "измеряется рядом: у действующего пути признаки деградации",
    "check": "плановое сравнение с действующим путём",
    "faster": "оказался быстрее действующего пути, сравнение продолжается",
}
# Сколько секунд признаки деградации должны отсутствовать, чтобы кандидат закрылся.
CANDIDATE_CALM_SECONDS = 120
# Через сколько секунд после конца срока забывается, сколько раз кандидат не подошёл.
CANDIDATE_FORGET_SECONDS = 6 * 3600

# Скорость пути (раздел "Скорость пути" ниже): ключ настроек - fastest_speed_ и имя.
SPEED_DEFAULTS: dict[str, float | int] = {
    # Замер: столько соединений сразу, не дольше стольких секунд и не больше
    # limit_megabytes на все соединения вместе.
    "limit_megabytes": 100,
    "streams": 4,
    "seconds": 2,
    "active_minutes": 30,
    "better_ratio": 1.25,
    "better_mbit": 15.0,
    # 0 - без потолка: путь меняется ради скорости при любой скорости действующего.
    "enough_mbit": 0.0,
    # Как часто все пути мерятся заново (плановый выбор пути); 0 - не мерятся.
    "choice_minutes": 60,
}
# Замер действующего пути ниже этой доли его обычной скорости - низкий; два
# низких подряд - признак деградации. Повторный замер после низкого - через
# столько секунд.
SPEED_DROP_SHARE = 0.5
SPEED_RECHECK_SECONDS = 120
# Замер: скорость считается по счётчику интерфейса за лучшую половину замера
# (при двух секундах - за лучшую секунду); счётчик читается с таким шагом. Замер
# короче SPEED_MIN_SPAN_SECONDS или медленнее SPEED_MIN_KBIT - не прошедшая
# загрузка. После срока загрузок curl ждут ещё SPEED_EXIT_SECONDS.
SPEED_SAMPLE_SECONDS = 0.1
SPEED_MIN_SPAN_SECONDS = 0.3
SPEED_MIN_KBIT = 1500
SPEED_EXIT_SECONDS = 2
# Два замера сразу мешали бы друг другу: служба ждёт конца ручного замера
# (exit-path speed) не дольше стольких секунд.
SPEED_LOCK_WAIT_SECONDS = 30
# Переход ради скорости: другой путь выигрывает у действующего не меньше стольких
# кругов замеров и проигрывает не больше стольких; последний круг - выигрыш.
SPEED_WINS_NEEDED = 2
SPEED_LOSSES_ALLOWED = 1
# Замер пути ниже этой доли его обычной скорости похож на случайный провал.
# Служба сразу повторяет такой замер и берёт больший из двух (run_speed_request):
# провалы бывают только вниз, выше своей скорости путь не загружает. В выборе
# путь с единственным таким замером мерится ещё раз, если обычная скорость дала
# бы ему трафик. Проверено настоящими замерами: и на устойчивом канале отдельный
# двухсекундный замер иногда вдвое ниже соседних.
SPEED_OUTLIER_SHARE = 0.6
# Недавняя скорость пути - медиана стольких последних прошедших замеров не
# старше SPEED_RECENT_SECONDS; замеров меньше SPEED_RECENT_MIN - её нет, и с
# замером сравнивается обычная скорость (лучший час суток). Вечером все пути
# медленнее лучшего часа: с ним «намного ниже обычного» был бы каждый замер.
SPEED_RECENT_SAMPLES = 7
SPEED_RECENT_MIN = 3
SPEED_RECENT_SECONDS = 8 * 3600
# Решающие круги замеров - подтверждение в выборе пути, третий круг и замер
# перед переходом в сравнении рядом - идут во столько раз дольше обычных: шум
# меньше там, где он стоит перехода, а объём растёт только когда решается переход.
SPEED_CONFIRM_FACTOR = 2
# Первые признаки ухудшения действующего пути - задержка выросла на половину
# порогов признака деградации либо потери выше порога чистого пути: его скорость
# мерится вне очереди, но не чаще раза в столько секунд.
SPEED_EXTRA_SECONDS = 600
# Замер действующего пути показал, что другой путь по своему последнему замеру
# (не старше SPEED_FRESH_SECONDS) быстрее по правилу скорости: плановый выбор
# идёт сразу, если прошлый выбор кончился не меньше SPEED_HURRY_SECONDS назад.
SPEED_HURRY_SECONDS = 600
SPEED_FRESH_SECONDS = 2 * 3600
# История скорости: часы для обычной скорости, сколько замеров в часе нужно и
# сколько записей хранить. Отдыхающий путь мерится раз в час: одного замера в
# часе достаточно.
SPEED_HOURS = 24
SPEED_HOUR_MIN_SAMPLES = 1
SPEED_KEPT = 200
# Загрузка, остановившаяся раньше стольких байт, - заморозка соединения.
SPEED_FREEZE_BYTES = 200_000
# Счётчик интерфейса считает и заголовки IP и TCP: скорость загрузки меньше
# скорости по счётчику во столько раз.
SPEED_HEADER_FACTOR = 1.04
# Последний замер сравнения ради скорости - за столько секунд до его конца.
SPEED_CONFIRM_LEAD_SECONDS = 150
# Служба замера: временный модуль systemd, запущенный переключателем.
SPEED_UNIT = "kalimera-exit-path-speed"
# Начальный выбор: сколько все пути отвечают до замеров и самый долгий срок.
INITIAL_SETTLE_SECONDS = 60
INITIAL_MAX_SECONDS = 600
# Тот же выбор после плановых работ, с которых увели трафик (см. tick).
INITIAL_AFTER_WORKS = "works"
# И после вынужденного ухода с пути - из-за отказа или признаков деградации (см.
# arm_rechoice): через fastest_embargo_seconds, но не раньше чем через
# RECHOICE_MIN_SECONDS. И по расписанию: раз в speed_choice_minutes после
# прошлого выбора или перехода (плановый выбор).
INITIAL_AFTER_LEAVE = "leave"
INITIAL_AFTER_PLAN = "plan"
RECHOICE_MIN_SECONDS = 600
# Как называется выбор пути в журнале и в exit-path status.
INITIAL_TITLES = {
    "": ("начальный выбор пути", "Начальный выбор"),
    INITIAL_AFTER_WORKS: ("выбор пути после плановых работ", "Выбор после работ"),
    INITIAL_AFTER_LEAVE: ("повторный выбор пути", "Повторный выбор"),
    INITIAL_AFTER_PLAN: ("плановый выбор пути", "Плановый выбор"),
}
# Кандидат сравнения рядом теряет не больше loss_clean_percent проверок либо не
# больше стольких подключений: одно подключение со второй попытки за несколько
# минут - обычный интернет, а не неустойчивость.
INITIAL_LOST_ALLOWED = 1
# Устойчивость пути в выборе - по стольким последним проверкам (не меньше
# INITIAL_MIN_CHECKS): путь ответил на каждой, и с потерей из них не больше
# INITIAL_LOSSY_CHECKS. Одна проверка с потерей - одна заминка: три её
# подключения идут сразу и теряются вместе.
INITIAL_WINDOW_CHECKS = 9
INITIAL_MIN_CHECKS = 3
INITIAL_LOSSY_CHECKS = 1
# Путь с недавним сбоем проверок ещё может оказаться чистым: выбор ждёт его
# чистых проверок столько секунд с начала, а не решает по одной заминке.
# Найдено на рабочем каскаде: выбор начался сразу после deploy, третий EXIT
# (298 Мбит/с) за полторы минуты потерял подключения на двух проверках, и трафик
# на час ушёл на основной (184 Мбит/с).
INITIAL_WAIT_SECONDS = 300
# Сколько кругов замеров в одном выборе: первый - все пути, дальше - действующий
# путь и те, кто его обгоняет.
INITIAL_MAX_ROUNDS = 4
# После deploy туннели, правила и службы только что перезапущены: пути
# выбираются и сравниваются не раньше чем через столько секунд.
DEPLOY_SETTLE_SECONDS = 120
# Испытательный срок (fastest_probation_minutes): каждый следующий вынужденный
# уход с того же пути за PROBATION_FORGET_SECONDS удваивает срок, но не больше
# PROBATION_MAX_MINUTES. Туннель такого пути открывается перед выбором заранее,
# за срок и ещё PROBATION_LEAD_SECONDS.
PROBATION_MAX_MINUTES = 40
PROBATION_FORGET_SECONDS = 6 * 3600
PROBATION_LEAD_SECONDS = 120
PROBATION_TEXT = "испытательный срок перед выбором пути"


def bucket_items(history: object, current: int, span: int) -> list[list[int]]:
    """Записи истории задержки [время, измерений, сумма мс] за последние span единиц."""
    kept: list[list[int]] = []
    if not isinstance(history, list):
        return kept
    for item in history:
        if (
            isinstance(item, list)
            and len(item) == 3
            and all(isinstance(value, int) for value in item)
            and current - span < item[0] <= current
        ):
            kept.append(item)
    return kept


def add_to_bucket(items: list[list[int]], key: int, value: int) -> list[list[int]]:
    if items and items[-1][0] == key:
        items[-1] = [key, items[-1][1] + 1, items[-1][2] + value]
    else:
        items.append([key, 1, value])
    return items


def window_latency(entry: dict, now: int, minutes: int) -> int | None:
    """Средняя задержка пути за последние minutes минут, мс; None - мало измерений.

    Нужна хотя бы половина измерений, которые путь, проверяемый раз в 10 секунд,
    успел бы дать: по обрывку минуты о задержке не судят.
    """
    minute = now // 60
    items = [
        item
        for item in bucket_items(entry.get("latency"), minute, QUALITY_MINUTES)
        if item[0] > minute - minutes
    ]
    count = sum(item[1] for item in items)
    if count < 3 * minutes:
        return None
    return round(sum(item[2] for item in items) / count)


def usual_latency(entry: dict, now: int, recent: int = 0) -> int | None:
    """Обычная задержка пути: средняя за лучший час последних суток, мс.

    recent - сколько последних минут не входит в расчёт: с ними сравнивают.
    Иначе, пока лучший час - нынешний (например, первый час после перезагрузки
    ENTRY), рост задержки поднимал бы и обычную задержку, и признак появлялся бы
    позже.
    """
    minute = now // 60
    fresh = [
        item
        for item in bucket_items(entry.get("latency"), minute, QUALITY_MINUTES)
        if item[0] > minute - recent
    ]
    averages: list[int] = []
    for hour, count, total in bucket_items(entry.get("latency_hours"), now // 3600, LATENCY_HOURS):
        for item in fresh:
            if item[0] // 60 == hour:
                count, total = count - item[1], total - item[2]
        if count >= LATENCY_HOUR_MIN_SAMPLES:
            averages.append(round(total / count))
    return min(averages) if averages else None


def latency_raised(cfg: Config, usual: int, recent: int) -> bool:
    """Задержка выросла заметно: и в процентах, и в миллисекундах."""
    fast = cfg.fast
    return (
        recent * 100 >= usual * (100 + fast["early_latency_percent"])
        and recent - usual >= fast["early_latency_ms"]
    )


def latency_better(cfg: Config, mine: int, its: int) -> bool:
    """Задержка its заметно меньше mine: и в процентах, и в миллисекундах."""
    fast = cfg.fast
    return its * 100 <= mine * (100 - fast["better_percent"]) and mine - its >= fast["better_ms"]


def latency_text(cfg: Config, entry: dict, now: int) -> str:
    """Задержка пути за последние минуты и обычная; пусто, пока измерений мало."""
    minutes = int(cfg.fast["latency_minutes"])
    recent = window_latency(entry, now, minutes)
    if recent is None:
        return ""
    text = f"задержка за {minutes} мин: {recent} мс в среднем"
    usual = usual_latency(entry, now, minutes)
    if usual is not None:
        text += f", обычно {usual} мс (лучший час за сутки)"
    return text


def degradation_signs(cfg: Config, state: dict, now: int) -> str:
    """Признаки деградации действующего пути одной фразой; пусто, если их нет."""
    active = state["active"]
    entry = state["paths"][active]
    fast = cfg.fast
    if transport_rank(cfg, state, active) > 0:
        return f"{PATH_SUBJECT[active]} идёт запасным транспортом"
    share = loss_share(entry, now, int(fast["loss_minutes"]))
    if share is not None and share >= fast["early_loss_percent"]:
        return (
            f"{PATH_SUBJECT[active]}: за {int(fast['loss_minutes'])} мин {format_number(share)}% "
            "проверок прошли со второй попытки или без ответа"
        )
    minutes = int(fast["latency_minutes"])
    recent = window_latency(entry, now, minutes)
    usual = usual_latency(entry, now, minutes)
    if recent is not None and usual is not None and latency_raised(cfg, usual, recent):
        return f"{PATH_SUBJECT[active]}: задержка за {minutes} мин {recent} мс, обычно {usual} мс"
    return speed_sign(cfg, state, now)


def fastest_order(cfg: Config, state: dict, names: list[str]) -> list[str]:
    """Названные пути от самого быстрого: прямой транспорт, затем большая скорость
    по последнему прошедшему замеру (если скорость учитывается), затем меньшая
    задержка."""

    def speed(name: str) -> int:
        if not speed_enabled(cfg):
            return 0
        passed = [item[1] for item in speed_records(state["paths"][name]) if item[2]]
        return passed[-1] if passed else 0

    return sorted(
        names,
        key=lambda name: (
            transport_rank(cfg, state, name),
            # Путь без WARP - после путей с ним (exit-path warp act).
            cfg.warp_mode == "act" and state["paths"][name]["warp"] == "off",
            -speed(name),
            int(state["paths"][name].get("rtt_ms") or 10**6),
            cfg.names.index(name),
        ),
    )


def fastest_first(cfg: Config, state: dict, names: list[str]) -> str:
    """Самый быстрый из названных путей (см. fastest_order); пусто, если их нет."""
    order = fastest_order(cfg, state, names)
    return order[0] if order else ""


def comparison_allowed(cfg: Config, state: dict, mode: str, held: bool) -> bool:
    """Можно ли сейчас сравнивать пути: режим самого быстрого пути и ничего не мешает."""
    return (
        cfg.fastest
        and mode == "auto"
        and not held
        and not cfg.works
        and not int(state.get("drill_until") or 0)
        and not state.get("drill_return")
        and not isinstance(state.get("initial"), dict)
    )


def retry_waits(state: dict, name: str, now: int) -> bool:
    """Не подошедший кандидат ещё не пробуется снова."""
    item = (state.get("candidate_retry") or {}).get(name)
    return isinstance(item, list) and len(item) == 2 and now < int(item[0])


def choose_candidate(cfg: Config, state: dict, now: int) -> str:
    """Кого измерять рядом с действующим путём: отвечавший на последней проверке путь."""
    active = state["active"]
    rank = transport_rank(cfg, state, active)
    options = [
        name
        for name in cfg.others(active)
        if name != cfg.works
        and path_is_healthy(state, name)
        and transport_rank(cfg, state, name) <= rank
        and not retry_waits(state, name, now)
        # Путь на испытательном сроке возвращает трафик только через выбор
        # пути, где его чистые проверки набраны заранее.
        and not probation_minutes(cfg, state, name, now)
    ]
    return fastest_first(cfg, state, options)


def new_candidate(name: str, kind: str, now: int, why: str) -> dict:
    return {"name": name, "kind": kind, "since": now, "why": why, "samples": {}, "ready": ""}


def drop_candidate(cfg: Config, state: dict, now: int, retry: bool, why: str) -> None:
    """Закрыть сравнение; retry - кандидат не подошёл, и пробовать его снова не сразу."""
    candidate = state.get("candidate")
    state["candidate"] = None
    if not isinstance(candidate, dict) or candidate.get("name") not in cfg.names:
        return
    name = candidate["name"]
    log(f"{cfg.label(name)}: сравнение с действующим путём закончено: {why}")
    if not retry:
        return
    waits = state.get("candidate_retry")
    if not isinstance(waits, dict):
        waits = state["candidate_retry"] = {}
    previous = waits.get(name)
    count = int(previous[1]) + 1 if isinstance(previous, list) and len(previous) == 2 else 1
    waits[name] = [now + int(cfg.fast["retry_seconds"]) * 2 ** min(count - 1, 4), count]


def tidy_fastest(cfg: Config, state: dict, now: int) -> None:
    """Забыть старые отметки: не подошедших кандидатов и пути, с которых ушли."""
    waits = state.get("candidate_retry")
    state["candidate_retry"] = {
        name: item
        for name, item in (waits.items() if isinstance(waits, dict) else [])
        if name in cfg.names
        and isinstance(item, list)
        and len(item) == 2
        and now < int(item[0]) + CANDIDATE_FORGET_SECONDS
    }
    left = state.get("left")
    state["left"] = {
        name: int(at)
        for name, at in (left.items() if isinstance(left, dict) else [])
        if name in cfg.names and isinstance(at, int) and now - at < int(cfg.fast["embargo_seconds"])
    }


def plan_candidate(cfg: Config, state: dict, mode: str, now: int, held: bool) -> None:
    """До проверки: начать, продолжить или закончить сравнение кандидата с действующим путём."""
    if not comparison_allowed(cfg, state, mode, held):
        state["candidate"] = None
        return
    tidy_fastest(cfg, state, now)
    active = state["active"]
    candidate = state.get("candidate")
    if isinstance(candidate, dict):
        name = candidate.get("name")
        if name not in cfg.others(active):
            state["candidate"] = None
        elif (
            int(state["paths"][name]["fail"]) > 0
            and int(state["paths"][name].get("checked") or 0) >= int(candidate.get("since") or 0)
        ):
            # Кандидат не ответил на проверке уже после открытия: он не устойчив.
            drop_candidate(cfg, state, now, True, "путь не ответил на проверке")
        else:
            return
    # Действующий путь не отвечает: это отказ, его правила открывают все пути.
    if int(state["paths"][active]["fail"]) > 0:
        return
    signs = degradation_signs(cfg, state, now)
    if signs:
        pick = choose_candidate(cfg, state, now)
        if pick:
            state["candidate"] = new_candidate(pick, "degraded", now, signs)
            log(f"{signs}; рядом измеряется {cfg.label(pick)}")
        return
    # Без холодного резерва все туннели открыты, и плановых проверок нет: пути
    # сравниваются по очереди раз в fastest_review_seconds.
    if not cfg.cold_standby and now >= int(state.get("next_review") or 0):
        state["next_review"] = now + int(cfg.fast["review_seconds"])
        pick = choose_candidate(cfg, state, now)
        if pick:
            state["candidate"] = new_candidate(pick, "check", now, "")


def begin_comparisons(cfg: Config, state: dict, mode: str, now: int, held: bool, names: list[str]) -> None:
    """Плановая проверка туннеля ответила: сравнить этот путь с действующим, а не закрыть сразу."""
    if state.get("candidate") or not comparison_allowed(cfg, state, mode, held):
        return
    active = state["active"]
    if int(state["paths"][active]["fail"]) > 0:
        return
    rank = transport_rank(cfg, state, active)
    for name in names:
        if (
            name != active
            and name != cfg.works
            and transport_rank(cfg, state, name) <= rank
            and not probation_minutes(cfg, state, name, now)
        ):
            state["candidate"] = new_candidate(name, "check", now, "")
            return


def measure_candidate(cfg: Config, state: dict, now: int) -> None:
    """Добавить к сравнению измерения этой проверки: только когда проверены оба пути.

    Счёт пути: проверок, из них с ответом, измерений задержки, их сумма в мс,
    подключений и из них с потерей.
    """
    candidate = state.get("candidate")
    if not isinstance(candidate, dict):
        return
    pair = (state["active"], str(candidate.get("name")))
    if pair[1] not in cfg.names:
        return
    samples = [state["paths"][name].get("sample") for name in pair]
    if not all(isinstance(item, list) and len(item) == 5 and item[0] == now for item in samples):
        return
    counts = candidate.get("samples")
    if not isinstance(counts, dict):
        counts = candidate["samples"] = {}
    for name, item in zip(pair, samples):
        known = counts.get(name)
        if not (isinstance(known, list) and len(known) == 6):
            known = [0, 0, 0, 0, 0, 0]
        counts[name] = [
            known[0] + 1,
            known[1] + int(item[1]),
            known[2] + int(item[2] >= 0),
            known[3] + max(int(item[2]), 0),
            known[4] + int(item[3]),
            known[5] + int(item[4]),
        ]


def candidate_counts(state: dict, candidate: dict) -> tuple[list[int], list[int]] | None:
    counts = candidate.get("samples") if isinstance(candidate.get("samples"), dict) else {}
    mine, its = counts.get(state["active"]), counts.get(candidate.get("name"))
    if not all(isinstance(item, list) and len(item) == 6 for item in (mine, its)):
        return None
    return mine, its


def candidate_verdict(cfg: Config, state: dict, candidate: dict, least: int) -> str:
    """Чем кандидат заметно лучше действующего пути; пусто - не лучше или измерений мало."""
    counts = candidate_counts(state, candidate)
    if counts is None:
        return ""
    mine, its = counts
    active, name = state["active"], str(candidate["name"])
    if its[0] < least or not its[2]:
        return ""
    # Кандидат отвечал на каждой проверке и терял не больше порога чистого пути
    # (одно подключение со второй попытки - не потери).
    if its[1] < its[0] or (
        its[5] > INITIAL_LOST_ALLOWED and its[5] * 100 > cfg.loss_clean_percent * its[4]
    ):
        return ""
    mine_speeds, its_speeds = candidate_speeds(cfg, state, candidate)
    # Загрузка через кандидата не прошла: путь неустойчив, какой бы ни была задержка.
    if any(not ok for _kbit, ok in its_speeds):
        return ""
    its_ms = round(its[3] / its[2])
    mine_ms = round(mine[3] / mine[2]) if mine[2] else None
    slack = int(cfg.fast["better_ms"])
    not_slower = mine_ms is None or its_ms <= mine_ms + slack
    my_rank, its_rank = transport_rank(cfg, state, active), transport_rank(cfg, state, name)
    if its_rank < my_rank and not_slower:
        return f"{cfg.label(name)} отвечает напрямую за {its_ms} мс"
    if its_rank > my_rank:
        return ""
    lost = mine[5] * 100 / mine[4] if mine[4] else 0.0
    if mine[5] >= 2 and lost >= cfg.fast["early_loss_percent"] and not_slower:
        return (
            f"{cfg.label(name)} отвечает без потерь за {its_ms} мс, а {cfg.label(active)} "
            f"теряет {format_number(lost)}% проверок"
        )
    its_kbit = [kbit for kbit, _ok in its_speeds]
    mine_kbit = [kbit for kbit, ok in mine_speeds if ok]
    # Загрузка через действующий путь остановилась, а через кандидата прошла.
    if its_kbit and any(not ok for _kbit, ok in mine_speeds) and not_slower:
        return (
            f"{cfg.label(name)} загружает {format_mbit(min(its_kbit))}, а загрузка через "
            f"{cfg.label(active)} не прошла"
        )
    # Быстрее отвечает, но действующий путь загружает больше по правилу скорости:
    # такой путь не лучше. Граница та же, что у перехода ради скорости: иначе
    # трафик ушёл бы сюда по задержке, а при следующем выборе вернулся по скорости.
    slower = bool(
        its_kbit
        and mine_kbit
        and speed_better(cfg, speed_estimate(its_kbit), speed_estimate(mine_kbit))
    )
    if mine_ms is not None and latency_better(cfg, mine_ms, its_ms) and not slower:
        return f"{cfg.label(name)} отвечает за {its_ms} мс, {cfg.label(active)} - за {mine_ms} мс"
    # Кандидат выиграл круги замеров (см. speed_won): оба пути мерятся подряд, и
    # сравниваются замеры одного круга.
    if its_kbit and mine_kbit and not_slower and speed_won(cfg, speed_pairs(mine_speeds, its_speeds)):
        return (
            f"{cfg.label(name)} загружает {format_mbit(speed_estimate(its_kbit))}, "
            f"{cfg.label(active)} - {format_mbit(speed_estimate(mine_kbit))}"
        )
    return ""


def lossy_verdict(cfg: Config, state: dict, candidate: dict, least: int) -> str:
    """Кандидат не чист, но теряет заметно меньше действующего пути; пусто - нет.

    Вечером потери бывают на всех путях. Чистого кандидата тогда нет, и без
    этого правила трафик оставался бы на худшем пути до планового выбора. Запас
    тот же, что в выборе при потерях на всех путях: действующий теряет больше на
    fastest_early_loss_percent, и ещё вдвое. Решение - по всему сроку сравнения
    (least проверок), а не по первым минутам: на коротком счёте два пути с
    одинаковыми потерями легко расходятся вдвое.
    """
    counts = candidate_counts(state, candidate)
    if counts is None:
        return ""
    mine, its = counts
    active, name = state["active"], str(candidate["name"])
    if its[0] < least or not its[2] or its[1] < its[0] or not mine[4] or not its[4]:
        return ""
    if any(not ok for _kbit, ok in candidate_speeds(cfg, state, candidate)[1]):
        return ""
    if transport_rank(cfg, state, name) > transport_rank(cfg, state, active):
        return ""
    its_ms = round(its[3] / its[2])
    mine_ms = round(mine[3] / mine[2]) if mine[2] else None
    if mine_ms is not None and its_ms > mine_ms + int(cfg.fast["better_ms"]):
        return ""
    mine_loss, its_loss = mine[5] * 100 / mine[4], its[5] * 100 / its[4]
    margin = cfg.fast["early_loss_percent"]
    if mine[5] < 2 or mine_loss < margin or mine_loss - its_loss < margin or its_loss * 2 > mine_loss:
        return ""
    return (
        f"{cfg.label(name)} теряет {format_number(its_loss)}% проверок, а {cfg.label(active)} - "
        f"{format_number(mine_loss)}%"
    )


def faster_allowed(cfg: Config, state: dict, name: str, now: int) -> bool:
    """Можно ли перейти на путь только потому, что он быстрее."""
    if warp_missed(cfg, state, name, now):
        return False
    left = state.get("left") if isinstance(state.get("left"), dict) else {}
    return now - int(state.get("since") or 0) >= int(cfg.fast["calm_seconds"]) and not (
        isinstance(left.get(name), int) and now - left[name] < int(cfg.fast["embargo_seconds"])
    )


def least_samples(seconds: int) -> int:
    """Сколько совместных проверок нужно за срок: с запасом на пропущенные."""
    return max(6, int(seconds) // 20)


def review_candidate(cfg: Config, state: dict, now: int) -> None:
    """После проверки: решить по измерениям, переходить ли на кандидата."""
    candidate = state.get("candidate")
    if not isinstance(candidate, dict) or candidate.get("name") not in cfg.names:
        return
    fast = cfg.fast
    name = str(candidate["name"])
    elapsed = now - int(candidate.get("since") or now)
    # Загрузка через кандидата не прошла: он неустойчив и снова пробуется не скоро.
    if any(not ok for _kbit, ok in candidate_speeds(cfg, state, candidate)[1]):
        drop_candidate(cfg, state, now, True, "загрузка через путь не прошла")
        return
    signs = degradation_signs(cfg, state, now)
    candidate["signs"] = signs
    candidate["ready"] = ""
    candidate["forced"] = False
    # Замеры скорости рядом ещё идут: решение по ним, а не без них.
    measuring = speed_enabled(cfg) and (
        not int(candidate.get("speed_rounds") or 0) or isinstance(state.get("speed_request"), dict)
    )
    # Признаки деградации: кандидату достаточно короткого измерения рядом.
    if signs and elapsed >= int(fast["confirm_seconds"]):
        verdict = candidate_verdict(cfg, state, candidate, least_samples(int(fast["confirm_seconds"])))
        if verdict:
            candidate["ready"] = f"{signs}; {verdict}"
            # Уход вынужденный: позже пути выбираются заново (см. arm_rechoice).
            candidate["forced"] = True
            return
    kind = candidate.get("kind")
    if kind == "degraded":
        if signs:
            candidate["calm_since"] = 0
            if elapsed >= int(fast["measure_seconds"]):
                # Чистым кандидат не оказался. Но если за весь срок он терял
                # заметно меньше действующего пути, трафик уходит на него.
                verdict = lossy_verdict(
                    cfg, state, candidate, least_samples(int(fast["measure_seconds"]))
                )
                if verdict:
                    candidate["ready"] = f"{signs}; {verdict}"
                    candidate["forced"] = True
                    return
                drop_candidate(cfg, state, now, True, "за время измерения он не оказался лучше")
            return
        calm = int(candidate.get("calm_since") or 0) or now
        candidate["calm_since"] = calm
        if now - calm >= CANDIDATE_CALM_SECONDS:
            drop_candidate(cfg, state, now, False, "признаки деградации действующего пути прошли")
        return
    if kind == "check":
        if elapsed < int(fast["check_seconds"]):
            return
        if measuring and elapsed < int(fast["measure_seconds"]):
            return
        verdict = candidate_verdict(cfg, state, candidate, least_samples(int(fast["check_seconds"])))
        if verdict and faster_allowed(cfg, state, name, now):
            # Сравнение продолжается с теми же измерениями и с начала плановой
            # проверки: всего fastest_measure_seconds. Начни его заново, признаки
            # деградации, появившиеся тем временем, ждали бы лишние минуты.
            candidate.update({"kind": "faster", "why": verdict})
            log(f"{verdict}: сравнение продолжается до {format_age(int(fast['measure_seconds']))}")
        else:
            drop_candidate(cfg, state, now, False, "плановое сравнение закончено, путь не быстрее")
        return
    if elapsed < int(fast["measure_seconds"]):
        return
    # Последний замер скорости ещё идёт: сравнение ждёт его, но не дольше срока.
    if measuring and elapsed < int(fast["measure_seconds"]) + SPEED_CONFIRM_LEAD_SECONDS:
        return
    verdict = candidate_verdict(cfg, state, candidate, least_samples(int(fast["measure_seconds"])))
    if verdict and faster_allowed(cfg, state, name, now):
        candidate["ready"] = f"{verdict} (сравнение рядом {format_age(elapsed)})"
    else:
        drop_candidate(cfg, state, now, True, "превосходство не подтвердилось")


def decide_fastest(state: dict, cfg: Config, now: int) -> tuple[str, str]:
    """Выбрать путь в режиме самого быстрого пути (см. начало раздела)."""
    active = state["active"]
    # Учение закончилось: трафик возвращается на путь, который нёс его до учения.
    source = str(state.get("drill_from") or "")
    if (
        state.get("drill_return")
        and source in cfg.names
        and source != active
        and path_is_healthy(state, source)
    ):
        return source, failback_reason(source)
    if int(state["paths"][active]["fail"]) >= cfg.fail_threshold:
        # Плановая проверка прямого транспорта - не отказ пути (см. decide).
        if trial_silence(state["paths"][active], now):
            return active, ""
        target = fastest_first(
            cfg, state, [name for name in cfg.others(active) if path_is_healthy(state, name)]
        )
        if target:
            return target, f"{PATH_SUBJECT[active]} не отвечает"
        return active, ""
    # На действующем пути давно не работает WARP, а на другом работает.
    if cfg.warp_mode == "act":
        target, reason = warp_move(cfg, state, fastest_order(cfg, state, cfg.others(active)), now)
        if target:
            return target, reason
    # Начальный выбор закончен: трафик идёт по самому быстрому из устойчивых путей.
    initial = state.get("initial")
    ready = initial.get("ready") if isinstance(initial, dict) else None
    if (
        isinstance(ready, list)
        and len(ready) == 2
        and ready[0] in cfg.others(active)
        and path_is_healthy(state, str(ready[0]))
    ):
        return str(ready[0]), str(ready[1])
    candidate = state.get("candidate")
    if (
        isinstance(candidate, dict)
        and candidate.get("ready")
        and candidate.get("name") in cfg.others(active)
        and path_is_healthy(state, str(candidate["name"]))
    ):
        return str(candidate["name"]), str(candidate["ready"])
    return active, ""


def candidate_text(cfg: Config, state: dict, now: int) -> str:
    """Строка exit-path status об идущем сравнении путей; пусто, если его нет."""
    candidate = state.get("candidate")
    if not isinstance(candidate, dict) or candidate.get("name") not in cfg.names:
        return ""
    name = str(candidate["name"])
    elapsed = format_age(now - int(candidate.get("since") or now))
    kind = candidate.get("kind")
    if kind == "degraded":
        head = f"сравнение: {cfg.label(name)} измеряется рядом {elapsed}; {candidate.get('why')}"
    elif kind == "faster":
        head = f"сравнение: {cfg.label(name)} проверяется дольше, {elapsed}; {candidate.get('why')}"
    else:
        head = f"сравнение: плановая проверка {cfg.label(name)} рядом с действующим путём, {elapsed}"
    counts = candidate_counts(state, candidate)
    if counts is not None and counts[0][2] and counts[1][2]:
        mine, its = counts
        head += (
            f"; задержка {round(its[3] / its[2])} мс против {round(mine[3] / mine[2])} мс, "
            f"совместных проверок {its[0]}"
        )
    mine_speeds, its_speeds = candidate_speeds(cfg, state, candidate)
    if mine_speeds and its_speeds:
        head += f"; скорость {speeds_text(its_speeds)} против {speeds_text(mine_speeds)}"
    if candidate.get("ready"):
        head += "; переход при ближайшей проверке"
    return head


def fastest_lines(cfg: Config, state: dict, now: int) -> list[str]:
    """Строки exit-path status о режиме самого быстрого пути."""
    fast = cfg.fast
    lines = [
        "Выбор пути: самый быстрый и устойчивый (exit-path prefer auto)",
        f"  сравнение начинается, когда задержка за {int(fast['latency_minutes'])} мин выше обычной "
        f"на {format_number(fast['early_latency_percent'])}% и {int(fast['early_latency_ms'])} мс или за "
        f"{int(fast['loss_minutes'])} мин с потерей {format_number(fast['early_loss_percent'])}% проверок; "
        f"переход - если другой путь за {format_age(int(fast['confirm_seconds']))} рядом лучше на "
        f"{format_number(fast['better_percent'])}% и {int(fast['better_ms'])} мс либо без потерь",
    ]
    if speed_enabled(cfg):
        lines.append(f"  {speed_rule_text(cfg)}")
        if latency_rule_text(cfg):
            lines.append(f"  {latency_rule_text(cfg)}")
    lines.extend(f"  {line}" for line in initial_lines(cfg, state, now))
    for text in (
        choice_text(cfg, state, now), rechoice_text(cfg, state, now),
        probation_text(cfg, state, now), latency_hold_text(cfg, state, now),
        candidate_text(cfg, state, now),
    ):
        if text:
            lines.append(f"  {text}")
    return lines


# --- Скорость пути ---
#
# Задержка подключения говорит, как быстро путь отвечает, но не сколько через
# него проходит. Вечером, когда сеть хостера перегружена, путь может отвечать
# быстро и при этом загружать в разы медленнее. Поэтому в режиме самого быстрого
# пути переключатель мерит и скорость загрузки - файл через туннель, EXIT и его
# выход в интернет (WARP), с того же адреса, что exit-path speed (fastest_speed).
#
#   * замер - speed_streams загрузок curl сразу, не дольше speed_seconds и не
#     больше speed_limit_megabytes на все. Скорость - по счётчику принятых байт
#     интерфейса туннеля за лучшую секунду (window_rate): в неё не входят
#     установка соединений и разгон TCP. Прежний замер - 10 МБ по одному
#     соединению - длился на быстром пути четверть секунды и целиком приходился
#     на разгон TCP: один и тот же путь давал то 320, то 47 Мбит/с, и трафик
#     уходил с самого быстрого пути из-за случайного провала замера;
#   * трафик клиентов через тот же туннель в счётчик входит: путь, занятый
#     клиентами, не кажется медленнее пустого;
#   * замер ниже 60% обычной скорости пути служба сразу повторяет и берёт
#     больший из двух: отдельный замер и новым способом иногда вдвое ниже
#     соседних, а провалы бывают только вниз;
#   * замер идёт отдельной службой (exit-path speed-run, временный модуль
#     systemd): загрузка длится секунды, а проверки путей раз в 10 секунд ждать
#     её не должны;
#   * действующий путь мерится раз в speed_active_minutes. Два замера подряд
#     ниже половины его обычной скорости (средняя за лучший час суток) или не
#     прошедшая загрузка - признак деградации, как рост задержки;
#   * пути мерятся кругами: в круге каждый путь - один раз, подряд. В сравнении
#     рядом - два круга в начале, третий, если первые два разошлись, а при
#     переходе ради скорости ещё один в конце;
#   * устойчивость важнее скорости: кандидат, загрузка через который не прошла,
#     трафик не получает; с пути с признаками деградации трафик уходит на
#     устойчивый по прежним правилам, даже если тот медленнее;
#   * переход ради скорости - если другой путь выиграл у действующего не меньше
#     двух кругов, проиграл не больше одного и выиграл последний (speed_won).
#     Выигрыш круга - замер не меньше чем в speed_better_ratio раз и на
#     speed_better_mbit Мбит/с больше замера действующего пути в том же круге.
#     Один замер трафик не переводит: каждый переход рвёт соединения клиентов.
#     Потолка по умолчанию нет (владелец: трафик идёт по самому быстрому, хоть
#     200, хоть 300 Мбит/с); speed_enough_mbit больше нуля - скорость, выше
#     которой путь ради скорости не меняется;
#   * путь, лучший по задержке, трафик не получает, если действующий быстрее его
#     по тому же правилу скорости: иначе два правила гоняли бы трафик по кругу.
#
# Начальный выбор: при включении режима и после перезагрузки ENTRY открываются
# все пути, минуту отвечают и мерятся первым кругом (initial_step). Если по нему
# действующий путь никто не обгоняет, выбор закончен. Иначе действующий путь и
# обогнавшие мерятся ещё: трафик переходит на путь, выигравший два круга.
# Устойчивость - по последним проверкам: путь с одной заминкой остаётся
# устойчивым, а у пути с недавним сбоем выбор ждёт чистых проверок до
# INITIAL_WAIT_SECONDS. Если устойчивых нет - на всех путях потери, - трафик
# идёт по пути с наименьшими потерями (least_lossy_choice). Тот же выбор идёт:
#
#   * после плановых работ, с которых увели трафик: обычного пути, на который
#     трафик вернулся бы, в этом режиме нет, а сервер после работ мог стать и
#     быстрее, и медленнее;
#   * после вынужденного ухода (отказ или признаки деградации), через
#     fastest_embargo_seconds: путь, переживший короткую деградацию, обычно
#     лучше, но не настолько, чтобы правила сравнения вернули на него трафик;
#   * по расписанию, через speed_choice_minutes после прошлого выбора или
#     перехода: с холодным резервом отдыхающий путь иначе проверяется раз в
#     несколько часов, а за это время другой сервер может стать быстрее.
#
# Правило задержки в выборе (fastest_choice_latency, latency_step). Выбор, в
# котором по скорости действующий путь никто не обогнал, раньше всегда оставлял
# трафик на месте: задержка в нём только упорядочивала выигравших по скорости.
# Найдено на рабочем каскаде: трафик стоял на резервном EXIT (50 мс; 176 и
# 398 Мбит/с), хотя третий отвечал за 28 мс и загружал 416, 371 и 430 Мбит/с.
# Сравнить задержки могло только сравнение рядом, а оно без признаков
# деградации при холодном резерве начинается с проверки туннеля отдыхающего
# пути. Срок проверки по расписанию (2-6 часов) отсчитывается заново после
# каждого выбора, и при ежечасном плановом выборе она не наступает; остаётся
# внеочередная - когда сердцебиение сервера замолчало или вернулось либо путь
# переставал отвечать. Теперь такой выбор переводит трафик на путь, который за
# время выбора отвечал заметно быстрее (latency_better, пороги сравнения
# рядом), без потерь (initial_spotless) и при этом не медленнее действующего:
# скорость по замерам выбора не ниже, последний общий круг не проигран по
# правилу скорости, общих кругов не меньше LATENCY_ROUNDS_NEEDED. Именно «не
# медленнее», а не «действующий не быстрее в speed_better_ratio раз»: с одним
# порогом трафик уходил бы на путь с меньшей задержкой, пока отношение скоростей
# ниже порога, и возвращался по скорости, когда оно выше, - каждый час, пока оно
# держится у порога.
#
# «Не медленнее» решают два-четыре шумных замера, поэтому граница не резкая.
# Пока скорости различаются меньше разброса замеров, трафик рано или поздно
# уходит на путь с меньшей задержкой и остаётся на нём: обратно его возвращает
# только правило скорости. Расчёт на шуме рабочего каскада (замеры одного пути
# от 371 до 430 Мбит/с): при разнице в 5% - в среднем через 11 выборов, в 10% -
# через сотню с лишним, в 15% - ни разу за 12 000 выборов.
#
# Перевес более быстрого пути бывает непостоянным: на том же каскаде резервный
# EXIT загружал 593 Мбит/с, а через час - 176 и 398. Тогда два правила гоняли бы
# трафик по кругу: на путь с меньшей задержкой - по задержке, обратно - по
# скорости, и так при каждой смене. Поэтому путь, взявший трафик по задержке,
# должен его удержать (note_latency_move, latency_hold):
#
#   * первые LATENCY_KEEP_SECONDS после такого перехода трафик на особом счету:
#     о действующем пути судят строже, чем обычно. Если за последний час он не
#     был чист (потерь больше loss_clean_percent), выбор возвращает трафик
#     (seat_loss, BY_GIVEBACK) на путь без потерь (initial_spotless), который
#     по правилу скорости действующему не уступает. Прежде всего - на путь, с
#     которого правило задержки трафик взяло (latency_from), какой бы ни была
#     его задержка в этом выборе: под нагрузкой задержка пути, взявшего
#     трафик, растёт вместе с потерями, и по задержкам одного выбора
#     возвращать трафик было бы некуда. Другой путь получает трафик, только
#     если действующий отвечает заметно быстрее него: второй путь с малой
#     задержкой может терять под трафиком так же. Судят по полному часу и не
#     по часу, в который шёл deploy. Своя пауза правила возврату на путь не
#     мешает;
#   * с самого пути из latency_from возврата нет. Трафик снова там, где стоял
#     до правила задержки, отменять правилу больше нечего, и о действующем
#     пути судят, как без правила: правило скорости, признаки деградации,
#     отказ, сравнение рядом. Иначе такой путь, если под трафиком теряет
#     проверки и он, отдавал бы трафик возвратом любому чистому пути, которого
#     он заметно быстрее, а через час получал обратно как latency_from - и
#     так каждый час до конца счёта: возврату пауза не мешает. Счёт при этом
#     идёт дальше, и путь без паузы, который отвечает заметно быстрее, может
#     взять трафик по задержке;
#   * особый счёт остаётся за трафиком, когда его увёл отказ, признаки
#     деградации, сравнение рядом или возврат: о пути, принявшем трафик (если
#     это не путь из latency_from), до конца тех же LATENCY_KEEP_SECONDS судят
#     так же. Иначе два пути с малой задержкой, которые теряют проверки только
#     под трафиком, передавали бы его друг другу. Счёт кончается, когда выбор
#     переводит трафик по другой причине, и при любом переходе по команде,
#     учению или плановым работам (команда, которая называет путь, уже несущий
#     трафик, ничего не меняет). Новый переход по задержке начинает счёт
#     заново, а latency_from остаётся прежним: это путь, на котором трафик
#     стоял до первого такого перехода. Без холодного резерва счёт кончается и
#     на возврате: сравнение рядом там идёт постоянно и возвращает трафик на
#     путь с малой задержкой, а возврат повторялся бы до конца счёта;
#   * пауза: LATENCY_HOLD_SECONDS правило задержки трафик на путь не переводит,
#     и каждый следующий такой уход удваивает паузу до
#     LATENCY_HOLD_MAX_SECONDS. Её получает путь, который сам взял трафик по
#     задержке (latency_taker) и до конца счёта отдал его по решению
#     переключателя: по правилу скорости, как неустойчивый, из-за потерь,
#     отказа или признаков деградации, по сравнению рядом или возвратом, - один
#     раз за переход по задержке. И путь, с которого трафик увёл возврат: он на
#     особом счету терял проверки. Путь, у которого трафик забрал другой путь
#     по тому же правилу задержки, паузу не получает: он трафик не потерял.
#     Не получает её и путь, который трафик только принял и отдал иначе, чем
#     возвратом: по задержке он его не брал. Счёт уходов забывается через
#     LATENCY_KEEP_SECONDS после конца паузы. Уход по команде, учению или
#     плановым работам паузы не даёт; но команда, которая увела трафик с пути,
#     когда тот не отвечал, - это отказ, и пауза за него есть. Вынужденный уход
#     (отказ, признаки деградации) - всегда отказ, а не переход по задержке и
#     не возврат, даже когда трафик уходит на путь, который уже назвал выбор.
#
# Пауза касается только выбора пути: сравнение рядом работает как раньше и
# трафик на путь с паузой перевести может. Пара переходов (на путь и обратно)
# стоит пути паузы, поэтому, пока перевес более быстрого пути возвращается чаще
# раза в сутки, пары редеют: через сутки, двое, четверо, дальше раз в неделю.
# Когда он возвращается реже, пауза помогает меньше: путь, продержавший трафик
# LATENCY_KEEP_SECONDS, её не получает, а счёт уходов к следующему разу обычно
# забыт, - пара переходов приходится на каждое возвращение перевеса или на
# каждое второе. Пауза у каждого пути своя: с двумя путями, которые отвечают
# заметно быстрее, переходов до двух раз больше.

# Правило задержки в выборе: по скольким общим с действующим путём кругам замеров
# решается переход (один замер трафик не переводит) и чего не хватает пути,
# который отвечает заметно быстрее, чтобы получить трафик.
LATENCY_ROUNDS_NEEDED = 2
LATENCY_SLOWER = "загружает меньше"
LATENCY_LAST_LOST = "последний круг замеров проиграл"
LATENCY_FEW_ROUNDS = "общих кругов замеров меньше двух"
LATENCY_LOSSY = "за последний час терял проверки"
# Сколько путь, взявший трафик по задержке, должен его нести, чтобы считаться
# удержавшим; пауза правила для пути, который не удержал, и её предел.
LATENCY_KEEP_SECONDS = 24 * 3600
LATENCY_HOLD_SECONDS = 24 * 3600
LATENCY_HOLD_MAX_SECONDS = 7 * 24 * 3600
# Отметки выбора (finish_initial, apply_path): путь выбран по правилу задержки;
# трафик на особом счету возвращён с пути, который терял проверки.
BY_LATENCY = "latency"
BY_GIVEBACK = "giveback"


def speed_enabled(cfg: Config) -> bool:
    return cfg.fastest and cfg.speed_on


def format_mbit(kbit: int | float) -> str:
    return f"{format_number(kbit / 1000)} Мбит/с"


def speeds_text(speeds: list[tuple[int, bool]]) -> str:
    """Замеры одного пути одной строкой: «147,5 и 140,0 Мбит/с»."""
    words = [format_number(kbit / 1000) if ok else "не прошла" for kbit, ok in speeds]
    return " и ".join(words) + (" Мбит/с" if any(ok for _kbit, ok in speeds) else "")


def speed_better(cfg: Config, mine: int, its: int) -> bool:
    """Скорость its заметно больше mine (всё в кбит/с); потолок enough_mbit, если
    задан, - скорость, выше которой путь ради скорости не меняется."""
    speed = cfg.speed
    return (
        its >= mine * speed["better_ratio"]
        and its - mine >= speed["better_mbit"] * 1000
        and (speed["enough_mbit"] <= 0 or mine < speed["enough_mbit"] * 1000)
    )


def speed_estimate(values: list[int]) -> int:
    """Скорость пути по нескольким замерам, кбит/с: медиана (у двух - среднее)."""
    ordered = sorted(values)
    if not ordered:
        return 0
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) // 2


def speed_pairs(
    mine: list[tuple[int, bool]], its: list[tuple[int, bool]]
) -> list[tuple[int, int]]:
    """Круги замеров двух путей (скорость действующего, скорость другого): замеры
    по порядку, круг - пара, в которой обе загрузки прошли."""
    return [
        (mine_kbit, its_kbit)
        for (mine_kbit, mine_ok), (its_kbit, its_ok) in zip(mine, its)
        if mine_ok and its_ok
    ]


def speed_score(cfg: Config, pairs: list[tuple[int, int]]) -> tuple[int, int, bool]:
    """Сколько кругов другой путь выиграл у действующего по правилу скорости,
    сколько проиграл и выиграл ли последний."""
    wins = [speed_better(cfg, mine, its) for mine, its in pairs]
    return sum(wins), len(wins) - sum(wins), bool(wins and wins[-1])


def speed_won(cfg: Config, pairs: list[tuple[int, int]]) -> bool:
    """Другой путь быстрее действующего: выиграл не меньше SPEED_WINS_NEEDED кругов,
    проиграл не больше SPEED_LOSSES_ALLOWED и выиграл последний.

    Один замер трафик не переводит: случайный провал замера действующего пути
    или случайная удача другого выглядят так же, как настоящая разница.
    """
    wins, losses, last = speed_score(cfg, pairs)
    return wins >= SPEED_WINS_NEEDED and losses <= SPEED_LOSSES_ALLOWED and last


def speed_records(entry: dict) -> list[list[int]]:
    """Замеры скорости пути [время, кбит/с, прошла ли загрузка] по порядку."""
    items = entry.get("speed")
    if not isinstance(items, list):
        return []
    return [
        item
        for item in items
        if isinstance(item, list)
        and len(item) == 3
        and all(isinstance(value, int) and not isinstance(value, bool) for value in item)
    ]


def speed_since(entry: dict, since: int) -> list[tuple[int, bool]]:
    return [(item[1], bool(item[2])) for item in speed_records(entry) if item[0] >= since]


def candidate_speeds(
    cfg: Config, state: dict, candidate: dict
) -> tuple[list[tuple[int, bool]], list[tuple[int, bool]]]:
    """Замеры действующего пути и кандидата с начала сравнения."""
    name = candidate.get("name")
    if not speed_enabled(cfg) or name not in cfg.names:
        return [], []
    since = int(candidate.get("since") or 0)
    return (
        speed_since(state["paths"][state["active"]], since),
        speed_since(state["paths"][str(name)], since),
    )


def usual_speed(entry: dict, now: int) -> int | None:
    """Обычная скорость пути: средняя за лучший из прошедших часов последних суток."""
    current = now // 3600
    averages = [
        round(total / count)
        for hour, count, total in bucket_items(entry.get("speed_hours"), current, SPEED_HOURS)
        if hour < current and count >= SPEED_HOUR_MIN_SAMPLES
    ]
    return max(averages) if averages else None


def typical_speed(entry: dict, now: int) -> int | None:
    """Недавняя скорость пути: медиана последних прошедших замеров; None - их мало."""
    values = [
        kbit
        for at, kbit, ok in speed_records(entry)
        if ok and 0 <= now - at <= SPEED_RECENT_SECONDS
    ][-SPEED_RECENT_SAMPLES:]
    return speed_estimate(values) if len(values) >= SPEED_RECENT_MIN else None


def expected_speed(entry: dict, now: int) -> int | None:
    """С чем сравнивается свежий замер пути, чтобы узнать случайный провал:
    недавняя скорость, а пока замеров мало - обычная (лучший час суток)."""
    return typical_speed(entry, now) or usual_speed(entry, now)


def speed_low(entry: dict, kbit: int, ok: bool, now: int) -> bool:
    """Замер действующего пути низкий: загрузка не прошла или вдвое ниже обычной."""
    usual = usual_speed(entry, now)
    return not ok or (usual is not None and kbit < usual * SPEED_DROP_SHARE)


def record_speed(cfg: Config, state: dict, item: object, now: int) -> None:
    """Записать замер службы в историю пути; замер не в счёт (void) не пишется."""
    if not isinstance(item, dict) or item.get("name") not in cfg.names:
        return
    if item.get("void"):
        # Отказал адрес проверки или не разрешилось его имя: о пути это ничего
        # не говорит. Найти причину помогает код ответа.
        log(
            f"{cfg.label(str(item['name']))}: замер скорости не в счёт: "
            + (
                f"адрес проверки ответил кодом {item.get('code')}"
                if item.get("code") not in ("", "000", "200", None)
                else "адрес проверки не ответил на часть загрузок или его имя не разрешилось"
            )
        )
        return
    try:
        at = int(item["at"])
        kbit = max(0, int(item["kbit"]))
        ok = bool(item["ok"])
    except (KeyError, TypeError, ValueError):
        return
    name = str(item["name"])
    entry = state["paths"][name]
    if isinstance(item.get("first"), int) and not isinstance(item.get("first"), bool):
        log(
            f"{cfg.label(name)}: замер скорости {format_mbit(item['first'])} намного ниже недавних, "
            f"повтор: {format_mbit(kbit)}"
        )
    low = name == state["active"] and speed_low(entry, kbit, ok, at)
    records = [record for record in speed_records(entry) if record[0] > now - SPEED_HOURS * 3600]
    entry["speed"] = (records + [[at, kbit if ok else 0, int(ok)]])[-SPEED_KEPT:]
    if ok:
        hour = at // 3600
        entry["speed_hours"] = add_to_bucket(
            bucket_items(entry.get("speed_hours"), hour, SPEED_HOURS), hour, kbit
        )
    if name != state["active"]:
        return
    if ok:
        hurry_choice(cfg, state, kbit, now)
    if low:
        state["speed_low"] = int(state.get("speed_low") or 0) + 1
        # Один низкий замер - ещё не признак: повтор вскоре.
        if int(state["speed_low"]) < 2:
            state["speed_due"] = at + SPEED_RECHECK_SECONDS
            log(f"{cfg.label(name)}: замер скорости низкий, повтор через {SPEED_RECHECK_SECONDS} с")
    else:
        state["speed_low"] = 0


def speed_sign(cfg: Config, state: dict, now: int) -> str:
    """Признак деградации по скорости действующего пути; пусто, если его нет."""
    if not speed_enabled(cfg) or int(state.get("speed_low") or 0) < 2:
        return ""
    active = state["active"]
    entry = state["paths"][active]
    records = speed_records(entry)
    # Признак по свежим замерам: старые о нынешнем пути не говорят.
    if not records or now - records[-1][0] > 2 * int(cfg.speed["active_minutes"]) * 60:
        return ""
    if not records[-1][2]:
        return f"{PATH_SUBJECT[active]}: загрузка через путь не прошла"
    usual = usual_speed(entry, now)
    text = f"{PATH_SUBJECT[active]}: скорость {format_mbit(records[-1][1])}"
    return f"{text}, обычно {format_mbit(usual)}" if usual is not None else text


def speed_text(cfg: Config, entry: dict, now: int) -> str:
    """Последний замер скорости пути и обычная скорость; пусто, если замеров нет."""
    if not speed_enabled(cfg):
        return ""
    records = speed_records(entry)
    if not records:
        return ""
    at, kbit, ok = records[-1]
    if not ok:
        return f"скорость: загрузка не прошла {format_age(now - at)} назад"
    text = f"скорость: {format_mbit(kbit)}, {format_age(now - at)} назад"
    usual = usual_speed(entry, now)
    if usual is not None:
        text += f"; обычно {format_mbit(usual)} (лучший час за сутки)"
    return text


def plain_number(value: float) -> str:
    """Число без лишней дроби: 15, но 1,5 и 1,25."""
    if float(value).is_integer():
        return str(int(value))
    return f"{float(value):.2f}".rstrip("0").replace(".", ",")


def speed_rule_text(cfg: Config) -> str:
    speed = cfg.speed
    ceiling = (
        f", пока действующий медленнее {plain_number(speed['enough_mbit'])} Мбит/с"
        if speed["enough_mbit"] > 0
        else ""
    )
    choice = (
        f"; все пути мерятся заново раз в {int(speed['choice_minutes'])} мин"
        if int(speed["choice_minutes"])
        else ""
    )
    return (
        f"по скорости: переход, если другой путь в двух кругах замеров загружал в "
        f"{plain_number(speed['better_ratio'])} раза больше и на "
        f"{plain_number(speed['better_mbit'])} Мбит/с больше{ceiling}; действующий путь "
        f"мерится раз в {int(speed['active_minutes'])} мин; замер - {speed_method_text(cfg)}{choice}"
    )


def latency_rule_text(cfg: Config) -> str:
    """Правило задержки в выборе пути одной строкой; пусто, если оно выключено."""
    if not cfg.choice_latency:
        return ""
    fast = cfg.fast
    return (
        f"по задержке: переход в выборе пути, если другой путь отвечает быстрее на "
        f"{plain_number(fast['better_percent'])}% и {int(fast['better_ms'])} мс и без потерь, а по двум "
        "и более кругам замеров загружает не меньше действующего; не удержал такой трафик "
        f"{LATENCY_KEEP_SECONDS // 3600} ч - пауза от {LATENCY_HOLD_SECONDS // 86400} до "
        f"{LATENCY_HOLD_MAX_SECONDS // 86400} сут"
    )


def speed_method_text(cfg: Config) -> str:
    """Как идёт один замер скорости: для exit-path status и exit-path speed."""
    speed = cfg.speed
    seconds = int(speed["seconds"])
    return (
        f"{int(speed['streams'])} соед., {seconds} с, {speed_window_text(seconds)}, "
        f"не больше {int(speed['limit_megabytes'])} МБ"
    )


def speed_window_text(seconds: int) -> str:
    """За какую часть замера считается скорость: лучшая половина."""
    return "лучшая секунда" if seconds == 2 else f"лучшие {plain_number(seconds / 2)} с"


def speed_request_file(cfg: Config) -> Path:
    return cfg.state_dir / "speed-request.json"


def speed_results_file(cfg: Config) -> Path:
    return cfg.state_dir / "speed-results.json"


def launch_speed_run(cfg: Config, seconds: int) -> bool:
    """Запустить службу замера отдельным модулем systemd; False, если не удалось."""
    argv = [
        "systemd-run", "--unit", SPEED_UNIT, "--collect", "--quiet", "--no-block",
        "-p", f"RuntimeMaxSec={int(seconds)}",
        "-p", "NoNewPrivileges=yes", "-p", "PrivateTmp=yes", "-p", "ProtectHome=yes",
        "-p", "ProtectSystem=strict", "-p", "ReadWritePaths=/run",
        sys.executable, str(Path(__file__).resolve()), "speed-run",
    ]
    return run_quiet(argv, timeout=20) == 0


def speed_sample_budget(seconds: int) -> int:
    """Сколько секунд занимает один замер пути с запасом на запуск и выход curl."""
    return int(seconds) + SPEED_EXIT_SECONDS + 4


def start_speed(
    cfg: Config, state: dict, names: list[str], now: int, why: str,
    choice: list[int] | None = None, decisive: bool = False,
) -> None:
    """Запросить замеры скорости названных путей по порядку: один круг.

    choice - отметка круга выбора пути [начало выбора, номер круга]: замеры с ней
    идут в счёт этого выбора (note_choice_speed). decisive - решающий круг: от
    него зависит переход, и замеры идут в SPEED_CONFIRM_FACTOR раз дольше.
    """
    seq = int(state.get("speed_seq") or 0) + 1
    streams = int(cfg.speed["streams"])
    factor = SPEED_CONFIRM_FACTOR if decisive else 1
    seconds = int(cfg.speed["seconds"]) * factor
    # Адрес проверки отдаёт не больше 50 МБ на соединение.
    megabytes = min(int(cfg.speed["limit_megabytes"]) * factor, 50 * streams)
    # Недавняя скорость путей: замер намного ниже неё служба повторяет сразу.
    expected = {
        name: value
        for name in dict.fromkeys(names)
        if (value := expected_speed(state["paths"][name], now))
    }
    # Срок - с запасом на повтор каждого замера.
    limit = 2 * len(names) * speed_sample_budget(seconds) + SPEED_LOCK_WAIT_SECONDS + 60
    request = {
        "id": seq, "names": names, "megabytes": megabytes, "streams": streams,
        "seconds": seconds, "expected": expected, "at": now, "limit": limit, "merged": 0, "why": why,
    }
    if choice:
        request["choice"] = list(choice)
    state["speed_seq"] = seq
    try:
        cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_write(speed_request_file(cfg), json.dumps(request, ensure_ascii=False) + "\n")
        speed_results_file(cfg).unlink(missing_ok=True)
    except OSError:
        log("запрос замера скорости записать не удалось")
        return
    if not launch_speed_run(cfg, limit):
        log("служба замера скорости не запустилась")
        return
    state["speed_request"] = request
    log(f"замер скорости ({why}): " + ", ".join(cfg.label(name) for name in names))


def read_speed_results(cfg: Config) -> dict | None:
    try:
        results = json.loads(speed_results_file(cfg).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return results if isinstance(results, dict) else None


def note_choice_speed(cfg: Config, state: dict, request: dict, item: object) -> None:
    """Замер круга выбора пути - в счёт этого выбора: [круг, кбит/с, прошёл ли]."""
    initial = state.get("initial")
    tag = request.get("choice")
    if not (
        isinstance(initial, dict)
        and isinstance(tag, list)
        and len(tag) == 2
        and tag[0] == initial.get("since")
        and isinstance(item, dict)
        and item.get("name") in cfg.names
        and not item.get("void")
    ):
        return
    try:
        kbit = max(0, int(item["kbit"]))
        ok = bool(item["ok"])
        number = int(tag[1])
    except (KeyError, TypeError, ValueError):
        return
    speeds = initial.get("speeds")
    if not isinstance(speeds, dict):
        speeds = initial["speeds"] = {}
    known = speeds.get(item["name"])
    speeds[str(item["name"])] = (known if isinstance(known, list) else []) + [
        [number, kbit if ok else 0, int(ok)]
    ]


def merge_speed(cfg: Config, state: dict, now: int) -> None:
    """Перенести в историю путей замеры, которые служба успела сделать."""
    request = state.get("speed_request")
    if not isinstance(request, dict):
        return
    results = read_speed_results(cfg)
    mine = isinstance(results, dict) and results.get("id") == request.get("id")
    items = results.get("items") if mine and isinstance(results.get("items"), list) else []
    merged = int(request.get("merged") or 0)
    for item in items[merged:]:
        record_speed(cfg, state, item, now)
        note_choice_speed(cfg, state, request, item)
    request["merged"] = max(merged, len(items))
    done = bool(mine and results.get("done"))
    if not done and now <= int(request.get("at") or 0) + int(request.get("limit") or 0):
        return
    if not done:
        log("замер скорости не закончился в срок")
    state["speed_request"] = None


def plan_speed(cfg: Config, state: dict, mode: str, now: int, held: bool) -> None:
    """Решить, что мерить: круг выбора пути, кандидата рядом или действующий путь."""
    if (
        not speed_enabled(cfg)
        or isinstance(state.get("speed_request"), dict)
        or held
        or mode != "auto"
        or cfg.works
        or int(state.get("drill_until") or 0)
        or state.get("drill_return")
    ):
        return
    active = state["active"]
    if not path_is_healthy(state, active):
        return
    initial = state.get("initial")
    if isinstance(initial, dict):
        since = int(initial.get("since") or now)
        if initial.get("ready") or now - since < INITIAL_SETTLE_SECONDS:
            return
        action, names = initial_step(cfg, state, initial, now)
        if action not in ("measure", "confirm") or not names:
            return
        number = int(initial.get("round") or 0) + 1
        start_speed(
            cfg, state, list(names), now, initial_title(initial), [since, number],
            decisive=action == "confirm",
        )
        # Служба не запустилась: круг не засчитан и запрашивается снова.
        if isinstance(state.get("speed_request"), dict):
            initial["round"] = number
        return
    candidate = state.get("candidate")
    if isinstance(candidate, dict) and candidate.get("name") in cfg.others(active):
        name = str(candidate["name"])
        if state["paths"][name].get("cold") or not path_is_healthy(state, name):
            return
        rounds = int(candidate.get("speed_rounds") or 0)
        elapsed = now - int(candidate.get("since") or now)
        wins, losses, _last = speed_score(cfg, speed_pairs(*candidate_speeds(cfg, state, candidate)))
        if not rounds:
            candidate["speed_rounds"] = 1
            start_speed(cfg, state, [active, name, active, name], now, "сравнение рядом")
        elif not candidate.get("speed_extra") and wins == 1 and losses == 1:
            # Два круга разошлись: решает третий, и он длиннее.
            candidate["speed_extra"] = True
            start_speed(
                cfg, state, [active, name], now, "сравнение рядом, третий круг", decisive=True
            )
        elif (
            not candidate.get("speed_confirm")
            and candidate.get("kind") == "faster"
            and elapsed >= int(cfg.fast["measure_seconds"]) - SPEED_CONFIRM_LEAD_SECONDS
        ):
            candidate["speed_confirm"] = True
            candidate["speed_rounds"] = rounds + 1
            start_speed(cfg, state, [active, name], now, "подтверждение сравнения", decisive=True)
        return
    if now >= int(state.get("speed_due") or 0):
        state["speed_due"] = now + int(cfg.speed["active_minutes"]) * 60
        start_speed(cfg, state, [active], now, "плановый замер действующего пути")
        return
    # Первые признаки ухудшения: скорость мерится вне очереди. Вечером путь может
    # за минуты потерять половину скорости, а плановый замер - раз в полчаса.
    stress = soft_stress(cfg, state, now)
    if stress and now - int(state.get("speed_extra_at") or 0) >= SPEED_EXTRA_SECONDS:
        state["speed_extra_at"] = now
        state["speed_due"] = now + int(cfg.speed["active_minutes"]) * 60
        log(f"{stress}: скорость действующего пути мерится вне очереди")
        start_speed(cfg, state, [active], now, "внеочередной замер действующего пути")


def soft_stress(cfg: Config, state: dict, now: int) -> str:
    """Первые признаки ухудшения действующего пути одной фразой; пусто, если их нет.

    Половина порогов признака деградации по задержке либо потери выше порога
    чистого пути: для сравнения путей рано, для замера скорости - пора.
    """
    active = state["active"]
    entry = state["paths"][active]
    fast = cfg.fast
    minutes = int(fast["latency_minutes"])
    recent = window_latency(entry, now, minutes)
    usual = usual_latency(entry, now, minutes)
    if (
        recent is not None
        and usual is not None
        and recent * 200 >= usual * (200 + fast["early_latency_percent"])
        and (recent - usual) * 2 >= fast["early_latency_ms"]
    ):
        return f"{PATH_SUBJECT[active]}: задержка за {minutes} мин {recent} мс, обычно {usual} мс"
    share = loss_share(entry, now, int(fast["loss_minutes"]))
    if share is not None and share > cfg.loss_clean_percent:
        return (
            f"{PATH_SUBJECT[active]}: за {int(fast['loss_minutes'])} мин {format_number(share)}% "
            "проверок с потерей"
        )
    return ""


def hurry_choice(cfg: Config, state: dict, kbit: int, now: int) -> None:
    """Замер действующего пути kbit: если другой путь по своему последнему замеру
    быстрее по правилу скорости, плановый выбор пути идёт сразу, а не через час.

    Сам замер трафик не переводит: выбор измерит все пути заново и решит кругами.
    Повторный выбор после вынужденного ухода своего срока ждёт; пути на
    испытательном сроке не в счёт - выбор их всё равно не возьмёт.
    """
    plan = state.get("rechoice")
    if (
        not isinstance(plan, dict)
        or plan.get("from")
        or int(plan.get("due") or 0) <= now
        or isinstance(state.get("initial"), dict)
        or isinstance(state.get("candidate"), dict)
    ):
        return
    last = state.get("last_choice") if isinstance(state.get("last_choice"), dict) else {}
    if now - max(int(last.get("at") or 0), int(state.get("since") or 0)) < SPEED_HURRY_SECONDS:
        return
    active = state["active"]
    for name in cfg.others(active):
        if probation_minutes(cfg, state, name, now) or int(state["paths"][name]["fail"]) > 0:
            continue
        passed = [
            record for record in speed_records(state["paths"][name])
            if record[2] and 0 <= now - record[0] <= SPEED_FRESH_SECONDS
        ]
        if passed and speed_better(cfg, kbit, passed[-1][1]):
            plan["due"] = now
            log(
                f"{cfg.label(active)} загружает {format_mbit(kbit)}, а {cfg.label(name)} по последнему "
                f"замеру - {format_mbit(passed[-1][1])}: выбор пути начинается сразу"
            )
            return


def interface_rx_bytes(interface: str) -> int | None:
    try:
        return int(Path("/sys/class/net", interface, "statistics", "rx_bytes").read_text())
    except (OSError, ValueError):
        return None


def window_rate(samples: list[tuple[float, int]], window: float) -> tuple[float, float]:
    """Наибольшая скорость приёма за окно: байт в секунду и длина окна в секундах.

    samples - отсчёты счётчика интерфейса (время, байты) по порядку. Окно - от
    отсчёта до первого отсчёта не раньше чем через window. Замер короче окна (все
    загрузки кончились раньше) считается целиком, если он не короче
    SPEED_MIN_SPAN_SECONDS. Нет ни того ни другого - (0, 0).
    """
    best = (0.0, 0.0)
    for index, (start, base) in enumerate(samples):
        for at, count in samples[index + 1:]:
            span = at - start
            if span + 1e-9 < window:
                continue
            if count >= base and (count - base) / span > best[0]:
                best = ((count - base) / span, span)
            break
    if not best[1] and len(samples) >= 2:
        span = samples[-1][0] - samples[0][0]
        gained = samples[-1][1] - samples[0][1]
        if span >= SPEED_MIN_SPAN_SECONDS and gained > 0:
            best = (gained / span, span)
    return best


def speed_resolve(url: str) -> str | None:
    """Адрес проверки для curl --resolve, «имя:порт:адрес»; None - имя не разрешилось.

    Имя разрешается один раз до загрузок: все соединения идут на один адрес, а
    сбой DNS на ENTRY не выглядит как путь, через который загрузка не прошла.
    """
    parts = urlsplit(url)
    try:
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        found = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, ValueError):
        return None
    return f"{host}:{port}:{found[0][4][0]}" if host and found else None


def run_transfers(
    argv: list[str], streams: int, interface: str, seconds: int
) -> tuple[list[tuple[float, int]], list[str]]:
    """Запустить streams загрузок сразу и читать счётчик интерфейса, пока они идут.

    Возвращает отсчёты счётчика (время с начала, байты) и вывод каждой загрузки;
    вывод пуст, если curl не запустился или не вышел в срок.
    """
    processes: list[subprocess.Popen] = []
    samples: list[tuple[float, int]] = []
    started = time.monotonic()
    try:
        for _ in range(streams):
            processes.append(
                subprocess.Popen(
                    argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
                )
            )
        limit = seconds + SPEED_EXIT_SECONDS
        while True:
            at = time.monotonic() - started
            count = interface_rx_bytes(interface)
            if count is not None:
                samples.append((at, count))
            if at >= limit or all(process.poll() is not None for process in processes):
                break
            time.sleep(SPEED_SAMPLE_SECONDS)
    except (OSError, subprocess.SubprocessError):
        pass
    outputs: list[str] = []
    for process in processes:
        if process.poll() is None:
            process.kill()
        try:
            outputs.append(process.communicate(timeout=SPEED_EXIT_SECONDS)[0] or "")
        except (OSError, ValueError, subprocess.SubprocessError):
            outputs.append("")
    outputs += [""] * (streams - len(outputs))
    return samples, outputs


def measure_transfer(cfg: Config, name: str, megabytes: int, streams: int, seconds: int) -> dict:
    """Один замер скорости пути.

    streams загрузок curl сразу через туннель пути, не дольше seconds секунд и не
    больше megabytes на все. Скорость - по счётчику принятых байт интерфейса
    туннеля за лучшую секунду: установка соединений и разгон TCP в неё не входят,
    а трафик клиентов, который шёл через туннель в это время, входит.

    Возвращает загруженные байты, длину окна, код ответа, скорость в кбит/с
    (kbit - ноль, если замер не прошёл; rate - как измерено) и итог:

    * ok - замер прошёл: все загрузки ответили 200, и скорость не ниже
      SPEED_MIN_KBIT;
    * void - замер не в счёт: о пути он ничего не говорит. Имя адреса проверки не
      разрешилось, curl не запустился, адрес проверки отказал (другой код
      ответа) или часть загрузок не открылась, а часть прошла - скорость по
      неполному числу соединений занижена;
    * ни то ни другое - загрузка через путь не прошла: ни одно соединение не
      открылось либо поток остановился или медленнее SPEED_MIN_KBIT.
    """
    interface = cfg.interface(name)
    result = {
        "bytes": 0, "seconds": 0.0, "code": "", "kbit": 0, "rate": 0, "ok": False, "void": True,
    }
    url = cfg.speed_url.replace("{bytes}", str(megabytes * 1_000_000 // streams))
    target = speed_resolve(url)
    if target is None:
        return result
    argv = [
        "curl", "-4", "-s", "-o", "/dev/null", "--max-time", str(int(seconds)),
        "--interface", interface, "--resolve", target,
        "-w", "%{size_download} %{time_total} %{http_code}\n", url,
    ]
    samples, outputs = run_transfers(argv, streams, interface, int(seconds))
    sizes: list[int] = []
    times: list[float] = []
    codes: list[str] = []
    for output in outputs:
        words = output.split()
        try:
            size, spent, code = int(float(words[0])), float(words[1].replace(",", ".")), words[2]
        except (IndexError, ValueError):
            codes.append("")
            continue
        sizes.append(size)
        times.append(spent)
        codes.append(code)
    answered = [code for code in codes if code]
    if not answered:
        return result
    # Код замера: 200, если так ответили все; иначе первый отказ адреса проверки,
    # а когда их нет - 000 (соединение не открылось) или пусто (curl не ответил).
    bad = [code for code in codes if code != "200"]
    refused = [code for code in bad if code and code != "000"]
    code = "200" if not bad else (refused[0] if refused else ("000" if "000" in bad else ""))
    rate, span = window_rate(samples, seconds / 2)
    if not span and sizes and max(times) > 0:
        # Счётчика интерфейса нет: скорость по самим загрузкам, вместе с разгоном.
        rate, span = sum(sizes) * SPEED_HEADER_FACTOR / max(times), max(times)
    kbit = int(rate * 8 / 1000 / SPEED_HEADER_FACTOR)
    ok = not bad and kbit >= SPEED_MIN_KBIT
    void = bool(refused) or (len(bad) < len(codes) and bool(bad))
    result.update(
        bytes=sum(sizes), seconds=round(span, 3), code=code, kbit=kbit if ok else 0, rate=kbit,
        ok=ok, void=void,
    )
    return result


def run_speed_request(cfg: Config, clock=time.time) -> int:
    """Выполнить запрос замеров: служба speed-run."""
    try:
        request = json.loads(speed_request_file(cfg).read_text(encoding="utf-8"))
        names = [str(name) for name in request["names"]]
        megabytes, streams = int(request["megabytes"]), int(request["streams"])
        seconds = int(request["seconds"])
        if not names or any(name not in cfg.names for name in names) or streams < 1:
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        print("Запрос замера скорости не читается.", file=sys.stderr)
        return 2
    expected = request.get("expected") if isinstance(request.get("expected"), dict) else {}
    results: dict = {"id": request.get("id"), "done": False, "items": []}
    atomic_write(speed_results_file(cfg), json.dumps(results) + "\n")
    for name in names:
        item = measure_transfer(cfg, name, megabytes, streams, seconds)
        # Замер намного ниже недавней скорости пути - случайный провал либо
        # настоящее падение. Повтор сразу, в счёт идёт больший: провал одного
        # замера не должен ни уводить трафик с пути, ни прятать быстрый путь.
        try:
            floor = float(expected.get(name) or 0) * SPEED_OUTLIER_SHARE
        except (TypeError, ValueError):
            floor = 0.0
        if item["ok"] and item["kbit"] < floor:
            first = int(item["kbit"])
            again = measure_transfer(cfg, name, megabytes, streams, seconds)
            if again["ok"] and again["kbit"] > item["kbit"]:
                item = again
            item["first"] = first
        item.update(name=name, at=int(clock()))
        results["items"].append(item)
        atomic_write(speed_results_file(cfg), json.dumps(results) + "\n")
    results["done"] = True
    atomic_write(speed_results_file(cfg), json.dumps(results) + "\n")
    return 0


def lock_speed(lock, wait: float) -> bool:
    """Занять блокировку замеров, ожидая не дольше wait секунд; False - занята."""
    deadline = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.5)


def command_speed_run(cfg: Config, _args: argparse.Namespace) -> int:
    # Замер не берёт блокировку переключателя: проверки путей идут как обычно.
    # Свою блокировку берёт: два замера сразу мешали бы друг другу. Занята она
    # прежней службой или командой exit-path speed, которые идут секунды.
    with open(cfg.state_dir / "speed.lock", "w", encoding="utf-8") as lock:
        if not lock_speed(lock, SPEED_LOCK_WAIT_SECONDS):
            return 0
        return run_speed_request(cfg)


def new_initial(now: int, after: str = "") -> dict:
    """Выбор пути; after - после чего он идёт (INITIAL_AFTER_WORKS,
    INITIAL_AFTER_LEAVE, INITIAL_AFTER_PLAN; пусто - начальный).

    samples - счёт проверок каждого пути за весь выбор, checks - его последние
    проверки [ответил ли, подключений с потерей], round - сколько кругов замеров
    запрошено, speeds - замеры пути [круг, кбит/с, прошёл ли].
    """
    return {
        "since": now, "samples": {}, "checks": {}, "round": 0, "speeds": {},
        "ready": None, "after": after,
    }


def restart_initial(initial: dict, now: int) -> None:
    """Начать идущий выбор с начала: проверки и замеры до этого не в счёт."""
    initial.update({"since": now, "samples": {}, "checks": {}, "round": 0, "speeds": {}, "ready": None})


def initial_names(initial: object) -> tuple[str, str]:
    """Название идущего выбора пути для журнала и подпись строки exit-path status."""
    after = str(initial.get("after") or "") if isinstance(initial, dict) else ""
    return INITIAL_TITLES.get(after, INITIAL_TITLES[""])


def initial_title(initial: object) -> str:
    """Как называется идущий выбор пути: начальный, после плановых работ или повторный."""
    return initial_names(initial)[0]


def forced_departure(cfg: Config, state: dict, target: str, now: int | None = None) -> str:
    """Почему трафик уходит на target вынужденно; пусто, если уход не вынужденный.

    Вынужденный уход - действующий путь отказал или у него признаки деградации.
    Переход на заметно более быстрый путь, выбор пути, учение, работы и команды -
    не вынужденные. Молчание пути на плановой проверке прямого транспорта отказом
    не считается: испытательного срока за него путь не получает.
    """
    departing = state["paths"][state["active"]]
    silent_by_plan = now is not None and trial_silence(departing, now)
    if int(departing["fail"]) >= cfg.fail_threshold and not silent_by_plan:
        return "отказа"
    candidate = state.get("candidate")
    if (
        isinstance(candidate, dict)
        and candidate.get("name") == target
        and candidate.get("ready")
        and candidate.get("forced")
    ):
        return "признаков деградации"
    return ""


def probation_minutes(cfg: Config, state: dict, name: str, now: int) -> int:
    """Испытательный срок пути в минутах; 0 - пути доверяют как обычно.

    Путь, с которого трафик ушёл вынужденно (отказ или признаки деградации),
    получает его обратно только после стольких минут чистых проверок перед
    выбором. Каждый следующий такой уход за PROBATION_FORGET_SECONDS удваивает
    срок. Без этого путь с приступами потерь по вечерам гонял бы трафик туда и
    обратно: уход, через полчаса полторы чистые минуты в выборе, возврат, снова
    уход. Замеры при этом идут как всегда: растёт только срок чистых проверок.
    """
    base = int(cfg.fast["probation_minutes"])
    records = state.get("probation") if isinstance(state.get("probation"), dict) else {}
    item = records.get(name)
    if base <= 0 or not (isinstance(item, list) and len(item) == 2):
        return 0
    try:
        count, at = int(item[0]), int(item[1])
    except (TypeError, ValueError):
        return 0
    if count < 1 or not 0 <= now - at < PROBATION_FORGET_SECONDS:
        return 0
    return min(base * 2 ** min(count - 1, 4), PROBATION_MAX_MINUTES)


def probation_served(cfg: Config, state: dict, name: str, now: int) -> bool:
    """Путь не на испытательном сроке либо весь срок отвечал чисто (path_is_clean).

    Путь, который несёт трафик, сроком не ограничен: о нём судят признаки
    деградации.
    """
    minutes = probation_minutes(cfg, state, name, now)
    return not minutes or name == state["active"] or path_is_clean(cfg, state, name, now, minutes)


def probation_open(cfg: Config, state: dict, name: str, now: int) -> bool:
    """Пора ли открыть туннель пути на испытательном сроке: до выбора пути
    осталось не больше срока и запаса. Иначе к выбору его чистых проверок не
    набралось бы, и путь не вернул бы трафик никогда."""
    minutes = probation_minutes(cfg, state, name, now)
    plan = state.get("rechoice")
    if not minutes or not speed_enabled(cfg) or cfg.works or not isinstance(plan, dict):
        return False
    return now >= int(plan.get("due") or 0) - minutes * 60 - PROBATION_LEAD_SECONDS


def note_departure(cfg: Config, state: dict, left: str, now: int) -> None:
    """Записать вынужденный уход с пути: с него начинается или удлиняется срок."""
    records = state.get("probation") if isinstance(state.get("probation"), dict) else {}
    kept = {
        name: item
        for name, item in records.items()
        if name in cfg.names
        and isinstance(item, list)
        and len(item) == 2
        and 0 <= now - int(item[1]) < PROBATION_FORGET_SECONDS
    }
    count = int(kept[left][0]) + 1 if left in kept else 1
    kept[left] = [count, now]
    state["probation"] = kept
    minutes = probation_minutes(cfg, state, left, now)
    if minutes:
        log(
            f"{cfg.label(left)}: испытательный срок - трафик вернётся на путь после {minutes} мин "
            f"чистых проверок перед выбором (вынужденных уходов за 6 ч: {count})"
        )


def probation_text(cfg: Config, state: dict, now: int) -> str:
    """Строка exit-path status об испытательном сроке путей; пусто, если его нет."""
    if not speed_enabled(cfg):
        return ""
    parts = []
    for name in cfg.names:
        minutes = probation_minutes(cfg, state, name, now)
        if minutes and name != state["active"]:
            count = int(state["probation"][name][0])
            parts.append(
                f"{cfg.label(name)} - {minutes} мин чистых проверок перед выбором "
                f"(вынужденных уходов за 6 ч: {count})"
            )
    return "испытательный срок: " + "; ".join(parts) if parts else ""


def arm_rechoice(cfg: Config, state: dict, left: str, why: str, now: int) -> None:
    """Назначить повторный выбор пути после вынужденного ухода с пути left.

    Без него трафик оставался бы там, куда ушёл: путь, переживший короткую
    деградацию, обычно лучше, но не «заметно». Найдено на рабочем каскаде:
    трафик ушёл с третьего EXIT (обычно 374 Мбит/с, 28 мс) на резервный
    (253 Мбит/с, 46 мс) из-за десяти минут потерь и не вернулся.
    """
    delay = max(int(cfg.fast["embargo_seconds"]), RECHOICE_MIN_SECONDS)
    state["rechoice"] = {"from": left, "why": why, "due": now + delay}
    note_departure(cfg, state, left, now)


def plan_choice(cfg: Config, state: dict, now: int) -> None:
    """Назначить плановый выбор пути через speed_choice_minutes; 0 - не назначать.

    Владелец: трафик всегда идёт по самому быстрому из устойчивых путей. Без
    холодного резерва туннели открыты и сравниваются по очереди, а с ним
    отдыхающий путь проверяется раз в несколько часов: за это время другой
    сервер может стать быстрее.
    """
    minutes = int(cfg.speed["choice_minutes"]) if speed_enabled(cfg) else 0
    state["rechoice"] = {"from": "", "why": "", "due": now + minutes * 60} if minutes else None


def manage_rechoice(cfg: Config, state: dict, mode: str, now: int, held: bool) -> None:
    """Начать повторный или плановый выбор пути, когда срок вышел и ничто не мешает."""
    plan = state.get("rechoice")
    if not speed_enabled(cfg):
        state["rechoice"] = None
        return
    if not isinstance(plan, dict):
        # Выбор ещё не назначен (переключатель только что обновлён): все пути
        # мерятся сразу, как только ничто не мешает.
        if not int(cfg.speed["choice_minutes"]):
            return
        plan = state["rechoice"] = {"from": "", "why": "", "due": now}
    if plan.get("from") and plan.get("from") not in cfg.names:
        plan.update({"from": "", "why": ""})
    # Ждут: путь закреплён, deploy, работы, учение, идущий выбор или сравнение,
    # действующий путь не отвечает - его правила важнее.
    if (
        now < int(plan.get("due") or 0)
        or mode != "auto"
        or held
        or cfg.works
        or int(state.get("drill_until") or 0)
        or state.get("drill_return")
        or isinstance(state.get("initial"), dict)
        or isinstance(state.get("candidate"), dict)
        or int(state["paths"][state["active"]]["fail"]) > 0
    ):
        return
    left = str(plan.get("from") or "")
    if left:
        state["initial"] = new_initial(now, INITIAL_AFTER_LEAVE)
        log(
            f"повторный выбор пути: {cfg.label(left)} отдал трафик из-за "
            f"{plan.get('why') or 'отказа'}; все пути открываются и измеряются"
        )
    else:
        state["initial"] = new_initial(now, INITIAL_AFTER_PLAN)
        log("плановый выбор пути: все пути открываются и измеряются")


def rechoice_text(cfg: Config, state: dict, now: int) -> str:
    """Строка exit-path status о следующем выборе пути; пусто, если его нет или
    выбор идёт сейчас."""
    plan = state.get("rechoice")
    if not isinstance(plan, dict) or isinstance(state.get("initial"), dict) or not speed_enabled(cfg):
        return ""
    due = int(plan.get("due") or 0)
    when = f"через {format_age(due - now)}" if due > now else "ждёт конца сравнения, учения или работ"
    left = str(plan.get("from") or "")
    why = (
        f"{cfg.label(left)} отдал трафик из-за {plan.get('why') or 'отказа'}, "
        if left in cfg.names
        else ""
    )
    return (
        f"следующий выбор пути: {when}; {why}все пути измерятся заново, и трафик пойдёт по "
        "самому быстрому из устойчивых"
    )


def manage_initial(cfg: Config, state: dict, mode: str, now: int, held: bool) -> None:
    """Начать начальный выбор пути: режим только что включён или ENTRY перезагружен."""
    if not speed_enabled(cfg):
        state["fastest_on"] = False
        state["initial"] = None
        return
    if not state.get("fastest_on"):
        state["fastest_on"] = True
        state["initial"] = new_initial(now)
        log("начальный выбор пути: все пути открываются и измеряются")
    initial = state.get("initial")
    if not isinstance(initial, dict):
        return
    # Путь закреплён или идут плановые работы: выбирать не из чего.
    if mode != "auto" or cfg.works:
        state["initial"] = None
        return
    # Deploy перезапускает туннели: начальный выбор начинается после него.
    if held:
        restart_initial(initial, now)


def track_initial(cfg: Config, state: dict, now: int) -> None:
    """Добавить к выбору пути ответы путей на этой проверке."""
    initial = state.get("initial")
    if not isinstance(initial, dict):
        return
    counts = initial.get("samples")
    if not isinstance(counts, dict):
        counts = initial["samples"] = {}
    checks = initial.get("checks")
    if not isinstance(checks, dict):
        checks = initial["checks"] = {}
    for name in cfg.names:
        item = state["paths"][name].get("sample")
        if not (isinstance(item, list) and len(item) == 5 and item[0] == now):
            continue
        known = counts.get(name)
        if not (isinstance(known, list) and len(known) == 6):
            known = [0, 0, 0, 0, 0, 0]
        counts[name] = [
            known[0] + 1,
            known[1] + int(item[1]),
            known[2] + int(item[2] >= 0),
            known[3] + max(int(item[2]), 0),
            known[4] + int(item[3]),
            known[5] + int(item[4]),
        ]
        recent = checks.get(name)
        checks[name] = ((recent if isinstance(recent, list) else []) + [[int(item[1]), int(item[4])]])[
            -INITIAL_WINDOW_CHECKS:
        ]


def initial_answering(cfg: Config, state: dict, initial: dict) -> dict[str, list[int]]:
    """Счёт выбора [проверок, с ответом, измерений задержки, их сумма, подключений,
    из них с потерей] путей, которые отвечают и проверялись хотя бы трижды."""
    counts = initial.get("samples") if isinstance(initial.get("samples"), dict) else {}
    return {
        name: counts[name]
        for name in cfg.names
        if path_is_healthy(state, name)
        and isinstance(counts.get(name), list)
        and len(counts[name]) == 6
        and counts[name][0] >= INITIAL_MIN_CHECKS
    }


def initial_speeds(initial: dict, name: str) -> dict[int, tuple[int, bool]]:
    """Замеры пути за выбор: номер круга -> (кбит/с, прошла ли загрузка)."""
    speeds = initial.get("speeds") if isinstance(initial.get("speeds"), dict) else {}
    items = speeds.get(name)
    return {
        item[0]: (item[1], bool(item[2]))
        for item in (items if isinstance(items, list) else [])
        if isinstance(item, list)
        and len(item) == 3
        and all(isinstance(value, int) and not isinstance(value, bool) for value in item)
    }


def initial_failed(initial: dict, name: str) -> bool:
    """Загрузка через путь за время выбора не прошла."""
    return any(not ok for _kbit, ok in initial_speeds(initial, name).values())


def initial_estimate(initial: dict, name: str) -> int | None:
    """Скорость пути по замерам выбора, кбит/с; None - замеров нет."""
    values = [kbit for kbit, ok in initial_speeds(initial, name).values() if ok]
    return speed_estimate(values) if values else None


def initial_pairs(initial: dict, active: str, name: str) -> list[tuple[int, int]]:
    """Круги, в которых измерены и действующий путь, и этот: (скорость
    действующего, скорость этого) по порядку кругов."""
    mine, its = initial_speeds(initial, active), initial_speeds(initial, name)
    return [
        (mine[number][0], its[number][0])
        for number in sorted(set(mine) & set(its))
        if mine[number][1] and its[number][1]
    ]


def initial_loss(item: list[int]) -> float:
    """Доля подключений с потерей за время выбора, %: со второй попытки или без ответа."""
    return item[5] * 100 / item[4] if item[4] else 100.0


def initial_clean(initial: dict, name: str) -> bool:
    """Последние проверки пути чистые: он ответил на каждой, и с потерей из них
    не больше INITIAL_LOSSY_CHECKS."""
    checks = initial.get("checks") if isinstance(initial.get("checks"), dict) else {}
    items = checks.get(name)
    window = [
        item
        for item in (items if isinstance(items, list) else [])
        if isinstance(item, list) and len(item) == 2
    ][-INITIAL_WINDOW_CHECKS:]
    return (
        len(window) >= INITIAL_MIN_CHECKS
        and all(answered for answered, _lost in window)
        and sum(1 for _answered, lost in window if lost) <= INITIAL_LOSSY_CHECKS
    )


def initial_stable(cfg: Config, state: dict, initial: dict, now: int) -> list[str]:
    """Пути, устойчивые сейчас: отвечают, последние проверки чистые (initial_clean),
    ни одна загрузка через них за время выбора не сорвалась, а путь на
    испытательном сроке отвечал чисто весь срок (probation_served)."""
    return [
        name
        for name in initial_answering(cfg, state, initial)
        if initial_clean(initial, name)
        and not initial_failed(initial, name)
        and probation_served(cfg, state, name, now)
        # С пути, где работает WARP, ради скорости трафик не уходит туда, где его нет.
        and not warp_missed(cfg, state, name, now)
    ]


def least_lossy_choice(cfg: Config, state: dict, initial: dict, now: int) -> tuple[str, str]:
    """Потери на всех путях: путь с наименьшими потерями и самый устойчивый.

    Порядок: загрузка прошла, меньше доля потерь (проверка без ответа теряет все
    подключения), прямой транспорт, больше скорость, меньше задержка. Трафик
    уходит с действующего пути, только если тот теряет заметно больше - на
    fastest_early_loss_percent, - либо загрузка через него не прошла, а через
    другой прошла: каждый переход рвёт соединения клиентов. Путь, не выдержавший
    испытательный срок, трафик не получает.
    """
    answering = {
        name: item
        for name, item in initial_answering(cfg, state, initial).items()
        if probation_served(cfg, state, name, now)
    }
    if not answering:
        return "", ""

    def key(name: str) -> tuple:
        item = answering[name]
        return (
            initial_failed(initial, name),
            round(initial_loss(item), 1),
            transport_rank(cfg, state, name),
            -(initial_estimate(initial, name) or 0),
            round(item[3] / item[2]) if item[2] else 10**6,
            cfg.names.index(name),
        )

    best = min(answering, key=key)
    active = state["active"]
    if best == active:
        return "", ""
    title = initial_title(initial)
    loss = format_number(initial_loss(answering[best]))
    if active not in answering:
        return best, f"{title}: потери на всех путях; {cfg.label(best)} теряет {loss}% проверок"
    steadier = initial_failed(initial, active) and not initial_failed(initial, best)
    gap = initial_loss(answering[active]) - initial_loss(answering[best])
    if not steadier and gap < cfg.fast["early_loss_percent"]:
        return "", ""
    mine = (
        "загрузка не прошла"
        if initial_failed(initial, active)
        else f"{format_number(initial_loss(answering[active]))}%"
    )
    return best, (
        f"{title}: потери на всех путях; {cfg.label(best)} теряет {loss}% проверок, "
        f"{cfg.label(active)} - {mine}"
    )


def initial_suspect(cfg: Config, state: dict, initial: dict, name: str, mine: int, now: int) -> bool:
    """Единственный замер пути похож на случайный провал: он намного ниже обычной
    скорости этого пути, а обычная скорость дала бы пути трафик."""
    values = [kbit for kbit, ok in initial_speeds(initial, name).values() if ok]
    # Свежий замер уже записан в историю: недавняя скорость - без него.
    entry = dict(state["paths"][name])
    entry["speed"] = speed_records(entry)[:-1]
    usual = expected_speed(entry, now)
    return (
        len(values) == 1
        and usual is not None
        and values[0] < usual * SPEED_OUTLIER_SHARE
        and speed_better(cfg, mine, usual)
    )


def initial_latency(initial: dict, name: str) -> int | None:
    """Задержка пути за время выбора, мс: средняя по его проверкам; None - не
    измерена."""
    counts = initial.get("samples") if isinstance(initial.get("samples"), dict) else {}
    item = counts.get(name)
    if not (isinstance(item, list) and len(item) == 6 and item[2]):
        return None
    return round(item[3] / item[2])


def initial_spotless(cfg: Config, state: dict, initial: dict, name: str, now: int) -> bool:
    """Путь без потерь: за весь выбор он ответил на каждой проверке и не потерял ни
    одного подключения, а за последний час, сколько о нём известно, терял не
    больше порога чистого пути (loss_clean_percent).

    Строже устойчивости (initial_clean): та прощает одну заминку. У отдыхавшего
    пути час - это обычно сам выбор; у пути, который недавно нёс трафик, - и
    проверки того времени. Проверки, на которые путь не ответил совсем, здесь
    не в счёт: это отказ, и после него путь проходит испытательный срок.
    """
    counts = initial.get("samples") if isinstance(initial.get("samples"), dict) else {}
    item = counts.get(name)
    if not (isinstance(item, list) and len(item) == 6 and item[1] == item[0] > 0 and not item[5]):
        return False
    total, lost, _down = quality_counts(state["paths"][name], now)
    return lost * 100 <= cfg.loss_clean_percent * total


def latency_seat(state: dict, now: int) -> int | None:
    """Сколько секунд назад трафик перешёл по правилу задержки, пока он из-за этого
    на особом счету.

    Особый счёт - у трафика, а не у пути: о действующем пути судят строже, сам ли
    он взял трафик по задержке или принял его потом из-за отказа, признаков
    деградации, по сравнению рядом либо возвратом (note_latency_move). None -
    особого счёта нет либо с перехода прошло LATENCY_KEEP_SECONDS: трафик
    удержан, и дальше о пути судят как о любом действующем.
    """
    at = state.get("latency_seat")
    if not isinstance(at, int) or isinstance(at, bool) or at <= 0:
        return None
    return now - at if 0 <= now - at < LATENCY_KEEP_SECONDS else None


def latency_hold(state: dict, name: str, now: int) -> tuple[int, int]:
    """Пауза правила задержки для пути: сколько секунд осталось и сколько раз подряд
    путь не удержал трафик, взятый по задержке; (0, 0) - записи нет или она забыта.

    Пауза после первого такого ухода - LATENCY_HOLD_SECONDS, каждый следующий
    удваивает её до LATENCY_HOLD_MAX_SECONDS. Запись забывается через
    LATENCY_KEEP_SECONDS после конца паузы: путь, который отдал трафик позже
    этого срока, начинает счёт заново, с первой паузы.
    """
    records = state.get("latency_hold") if isinstance(state.get("latency_hold"), dict) else {}
    item = records.get(name)
    if not (isinstance(item, list) and len(item) == 2):
        return 0, 0
    try:
        count, at = int(item[0]), int(item[1])
    except (TypeError, ValueError, OverflowError):
        return 0, 0
    if count < 1:
        return 0, 0
    total = min(LATENCY_HOLD_SECONDS * 2 ** min(count - 1, 4), LATENCY_HOLD_MAX_SECONDS)
    if not 0 <= now - at < total + LATENCY_KEEP_SECONDS:
        return 0, 0
    return max(0, at + total - now), count


def note_latency_move(
    cfg: Config, state: dict, previous: str, target: str, lost: bool, chosen: bool, by: str,
    outside: bool, now: int,
) -> None:
    """Перевод трафика с пути previous на target глазами правила задержки (см.
    apply_path).

    lost - трафик увело решение самого переключателя: выбор пути, сравнение
    рядом, отказ или признаки деградации. Команда, которая увела трафик с пути,
    когда тот не отвечал, - тоже отказ (forced_departure). chosen - переход решён
    выбором пути, by - по какому правилу: BY_LATENCY, BY_GIVEBACK либо пусто;
    у вынужденного ухода chosen ложно и by пусто (apply_path). outside - путь
    закреплён командой, идёт учение или трафик уходит с сервера, где идут
    плановые работы.

    Особый счёт (latency_seat) остаётся за трафиком, когда его увёл отказ,
    признаки деградации, сравнение рядом или возврат (BY_GIVEBACK): путь,
    принявший трафик, до конца тех же LATENCY_KEEP_SECONDS судят так же.
    Переход по правилу задержки начинает счёт заново. Путь, с которого трафик
    ушёл, когда счёт начался (счёта ещё не было), запоминается в latency_from:
    ему возврат отдаёт трафик прежде всего, а с него самого возврата нет - о
    нём судят, как без правила (latency_step). Переход по задержке внутри
    счёта latency_from не меняет; стирается он вместе со счётом. Счёт
    кончается, когда выбор переводит трафик по другой причине (скорость,
    неустойчивый действующий путь, наименьшие потери), и при любом переходе по
    команде, учению или плановым работам - и тогда, когда путь не отвечал. Без
    холодного резерва счёт кончается и на возврате: там сравнение рядом идёт
    постоянно и через час переводит трафик обратно на путь с малой задержкой,
    так что возврат повторялся бы каждые два часа до конца счёта.

    Паузу (latency_hold) получает путь, который сам взял трафик по задержке
    (latency_taker) и отдал его до конца счёта по решению переключателя, - один
    раз за переход по задержке, - и путь, с которого трафик увёл возврат: он
    на особом счету терял проверки. Путь, у которого трафик забрал другой путь по
    тому же правилу задержки, паузу не получает; не получает её и путь, который
    трафик только принял и отдал иначе, чем возвратом. Без замеров скорости
    выбора пути нет, и счёт не ведётся.
    """
    held = latency_seat(state, now)
    counted = speed_enabled(cfg) and cfg.choice_latency and held is not None
    taken = chosen and by == BY_LATENCY and not outside
    given = chosen and by == BY_GIVEBACK and not outside
    if counted and lost and not taken and (given or state.get("latency_taker") == previous):
        records = {
            name: state["latency_hold"][name]
            for name in cfg.names
            if latency_hold(state, name, now)[1]
        }
        records[previous] = [latency_hold(state, previous, now)[1] + 1, now]
        state["latency_hold"] = records
        left, count = latency_hold(state, previous, now)
        log(
            f"{cfg.label(previous)}: не удержал трафик, взятый по задержке {format_age(held)} назад: "
            f"по задержке трафик на него не переходит {format_age(left)} (таких уходов подряд: {count})"
        )
    if taken:
        if held is None:
            state["latency_from"] = previous
        state["latency_seat"], state["latency_taker"] = now, target
    elif counted and lost and not outside and (not chosen or (given and cfg.cold_standby)):
        state["latency_taker"] = ""
    else:
        state["latency_seat"], state["latency_taker"], state["latency_from"] = 0, "", ""


def latency_hold_text(cfg: Config, state: dict, now: int) -> str:
    """Строка exit-path status о паузе правила задержки; пусто, если паузы нет."""
    if not (speed_enabled(cfg) and cfg.choice_latency):
        return ""
    parts = []
    for name in cfg.names:
        left, count = latency_hold(state, name, now)
        if left and name != state["active"]:
            parts.append(
                f"{cfg.label(name)} - ещё {format_age(left)}: не удержал трафик, взятый по задержке "
                f"(таких уходов подряд: {count})"
            )
    return "пауза правила задержки: " + "; ".join(parts) if parts else ""


def seat_loss(cfg: Config, state: dict, now: int) -> float | None:
    """Потери действующего пути на особом счету (latency_seat): доля проверок с
    потерей за последний час, в процентах.

    None - особого счёта нет, с перехода по задержке прошло меньше часа,
    проверок пути за час мало (loss_share: каждая минута часа должна быть с
    проверками, так что и путь, принявший трафик позже, судится по своему
    полному часу) или путь чист: доля не выше loss_clean_percent - порога, с
    которым чистым считается и кандидат сравнения рядом. По неполному часу не
    судят: через четыре минуты после перехода 1,4% - это одно подключение со
    второй попытки. Не судят и по часу, в который шёл deploy: он перезапускает
    туннели и серверы, и на это время переключатель путь не меняет. Время deploy,
    записанное не числом, - как если бы его не было.
    """
    window = QUALITY_MINUTES * 60
    held = latency_seat(state, now)
    try:
        deployed = int(state.get("held_at") or 0)
    except (TypeError, ValueError, OverflowError):
        deployed = 0
    if held is None or held < window or 0 <= now - deployed < window:
        return None
    share = loss_share(state["paths"][state["active"]], now, QUALITY_MINUTES)
    if share is None or share <= cfg.loss_clean_percent:
        return None
    return share


def latency_verdict(
    cfg: Config, state: dict, initial: dict, name: str, estimate: dict[str, int], now: int
) -> str | None:
    """Правило задержки в выборе: может ли путь name забрать трафик у действующего.

    None - правило пути не касается: за время выбора он не отвечал заметно
    быстрее действующего (latency_better). Пустая строка - трафик переходит.
    Иначе - что пути мешает, по порядку: пауза правила (latency_hold); за время
    выбора или за последний час он терял проверки (LATENCY_LOSSY, см.
    initial_spotless); его скорость по замерам выбора ниже (LATENCY_SLOWER);
    последний общий круг он проиграл по правилу скорости (LATENCY_LAST_LOST);
    общих кругов замеров мало (LATENCY_FEW_ROUNDS).
    """
    active = state["active"]
    mine_ms, its_ms = initial_latency(initial, active), initial_latency(initial, name)
    if mine_ms is None or its_ms is None or not latency_better(cfg, mine_ms, its_ms):
        return None
    left = latency_hold(state, name, now)[0]
    if left:
        return f"не удержал трафик: пауза ещё {format_age(left)}"
    if not initial_spotless(cfg, state, initial, name, now):
        return LATENCY_LOSSY
    if estimate[name] < estimate[active]:
        return LATENCY_SLOWER
    pairs = initial_pairs(initial, active, name)
    if pairs and speed_better(cfg, pairs[-1][1], pairs[-1][0]):
        return LATENCY_LAST_LOST
    return "" if len(pairs) >= LATENCY_ROUNDS_NEEDED else LATENCY_FEW_ROUNDS


def latency_step(
    cfg: Config, state: dict, initial: dict, rivals: list[str], estimate: dict[str, int],
    spent: bool, now: int,
) -> tuple[str, object]:
    """Чем кончается выбор, в котором по скорости действующий путь никто не обогнал:
    правило задержки (см. раздел «Скорость пути»).

    rivals - устойчивые и измеренные пути, кроме действующего. ("switch", (путь,
    причина, BY_LATENCY)) - трафик переходит на путь, который отвечает заметно
    быстрее и не медленнее; из нескольких таких - с наименьшей задержкой, затем с
    большей скоростью. ("confirm", [пути]) - такому пути не хватает общего круга
    замеров: решающий круг ему и действующему пути. Путь, который по уже
    сделанным замерам медленнее, круга не получает: решающий круг - до 200 МБ на
    путь, а следующий выбор - через час. ("stay", пояснение) - трафик остаётся;
    пояснение называет пути, которые отвечают заметно быстрее, и что им помешало.

    Сначала - возврат: трафик на особом счету (latency_seat), а действующий путь
    за последний час терял проверки (seat_loss). ("switch", (путь, причина,
    BY_GIVEBACK)) уводит трафик на путь без потерь (initial_spotless), которого
    действующий не обгоняет по правилу скорости. Такой путь подходит, если с
    него правило задержки трафик взяло (latency_from), - какими бы ни были
    задержки этого выбора: под нагрузкой задержка пути, взявшего трафик, растёт
    вместе с потерями. Любой другой путь подходит, только если действующий
    заметно быстрее него по задержкам этого выбора (latency_better): второй
    путь с малой задержкой может терять под трафиком так же. Путь, который за
    последний час не ответил на проверке, трафик не получает: обычно он
    открывался, когда не отвечал действующий, и не ответил тоже - сбой был
    общий. Своя пауза правила (latency_hold) возврату на путь не мешает. Из
    нескольких путей первым идёт путь из latency_from, затем путь без паузы,
    затем самый быстрый по скорости.

    Пока трафик несёт сам путь из latency_from, возврата нет: трафик стоит там,
    где был до правила задержки, отменять нечего, и о пути судят, как без
    правила. Иначе путь, который под трафиком тоже теряет проверки, отдавал бы
    трафик чистому пути, которого он заметно быстрее, и через час получал его
    обратно как latency_from - каждый час до конца счёта. Остальное прежнее:
    счёт идёт дальше, и путь, который отвечает заметно быстрее, может взять
    трафик по задержке.
    """
    if not cfg.choice_latency:
        return "stay", ""
    active = state["active"]
    title = initial_title(initial)
    loss = seat_loss(cfg, state, now)
    mine_ms = initial_latency(initial, active)

    def slower(name: str) -> bool:
        """Действующий путь отвечает заметно быстрее пути name."""
        its_ms = initial_latency(initial, name)
        return mine_ms is not None and its_ms is not None and latency_better(cfg, its_ms, mine_ms)

    # С какого пути правило задержки взяло трафик; запись, которая не называет
    # путь каскада, - как если бы её не было. Пока трафик несёт сам этот путь,
    # возврата нет.
    origin = state.get("latency_from")
    origin = origin if isinstance(origin, str) and origin in cfg.names else ""
    steady = [
        name
        for name in rivals
        if loss is not None
        and active != origin
        and initial_spotless(cfg, state, initial, name, now)
        and not quality_counts(state["paths"][name], now)[2]
        and (name == origin or slower(name))
        and not speed_better(cfg, estimate[name], estimate[active])
    ]
    if steady:
        best = max(
            steady,
            key=lambda name: (name == origin, not latency_hold(state, name, now)[0], estimate[name]),
        )
        # Доля - с двумя знаками: 11 подключений из 1080 - это 1,02%, больше порога.
        share = f"{loss:.2f}".replace(".", ",")
        return "switch", (
            best,
            f"{title}: {cfg.label(active)} несёт трафик, взятый по задержке, и за последний час потерял "
            f"{share}% проверок; {cfg.label(best)} за время выбора отвечал без потерь",
            BY_GIVEBACK,
        )
    verdicts = {
        name: latency_verdict(cfg, state, initial, name, estimate, now) for name in rivals
    }
    quicker = sorted(
        (name for name in rivals if verdicts[name] is not None),
        key=lambda name: (initial_latency(initial, name), -estimate[name]),
    )
    ready = [name for name in quicker if not verdicts[name]]
    if ready:
        best = ready[0]
        return "switch", (
            best,
            f"{title}: {cfg.label(best)} отвечает за {initial_latency(initial, best)} мс, "
            f"{cfg.label(active)} - за {initial_latency(initial, active)} мс, и загружает не меньше: "
            f"{format_mbit(estimate[best])} против {format_mbit(estimate[active])}",
            BY_LATENCY,
        )
    waiting = [name for name in quicker if verdicts[name] == LATENCY_FEW_ROUNDS]
    if waiting and not spent:
        return "confirm", [active, *waiting]
    return "stay", "; ".join(
        f"{cfg.label(name)} отвечает быстрее, но {verdicts[name]}" for name in quicker
    )


def initial_step(
    cfg: Config, state: dict, initial: dict, now: int, final: bool = False
) -> tuple[str, object]:
    """Что делать идущему выбору пути.

    ("measure", [пути]) - запросить круг замеров этих путей; ("confirm", [пути]) -
    решающий круг: от него зависит переход, и замеры идут дольше; ("wait", путь)
    - ждать: чистых проверок названного пути либо итогов замеров; ("switch",
    (путь, причина)) - перевести трафик, у перехода по правилу задержки третьим
    идёт BY_LATENCY, у возврата трафика на особом счету - BY_GIVEBACK; ("stay",
    пояснение) - трафик остаётся на прежнем пути;
    пояснение не пусто, когда другой путь отвечает заметно быстрее, но трафик
    не получил (latency_step). final - срок выбора вышел: решение по тому, что
    есть, без новых кругов.

    Порядок: первый круг - все пути. Дальше мерятся действующий путь и те, кто
    выиграл у него круг (или чей единственный замер похож на случайный провал),
    пока кто-то не выиграет по правилу speed_won либо не проиграет. Путь, у
    которого недавно были потери, а по скорости он получил бы трафик (или сам
    несёт его), ждут до INITIAL_WAIT_SECONDS: одна заминка не должна ни уводить
    трафик с быстрого пути, ни оставлять его на медленном. Когда по скорости
    никто не выиграл и подтверждать нечего, решает правило задержки
    (latency_step): выигравший по скорости всегда впереди.
    """
    active = state["active"]
    title = initial_title(initial)
    rounds = int(initial.get("round") or 0)
    if not rounds and not final:
        # Путь, не выдержавший испытательный срок, трафик не получит: мерить
        # его незачем.
        names = [
            name
            for name in (active, *cfg.others(active))
            if not state["paths"][name].get("cold")
            and path_is_healthy(state, name)
            and probation_served(cfg, state, name, now)
            and not warp_missed(cfg, state, name, now)
        ]
        return ("measure", names) if active in names else ("wait", active)
    late = final or now - int(initial.get("since") or now) >= INITIAL_WAIT_SECONDS
    spent = final or rounds >= INITIAL_MAX_ROUNDS
    answering = initial_answering(cfg, state, initial)
    stable = initial_stable(cfg, state, initial, now)
    estimate: dict[str, int] = {}
    for name in answering:
        value = initial_estimate(initial, name)
        if value is not None:
            estimate[name] = value
    if not late:
        # Действующий путь не ответил на последней проверке: это ещё не отказ (его
        # правила свои, и они быстрее), а выбор без него был бы уходом по заминке.
        if active not in answering and not initial_failed(initial, active):
            return "wait", active
        for name in answering:
            # Путь, не выдержавший испытательный срок, чистым за минуты не
            # станет: его не ждут.
            if (
                name in stable
                or initial_failed(initial, name)
                or not probation_served(cfg, state, name, now)
                or warp_missed(cfg, state, name, now)
            ):
                continue
            # Действующий путь; путь, который ещё не измерен; путь, который по
            # скорости получил бы трафик: его чистых проверок стоит подождать.
            if (
                name == active
                or active not in stable
                or active not in estimate
                or name not in estimate
                or speed_better(cfg, estimate[active], estimate[name])
            ):
                return "wait", name
    if not stable:
        choice, reason = least_lossy_choice(cfg, state, initial, now)
        return ("switch", (choice, reason)) if choice else ("stay", "")
    best_rank = min(transport_rank(cfg, state, name) for name in stable)
    stable = [name for name in stable if transport_rank(cfg, state, name) == best_rank]
    unmeasured = [name for name in stable if name not in estimate]
    if unmeasured and not spent:
        # Путь открылся позже остальных или служба не ответила: его замер -
        # отдельным кругом, рядом с действующим путём.
        return "measure", [
            name
            for name in (active, *cfg.others(active))
            if name in unmeasured or (name == active and active in stable)
        ]
    counts = initial.get("samples") if isinstance(initial.get("samples"), dict) else {}

    def latency(name: str) -> int:
        item = counts[name]
        return round(item[3] / item[2]) if item[2] else 10**6

    contenders = [name for name in stable if name in estimate]
    if not contenders:
        # Скорость измерить не удалось ни за один круг (служба не отвечает или
        # адрес проверки отказывает). Без замеров устойчивый действующий путь
        # остаётся: менять его не на что. С неустойчивого трафик уходит на
        # устойчивый путь с наибольшей последней известной скоростью.
        if active in stable:
            return "stay", ""
        best = fastest_first(cfg, state, stable)
        return "switch", (
            best,
            f"{title}: {cfg.label(best)} устойчив и отвечает за {latency(best)} мс, "
            f"{cfg.label(active)} неустойчив; скорость измерить не удалось",
        )
    if active in contenders:
        scores = {
            name: speed_score(cfg, initial_pairs(initial, active, name))
            for name in contenders
            if name != active
        }
        winners = [
            name
            for name, (wins, losses, last) in scores.items()
            if wins >= SPEED_WINS_NEEDED and losses <= SPEED_LOSSES_ALLOWED and last
        ]
        if winners:
            best = max(winners, key=lambda name: (estimate[name], -latency(name)))
            return "switch", (
                best,
                f"{title}: {cfg.label(best)} загружает {format_mbit(estimate[best])}, "
                f"{cfg.label(active)} - {format_mbit(estimate[active])}",
            )
        if spent:
            return latency_step(cfg, state, initial, list(scores), estimate, spent, now)
        left = INITIAL_MAX_ROUNDS - rounds
        again = [
            name
            for name, (wins, losses, _last) in scores.items()
            if losses <= SPEED_LOSSES_ALLOWED
            and SPEED_WINS_NEEDED - wins <= left
            and (
                wins
                or not wins + losses
                or initial_suspect(cfg, state, initial, name, estimate[active], now)
            )
        ]
        if again:
            return "confirm", [active, *sorted(again, key=lambda name: -estimate[name])]
        return latency_step(cfg, state, initial, list(scores), estimate, spent, now)
    # Действующий путь устойчив, но измерить его не удалось: сравнить не с чем.
    if active in stable:
        return "stay", ""
    # Действующий путь неустойчив, или загрузка через него не прошла: трафик
    # уходит на самый быстрый из устойчивых. Когда их несколько, у каждого - два
    # замера: по одному замеру самый быстрый из них не выбирается.
    if len(contenders) > 1 and not spent:
        once = [name for name in contenders if len(initial_speeds(initial, name)) < 2]
        if once:
            return "confirm", once
    best = max(contenders, key=lambda name: (estimate[name], -latency(name)))
    return "switch", (
        best,
        f"{title}: {cfg.label(best)} загружает {format_mbit(estimate[best])}, "
        f"{cfg.label(active)} неустойчив",
    )


def initial_measures(cfg: Config, state: dict, initial: dict, now: int) -> str:
    """Замеры выбора пути одной строкой: «основной EXIT - 163,0 Мбит/с, 60 мс; ...»;
    пусто, если их нет. Задержка пути за время выбора стоит рядом с замерами,
    пока действует правило задержки: по ней видно, почему трафик перешёл или
    остался."""
    stable = initial_stable(cfg, state, initial, now)
    parts: list[str] = []
    for name in cfg.names:
        speeds = initial_speeds(initial, name)
        if not probation_served(cfg, state, name, now):
            parts.append(f"{cfg.label(name)} - испытательный срок не выдержан")
            continue
        if not speeds:
            continue
        text = speeds_text([speeds[number] for number in sorted(speeds)])
        delay = initial_latency(initial, name) if cfg.choice_latency else None
        if delay is not None:
            text += f", {delay} мс"
        parts.append(f"{cfg.label(name)} - {text}" + ("" if name in stable else ", неустойчив"))
    return "; ".join(parts)


def note_choice(cfg: Config, state: dict, initial: dict, outcome: str, now: int) -> None:
    """Записать итог выбора пути в журнал и для exit-path status.

    Трафик чаще остаётся на прежнем пути, чем переходит, и без этой строки не
    видно, что выбор был и по каким замерам он так решил.
    """
    measures = initial_measures(cfg, state, initial, now)
    if measures:
        log(f"{initial_title(initial)}: замеры: {measures}")
    state["last_choice"] = {
        "at": now,
        "text": f"{initial_title(initial)}: {outcome}" + (f"; замеры: {measures}" if measures else ""),
    }


def choice_text(cfg: Config, state: dict, now: int) -> str:
    """Строка exit-path status о последнем выборе пути; пусто, если его не было."""
    item = state.get("last_choice")
    if not isinstance(item, dict) or not item.get("text") or not speed_enabled(cfg):
        return ""
    age = format_age(max(0, now - int(item.get("at") or 0)))
    return f"последний выбор пути: {age} назад; {item['text']}"


def finish_initial(cfg: Config, state: dict, now: int) -> None:
    """Закончить выбор пути, когда решение есть, или по сроку."""
    initial = state.get("initial")
    if not isinstance(initial, dict) or initial.get("ready"):
        # Выбранный путь ждёт перевода трафика; не дождался - выбор закончен.
        if isinstance(initial, dict) and now - int(initial.get("since") or now) > INITIAL_MAX_SECONDS + 120:
            state["initial"] = None
            plan_choice(cfg, state, now)
        return
    elapsed = now - int(initial.get("since") or now)
    if elapsed < INITIAL_SETTLE_SECONDS:
        return
    final = elapsed >= INITIAL_MAX_SECONDS
    # Круг замеров ещё идёт: решение - по его итогам, но не позже срока.
    if isinstance(state.get("speed_request"), dict) and not final:
        return
    action, detail = initial_step(cfg, state, initial, now, final)
    if action in ("measure", "confirm", "wait"):
        return
    state["speed_due"] = now + int(cfg.speed["active_minutes"]) * 60
    if action == "switch" and isinstance(detail, tuple):
        note_choice(cfg, state, initial, f"выбран {cfg.label(str(detail[0]))}", now)
        initial["ready"] = [detail[0], detail[1]]
        # По какому правилу выбран путь: путь, взявший трафик по задержке, должен
        # его удержать, а после возврата особый счёт остаётся за трафиком
        # (note_latency_move).
        initial["by"] = detail[2] if len(detail) > 2 else ""
        return
    # Пояснение - путь, который отвечает заметно быстрее, но трафик не получил.
    why = f"; {detail}" if detail else ""
    note_choice(cfg, state, initial, f"трафик остался на {cfg.label(state['active'])}{why}", now)
    state["initial"] = None
    log(f"{initial_title(initial)}: трафик остаётся на {cfg.label(state['active'])}")
    if detail:
        log(f"{initial_title(initial)}: {detail}")
    plan_choice(cfg, state, now)


def initial_lines(cfg: Config, state: dict, now: int) -> list[str]:
    initial = state.get("initial")
    if not isinstance(initial, dict):
        return []
    text = (
        f"{initial_title(initial)}: идёт {format_age(now - int(initial.get('since') or now))}; "
        "все пути открыты, отвечают и мерятся по очереди"
    )
    rounds = int(initial.get("round") or 0)
    if not initial.get("ready") and rounds:
        action, detail = initial_step(cfg, state, initial, now)
        if action == "wait" and detail in cfg.names:
            text += (
                f"; {cfg.label(str(detail))} недавно терял проверки: выбор ждёт его чистых "
                f"проверок, не дольше {format_age(INITIAL_WAIT_SECONDS)} с начала"
            )
        else:
            pending = isinstance(state.get("speed_request"), dict)
            number = rounds + int(action in ("measure", "confirm") and not pending)
            if number > 1:
                text += f"; круг замеров {number}: подтверждение"
    return [text]


def decide_works(state: dict, cfg: Config, now: int) -> tuple[str, str]:
    """Выбрать путь, пока на сервере одного из путей идут плановые работы.

    Трафик уходит с этого пути заранее и до конца срока не возвращается. Уходит
    только на путь, который отвечает; обратно - только если остальные пути
    отказали, а этот отвечает.
    """
    active = state["active"]
    busy = cfg.works
    # Куда уходит трафик: сначала обычный путь, затем остальные по порядку. В
    # режиме самого быстрого пути обычного пути нет: сначала самый быстрый.
    free = [name for name in (cfg.preferred, *cfg.reserves) if name != busy]
    if cfg.fastest:
        free = fastest_order(cfg, state, free)
    if active == busy:
        # Сервер под работами перестал отвечать: трафик уходит, как при любом отказе.
        target = first_healthy(state, free)
        if int(state["paths"][busy]["fail"]) >= cfg.fail_threshold and target:
            return target, f"{PATH_SUBJECT[busy]} не отвечает"
        # Плановый увод. По отметке, которая только что появилась, - сразу, как
        # только другой путь отвечает. Если же трафик вернулся сюда вынужденно
        # (другой путь отказывал), обратно он уходит по обычному правилу
        # возврата: иначе при неустойчивом другом пути трафик метался бы.
        for name in free:
            there = state["paths"][name]
            if path_is_healthy(state, name) and (
                state.get("works_pending") or now - int(there["healthy_since"]) >= cfg.failback_seconds
            ):
                return name, f"{REASON_WORKS_PREFIX}{SERVER_WORDS[busy]}"
        return busy, ""
    # Плановая проверка прямого транспорта - не отказ пути (см. decide): иначе во
    # время работ ночная проверка увела бы трафик, возможно, на сервер под работами.
    if int(state["paths"][active]["fail"]) >= cfg.fail_threshold and not trial_silence(
        state["paths"][active], now
    ):
        # Сначала другой свободный путь, если он есть; на сервер под работами -
        # только когда больше некуда.
        target = first_healthy(state, [name for name in free if name != active])
        if not target and path_is_healthy(state, busy):
            target = busy
        if target:
            return target, f"{PATH_SUBJECT[active]} не отвечает"
    return active, ""


def decide(state: dict, mode: str, cfg: Config, now: int) -> tuple[str, str]:
    """Выбрать путь. Возвращает имя пути и причину; причина пуста, если путь прежний.

    Правила написаны для двух ролей: обычный путь (home) - предпочитаемый, по
    умолчанию основной, - и резерв (away). Резервов может быть два: тогда они
    перебираются по порядку. Причина называет сам путь по имени.
    """
    active = state["active"]
    if mode in cfg.names:
        return mode, ("закреплён командой exit-path use" if mode != active else "")
    if cfg.works:
        return decide_works(state, cfg, now)
    home = cfg.preferred
    usual = state["paths"][home]
    # Учебное переключение держит резерв, пока тот отвечает. Если он перестал
    # отвечать, действует обычное правило ниже и учение прекращается.
    drilled = drill_target(cfg, state)
    if (
        int(state.get("drill_until") or 0) > now
        and int(state["paths"][drilled]["fail"]) < cfg.fail_threshold
    ):
        return drilled, ("учебное переключение" if active != drilled else "")
    if cfg.fastest:
        return decide_fastest(state, cfg, now)
    home_rank = transport_rank(cfg, state, home)
    # Плановая проверка прямого транспорта у пути с трафиком прерывает его
    # намеренно и ненадолго (trial_until): причина отказа в это время не
    # определяется, исходный порт не меняется - и трафик с пути не уходит. Раньше
    # правило «не отвечает» об этой проверке не знало: когда UDP закрыт ко всем
    # EXIT, каждую ночь трафик уходил на резерв с сообщением об отказе и через
    # 15 минут возвращался, дважды обрывая соединения и меняя внешний адрес.
    # Если путь не ответил и после срока проверки, действует обычное правило; оно
    # же действует, когда путь на нынешнем транспорте уже отвечал и замолчал снова.
    if trial_silence(state["paths"][active], now):
        return active, ""
    if active == home:
        if int(usual["fail"]) >= cfg.fail_threshold:
            away = first_healthy(state, warp_last(cfg, state, cfg.reserves, now))
            if away:
                return away, f"{PATH_SUBJECT[home]} не отвечает"
        # На обычном пути давно не работает WARP, а на резерве работает.
        if cfg.warp_mode == "act":
            away, reason = warp_move(cfg, state, cfg.reserves, now)
            if away:
                return away, reason
        # Обычный путь держится на запасном транспорте, а сервер резерва
        # устойчиво отвечает по прямому: прямой быстрее.
        for away in cfg.reserves:
            if (
                home_rank > transport_rank(cfg, state, away)
                and not warp_missed(cfg, state, away, now)
                and path_is_healthy(state, away)
                and now - int(state["paths"][away]["healthy_since"]) >= cfg.failback_seconds
            ):
                return away, f"{PATH_SUBJECT[home]} работает через запасной транспорт"
        # Обычный путь отвечает, но устойчиво теряет пакеты, а резерв чист.
        for away in cfg.reserves:
            reason = loss_move_reason(cfg, state, home, away, now)
            if reason:
                return away, reason
        return home, ""
    # Трафик идёт через резерв.
    away = active
    spare = state["paths"][away]
    away_rank = transport_rank(cfg, state, away)
    if int(spare["fail"]) >= cfg.fail_threshold:
        if path_is_healthy(state, home):
            return home, f"{PATH_SUBJECT[away]} не отвечает"
        # Обычный путь тоже не отвечает: трафик уходит на другой резерв, если он
        # есть и отвечает.
        other = first_healthy(state, [name for name in cfg.reserves if name != away])
        if other:
            return other, f"{PATH_SUBJECT[away]} не отвечает"
    if cfg.warp_mode == "act":
        target, reason = warp_move(cfg, state, [home, *cfg.reserves], now)
        if target:
            return target, reason
    # Команда prefer только что назначила этот путь предпочитаемым: трафик
    # переходит на него сразу, как при учебном переключении, если путь отвечает
    # сейчас. Он не отказывал, и срок возврата ему не нужен. Путь на запасном
    # транспорте при прямом у другого трафик не получает и здесь: иначе правило
    # выше увело бы трафик обратно. По той же причине его не получает путь,
    # который сейчас теряет пакеты.
    if (
        cfg.prefer_now
        and not warp_missed(cfg, state, home, now)
        and path_is_healthy(state, home)
        and home_rank <= away_rank
        and not loss_move_reason(cfg, state, home, away, now)
    ):
        return home, prefer_reason(home)
    healthy_since = usual["healthy_since"]
    if (
        healthy_since is not None
        # Обычный путь отвечает, но без WARP: трафик ждёт там, где WARP работает.
        and not warp_missed(cfg, state, home, now)
        and now - int(healthy_since) >= cfg.failback_seconds
        and home_rank <= away_rank
        # Обычный путь, с которого трафик ушёл из-за потерь, «устойчиво отвечал»
        # всё это время: без этой проверки трафик вернулся бы на него сразу.
        # После учения эта проверка не нужна: трафик уводили не потери. С ней путь
        # с потерями ниже порога ухода, но выше порога «чистого» не принимал
        # трафик обратно часами, хотя до учения нёс его.
        and (state.get("drill_return") or primary_may_return(cfg, state, now))
    ):
        return home, failback_reason(home)
    # Теперь пакеты теряет резерв, а обычный путь чист: ждать полного срока
    # возврата незачем. Если обычный путь не чист, а чист другой резерв, - на него.
    for target in (home, *(name for name in cfg.reserves if name != away)):
        reason = loss_move_reason(cfg, state, away, target, now)
        if reason:
            return target, reason
    return away, ""


def deploy_in_progress(cfg: Config, now: int) -> bool:
    """Идёт ли deploy: он намеренно перезапускает туннели, и переключать путь не нужно.

    Отметку ставит и снимает сам deploy; забытая отметка перестаёт действовать
    через три часа, как и для службы самовосстановления.
    """
    if cfg.hold_file is None:
        return False
    try:
        return now - int(cfg.hold_file.stat().st_mtime) < 3 * 3600
    except OSError:
        return False


def run_quiet(argv: list[str], timeout: int = 15) -> int:
    try:
        return subprocess.run(
            argv,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        ).returncode
    except (OSError, subprocess.SubprocessError):
        return 1


def log(message: str) -> None:
    logger = shutil.which("logger")
    if logger:
        run_quiet([logger, "-t", "kalimera-exit-path", message])


def current_route_interface(cfg: Config) -> str:
    try:
        output = subprocess.run(
            ["ip", "-4", "route", "show", "table", str(cfg.table)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    for line in output.splitlines():
        words = line.split()
        if words[:1] == ["default"] and "dev" in words:
            return words[words.index("dev") + 1]
    return ""


def set_route(cfg: Config, name: str) -> bool:
    return (
        run_quiet(
            ["ip", "-4", "route", "replace", "default", "dev", cfg.interface(name),
             "table", str(cfg.table)]
        )
        == 0
    )


def flush_connections(cfg: Config, previous: str) -> None:
    """Забыть соединения, вышедшие через прежний туннель.

    ENTRY подменяет адрес клиента адресом своего конца туннеля. Запись conntrack
    продолжала бы подставлять адрес прежнего туннеля, и другой EXIT такие пакеты
    отбросил бы: соединение висело бы до тайм-аута. Без записи следующий пакет
    выходит уже с новым адресом, сайт отвечает сбросом, и приложение сразу
    открывает соединение заново.
    """
    address = str(cfg.paths[previous].get("tunnel_address", "")).split("/")[0]
    if not address:
        return
    conntrack = shutil.which("conntrack")
    if conntrack:
        run_quiet([conntrack, "-D", "--reply-dst", address])
        run_quiet([conntrack, "-D", "--orig-src", address])
    # Соединения самого ENTRY (backend FRONT для клиентов VLESS) привязаны к адресу
    # прежнего туннеля и без этого ждали бы собственного тайм-аута. Закрытый сокет
    # служба видит сразу, а клиент открывает соединение заново уже по новому пути.
    sockets = shutil.which("ss")
    if sockets:
        run_quiet([sockets, "-K", "-4", "src", address])


def sync_dns(cfg: Config, name: str) -> None:
    """Держать пересылку зарубежных запросов DNS на резолверах EXIT.

    Обычно Unbound пересылает их резолверам всех EXIT и сам обходит тот, что не
    отвечает: тогда здесь остаётся только вернуть все адреса, если пересылка
    сузилась до одного (состояние прежней версии, ручная команда). При
    dns_both_exits: false резолвер один - сервера, через который идёт трафик, - и
    при смене пути пересылка переводится на него.

    Трогаются только зоны, которые уже смотрят в резолвер одного из EXIT: корневая
    и исключения se-domain внутри российских зон. Пока Unbound работает через серверы
    DoT - режим выключен либо идёт первое включение и резолвер на EXIT ещё не
    установлен, - пересылка не трогается: иначе зарубежные имена перестали бы
    разрешаться до конца deploy.
    """
    if not cfg.dns_via_exit:
        return
    control = shutil.which("unbound-control")
    peer = str(cfg.paths[name].get("peer_tunnel_address", ""))
    if not control or not peer:
        return
    resolvers = {
        other: str(cfg.paths[other].get("peer_tunnel_address", ""))
        for other in cfg.others(name)
        if cfg.paths[other].get("peer_tunnel_address")
    }
    # Зона «смотрит в резолвер EXIT», если в ней адрес любого из них.
    peers = {peer, *resolvers.values()}
    wanted = [peer]
    if cfg.dns_both_exits:
        wanted += [
            address
            for other, address in resolvers.items()
            if cfg.dns_names is None or other in cfg.dns_names
        ]
    targets = [f"{address}@53" for address in wanted]
    try:
        listing = subprocess.run(
            [control, "list_forwards"], capture_output=True, text=True, timeout=10, check=False
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return
    changed = False
    for line in listing.splitlines():
        # Строка вида "зона. IN forward адрес[@порт][#имя] ...".
        words = line.split()
        if len(words) < 4 or words[1:3] != ["IN", "forward"]:
            continue
        addresses = {word.split("@")[0].split("#")[0] for word in words[3:]}
        if not addresses & peers or addresses == set(wanted):
            continue
        if words[0] == ".":
            run_quiet([control, "forward", *targets])
        else:
            run_quiet([control, "forward_remove", words[0]])
            run_quiet([control, "forward_add", words[0], *targets])
        changed = True
    if changed:
        run_quiet([control, "flush_infra", "all"])


def flush_dns_infra(cfg: Config) -> None:
    """Сбросить в Unbound сведения о недоступности резолвера EXIT.

    Пока путь не отвечает, запросы к его резолверу остаются без ответа, и Unbound
    с каждым разом ждёт дольше. Примерно через три минуты он считает резолвер
    неработающим и перестаёт к нему обращаться. Измерено на Unbound 1.19.2: после
    возвращения связи зарубежные имена ещё не разрешались. Сам Unbound теперь
    проверяет такой резолвер заново за 20-30 секунд (настройки роли entry_dns);
    сброс здесь возвращает ответы сразу, как только путь снова отвечает.
    """
    if not cfg.dns_via_exit:
        return
    control = shutil.which("unbound-control")
    if control:
        run_quiet([control, "flush_infra", "all"])


def notify_within(cfg: Config, message: str, limit: int, floor: int = 0) -> bool:
    """Отправить сообщение не дольше limit секунд и не позже срока проверки.

    True - сообщение ушло (или отправлять некуда). У проверки службы на всё
    минута: сообщения одной проверки делят NOTIFY_BUDGET_SECONDS, и то, на
    которое времени не осталось, не отправляется - оно уже записано в журнал.
    floor - наименьший срок, который сообщение получает и после исчерпанного
    бюджета: сообщение о переводе трафика важнее аккуратного окончания службы.
    У команды оператора срока проверки нет (cfg.notify_deadline is None).
    """
    if not cfg.notify_command:
        return True
    deadline = getattr(cfg, "notify_deadline", None)
    if isinstance(deadline, (int, float)):
        limit = max(floor, min(limit, int(deadline - time.monotonic())))
        if limit < NOTIFY_MIN_SECONDS:
            log("сообщение не отправлено: на отправку в этой проверке не осталось времени")
            return False
    return run_quiet(cfg.notify_command + [message], timeout=limit) == 0


def notify(cfg: Config, message: str) -> None:
    """Сообщение о переводе трафика или смене транспорта.

    Первое сообщение проверки получает не меньше NOTIFY_FLOOR_SECONDS и сверх
    бюджета: это сообщение о переводе трафика, оно отправляется раньше остальных.
    Следующие укладываются в бюджет, иначе несколько сообщений подряд снова
    заняли бы весь срок службы.
    """
    floor = 0 if getattr(cfg, "notify_floor_used", False) is True else NOTIFY_FLOOR_SECONDS
    cfg.notify_floor_used = True
    notify_within(cfg, message, 45, floor=floor)


def apply_path(
    cfg: Config, state: dict, target: str, reason: str, now: int, outside: bool = False
) -> bool:
    """Перевести трафик на путь target. outside - переход не по решению
    переключателя: путь закреплён командой, идёт учение или трафик уходит с
    сервера, где идут плановые работы (см. note_latency_move)."""
    previous = state["active"]
    # До перевода: кандидат и счётчик неудач говорят, вынужденный ли уход.
    forced = forced_departure(cfg, state, target, now) if cfg.fastest else ""
    # И чем решён переход: выбором пути (и по какому правилу) или сравнением рядом.
    initial, candidate = state.get("initial"), state.get("candidate")
    ready = initial.get("ready") if isinstance(initial, dict) else None
    chosen = isinstance(ready, list) and len(ready) == 2 and ready[0] == target
    compared = (
        isinstance(candidate, dict) and candidate.get("name") == target and bool(candidate.get("ready"))
    )
    if not set_route(cfg, target):
        log(f"маршрут таблицы {cfg.table} не удалось перевести на {cfg.interface(target)}")
        return False
    state["active"] = target
    state["since"] = now
    state["reason"] = reason
    # Уход из-за WARP и возврат - в журнал: туда же, где лежат советы.
    if state.get("warp_left") == target:
        log_warp(cfg, ended=now)
        state["warp_left"] = ""
    elif cfg.warp_mode == "act" and reason.startswith(REASON_WARP_PREFIX):
        log_warp(cfg, {"at": now, "from": previous, "to": target, "mode": "act", "ended": 0})
        state["warp_left"] = previous
    else:
        state["warp_left"] = ""
    if target == cfg.preferred:
        state["drill_until"] = 0
        state["drill_return"] = False
        state["drill_from"] = ""
    # Самый быстрый путь: сравнение закончено переходом. Путь, с которого трафик
    # ушёл, ради одной скорости какое-то время не выбирается.
    state["candidate"] = None
    if cfg.fastest:
        # Вынужденный уход - не переход по правилу задержки и не возврат, даже
        # когда трафик уходит на путь, который назвал законченный выбор.
        decided = chosen and not forced
        note_latency_move(
            cfg, state, previous, target, bool(forced) or (not outside and (chosen or compared)),
            decided, str(initial.get("by") or "") if decided else "", outside, now,
        )
        left = state.get("left") if isinstance(state.get("left"), dict) else {}
        left[previous] = now
        state["left"] = left
        waits = state.get("candidate_retry")
        if isinstance(waits, dict):
            waits.pop(target, None)
        # Начальный выбор закончен переходом; низкие замеры прежнего пути к новому
        # не относятся, а сам он только что измерен.
        state["initial"] = None
        state["speed_low"] = 0
        if speed_enabled(cfg):
            state["speed_due"] = now + int(cfg.speed["active_minutes"]) * 60
        # Вынужденный уход назначает повторный выбор пути; после любого другого
        # перехода следующий плановый выбор - через speed_choice_minutes.
        if forced and speed_enabled(cfg):
            arm_rechoice(cfg, state, previous, forced, now)
        else:
            plan_choice(cfg, state, now)
    write_last(cfg, target)
    state["last_switch"] = {"at": now, "from": previous, "to": target, "reason": reason}
    write_state(cfg, state)
    flush_connections(cfg, previous)
    sync_dns(cfg, target)
    message = (
        f"Зарубежный трафик переведён: {cfg.label(previous)} → {cfg.label(target)}. "
        f"Причина: {reason}."
    )
    log(message)
    notify(cfg, message)
    return True


def tick(cfg: Config, now: int | None = None) -> dict:
    now = int(time.time()) if now is None else now
    # Сообщения этой проверки отправляются после записи состояния. Срок на них есть
    # только у проверки по таймеру: службу через минуту прерывает systemd. Команду
    # оператора (use, prefer, drill, retest) никто не прерывает.
    cfg.pending_notices = []
    cfg.notify_floor_used = False
    cfg.notify_deadline = (
        time.monotonic() + NOTIFY_BUDGET_SECONDS if getattr(cfg, "scheduled", False) is True else None
    )
    # Предпочитаемый путь читается до состояния: с него оно начинается.
    apply_selection(cfg)
    cfg.warp_mode = read_warp_mode(cfg)
    cfg.warp_notice = ""
    state = read_state(cfg)
    mode = read_mode(cfg)
    was_failing = int(state["paths"][state["active"]]["fail"]) > 0
    held = deploy_in_progress(cfg, now)
    # Самый быстрый путь: сразу после deploy туннели, правила и службы только что
    # перезапущены, и проверки путей ещё теряются. Выбор и сравнение путей ждут
    # DEPLOY_SETTLE_SECONDS: иначе заминка после deploy выглядит неустойчивостью.
    if held:
        state["held_at"] = now
        # После deploy пути мерятся заново, не дожидаясь срока: серверы и туннели
        # перезапущены, настройки могли измениться. Повторный выбор после
        # вынужденного ухода своего срока ждёт: путь должен показать себя.
        plan = state.get("rechoice")
        if isinstance(plan, dict) and not plan.get("from"):
            plan["due"] = min(int(plan.get("due") or 0), now)
    settling = held or 0 <= now - int(state.get("held_at") or 0) < DEPLOY_SETTLE_SECONDS
    state["tick_at"] = now
    # Плановые работы: отметка читается при каждой проверке, истёкшая или
    # неверная - убирается. Работы кончились (срок вышел либо команда works off):
    # трафик уводили не потери, и возвращается он как после учения.
    works, works_until = read_works(cfg, now)
    if not works:
        cfg.works_file.unlink(missing_ok=True)
    works_ended = bool(state.get("works")) and not works
    if works_ended:
        log(f"плановые работы закончены: {cfg.label(str(state['works']))}")
        # Возврат без проверки потерь - только трафику, который увели сами работы.
        # На резерве он мог оказаться и раньше, из-за отказа или потерь обычного
        # пути: тогда действуют обычные правила возврата.
        moved = bool(state.get("works_moved"))
        if not cfg.fastest:
            state["drill_return"] = moved and state["active"] != cfg.preferred
        elif moved and state["active"] != state["works"]:
            # Самый быстрый путь: обычного пути, на который трафик вернулся бы, нет.
            if speed_enabled(cfg):
                # Пути измеряются заново, как при включении режима: сервер после
                # работ мог стать и быстрее, и медленнее.
                state["initial"] = new_initial(now, INITIAL_AFTER_WORKS)
                log("выбор пути после плановых работ: все пути открываются и измеряются")
            else:
                # Без замеров скорости трафик возвращается на путь, который нёс его
                # до работ, как после учения.
                state["drill_from"] = str(state["works"])
                state["drill_return"] = True
                cfg.preferred = home_path(cfg, state)
        state["works_moved"] = False
    # Отметка появилась или названа для другого сервера (в том числе после
    # перезагрузки ENTRY, когда состояние начинается заново): трафик ждёт увода.
    if works != str(state.get("works") or ""):
        state["works_pending"] = bool(works)
        state["works_moved"] = False
    # Увод состоялся (или уводить нечего): дальше действует обычное правило возврата.
    if not works or state["active"] != works:
        state["works_pending"] = False
    cfg.works = works
    state["works"], state["works_until"] = works, works_until
    apply_quarantine(cfg, state, now)
    # Холодный резерв: путь, который не несёт трафик, проверяется не каждый раз.
    # Отметка "закрыт" в состоянии при выключенном режиме - он только что
    # выключен, и туннель нужно открыть.
    # Самый быстрый путь: кандидат на сравнение выбирается до проверки - его
    # туннель открывается в эту же проверку.
    # Начальный и повторный выбор - раньше кандидата: пока он идёт, сравнений нет.
    if cfg.fastest:
        manage_initial(cfg, state, mode, now, settling)
        manage_rechoice(cfg, state, mode, now, settling)
        plan_candidate(cfg, state, mode, now, settling)
    else:
        state.update(
            {
                "candidate": None, "initial": None, "fastest_on": False, "rechoice": None,
                "last_choice": None, "probation": {}, "latency_seat": 0, "latency_taker": "",
                "latency_from": "", "latency_hold": {},
            }
        )
    wake_for_warp(cfg, state, mode, now, settling)
    if cfg.cold_standby or cfg.quarantine or any(state["paths"][name].get("cold") for name in cfg.names):
        probed = probe_by_temperature(cfg, state, mode, now, held)
    else:
        probed = set(cfg.names)
        probe_and_record(cfg, state, list(cfg.names), now)
    finish_quarantine(cfg, state, now, probed)
    watch_warp(cfg, state, now, probed, settling)
    manage_transports(cfg, state, now)
    answered: list[str] = []
    if cfg.cold_standby:
        answered = finish_checks(cfg, state, now, probed)
        beat_paths(cfg, state, now)
    if cfg.fastest:
        # Замеры скорости, сделанные службой с прошлой проверки, - до решений.
        merge_speed(cfg, state, now)
        measure_candidate(cfg, state, now)
        track_initial(cfg, state, now)
        review_candidate(cfg, state, now)
        finish_initial(cfg, state, now)
        begin_comparisons(cfg, state, mode, now, settling, answered)
        plan_speed(cfg, state, mode, now, settling)
    # Обратная проверка - до причины отказа: в запись о закончившемся отказе
    # попадают и запросы EXIT, пришедшие с прошлой проверки.
    manage_reverse(cfg, state, now)
    # Сначала причина и журнал отказов: смена порта записывается в уже открытый отказ.
    farewells = diagnose_paths(cfg, state, now, held)
    manage_source_ports(cfg, state, now, held)
    drill_ended = 0 < int(state.get("drill_until") or 0) <= now
    if drill_ended:
        state["drill_until"] = 0
        state["drill_return"] = state["active"] != cfg.preferred
    # Учение на путь, где начались плановые работы, прекращается.
    if works and int(state.get("drill_until") or 0):
        state["drill_until"] = 0
    # Самый быстрый путь: путь, на который трафик должен вернуться после учения
    # или работ, отказал. Возврата не будет, а пока он ожидается, пути не
    # сравниваются: дальше действуют обычные правила режима.
    if (
        cfg.fastest
        and state.get("drill_return")
        and not int(state.get("drill_until") or 0)
        and int(state["paths"][cfg.preferred]["fail"]) >= cfg.fail_threshold
    ):
        log(f"{cfg.label(cfg.preferred)} не отвечает: трафик на него не возвращается")
        state["drill_return"] = False
        cfg.preferred = home_path(cfg, state)
    if state["active"] == cfg.preferred:
        state["drill_return"] = False
    if not int(state.get("drill_until") or 0) and not state.get("drill_return"):
        state["drill_from"] = ""
    if not state.get("since"):
        state["since"] = now
    if cfg.cold_standby:
        cfg.dns_names = reserve_resolvers(cfg, state)
        cfg.dns_both_exits = bool(cfg.dns_names)
    target, reason = decide(state, mode, cfg, now)
    # Во время учения обычный путь не отказывал: возврат с него называется своим
    # именем, а не восстановлением пути.
    if drill_ended and reason == failback_reason(cfg.preferred):
        reason = REASON_DRILL_END
    elif works_ended and reason == failback_reason(cfg.preferred):
        reason = REASON_WORKS_END
    # Возврат, который ждал WARP: обычный путь всё это время отвечал.
    elif state.get("warp_left") == target and reason == failback_reason(target):
        if warp_fresh(state["paths"][target], now) == "on":
            reason = f"{REASON_WARP_PREFIX}на пути {cfg.label(target)} он снова работает"
        else:
            reason = f"{REASON_WARP_PREFIX}на действующем пути он больше не подтверждается, это возврат на обычный"
    # Трафик не переводится на путь, туннель которого в эту проверку не
    # проверялся: сначала проверка туннеля, решение - по её итогу.
    if target != state["active"] and target not in probed:
        state["paths"][target]["check_now"] = True
        target = state["active"]
    if (
        target != state["active"]
        and mode == "auto"
        and not int(state.get("drill_until") or 0)
        and deploy_in_progress(cfg, now)
    ):
        target = state["active"]
    if target != state["active"]:
        # Запоминается, что трафик увели сами работы: после них он возвращается
        # как после учения (см. works_ended выше).
        by_works = bool(cfg.works) and reason.startswith(REASON_WORKS_PREFIX)
        if by_works:
            state["works_moved"] = True
        # Путь закреплён командой, идёт учение или трафик уходит с сервера под
        # плановыми работами: особый счёт правила задержки на этом кончается.
        outside = (
            mode != "auto" or bool(int(state.get("drill_until") or 0)) or state["active"] == cfg.works
        )
        if not apply_path(cfg, state, target, reason, now, outside=outside):
            if by_works:
                state["works_moved"] = False
            write_state(cfg, state)
        send_notices(cfg, state, now, farewells)
        return state
    advise_warp(cfg, state, mode, now, settling)
    write_state(cfg, state)
    # Маршрут мог заменить перезапуск маршрутизации или ручная команда: возвращаем
    # его к выбранному пути и держим резолвер Unbound согласованным с ним.
    if current_route_interface(cfg) != cfg.interface(state["active"]):
        set_route(cfg, state["active"])
    sync_dns(cfg, state["active"])
    # Путь, который несёт трафик, не отвечал и ответил снова: его резолвер опять
    # доступен, а Unbound мог успеть счесть его неработающим.
    if was_failing and int(state["paths"][state["active"]]["fail"]) == 0:
        flush_dns_infra(cfg)
    if cfg.warp_notice:
        notify(cfg, cfg.warp_notice)
    send_notices(cfg, state, now, farewells)
    return state


def format_age(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} с"
    if seconds < 5400:
        return f"{seconds // 60} мин"
    return f"{seconds // 3600} ч"


def format_share(part: int, total: int) -> str:
    return f"{part * 100 / total:.1f}".replace(".", ",")


def quality_text(cfg: Config, entry: dict, now: int) -> str:
    """Задержка пути и доля проверок с потерей за последний час."""
    parts: list[str] = []
    if entry.get("rtt_ms") is not None:
        parts.append(f"задержка {int(entry['rtt_ms'])} мс")
    total, lost, down = quality_counts(entry, now)
    if total < QUALITY_MIN_PROBES:
        parts.append("данных о потерях пока мало")
    elif lost == 0:
        parts.append(f"за час все проверки ({total}) прошли с первой попытки")
    else:
        verdict = ": путь теряет пакеты" if path_is_lossy(cfg, entry, now) else ""
        parts.append(
            f"за час {lost} из {total} проверок прошли со второй попытки или без ответа "
            f"({format_share(lost, total)}%){verdict}"
        )
    if down:
        parts.append(f"за час путь не отвечал совсем, проверок без ответа: {down}")
    return "; ".join(parts)


def transport_text(cfg: Config, state: dict, name: str, now: int) -> str:
    """Каким транспортом идёт туннель пути; пусто, если транспорт у пути один."""
    names = cfg.transport_names(name)
    entry = state["paths"][name]
    current = entry.get("transport")
    if current not in names:
        return ""
    label = cfg.transport_label(name, current)
    drill_until = int(entry.get("transport_drill_until") or 0)
    if drill_until > now:
        return f"транспорт: {label} (учебный переход, ещё {format_age(drill_until - now)})"
    if drill_until and current != names[0]:
        # Срок учения вышел, а очередная проверка ещё не прошла: она и вернёт путь
        # на прямой транспорт. Найдено на рабочем каскаде: в эти секунды статус
        # обещал проверку прямого транспорта через полчаса.
        return (
            f"транспорт: {label} (учебный переход завершён, возврат на прямой при "
            "следующей проверке)"
        )
    # Путь молчит, а следующий транспорт не пробуется: без этой строки статус не
    # объяснял бы, чего ждёт переключатель.
    held = direct_hold_left(cfg, state, name, now)
    if held > 0:
        following = "запасной" if current == names[0] else "следующий"
        return (
            f"транспорт: {label}; адрес сервера тоже молчит, {following} транспорт ведёт "
            f"на тот же адрес и пробуется через {format_age(held)}"
        )
    if current == names[0]:
        return f"транспорт: {label}"
    text = f"транспорт: {label} (запасной), {format_age(now - int(entry['transport_since']))}"
    return f"{text}; {retest_note(cfg, state, name, now)}"


def retest_note(cfg: Config, state: dict, name: str, now: int) -> str:
    """Когда путь на запасном транспорте проверит прямой."""
    if state["active"] != name:
        entry = state["paths"][name]
        due = int(entry.get("retest_at") or 0)
        # Путь отдыхает в холодном резерве: прямой проверится вместе с туннелем.
        if entry.get("cold"):
            due = max(due, int(entry.get("check_due") or 0))
        wait = due - now
        when = "при следующей проверке" if wait <= 0 else f"через {format_age(wait)}"
        return f"прямой проверится {when}"
    # Ранняя проверка прерывает связь: статус называет её заранее. Во время
    # плановых работ её нет (early_retest), а отметку работ в настройки загружает
    # только сама проверка путей. Команда status читает отметку здесь: иначе
    # статус и cascade-check до конца работ обещали бы проверку, которой не будет.
    early = None if read_works(cfg, now)[0] else early_retest(cfg, state, name, now)
    if early is not None:
        when = "при следующей проверке" if early[0] <= 0 else f"через {format_age(early[0])}"
        return (
            f"прямой проверится {when}: на другом сервере ({cfg.label(early[1])}) он снова "
            "работает; связь на время проверки прервётся"
        )
    if cfg.transport_retest_hour is None:
        return "прямой проверяется по команде exit-path retest"
    return (
        f"прямой проверится в {cfg.transport_retest_hour:02d}:00 UTC "
        "или по команде exit-path retest"
    )


def status_lines(cfg: Config, state: dict, mode: str, now: int) -> list[str]:
    active = state["active"]
    lines = [f"Зарубежный трафик идёт через: {cfg.label(active)} ({cfg.interface(active)})"]
    if state.get("since"):
        lines.append(f"  с этого пути не уходили: {format_age(now - int(state['since']))}")
    if mode == "auto":
        lines.append("Режим: автоматический")
        if cfg.loss_switch_percent > 0 and not cfg.fastest:
            lines.append(
                f"  уход с теряющего пути: при {format_number(cfg.loss_switch_percent)}% "
                f"проверок с потерей за {cfg.loss_switch_minutes} мин, если другой путь чист"
            )
            # Обычный путь отвечает давно, но трафик на него не возвращается: без
            # этой строки статус не объяснял бы, чего ждёт переключатель.
            home = cfg.preferred
            if (
                active != home
                and not int(state.get("drill_until") or 0) > now
                and path_is_healthy(state, home)
                and now - int(state["paths"][home]["healthy_since"]) >= cfg.failback_seconds
                and not primary_may_return(cfg, state, now)
            ):
                lines.append(
                    f"  возврат на {SERVER_WORDS[home]}: когда за {cfg.loss_return_minutes} мин "
                    f"потерь на нём будет не больше {format_number(cfg.loss_clean_percent)}%"
                )
    else:
        lines.append(f"Режим: закреплён {cfg.label(mode)}; вернуть автоматику: exit-path auto")
    # Строка есть, только когда обычным назначен не основной путь.
    if cfg.fastest:
        lines.extend(fastest_lines(cfg, state, now))
    elif cfg.preferred != PRIMARY:
        lines.append(f"Предпочитаемый путь: {prefer_text(cfg)}")
    if cfg.warp:
        lines.append(f"Выбор пути по WARP: {WARP_MODE_TEXT[cfg.warp_mode]} (exit-path warp)")
    works, works_until = read_works(cfg, now)
    if works:
        lines.append(f"Плановые работы: {works_text(cfg, works, works_until, now)}")
    if cfg.cold_standby:
        beat, check = cfg.cold_heartbeat_range, cfg.cold_check_range
        lines.append(
            "Холодный резерв: туннель пути, который не несёт трафик, закрыт; сердцебиение "
            f"раз в {format_age(beat[0])}-{format_age(beat[1])}, проверка туннеля раз в "
            f"{format_age(check[0])}-{format_age(check[1])}, сроки случайные"
        )
    if int(state.get("drill_until") or 0) > now:
        lines.append(
            f"Учебное переключение: ещё {format_age(int(state['drill_until']) - now)}"
        )
    for name in cfg.names:
        entry = state["paths"][name]
        if entry.get("cold"):
            resting = "карантин адреса" if name in cfg.quarantine else "холодный резерв"
            lines.append(f"{cfg.label(name)} ({cfg.interface(name)}): {resting}, туннель закрыт")
            lines.extend(f"  {line}" for line in cold_lines(cfg, state, name, now))
            speed = speed_text(cfg, entry, now)
            if speed:
                lines.append(f"  {speed}")
            transport = transport_text(cfg, state, name, now)
            if transport:
                lines.append(f"  {transport}")
            warp = warp_text(cfg, entry, now)
            if warp:
                lines.append(f"  {warp}")
            lines.extend(f"  {line}" for line in diagnosis_lines(cfg, state, name, now))
            lines.extend(f"  {line}" for line in reverse_lines(cfg, state, name, now))
            continue
        if entry["reached"] is None:
            verdict = "ещё не проверялся"
        elif int(entry["fail"]) == 0:
            verdict = (
                f"отвечает ({entry['reached']} из {len(cfg.targets)}), "
                f"без сбоев {format_age(now - int(entry['healthy_since'] or now))}"
            )
        else:
            verdict = (
                f"НЕ ОТВЕЧАЕТ ({entry['reached']} из {len(cfg.targets)}), "
                f"неудачных проверок подряд: {entry['fail']}"
            )
        lines.append(f"{cfg.label(name)} ({cfg.interface(name)}): {verdict}")
        # Почему открыт туннель пути, который трафик не несёт.
        if cfg.cold_standby and name != active and entry.get("warm_reason"):
            lines.append(f"  туннель открыт: {entry['warm_reason']}")
        if entry["reached"] is not None:
            lines.append(f"  {quality_text(cfg, entry, now)}")
        latency = latency_text(cfg, entry, now)
        if latency:
            lines.append(f"  {latency}")
        speed = speed_text(cfg, entry, now)
        if speed:
            lines.append(f"  {speed}")
        transport = transport_text(cfg, state, name, now)
        if transport:
            lines.append(f"  {transport}")
        warp = warp_text(cfg, entry, now)
        if warp:
            lines.append(f"  {warp}")
        lines.extend(f"  {line}" for line in diagnosis_lines(cfg, state, name, now))
        lines.extend(f"  {line}" for line in reverse_lines(cfg, state, name, now))
    last = state.get("last_switch")
    if isinstance(last, dict) and last.get("at"):
        lines.append(
            f"Последнее переключение: {format_age(now - int(last['at']))} назад, "
            f"{cfg.label(last['from'])} → {cfg.label(last['to'])}, причина: {last['reason']}"
        )
    episodes = read_episodes(cfg)[-3:]
    if episodes:
        lines.append("Последние отказы путей:")
        lines.extend(f"  {episode_text(cfg, item, now)}" for item in reversed(episodes))
    lines.extend(f"Настройки: {problem}" for problem in cfg.problems)
    return lines


# Ширина столбца меток на экране: одна во всех разделах, значения стоят в ряд.
SCREEN_LABEL_WIDTH = 20
# Короткие метки строк экрана для текстов «ключ: значение» из status_lines.
SCREEN_LABELS = {
    "последняя проверка туннеля": "Последняя проверка",
    "следующая проверка туннеля": "Следующая проверка",
    "сердцебиение": "Сердцебиение",
    "карантин": "Карантин",
    "транспорт": "Транспорт",
    "проверка адреса сервера": "Адрес сервера",
    "причина": "Причина",
    "причина (предварительно)": "Причина (предв.)",
    "исходный порт туннеля сменён за этот отказ": "Смен порта за отказ",
    "обратная проверка": "Обратная проверка",
    "запросы от сервера": "Запросы от сервера",
    "выход в интернет": "Выход в интернет",
}


def screen_row(line: str) -> tuple[str, str, str]:
    """Строка «ключ: значение» -> метка, значение и состояние для экрана."""
    key, separator, value = line.partition(": ")
    if not separator:
        return "", line, ""
    label = SCREEN_LABELS.get(key, key[:1].upper() + key[1:])
    alarming = ("НЕ ОТВЕЧАЕТ", "теряет пакеты", "не отвечал совсем", "(запасной)", "не удастся",
                "WARP не работает")
    status = "WARN" if key.startswith("причина") or any(mark in value for mark in alarming) else ""
    return label, value, status


def path_summary(cfg: Config, state: dict, name: str, now: int) -> tuple[str, str, str, str, str]:
    """Состояние пути одной строкой итоговой таблицы: ответ, туннель, транспорт, задержка."""
    entry = state["paths"][name]
    if entry["reached"] is None:
        answer, status = "не проверялся", "WARN"
    elif int(entry["fail"]) == 0:
        answer, status = "отвечает", "OK"
    else:
        answer, status = "НЕ ОТВЕЧАЕТ", "FAIL" if name == state["active"] else "WARN"
    if name in cfg.quarantine:
        tunnel = "карантин"
    elif entry.get("cold"):
        tunnel = "закрыт, резерв"
    elif name == state["active"]:
        tunnel = "несёт трафик"
    else:
        tunnel = "открыт"
    transport = entry.get("transport")
    names = cfg.transport_names(name)
    if transport in names:
        carrier = cfg.transport_label(name, transport) + ("" if transport == names[0] else " (запасной)")
    else:
        carrier = "прямой"
    delay = f"{int(entry['rtt_ms'])} мс" if entry.get("rtt_ms") is not None else "-"
    return answer, status, tunnel, carrier, delay


def status_screen(cfg: Config, state: dict, mode: str, now: int, ui: KalimeraUi) -> list[str]:
    """exit-path status для терминала: разделы по путям, отказы таблицей, итог внизу.

    Тексты те же, что в status_lines: в файл и другим программам по-прежнему
    уходит тот вывод, а этот только раскладывает его по разделам.
    """
    active = state["active"]
    drill = int(state.get("drill_until") or 0) > now
    out = ui.header("пути до EXIT", "ENTRY")

    rows: list[tuple[str, str, str]] = [
        # Замечание - трафик не на обычном пути; какой путь обычный, задаёт prefer.
        (
            "Трафик идёт через",
            f"{cfg.label(active)} ({cfg.interface(active)})",
            "OK" if active == cfg.preferred else "WARN",
        ),
    ]
    if state.get("since"):
        rows.append(("На этом пути", f"{format_age(now - int(state['since']))} без переключений", ""))
    if mode == "auto":
        rows.append(("Режим", "автоматический", ""))
        if cfg.loss_switch_percent > 0 and not cfg.fastest:
            rows.append((
                "Уход при потерях",
                f"при {format_number(cfg.loss_switch_percent)}% проверок с потерей за "
                f"{cfg.loss_switch_minutes} мин, если другой путь чист",
                "",
            ))
            home = cfg.preferred
            if (
                active != home
                and not drill
                and path_is_healthy(state, home)
                and now - int(state["paths"][home]["healthy_since"]) >= cfg.failback_seconds
                and not primary_may_return(cfg, state, now)
            ):
                rows.append((
                    f"Возврат на {SERVER_WORDS[home].split()[0]}",
                    f"когда за {cfg.loss_return_minutes} мин потерь на нём будет не больше "
                    f"{format_number(cfg.loss_clean_percent)}%",
                    "WARN",
                ))
    else:
        rows.append(("Режим", f"закреплён {cfg.label(mode)}; вернуть автоматику: exit-path auto", "WARN"))
    if cfg.fastest:
        rows.append(("Выбор пути", "самый быстрый и устойчивый (exit-path prefer auto)", ""))
        if speed_enabled(cfg):
            rows.append(("По скорости", speed_rule_text(cfg).partition(": ")[2], ""))
            if latency_rule_text(cfg):
                rows.append(("По задержке", latency_rule_text(cfg).partition(": ")[2], ""))
        for line in initial_lines(cfg, state, now):
            rows.append((initial_names(state.get("initial"))[1], line.partition(": ")[2], ""))
        choice = choice_text(cfg, state, now)
        if choice:
            rows.append(("Последний выбор", choice.partition(": ")[2], ""))
        rechoice = rechoice_text(cfg, state, now)
        if rechoice:
            rows.append(("Следующий выбор", rechoice.partition(": ")[2], ""))
        probation = probation_text(cfg, state, now)
        if probation:
            rows.append(("Испытательный срок", probation.partition(": ")[2], ""))
        pause = latency_hold_text(cfg, state, now)
        if pause:
            rows.append(("Пауза по задержке", pause.partition(": ")[2], ""))
        comparison = candidate_text(cfg, state, now)
        if comparison:
            rows.append(("Сравнение", comparison.partition(": ")[2], ""))
    elif cfg.preferred != PRIMARY:
        rows.append(("Предпочитаемый путь", prefer_text(cfg), ""))
    if cfg.warp:
        rows.append(("По WARP", f"{WARP_MODE_TEXT[cfg.warp_mode]} (exit-path warp)", ""))
    works, works_until = read_works(cfg, now)
    if works:
        rows.append(("Плановые работы", works_text(cfg, works, works_until, now), "WARN"))
    if drill:
        rows.append(("Учебное переключение", f"ещё {format_age(int(state['drill_until']) - now)}", "WARN"))
    if cfg.cold_standby:
        beat, check = cfg.cold_heartbeat_range, cfg.cold_check_range
        rows.append((
            "Холодный резерв",
            f"включён · сердцебиение раз в {format_age(beat[0])}-{format_age(beat[1])} · проверка "
            f"туннеля раз в {format_age(check[0])}-{format_age(check[1])} · сроки случайные",
            "",
        ))
    out += ui.section("ДЕЙСТВУЮЩИЙ ПУТЬ") + ui.rows(rows, label_width=SCREEN_LABEL_WIDTH)

    for name in cfg.names:
        entry = state["paths"][name]
        answer, status, tunnel, _carrier, _delay = path_summary(cfg, state, name, now)
        rows = []
        if entry.get("cold"):
            resting = "карантин адреса" if name in cfg.quarantine else "холодный резерв"
            rows.append(("Туннель", f"закрыт: {resting}", "OFF"))
            details = cold_lines(cfg, state, name, now)
        else:
            if entry["reached"] is None:
                verdict = "ещё не проверялся"
            elif int(entry["fail"]) == 0:
                verdict = (
                    f"отвечает ({entry['reached']} из {len(cfg.targets)}) · без сбоев "
                    f"{format_age(now - int(entry['healthy_since'] or now))}"
                )
            else:
                verdict = (
                    f"НЕ ОТВЕЧАЕТ ({entry['reached']} из {len(cfg.targets)}) · неудачных проверок "
                    f"подряд: {entry['fail']}"
                )
            rows.append(("Состояние", verdict, status))
            if cfg.cold_standby and name != active and entry.get("warm_reason"):
                rows.append(("Туннель открыт", str(entry["warm_reason"]), ""))
            details = []
            if entry["reached"] is not None:
                for part in quality_text(cfg, entry, now).split("; "):
                    if part.startswith("задержка "):
                        details.append("Задержка: " + part[len("задержка "):])
                    else:
                        details.append("Проверки: " + part)
                latency = latency_text(cfg, entry, now)
                if latency:
                    details.append("Средняя задержка: " + latency.partition(": ")[2])
        speed = speed_text(cfg, entry, now)
        if speed:
            details.append(speed)
        transport = transport_text(cfg, state, name, now)
        if transport:
            details.append(transport)
        warp = warp_text(cfg, entry, now)
        if warp:
            details.append(warp)
        details.extend(diagnosis_lines(cfg, state, name, now))
        details.extend(reverse_lines(cfg, state, name, now))
        for line in details:
            label, value, row_status = screen_row(line)
            # Вторая строка о том же не повторяет метку.
            rows.append(("" if rows and rows[-1][0] == label else label, value, row_status))
        note_tone = "OK" if name == active else "OFF"
        out += ui.section(f"{cfg.label(name).upper()} · {cfg.interface(name)}", tunnel, note_tone)
        out += ui.rows(rows, label_width=SCREEN_LABEL_WIDTH)

    last = state.get("last_switch")
    episodes = read_episodes(cfg)[-5:]
    if (isinstance(last, dict) and last.get("at")) or episodes:
        out += ui.section("ПЕРЕКЛЮЧЕНИЯ И ОТКАЗЫ")
    if isinstance(last, dict) and last.get("at"):
        out += ui.rows([(
            "Переключение",
            f"{format_age(now - int(last['at']))} назад · {cfg.label(last['from'])} → "
            f"{cfg.label(last['to'])} · {last['reason']}",
            "",
        )], label_width=SCREEN_LABEL_WIDTH)
    if episodes:
        table = []
        # Столбец обратной проверки есть, только когда хоть в одном отказе она
        # что-то показала: без неё таблица прежняя.
        measured = any(reverse_short(episode.get("reverse")) != "-" for episode in episodes)
        for episode in reversed(episodes):
            name = episode.get("path") if episode.get("path") in PATH_NAMES else PRIMARY
            started = int(episode.get("started") or 0)
            ended = int(episode.get("ended") or started)
            # Причина и приписки - из того же текста, что печатает обычный вывод.
            # Итог обратной проверки стоит в своём столбце одним словом.
            cause = episode_text(cfg, episode, now, reverse=False).split(", ", 2)[-1]
            row = [
                time.strftime("%m-%d %H:%M", time.gmtime(started)),
                f"{format_age(now - ended)} назад",
                cfg.label(name),
                format_age(ended - started),
            ]
            if measured:
                word = reverse_short(episode.get("reverse"))
                row.append((word, "OK" if word == REVERSE_SHORT["confirmed"] else ""))
            row.append((cause, "WARN" if episode.get("codes") else ""))
            table.append(row)
        headers = ["Начало, UTC", "Закончился", "Путь", "Длился"]
        out += ui.table(headers + (["Обратно"] if measured else []) + ["Причина"], table)
        if measured:
            out += ui.rows([(
                "Столбец «Обратно»",
                "работает - запросы EXIT доходили до ENTRY, и ответы возвращались; доходит - "
                "запросы доходили, подтверждения ответов не было; молчит - от EXIT ничего не "
                "приходило",
                "",
            )], label_width=SCREEN_LABEL_WIDTH)

    report = report_rows(cfg, state, mode, now)
    warnings = [message for level, message in report if level == "WARN"] + [
        f"настройки: {problem}" for problem in cfg.problems
    ]
    worst = "WARN" if warnings else "OK"
    if any(path_summary(cfg, state, name, now)[1] == "FAIL" for name in cfg.names):
        worst = "FAIL"
    plain = KalimeraUi(ui.stream, fancy=False, width=ui.width - 2)
    summary = plain.table(
        ["Путь", "Состояние", "Туннель", "Транспорт", "Задержка"],
        [
            [cfg.label(name), *[path_summary(cfg, state, name, now)[index] for index in (0, 2, 3, 4)]]
            for name in cfg.names
        ],
    )
    box: list = [line[2:] for line in summary]
    if warnings:
        box.append(None)
        box.extend((f"! {message}", "WARN") for message in warnings)
    title = report[-1][1] if report else "состояние путей неизвестно"
    return out + [""] + ui.box(worst, f"exit-path: {title}", box)


EPISODE_CAUSE = {
    "uplink": "сервер был без выхода в интернет",
    "protocol": "туннель не проходил при доступном адресе сервера",
    "address": "блокировка по адресу",
    "alive": "сервер работал, из России туннель не проходил",
    "server": "сбой сервера или хостера",
    "unknown": "причина не установлена",
}


def diagnosis_lines(cfg: Config, state: dict, name: str, now: int) -> list[str]:
    """Строки exit-path status о причине отказа пути и о проверках адреса сервера."""
    entry = state["paths"][name]
    lines: list[str] = []
    if int(entry["fail"]) > 0:
        confirmed = entry.get("confirmed")
        last = entry.get("diagnosis")
        if isinstance(confirmed, dict) and confirmed.get("code") in DIAGNOSIS_TEXT:
            lines.append(
                f"причина: {DIAGNOSIS_TEXT[confirmed['code']]} "
                f"(подтверждена {format_age(now - int(confirmed.get('at') or now))} назад)"
            )
        elif isinstance(last, dict) and last.get("code") in DIAGNOSIS_TEXT:
            # До повторной проверки причина предварительная: так же выглядит
            # обычная перезагрузка сервера.
            head = "причина" if int(last.get("seen") or 0) >= 2 else "причина (предварительно)"
            lines.append(
                f"{head}: {DIAGNOSIS_TEXT[last['code']]} "
                f"(проверено {format_age(now - int(last.get('at') or now))} назад)"
            )
        episode = entry.get("episode")
        if isinstance(episode, dict) and int(episode.get("ports") or 0):
            lines.append(f"исходный порт туннеля сменён за этот отказ: {int(episode['ports'])} раз")
        # Что за время отказа пришло от самого сервера.
        reverse = episode.get("reverse") if isinstance(episode, dict) else None
        measured = reverse_text(reverse)
        if measured:
            code = confirmed.get("code") if isinstance(confirmed, dict) else None
            if reverse_one_way(code, reverse):
                measured += f"; {REVERSE_ONE_WAY}"
            lines.append(f"обратная проверка: {measured}")
        return lines
    answers = entry.get("address_answers")
    if not diagnosis_enabled(cfg, name) or not isinstance(answers, list) or len(answers) != 2:
        return lines
    words = {
        "reached": "отвечает",
        "silent": "НЕ ОТВЕЧАЕТ",
        "unknown": other_words(
            cfg,
            "не проверялась (второй путь не отвечает)",
            "не проверялась (другие пути не отвечают)",
        ),
        "resting": other_words(
            cfg,
            "проверится вместе с туннелем второго пути (холодный резерв)",
            "проверится вместе с туннелем другого пути (холодный резерв)",
        ),
    }
    text = (
        f"проверка адреса сервера: из России {words.get(answers[0], '?')}, "
        f"из-за рубежа {words.get(answers[1], '?')}"
    )
    # Проверка, которая молчит при работающем сервере, при отказе ничего не скажет.
    if "silent" in answers:
        text += "; при отказе пути причину установить не удастся"
    lines.append(text)
    return lines


def reverse_lines(cfg: Config, state: dict, name: str, now: int) -> list[str]:
    """Строка exit-path status о запросах обратной проверки от сервера пути."""
    text = reverse_arrival_text(cfg, state, name, now)
    return [f"запросы от сервера: {text}"] if text else []


def episode_text(cfg: Config, episode: dict, now: int, reverse: bool = True) -> str:
    """Строка о закончившемся отказе пути для exit-path status.

    reverse=False - без итога обратной проверки: в таблице отказов у него свой
    столбец.
    """
    name = episode.get("path") if episode.get("path") in PATH_NAMES else PRIMARY
    started = int(episode.get("started") or 0)
    ended = int(episode.get("ended") or started)
    codes = [code for code in episode.get("codes") or [] if code in EPISODE_CAUSE]
    if codes:
        cause = EPISODE_CAUSE[codes[-1]]
    else:
        cause = "причина не установлена" if episode.get("unknown") else "причина не подтверждена"
    text = (
        f"{format_age(now - ended)} назад, {cfg.label(name)}: не отвечал "
        f"{format_age(ended - started)}, {cause}"
    )
    ports = int(episode.get("ports") or 0)
    if ports:
        text += f"; исходный порт сменён {ports} раз"
        after = episode.get("after_port")
        if isinstance(after, int):
            text += f", путь ответил через {format_age(after)} после смены"
    if episode.get("direct") is False:
        text += "; путь ответил через запасной транспорт"
    measured = reverse_text(episode.get("reverse"), past=True) if reverse else ""
    if measured:
        text += f"; обратная проверка: {measured}"
        if reverse_one_way(codes[-1] if codes else None, episode.get("reverse")):
            text += f"; {REVERSE_ONE_WAY}"
    return text


def report_rows(cfg: Config, state: dict, mode: str, now: int) -> list[tuple[str, str]]:
    """Строки для cascade-check: уровень и текст."""
    rows: list[tuple[str, str]] = []
    active = state["active"]
    # Путь холодного резерва проверяется раз в несколько часов: о работе
    # переключателя говорит время его последней проверки.
    stamps = [int(state["paths"][name]["checked"] or 0) for name in cfg.names]
    if cfg.cold_standby and state.get("tick_at"):
        stamps = [int(state["tick_at"]), int(state["paths"][active]["checked"] or 0)]
    # Предпочитаемый путь, когда он не основной: сведения, а не замечание. По
    # этой строке cascade-check узнаёт, какой EXIT обычный.
    prefer = (
        [("INFO", f"предпочитаемый путь: {prefer_text(cfg)}")]
        if cfg.preferred != PRIMARY and not cfg.fastest
        else []
    )
    # Самый быстрый путь: сведения о режиме и об идущем сравнении.
    if cfg.fastest:
        prefer = [("INFO", "выбор пути: самый быстрый и устойчивый (exit-path prefer auto)")]
        prefer.extend(("INFO", line) for line in initial_lines(cfg, state, now))
        for text in (rechoice_text(cfg, state, now), candidate_text(cfg, state, now)):
            if text:
                prefer.append(("INFO", text))
        # Последний замер скорости каждого пути: сведения, а не замечание.
        for name in cfg.names:
            speed = speed_text(cfg, state["paths"][name], now)
            if speed:
                prefer.append(("INFO", f"{cfg.label(name)}: {speed}"))
    if not all(stamp and now - stamp <= 120 for stamp in stamps):
        return prefer + [
            ("WARN", "переключатель путей EXIT не проверял туннели последние две минуты")
        ]
    for name in cfg.names:
        entry = state["paths"][name]
        if entry.get("cold"):
            rows.extend(cold_rows(cfg, state, name, now))
            continue
        # Путь отвечает, но проверки то и дело проходят со второй попытки:
        # скорость через него будет в разы ниже, чем обещает задержка.
        if int(entry["fail"]) == 0 and path_is_lossy(cfg, entry, now):
            total, lost, _down = quality_counts(entry, now)
            rows.append(
                (
                    "WARN",
                    f"{cfg.label(name)}: отвечает, но теряет пакеты: за час {lost} из {total} "
                    f"проверок прошли со второй попытки или без ответа ({format_share(lost, total)}%)",
                )
            )
            continue
        text = (
            f"{cfg.label(name)}: отвечает {entry['reached']} из {len(cfg.targets)} "
            "проверочных адресов"
        )
        rows.append(("OK" if int(entry["fail"]) == 0 else "WARN", text))
        # Почему путь не отвечает: от причины зависит, ждать или заменять сервер.
        # Только причина, подтверждённая повторной проверкой.
        confirmed = entry.get("confirmed")
        if (
            int(entry["fail"]) > 0
            and isinstance(confirmed, dict)
            and confirmed.get("code") in DIAGNOSIS_TEXT
        ):
            rows.append(("WARN", f"{cfg.label(name)}: {DIAGNOSIS_TEXT[confirmed['code']]}"))
    # Обратная проверка: когда от каждого сервера в последний раз пришёл запрос.
    # Это сведения, а не замечание: измерение о неисправности каскада не говорит.
    for name in cfg.names:
        arrival = reverse_arrival_text(cfg, state, name, now)
        if arrival:
            rows.append(("INFO", f"{cfg.label(name)}: запросы обратной проверки: {arrival}"))
    # Запасной транспорт - работающий каскад, но уже без запаса: прямой транспорт
    # до этого сервера перестал отвечать.
    for name in cfg.names:
        entry = state["paths"][name]
        # Отметка учения снимается проверкой, которая возвращает путь на прямой
        # транспорт: до неё путь на запасном - это ещё учение, а не закрытый прямой.
        if int(entry.get("transport_drill_until") or 0):
            rows.append(("WARN", f"{cfg.label(name)}: идёт учебный переход на запасной транспорт"))
        elif int(entry["fail"]) == 0 and transport_rank(cfg, state, name) > 0:
            rows.append(
                (
                    "WARN",
                    # Проходит ли прямой сейчас, неизвестно: путь мог уйти на
                    # запасной и из-за отказа сервера на пять минут. Это покажет
                    # проверка.
                    f"{cfg.label(name)}: туннель идёт запасным транспортом "
                    f"({cfg.transport_label(name, entry['transport'])}); "
                    f"{retest_note(cfg, state, name, now)}",
                )
            )
    # Итог - последней строкой: она же заголовок рамки exit-path status. Замечание
    # - трафик не на обычном пути; при предпочитаемом резервном EXIT это основной.
    rows.extend(prefer)
    # Сведения: по этой строке cascade-check узнаёт, что путь по WARP выбирает
    # сам переключатель.
    if cfg.warp_mode == "act":
        rows.append(("INFO", "выбор пути по WARP: переключатель переводит трафик сам (exit-path warp act)"))
    works, works_until = read_works(cfg, now)
    if int(state.get("drill_until") or 0) > now:
        rows.append(
            ("WARN", f"идёт учебное переключение на {SERVER_WORDS[drill_target(cfg, state)]}")
        )
    elif mode != "auto":
        rows.append(("WARN", f"путь закреплён вручную: {cfg.label(mode)}; автоматика: exit-path auto"))
    elif works:
        # Замечание, а не сведение: пока идут работы, запасного пути у каскада нет.
        rows.append(
            (
                "WARN",
                f"плановые работы: {SERVER_WORDS[works]}, ещё {format_age(works_until - now)}; "
                f"зарубежный трафик идёт через {SERVER_WORDS[active]}",
            )
        )
    else:
        rows.append(
            (
                "OK" if active == cfg.preferred else "WARN",
                f"зарубежный трафик идёт через {SERVER_WORDS[active]}",
            )
        )
    return rows


def command_tick(cfg: Config, _args: argparse.Namespace) -> int:
    # Проверка по таймеру: у службы минута на всё, сообщения укладываются в срок.
    cfg.scheduled = True
    tick(cfg)
    return 0


def command_status(cfg: Config, args: argparse.Namespace) -> int:
    now = int(time.time())
    cfg.warp_mode = read_warp_mode(cfg)
    state = read_state(cfg)
    load_quarantine(cfg, state)
    mode = read_mode(cfg)
    if args.json:
        # Плановые работы читаются из отметки, а не из состояния: команда works
        # действует сразу, до следующей проверки.
        works, works_until = read_works(cfg, now)
        print(
            json.dumps(
                {
                    "mode": mode,
                    "prefer": cfg.preferred,
                    "works": {"path": works, "until": works_until} if works else None,
                    "quarantine": cfg.quarantine,
                    "state": state,
                },
                ensure_ascii=False,
            )
        )
    elif args.report:
        for level, text in report_rows(cfg, state, mode, now):
            print(f"{level}\t{text}")
    else:
        ui = KalimeraUi()
        # Разделы и итоговая таблица - только в терминале. В файл, по конвейеру и
        # другим программам уходит прежний текст.
        if ui.fancy:
            ui.out(status_screen(cfg, state, mode, now, ui))
        else:
            print("\n".join(status_lines(cfg, state, mode, now)))
    return 0


def command_use(cfg: Config, args: argparse.Namespace) -> int:
    write_mode(cfg, args.path)
    state = tick(cfg)
    print(f"Путь закреплён: {cfg.label(args.path)}. Вернуть автоматику: exit-path auto")
    # Найдено на рабочем каскаде: трафик закрепили на пути, который в это время шёл
    # запасным транспортом, и сравнивали его с другим как прямой.
    if state["active"] == args.path and transport_rank(cfg, state, args.path) > 0:
        label = cfg.transport_label(args.path, state["paths"][args.path]["transport"])
        # Закреплённый путь тоже проверяет прямой раньше назначенного часа
        # (early_retest): «только раз в сутки» для него было бы неправдой.
        often = "только раз в сутки"
        if (
            cfg.transport_early_retest_seconds > 0
            and cfg.transport_retest_hour is not None
            and not cfg.fastest
        ):
            often = (
                "раз в сутки, а раньше - только если другой сервер снова отвечает на прямом "
                f"{format_age(cfg.transport_early_retest_seconds)} подряд"
            )
        print(
            f"Этот путь сейчас идёт запасным транспортом ({label}): он медленнее прямого. "
            f"Пока путь несёт трафик, прямой сам проверяется {often}; проверить "
            "сейчас: exit-path retest (связь прервётся до трёх минут)."
        )
    return 0 if state["active"] == args.path else 1


def command_auto(cfg: Config, _args: argparse.Namespace) -> int:
    write_mode(cfg, "auto")
    # Команда возвращает обычные правила целиком: отметка плановых работ тоже
    # снимается, иначе трафик остался бы уведённым, а команда ответила бы
    # «режим автоматический».
    works, _until = read_works(cfg, int(time.time()))
    write_works(cfg, "", 0)
    if works:
        print(f"Отметка плановых работ снята: {cfg.label(works)}.")
    state = read_state(cfg)
    # Прерванное учение получает отметку в прошлом: проверка ниже увидит его
    # завершённым и так и назовёт возврат на обычный путь.
    if int(state.get("drill_until") or 0):
        state["drill_until"] = 1
    write_state(cfg, state)
    tick(cfg)
    print("Режим автоматический: путь выбирается по результатам проверок.")
    return 0


def command_prefer(cfg: Config, args: argparse.Namespace) -> int:
    """Назначить предпочитаемый путь: по нему трафик идёт обычно и на него возвращается.

    Автоматика не выключается, в отличие от закрепления пути командой use. Трафик
    переводится на новый предпочитаемый путь сразу, если тот отвечает сейчас.
    """
    target = args.path
    was_fastest, named = read_selection(cfg)
    if target == SELECTION_AUTO:
        return prefer_fastest(cfg, was_fastest, named)
    label = cfg.label(target)
    # Чем выбор был до команды: путём или самым быстрым путём.
    previous = SELECTION_AUTO if was_fastest else (named or PRIMARY)
    if previous == target:
        print(f"Предпочитаемый путь уже {label}: ничего не изменено. Состояние: exit-path status")
        return 0
    # Сразу после загрузки ENTRY состояния ещё нет, и «трафик идёт» читается как
    # предпочитаемый путь - то есть как тот, что сейчас назначается. Команда
    # отвечала бы «трафик уже идёт через него», а маршрут молча менялся следующей
    # проверкой: без проверки нового пути, без сброса прежних соединений и без
    # записи о переключении. Сначала выполняется обычная проверка.
    if not (cfg.state_dir / "state.json").exists():
        tick(cfg)
    write_prefer(cfg, target)
    cfg.fastest = False
    cfg.preferred = target
    before = "самый быстрый путь" if previous == SELECTION_AUTO else cfg.label(previous)
    log(f"предпочитаемый путь: {before} → {label} (команда exit-path prefer {target})")
    state = read_state(cfg)
    carried = state["active"]
    # Учебное переключение шло на путь, который был резервом: с новыми ролями оно
    # повело бы трафик в обратную сторону, поэтому оно прекращается.
    state["drill_until"] = 0
    state["drill_return"] = False
    write_state(cfg, state)
    mode = read_mode(cfg)
    cfg.prefer_now = True
    try:
        state = tick(cfg)
        # Холодный резерв: туннель нового предпочитаемого пути закрыт, и о нём
        # известно по последней проверке. Он открывается и проверяется заново.
        if (
            state["active"] != target
            and mode == "auto"
            and cfg.cold_standby
            and not deploy_in_progress(cfg, int(time.time()))
        ):
            state = open_path(cfg, target, hold=60)
    finally:
        cfg.prefer_now = False
    spare = other_words(
        cfg, f"{cfg.label(cfg.reserve)} теперь резерв", "остальные серверы теперь резерв"
    )
    print(
        f"Предпочитаемый путь: {label}. Зарубежный трафик обычно идёт через него и сам на "
        f"него возвращается; {spare}. Автоматика работает как "
        f"прежде. Вернуть: exit-path prefer {previous}"
    )
    if state["active"] == target:
        print(
            "Трафик уже идёт через него."
            if carried == target
            else "Трафик переведён на него. Открытые соединения клиентов оборвались, внешний "
            "адрес сменился."
        )
    elif mode != "auto":
        print(
            f"Сейчас путь закреплён командой exit-path use ({cfg.label(mode)}): трафик перейдёт "
            "на предпочитаемый путь после exit-path auto."
        )
    elif read_works(cfg, int(time.time()))[0] == target:
        print(
            f"Сейчас трафик остался на прежнем пути: на сервере {label} идут плановые работы. Трафик "
            "перейдёт на него после их конца (exit-path works off или истечение срока). Состояние: "
            "exit-path status"
        )
    elif target in read_quarantine(cfg):
        print(
            f"Сейчас трафик остался на прежнем пути: адрес {label} в карантине, ENTRY к нему не "
            "обращается. Снять карантин: exit-path quarantine off"
        )
    else:
        print(
            f"Сейчас трафик остался на прежнем пути: {label} не отвечает, теряет пакеты, идёт "
            "запасным транспортом, выходит без WARP (exit-path warp) либо выполняется deploy. Трафик перейдёт на него сам, когда путь "
            f"будет непрерывно отвечать {format_age(cfg.failback_seconds)}. Состояние: "
            "exit-path status"
        )
    return 0


def leave_candidates(cfg: Config, name: str, state: dict | None = None) -> list[str]:
    """Куда трафик может уйти с пути name: сначала обычный путь, затем остальные по порядку.

    В режиме самого быстрого пути обычного пути нет: по известному состоянию
    первым идёт самый быстрый (см. fastest_order).
    """
    others = [item for item in (cfg.preferred, *cfg.reserves) if item != name]
    if cfg.fastest and state is not None:
        return fastest_order(cfg, state, others)
    return others


def open_candidate(cfg: Config, state: dict, name: str, hold: int = 60) -> tuple[dict, str]:
    """Найти путь, на который трафик может уйти с пути name, проверив его сейчас.

    Холодный резерв: туннели остальных путей закрыты, о них известно по последней
    проверке. Они открываются и проверяются по порядку, пока один не ответит.
    Возвращает состояние и выбранный путь; если не ответил ни один - первый.
    """
    candidates = leave_candidates(cfg, name, state)
    for other in candidates:
        if cfg.cold_standby:
            state = open_path(cfg, other, hold=hold)
        if path_is_healthy(state, other):
            return state, other
    return state, candidates[0]


def prefer_fastest(cfg: Config, was_fastest: bool, named: str) -> int:
    """exit-path prefer auto: выбирать самый быстрый и устойчивый путь."""
    if was_fastest:
        print("Путь уже выбирается как самый быстрый и устойчивый: ничего не изменено. "
              "Состояние: exit-path status")
        return 0
    if not (cfg.state_dir / "state.json").exists():
        tick(cfg)
    write_prefer(cfg, SELECTION_AUTO)
    log(f"выбор пути: самый быстрый и устойчивый, прежде {cfg.label(named or PRIMARY)} "
        "(команда exit-path prefer auto)")
    state = read_state(cfg)
    # Учение шло на резерв прежнего обычного пути: с новым выбором оно прекращается.
    state.update({"drill_until": 0, "drill_return": False, "drill_from": ""})
    write_state(cfg, state)
    state = tick(cfg)
    if isinstance(state.get("initial"), dict):
        print(
            "Выбор пути: самый быстрый и устойчивый. Постоянного обычного пути больше нет. "
            "Сейчас все пути открываются и мерятся по очереди: через несколько минут трафик "
            "пойдёт по самому быстрому из устойчивых, дальше - по правилам сравнения. Ход: "
            f"exit-path status. Вернуть постоянный путь: exit-path prefer {named or PRIMARY}"
        )
        return 0
    print(
        "Выбор пути: самый быстрый и устойчивый. Постоянного обычного пути больше нет: трафик "
        f"остаётся на {cfg.label(state['active'])} и перейдёт на другой путь, когда тот окажется "
        "заметно быстрее или у действующего появятся признаки деградации. Вернуть постоянный "
        f"путь: exit-path prefer {named or PRIMARY}"
    )
    return 0


def command_works(cfg: Config, args: argparse.Namespace) -> int:
    """Плановые работы на сервере пути: увести трафик на срок либо закончить работы."""
    now = int(time.time())
    current, until = read_works(cfg, now)
    if args.path == "off":
        if not current:
            print("Плановые работы не отмечены: ничего не изменено. Состояние: exit-path status")
            return 0
        write_works(cfg, "", 0)
        state = tick(cfg)
        # Холодный резерв: туннель пути, с которого уводили трафик, закрыт, и о нём
        # известно по последней проверке, возможно ещё до работ. Он проверяется
        # заново: иначе возврат трафика ждал бы плановой проверки несколько часов.
        if cfg.cold_standby and state["active"] != current and read_mode(cfg) == "auto":
            state = open_path(cfg, current, hold=60)
        label = cfg.label(current)
        if state["active"] == current:
            print(f"Плановые работы закончены: {label}. Трафик идёт через него.")
        elif read_mode(cfg) != "auto":
            print(
                f"Плановые работы закончены: {label}. Путь закреплён командой exit-path use: "
                "трафик вернётся после exit-path auto."
            )
        elif isinstance(state.get("initial"), dict):
            print(
                f"Плановые работы закончены: {label}. Все пути открываются и мерятся заново: через "
                "несколько минут трафик пойдёт по самому быстрому из устойчивых. Ход: exit-path status"
            )
        elif current != cfg.preferred:
            print(f"Плановые работы закончены: {label} снова служит резервом.")
        elif path_is_healthy(state, current):
            print(
                f"Плановые работы закончены: {label} отвечает. Трафик вернётся на него сам, когда "
                f"путь будет непрерывно отвечать {format_age(cfg.failback_seconds)}; внешний адрес "
                "при этом сменится. Состояние: exit-path status"
            )
        else:
            print(
                f"Плановые работы закончены, но {label} пока НЕ ОТВЕЧАЕТ: трафик остаётся на "
                f"{other_words(cfg, 'втором', 'другом')} пути и вернётся сам, когда этот ответит. "
                "Причину покажет exit-path status."
            )
        return 0
    name = args.path
    label = cfg.label(name)
    # Куда уйдёт трафик: при двух путях - на второй, при трёх - на первый из
    # остальных, который отвечает.
    other = leave_candidates(cfg, name)[0]
    seconds = (args.minutes or WORKS_DEFAULT_MINUTES) * 60
    mode = read_mode(cfg)
    if mode == name:
        print(
            f"{label} закреплён командой exit-path use: трафик с него не уйдёт. Сначала: "
            "exit-path auto",
            file=sys.stderr,
        )
        return 1
    if current and current != name:
        print(
            f"Плановые работы уже отмечены на другом сервере: {cfg.label(current)}. "
            + other_words(
                cfg,
                "Оба EXIT сразу выводить из работы нельзя.",
                "Работы отмечаются на одном сервере за раз.",
            )
            + " Сначала: exit-path works off",
            file=sys.stderr,
        )
        return 1
    state = tick(cfg)
    # Продление срока идущих работ трафик не трогает: где ему идти, решают
    # правила отметки, и проверять второй путь заново незачем.
    extending = current == name
    carries = state["active"] == name and not extending
    if carries:
        # Уводить трафик можно только на путь, который отвечает сейчас. Холодный
        # резерв: его туннель закрыт, и он проверяется заново.
        state, other = open_candidate(cfg, state, name)
        if not path_is_healthy(state, other):
            print(
                other_words(
                    cfg,
                    f"{label} несёт трафик, а {cfg.label(other)} сейчас не отвечает: увести трафик "
                    "некуда. Отметка не поставлена. Состояние второго пути: exit-path status",
                    f"{label} несёт трафик, а другие пути сейчас не отвечают: увести трафик "
                    "некуда. Отметка не поставлена. Состояние путей: exit-path status",
                ),
                file=sys.stderr,
            )
            return 1
        if deploy_in_progress(cfg, now):
            print(
                "Идёт deploy: путь на это время не меняется. Повторите после его завершения.",
                file=sys.stderr,
            )
            return 1
    write_works(cfg, name, int(time.time()) + seconds)
    log(f"плановые работы: {label}, срок {format_age(seconds)} (команда exit-path works {name})")
    state = tick(cfg)
    if carries and state["active"] == name:
        write_works(cfg, "", 0)
        tick(cfg)
        print(
            f"Перевести трафик на {SERVER_WORDS[other]} не удалось: отметка снята, трафик остался "
            "на прежнем пути.",
            file=sys.stderr,
        )
        return 1
    head = f"Плановые работы: {label}, срок {format_age(seconds)}"
    if extending:
        head += " (срок продлён)"
        if state["active"] == name:
            # Трафик вернулся на сервер под работами вынужденно и уйдёт с него сам.
            print(
                f"{head}. Трафик сейчас идёт через этот сервер: "
                f"{other_words(cfg, 'второй путь не отвечал', 'другие пути не отвечали')}. Он уйдёт на "
                f"{SERVER_WORDS[other]} сам, когда тот будет непрерывно отвечать "
                f"{format_age(cfg.failback_seconds)}. Закончить работы: exit-path works off"
            )
            return 0
    # Через какой сервер трафик идёт теперь: при трёх путях это не обязательно
    # первый из остальных.
    if state["active"] != name:
        other = state["active"]
    if carries:
        print(
            f"{head}. Трафик переведён на {SERVER_WORDS[other]}: открытые соединения клиентов "
            "оборвались, внешний адрес сменился. Простой этого сервера отказом не считается. "
            "Закончить работы: exit-path works off; по истечении срока отметка снимется сама."
        )
    elif mode != "auto":
        print(
            f"{head}. Путь закреплён командой exit-path use ({cfg.label(mode)}): трафик идёт "
            "через него. Простой этого сервера отказом не считается. Закончить: exit-path works off"
        )
    else:
        print(
            f"{head}. Трафик идёт через {SERVER_WORDS[other]} и на этот сервер не перейдёт, пока "
            "тот отвечает. Простой этого сервера отказом не считается. Закончить: exit-path works off"
        )
    return 0


def command_drill(cfg: Config, args: argparse.Namespace) -> int:
    if read_mode(cfg) != "auto":
        print("Путь закреплён вручную. Сначала: exit-path auto", file=sys.stderr)
        return 1
    works, _until = read_works(cfg, int(time.time()))
    if works:
        print(
            f"Идут плановые работы: {cfg.label(works)}. Учебное переключение не выполняется. "
            "Закончить работы: exit-path works off",
            file=sys.stderr,
        )
        return 1
    state = tick(cfg)
    # Учение идёт на резерв: по умолчанию это резервный EXIT, после exit-path
    # prefer standby - основной. Когда резервов два, путь можно назвать; без имени
    # учение идёт на первый из них.
    named = getattr(args, "path", None)
    away = named if isinstance(named, str) and named in cfg.names else cfg.reserve
    if away == cfg.preferred:
        print(
            f"{cfg.label(away)} - обычный путь: трафик и так идёт через него либо вернётся на "
            f"него сам. Учение проводится на резерве: exit-path drill {cfg.reserve}",
            file=sys.stderr,
        )
        return 1
    server = SERVER_WORDS[away]
    # Холодный резерв: туннель резерва закрыт, о нём известно по последней
    # проверке. Перед учением он проверяется заново.
    if cfg.cold_standby and state["active"] != away:
        state = open_path(cfg, away, hold=60)
    if not path_is_healthy(state, away):
        print(
            f"{server[:1].upper()}{server[1:]} не отвечает: учебное переключение отменено, "
            "трафик остался на прежнем пути.",
            file=sys.stderr,
        )
        return 1
    seconds = args.minutes * 60 if args.minutes else cfg.drill_seconds
    state["drill_until"] = int(time.time()) + seconds
    state["drill_to"] = away
    state["drill_from"] = state["active"]
    write_state(cfg, state)
    state = tick(cfg)
    if state["active"] != away:
        print(f"Переключить маршрут на {server} не удалось.", file=sys.stderr)
        return 1
    print(
        f"Трафик переведён на {server} на {format_age(seconds)}. Открытые соединения "
        "клиентов оборвались, внешний адрес сменился. Возврат произойдёт сам; "
        "прервать раньше: exit-path auto"
    )
    return 0


def command_retest(cfg: Config, _args: argparse.Namespace) -> int:
    """Проверить прямой транспорт на путях, которые идут запасным."""
    state = read_state(cfg)
    waiting = [
        name
        for name in cfg.names
        if cfg.transport_names(name) and transport_rank(cfg, state, name) > 0
    ]
    if not waiting:
        print("Запасным транспортом не идёт ни один путь: проверять нечего.")
        return 0
    for name in waiting:
        state["paths"][name]["retest_now"] = True
    write_state(cfg, state)
    tick(cfg)
    names = ", ".join(cfg.label(name) for name in waiting)
    print(
        f"Проверка прямого транспорта начата: {names}. Она занимает до трёх минут; путь, "
        "который несёт трафик, на это время прерывается. Результат: exit-path status"
    )
    return 0


def command_transport_drill(cfg: Config, args: argparse.Namespace) -> int:
    """Учебный переход пути на запасной транспорт и обратно.

    Блокировать для этого ничего не нужно: ENTRY сам перестаёт пользоваться
    прямым транспортом и стучится в запасной. Сторож на EXIT видит то же, что при
    настоящей блокировке: открытый транспорт молчит, в закрытый стучатся.
    """
    # Без имени - путь, который сейчас служит резервом; когда их два - первый.
    name = args.path or cfg.reserve
    if not cfg.transport_names(name):
        print("Запасной транспорт не включён: учебный переход невозможен.", file=sys.stderr)
        return 1
    if 0 < args.minutes < 3:
        print(
            "Учебный переход короче трёх минут ничего не покажет: сторож на EXIT "
            "открывает запасной транспорт через полторы-две минуты.",
            file=sys.stderr,
        )
        return 1
    spare = cfg.transport_names(name)[1:]
    target = getattr(args, "transport", "") or spare[0]
    if target not in spare:
        print(
            "Третий транспорт (SSH) не включён: kalimera-deploy --resume --enable-ssh-transport."
            if target == "ssh" else "Этот транспорт не включён.",
            file=sys.stderr,
        )
        return 1
    seconds = (args.minutes or 5) * 60
    # Во время deploy транспорт не меняется: учение не началось бы, а его срок
    # истёк бы впустую.
    if deploy_in_progress(cfg, int(time.time())):
        print(
            "Идёт deploy: транспорт туннелей на это время не меняется. Повторите учебный "
            "переход после его завершения.",
            file=sys.stderr,
        )
        return 1
    state = read_state(cfg)
    # Учение закрывает прямой транспорт пути на полторы-две минуты. Если путь
    # несёт трафик, трафик должен на это время уйти на другой сервер; когда
    # уйти некуда, учение оставило бы каскад без зарубежного трафика.
    if state["active"] == name:
        other = leave_candidates(cfg, name)[0]
        if read_mode(cfg) in PATH_NAMES:
            print(
                f"{cfg.label(name)} несёт трафик и закреплён командой exit-path use: на время "
                "учения трафик не сможет уйти на другой сервер. Сначала: exit-path auto.",
                file=sys.stderr,
            )
            return 1
        # Холодный резерв: другой путь проверяется заново, его туннель закрыт.
        state, other = open_candidate(cfg, state, name)
        if not path_is_healthy(state, other):
            print(
                other_words(
                    cfg,
                    f"{cfg.label(name)} несёт трафик, а {cfg.label(other)} сейчас не отвечает: "
                    "учение оставило бы каскад без зарубежного трафика. Дождитесь, пока второй "
                    "путь ответит (exit-path status), или проведите учение на нём.",
                    f"{cfg.label(name)} несёт трафик, а другие пути сейчас не отвечают: "
                    "учение оставило бы каскад без зарубежного трафика. Дождитесь, пока один "
                    "из них ответит (exit-path status), или проведите учение на нём.",
                ),
                file=sys.stderr,
            )
            return 1
    state["paths"][name].update(
        {"transport_drill_until": int(time.time()) + seconds, "transport_drill": target}
    )
    write_state(cfg, state)
    state = tick(cfg)
    carries = state["active"] == name
    where = cfg.transport_label(name, target)
    print(
        f"{cfg.label(name)}: учебный переход на запасной транспорт на {format_age(seconds)}. "
        f"Сторож на EXIT откроет его через полторы-две минуты; затем путь ответит {where}. "
        + (
            "Этот путь несёт трафик: на время перехода трафик уйдёт на другой сервер. "
            if carries
            else "Трафик идёт через другой сервер и переход не заметит. "
        )
        + f"Ход: exit-path status; на EXIT: transport-guard status. Когда путь ответит {where}, "
        f"проверьте объём: exit-path speed {name}. Возврат произойдёт сам."
    )
    return 0


def command_check(cfg: Config, args: argparse.Namespace) -> int:
    """Проверить сейчас туннель пути, который отдыхает в холодном резерве."""
    if not cfg.cold_standby:
        print(
            f"Холодный резерв выключен: туннели {other_words(cfg, 'обоих', 'всех')} путей "
            "проверяются постоянно. Состояние: exit-path status"
        )
        return 0
    state = read_state(cfg)
    if args.path == state["active"]:
        print(
            f"{cfg.label(args.path)} несёт трафик и проверяется постоянно. Состояние: exit-path status"
        )
        return 0
    # Без имени - все пути, которые не несут трафик: при двух путях он один.
    names = [args.path] if args.path else cfg.others(state["active"])
    resting = read_quarantine(cfg)
    return max((check_path(cfg, name, args.hold) for name in names if name not in resting), default=1)


def check_path(cfg: Config, name: str, hold: int) -> int:
    """Проверить сейчас туннель одного отдыхающего пути и сообщить итог."""
    started = int(time.time())
    state = open_path(cfg, name, hold=hold)
    entry = state["paths"][name]
    if path_is_healthy(state, name) and int(entry.get("checked") or 0) >= started:
        rtt = f", задержка {int(entry['rtt_ms'])} мс" if entry.get("rtt_ms") is not None else ""
        after = (
            f"Туннель открыт ещё {format_age(int(entry.get('hold_until') or 0) - int(time.time()))}."
            if int(entry.get("hold_until") or 0) > int(time.time())
            else "Туннель снова закрывается; следующая проверка пройдёт сама, в случайное время."
        )
        print(
            f"{cfg.label(name)}: туннель отвечает ({entry['reached']} из {len(cfg.targets)} "
            f"проверочных адресов){rtt}. {after}"
        )
        return 0
    if not entry.get("cold"):
        # Путь с запасным транспортом пробует оба: это дольше, чем ждёт команда.
        print(
            f"{cfg.label(name)}: туннель пока не отвечает, проверка продолжается до "
            f"{format_age(cold_window(cfg, name))}. Итог: exit-path status",
            file=sys.stderr,
        )
        return 1
    print(
        f"{cfg.label(name)}: туннель НЕ ОТВЕЧАЕТ. Причину покажет exit-path status через "
        "несколько минут; сам сервер: awg-health --strict на нём.",
        file=sys.stderr,
    )
    return 1


def open_for_speed(cfg: Config, names: list[str]) -> None:
    """Открыть на время замера туннели путей, которые отдыхают в холодном резерве."""
    hold = speed_sample_budget(int(cfg.speed["seconds"])) * len(names) + COMMAND_WAIT_SECONDS
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    with open(cfg.state_dir / "lock", "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for name in names:
            if read_state(cfg)["paths"][name].get("cold"):
                open_path(cfg, name, hold=hold)


# --- Скорость и объём через путь ---
#
# Проверки пути - подключения без передачи данных. Блокировка, при которой
# соединение замирает после первых килобайт, для них невидима: путь «отвечает», а
# трафик не идёт. Команда speed мерит скорость через туннель тем же способом, что
# и служба переключателя (measure_transfer): её числа - те же, по которым
# выбирается путь. Прежде она качала один файл по одному соединению с нуля и на
# быстрых путях показывала вдвое меньше службы. Путь команда не меняет. Если
# действующий путь загружает меньше половины обычного, она просит службу
# перемерить его сразу, а не по расписанию.


def format_number(value: float) -> str:
    return f"{value:.1f}".replace(".", ",")


def format_size(size: int) -> str:
    if size >= 1_000_000:
        return f"{format_number(size / 1_000_000)} МБ"
    return f"{size // 1000} КБ"


def speed_line(cfg: Config, state: dict, name: str, megabytes: int) -> tuple[str, bool, dict]:
    """Строка о замере пути, признак, что замер прошёл, и сам замер."""
    head = f"{cfg.label(name)} ({cfg.interface(name)})"
    current = state["paths"][name].get("transport")
    if current in cfg.transport_names(name):
        head += f", транспорт {cfg.transport_label(name, current)}"
    seconds = int(cfg.speed["seconds"])
    result = measure_transfer(cfg, name, megabytes, int(cfg.speed["streams"]), seconds)
    code = result["code"]
    if not code:
        return (
            f"{head}: проверку выполнить не удалось: curl не запустился или не ответил, либо "
            "имя адреса проверки не разрешилось",
            False,
            result,
        )
    if code == "000":
        return (
            f"{head}: соединение не открылось: путь не отвечает или адрес проверки "
            "недоступен с этого EXIT",
            False,
            result,
        )
    if code != "200":
        return f"{head}: адрес проверки ответил кодом {code}: о пути это ничего не говорит", False, result
    if result["ok"]:
        shared = " вместе с трафиком клиентов" if name == state["active"] else ""
        return (
            f"{head}: {format_mbit(result['kbit'])}{shared}; загружено {format_size(result['bytes'])}",
            True,
            result,
        )
    text = f"{head}: пришло {format_size(result['bytes'])} за {seconds} с"
    if result["bytes"] < SPEED_FREEZE_BYTES:
        # Заморозка по объёму: первые 15-20 КБ проходят, дальше пакеты сервера
        # не доходят, а соединение не разрывается.
        return (
            f"{text}, дальше поток остановился. Так выглядит заморозка соединения после "
            "первых килобайт: трафик через этот путь идти не будет",
            False,
            result,
        )
    return (
        f"{text}: скорость {format_mbit(result['rate'])}, меньше "
        f"{format_number(SPEED_MIN_KBIT / 1000)} Мбит/с - для выбора пути такая загрузка не прошла",
        False,
        result,
    )


def request_active_measure(cfg: Config, name: str) -> bool:
    """Попросить службу перемерить действующий путь при ближайшей проверке."""
    try:
        with open(cfg.state_dir / "lock", "w", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = read_state(cfg)
            if state["active"] != name:
                return False
            state["speed_due"] = 0
            write_state(cfg, state)
    except OSError:
        return False
    return True


def command_speed(cfg: Config, args: argparse.Namespace) -> int:
    state = read_state(cfg)
    streams, seconds = int(cfg.speed["streams"]), int(cfg.speed["seconds"])
    megabytes = min(int(args.mb or cfg.speed["limit_megabytes"]), 50 * streams)
    host = cfg.speed_url.split("//", 1)[-1].split("/", 1)[0]
    print(
        f"Замер скорости через туннель пути: {streams} соед., {seconds} с, "
        f"{speed_window_text(seconds)}, не больше {megabytes} МБ; адрес проверки: {host}",
        flush=True,
    )
    # Замер службы в это же время исказил бы оба: команда ждёт его конца. Без
    # прав root блокировку не открыть - замер идёт без неё.
    lock = None
    try:
        lock = open(cfg.state_dir / "speed.lock", "w", encoding="utf-8")
        lock_speed(lock, SPEED_LOCK_WAIT_SECONDS)
    except OSError:
        lock = None
    complete = True
    try:
        for name in [args.path] if args.path else list(cfg.names):
            line, good, result = speed_line(cfg, state, name, megabytes)
            print(line, flush=True)
            if not good and state["paths"][name].get("cold"):
                print(
                    f"  {cfg.label(name)} отдыхает в холодном резерве, его туннель закрыт. "
                    f"Откройте его на время проверки: exit-path check {name} --hold 300",
                    flush=True,
                )
            if (
                name == state["active"]
                and speed_enabled(cfg)
                and result["code"] == "200"
                and speed_low(state["paths"][name], int(result["rate"]), bool(result["ok"]), int(time.time()))
                and os.geteuid() == 0
                and request_active_measure(cfg, name)
            ):
                print(
                    "  Это меньше половины обычной скорости пути: переключатель перемерит его сам "
                    "при ближайшей проверке и, если замер подтвердится, сравнит с другими путями.",
                    flush=True,
                )
            complete = complete and good
    finally:
        if lock is not None:
            lock.close()
    return 0 if complete else 1


def names_text(names: tuple[str, ...]) -> str:
    """Имена путей для подсказки: через запятую, последнее - через «или»."""
    return " или ".join(filter(None, [", ".join(names[:-1]), names[-1]]))


def main(argv: list[str] | None = None, config_path: Path = CONFIG_PATH) -> int:
    # Путь к настройкам задаётся только в коде (тестами), а не командной строкой:
    # программу без пароля вызывает ограниченный администратор, а в настройках
    # лежат команда уведомления, юниты и пути, которые использует root.
    # Настройки читаются до разбора команды: какие пути есть в этом каскаде,
    # известно только из них. Об ошибке чтения сообщается после разбора, как раньше.
    cfg: Config | None = None
    failure: Exception | None = None
    try:
        cfg = load_config(config_path)
    except (OSError, ValueError, KeyError) as error:
        failure = error
    names = cfg.names if cfg is not None else (PRIMARY, STANDBY)
    two = len(names) == 2
    # allow_abbrev=False: сокращение не должно совпасть с будущим скрытым ключом.
    parser = argparse.ArgumentParser(
        prog="exit-path",
        description=(
            "Выбор пути до EXIT: основной или резервный сервер."
            if two
            else "Выбор пути до EXIT: основной, резервный или третий сервер."
        ),
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("tick", help=argparse.SUPPRESS)
    commands.add_parser("speed-run", help=argparse.SUPPRESS)
    status = commands.add_parser("status", help="показать состояние путей")
    status.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    status.add_argument("--report", action="store_true", help=argparse.SUPPRESS)
    use = commands.add_parser("use", help=f"закрепить путь: {names_text(names)}")
    use.add_argument("path", choices=names)
    commands.add_parser("auto", help="вернуть автоматический выбор пути")
    prefer = commands.add_parser(
        "prefer",
        help="назначить предпочитаемый путь: трафик идёт через него и возвращается на него",
    )
    prefer.add_argument("path", choices=(*names, SELECTION_AUTO))
    works = commands.add_parser(
        "works",
        help="плановые работы на сервере пути: увести с него трафик на срок; off - закончить",
    )
    works.add_argument("path", choices=(*names, "off"))
    works.add_argument(
        "--minutes", type=int, default=0, dest="works_minutes",
        help=f"срок работ, минут (по умолчанию {WORKS_DEFAULT_MINUTES})",
    )
    drill = commands.add_parser("drill", help="учебное переключение на путь, который в резерве")
    if not two:
        drill.add_argument("path", nargs="?", choices=names, help="без имени - первый резерв")
    drill.add_argument("--minutes", type=int, default=0, help="длительность, минут")
    warp = commands.add_parser(
        "warp", help="выход через WARP: на каком EXIT работает; off, advise, act - режим выбора пути"
    )
    warp.add_argument("mode", nargs="?", choices=WARP_MODES, help="без режима - показать состояние")
    quarantine = commands.add_parser(
        "quarantine", help="дать отдых заблокированному адресу EXIT: неделю к нему не обращаться; off - снять"
    )
    quarantine.add_argument("path", nargs="?", choices=(*names, "off"), help="без имени - показать, что в карантине")
    commands.add_parser("retest", help="проверить прямой транспорт, если туннель идёт запасным")
    transport_drill = commands.add_parser(
        "transport-drill", help="учебный переход пути на запасной транспорт и обратно"
    )
    transport_drill.add_argument(
        "path", nargs="?", choices=names,
        help="без имени - путь, который в резерве" if two else "без имени - первый резерв",
    )
    transport_drill.add_argument("--minutes", type=int, default=0, help="длительность, минут")
    transport_drill.add_argument(
        "--transport", choices=("tls", "ssh"), default="",
        help="какой запасной транспорт проверить; без ключа - первый из них",
    )
    speed = commands.add_parser(
        "speed", help="скорость через путь: замер через туннель, как у службы выбора пути"
    )
    speed.add_argument(
        "path", nargs="?", choices=names, help="без имени - оба пути" if two else "без имени - все пути"
    )
    speed.add_argument(
        "--mb", type=int, default=0, help="наибольший объём одного замера, МБ (по умолчанию - из настроек)"
    )
    check = commands.add_parser(
        "check", help="холодный резерв: проверить туннель отдыхающего пути сейчас"
    )
    check.add_argument(
        "path", nargs="?", choices=names,
        help=(
            "без имени - путь, который не несёт трафик"
            if two
            else "без имени - все пути, которые не несут трафик"
        ),
    )
    check.add_argument(
        "--hold", type=int, default=0, help="держать туннель открытым столько секунд"
    )
    args = parser.parse_args(argv)
    if args.command is None:
        args = parser.parse_args(["status"])
    if getattr(args, "minutes", 0) < 0 or getattr(args, "minutes", 0) > 240:
        parser.error("длительность учебного переключения: от 1 до 240 минут")
    if args.command == "works":
        if not 0 <= args.works_minutes <= WORKS_MAX_MINUTES:
            parser.error(f"срок плановых работ: от 1 до {WORKS_MAX_MINUTES} минут")
        if args.path == "off" and args.works_minutes:
            parser.error("срок задаётся вместе с путём: exit-path works primary --minutes 60")
        args.minutes = args.works_minutes
    if not 0 <= getattr(args, "hold", 0) <= 900:
        parser.error("туннель открывается командой не дольше чем на 900 секунд")
    # Адрес проверки по умолчанию отдаёт до 75 МБ за запрос, а на 100 МБ отвечает
    # отказом: объём замера делится на соединения (не больше 50 МБ на каждое).
    if getattr(args, "mb", 0) and not 20 <= args.mb <= 400:
        parser.error("объём замера скорости: от 20 до 400 МБ")
    if cfg is None:
        print(f"Настройки переключателя путей не читаются: {failure}", file=sys.stderr)
        return 2
    if args.command == "status":
        return command_status(cfg, args)
    if args.command == "warp" and args.mode is None:
        return command_warp(cfg, args)
    if args.command == "quarantine" and args.path is None:
        return command_quarantine(cfg, args)
    # Команда, которая открыла бы туннель к адресу в карантине, называет причину
    # отказа: иначе она ответила бы «сервер не отвечает».
    asked = getattr(args, "path", None) or (cfg.reserve if args.command in ("drill", "transport-drill") else "")
    if args.command in ("use", "drill", "transport-drill", "check", "speed") and asked in read_quarantine(cfg):
        print(f"{cfg.label(asked)} в карантине. Сначала: exit-path quarantine off", file=sys.stderr)
        return 1
    # Замер идёт секунды: блокировку переключателя он не берёт, иначе проверки
    # путей на это время остановились бы.
    if args.command == "speed":
        # Холодный резерв: туннель отдыхающего пути закрыт, загрузка через него не
        # пошла бы. Он открывается на время проверки; для этого нужны права root.
        if cfg.cold_standby and os.geteuid() == 0:
            open_for_speed(cfg, [args.path] if args.path else list(cfg.names))
        return command_speed(cfg, args)
    if os.geteuid() != 0:
        print("Команда меняет маршрутизацию и требует прав root.", file=sys.stderr)
        return 2
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    # Служба замера скорости: загрузки идут секунды, блокировку переключателя она
    # не берёт (см. раздел "Скорость пути").
    if args.command == "speed-run":
        return command_speed_run(cfg, args)
    with open(cfg.state_dir / "lock", "w", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if args.command == "tick" else 0))
        except OSError:
            return 0
        handler = {
            "tick": command_tick,
            "use": command_use,
            "auto": command_auto,
            "prefer": command_prefer,
            "works": command_works,
            "drill": command_drill,
            "retest": command_retest,
            "transport-drill": command_transport_drill,
            "check": command_check,
            "warp": command_warp,
            "quarantine": command_quarantine,
        }[args.command]
        return handler(cfg, args)


if __name__ == "__main__":
    raise SystemExit(main())
