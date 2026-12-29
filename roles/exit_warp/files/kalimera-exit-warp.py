#!/usr/bin/env python3
"""Сторож выхода через WARP на EXIT.

Трафик клиентов каскада и запросы резолвера EXIT уходят в интернет не с
собственного адреса сервера, а через туннель до Cloudflare WARP: адрес, с
которым соединяется ENTRY, и адрес, который видят сайты, - разные. Собственный
трафик сервера (SSH, туннель до ENTRY, обновления, Telegram, обмен долями ключа
хранилища) через WARP не идёт никогда.

У WARP два протокола. Основной - WireGuard из ядра. Запасной - MASQUE (HTTP/3
поверх UDP 443): его держит отдельная служба с программой usque, а сторож её
запускает и останавливает. Части серверов Cloudflare на WireGuard не отвечает
совсем: когда полный круг по серверам Cloudflare прошёл без ответа, сторож
переходит на MASQUE. Интерфейс у обоих протоколов называется одинаково, поэтому
таблица маршрутов, правила и межсетевой экран от протокола не зависят.

WARP - сторонняя бесплатная служба, и её отказ не должен останавливать клиентов.
Программа раз в 10 секунд проверяет туннель и решает, куда направить трафик:

  * через WARP - пока качество туннеля не упало ниже порога;
  * напрямую, с собственного адреса сервера, - когда две проверки подряд
    показали задержку данных или туннель не отвечает;
  * обратно через WARP - когда накоплен срок проверок без задержек. Срок
    короткий (90 секунд) и растёт, только если WARP часто уходит в перебои или
    между перебоями бывают короткие затишья: трафик не должен возвращаться в
    туннель, который через минуту снова встанет.

Каждая проверка - три TLS-рукопожатия через туннель с адресами вне сети
Cloudflare. Рукопожатие до 1 секунды - хорошо, 1-2 секунды - наполовину, дольше
или без ответа - плохо. Из проверок складывается оценка качества 0-100, в
которой последние 20 секунд весят половину: одна медленная проверка трафик не
уводит, две подряд - уводят. Свежее рукопожатие WireGuard (у MASQUE - работающая
служба и её интерфейс) и ответ warp=on проверочной страницы Cloudflare нужны
по-прежнему. Если те же адреса не отвечают и напрямую, у сервера нет связи
совсем: тогда ничего не меняется и сообщение не отправляется.

Соединение клиента остаётся на том пути, которым вышло: отметка conntrack
запоминает, ушло оно через WARP или напрямую, и при переключении меняется путь
только новых соединений. Открытые через WARP соединения ждут конца перебоя
две минуты; оставшиеся напрямую переводятся на WARP через 15 минут после
возврата.

Когда трафик идёт напрямую, а WARP не возвращается, сторож переподключает
туннель (WireGuard - другой порт того же сервера Cloudflare, MASQUE - перезапуск
службы) и пробует второй протокол. Протокол, на котором перебои продолжились,
откладывается на 20 минут, при повторе - дольше, до двух часов. Оператор может
закрепить протокол командой exit-warp transport.

Направление новых соединений задают два правила маршрутизации, которые
существуют, только пока трафик идёт через WARP. Интерфейс, таблица маршрутов,
подмена адреса, ограничение MSS и правила отметок остаются всегда.

Мимо WARP, с собственного адреса сервера, всегда выходят две группы
соединений клиентов (ensure_exceptions):

  * к адресам серверов самого каскада: ENTRY, второго EXIT и FRONT. Так
    проверка адреса сервера «из-за рубежа», которую ENTRY ведёт через туннель
    второго пути, приходит к проверяемому EXIT с адреса этого сервера, а не с
    адреса Cloudflare, которому тот не отвечает;
  * к сайтам из списка warp-bypass на ENTRY. Сам список на EXIT не попадает:
    ENTRY ставит пакетам к адресам из него метку DSCP во внутреннем заголовке,
    EXIT по ней выпускает новое соединение напрямую и стирает метку.

Эти правила стоят перед правилами режима и действуют в любом режиме; если они
не создаются, трафик идёт как без них - через WARP или напрямую.

Состояние лежит в /run и после перезагрузки начинается заново. Выбор оператора
(exit-warp off), журнал переключений, протокол, на котором туннель работал в
последний раз, отложенные протоколы и текущий период перебоев хранятся в
/var/lib.
"""

from __future__ import annotations

import argparse
import math
import traceback
import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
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

CONFIG_PATH = Path("/etc/kalimera-exit-warp/config.json")
IPTABLES = ("iptables", "-w", "10")
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
KEY_PATTERN = re.compile(r"^[A-Za-z0-9+/]{43}=$")
# Режимы: starting - после запуска, WARP ещё не включался; warp - трафик идёт
# через WARP; direct - напрямую после отказа; off - напрямую по выбору оператора;
# unregistered - сервер не зарегистрирован в WARP.
MODES = ("starting", "warp", "direct", "off", "unregistered")
EVENTS_KEPT = 50
# Версия логики выбора пути в состоянии: 2 - оценка качества, срок проверки со
# штрафом, соединения остаются на своём пути. Состояние без этого поля записано
# прежней программой и переводится при чтении.
LOGIC_VERSION = 2
# Отметки соединений клиентов в conntrack: каким путём соединение вышло в
# интернет. 0x300000 под той же маской - соединение по списку warp-bypass: оно
# всегда идёт напрямую, и переключения WARP его не обрывают.
MARK_WARP = 0x100000
MARK_DIRECT = 0x200000
MARK_BYPASS = 0x300000
MARK_MASK = 0x300000
PATH_MARKS = {"warp": MARK_WARP, "direct": MARK_DIRECT}
# Цепочка mangle, которая узнаёт соединения по списку warp-bypass по метке DSCP
# от ENTRY. Переход в неё - из PREROUTING для пакетов из туннеля до ENTRY.
BYPASS_CHAIN = "KALIMERA-WARP-BYPASS"
# Сколько самое большее адресов серверов каскада выходит мимо WARP.
SERVICE_ADDRESSES_MAX = 64
# Сколько секунд самое большее весит одна проверка в оценке качества и в
# накопленном сроке: проверка после пропущенного запуска таймера говорит об
# одном моменте, а не обо всём перерыве.
QUALITY_STEP_MAX = 10
CREDIT_STEP_MAX = 15
# Столько проверок с задержкой подряд - настоящий перебой: он уводит трафик и
# отделяет одно затишье от другого.
REAL_STALL_TICKS = 2
# Сколько последних проверок хранится в состоянии: шесть минут.
SAMPLES_KEPT = 36
# Уходы с WARP за этот срок считаются повторными.
DEPARTURE_WINDOW = 3600
# Пределы значений, прочитанных из состояния.
PENALTY_MAX = 50000
LULLS_KEPT = 50
STATE_MAX_AGE = 86400
# Во сколько раз самое большее замедляется перебор серверов Cloudflare, когда
# не отвечает ни один: при шаге в 4 проверки по 10 секунд это около 11 минут.
ROTATE_SLOWDOWN_LIMIT = 16
# Неотправленное сообщение повторяется при следующих проверках не дольше этого.
NOTICE_KEEP_SECONDS = 6 * 3600
NOTICES_KEPT = 4
# Пауза перед повтором неотправленного сообщения: первая и наибольшая. Отправка
# идёт внутри проверки и ждёт Telegram до notice_timeout секунд, а таймер считает
# период от конца проверки. Повтор на каждой проверке удваивал её период на всё
# время недоступности Telegram: уход с неисправного WARP занимал до 40 секунд
# вместо 14-24, на которые рассчитан порог переключателя путей на ENTRY.
NOTICE_RETRY_SECONDS = 60
NOTICE_RETRY_MAX_SECONDS = 600
# Код отправителя «задержано»: идут плановые работы. Он отвечает сразу, не дожидаясь
# Telegram, поэтому такое сообщение пробуется на каждой проверке и уходит первой же
# проверкой после работ.
NOTICE_HELD_CODE = 75
# Состояние старше этого срока значит, что сторож не работает.
STALE_SECONDS = 180
# Протоколы туннеля WARP: WireGuard из ядра и MASQUE, который держит usque.
TRANSPORTS = ("wireguard", "masque")
TRANSPORT_TITLES = {"wireguard": "WireGuard", "masque": "MASQUE"}
# Учётная запись, на которой работает WireGuard: consumer - обычная бесплатная
# регистрация WARP (wgcf), zerotrust - устройство организации Cloudflare Zero
# Trust владельца. MASQUE всегда на обычной регистрации: когда WireGuard через
# Zero Trust не отвечает, сторож переходит на MASQUE и потом возвращается.
ACCOUNTS = ("consumer", "zerotrust")
ACCOUNT_TITLES = {"consumer": "обычная регистрация WARP", "zerotrust": "Zero Trust"}
# Сведения ядра об интерфейсах: вид интерфейса и счётчики байт.
SYSFS_NET = Path("/sys/class/net")


class Config:
    def __init__(self, document: dict) -> None:
        self.node = str(document.get("node", "EXIT"))
        # «основной EXIT» или «резервный EXIT»; пусто, если EXIT в каскаде один.
        self.server_label = str(document.get("server_label", ""))
        self.interface = str(document["interface"])
        self.table = int(document["table"])
        # Четыре приоритета подряд: два постоянных правила и два переключаемых.
        self.rule_priority = int(document["rule_priority"])
        # Метка DSCP, которой ENTRY отмечает пакеты к сайтам из списка
        # warp-bypass; 0 - обхода нет. Значение одно с entry_warp_bypass_dscp.
        self.bypass_dscp = int(document.get("bypass_dscp", 0))
        # Адреса серверов каскада (ENTRY, второй EXIT, FRONT): соединения клиентов
        # и проверки ENTRY к ним выходят напрямую, мимо WARP.
        self.service_addresses = sorted({
            str(ipaddress.IPv4Address(str(item))) for item in document.get("service_addresses", [])
        })
        self.listen_port = int(document["listen_port"])
        self.profile_path = Path(document["profile_path"])
        # Учётная запись WireGuard по настройкам deploy; команда exit-warp account
        # выбирает другую до следующей такой команды.
        self.account = str(document.get("wireguard_account", "consumer"))
        self.zerotrust_profile_path = Path(
            document.get("zerotrust_profile_path", "/etc/kalimera-warp/zerotrust.conf")
        )
        # Имя организации Zero Trust: только для exit-warp status.
        self.zerotrust_team = str(document.get("zerotrust_team", ""))
        self.transit_interface = str(document["transit_interface"])
        self.transit_subnet = str(ipaddress.ip_network(str(document["transit_subnet"])))
        self.peer_address = str(document.get("peer_address", ""))
        # Пользователь резолвера EXIT; пусто, если резолвер не установлен.
        self.resolver_user = str(document.get("resolver_user", ""))
        self.mtu = int(document.get("mtu", 1280))
        self.mss = int(document.get("mss", self.mtu - 40))
        self.keepalive = int(document.get("keepalive", 25))
        self.handshake_max_age = int(document.get("handshake_max_age", 180))
        self.trace_hosts = [str(item) for item in document.get("trace_hosts", ["1.1.1.1", "1.0.0.1"])]
        self.trace_timeout = float(document.get("trace_timeout", 6))
        # Сколько секунд верить прежнему ответу проверочной страницы, пока
        # остальные проверки проходят. 0 - спрашивать каждый раз.
        self.trace_interval = int(document.get("trace_interval", 0))
        self.targets = [(str(host), int(port)) for host, port in document["probe_targets"]]
        self.quorum = int(document.get("probe_quorum", 2))
        self.probe_timeout = float(document.get("probe_timeout", 4))
        # TLS-рукопожатие дольше этого через туннель не считается ответом: данные
        # идут, но с задержкой, при которой сайты у клиентов открываются секундами.
        self.probe_slow = float(document.get("probe_slow", min(2.0, self.probe_timeout)))
        # Рукопожатие не дольше этого - хорошее; от него до probe_slow - весит
        # половину; дольше probe_slow или без ответа - плохое.
        self.probe_good = float(document.get("probe_good", min(1.0, self.probe_slow)))
        # Сколько проверок подряд без ответа туннеля (нет рукопожатия, нет ни
        # одного соединения, запросы мимо WARP) уводят трафик сразу, вместе с
        # соединениями через WARP.
        self.fail_threshold = int(document.get("fail_threshold", 2))
        # Оценка качества 0-100: половину веса несут последние quality_half_life
        # секунд. Ниже quality_leave трафик уходит с WARP; вернуться можно с
        # оценкой не ниже quality_return.
        self.quality_half_life = float(document.get("quality_half_life", 20))
        self.quality_leave = float(document.get("quality_leave", 55))
        self.quality_return = float(document.get("quality_return", 90))
        # Срок проверок без задержек до возврата: hold_base секунд, плюс
        # hold_slope секунды за каждое очко штрафа сверх одного ухода, не больше
        # hold_max. Каждый уход с WARP добавляет протоколу penalty_step очков,
        # штраф убывает вдвое за penalty_half_life секунд.
        self.hold_base = int(document.get("hold_base", 90))
        self.hold_slope = float(document.get("hold_slope", 0.06))
        self.hold_max = int(document.get("hold_max", 600))
        self.penalty_step = int(document.get("penalty_step", 1000))
        self.penalty_half_life = int(document.get("penalty_half_life", 900))
        # Затишье между перебоями короче lull_max секунд за последние
        # lull_window секунд растягивает срок до lull_factor его длин: трафик не
        # возвращается в туннель, который вот-вот снова встанет.
        self.lull_factor = float(document.get("lull_factor", 1.5))
        self.lull_max = int(document.get("lull_max", 180))
        self.lull_window = int(document.get("lull_window", 1800))
        # Первое включение после запуска сервера и после exit-warp on.
        self.start_seconds = int(document.get("start_seconds", 60))
        # Сколько секунд соединения через WARP ждут конца перебоя после ухода с
        # WARP; через сколько секунд после возврата соединения, оставшиеся на
        # прямом выходе, переводятся на WARP (0 - не переводить).
        self.drain_seconds = int(document.get("drain_seconds", 120))
        self.direct_linger_seconds = int(document.get("direct_linger_seconds", 0))
        # Переподключение туннеля, пока трафик идёт напрямую, а перебои
        # продолжаются: через столько секунд после ухода и после каждого
        # предыдущего переподключения; последний срок повторяется.
        self.redial_schedule = [int(item) for item in document.get("redial_schedule", [120, 300, 900, 1800])]
        self.redial_verify_ticks = int(document.get("redial_verify_ticks", 3))
        # Проба второго протокола: через столько секунд на прямом выходе, через
        # меньший срок - при втором уходе за час. Протокол, на котором перебои
        # продолжились, откладывается на transport_backoff_seconds, при повторе
        # вдвое дольше, до transport_backoff_max_seconds; отсрочки снимаются
        # после transport_backoff_reset_seconds через WARP без ухода.
        self.transport_trial_seconds = int(document.get("transport_trial_seconds", 300))
        self.transport_trial_soon_seconds = int(document.get("transport_trial_soon_seconds", 120))
        self.transport_backoff_seconds = int(document.get("transport_backoff_seconds", 1200))
        self.transport_backoff_max_seconds = int(document.get("transport_backoff_max_seconds", 7200))
        self.transport_backoff_reset_seconds = int(document.get("transport_backoff_reset_seconds", 7200))
        # Сообщения о перебоях: период перебоев кончается после
        # episode_calm_seconds через WARP без ухода. Первое сообщение - когда за
        # период трафик шёл напрямую notice_direct_seconds секунд или ушёл с WARP
        # notice_departures раз; напоминание - раз в notice_reminder_seconds; не
        # больше notice_daily_cap сообщений за сутки.
        self.episode_calm_seconds = int(document.get("episode_calm_seconds", 1800))
        self.notice_direct_seconds = int(document.get("notice_direct_seconds", 600))
        self.notice_departures = int(document.get("notice_departures", 3))
        self.notice_reminder_seconds = int(document.get("notice_reminder_seconds", 21600))
        self.notice_daily_cap = int(document.get("notice_daily_cap", 6))
        self.notice_timeout = int(document.get("notice_timeout", 10))
        # Настройки прежней логики: в файле они могут остаться от прежней роли.
        self.obsolete = [
            key for key in ("recover_seconds", "recover_max_seconds") if key in document
        ] + (["masque.give_up_seconds"] if isinstance(document.get("masque"), dict)
             and "give_up_seconds" in document["masque"] else [])
        self.endpoint_ports = [int(port) for port in document.get("endpoint_ports", [2408, 500, 1701, 4500])]
        self.endpoint_rotate_ticks = int(document.get("endpoint_rotate_ticks", 4))
        # Другие адреса серверов Cloudflare: их пробуют, когда адрес из профиля
        # не отвечает на рукопожатие.
        self.endpoint_addresses = [
            str(ipaddress.IPv4Address(str(item))) for item in document.get("endpoint_addresses", [])
        ]
        # Серверы Cloudflare для WireGuard через Zero Trust: у него своя сеть
        # адресов (162.159.193.0/24 по документации Cloudflare), адреса обычной
        # регистрации ему не отвечают.
        self.zerotrust_endpoint_addresses = [
            str(ipaddress.IPv4Address(str(item))) for item in document.get("zerotrust_endpoint_addresses", [])
        ]
        self.state_dir = Path(document["state_dir"])
        self.data_dir = Path(document["data_dir"])
        self.notify_command = [str(item) for item in document.get("notify_command", [])]
        # Запасной протокол WARP. Без этого раздела сторож знает только WireGuard.
        masque = document.get("masque") or {}
        if not isinstance(masque, dict):
            raise ValueError("настройки MASQUE заданы неверно")
        self.masque_enabled = bool(masque.get("enabled", False))
        self.masque_binary = Path(masque.get("binary", "/usr/local/libexec/kalimera/usque"))
        self.masque_config = Path(masque.get("config", "/etc/kalimera-warp/usque.json"))
        self.masque_unit = str(masque.get("unit", "kalimera-exit-warp-masque.service"))
        self.masque_unit_dir = Path(masque.get("unit_dir", "/etc/systemd/system"))
        self.masque_port = int(masque.get("port", 443))
        # Как редко сторож пробует WireGuard, когда не отвечают оба протокола.
        self.masque_retry_wireguard = int(masque.get("retry_wireguard_seconds", 21600))
        # Возврат с исправного MASQUE на WireGuard. MASQUE - запасной протокол:
        # его туннель держит программа, а не ядро, и он заметно медленнее. Пока
        # трафик идёт через MASQUE, сторож проверяет WireGuard на отдельном
        # служебном интерфейсе, не трогая трафик: через return_after_seconds
        # после перехода, раз в return_probe_interval_seconds. Когда WireGuard
        # return_hold_seconds подряд отвечает без задержек, трафик возвращается
        # на него: в затишье (трафик через туннель не больше return_quiet_kbps)
        # либо через return_wait_seconds ожидания затишья. Неудачная проверка
        # и скорый новый уход с WireGuard откладывают следующую: вдвое дольше,
        # до return_backoff_max_seconds.
        self.masque_return_enabled = bool(masque.get("return_enabled", True))
        self.masque_return_after = int(masque.get("return_after_seconds", 1800))
        self.masque_return_hold = int(masque.get("return_hold_seconds", 900))
        self.masque_return_interval = int(masque.get("return_probe_interval_seconds", 30))
        self.masque_return_backoff_max = int(masque.get("return_backoff_max_seconds", 21600))
        self.masque_return_quiet_kbps = int(masque.get("return_quiet_kbps", 1000))
        self.masque_return_wait = int(masque.get("return_wait_seconds", 3600))
        self.masque_return_interface = str(masque.get("return_interface", f"{self.interface[:12]}-wg"))
        self.masque_return_table = int(masque.get("return_table", self.table + 1))
        # Постоянный UDP-порт служебного интерфейса: server-audit знает и его.
        self.masque_return_listen_port = int(masque.get("return_listen_port", self.listen_port + 1))
        if not re.fullmatch(r"[A-Za-z0-9@_.-]{1,200}\.service", self.masque_unit):
            raise ValueError("имя службы MASQUE задано неверно")
        if self.masque_retry_wireguard < 1 or not 1 <= self.masque_port <= 65535:
            raise ValueError("сроки и порт MASQUE должны быть положительными")
        if (
            self.masque_return_after < 1 or self.masque_return_hold < 1 or self.masque_return_interval < 1
            or self.masque_return_backoff_max < self.masque_return_after
            or self.masque_return_quiet_kbps < 0 or self.masque_return_wait < 0
        ):
            raise ValueError("сроки возврата с MASQUE на WireGuard заданы неверно")
        if (
            not re.fullmatch(r"[a-z][a-z0-9_-]{0,14}", self.masque_return_interface)
            or self.masque_return_interface in (self.interface, self.transit_interface)
            or self.masque_return_table == self.table or not 1 <= self.masque_return_table <= 2147483647
            or not 1 <= self.masque_return_listen_port <= 65535
            or self.masque_return_listen_port == int(document["listen_port"])
        ):
            raise ValueError("служебный интерфейс, таблица или порт проверки WireGuard заданы неверно")
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,14}", self.interface):
            raise ValueError("имя интерфейса WARP задано неверно")
        if not self.targets or not 1 <= self.quorum <= len(self.targets):
            raise ValueError("число проверочных адресов меньше требуемого числа ответов")
        if not 0 < self.probe_slow <= self.probe_timeout:
            raise ValueError("предел TLS-рукопожатия должен быть положительным и не больше тайм-аута проверки")
        if not 0 < self.probe_good <= self.probe_slow:
            raise ValueError("порог быстрого TLS-рукопожатия должен быть положительным и не больше предела")
        if self.fail_threshold < 1 or self.start_seconds < 0:
            raise ValueError("пороги переключения должны быть положительными")
        if not 0 < self.quality_leave < self.quality_return <= 100 or self.quality_half_life <= 0:
            raise ValueError("пороги качества WARP: 0 < ухода < возврата <= 100")
        if not 1 <= self.hold_base <= self.hold_max <= 3600 or self.hold_slope < 0:
            raise ValueError("срок проверки до возврата на WARP задан неверно")
        if self.penalty_step < 1 or self.penalty_half_life < 1:
            raise ValueError("штраф за уход с WARP задан неверно")
        if self.lull_factor < 1 or self.lull_max < 0 or self.lull_window < 1:
            raise ValueError("учёт затиший между перебоями задан неверно")
        if self.drain_seconds < 0 or self.direct_linger_seconds < 0:
            raise ValueError("сроки соединений при переключении должны быть неотрицательными")
        if not self.redial_schedule or any(item < 1 for item in self.redial_schedule) \
                or self.redial_schedule != sorted(self.redial_schedule) or self.redial_verify_ticks < 1:
            raise ValueError("сроки переподключения WARP должны быть положительными и по возрастанию")
        if (
            self.transport_trial_seconds < 1 or self.transport_trial_soon_seconds < 1
            or not 1 <= self.transport_backoff_seconds <= self.transport_backoff_max_seconds
            or self.transport_backoff_reset_seconds < 1
        ):
            raise ValueError("сроки смены протокола WARP заданы неверно")
        if (
            self.episode_calm_seconds < 1 or self.notice_direct_seconds < 1 or self.notice_departures < 1
            or self.notice_reminder_seconds < 1 or self.notice_daily_cap < 1 or self.notice_timeout < 1
        ):
            raise ValueError("сроки сообщений о перебоях WARP заданы неверно")
        if self.rule_priority < 5:
            raise ValueError(
                "приоритет правил WARP должен быть не меньше 5: перед ним стоят правила служебных адресов, "
                "обхода WARP и отметок"
            )
        if not 0 <= self.bypass_dscp <= 63:
            raise ValueError("метка DSCP обхода WARP должна быть от 0 до 63")
        if len(self.service_addresses) > SERVICE_ADDRESSES_MAX:
            raise ValueError(f"служебных адресов каскада больше {SERVICE_ADDRESSES_MAX}")
        if not 1 <= self.listen_port <= 65535 or not self.endpoint_ports:
            raise ValueError("порты туннеля WARP заданы неверно")
        if self.account not in ACCOUNTS:
            raise ValueError("учётная запись WireGuard задана неверно: consumer или zerotrust")
        if not re.fullmatch(r"[A-Za-z0-9-]{0,63}", self.zerotrust_team):
            raise ValueError("имя организации Zero Trust задано неверно")

    @property
    def operator_file(self) -> Path:
        return self.data_dir / "operator"

    @property
    def events_file(self) -> Path:
        return self.data_dir / "events.json"

    @property
    def endpoint_file(self) -> Path:
        """Сервер Cloudflare, на котором туннель работал в последний раз."""
        return self.data_dir / "endpoint"

    def endpoint_path(self, account: str) -> Path:
        """То же для учётной записи: у Zero Trust свои серверы Cloudflare."""
        return self.endpoint_file if account != "zerotrust" else self.data_dir / "endpoint-zerotrust"

    @property
    def account_file(self) -> Path:
        """Учётная запись WireGuard, выбранная командой exit-warp account; файла нет - из настроек."""
        return self.data_dir / "account"

    @property
    def account_reported_file(self) -> Path:
        """О каком замечании про учётную запись Zero Trust уже ушло сообщение."""
        return self.data_dir / "account-reported"

    @property
    def reported_file(self) -> Path:
        """О какой причине, по которой WARP не настраивается, уже ушло сообщение."""
        return self.data_dir / "reported"

    @property
    def transport_file(self) -> Path:
        """Протокол, на котором трафик шёл через WARP в последний раз."""
        return self.data_dir / "transport"

    @property
    def transport_pin_file(self) -> Path:
        """Протокол, закреплённый командой exit-warp transport; файла нет - выбор автоматический."""
        return self.data_dir / "transport-pin"

    @property
    def degradation_file(self) -> Path:
        """Почему работает MASQUE, отложенные протоколы, период перебоев и счёт сообщений за сутки."""
        return self.data_dir / "degradation.json"

    @property
    def transport_reported_file(self) -> Path:
        """О каком событии с протоколами уже ушло сообщение: masque или nothing."""
        return self.data_dir / "transport-reported"

    @property
    def priorities(self) -> list[int]:
        return [self.rule_priority + offset for offset in range(4)]

    @property
    def sticky_priorities(self) -> list[int]:
        """Два правила отметок соединений: прямо перед четырьмя основными."""
        return [self.rule_priority - 2, self.rule_priority - 1]

    @property
    def service_priority(self) -> int:
        """Правила адресов серверов каскада: раньше всех правил сторожа."""
        return self.rule_priority - 4

    @property
    def bypass_priority(self) -> int:
        """Правило соединений по списку warp-bypass: перед правилами отметок."""
        return self.rule_priority - 3

    @property
    def return_priority(self) -> int:
        """Правило проверок через служебный интерфейс WireGuard: сразу за четырьмя основными."""
        return self.rule_priority + 4


def load_config(path: Path = CONFIG_PATH) -> Config:
    return Config(json.loads(path.read_text(encoding="utf-8")))


def run(argv: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        return subprocess.CompletedProcess(argv, 1, "", str(error))


def log(message: str) -> None:
    logger = shutil.which("logger")
    if logger:
        run([logger, "-t", "kalimera-exit-warp", message])


def atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8")
    os.chmod(temporary, mode)
    os.replace(temporary, path)


# --- Состояние, выбор оператора и журнал переключений ---


def empty_backoff() -> dict:
    # answered - отложенный протокол отвечал, только с перебоями: молчащий
    # протокол его не держит (trial_due).
    return {name: {"until": 0, "len": 0, "answered": False} for name in TRANSPORTS}


def empty_return() -> dict:
    """Возврат с MASQUE на WireGuard (follow_return).

    phase: '' - проверка не идёт, probing - WireGuard проверяется на служебном
    интерфейсе, ready - он отвечает без задержек нужный срок, сторож ждёт
    затишья. until и len - отсрочка следующей проверки и её нынешняя длина.
    """
    return {
        "phase": "", "until": 0, "len": 0, "step": 0,
        "started": None, "probed_at": None, "clean_since": None, "ready_at": None,
        # Сервер Cloudflare, к которому подключён служебный интерфейс.
        "target": "",
        # Когда трафик в последний раз возвращён на WireGuard и сообщено ли об этом.
        "returned_at": None, "announce": False,
        # Чем кончилась прошлая проверка: строка для exit-warp status.
        "note": "",
        # Счётчик байт туннеля MASQUE на прошлой проверке, скорость трафика
        # через него и сколько проверок подряд она не выше порога затишья.
        "bytes": None, "bytes_at": None, "kbps": None, "quiet": 0,
        # У WireGuard новая регистрация или учётная запись: проверять его можно
        # сразу, не дожидаясь срока на MASQUE (switch_profile).
        "soon": False,
    }


def clean_return(value, cfg: Config, now: int) -> dict:
    """То же из сохранённого состояния: неверные значения заменяются безопасными."""
    result = empty_return()
    if not isinstance(value, dict):
        return result
    phase = value.get("phase")
    result["phase"] = phase if phase in ("probing", "ready") else ""
    result["until"] = int(max(0.0, min(float(now + cfg.masque_return_backoff_max), number(value.get("until")))))
    result["len"] = int(max(0.0, min(float(cfg.masque_return_backoff_max), number(value.get("len")))))
    result["step"] = int(max(0.0, min(1000.0, number(value.get("step")))))
    for key in ("started", "probed_at", "clean_since", "ready_at", "returned_at", "bytes_at"):
        result[key] = stamp(value.get(key), now)
    result["announce"] = value.get("announce") is True
    result["soon"] = value.get("soon") is True
    result["note"] = str(value.get("note") or "")[:300]
    target = str(value.get("target") or "")
    result["target"] = target if re.fullmatch(r"[0-9.]{7,15}:[0-9]{1,5}", target) else ""
    counted = value.get("bytes")
    result["bytes"] = counted if isinstance(counted, int) and not isinstance(counted, bool) and counted >= 0 else None
    rate = value.get("kbps")
    if isinstance(rate, (int, float)) and not isinstance(rate, bool) and rate >= 0:
        result["kbps"] = round(float(rate), 1)
    result["quiet"] = int(max(0.0, min(1000.0, number(value.get("quiet")))))
    if result["phase"] and result["started"] is None:
        result["phase"] = ""
    return result


def empty_state(cfg: Config, now: int) -> dict:
    remembered = remembered_degradation(cfg, now)
    return {
        "logic": LOGIC_VERSION,
        "mode": "starting",
        "since": now,
        "reason": "",
        # Проверок подряд с задержкой или без ответа туннеля.
        "fail": 0,
        # Поля прежней логики: их пишет и эта программа, чтобы прежняя версия
        # после отката прочла разумное состояние. healthy_since - начало
        # накопленного срока, recover_seconds - нынешний срок проверки.
        "healthy_since": None,
        "recover_seconds": cfg.hold_base,
        "last_fallback": None,
        "checked": None,
        "checks": {},
        "trace": {"value": "", "at": 0},
        "problem": "",
        "configured": "",
        "endpoint": {"index": 0, "stale_ticks": 0, "address": "", "chosen": False, "steps": 0, "count": 0},
        "notices": [],
        "notified": "",
        # Протокол туннеля. После перезагрузки - тот, на котором WARP работал.
        "transport": remembered_transport(cfg),
        # С какого времени нынешний протокол не даёт исправного туннеля.
        "unanswered_since": None,
        # Какой протокол за свою попытку не ответил ни разу. Оба сразу - «ничего не отвечает».
        "wireguard_silent": False,
        "masque_silent": False,
        "nothing_answers": False,
        # Когда сторож ушёл с WireGuard, который не ответил ни разу.
        "wireguard_tried": None,
        # Уходы с WARP по протоколам за последний час (прежнее поле, то же значение).
        "degraded": {"wireguard": [], "masque": []},
        # Почему работает MASQUE: silent - WireGuard не ответил, slow - работал с
        # перебоями, operator - выбран командой exit-warp transport.
        "masque_reason": remembered.get("masque_reason", ""),
        # Прежняя шестичасовая пауза смены протокола: больше не ставится, поле
        # пишется пустым, чтобы прежняя версия после отката её не соблюдала.
        "degraded_both": None,
        # --- логика 2 ---
        # Оценка качества 0-100 по протоколам; свежий туннель начинает с нуля.
        "quality": {name: 0.0 for name in TRANSPORTS},
        # Накопленные секунды проверок без задержек, пока трафик идёт напрямую.
        "credit": 0,
        # Штраф за уходы с WARP по протоколам; at - когда он пересчитан.
        "penalty": {"wireguard": 0.0, "masque": 0.0, "at": now},
        "departures": {name: [] for name in TRANSPORTS},
        # Проверок подряд без ответа туннеля.
        "hard_run": 0,
        # Затишья между перебоями: [когда кончилось, сколько длилось].
        "lulls": [],
        "clean_since": None,
        "stall_since": None,
        "last_sample_at": None,
        # Последняя проверка без связи у сервера: часы проб стоят.
        "frozen_at": None,
        # Есть ли соединения клиентов, открытые через WARP, пока трафик идёт
        # напрямую; до какого времени они ждут конца нынешнего перебоя.
        "warp_flows": False,
        "drain_until": None,
        # Могут ли быть соединения клиентов без отметки: открытые до правил
        # отметок (прежней программой или до первого включения WARP).
        "unmarked_flows": True,
        # Когда соединения, оставшиеся напрямую, переводятся на WARP.
        "linger_at": None,
        # С какого времени нынешний протокол пробуется на прямом выходе.
        "attempt_since": None,
        # С какого момента проверки вне WARP идут без единой чистой (decide).
        "unclean_since": None,
        # Ответил ли протокол хоть раз за эту попытку.
        "attempt_answered": False,
        # Второй уход за час: второй протокол пробуется раньше.
        "switch_soon": False,
        # Сколько секунд длился последний отрезок через WARP перед уходом и на
        # каком протоколе: протокол, долго работавший перед перебоем, при пробе
        # другого откладывается на обычный срок, а не на удвоенный.
        "warp_span": 0,
        "warp_span_transport": "",
        # skip - сколько портов подряд не помогли: следующий шаг пропускает их.
        "redial": {"at": None, "step": 0, "count": 0, "prev": "", "verifying": 0, "verify_hard": 0,
                   "forced": False, "what": "", "before": None, "measure_at": None, "skip": 0},
        "samples": [],
        # Держатся ли соединения своего пути: проверяется один раз после запуска.
        "sticky": {"checked": False, "ok": False, "reason": "", "retry": False},
        # Действуют ли правила мимо WARP: служебные адреса и список warp-bypass.
        "exceptions": {"ok": True, "reason": ""},
        "logic_error": "",
        # О какой ошибке решения уже ушло сообщение.
        "notified_error": "",
        "notified_error_at": None,
        "obsolete_noted": "",
        # Отложенные протоколы, период перебоев и счёт сообщений за сутки
        # переживают перезагрузку: они же лежат в /var/lib.
        "backoff": remembered.get("backoff", empty_backoff()),
        "episode": remembered.get("episode"),
        "notices_day": remembered.get("notices_day", {"day": "", "count": 0, "dropped": 0}),
        "transport_line": remembered.get("transport_line", {name: 0 for name in TRANSPORTS}),
        "wg_return": empty_return(),
        # Учётная запись, на которой настроен WireGuard, и почему не та, что
        # выбрана (профиль Zero Trust не найден или не читается).
        "account": "consumer",
        "account_note": "",
        # Какая регистрация настроена у WireGuard (profile_identity).
        "profile_id": "",
    }


MASQUE_REASONS = ("", "silent", "slow", "operator")
EPISODE_KEYS = {
    "start": int, "departures": int, "direct_seconds": int, "degraded_seconds": int, "opened": bool,
    "last_reminder": int, "transport_at_start": str, "transports": list, "reason": str, "hard": bool,
    "from_warp": bool,
}


def clean_episode(value, now: int, live: bool = False) -> dict | None:
    """Период перебоев из состояния или /var/lib; None, если его нет или он испорчен.

    Срок давности в неделю - только для записи из /var/lib после перезагрузки.
    Период из рабочего состояния (live) не устаревает: на сервере, где WARP не
    работает дольше недели, напоминания прекращались на седьмой день, а сообщение
    о восстановлении не приходило вовсе.
    """
    if not isinstance(value, dict):
        return None
    episode: dict = {}
    for key, kind in EPISODE_KEYS.items():
        item = value.get(key)
        if kind is int and (not isinstance(item, int) or isinstance(item, bool)):
            item = 0
        elif kind is not int and not isinstance(item, kind):
            item = kind()
        episode[key] = item
    if not 0 < episode["start"] <= now or (not live and now - episode["start"] > 7 * STATE_MAX_AGE):
        return None
    episode["transports"] = [name for name in episode["transports"] if name in TRANSPORTS][:4]
    if episode["transport_at_start"] not in TRANSPORTS:
        episode["transport_at_start"] = "wireguard"
    for key in ("departures", "direct_seconds", "degraded_seconds"):
        episode[key] = max(0, min(int(episode[key]), (366 if live else 7) * STATE_MAX_AGE))
    return episode


def clean_backoff(value, cfg: Config | None = None) -> dict:
    result = empty_backoff()
    if not isinstance(value, dict):
        return result
    limit = cfg.transport_backoff_max_seconds if cfg is not None else 7200
    for name in TRANSPORTS:
        item = value.get(name)
        if isinstance(item, dict):
            until, length = item.get("until"), item.get("len")
            if isinstance(until, int) and not isinstance(until, bool):
                result[name]["until"] = max(0, until)
            if isinstance(length, int) and not isinstance(length, bool):
                result[name]["len"] = max(0, min(length, limit))
            result[name]["answered"] = item.get("answered") is True
    return result


def remembered_degradation(cfg: Config, now: int | None = None) -> dict:
    """Что лежит в /var/lib: причина MASQUE, отсрочки протоколов, период перебоев, счёт сообщений."""
    now = int(time.time()) if now is None else now
    try:
        document = json.loads(cfg.degradation_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(document, dict):
        return {}
    result: dict = {}
    if document.get("masque_reason") in MASQUE_REASONS:
        result["masque_reason"] = document["masque_reason"]
    result["backoff"] = clean_backoff(document.get("backoff"), cfg)
    both = document.get("degraded_both")
    if isinstance(both, int) and not isinstance(both, bool) and 0 <= now - both < 2 * 3600:
        # Прежняя программа поставила шестичасовую паузу после перебоев MASQUE и
        # вернулась на WireGuard: теперь это отсрочка MASQUE.
        masque = result["backoff"]["masque"]
        masque["until"] = max(masque["until"], both + cfg.transport_backoff_seconds)
        masque["len"] = max(masque["len"], min(2 * cfg.transport_backoff_seconds, cfg.transport_backoff_max_seconds))
        # Пауза ставилась за перебои MASQUE, а не за молчание: MASQUE отвечал.
        masque["answered"] = True
    episode = clean_episode(document.get("episode"), now)
    if episode is not None:
        result["episode"] = episode
    day = document.get("notices_day")
    if isinstance(day, dict) and isinstance(day.get("day"), str):
        result["notices_day"] = {
            "day": day["day"][:10],
            "count": max(0, int(day.get("count") or 0)) if isinstance(day.get("count"), int) else 0,
            "dropped": max(0, int(day.get("dropped") or 0)) if isinstance(day.get("dropped"), int) else 0,
        }
    line = document.get("transport_line")
    if isinstance(line, dict):
        result["transport_line"] = {
            name: line[name] if isinstance(line.get(name), int) and not isinstance(line.get(name), bool) else 0
            for name in TRANSPORTS
        }
    return result


def degradation_document(state: dict) -> dict:
    episode = state.get("episode")
    if isinstance(episode, dict):
        # Счётчики секунд записываются с точностью до минуты: файл в /var/lib
        # не переписывается при каждой проверке.
        episode = dict(episode)
        for key in ("direct_seconds", "degraded_seconds"):
            episode[key] = int(episode.get(key) or 0) // 60 * 60
    return {
        "masque_reason": state.get("masque_reason") or "",
        "degraded_both": None,
        "backoff": state.get("backoff") or empty_backoff(),
        "episode": episode,
        "notices_day": state.get("notices_day") or {"day": "", "count": 0, "dropped": 0},
        "transport_line": state.get("transport_line") or {name: 0 for name in TRANSPORTS},
    }


def remember_degradation(cfg: Config, state: dict) -> None:
    """Записать в /var/lib то, что должно пережить перезагрузку; без изменений файл не трогается."""
    document = degradation_document(state)
    try:
        if json.loads(cfg.degradation_file.read_text(encoding="utf-8")) == document:
            return
    except (OSError, ValueError):
        pass
    try:
        cfg.data_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_write(cfg.degradation_file, json.dumps(document, ensure_ascii=False) + "\n")
    except OSError as error:
        log(f"отметка о перебоях WARP не записана: {error}")


def number(value, default: float = 0.0) -> float:
    """Число из состояния: bool, строки и NaN не считаются."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return default
    return float(value)


def stamp(value, now: int) -> int | None:
    """Отметка времени из состояния: в пределах последних суток, иначе «не было»."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if now - STATE_MAX_AGE <= value <= now + 1 else None


def future_stamp(value, now: int, limit: int) -> int | None:
    """Отметка времени в будущем, не дальше limit секунд."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if now - STATE_MAX_AGE <= value <= now + limit else None


def migrate_v1(cfg: Config, state: dict, saved: dict, now: int) -> None:
    """Состояние прежней программы: оценка, накопленный срок и штраф из её полей."""
    transport = state["transport"]
    state["quality"] = {name: 0.0 for name in TRANSPORTS}
    state["quality"][transport] = 100.0 if state["mode"] == "warp" else 0.0
    healthy = stamp(saved.get("healthy_since"), now)
    state["credit"] = min(now - healthy, cfg.hold_base) if healthy is not None else 0
    recover = number(saved.get("recover_seconds"), 300)
    penalty = cfg.penalty_step * math.log2(recover / 300) if recover > 300 else 0.0
    last = stamp(saved.get("last_fallback"), now)
    if last is not None and penalty > 0:
        penalty *= 2 ** (-(now - last) / cfg.penalty_half_life)
    state["penalty"] = {name: 0.0 for name in TRANSPORTS}
    state["penalty"][transport] = min(penalty, PENALTY_MAX)
    state["penalty"]["at"] = now
    state["departures"] = {name: list(state["degraded"].get(name, [])) for name in TRANSPORTS}
    if state["mode"] in ("direct", "starting"):
        state["attempt_since"] = last if last is not None else now
    # Прежняя программа при каждом переходе забывала все соединения: открытые
    # через WARP есть, только если трафик сейчас идёт через WARP.
    state["warp_flows"] = state["mode"] == "warp"
    # Все открытые соединения - без отметок: первая смена режима их забудет.
    state["unmarked_flows"] = True
    state["logic"] = LOGIC_VERSION


def clamp_v2(cfg: Config, state: dict, saved: dict, now: int) -> None:
    """Значения логики 2 из состояния: неверные и нелепые заменяются безопасными."""
    defaults = empty_state(cfg, now)
    quality = saved.get("quality") if isinstance(saved.get("quality"), dict) else {}
    state["quality"] = {name: max(0.0, min(100.0, number(quality.get(name)))) for name in TRANSPORTS}
    state["credit"] = int(max(0.0, min(float(cfg.hold_max), number(saved.get("credit")))))
    penalty = saved.get("penalty") if isinstance(saved.get("penalty"), dict) else {}
    state["penalty"] = {name: max(0.0, min(float(PENALTY_MAX), number(penalty.get(name)))) for name in TRANSPORTS}
    state["penalty"]["at"] = stamp(penalty.get("at"), now) or now
    departures = saved.get("departures") if isinstance(saved.get("departures"), dict) else {}
    state["departures"] = {
        name: [item for item in departures.get(name, []) if stamp(item, now) is not None][-20:]
        if isinstance(departures.get(name), list) else []
        for name in TRANSPORTS
    }
    state["hard_run"] = int(max(0.0, min(1000.0, number(saved.get("hard_run")))))
    lulls = []
    for item in saved.get("lulls", []) if isinstance(saved.get("lulls"), list) else []:
        if (
            isinstance(item, list) and len(item) == 2 and stamp(item[0], now) is not None
            and 0 <= number(item[1], -1) < cfg.lull_max
        ):
            lulls.append([int(item[0]), int(item[1])])
    state["lulls"] = lulls[-LULLS_KEPT:]
    for key in ("clean_since", "stall_since", "last_sample_at", "frozen_at"):
        state[key] = stamp(saved.get(key), now)
    # Начало попытки на нынешнем протоколе не устаревает: от него отсчитывается
    # срок до пробы другого протокола, а на прямом выходе оно не обновляется.
    # Через сутки отметка считалась несуществующей, срок каждый раз отсчитывался
    # от нынешней проверки, и другой протокол не пробовался уже никогда.
    # Отбрасывается только отметка из будущего (часы перевели назад).
    for key in ("attempt_since", "unclean_since"):
        value = saved.get(key)
        state[key] = (
            value if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= now + 1 else None
        )
    state["drain_until"] = future_stamp(saved.get("drain_until"), now, cfg.drain_seconds + 60)
    state["linger_at"] = future_stamp(saved.get("linger_at"), now, cfg.direct_linger_seconds + 60)
    state["attempt_answered"] = saved.get("attempt_answered") is True
    state["warp_flows"] = saved.get("warp_flows") is True
    state["switch_soon"] = saved.get("switch_soon") is True
    state["warp_span"] = int(max(0.0, min(float(STATE_MAX_AGE), number(saved.get("warp_span")))))
    span_transport = saved.get("warp_span_transport")
    state["warp_span_transport"] = span_transport if span_transport in TRANSPORTS else ""
    redial = saved.get("redial") if isinstance(saved.get("redial"), dict) else {}
    clean = dict(defaults["redial"])
    clean["at"] = stamp(redial.get("at"), now)
    clean["step"] = int(max(0.0, min(100.0, number(redial.get("step")))))
    clean["count"] = int(max(0.0, number(redial.get("count"))))
    clean["prev"] = str(redial.get("prev") or "")[:64]
    clean["verifying"] = int(max(0.0, min(float(cfg.redial_verify_ticks), number(redial.get("verifying")))))
    clean["verify_hard"] = int(max(0.0, min(float(cfg.redial_verify_ticks), number(redial.get("verify_hard")))))
    clean["forced"] = redial.get("forced") is True
    clean["skip"] = int(max(0.0, min(100.0, number(redial.get("skip")))))
    clean["what"] = str(redial.get("what") or "")[:120]
    clean["before"] = int(number(redial.get("before"), -1)) if number(redial.get("before"), -1) >= 0 else None
    clean["measure_at"] = future_stamp(redial.get("measure_at"), now, 120)
    state["redial"] = clean
    samples = []
    for item in saved.get("samples", []) if isinstance(saved.get("samples"), list) else []:
        if isinstance(item, dict) and stamp(item.get("at"), now) is not None:
            samples.append({
                "at": int(item["at"]),
                "q": int(max(0.0, min(100.0, number(item.get("q"))))),
                "stall": item.get("stall") is True,
                "hard": item.get("hard") is True,
                "classes": str(item.get("classes") or "")[:16],
            })
    state["samples"] = samples[-SAMPLES_KEPT:]
    sticky = saved.get("sticky") if isinstance(saved.get("sticky"), dict) else {}
    state["sticky"] = {
        "checked": sticky.get("checked") is True,
        "ok": sticky.get("ok") is True,
        "reason": str(sticky.get("reason") or "")[:200],
        # Правила не создались из-за разового сбоя команды: следующая проверка
        # пробует снова (ensure_sticky).
        "retry": sticky.get("retry") is True,
    }
    state["logic_error"] = str(saved.get("logic_error") or "")[:300]
    state["obsolete_noted"] = str(saved.get("obsolete_noted") or "")[:200]
    state["backoff"] = clean_backoff(saved.get("backoff", state["backoff"]), cfg)
    if "episode" in saved:
        state["episode"] = clean_episode(saved.get("episode"), now, live=True)
    day = saved.get("notices_day")
    if isinstance(day, dict) and isinstance(day.get("day"), str):
        state["notices_day"] = {
            "day": day["day"][:10],
            "count": int(max(0.0, number(day.get("count")))),
            "dropped": int(max(0.0, number(day.get("dropped")))),
        }
    line = saved.get("transport_line")
    if isinstance(line, dict):
        state["transport_line"] = {name: int(max(0.0, number(line.get(name)))) for name in TRANSPORTS}
    state["wg_return"] = clean_return(saved.get("wg_return"), cfg, now)


def read_state(cfg: Config, now: int) -> dict:
    state = empty_state(cfg, now)
    try:
        saved = json.loads((cfg.state_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return state
    if not isinstance(saved, dict) or saved.get("mode") not in MODES:
        return state
    for key, default in list(state.items()):
        if key in ("quality", "penalty", "departures", "lulls", "redial", "samples", "sticky", "backoff",
                   "episode", "notices_day", "transport_line", "exceptions", "wg_return"):
            continue
        value = saved.get(key, default)
        if default is None:
            # Отметки времени: число или «ещё не было».
            state[key] = value if isinstance(value, int) and not isinstance(value, bool) else None
        elif isinstance(value, type(default)) and not (isinstance(value, bool) and not isinstance(default, bool)):
            state[key] = value
    endpoint = state["endpoint"]
    try:
        state["endpoint"] = {
            "index": int(endpoint.get("index") or 0),
            "stale_ticks": int(endpoint.get("stale_ticks") or 0),
            "address": str(endpoint.get("address") or ""),
            "chosen": bool(endpoint.get("chosen")),
            "steps": int(endpoint.get("steps") or 0),
            "count": int(endpoint.get("count") or 0),
        }
    except (TypeError, ValueError):
        state["endpoint"] = empty_state(cfg, now)["endpoint"]
    state["notices"] = [
        item for item in state["notices"] if isinstance(item, dict) and isinstance(item.get("text"), str)
    ]
    # Отметки повтора читаются как числа: испорченное значение не должно обрывать проверку.
    for item in state["notices"]:
        for key in ("retry_at", "tries"):
            if key in item and (not isinstance(item[key], int) or isinstance(item[key], bool)):
                del item[key]
    if state["transport"] not in TRANSPORTS:
        state["transport"] = "wireguard"
    degraded = state["degraded"]
    state["degraded"] = {
        name: [int(item) for item in degraded.get(name, []) if isinstance(item, int) and not isinstance(item, bool)]
        if isinstance(degraded.get(name), list) else []
        for name in TRANSPORTS
    }
    if state["masque_reason"] not in MASQUE_REASONS:
        state["masque_reason"] = ""
    if state["account"] not in ACCOUNTS:
        state["account"] = "consumer"
    state["account_note"] = str(state["account_note"])[:300]
    if not re.fullmatch(r"[0-9a-f]{16}", str(state["profile_id"])):
        state["profile_id"] = ""
    state["degraded_both"] = None
    state["since"] = state["since"] if isinstance(state["since"], int) and state["since"] <= now + 1 else now
    state["fail"] = max(0, state["fail"]) if isinstance(state["fail"], int) else 0
    if saved.get("logic") != LOGIC_VERSION:
        migrate_v1(cfg, state, saved, now)
    else:
        clamp_v2(cfg, state, saved, now)
    exceptions = saved.get("exceptions") if isinstance(saved.get("exceptions"), dict) else {}
    reason = str(exceptions.get("reason") or "")[:300]
    state["exceptions"] = {"ok": not reason, "reason": reason}
    state["logic"] = LOGIC_VERSION
    return state


def write_state(cfg: Config, state: dict) -> None:
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(cfg.state_dir / "state.json", json.dumps(state, ensure_ascii=False) + "\n")


def read_word(path: Path) -> str:
    """Одно слово из файла-отметки; пустая строка, если файла нет."""
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def write_word(cfg: Config, path: Path, word: str) -> None:
    """Записать файл-отметку в /var/lib; пустое слово удаляет файл."""
    if read_word(path) == word:
        return
    try:
        if word:
            cfg.data_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
            atomic_write(path, word + "\n")
        else:
            path.unlink(missing_ok=True)
    except OSError as error:
        log(f"отметка {path.name} не записана: {error}")


def remembered_transport(cfg: Config) -> str:
    """Протокол, с которого начинать после перезагрузки: тот, что работал."""
    word = read_word(cfg.transport_file)
    return word if word in TRANSPORTS else "wireguard"


def transport_pin(cfg: Config) -> str:
    """Протокол, закреплённый оператором; пустая строка - выбор автоматический."""
    word = read_word(cfg.transport_pin_file)
    return word if word in TRANSPORTS else ""


def account_choice(cfg: Config) -> str:
    """Учётная запись WireGuard: выбранная командой exit-warp account, иначе из настроек deploy."""
    word = read_word(cfg.account_file)
    return word if word in ACCOUNTS else cfg.account


def operator_off(cfg: Config) -> bool:
    try:
        return cfg.operator_file.read_text(encoding="utf-8").strip() == "off"
    except OSError:
        return False


def write_operator(cfg: Config, off: bool) -> None:
    if not off:
        cfg.operator_file.unlink(missing_ok=True)
        return
    cfg.data_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(cfg.operator_file, "off\n")


def read_events(cfg: Config) -> list[dict]:
    try:
        events = json.loads(cfg.events_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [item for item in events if isinstance(item, dict)] if isinstance(events, list) else []


def record_event(cfg: Config, now: int, target: str, reason: str, lasted: int | None = None) -> None:
    """Записать переключение: когда, куда, почему и сколько длилось прежнее состояние."""
    events = read_events(cfg)
    events.append({"at": now, "to": target, "reason": reason, "lasted": lasted})
    try:
        cfg.data_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_write(cfg.events_file, json.dumps(events[-EVENTS_KEPT:], ensure_ascii=False) + "\n")
    except OSError as error:
        log(f"журнал переключений не записан: {error}")


# --- Профиль WARP ---


def parse_profile(text: str) -> dict:
    """Разобрать профиль WireGuard, который создаёт wgcf.

    Берутся закрытый ключ, адрес IPv4, открытый ключ и адрес сервера Cloudflare.
    IPv6 на серверах каскада выключен, адрес IPv6 профиля не используется.
    """
    section = ""
    values: dict[tuple[str, str], str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        key, separator, value = line.partition("=")
        if separator:
            values[(section, key.strip().lower())] = value.strip()
    private_key = values.get(("interface", "privatekey"), "")
    public_key = values.get(("peer", "publickey"), "")
    if not KEY_PATTERN.match(private_key) or not KEY_PATTERN.match(public_key):
        raise ValueError("в профиле WARP нет ключей")
    address = ""
    for item in values.get(("interface", "address"), "").split(","):
        try:
            candidate = ipaddress.ip_interface(item.strip())
        except ValueError:
            continue
        if candidate.version == 4:
            address = f"{candidate.ip}/32"
            break
    if not address:
        raise ValueError("в профиле WARP нет адреса IPv4")
    host, separator, port = values.get(("peer", "endpoint"), "").rpartition(":")
    if not separator or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("в профиле WARP нет адреса сервера Cloudflare")
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
        raise ValueError("адрес сервера Cloudflare в профиле WARP не имя и не адрес IPv4")
    return {
        "private_key": private_key,
        "public_key": public_key,
        "address": address,
        "host": host,
        "port": int(port),
    }


def load_profile(path: Path, account: str, missing: str) -> tuple[dict | None, str]:
    """Профиль WireGuard из файла и причина, по которой его нет."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None, missing
    try:
        profile = parse_profile(text)
    except ValueError as error:
        return None, f"профиль {ACCOUNT_TITLES[account] if account == 'zerotrust' else 'WARP'} не читается: {error}"
    profile.update({"account": account, "note": ""})
    return profile, ""


def read_profile(cfg: Config) -> tuple[dict | None, str]:
    """Профиль WireGuard выбранной учётной записи и причина, по которой профиля нет.

    Профиль Zero Trust, которого нет или который не читается, заменяет обычная
    регистрация WARP: WireGuard работает, а почему не через Zero Trust, говорит
    profile["note"] - его показывают exit-warp status и cascade-check.
    """
    note = ""
    if account_choice(cfg) == "zerotrust":
        profile, problem = load_profile(
            cfg.zerotrust_profile_path, "zerotrust", "устройство не зарегистрировано в Zero Trust",
        )
        if profile is not None:
            return profile, ""
        note = f"Zero Trust не используется: {problem}; WireGuard работает на обычной регистрации WARP"
    profile, problem = load_profile(cfg.profile_path, "consumer", "сервер не зарегистрирован в Cloudflare WARP")
    if profile is not None:
        profile["note"] = note
    return profile, problem


def profile_digest(cfg: Config, profile: dict) -> str:
    # Замечание в отпечаток не входит, учётная запись - только Zero Trust: у
    # обычной регистрации отпечаток прежний, и обновление сторожа не
    # перенастраивает туннель, который несёт трафик.
    core = {key: value for key, value in profile.items() if key not in ("note", "account")}
    if profile.get("account") == "zerotrust":
        core["account"] = "zerotrust"
    material = json.dumps([core, cfg.listen_port, cfg.keepalive], sort_keys=True)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def endpoint_ports(cfg: Config, profile: dict) -> list[int]:
    """Порты сервера Cloudflare по порядку перебора: первым - порт из профиля."""
    ports = [int(profile["port"])]
    return ports + [port for port in cfg.endpoint_ports if port not in ports]


def resolve_ipv4(host: str, timeout: float = 8.0) -> str:
    """Адрес IPv4 имени; пустая строка, если имя не разрешилось за отведённое время."""
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass

    def lookup() -> str:
        records = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)
        return str(records[0][4][0]) if records else ""

    pool = ThreadPoolExecutor(max_workers=1)
    try:
        return pool.submit(lookup).result(timeout=timeout)
    except (OSError, FutureTimeout):
        return ""
    finally:
        pool.shutdown(wait=False)


# --- Интерфейс, таблица маршрутов и правила ---


def interface_exists(cfg: Config) -> bool:
    return run(["ip", "link", "show", "dev", cfg.interface]).returncode == 0


def read_sysfs(interface: str, name: str) -> str | None:
    """Строка из /sys/class/net/ИНТЕРФЕЙС; None, если интерфейса или файла нет."""
    try:
        return (SYSFS_NET / interface / name).read_text(encoding="utf-8").strip()
    except OSError:
        return None


def interface_kind(cfg: Config, interface: str | None = None) -> str:
    """Чей это интерфейс: wireguard, tun (его создаёт usque), other или '' - его нет.

    Без имени - интерфейс туннеля WARP; с именем - служебный интерфейс проверки.
    """
    name = interface or cfg.interface
    described = read_sysfs(name, "uevent")
    if described is None:
        return ""
    if read_sysfs(name, "tun_flags") is not None:
        return "tun"
    return "wireguard" if "DEVTYPE=wireguard" in described.split() else "other"


# --- Запасной протокол MASQUE ---


def masque_available(cfg: Config) -> bool:
    """Можно ли перейти на MASQUE: есть программа, регистрация и служба."""
    try:
        return (
            cfg.masque_enabled
            and cfg.masque_binary.is_file()
            and cfg.masque_config.is_file()
            and (cfg.masque_unit_dir / cfg.masque_unit).is_file()
        )
    except OSError:
        return False


def masque_service_state(cfg: Config) -> str:
    """Состояние службы MASQUE словами systemd: active, activating, inactive, failed."""
    shown = run(["systemctl", "is-active", cfg.masque_unit])
    words = shown.stdout.split()
    return words[0] if words else "unknown"


def stop_masque(cfg: Config) -> None:
    """Остановить службу MASQUE, если она работает или перезапускается."""
    # От настроек это не зависит: службу, оставшуюся от выключенного MASQUE,
    # тоже нужно остановить раньше, чем удалять её интерфейс. Сервер, на котором
    # службы нет вовсе, systemd не опрашивает.
    try:
        installed = (cfg.masque_unit_dir / cfg.masque_unit).is_file()
    except OSError:
        installed = False
    if installed and masque_service_state(cfg) not in ("inactive", "failed", "unknown"):
        run(["systemctl", "stop", cfg.masque_unit], timeout=30)


def masque_endpoint(cfg: Config) -> str:
    """Сервер Cloudflare для MASQUE: «адрес:порт».

    Из настроек usque берётся одно открытое поле с адресом; ключи и токен
    учётной записи сторож не читает.
    """
    try:
        document = json.loads(cfg.masque_config.read_text(encoding="utf-8"))
        address = ipaddress.IPv4Address(str(document["endpoint_v4"]))
    except (OSError, ValueError, KeyError, TypeError):
        return ""
    return f"{address}:{cfg.masque_port}"


def tunnel_configured(cfg: Config, profile: dict) -> bool:
    """Тот ли узел и тот ли порт у интерфейса, что требуют профиль и настройки."""
    peers = run(["wg", "show", cfg.interface, "peers"])
    port = run(["wg", "show", cfg.interface, "listen-port"])
    return (
        peers.returncode == 0
        and profile["public_key"] in peers.stdout.split()
        and port.returncode == 0
        and port.stdout.strip() == str(cfg.listen_port)
    )


def endpoint_address(cfg: Config, profile: dict, state: dict) -> str:
    """Адрес сервера Cloudflare; при сбое DNS - тот, что был разрешён раньше."""
    address = resolve_ipv4(profile["host"])
    if address:
        state["endpoint"]["address"] = address
    return address or str(state["endpoint"].get("address") or "")


def endpoint_candidates(cfg: Config, profile: dict, state: dict) -> list[str]:
    """Серверы Cloudflare в порядке перебора: «адрес:порт».

    Сначала все адреса на порту из профиля, потом они же на следующем порту:
    чаще не отвечает адрес, чем закрыт порт. Первым идёт адрес из профиля.
    """
    addresses: list[str] = []
    extra = cfg.zerotrust_endpoint_addresses if profile.get("account") == "zerotrust" else cfg.endpoint_addresses
    for address in [endpoint_address(cfg, profile, state), *extra]:
        if address and address not in addresses:
            addresses.append(address)
    return [f"{address}:{port}" for port in endpoint_ports(cfg, profile) for address in addresses]


def remembered_endpoint(cfg: Config, account: str = "consumer") -> str:
    try:
        return cfg.endpoint_path(account).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def remember_endpoint(cfg: Config, endpoint: str, account: str = "consumer") -> None:
    """Запомнить сервер, на котором туннель исправен: после перезагрузки начать с него."""
    if not endpoint or remembered_endpoint(cfg, account) == endpoint:
        return
    try:
        cfg.data_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_write(cfg.endpoint_path(account), endpoint + "\n")
    except OSError as error:
        log(f"сервер Cloudflare не запомнен: {error}")


def configure_tunnel(cfg: Config, profile: dict, state: dict) -> str:
    """Передать интерфейсу ключи, узел и порт. Возвращает причину неудачи или ''."""
    candidates = endpoint_candidates(cfg, profile, state)
    if not candidates:
        return f"имя сервера Cloudflare {profile['host']} не разрешается"
    endpoint = state["endpoint"]
    if not endpoint.get("chosen"):
        # Первая настройка после запуска сервера: с того сервера Cloudflare, на
        # котором туннель работал в прошлый раз.
        known = remembered_endpoint(cfg, str(profile.get("account") or "consumer"))
        endpoint["index"] = candidates.index(known) if known in candidates else 0
        endpoint["chosen"] = True
    target = candidates[int(endpoint["index"]) % len(candidates)]
    return apply_wireguard_config(cfg, profile, cfg.interface, target, cfg.listen_port)


def apply_wireguard_config(cfg: Config, profile: dict, interface: str, target: str, listen_port: int) -> str:
    """Передать интерфейсу WireGuard ключи, свой UDP-порт, узел Cloudflare и сервер target.

    Так настраиваются и туннель с трафиком, и служебный интерфейс проверки.
    """
    text = (
        "[Interface]\n"
        f"PrivateKey = {profile['private_key']}\n"
        f"ListenPort = {listen_port}\n"
        "[Peer]\n"
        f"PublicKey = {profile['public_key']}\n"
        "AllowedIPs = 0.0.0.0/0\n"
        f"Endpoint = {target}\n"
        f"PersistentKeepalive = {cfg.keepalive}\n"
    )
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    path = cfg.state_dir / ("wg.conf" if interface == cfg.interface else "wg-return.conf")
    try:
        # Файл с закрытым ключом создаётся сразу с правами 0600 и живёт, пока
        # его читает wg.
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(path, 0o600)
        result = run(["wg", "setconf", interface, str(path)])
    except OSError as error:
        return f"настройки туннеля WARP не записаны: {error}"
    finally:
        path.unlink(missing_ok=True)
    return "" if result.returncode == 0 else "интерфейс WARP не принял настройки туннеля"


def read_rules() -> dict[int, list[list[str]]] | None:
    """Правила маршрутизации по приоритетам; None, если список не получен."""
    listing = run(["ip", "-4", "rule", "show"])
    if listing.returncode != 0:
        return None
    rules: dict[int, list[list[str]]] = {}
    for line in listing.stdout.splitlines():
        head, separator, rest = line.partition(":")
        if separator and head.strip().isdigit():
            # Отметку [detached] ядро ставит, пока интерфейса из правила нет.
            rules.setdefault(int(head), []).append([word for word in rest.split() if word != "[detached]"])
    return rules


def delete_rule(priority: int, count: int = 1) -> None:
    for _ in range(max(1, count) + 1):
        if run(["ip", "-4", "rule", "del", "priority", str(priority)]).returncode != 0:
            break


def ensure_rules(wanted: list[tuple[int, list[str]]]) -> tuple[bool, bool]:
    """Привести правила с этими приоритетами к нужному виду.

    Возвращает два признака: все ли правила на месте и пришлось ли что-то менять.
    """
    present = read_rules()
    if present is None:
        return False, False
    ready, changed = True, False
    for priority, selector in wanted:
        if present.get(priority) == [["from", "all", *selector]]:
            continue
        if priority in present:
            delete_rule(priority, len(present[priority]))
        changed = True
        if run(["ip", "-4", "rule", "add", "priority", str(priority), *selector]).returncode != 0:
            ready = False
    return ready, changed


def remove_rules(priorities: list[int]) -> bool:
    """Удалить правила с этими приоритетами; True, если хоть одно было."""
    present = read_rules() or {}
    removed = False
    for priority in priorities:
        if priority in present:
            delete_rule(priority, len(present[priority]))
            removed = True
    return removed


def permanent_rules(cfg: Config) -> list[tuple[int, list[str]]]:
    """Правила, которые есть всегда.

    Первое не даёт отправить в WARP ничего, что адресовано подсети туннеля до
    ENTRY: без него туда ушли бы ответы резолвера EXIT. Второе даёт маршрут
    проверкам, привязанным к интерфейсу WARP.
    """
    return [
        (cfg.rule_priority, ["to", cfg.transit_subnet, "lookup", "main"]),
        (cfg.rule_priority + 1, ["oif", cfg.interface, "lookup", str(cfg.table)]),
    ]


def resolver_uid(cfg: Config) -> int | None:
    if not cfg.resolver_user:
        return None
    try:
        return pwd.getpwnam(cfg.resolver_user).pw_uid
    except KeyError:
        return None


def switch_rules(cfg: Config) -> list[tuple[int, list[str]]]:
    """Правила, которые существуют, только пока трафик идёт через WARP.

    Первое - пересылаемый трафик клиентов из туннеля до ENTRY, второе - запросы
    самого резолвера EXIT. Трафика остальных программ сервера здесь нет.
    """
    rules = [(cfg.rule_priority + 2, ["iif", cfg.transit_interface, "lookup", str(cfg.table)])]
    uid = resolver_uid(cfg)
    if uid is not None:
        rules.append((cfg.rule_priority + 3, ["uidrange", f"{uid}-{uid}", "lookup", str(cfg.table)]))
    return rules


def switch_priorities(cfg: Config) -> list[int]:
    return cfg.priorities[2:]


def firewall_rules(cfg: Config) -> list[tuple[str, str, list[str]]]:
    """Подмена адреса и ограничение MSS для трафика через интерфейс WARP.

    TCPMSS --set-mss не увеличивает MSS, который уже меньше: вместе с
    ограничением туннеля до ENTRY действует меньшее из двух значений.
    """
    clamp = ["-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", str(cfg.mss)]
    return [
        ("nat", "POSTROUTING", ["-s", cfg.transit_subnet, "-o", cfg.interface, "-j", "MASQUERADE"]),
        ("mangle", "FORWARD", ["-o", cfg.interface, *clamp]),
        ("mangle", "FORWARD", ["-i", cfg.interface, *clamp]),
    ]


def ensure_firewall(cfg: Config) -> bool:
    ready = True
    for table, chain, rule in firewall_rules(cfg):
        if run([*IPTABLES, "-t", table, "-C", chain, *rule]).returncode == 0:
            continue
        if run([*IPTABLES, "-t", table, "-A", chain, *rule]).returncode != 0:
            ready = False
    return ready


def remove_firewall(cfg: Config) -> None:
    for table, chain, rule in firewall_rules(cfg):
        for _ in range(5):
            if run([*IPTABLES, "-t", table, "-D", chain, *rule]).returncode != 0:
                break


def ensure_routing(cfg: Config) -> str:
    """Таблица маршрутов, постоянные правила и межсетевой экран: одни для обоих протоколов."""
    route = run(["ip", "-4", "route", "show", "table", str(cfg.table)])
    wanted = ["default", "dev", cfg.interface]
    if not any(line.split()[:3] == wanted for line in route.stdout.splitlines()):
        added = run(["ip", "-4", "route", "replace", "default", "dev", cfg.interface, "table", str(cfg.table)])
        if added.returncode != 0:
            return f"маршрут через {cfg.interface} в таблице {cfg.table} не создаётся"
    ready, _changed = ensure_rules(permanent_rules(cfg))
    if not ready:
        return "постоянные правила маршрутизации WARP не создаются"
    if not ensure_firewall(cfg):
        return "правила подмены адреса и MSS для WARP не создаются"
    return ""


def tunnel_intact(cfg: Config, transport: str) -> bool:
    """На месте ли интерфейс туннеля нынешнего протокола и маршрут через него.

    Когда интерфейс исчезает, ядро убирает и маршрут из таблицы WARP: трафик
    клиентов, который правила туда направляют, выходит с собственного адреса
    сервера. Интерфейс, созданный заново, - уже другой туннель.
    """
    if interface_kind(cfg) != ("tun" if transport == "masque" else "wireguard"):
        return False
    route = run(["ip", "-4", "route", "show", "table", str(cfg.table)])
    # Команда не выполнилась (разовый сбой, тайм-аут): о маршруте ничего не
    # известно, и это не повод сразу уводить трафик с WARP и обрывать соединения.
    # Пропавший маршрут покажут и следующая проверка, и проверки связи.
    if route.returncode != 0:
        return True
    wanted = ["default", "dev", cfg.interface]
    return any(line.split()[:3] == wanted for line in route.stdout.splitlines())


def ensure_masque(cfg: Config, state: dict) -> str:
    """Туннель MASQUE: служба usque и её интерфейс. Возвращает причину неудачи или ''.

    Интерфейс, его адрес и MTU создаёт сама usque. Пока она его не создала,
    причины неудачи нет: о том, что туннель ещё не готов, скажет проверка.
    """
    kind = interface_kind(cfg)
    if kind == "wireguard":
        # Интерфейс остался от WireGuard: usque не создаст свой с тем же именем.
        if run(["ip", "link", "delete", "dev", cfg.interface]).returncode != 0:
            return f"интерфейс {cfg.interface} от WireGuard не удаляется"
        state["configured"] = ""
        kind = ""
    elif kind == "other":
        return f"интерфейс {cfg.interface} занят: его создал не сторож WARP"
    service = masque_service_state(cfg)
    if service not in ("active", "activating"):
        # Запуск без ожидания: проверка не должна стоять, пока usque соединяется.
        if run(["systemctl", "start", "--no-block", cfg.masque_unit]).returncode != 0:
            return f"служба туннеля MASQUE {cfg.masque_unit} не запускается"
        fresh_tunnel(state, "masque")
    if kind != "tun":
        return ""
    return ensure_routing(cfg)


def interface_ipv4(cfg: Config, interface: str) -> list[str]:
    """Адреса IPv4 интерфейса в виде «адрес/длина»; пусто, если их нет или команда не выполнилась."""
    words = run(["ip", "-4", "-o", "address", "show", "dev", interface]).stdout.split()
    return [words[index + 1] for index, word in enumerate(words[:-1]) if word == "inet"]


def ensure_address(cfg: Config, interface: str, address: str) -> bool:
    """У интерфейса ровно один адрес IPv4 - из профиля.

    ip address replace прежний адрес не убирает: после смены учётной записи (у
    Zero Trust свой адрес внутри туннеля) ядро выбирало бы для подмены адреса
    прежний, и сервер Cloudflare отбрасывал бы такие пакеты.
    """
    present = interface_ipv4(cfg, interface)
    if present == [address]:
        return True
    # Сначала новый, потом прежние по одному: у интерфейса всё время есть адрес,
    # и ядро не убирает маршруты через него.
    if address not in present and run(["ip", "-4", "address", "replace", address, "dev", interface]).returncode != 0:
        return False
    for item in present:
        if item != address:
            run(["ip", "-4", "address", "del", item, "dev", interface])
    return True


def ensure_tunnel(cfg: Config, profile: dict, state: dict) -> str:
    """Интерфейс, адрес, таблица и постоянные правила. Возвращает причину неудачи или ''."""
    created = False
    # Служба MASQUE при WireGuard не работает: иначе она пыталась бы создать
    # интерфейс с тем же именем. Её интерфейс, если он остался, удаляется.
    stop_masque(cfg)
    if interface_kind(cfg) == "tun":
        run(["ip", "link", "delete", "dev", cfg.interface])
    if not interface_exists(cfg):
        if run(["ip", "link", "add", "dev", cfg.interface, "type", "wireguard"]).returncode != 0:
            return f"интерфейс {cfg.interface} не создаётся: модуль ядра wireguard недоступен"
        created = True
        fresh_tunnel(state, "wireguard")
    digest = profile_digest(cfg, profile)
    if created or state.get("configured") != digest or not tunnel_configured(cfg, profile):
        problem = configure_tunnel(cfg, profile, state)
        if problem:
            return problem
        state["configured"] = digest
    if not ensure_address(cfg, cfg.interface, profile["address"]):
        return f"адрес интерфейса {cfg.interface} не назначен"
    link = run(["ip", "-o", "link", "show", "dev", cfg.interface]).stdout
    flags = link.partition("<")[2].partition(">")[0].split(",")
    if f" mtu {cfg.mtu} " not in link or "UP" not in flags:
        if run(["ip", "link", "set", "dev", cfg.interface, "mtu", str(cfg.mtu), "up"]).returncode != 0:
            return f"интерфейс {cfg.interface} не поднимается"
    return ensure_routing(cfg)


def tear_down(cfg: Config) -> None:
    """Убрать всё, что программа создала в сети сервера: правила, таблицу, интерфейс."""
    remove_rules([cfg.service_priority, cfg.bypass_priority] + cfg.sticky_priorities + cfg.priorities)
    remove_firewall(cfg)
    remove_sticky_firewall(cfg)
    remove_bypass_chain(cfg)
    run(["ip", "-4", "route", "flush", "table", str(cfg.table)])
    remove_return_tunnel(cfg)
    # Интерфейс MASQUE исчезает вместе со своей службой.
    stop_masque(cfg)
    if interface_exists(cfg):
        run(["ip", "link", "delete", "dev", cfg.interface])


def flush_resolver(cfg: Config) -> None:
    """Резолвер забывает, какие серверы имён считал недоступными: путь его запросов сменился."""
    control = shutil.which("unbound-control") if cfg.resolver_user else None
    if control:
        run([control, "flush_infra", "all"])


def flush_connections(cfg: Config) -> None:
    """Забыть все соединения клиентов, открытые через прежний выход.

    Так переключение работает, когда отметки соединений недоступны. Запись
    conntrack продолжала бы подставлять адрес прежнего выхода, и такие пакеты
    терялись бы до тайм-аута. Без записи следующий пакет выходит уже с новым
    адресом, сайт отвечает сбросом, и приложение открывает соединение заново.
    """
    conntrack = shutil.which("conntrack")
    if conntrack:
        run([conntrack, "-D", "--orig-src", cfg.transit_subnet])
        if cfg.peer_address:
            run([conntrack, "-D", "--orig-src", cfg.peer_address])
    flush_resolver(cfg)


# --- Соединения остаются на своём пути ---


def mark_text(value: int) -> str:
    return f"0x{value:x}/0x{MARK_MASK:x}"


def sticky_rules(cfg: Config) -> list[tuple[int, list[str]]]:
    """Правила по отметке соединения: открытое через WARP идёт в WARP, открытое напрямую - напрямую.

    Отметку получают только пакеты клиентов из туннеля до ENTRY (sticky_firewall),
    поэтому трафик самого сервера сюда не попадает никогда.
    """
    first, second = cfg.sticky_priorities
    return [
        (first, ["fwmark", mark_text(MARK_WARP), "lookup", str(cfg.table)]),
        (second, ["fwmark", mark_text(MARK_DIRECT), "lookup", "main"]),
    ]


def sticky_firewall(cfg: Config) -> list[tuple[str, str, list[str]]]:
    """Отметки соединений клиентов: восстановить на входе из туннеля, записать по настоящему выходу.

    Новое соединение отметки не имеет: его путь выбирают правила режима. Первый
    пакет, прошедший маршрутизацию, записывает в conntrack, через какой
    интерфейс он ушёл: если в таблице WARP маршрута нет, соединение уходит
    напрямую и так и отмечается. Остальные пакеты соединения получают отметку на
    входе и идут тем же путём, какие бы правила ни действовали сейчас. Ответы
    приходят не из туннеля до ENTRY и отметки не получают.
    """
    mask = f"0x{MARK_MASK:x}"
    transit = cfg.transit_interface
    unmarked = ["-m", "connmark", "--mark", f"0x0/{mask}"]
    return [
        ("mangle", "PREROUTING", ["-i", transit, "-j", "CONNMARK", "--restore-mark", "--nfmask", mask,
                                  "--ctmask", mask]),
        ("mangle", "FORWARD", ["-i", transit, "-o", cfg.interface, *unmarked,
                               "-j", "CONNMARK", "--set-xmark", mark_text(MARK_WARP)]),
        ("mangle", "FORWARD", ["-i", transit, "!", "-o", cfg.interface, *unmarked,
                               "-j", "CONNMARK", "--set-xmark", mark_text(MARK_DIRECT)]),
    ]


def remove_sticky_firewall(cfg: Config) -> None:
    for table, chain, rule in sticky_firewall(cfg):
        for _ in range(5):
            if run([*IPTABLES, "-t", table, "-D", chain, *rule]).returncode != 0:
                break


def remove_sticky(cfg: Config) -> None:
    remove_rules(cfg.sticky_priorities)
    remove_sticky_firewall(cfg)


def sticky_supported(cfg: Config) -> str:
    """Умеет ли conntrack отбирать соединения по отметке; причина, если нет, иначе ''.

    Отбор по отметке с маской есть в conntrack-tools 1.4.4 и новее. Проверяется
    значение 0x300000: им не отмечено ни одно соединение, ответ пустой.
    """
    conntrack = shutil.which("conntrack")
    if not conntrack:
        return "нет программы conntrack"
    if run([conntrack, "-L", "-m", mark_text(MARK_MASK)]).returncode != 0:
        return "conntrack не отбирает соединения по отметке (нужна версия 1.4.4 или новее)"
    return ""


def ensure_sticky(cfg: Config, state: dict) -> None:
    """Правила отметок: возможность проверяется один раз после запуска, дальше правила держатся на месте."""
    sticky = state["sticky"]
    if not sticky["checked"]:
        reason = sticky_supported(cfg)
        sticky.update({"checked": True, "ok": not reason, "reason": reason, "retry": False})
        if reason:
            log(f"соединения клиентов при переключении WARP обрываются: {reason}")
    # Правила не создались в прошлую проверку: это мог быть разовый сбой команды
    # (нехватка памяти, тайм-аут ip или iptables), и попытка повторяется. Раньше
    # один такой сбой выключал отметки до перезагрузки сервера: каждое
    # переключение WARP потом обрывало все соединения клиентов. Навсегда отметки
    # выключаются, только если ip rule или iptables не узнают собственное правило.
    retrying = bool(sticky.get("retry")) and not sticky["ok"]
    if not sticky["ok"] and not retrying:
        remove_sticky(cfg)
        return
    created = "правила отметок соединений не создаются"
    ready, changed = ensure_rules(sticky_rules(cfg))
    reason = "" if ready else created
    if ready and changed:
        # Правило, которое ip rule показывает не так, как его добавили, сторож
        # добавлял бы заново при каждой проверке.
        present = read_rules() or {}
        if any(present.get(priority) != [["from", "all", *selector]] for priority, selector in sticky_rules(cfg)):
            reason = "ip rule показывает правила отметок не в том виде, в каком они добавлены"
    for table, chain, rule in sticky_firewall(cfg):
        if reason:
            break
        if run([*IPTABLES, "-t", table, "-C", chain, *rule]).returncode == 0:
            continue
        if run([*IPTABLES, "-t", table, "-A", chain, *rule]).returncode != 0:
            reason = created
        elif run([*IPTABLES, "-t", table, "-C", chain, *rule]).returncode != 0:
            # iptables не узнаёт только что добавленное правило: без этой
            # проверки копии копились бы каждые 10 секунд.
            reason = "iptables не узнаёт добавленное правило отметок"
    if reason:
        if sticky["ok"] or not retrying:
            log(f"соединения клиентов при переключении WARP обрываются: {reason}")
        sticky.update({"ok": False, "reason": reason, "retry": reason == created})
        remove_sticky(cfg)
    elif retrying:
        # Отметки снова ставятся. Соединения, открытые без них, первая смена
        # режима забудет, как после запуска сервера.
        sticky.update({"ok": True, "reason": "", "retry": False})
        state["unmarked_flows"] = True
        log("правила отметок соединений восстановлены")


def forget_unmarked(cfg: Config, state: dict) -> None:
    """Забыть соединения клиентов без отметки - один раз, при первой смене режима.

    Они открыты до правил отметок: прежней программой (обновление) или до
    первого включения WARP. Их адрес выхода задан записью NAT прежнего режима,
    а путь после смены режима выбрали бы новые правила: пакеты уходили бы не
    с тем адресом и пропадали без ответа, пока приложение не сдастся само. Без
    записи следующий пакет получает сброс, и приложение открывает соединение
    заново - как при каждом переключении в прежней логике. Соединения,
    открытые при правилах отметок, отметку получают сразу и не затрагиваются.
    """
    if not state.get("unmarked_flows"):
        return
    state["unmarked_flows"] = False
    conntrack = shutil.which("conntrack")
    if not conntrack:
        return
    for source in [cfg.transit_subnet] + ([cfg.peer_address] if cfg.peer_address else []):
        run([conntrack, "-D", "--orig-src", source, "--mark", mark_text(0)])


def cut_connections(cfg: Config, state: dict, path: str) -> None:
    """Оборвать соединения клиентов, вышедшие этим путём: warp или direct.

    Без отметок соединений отбирать нечем: забываются все соединения клиентов,
    как при каждом переключении в прежней логике.
    """
    if path == "warp":
        state["warp_flows"] = False
        state["drain_until"] = None
    if not state["sticky"]["ok"]:
        flush_connections(cfg)
        return
    conntrack = shutil.which("conntrack")
    if conntrack:
        run([conntrack, "-D", "-m", mark_text(PATH_MARKS[path])])


def connection_counts(cfg: Config, state: dict) -> dict | None:
    """Сколько соединений клиентов идёт каждым путём; None, если не посчитать (нужен root).

    Ключ bypass - соединения по списку warp-bypass; он есть, только когда обход
    включён.
    """
    conntrack = shutil.which("conntrack")
    if not conntrack or not (state.get("sticky") or {}).get("ok") or os.geteuid() != 0:
        return None
    marks = dict(PATH_MARKS)
    if cfg.bypass_dscp:
        marks["bypass"] = MARK_BYPASS
    counts = {}
    for path, mark in marks.items():
        listed = run([conntrack, "-L", "-m", mark_text(mark)], timeout=10)
        if listed.returncode != 0:
            return None
        counts[path] = len([line for line in listed.stdout.splitlines() if line.strip()])
    return counts


# --- Мимо WARP: адреса серверов каскада и список warp-bypass ---


def service_rules(cfg: Config) -> list[tuple[int, list[str]]]:
    """Соединения к адресам серверов каскада выходят напрямую.

    Проверка адреса сервера «из-за рубежа» идёт с ENTRY через туннель второго
    пути: этот EXIT пересылает её проверяемому серверу. Через WARP она пришла бы
    с адреса Cloudflare, а проверяемый сервер отвечает только адресам ENTRY и
    второго EXIT: проверка молчала бы при исправном сервере. Правила стоят
    раньше правил отметок: соединение, открытое когда-то через WARP, тоже
    уходит напрямую. ip rule показывает адрес без /32, так он и задаётся.
    """
    return [(cfg.service_priority, ["to", address, "lookup", "main"]) for address in cfg.service_addresses]


def bypass_rules(cfg: Config) -> list[tuple[int, list[str]]]:
    """Пакеты соединений по списку warp-bypass (отметка 0x300000) - в основную таблицу.

    Отметку 0x300000/0x300000 правила отметок (0x100000 и 0x200000 под той же
    маской) не узнают.
    """
    if not cfg.bypass_dscp:
        return []
    return [(cfg.bypass_priority, ["fwmark", mark_text(MARK_BYPASS), "lookup", "main"])]


def bypass_chain_rules(cfg: Config) -> list[list[str]]:
    """Правила цепочки обхода по порядку; порядок важен.

    Первое отмечает новое соединение с меткой DSCP от ENTRY: только соединение
    без отметки, поэтому открытое через WARP так и остаётся на WARP (его адрес в
    записи NAT уже задан), а открытое напрямую - напрямую. Второе ставит отметку
    каждому пакету такого соединения: от того, работают ли правила отметок
    режима, это не зависит. Третье стирает метку DSCP: за пределы EXIT она не
    уходит.
    """
    dscp = str(cfg.bypass_dscp)
    return [
        ["-m", "dscp", "--dscp", dscp, "-m", "connmark", "--mark", mark_text(0),
         "-j", "CONNMARK", "--set-xmark", mark_text(MARK_BYPASS)],
        ["-m", "connmark", "--mark", mark_text(MARK_BYPASS), "-j", "MARK", "--set-xmark", mark_text(MARK_BYPASS)],
        ["-m", "dscp", "--dscp", dscp, "-j", "DSCP", "--set-dscp", "0"],
    ]


# По какому слову iptables -S узнаётся правило цепочки обхода на своём месте:
# -S печатает метку DSCP по-своему (0x07), поэтому строки целиком не сравниваются.
BYPASS_CHAIN_WORDS = ("CONNMARK", "MARK", "DSCP")


def bypass_jump(cfg: Config) -> list[str]:
    return ["-i", cfg.transit_interface, "-j", BYPASS_CHAIN]


def chain_listing(chain: str) -> list[str] | None:
    """Правила цепочки mangle строками iptables -S; None, если цепочки нет."""
    listed = run([*IPTABLES, "-t", "mangle", "-S", chain])
    if listed.returncode != 0:
        return None
    return [line for line in listed.stdout.splitlines() if line.startswith(f"-A {chain} ")]


def bypass_chain_intact(cfg: Config) -> bool:
    lines = chain_listing(BYPASS_CHAIN)
    wanted = bypass_chain_rules(cfg)
    if lines is None or len(lines) != len(wanted):
        return False
    for line, word in zip(lines, BYPASS_CHAIN_WORDS):
        words = line.split()
        if "-j" not in words or words[words.index("-j") + 1] != word:
            return False
    return all(
        run([*IPTABLES, "-t", "mangle", "-C", BYPASS_CHAIN, *rule]).returncode == 0 for rule in wanted
    )


def ensure_bypass_chain(cfg: Config) -> str:
    """Цепочка обхода и переход в неё; причина неудачи или ''.

    Цепочка, в которой не хватает правила или правила стоят не по порядку,
    собирается заново: пока она пуста, соединения идут обычным путём.
    """
    if not bypass_chain_intact(cfg):
        run([*IPTABLES, "-t", "mangle", "-N", BYPASS_CHAIN])
        if run([*IPTABLES, "-t", "mangle", "-F", BYPASS_CHAIN]).returncode != 0:
            return "цепочка обхода WARP не создаётся"
        for rule in bypass_chain_rules(cfg):
            if run([*IPTABLES, "-t", "mangle", "-A", BYPASS_CHAIN, *rule]).returncode != 0:
                # Без метки DSCP правила не узнать: соединения идут через WARP.
                run([*IPTABLES, "-t", "mangle", "-F", BYPASS_CHAIN])
                return "правила обхода WARP не создаются: нет модуля dscp или connmark"
        if not bypass_chain_intact(cfg):
            # iptables не узнаёт только что добавленные правила: без этой
            # проверки цепочка собиралась бы заново каждые 10 секунд.
            return "iptables не узнаёт добавленные правила обхода WARP"
    jump = bypass_jump(cfg)
    if run([*IPTABLES, "-t", "mangle", "-C", "PREROUTING", *jump]).returncode == 0:
        return ""
    if run([*IPTABLES, "-t", "mangle", "-A", "PREROUTING", *jump]).returncode != 0:
        return "переход в цепочку обхода WARP не создаётся"
    return ""


def remove_bypass_chain(cfg: Config) -> None:
    """Убрать переход и цепочку обхода, если цепочка есть."""
    if chain_listing(BYPASS_CHAIN) is None:
        return
    for _ in range(5):
        if run([*IPTABLES, "-t", "mangle", "-D", "PREROUTING", *bypass_jump(cfg)]).returncode != 0:
            break
    run([*IPTABLES, "-t", "mangle", "-F", BYPASS_CHAIN])
    run([*IPTABLES, "-t", "mangle", "-X", BYPASS_CHAIN])


def ensure_rule_group(priority: int, selectors: list[list[str]]) -> bool:
    """Несколько правил с одним приоритетом: на месте ровно эти, иначе все заново.

    Пустой список убирает все правила с этим приоритетом. Возвращает, на месте ли
    правила.
    """
    present = read_rules()
    if present is None:
        return False
    wanted = sorted(["from", "all", *selector] for selector in selectors)
    if sorted(present.get(priority, [])) == wanted:
        return True
    if priority in present:
        delete_rule(priority, len(present[priority]))
    ready = True
    for selector in selectors:
        if run(["ip", "-4", "rule", "add", "priority", str(priority), *selector]).returncode != 0:
            ready = False
    return ready


def ensure_exceptions(cfg: Config, state: dict) -> None:
    """Правила мимо WARP: адреса серверов каскада и список warp-bypass.

    Выполняется в начале каждой проверки, в любом режиме и даже без регистрации:
    без правил режима WARP они ничего не меняют. Неудача ничего не
    останавливает: соединения идут как без этих правил, через WARP или
    напрямую, а причина один раз попадает в журнал и в exit-warp status.
    """
    problems = []
    try:
        if not ensure_rule_group(cfg.service_priority, [selector for _priority, selector in service_rules(cfg)]):
            problems.append("правила служебных адресов не создаются")
        if not ensure_rule_group(cfg.bypass_priority, [selector for _priority, selector in bypass_rules(cfg)]):
            problems.append("правило обхода WARP не создаётся")
        if cfg.bypass_dscp:
            problem = ensure_bypass_chain(cfg)
            if problem:
                problems.append(problem)
        else:
            remove_bypass_chain(cfg)
    except Exception as error:  # noqa: BLE001 - сбой правил мимо WARP не должен останавливать сторожа
        problems.append(f"{type(error).__name__}: {error}")
    reason = "; ".join(problems)[:300]
    previous = str((state.get("exceptions") or {}).get("reason") or "")
    if reason != previous:
        log(
            f"соединения мимо WARP идут обычным путём: {reason}"
            if reason
            else "правила мимо WARP (служебные адреса, список warp-bypass) снова на месте"
        )
    state["exceptions"] = {"ok": not reason, "reason": reason}


# --- Проверки ---


def handshake_age(cfg: Config, now: int, interface: str | None = None) -> int | None:
    """Сколько секунд назад туннель обменялся ключами с Cloudflare; None - ни разу."""
    result = run(["wg", "show", interface or cfg.interface, "latest-handshakes"])
    if result.returncode != 0:
        return None
    stamps = [
        int(words[1])
        for words in (line.split() for line in result.stdout.splitlines())
        if len(words) == 2 and words[1].isdigit() and int(words[1]) > 0
    ]
    return max(0, now - max(stamps)) if stamps else None


def tunnel_counters(cfg: Config) -> tuple[str, int, int]:
    """Сервер Cloudflare туннеля и сколько байт от него получено и ему отправлено."""
    endpoint, received, sent = "", 0, 0
    shown = run(["wg", "show", cfg.interface, "endpoints"])
    if shown.returncode == 0:
        words = shown.stdout.split()
        endpoint = words[1] if len(words) >= 2 and words[1] != "(none)" else ""
    shown = run(["wg", "show", cfg.interface, "transfer"])
    if shown.returncode == 0:
        words = shown.stdout.split()
        if len(words) >= 3 and words[1].isdigit() and words[2].isdigit():
            received, sent = int(words[1]), int(words[2])
    return endpoint, received, sent


def masque_counters(cfg: Config) -> tuple[str, int, int]:
    """То же для MASQUE: сервер из настроек usque, байты - со счётчиков интерфейса."""
    counts = []
    for name in ("statistics/rx_bytes", "statistics/tx_bytes"):
        value = read_sysfs(cfg.interface, name) or ""
        counts.append(int(value) if value.isdigit() else 0)
    return masque_endpoint(cfg), counts[0], counts[1]


def tcp_connect(interface: str | None, host: str, port: int, timeout: float) -> bool:
    """Открыть TCP-соединение и сразу закрыть: через интерфейс или напрямую."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            if interface:
                connection.setsockopt(
                    socket.SOL_SOCKET, SO_BINDTODEVICE, interface.encode("ascii") + b"\0"
                )
            connection.settimeout(timeout)
            connection.connect((host, port))
    except (OSError, OverflowError, ValueError):
        return False
    return True


def tls_probe(interface: str, host: str, port: int, timeout: float) -> float | None:
    """Сколько секунд заняло TLS-рукопожатие через интерфейс.

    None - TCP-соединение не открылось: туннель ничего не пропускает. Если
    соединение открылось, а рукопожатие не завершилось за timeout, возвращается
    затраченное время, не меньше timeout: короткие пакеты проходят, данные стоят.
    Так перегрузку узла Cloudflare можно отличить от обрыва туннеля.

    Рукопожатие гоняет данные в обе стороны: ответ сервера с сертификатами -
    несколько полноразмерных пакетов. Сертификат не проверяется: важен не
    собеседник, а то, что данные прошли; что запрос идёт через WARP,
    подтверждает проверочная страница.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    started = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, interface.encode("ascii") + b"\0")
            raw.settimeout(timeout)
            raw.connect((host, port))
            left = started + timeout - time.monotonic()
            if left <= 0:
                return time.monotonic() - started
            raw.settimeout(left)
            try:
                with context.wrap_socket(raw, server_hostname=host):
                    pass
            except socket.timeout:
                return max(timeout, time.monotonic() - started)
    except (OSError, OverflowError, ValueError):
        return None
    return time.monotonic() - started


def fetch_trace(interface: str, host: str, timeout: float) -> str | None:
    """Запросить https://АДРЕС/cdn-cgi/trace через интерфейс; None - ответа нет.

    Сертификат проверяется: он выдан на сам адрес. Без проверки строку warp=on
    мог бы подставить кто угодно на пути.
    """
    request = f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
    try:
        context = ssl.create_default_context()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, interface.encode("ascii") + b"\0")
            raw.settimeout(timeout)
            raw.connect((host, 443))
            with context.wrap_socket(raw, server_hostname=host) as secured:
                secured.sendall(request)
                received = b""
                while len(received) < 16384:
                    chunk = secured.recv(4096)
                    if not chunk:
                        break
                    received += chunk
    except (OSError, ValueError):
        return None
    return received.decode("utf-8", "replace")


def trace_field(text: str | None, name: str) -> str:
    """Значение строки «имя=» из ответа проверочной страницы или ''."""
    for line in (text or "").splitlines():
        if line.startswith(name + "="):
            return line[len(name) + 1:].strip()[:20]
    return ""


def trace_value(text: str | None) -> str:
    """Значение строки warp= из ответа проверочной страницы: on, plus, off или ''."""
    return trace_field(text, "warp")


def read_trace(cfg: Config, interface: str | None = None, seen: dict | None = None) -> str:
    """Что проверочная страница Cloudflare говорит о запросе через туннель.

    В seen, если он передан, - значение gateway= того же ответа: у устройства
    Zero Trust запросы идут через шлюз организации (gateway=on). Решения по нему
    сторож не принимает: Cloudflare это поле не описывает.
    """
    for host in cfg.trace_hosts:
        answer = fetch_trace(interface or cfg.interface, host, cfg.trace_timeout)
        value = trace_value(answer)
        if value:
            if seen is not None:
                seen["gateway"] = trace_field(answer, "gateway")
            return value
    return ""


def count_answers(cfg: Config, interface: str | None) -> int:
    """Сколько проверочных адресов открыло TCP-соединение: через интерфейс или напрямую."""
    with ThreadPoolExecutor(max_workers=len(cfg.targets)) as pool:
        answers = list(
            pool.map(lambda target: tcp_connect(interface, target[0], target[1], cfg.probe_timeout), cfg.targets)
        )
    return sum(1 for answer in answers if answer)


def probe_tunnel(cfg: Config, interface: str | None = None) -> list[float | None]:
    """Время TLS-рукопожатия с каждым проверочным адресом через туннель; None - нет ответа."""
    name = interface or cfg.interface
    with ThreadPoolExecutor(max_workers=len(cfg.targets)) as pool:
        return list(
            pool.map(lambda target: tls_probe(name, target[0], target[1], cfg.probe_timeout), cfg.targets)
        )


def fast_answers(cfg: Config, times: list) -> int:
    """Сколько адресов завершили TLS-рукопожатие не дольше предела."""
    return sum(1 for value in times if value is not None and value <= cfg.probe_slow)


def slow_answers(cfg: Config, times: list) -> int:
    """Сколько адресов ответили, но дольше предела: данные идут с задержкой."""
    return sum(1 for value in times if value is not None and value > cfg.probe_slow)


# Оценка рукопожатия: G - быстрое, S1 - с задержкой до предела, S2 - дольше
# предела или данные не пришли, F - соединение не открылось.
CLASS_WEIGHTS = {"G": 1.0, "S1": 0.5, "S2": 0.0, "F": 0.0}


def classify_times(cfg: Config, times: list) -> tuple[float, list[str]]:
    """Качество одной проверки 0..1 и оценка каждого адреса.

    Качество - средний вес лучших probe_quorum адресов. Адрес, который один не
    отвечает через WARP или отвечает медленно (его порт закрыт или перегружен
    на этом узле Cloudflare), качество не снижает, пока нужное число остальных
    отвечает быстро: иначе оценка навсегда застряла бы ниже порога возврата,
    а одна проверка с задержкой уводила бы трафик.
    """
    classes = []
    for value in times:
        if value is None:
            classes.append("F")
        elif value <= cfg.probe_good:
            classes.append("G")
        elif value <= cfg.probe_slow:
            classes.append("S1")
        else:
            classes.append("S2")
    if not classes:
        return 0.0, []
    weights = sorted((CLASS_WEIGHTS[item] for item in classes), reverse=True)
    best = weights[:max(1, min(cfg.quorum, len(weights)))]
    return round(sum(best) / len(best), 4), classes


def mean_weight(classes: list[str]) -> float:
    """Средний вес всех адресов: им проверка с задержкой входит в оценку качества."""
    if not classes:
        return 0.0
    return round(sum(CLASS_WEIGHTS[item] for item in classes) / len(classes), 4)


# Проверка с качеством ниже этого - задержка. При двух нужных ответах из трёх:
# GFF, GS2S2, S1S1S1 и хуже. GGF (1.0) и GS1F (0.75) задержкой не считаются:
# один медленный или молчащий адрес трафик не уводит.
STALL_BELOW = 0.6


def degraded_tunnel(up: bool, checks: dict) -> bool:
    """Туннель жив, но работает плохо: перегрузка, а не обрыв.

    Нужно доказательство, что данные через туннель проходят: хотя бы один адрес
    вне Cloudflare завершил TLS-рукопожатие, быстро или с опозданием. Одного
    свежего рукопожатия WireGuard мало: после обрыва оно остаётся «свежим» ещё
    до трёх минут. Работающей службы MASQUE тоже мало: usque держит службу и
    интерфейс, пока переподключается.
    """
    answered = int(checks.get("reached") or 0) + int(checks.get("slow") or 0)
    return up and not checks["ok"] and answered > 0


def probe_failure(cfg: Config, reached: int, slow: int, classes: list[str] | None = None) -> str:
    """Причина задержки или отказа по адресам вне Cloudflare."""
    total = len(cfg.targets)
    if slow:
        return (
            f"через WARP данные идут с задержкой: TLS-рукопожатие за {cfg.probe_slow:g} с завершают "
            f"{reached} из {total} адресов вне сети Cloudflare, ещё у {slow} соединение открывается, "
            "а данные идут медленнее"
        )
    medium = (classes or []).count("S1")
    if medium:
        good = (classes or []).count("G")
        return (
            f"через WARP данные идут с задержкой: TLS-рукопожатие быстрее {cfg.probe_good:g} с завершают "
            f"{good} из {total} адресов вне сети Cloudflare, у {medium} оно занимает "
            f"{cfg.probe_good:g}-{cfg.probe_slow:g} с"
        )
    return f"через WARP отвечают {reached} из {total} проверочных адресов вне сети Cloudflare"


def current_trace(cfg: Config, state: dict | None, now: int) -> str:
    """Ответ проверочной страницы: свежий либо недавний, если он был хорошим.

    Страницу незачем спрашивать при каждой проверке: мёртвый туннель сразу
    видят проверочные адреса, а её дело - заметить, что запросы идут мимо WARP.
    Хороший ответ не забывается из-за проверок с задержкой: иначе первая
    исправная проверка после каждого перебоя ждала бы ответа страницы.
    """
    saved = state.get("trace") if isinstance(state, dict) else None
    if (
        cfg.trace_interval > 0
        and isinstance(saved, dict)
        and saved.get("value") in ("on", "plus")
        and 0 <= now - int(saved.get("at") or 0) < cfg.trace_interval
    ):
        return str(saved["value"])
    seen: dict = {}
    value = read_trace(cfg, seen=seen)
    if isinstance(state, dict):
        state["trace"] = {"value": value, "at": now, "gateway": str(seen.get("gateway") or "")}
    return value


def finish_checks(cfg: Config, checks: dict, times: list, live: bool, live_reason: str,
                  state: dict | None, now: int) -> dict:
    """Общая часть проверок обоих протоколов: качество, задержка, отказ туннеля, причина.

    Отказ туннеля (hard) - нет рукопожатия или службы, через туннель не открылось
    ни одно соединение, страница Cloudflare отвечает не warp=on. Задержка (stall) -
    качество проверки ниже STALL_BELOW или страница не ответила. Страницу
    спрашивают последней и только у туннеля без задержки: при перебое её
    тайм-ауты лишь затянули бы проверку.
    """
    probe_q, classes = classify_times(cfg, times)
    connected = sum(1 for value in times if value is not None)
    reached = fast_answers(cfg, times)
    slow = slow_answers(cfg, times)
    asked = live and connected > 0 and probe_q >= STALL_BELOW
    trace = current_trace(cfg, state, now) if asked else ""
    hard, stall, reason = False, False, ""
    if not live:
        hard, reason = True, live_reason
    elif connected == 0:
        hard, reason = True, probe_failure(cfg, 0, 0)
    elif probe_q < STALL_BELOW:
        stall, reason = True, probe_failure(cfg, reached, slow, classes)
    elif trace not in ("on", "plus"):
        if trace:
            hard = True
            reason = f"проверочная страница Cloudflare отвечает warp={trace}: запрос идёт не через WARP"
        else:
            stall = True
            reason = "проверочная страница Cloudflare через туннель не отвечает"
    # Проверка с задержкой входит в оценку средним весом всех адресов: два
    # молчащих адреса из трёх (GFF) хуже трёх медленных (S1S1S1).
    quality = 0.0 if hard or (stall and probe_q >= STALL_BELOW) else (mean_weight(classes) if stall else probe_q)
    checks.update({
        "trace": trace,
        "trace_asked": asked,
        "reached": reached,
        "slow": slow,
        "good": classes.count("G"),
        "connected": connected,
        "times": [None if value is None else round(value, 3) for value in times],
        "classes": classes,
        "total": len(cfg.targets),
        "q": quality,
        "stall": hard or stall,
        "hard": hard,
        "uplink": None,
        "ok": not (hard or stall),
        "reason": reason,
    })
    # Туннель жив, но данные через него не идут или идут с задержкой: перебор
    # серверов WireGuard тут не поможет.
    checks["degraded"] = degraded_tunnel(live, checks)
    if quality < 1:
        # Те же адреса напрямую: отличить отказ WARP от потери связи сервером.
        checks["uplink"] = count_answers(cfg, None) >= cfg.quorum
    return checks


def check_health(cfg: Config, now: int, state: dict | None = None, transport: str = "wireguard") -> dict:
    """Выполнить все проверки туннеля. Ключи: q - качество 0..1, stall - задержка,
    hard - туннель не отвечает, ok - проверка прошла чисто, reason - что не так."""
    if transport == "masque":
        return check_masque_health(cfg, now, state)
    age = handshake_age(cfg, now)
    endpoint, received, sent = tunnel_counters(cfg)
    times = probe_tunnel(cfg)
    fresh = age is not None and age <= cfg.handshake_max_age
    if age is None:
        reason = "рукопожатия с Cloudflare ещё не было"
    elif not fresh:
        reason = f"последнее рукопожатие с Cloudflare было {format_age(age)} назад"
    else:
        reason = ""
    checks = {
        "transport": "wireguard",
        "handshake_age": age,
        "endpoint": endpoint,
        "received": received,
        "sent": sent,
    }
    return finish_checks(cfg, checks, times, fresh, reason, state, now)


def check_masque_health(cfg: Config, now: int, state: dict | None = None) -> dict:
    """Проверки туннеля MASQUE.

    Рукопожатия, которое можно было бы спросить у ядра, у MASQUE нет: вместо него
    проверяется, что служба usque работает и её интерфейс существует. Остальные
    проверки те же, что у WireGuard.
    """
    service = masque_service_state(cfg)
    present = interface_kind(cfg) == "tun"
    endpoint, received, sent = masque_counters(cfg)
    times = probe_tunnel(cfg) if present else [None] * len(cfg.targets)
    running = service == "active" and present
    if service != "active":
        reason = "служба туннеля MASQUE не работает"
    elif not present:
        reason = f"служба туннеля MASQUE ещё не создала интерфейс {cfg.interface}"
    else:
        reason = ""
    checks = {
        "transport": "masque",
        "service": service,
        "interface": present,
        "endpoint": endpoint,
        "received": received,
        "sent": sent,
    }
    return finish_checks(cfg, checks, times, running, reason, state, now)


# --- Сообщения ---


def server_note(cfg: Config) -> str:
    return f" Сервер: {cfg.server_label}." if cfg.server_label else ""


def setup_message(cfg: Config, problem: str) -> str:
    return (
        f"AWG {cfg.node}: выход через WARP не работает: {problem}. Зарубежный трафик выходит с "
        f"собственного адреса сервера. Исправить: kalimera-deploy --resume на ENTRY.{server_note(cfg)}"
    )


def nothing_answers_text(extra: str = "") -> str:
    """Не отвечают оба протокола WARP: одна фраза для сообщения и для строки состояния.

    extra - необязательное продолжение без точки в конце, например рекомендация,
    что делать дальше.
    """
    text = (
        "ни WireGuard, ни MASQUE не отвечают: зарубежный трафик этого сервера выходит с его "
        "собственного адреса"
    )
    extra = extra.strip().rstrip(".")
    return f"{text}. {extra}" if extra else text


# Подпись сервера в настройках и второй EXIT каскада: его путь в команде
# exit-path prefer и его название в предложном падеже.
OTHER_EXIT = {
    "основной EXIT": ("standby", "резервном EXIT"),
    "резервный EXIT": ("primary", "основном EXIT"),
}


def prefer_advice(cfg: Config) -> str:
    """Совет поменять серверы ролями, когда на этом EXIT не отвечает ни один протокол WARP.

    Сторож не знает, работает ли WARP на втором EXIT и какой путь сейчас
    предпочитаемый: это видно только с ENTRY, поэтому совет условный. Точный ответ
    даёт cascade-check: он сравнивает строки обоих серверов. Когда EXIT в каскаде
    один, подписи сервера нет и советовать нечего.
    """
    other = OTHER_EXIT.get(cfg.server_label)
    if other is None:
        return ""
    name, place = other
    return (
        f"Если на {place} выход через WARP работает, сделайте его предпочитаемым: "
        f"на ENTRY выполните exit-path prefer {name}. Если на ENTRY включён exit-path warp act, "
        "трафик перейдёт сам"
    )


def nothing_message(cfg: Config, extra: str = "") -> str:
    return (
        f"AWG {cfg.node}: {nothing_answers_text(extra)}. Сторож продолжает попытки: MASQUE - "
        f"постоянно, WireGuard - раз в {format_age(cfg.masque_retry_wireguard)}.{server_note(cfg)}"
    )


def times_word(count: int) -> str:
    """«раз» или «раза» после числа."""
    tail = abs(int(count)) % 100
    if 11 <= tail <= 14:
        return "раз"
    return "раза" if tail % 10 in (2, 3, 4) else "раз"


def episode_cause(episode: dict) -> tuple[str, str, str]:
    """Что происходило с WARP: подлежащее, сказуемое в прошедшем и в настоящем времени."""
    reason = str(episode.get("reason") or "")
    if "не через WARP" in reason:
        return "запросы через туннель", "шли мимо WARP", "идут мимо WARP"
    if episode.get("hard"):
        return "туннель WARP", "переставал отвечать", "не отвечает"
    return "данные через туннель", "шли с задержкой в секунды", "идут с задержкой в секунды"


def keep_note(state: dict, episode: dict | None = None) -> str:
    if not state["sticky"]["ok"]:
        return "открытые соединения обрываются при каждом переключении"
    if episode is not None and episode.get("hard"):
        # Туннель не отвечал: соединения через WARP оборваны сразу (depart).
        return "соединения, открытые через WARP, оборваны, и приложения открывают их заново напрямую"
    return "открытые соединения не обрываются"


def episode_open_message(cfg: Config, state: dict, episode: dict, now: int) -> str:
    if not episode["from_warp"]:
        reason = str(episode.get("reason") or "туннель не прошёл проверки")
        return (
            f"AWG {cfg.node}: выход через WARP не включается: {reason}. Зарубежный трафик выходит с "
            "собственного адреса сервера. Сторож продолжает проверки и включит WARP сам: подробно - "
            f"exit-warp status.{server_note(cfg)}"
        )
    subject, past, present = episode_cause(episode)
    count = int(episode["departures"])
    span = format_span(now - int(episode["start"]))
    what = f"за {span} {subject} {count} {times_word(count)} {past}" if count > 1 else f"{subject} {present} уже {span}"
    hold, _why = hold_seconds(cfg, state, str(state["transport"]), now, mode="direct")
    return (
        f"AWG {cfg.node}: WARP работает с перебоями: {what}. Пока перебои, новые соединения клиентов "
        f"выходят с собственного адреса сервера; {keep_note(state, episode)}. На WARP трафик возвращается сам "
        f"после {hold} с проверок без задержек: подробно - exit-warp status.{server_note(cfg)}"
    )


def episode_summary_message(cfg: Config, state: dict, episode: dict, now: int) -> str:
    calm = format_span(now - int(state["since"]))
    if not episode["from_warp"]:
        return (
            f"AWG {cfg.node}: выход через WARP работает: трафик идёт через WARP {calm} без перебоев; до "
            f"этого {format_span(episode['direct_seconds'])} выходил с собственного адреса сервера."
            f"{server_note(cfg)}"
        )
    count = int(episode["departures"])
    lasted = format_span(max(0, int(state["since"]) - int(episode["start"])))
    transport = str(state["transport"])
    changed = (
        f"; протокол сменился на {TRANSPORT_TITLES[transport]}"
        if transport != episode["transport_at_start"] else ""
    )
    return (
        f"AWG {cfg.node}: перебои WARP закончились. Длились {lasted}: трафик уходил на прямой выход "
        f"{count} {times_word(count)}, напрямую в сумме {format_span(episode['direct_seconds'])}, на "
        f"медленном WARP {format_span(episode['degraded_seconds'])}{changed}. Сейчас: через WARP {calm} "
        f"без перебоев.{server_note(cfg)}"
    )


def episode_reminder_message(cfg: Config, state: dict, episode: dict, now: int) -> str:
    count = int(episode["departures"])
    where = "через WARP" if state["mode"] == "warp" else "напрямую"
    return (
        f"AWG {cfg.node}: WARP всё ещё с перебоями: с {format_time(int(episode['start']))} трафик уходил "
        f"на прямой выход {count} {times_word(count)}, напрямую в сумме "
        f"{format_span(episode['direct_seconds'])}. Сейчас трафик идёт {where}: подробно - exit-warp "
        f"status.{server_note(cfg)}"
    )


def transport_line_message(cfg: Config, transport: str, since: int) -> str:
    moment = time.strftime("%H:%M UTC", time.gmtime(int(since)))
    if transport == "masque":
        return (
            f"AWG {cfg.node}: выход через WARP идёт по MASQUE: WireGuard с {moment} работал с "
            f"задержками данных.{server_note(cfg)}"
        )
    return (
        f"AWG {cfg.node}: выход через WARP снова идёт по WireGuard: MASQUE с {moment} работал с "
        f"перебоями.{server_note(cfg)}"
    )


def logic_error_message(cfg: Config, error: str) -> str:
    return (
        f"AWG {cfg.node}: сторож WARP: ошибка в логике выбора пути, зарубежный трафик выходит с "
        f"собственного адреса сервера: {error}. Сторож повторяет решение при каждой проверке."
        f"{server_note(cfg)}"
    )


def utc_day(now: int) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(int(now)))


# Сколько важных сообщений (kind="alert") отправляется сверх суточного предела.
ALERT_EXTRA = 3


def queue_notice(cfg: Config, state: dict, text: str, now: int, kind: str = "event") -> bool:
    """Поставить сообщение в очередь. False - не поставлено: за сутки их уже notice_daily_cap.

    Сообщения о том, что WARP не настраивается (kind="setup"), в счёт не идут:
    о каждой причине сообщается один раз и так. Важные (kind="alert": не
    отвечает ни один протокол, ошибка в логике сторожа) отправляются и сверх
    предела, но не больше ALERT_EXTRA. Если за прошлые сутки что-то не
    отправлено, первое сообщение новых суток говорит об этом.
    """
    if kind != "setup":
        day = dict(state.get("notices_day") or {})
        today = utc_day(now)
        if day.get("day") != today:
            dropped = int(day.get("dropped") or 0)
            if dropped > 0 and day.get("day"):
                text += (
                    f" {day['day']} не отправлено сообщений сверх {cfg.notice_daily_cap} за сутки: {dropped}; "
                    "история переходов - в exit-warp status."
                )
            day = {"day": today, "count": 0, "dropped": 0}
        limit = cfg.notice_daily_cap + (ALERT_EXTRA if kind == "alert" else 0)
        if int(day.get("count") or 0) >= limit:
            day["dropped"] = int(day.get("dropped") or 0) + 1
            state["notices_day"] = day
            log(text)
            log(f"сообщение в Telegram не отправлено: за сутки их уже {int(day.get('count') or 0)}")
            return False
        day["count"] = int(day.get("count") or 0) + 1
        state["notices_day"] = day
    log(text)
    # Новое событие - повод попробовать отправку сейчас: пауза перед повтором у
    # первого в очереди снимается, счёт попыток остаётся.
    waiting = [
        {key: value for key, value in notice.items() if key != "retry_at"} if index == 0 else notice
        for index, notice in enumerate(state["notices"])
    ]
    state["notices"] = (waiting + [{"text": text, "at": now}])[-NOTICES_KEPT:]
    return True


def notice_due(notice: dict, now: int) -> bool:
    """Пора ли отправлять сообщение: пауза после неудачной отправки вышла.

    Пауза дольше наибольшей значит, что часы перевели назад: ждать её незачем.
    """
    left = int(notice.get("retry_at") or 0) - now
    return left <= 0 or left > NOTICE_RETRY_MAX_SECONDS


def send_notices(cfg: Config, state: dict, now: int) -> bool:
    """Отправить одно накопленное сообщение; остальные ждут следующих проверок.

    Код возврата 3 - Telegram на сервере не настроен: это не ошибка, повторять
    нечего. На отправку - не больше notice_timeout секунд: состояние уже записано,
    и долгая отправка не задерживает решения. Неотправленное сообщение
    повторяется не на каждой проверке, а с растущей паузой (NOTICE_RETRY_SECONDS и
    дальше вдвое, до NOTICE_RETRY_MAX_SECONDS). True - очередь изменилась.
    """
    before = list(state["notices"])
    if not cfg.notify_command:
        state["notices"] = []
        return bool(before)
    kept = [notice for notice in before if now - int(notice.get("at") or 0) <= NOTICE_KEEP_SECONDS]
    if kept and notice_due(kept[0], now):
        # Отправитель ждёт Telegram не дольше, чем сторож ждёт его самого: иначе
        # оборванная здесь отправка могла всё же дойти, а следующая проверка слала
        # то же сообщение снова.
        os.environ["KALIMERA_NOTIFY_MAX_TIME"] = str(max(1, cfg.notice_timeout - 2))
        code = run(cfg.notify_command + [str(kept[0]["text"])], timeout=cfg.notice_timeout).returncode
        if code in (0, 3):
            kept = kept[1:]
        elif code != NOTICE_HELD_CODE:
            tries = int(kept[0].get("tries") or 0) + 1
            wait = min(NOTICE_RETRY_MAX_SECONDS, NOTICE_RETRY_SECONDS * 2 ** min(tries - 1, 10))
            kept[0] = dict(kept[0], tries=tries, retry_at=now + wait)
    state["notices"] = kept
    return kept != before


# --- Оценка качества, срок проверки, затишья ---


def decay_penalty(cfg: Config, state: dict, now: int) -> None:
    """Штраф убывает вдвое за penalty_half_life секунд, в том числе пока трафик идёт напрямую."""
    penalty = state["penalty"]
    passed = max(0, now - int(penalty.get("at") or now))
    factor = 2 ** (-passed / cfg.penalty_half_life)
    for name in TRANSPORTS:
        penalty[name] = round(float(penalty.get(name) or 0.0) * factor, 3)
    penalty["at"] = now


def current_penalty(cfg: Config, state: dict, transport: str, now: int) -> float:
    penalty = state["penalty"]
    passed = max(0, now - int(penalty.get("at") or now))
    return float(penalty.get(transport) or 0.0) * 2 ** (-passed / cfg.penalty_half_life)


def recent_lulls(cfg: Config, state: dict, now: int) -> list[int]:
    return [
        int(length) for at, length in state.get("lulls") or []
        if now - int(at) < cfg.lull_window and int(length) < cfg.lull_max
    ]


def hold_seconds(cfg: Config, state: dict, transport: str, now: int, mode: str | None = None) -> tuple[int, str]:
    """Срок проверок без задержек до возврата на WARP и что его определило.

    start - первое включение; base - обычный срок; penalty - штраф за частые
    уходы; lull - затишья между перебоями были короткими.
    """
    if (mode or state["mode"]) == "starting":
        return cfg.start_seconds, "start"
    penalty = current_penalty(cfg, state, transport, now)
    base = cfg.hold_base + cfg.hold_slope * max(0.0, penalty - cfg.penalty_step)
    lulls = recent_lulls(cfg, state, now)
    lull = math.ceil(cfg.lull_factor * max(lulls)) if lulls else 0
    hold = int(min(cfg.hold_max, max(cfg.hold_base, int(base + 1e-9), lull)))
    if lull > cfg.hold_base and lull >= base:
        why = "lull"
    elif int(base + 1e-9) > cfg.hold_base:
        why = "penalty"
    else:
        why = "base"
    return hold, why


def update_scores(cfg: Config, state: dict, transport: str, checks: dict, now: int) -> int:
    """Учесть проверку: оценка качества, штраф, затишья, счётчики подряд. Возвращает её вес в секундах."""
    last = state["last_sample_at"]
    passed = 10 if last is None else max(0, now - int(last))
    step = min(passed, QUALITY_STEP_MAX)
    quality = float(checks.get("q") or 0.0)
    stall = bool(checks.get("stall"))
    hard = bool(checks.get("hard"))
    decay = 2 ** (-step / cfg.quality_half_life)
    score = float(state["quality"].get(transport) or 0.0) * decay + 100 * quality * (1 - decay)
    state["quality"][transport] = round(max(0.0, min(100.0, score)), 3)
    decay_penalty(cfg, state, now)
    # Затишье - время между двумя настоящими перебоями: REAL_STALL_TICKS и больше
    # проверок с задержкой подряд. Одиночная медленная проверка трафик не уводит
    # и затишья не делит.
    run = int(state["fail"])
    if stall:
        if run == 0:
            state["stall_since"] = now
        if run + 1 == REAL_STALL_TICKS:
            if state["clean_since"] is not None:
                length = int(state["stall_since"] or now) - int(state["clean_since"])
                if 0 <= length < cfg.lull_max:
                    state["lulls"].append([now, length])
            state["clean_since"] = None
    elif run >= REAL_STALL_TICKS and state["clean_since"] is None:
        # Первая проверка без задержки после перебоя: началось затишье.
        state["clean_since"] = now
    state["lulls"] = [item for item in state["lulls"] if now - int(item[0]) < cfg.lull_window][-LULLS_KEPT:]
    state["fail"] = int(state["fail"]) + 1 if stall else 0
    state["hard_run"] = int(state["hard_run"]) + 1 if hard else 0
    state["samples"] = (state["samples"] + [{
        "at": now,
        "q": int(round(quality * 100)),
        "stall": stall,
        "hard": hard,
        "classes": "".join("s" if item == "S1" else item[:1] for item in checks.get("classes") or []),
    }])[-SAMPLES_KEPT:]
    if int(checks.get("connected") or 0) > 0 and not hard:
        state["attempt_answered"] = True
    state["last_sample_at"] = now
    return min(passed, CREDIT_STEP_MAX)


def recent_stalls(state: dict, count: int = 6) -> int:
    return sum(1 for item in state["samples"][-count:] if item.get("stall") or item.get("hard"))


# --- Переключение ---


def fresh_tunnel(state: dict, transport: str) -> None:
    """Туннель создан или переподключён заново: оценка с нуля, ответ страницы спрашивается снова."""
    quality = state.get("quality")
    if isinstance(quality, dict):
        quality[transport] = 0.0
    state["trace"] = {"value": "", "at": 0}


def enter_direct(cfg: Config, state: dict, mode: str, reason: str, now: int, cut: str = "warp") -> None:
    """Перевести новые соединения на собственный адрес сервера и записать, почему.

    cut - что с соединениями, открытыми через WARP: warp - оборвать сразу;
    drain - дать им drain_seconds дождаться конца перебоя; none - их нет.
    Без отметок соединений обрываются все соединения клиентов, как раньше.
    """
    previous = state["mode"]
    lasted = now - int(state["since"])
    removed = remove_rules(switch_priorities(cfg))
    if not state["sticky"]["ok"]:
        if removed:
            flush_connections(cfg)
        state.update({"warp_flows": False, "drain_until": None})
    else:
        if removed:
            forget_unmarked(cfg, state)
            flush_resolver(cfg)
        if cut == "warp" and state["warp_flows"]:
            cut_connections(cfg, state, "warp")
        elif cut == "drain" and state["warp_flows"]:
            state["drain_until"] = now + cfg.drain_seconds
    state.update({
        "mode": mode, "since": now, "reason": reason, "healthy_since": None, "credit": 0,
        "attempt_since": now, "attempt_answered": False, "linger_at": None,
    })
    state["redial"].update({"at": now, "step": 0, "verifying": 0, "forced": False})
    if previous != mode:
        record_event(cfg, now, mode, reason, lasted)


def depart(cfg: Config, state: dict, transport: str, kind: str, reason: str, now: int) -> None:
    """Уход с WARP (или неудачное включение): новые соединения идут напрямую.

    kind: hard - туннель не отвечает, соединения через WARP обрываются сразу;
    soft - данные идут с задержкой, соединения через WARP ждут конца перебоя.
    Уход с WARP добавляет протоколу штраф: срок проверки до возврата растёт,
    если уходы частые.
    """
    from_warp = state["mode"] == "warp"
    score = int(round(float(state["quality"].get(transport) or 0.0)))
    if from_warp:
        decay_penalty(cfg, state, now)
        state["penalty"][transport] = min(float(PENALTY_MAX), state["penalty"][transport] + cfg.penalty_step)
        recent = [item for item in state["departures"][transport] if now - int(item) < DEPARTURE_WINDOW] + [now]
        state["departures"][transport] = recent
        state["last_fallback"] = now
        state["switch_soon"] = len(recent) >= 2
        state["warp_span"] = max(0, now - int(state["since"]))
        state["warp_span_transport"] = transport
    enter_direct(cfg, state, "direct", reason, now, ("warp" if kind == "hard" else "drain") if from_warp else "none")
    episode = state["episode"]
    if episode is None:
        episode = {
            "start": now, "departures": 0, "direct_seconds": 0, "degraded_seconds": 0, "opened": False,
            "last_reminder": 0, "transport_at_start": transport, "transports": [transport], "reason": "",
            "hard": False, "from_warp": False,
        }
        state["episode"] = episode
    episode["reason"] = reason
    episode["hard"] = kind == "hard"
    if from_warp:
        episode["departures"] = int(episode["departures"]) + 1
        episode["from_warp"] = True
        log(f"зарубежный трафик переведён на прямой выход: {reason} (качество WARP {score})")
    else:
        log(f"выход через WARP не включился: {reason}")


def switch_on(cfg: Config, state: dict, now: int) -> bool:
    """Направить новые соединения через WARP. False, если правила не создались."""
    ready, _changed = ensure_rules(switch_rules(cfg))
    if not ready:
        remove_rules(switch_priorities(cfg))
        return False
    previous = state["mode"]
    lasted = now - int(state["since"])
    if state["sticky"]["ok"]:
        # Соединения, открытые напрямую, остаются на прямом выходе: через
        # direct_linger_seconds их переводит на WARP decide.
        forget_unmarked(cfg, state)
        flush_resolver(cfg)
        linger = now + cfg.direct_linger_seconds if cfg.direct_linger_seconds > 0 else None
    else:
        flush_connections(cfg)
        linger = None
    state.update({
        "mode": "warp", "since": now, "reason": "", "fail": 0, "hard_run": 0, "credit": 0,
        "drain_until": None, "linger_at": linger, "warp_flows": bool(state["sticky"]["ok"]),
    })
    transport_works(cfg, state)
    if previous == "direct":
        record_event(cfg, now, "warp", "туннель снова исправен", lasted)
        log(f"зарубежный трафик снова идёт через WARP: перерыв длился {format_age(lasted)}")
    else:
        record_event(cfg, now, "warp", "туннель исправен", None)
        log("зарубежный трафик направлен через WARP")
    return True


def rotate_endpoint(cfg: Config, profile: dict, state: dict, age: int | None) -> None:
    """Пока трафик идёт напрямую, а рукопожатия нет, пробовать другой сервер Cloudflare.

    Один шаг раз в несколько проверок: рукопожатию нужно время. Сервер, на
    котором туннель заработал, остаётся и запоминается до следующего отказа.

    После каждого полного круга без единого ответа шаг становится вдвое реже,
    до ROTATE_SLOWDOWN_LIMIT раз: серверу, которому Cloudflare не отвечает
    совсем, незачем часто стучаться и писать об этом в журнал.
    """
    endpoint = state["endpoint"]
    if age is not None and age <= cfg.handshake_max_age:
        endpoint.update({"stale_ticks": 0, "steps": 0})
        return
    rounds = int(endpoint["steps"]) // int(endpoint["count"]) if int(endpoint["count"]) > 0 else 0
    slowdown = min(2 ** rounds, ROTATE_SLOWDOWN_LIMIT)
    endpoint["stale_ticks"] = int(endpoint["stale_ticks"]) + 1
    if endpoint["stale_ticks"] < cfg.endpoint_rotate_ticks * slowdown:
        return
    candidates = endpoint_candidates(cfg, profile, state)
    endpoint["stale_ticks"] = 0
    if len(candidates) < 2:
        return
    endpoint["index"] = (int(endpoint["index"]) + 1) % len(candidates)
    endpoint["count"] = len(candidates)
    endpoint["steps"] = int(endpoint["steps"]) + 1
    target = candidates[endpoint["index"]]
    changed = run(["wg", "set", cfg.interface, "peer", profile["public_key"], "endpoint", target])
    if changed.returncode != 0:
        return
    if rounds == 0:
        log(f"рукопожатия с Cloudflare нет: туннель WARP переведён на сервер Cloudflare {target}")
    if endpoint["steps"] % len(candidates) == 0:
        # Круг пройден. Дальше о каждом шаге журнал молчит: довольно одной строки на круг.
        slower = min(2 ** (endpoint["steps"] // len(candidates)), ROTATE_SLOWDOWN_LIMIT)
        log(
            f"ни один из {len(candidates)} серверов Cloudflare не ответил на рукопожатие; "
            f"перебор продолжается реже, шаг раз в {cfg.endpoint_rotate_ticks * slower} проверок"
        )


def nobody_answers(state: dict) -> bool:
    """Пройден ли полный круг серверов Cloudflare без единого ответа."""
    endpoint = state.get("endpoint") or {}
    count = int(endpoint.get("count") or 0)
    return count > 0 and int(endpoint.get("steps") or 0) >= count


# --- Переподключение туннеля ---


def redial_due(cfg: Config, state: dict, transport: str, checks: dict, now: int) -> bool:
    """Пора ли переподключить туннель: трафик напрямую, перебои продолжаются, срок по расписанию вышел.

    Переподключение MASQUE (перезапуск usque) обрывает соединения через WARP,
    поэтому первые drain_seconds после ухода оно их ждёт: короткий перебой они
    переживают. Дальше перебои продолжаются, и туннель, который лечит только
    перезапуск, важнее соединений на нём. У WireGuard без рукопожатия вместо
    этого перебираются серверы Cloudflare (rotate_endpoint). Команда exit-warp on
    переподключает туннель без этих условий.
    """
    record = state["redial"]
    if state["mode"] not in ("direct", "starting") or state["problem"]:
        return False
    if record["forced"]:
        return transport == "wireguard" or checks.get("service") == "active"
    if transport == "wireguard":
        age = checks.get("handshake_age")
        if age is None or age > cfg.handshake_max_age:
            return False
    elif checks.get("service") != "active":
        return False
    elif state["warp_flows"] and now - int(state["since"]) < cfg.drain_seconds:
        return False
    if int(state["credit"]) != 0 or recent_stalls(state) < 2:
        return False
    schedule = cfg.redial_schedule
    gap = schedule[min(int(record["step"]), len(schedule) - 1)]
    since = record["at"] if record["at"] is not None else state["attempt_since"]
    return since is None or now - int(since) >= gap


def redial(cfg: Config, state: dict, profile: dict, transport: str, checks: dict, now: int) -> bool:
    """Переподключить туннель.

    WireGuard - следующий порт того же сервера Cloudflare: у пакетов новый путь,
    открытые соединения не рвутся, порт этого сервера прежний. MASQUE -
    перезапуск службы usque.
    """
    record = state["redial"]
    before = int(round(float(state["quality"].get(transport) or 0.0)))
    forced = bool(record["forced"])
    record["forced"] = False
    if transport == "wireguard":
        current = str(checks.get("endpoint") or "")
        host, _separator, port = current.rpartition(":")
        ports = endpoint_ports(cfg, profile)
        if not host or len(ports) < 2:
            return False
        index = ports.index(int(port)) if port.isdigit() and int(port) in ports else -1
        # Порты, которые уже не помогли (их вернул follow_redial), пропускаются:
        # иначе после каждого возврата сторож пробовал бы один и тот же порт.
        offset = 1 + int(record.get("skip") or 0) % (len(ports) - 1)
        target = f"{host}:{ports[(index + offset) % len(ports)]}"
        if run(["wg", "set", cfg.interface, "peer", profile["public_key"], "endpoint", target]).returncode != 0:
            return False
        record.update({"prev": current, "verifying": cfg.redial_verify_ticks, "verify_hard": 0})
        what = f"сервер Cloudflare {target}"
    else:
        if state["warp_flows"]:
            # Перезапуск usque их всё равно оборвёт: пусть приложения сразу
            # откроют их заново напрямую.
            cut_connections(cfg, state, "warp")
            log("соединения клиентов через WARP оборваны перед перезапуском MASQUE")
        if run(["systemctl", "restart", "--no-block", cfg.masque_unit], timeout=30).returncode != 0:
            return False
        record.update({"prev": "", "verifying": 0, "verify_hard": 0})
        what = "служба MASQUE перезапущена"
    fresh_tunnel(state, transport)
    record.update({
        "at": now, "step": int(record["step"]) + (0 if forced else 1), "count": int(record["count"]) + 1,
        "what": what, "before": before, "measure_at": now + 60,
    })
    log(f"переподключение WARP: {what} (качество до: {before})")
    return True


def follow_redial(cfg: Config, state: dict, profile: dict, transport: str, checks: dict, now: int) -> None:
    """После переподключения: записать, помогло ли оно; у WireGuard вернуть прежний сервер,
    если следующие redial_verify_ticks проверок туннель не отвечал совсем."""
    record = state["redial"]
    if record["measure_at"] is not None and now >= int(record["measure_at"]):
        log(
            f"после переподключения WARP качество {int(round(state['quality'].get(transport) or 0))} "
            f"(было {record['before']})"
        )
        record["measure_at"] = None
    if int(record["verifying"]) <= 0:
        return
    record["verifying"] = int(record["verifying"]) - 1
    if checks.get("hard"):
        record["verify_hard"] = int(record.get("verify_hard") or 0) + 1
    if record["verifying"] == 0 and int(record.get("verify_hard") or 0) >= cfg.redial_verify_ticks:
        previous = str(record.get("prev") or "")
        if transport == "wireguard" and previous:
            run(["wg", "set", cfg.interface, "peer", profile["public_key"], "endpoint", previous])
            record["skip"] = int(record.get("skip") or 0) + 1
            log(f"переподключение WARP не помогло: туннель не отвечал; возвращён сервер Cloudflare {previous}")
    elif record["verifying"] == 0:
        record["skip"] = 0


# --- Выбор протокола туннеля ---


def other_transport(transport: str) -> str:
    return "masque" if transport == "wireguard" else "wireguard"


def set_transport(state: dict, transport: str, now: int) -> None:
    state.update({"transport": transport, "unanswered_since": now, "healthy_since": None})
    fresh_tunnel(state, transport)


def current_transport(cfg: Config, state: dict, now: int) -> str:
    """Протокол этой проверки. MASQUE, которого на сервере больше нет, заменяет WireGuard.

    Протокол, закреплённый оператором, сторож не меняет. Команда exit-warp
    transport сама переводит трафик на время смены; здесь закреплённый протокол
    только восстанавливается, если состояние начато заново (после перезагрузки).
    """
    pin = transport_pin(cfg)
    if pin == "masque" and not masque_available(cfg):
        pin = ""
    if pin and state["transport"] != pin:
        if state["mode"] == "warp":
            # Закреплённый MASQUE снова установлен, а трафик идёт через WireGuard:
            # смена туннеля - выбор оператора, а не отказ. Как в exit-warp transport.
            enter_direct(cfg, state, "starting", f"снова доступен протокол, закреплённый командой "
                         f"exit-warp transport {pin}", now)
            state["fail"] = 0
        if pin == "masque":
            state["masque_reason"] = "operator"
        set_transport(state, pin, now)
    if state["transport"] == "masque" and not masque_available(cfg):
        set_transport(state, "wireguard", now)
        log("туннель MASQUE на этом сервере не установлен: сторож вернулся к WireGuard")
    if state["unanswered_since"] is None:
        state["unanswered_since"] = now
    return str(state["transport"])


def transport_works(cfg: Config, state: dict) -> None:
    """Трафик пошёл через WARP: протокол запоминается, отметки о молчании снимаются."""
    state.update({"wireguard_silent": False, "masque_silent": False, "nothing_answers": False})
    write_word(cfg, cfg.transport_file, str(state["transport"]))
    # MASQUE работает потому, что WireGuard не ответил: это событие остаётся в
    # силе. Отметка «ничего не отвечает» снимается: следующий такой случай - новый.
    write_word(cfg, cfg.transport_reported_file, "masque" if state["transport"] == "masque" else "")


def report_transport(cfg: Config, state: dict, fact: str, message: str, now: int) -> None:
    """Сообщить о событии с протоколами один раз; отметка в /var/lib переживает перезагрузку."""
    known = read_word(cfg.transport_reported_file)
    if known == fact or known == "nothing" or state["mode"] == "off":
        # Пока WARP выключен оператором, о его протоколах не сообщается.
        log(message)
        return
    # Отметка ставится, только если сообщение ушло в очередь: иначе о событии
    # не узнали бы ни сейчас, ни после.
    if queue_notice(cfg, state, message, now, kind="alert" if fact == "nothing" else "event"):
        write_word(cfg, cfg.transport_reported_file, fact)


def declare_nothing_answers(cfg: Config, state: dict, now: int) -> None:
    state["nothing_answers"] = True
    report_transport(cfg, state, "nothing", nothing_message(cfg, prefer_advice(cfg)), now)


def trial_due(cfg: Config, state: dict, transport: str, now: int) -> bool:
    """Пора ли попробовать другой протокол: трафик давно напрямую, перебои продолжаются.

    Протокол, закреплённый оператором, не меняется. Другой протокол, на котором
    перебои были недавно, отложен (backoff). Когда не отвечают оба, сторож
    остаётся на MASQUE и пробует WireGuard раз в masque_retry_wireguard секунд.
    """
    if state["mode"] != "direct" or transport_pin(cfg) or not masque_available(cfg):
        return False
    if transport == "wireguard" and state["wg_return"].get("announce") and (
        int(state["fail"]) > 0 or state["problem"]
    ):
        # Сторож сам вернул трафик с исправного MASQUE, а WireGuard его так и не
        # взял: назад на MASQUE сразу, без срока на прямом выходе и отсрочки.
        return True
    since = state["attempt_since"] if state["attempt_since"] is not None else now
    wait = cfg.transport_trial_soon_seconds if state["switch_soon"] else cfg.transport_trial_seconds
    # Нынешняя проверка тоже с задержкой: пока протокол снова работает, накопленный
    # срок на нём ближе к возврату, чем проба другого с нуля. Задержкой считается и
    # проверка, которая не сбой, но и не чистая, если чистых не было весь срок:
    # иначе «наполовину медленный» туннель держал бы трафик на прямом выходе
    # сколько угодно, не давая попробовать другой протокол.
    unclean = state.get("unclean_since")
    lingering = unclean is not None and now - int(unclean) >= wait
    if now - int(since) < wait or not (int(state["fail"]) > 0 or state["problem"] or lingering):
        return False
    other = other_transport(transport)
    if state["nothing_answers"]:
        if transport == "wireguard":
            return True
        tried = state.get("wireguard_tried")
        return tried is None or now - int(tried) >= cfg.masque_retry_wireguard
    backoff = state["backoff"][other]
    if not state["attempt_answered"] and backoff.get("answered"):
        # Нынешний протокол за всю попытку не ответил ни разу, а отложенный
        # отвечал, пусть и с перебоями: с ним вернуться на WARP можно, с
        # молчащим - нет. Отсрочка его не держит.
        return True
    return int(backoff["until"]) <= now


def start_trial(cfg: Config, state: dict, transport: str, now: int) -> None:
    """Перейти на другой протокол. Нынешний откладывается: 20 минут, при повторе вдвое дольше."""
    other = other_transport(transport)
    answered = bool(state["attempt_answered"])
    current = state["backoff"][transport]
    length = int(current.get("len") or 0) or cfg.transport_backoff_seconds
    if state.get("warp_span_transport") == transport:
        # Удвоение - для протокола, который ломается вскоре после каждого
        # возврата. Чем дольше перед этим перебоем протокол нёс трафик через
        # WARP, тем меньше от удвоения остаётся: вдвое за каждые
        # transport_backoff_seconds. Протоколы, попадающие в перебои по очереди,
        # не ждут друг друга часами.
        span = int(state.get("warp_span") or 0)
        length = max(cfg.transport_backoff_seconds, int(length * 2 ** (-span / cfg.transport_backoff_seconds)))
    # Отрезок учтён один раз: повторная неудача в том же перебое удваивает срок.
    state["warp_span"] = 0
    state["backoff"][transport] = {
        "until": now + length,
        "len": min(2 * length, cfg.transport_backoff_max_seconds),
        "answered": answered,
    }
    if not answered:
        state[f"{transport}_silent"] = True
        if transport == "wireguard":
            state["wireguard_tried"] = now
    if other == "masque":
        state["masque_reason"] = "slow" if answered else "silent"
        # Следующий круг WireGuard считается с начала и идёт в обычном темпе.
        state["endpoint"].update({"steps": 0, "stale_ticks": 0})
        note_wireguard_left(cfg, state, now)
    if state["warp_flows"]:
        # Туннель сменится: соединения через прежний пропадут вместе с ним.
        cut_connections(cfg, state, "warp")
    set_transport(state, other, now)
    state.update({
        "credit": 0, "attempt_since": now, "attempt_answered": False, "switch_soon": False, "lulls": [],
        "unclean_since": None,
        "clean_since": None, "hard_run": 0, "fail": 0,
    })
    state["redial"].update({"at": now, "step": 0, "verifying": 0})
    why = "не отвечает" if not answered else "работает с перебоями"
    log(
        f"{TRANSPORT_TITLES[transport]} {why}, трафик идёт напрямую: сторож пробует "
        f"{TRANSPORT_TITLES[other]}; {TRANSPORT_TITLES[transport]} отложен до {format_time(now + length)}"
    )
    if state["wireguard_silent"] and state["masque_silent"] and not state["nothing_answers"]:
        declare_nothing_answers(cfg, state, now)


def reported_problem(cfg: Config, state: dict) -> str:
    """О какой причине уже сообщено. Отметка в /var/lib переживает перезагрузку."""
    try:
        return cfg.reported_file.read_text(encoding="utf-8").strip()
    except OSError:
        return str(state.get("notified") or "")


def remember_problem(cfg: Config, state: dict, problem: str) -> None:
    state["notified"] = problem
    try:
        if problem:
            cfg.data_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
            atomic_write(cfg.reported_file, problem + "\n")
        else:
            cfg.reported_file.unlink(missing_ok=True)
    except OSError as error:
        log(f"отметка о сообщении не записана: {error}")


def profile_identity(profile: dict) -> str:
    """Чем регистрация отличается от другой: ключи и адрес внутри туннеля."""
    material = "|".join(str(profile.get(key) or "") for key in ("private_key", "public_key", "address"))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def switch_profile(cfg: Config, state: dict, profile: dict, now: int) -> None:
    """WireGuard переходит на другую регистрацию: другой ключ, сервер и адрес выхода.

    Так бывает при смене учётной записи (Zero Trust или обычная) и при новой
    регистрации той же. Если трафик идёт через WARP по WireGuard, смена - как
    смена протокола командой exit-warp transport: соединения через туннель
    теряют адрес выхода, новые идут напрямую и возвращаются после start_seconds
    проверок без задержек; это не отказ, штрафа нет. Служебный туннель проверки
    возврата с MASQUE снимается: у него прежний ключ. Отсрочки и отметки о
    молчании WireGuard относились к прежней регистрации: новую проверяют сразу.
    """
    previous = str(state.get("account") or "consumer")
    account = str(profile["account"])
    what = (
        f"WireGuard переходит на учётную запись: {ACCOUNT_TITLES[account]}" if account != previous
        else "у WireGuard новая регистрация"
    )
    if state["mode"] == "warp" and state["transport"] == "wireguard":
        enter_direct(cfg, state, "starting", what, now)
        state["fail"] = 0
        fresh_tunnel(state, "wireguard")
    stop_return(cfg, state)
    # Туннель перенастроит ensure_tunnel: отпечаток другой регистрации другой.
    state["endpoint"] = {"index": 0, "stale_ticks": 0, "address": "", "chosen": False, "steps": 0, "count": 0}
    state["backoff"]["wireguard"] = {"until": 0, "len": 0, "answered": False}
    state["penalty"]["wireguard"] = 0.0
    state.update({"wireguard_silent": False, "wireguard_tried": None, "nothing_answers": False})
    state["wg_return"].update({"until": 0, "len": 0, "step": 0, "soon": True})
    state["account"] = account
    state["profile_id"] = profile_identity(profile)
    log(what if account != previous else f"{what} ({ACCOUNT_TITLES[account]})")


def account_message(cfg: Config, note: str) -> str:
    return (
        f"AWG {cfg.node}: {note}. Выход через WARP работает. Повторить регистрацию в Zero Trust: "
        f"kalimera-deploy --resume на ENTRY; состояние: exit-warp status.{server_note(cfg)}"
    )


def report_account_note(cfg: Config, state: dict, note: str, now: int) -> None:
    """Сообщить один раз, что WireGuard работает не через выбранный Zero Trust; отметка в /var/lib."""
    state["account_note"] = note
    known = read_word(cfg.account_reported_file)
    if not note:
        if known:
            write_word(cfg, cfg.account_reported_file, "")
        return
    if known == note:
        return
    log(note)
    if state["mode"] == "off" or queue_notice(cfg, state, account_message(cfg, note), now, kind="setup"):
        write_word(cfg, cfg.account_reported_file, note)


def report_setup_problem(cfg: Config, state: dict, problem: str, now: int) -> None:
    """Сообщить один раз, что WARP не настраивается; повтор - только о новой причине."""
    known = reported_problem(cfg, state)
    if known == problem:
        state["notified"] = problem
        return
    remember_problem(cfg, state, problem)
    queue_notice(cfg, state, setup_message(cfg, problem), now, kind="setup")


# --- Период перебоев и сообщения о нём ---


def update_episode(cfg: Config, state: dict, transport: str, checks: dict, step: int, now: int) -> None:
    """Счётчики периода перебоев; первое сообщение, напоминание, итог.

    Период начинается с первого ухода с WARP и кончается после
    episode_calm_seconds через WARP без ухода. Отдельный короткий уход
    сообщения не вызывает: открытые соединения его почти не замечают.
    """
    episode = state["episode"]
    if episode is None:
        return
    if transport not in episode["transports"]:
        episode["transports"].append(transport)
    if state["mode"] in ("direct", "starting"):
        episode["direct_seconds"] = int(episode["direct_seconds"]) + step
    elif state["mode"] == "warp" and checks.get("stall"):
        episode["degraded_seconds"] = int(episode["degraded_seconds"]) + step
    if state["mode"] == "warp" and now - int(state["since"]) >= cfg.episode_calm_seconds:
        if episode["opened"]:
            queue_notice(cfg, state, episode_summary_message(cfg, state, episode, now), now)
        elif transport != episode["transport_at_start"]:
            sent = state["transport_line"]
            last = int(sent.get(transport) or 0)
            if not last or now - last >= 86400:
                sent[transport] = now
                queue_notice(cfg, state, transport_line_message(cfg, transport, int(episode["start"])), now)
        state["episode"] = None
        return
    if not episode["opened"] and (
        int(episode["direct_seconds"]) >= cfg.notice_direct_seconds
        or int(episode["departures"]) >= cfg.notice_departures
    ):
        episode["opened"] = True
        episode["last_reminder"] = now
        queue_notice(cfg, state, episode_open_message(cfg, state, episode, now), now)
    elif episode["opened"] and now - int(episode["last_reminder"]) >= cfg.notice_reminder_seconds:
        episode["last_reminder"] = now
        queue_notice(cfg, state, episode_reminder_message(cfg, state, episode, now), now)


# --- Возврат с MASQUE на WireGuard ---

# Сколько проверок подряд трафик через туннель не выше порога, чтобы это было затишьем.
RETURN_QUIET_TICKS = 3


def return_rules(cfg: Config) -> list[tuple[int, list[str]]]:
    """Маршрут проверкам, привязанным к служебному интерфейсу WireGuard, и только им."""
    return [(cfg.return_priority, ["oif", cfg.masque_return_interface, "lookup", str(cfg.masque_return_table)])]


def return_target(cfg: Config, profile: dict, state: dict) -> str:
    """Сервер Cloudflare для проверки WireGuard: «адрес:порт» или ''.

    Первым - тот, на котором WireGuard работал в последний раз; после каждой
    проверки без рукопожатия - следующий по кругу.
    """
    candidates = endpoint_candidates(cfg, profile, state)
    if not candidates:
        return ""
    known = remembered_endpoint(cfg, str(profile.get("account") or "consumer"))
    start = candidates.index(known) if known in candidates else 0
    return candidates[(start + int(state["wg_return"].get("step") or 0)) % len(candidates)]


def ensure_return_tunnel(cfg: Config, profile: dict, state: dict) -> str:
    """Служебный туннель WireGuard рядом с работающим MASQUE. Возвращает причину неудачи или ''.

    Через него идут только проверки сторожа, привязанные к интерфейсу: своё
    правило и своя таблица, ни подмены адреса, ни трафика клиентов. Ключ у него
    тот же, что у основного туннеля WireGuard: пока работает MASQUE, основной
    туннель снят, и два туннеля с одним ключом не спорят за ответы Cloudflare.
    """
    name = cfg.masque_return_interface
    kind = interface_kind(cfg, name)
    if kind not in ("", "wireguard"):
        return f"интерфейс {name} занят: его создал не сторож WARP"
    if not kind:
        target = return_target(cfg, profile, state)
        if not target:
            return f"имя сервера Cloudflare {profile['host']} не разрешается"
        if run(["ip", "link", "add", "dev", name, "type", "wireguard"]).returncode != 0:
            return f"интерфейс {name} не создаётся: модуль ядра wireguard недоступен"
        problem = apply_wireguard_config(cfg, profile, name, target, cfg.masque_return_listen_port)
        if problem:
            return problem
        state["wg_return"]["target"] = target
    if not ensure_address(cfg, name, profile["address"]):
        return f"адрес интерфейса {name} не назначен"
    link = run(["ip", "-o", "link", "show", "dev", name]).stdout
    flags = link.partition("<")[2].partition(">")[0].split(",")
    if f" mtu {cfg.mtu} " not in link or "UP" not in flags:
        if run(["ip", "link", "set", "dev", name, "mtu", str(cfg.mtu), "up"]).returncode != 0:
            return f"интерфейс {name} не поднимается"
    table = str(cfg.masque_return_table)
    route = run(["ip", "-4", "route", "show", "table", table])
    wanted = ["default", "dev", name]
    if not any(line.split()[:3] == wanted for line in route.stdout.splitlines()):
        if run(["ip", "-4", "route", "replace", "default", "dev", name, "table", table]).returncode != 0:
            return f"маршрут через {name} в таблице {table} не создаётся"
    ready, _changed = ensure_rules(return_rules(cfg))
    return "" if ready else "правило маршрутизации проверок WireGuard не создаётся"


def remove_return_tunnel(cfg: Config) -> None:
    """Убрать служебный туннель проверки: правило, таблицу и интерфейс."""
    remove_rules([cfg.return_priority])
    table = str(cfg.masque_return_table)
    if run(["ip", "-4", "route", "show", "table", table]).stdout.strip():
        run(["ip", "-4", "route", "flush", "table", table])
    if interface_kind(cfg, cfg.masque_return_interface) == "wireguard":
        run(["ip", "link", "delete", "dev", cfg.masque_return_interface])


def probe_return_tunnel(cfg: Config, now: int) -> dict:
    """Проверить WireGuard через служебный интерфейс теми же проверками, что и туннель с трафиком.

    clean - проверка чистая: рукопожатие свежее, нужное число адресов вне
    Cloudflare завершает TLS-рукопожатие быстро, проверочная страница
    подтверждает WARP. silent - WireGuard не ответил вовсе.
    """
    name = cfg.masque_return_interface
    times = probe_tunnel(cfg, name)
    quality, classes = classify_times(cfg, times)
    connected = sum(1 for value in times if value is not None)
    # Рукопожатие спрашивается после проверок: его вызывают их же пакеты.
    age = handshake_age(cfg, now, name)
    if age is None or age > cfg.handshake_max_age:
        reason = (
            "рукопожатия WireGuard с Cloudflare нет" if age is None
            else f"последнее рукопожатие WireGuard с Cloudflare было {format_age(age)} назад"
        )
        return {"clean": False, "silent": True, "reason": reason, "classes": classes}
    if connected == 0:
        reason = "через WireGuard не отвечает ни один проверочный адрес вне сети Cloudflare"
        return {"clean": False, "silent": True, "reason": reason, "classes": classes}
    if quality < 1:
        reason = probe_failure(cfg, fast_answers(cfg, times), slow_answers(cfg, times), classes)
        return {
            "clean": False, "silent": False, "reason": reason.replace("через WARP", "через WireGuard"),
            "classes": classes,
        }
    trace = read_trace(cfg, name)
    if trace not in ("on", "plus"):
        reason = (
            f"проверочная страница Cloudflare через WireGuard отвечает warp={trace}" if trace
            else "проверочная страница Cloudflare через WireGuard не отвечает"
        )
        return {"clean": False, "silent": False, "reason": reason, "classes": classes}
    return {"clean": True, "silent": False, "reason": "", "classes": classes}


def track_return_traffic(cfg: Config, state: dict, checks: dict, now: int) -> None:
    """Скорость трафика через туннель MASQUE между двумя проверками и счёт затишья."""
    ret = state["wg_return"]
    total = int(checks.get("received") or 0) + int(checks.get("sent") or 0)
    previous, at = ret.get("bytes"), ret.get("bytes_at")
    ret["bytes"], ret["bytes_at"] = total, now
    if previous is None or at is None or not 0 < now - int(at) <= 120 or total < int(previous):
        # Первая проверка, пропуск или счётчик начат заново (usque перезапущена).
        ret["kbps"], ret["quiet"] = None, 0
        return
    rate = (total - int(previous)) * 8 / 1000 / (now - int(at))
    ret["kbps"] = round(rate, 1)
    ret["quiet"] = min(1000, int(ret.get("quiet") or 0) + 1) if rate <= cfg.masque_return_quiet_kbps else 0


def return_allowed(cfg: Config, state: dict, transport: str) -> bool:
    """Идёт ли трафик через MASQUE, который сторож вправе сменить на WireGuard."""
    return (
        cfg.masque_return_enabled and transport == "masque" and state["transport"] == "masque"
        and state["mode"] == "warp" and not transport_pin(cfg)
    )


def return_not_before(cfg: Config, state: dict) -> int:
    """Раньше какого времени WireGuard не проверяется: срок на MASQUE и отсрочки."""
    return max(
        0 if state["wg_return"].get("soon") else int(state["since"]) + cfg.masque_return_after,
        int(state["wg_return"].get("until") or 0),
        int(state["backoff"]["wireguard"].get("until") or 0),
    )


def return_hold(cfg: Config, state: dict) -> int:
    """Сколько секунд подряд WireGuard должен отвечать без задержек до возврата.

    После неудачной проверки и после неудачного возврата - вдвое дольше: тогда
    WireGuard ещё недавно работал с перебоями, а они идут волнами. На картине
    «40 минут перебоев, 45 минут затишья, снова час перебоев» обычного срока
    хватало, чтобы вернуть трафик за полторы минуты до второй волны.
    """
    doubled = int(state["wg_return"].get("len") or 0) > 0
    return cfg.masque_return_hold * (2 if doubled else 1)


def stop_return(cfg: Config, state: dict) -> None:
    """Прервать проверку WireGuard без отсрочки: условий для возврата больше нет."""
    ret = state["wg_return"]
    if ret["phase"] or interface_kind(cfg, cfg.masque_return_interface):
        remove_return_tunnel(cfg)
    ret.update({"phase": "", "started": None, "probed_at": None, "clean_since": None, "ready_at": None})


def fail_return(cfg: Config, state: dict, reason: str, now: int, silent: bool = False) -> None:
    """Проверка не прошла: следующая - через return_after_seconds, при повторе вдвое позже."""
    ret = state["wg_return"]
    remove_return_tunnel(cfg)
    length = min(cfg.masque_return_backoff_max, max(cfg.masque_return_after, 2 * int(ret.get("len") or 0)))
    ret.update({
        "phase": "", "started": None, "probed_at": None, "clean_since": None, "ready_at": None,
        "until": now + length, "len": length, "note": reason[:300],
        # Без рукопожатия следующая проверка идёт к следующему серверу Cloudflare.
        "step": (int(ret.get("step") or 0) + 1) % 1000 if silent else int(ret.get("step") or 0),
    })
    log(f"возврат на WireGuard отложен до {format_time(now + length)}: {reason}")


def note_wireguard_left(cfg: Config, state: dict, now: int) -> None:
    """Сторож уходит с WireGuard на MASQUE: если WireGuard подвёл вскоре после возврата, следующая
    проверка откладывается вдвое дольше прежней."""
    ret = state["wg_return"]
    returned = ret.get("returned_at")
    if returned is not None and now - int(returned) < cfg.transport_backoff_reset_seconds:
        length = min(
            cfg.masque_return_backoff_max,
            2 * max(cfg.masque_return_after, int(ret.get("len") or 0)),
        )
        ret.update({
            "until": now + length, "len": length,
            "note": "после прошлого возврата WireGuard снова работал с перебоями",
        })
    ret.update({"returned_at": None, "announce": False})


def return_message(cfg: Config) -> str:
    return (
        f"AWG {cfg.node}: выход через WARP снова идёт по WireGuard: основной протокол отвечает без "
        f"задержек, сторож вернул трафик с запасного MASQUE.{server_note(cfg)}"
    )


def announce_return(cfg: Config, state: dict, now: int) -> None:
    """Трафик пошёл через WireGuard после возврата: одна строка, не чаще раза в сутки."""
    ret = state["wg_return"]
    if not ret.get("announce"):
        return
    ret["announce"] = False
    sent = state["transport_line"]
    last = int(sent.get("wireguard") or 0)
    if last and now - last < 86400:
        log("выход через WARP снова идёт по WireGuard: сторож вернул трафик с запасного MASQUE")
    elif queue_notice(cfg, state, return_message(cfg), now):
        sent["wireguard"] = now


def return_to_wireguard(cfg: Config, state: dict, now: int) -> None:
    """Вернуть трафик на WireGuard: как смена протокола командой exit-warp transport.

    Новые соединения на время смены идут напрямую и возвращаются в туннель
    после start_seconds проверок без задержек; штрафа и периода перебоев нет:
    это не отказ. Соединения через MASQUE обрываются: у туннеля WireGuard
    другой адрес выхода.
    """
    ret = state["wg_return"]
    lasted = now - int(state["since"])
    held = return_hold(cfg, state)
    remove_return_tunnel(cfg)
    enter_direct(
        cfg, state, "starting",
        "возврат на WireGuard: основной протокол снова отвечает без задержек", now,
    )
    state["fail"] = 0
    state["masque_reason"] = ""
    set_transport(state, "wireguard", now)
    # Основной туннель начинает с сервера Cloudflare, на котором прошла проверка.
    target = str(ret.get("target") or "")
    if target:
        remember_endpoint(cfg, target, str(state.get("account") or "consumer"))
        state["endpoint"].update({"chosen": False, "steps": 0, "stale_ticks": 0})
    ret.update({
        "phase": "", "started": None, "probed_at": None, "clean_since": None, "ready_at": None,
        "returned_at": now, "announce": True, "note": "", "quiet": 0, "soon": False,
    })
    log(
        f"WireGuard {format_age(held)} отвечал без задержек на служебном интерфейсе: "
        f"сторож возвращает трафик с MASQUE (нёс его {format_age(lasted)}) на WireGuard"
    )


def follow_return(cfg: Config, state: dict, profile: dict, transport: str, checks: dict, now: int) -> None:
    """Пока трафик идёт через исправный MASQUE, проверять WireGuard в стороне и вернуться на него.

    MASQUE - запасной протокол: сторож переходит на него, когда WireGuard не
    отвечает или работает с перебоями. Раньше с исправного MASQUE он уже не
    уходил, и сервер оставался на медленном протоколе, сколько бы ни прошло
    после перебоя. Трафик при проверке не трогается: WireGuard поднимается на
    отдельном интерфейсе, и о нём судят те же проверки, что о туннеле с
    трафиком.
    """
    ret = state["wg_return"]
    if transport == "wireguard" and state["mode"] == "warp":
        announce_return(cfg, state, now)
        if (ret["len"] or ret["until"] or ret["returned_at"] is not None) \
                and now - int(state["since"]) >= cfg.transport_backoff_reset_seconds:
            # WireGuard несёт трафик давно: прежние неудачи возврата забыты.
            ret.update({"len": 0, "until": 0, "step": 0, "returned_at": None, "note": ""})
    if not return_allowed(cfg, state, transport):
        stop_return(cfg, state)
        return
    track_return_traffic(cfg, state, checks, now)
    name = cfg.masque_return_interface
    if not ret["phase"]:
        if interface_kind(cfg, name):
            # Остался от проверки, прерванной перезапуском сторожа.
            remove_return_tunnel(cfg)
        if now < return_not_before(cfg, state):
            return
        problem = ensure_return_tunnel(cfg, profile, state)
        if problem:
            fail_return(cfg, state, f"служебный туннель WireGuard не создан: {problem}", now)
            return
        ret.update({"phase": "probing", "started": now, "probed_at": now, "clean_since": None, "ready_at": None})
        log(f"трафик идёт через запасной MASQUE: сторож проверяет WireGuard на служебном интерфейсе {name}")
        return
    if not (checks.get("ok") and float(checks.get("q") or 0.0) >= 1):
        # Проверка самого MASQUE прошла с задержкой: перебои могут быть у сервера
        # или у Cloudflare целиком, и о WireGuard по такой проверке не судят.
        return
    if now - int(ret["probed_at"] or 0) < cfg.masque_return_interval:
        return
    problem = ensure_return_tunnel(cfg, profile, state)
    if problem:
        fail_return(cfg, state, f"служебный туннель WireGuard пропал: {problem}", now)
        return
    result = probe_return_tunnel(cfg, now)
    ret["probed_at"] = now
    if not result["clean"]:
        fail_return(cfg, state, str(result["reason"]), now, silent=bool(result["silent"]))
        return
    if ret["clean_since"] is None:
        ret["clean_since"] = now
    if now - int(ret["clean_since"]) < return_hold(cfg, state):
        return
    if ret["phase"] != "ready":
        ret.update({"phase": "ready", "ready_at": now})
    quiet = int(ret.get("quiet") or 0) >= RETURN_QUIET_TICKS
    if quiet or now - int(ret["ready_at"]) >= cfg.masque_return_wait:
        return_to_wireguard(cfg, state, now)


def return_failure(cfg: Config, state: dict, error: BaseException, now: int) -> None:
    """Ошибка в проверке возврата: трафик остаётся на MASQUE, проверка откладывается.

    Отсюда исключение не уходит: иначе tick счёл бы его ошибкой решения и
    перевёл бы трафик с исправного туннеля на прямой выход.
    """
    text = f"{type(error).__name__}: {error}"[:200]
    try:
        log(f"ошибка при проверке возврата на WireGuard: {text}")
        fail_return(cfg, state, f"ошибка проверки: {text}", now)
    except Exception:  # noqa: BLE001
        try:
            state["wg_return"] = empty_return()
            state["wg_return"]["until"] = now + cfg.masque_return_after
        except Exception:  # noqa: BLE001
            pass


# --- Решение ---


def decide(cfg: Config, state: dict, profile: dict, transport: str, checks: dict, now: int) -> None:
    """Куда направить новые соединения по итогам проверки.

    Меняет состояние и правила; любое исключение отсюда tick превращает в
    прямой выход (logic_failure).
    """
    if operator_off(cfg):
        if state["mode"] != "off":
            enter_direct(cfg, state, "off", "выключен командой exit-warp off", now, cut="warp")
            log("выход через WARP выключен оператором: зарубежный трафик выходит напрямую")
            # Оператор взял выход на себя: о прежних перебоях больше не сообщается.
            state["episode"] = None
        state.update({"fail": 0, "hard_run": 0})
        stop_return(cfg, state)
        return
    if state["mode"] in ("off", "unregistered"):
        # Оператор вернул автоматику или регистрация появилась: как после запуска.
        cause = "включён командой exit-warp on" if state["mode"] == "off" else "сервер зарегистрирован в WARP"
        record_event(cfg, now, "starting", cause, now - int(state["since"]))
        state.update({
            "mode": "starting", "since": now, "reason": "", "fail": 0, "hard_run": 0, "credit": 0,
            "attempt_since": now, "attempt_answered": False,
        })
        # О протоколах, которые не ответили, пока WARP был выключен, сторож
        # узнаёт и сообщает заново.
        state.update({"wireguard_silent": False, "masque_silent": False, "nothing_answers": False})
        state["unanswered_since"] = now
    if checks.get("uplink") is False:
        # Сервер сам без связи: отказ WARP отсюда не определить. Ни оценка, ни
        # счётчики не меняются, часы проб и переподключений стоят.
        pause_clocks(state, now)
        return
    state["frozen_at"] = None
    mode = state["mode"]
    last = state["last_sample_at"]
    elapsed = 10 if last is None else max(0, min(now - int(last), 60))
    step = update_scores(cfg, state, transport, checks, now)
    follow_redial(cfg, state, profile, transport, checks, now)
    score = float(state["quality"][transport])
    if mode == "warp":
        state["unclean_since"] = None
        if int(state["hard_run"]) >= cfg.fail_threshold:
            depart(cfg, state, transport, "hard", str(checks.get("reason") or ""), now)
        elif score < cfg.quality_leave:
            depart(cfg, state, transport, "soft", str(checks.get("reason") or ""), now)
        else:
            # Правила могли пропасть, например при перезапуске сетевой службы.
            ready, changed = ensure_rules(switch_rules(cfg))
            if changed and ready:
                if state["sticky"]["ok"]:
                    flush_resolver(cfg)
                else:
                    flush_connections(cfg)
                log("переключаемые правила маршрутизации WARP восстановлены")
            linger = state["linger_at"]
            if linger is not None and now >= int(linger) and score >= cfg.quality_return:
                cut_connections(cfg, state, "direct")
                state["linger_at"] = None
                log("соединения клиентов, оставшиеся на прямом выходе после перебоя, переведены на WARP")
            if now - int(state["since"]) >= cfg.transport_backoff_reset_seconds and any(
                int(item.get("until") or 0) or int(item.get("len") or 0) for item in state["backoff"].values()
            ):
                state["backoff"] = empty_backoff()
    else:
        quality = float(checks.get("q") or 0.0)
        if checks.get("stall"):
            state["credit"] = 0
        elif quality >= 1:
            state["credit"] = min(cfg.hold_max, int(state["credit"]) + step)
        # С какого момента проверки идут без единой чистой. Туннель, который
        # часами «наполовину медленный» (часть адресов отвечает с задержкой), не
        # копит срок до возврата, но и сбоем не считается: fail остаётся нулём.
        # Раньше в таком состоянии не пробовался другой протокол, а включение
        # после запуска тянулось без конца и без сообщения (см. trial_due).
        if quality >= 1 and checks.get("ok"):
            state["unclean_since"] = None
        elif state.get("unclean_since") is None:
            state["unclean_since"] = now
        lingering = (
            state["unclean_since"] is not None
            and now - int(state["unclean_since"]) >= cfg.transport_trial_seconds
        )
        follow_warp_flows(cfg, state, checks, now)
        hold, _why = hold_seconds(cfg, state, transport, now)
        verifying = int(state["redial"]["verifying"]) > 0
        if (
            int(state["credit"]) >= hold and score >= cfg.quality_return and quality >= 1
            and checks.get("ok") and not verifying and not state["problem"]
        ):
            if not switch_on(cfg, state, now):
                state["problem"] = "переключаемые правила маршрутизации WARP не создаются"
        elif mode == "starting" and int(state["fail"]) >= cfg.fail_threshold:
            kind = "hard" if int(state["hard_run"]) >= cfg.fail_threshold else "soft"
            depart(cfg, state, transport, kind, str(checks.get("reason") or ""), now)
        elif (
            mode == "starting" and now - int(state["since"]) >= cfg.transport_trial_seconds
            and (recent_stalls(state) >= 2 or lingering)
        ):
            # Проверки с задержкой чередуются с исправными: двух подряд нет, и
            # включение тянулось бы без конца, без пробы другого протокола и без
            # сообщения. Это неудачное включение: дальше - как на прямом выходе,
            # проба другого протокола считается от начала включения.
            attempt = state["attempt_since"] if state["attempt_since"] is not None else int(state["since"])
            depart(cfg, state, transport, "soft", str(checks.get("reason") or (
                "через WARP данные идут с перебоями: проверки с задержкой чередуются с исправными"
            )), now)
            state["attempt_since"] = attempt
        elif trial_due(cfg, state, transport, now):
            start_trial(cfg, state, transport, now)
        elif redial_due(cfg, state, transport, checks, now):
            redial(cfg, state, profile, transport, checks, now)
        state["redial"]["forced"] = False
    try:
        follow_return(cfg, state, profile, transport, checks, now)
    except Exception as error:  # noqa: BLE001 - проверка возврата не уводит трафик с исправного туннеля
        return_failure(cfg, state, error, now)
    update_episode(cfg, state, str(state["transport"]), checks, elapsed, now)


def pause_clocks(state: dict, now: int) -> None:
    """Проверка без связи у сервера: сроки пробы протокола и переподключения сдвигаются на её время."""
    previous = state.get("frozen_at") or state.get("last_sample_at")
    state["frozen_at"] = now
    if previous is None:
        return
    shift = max(0, min(now - int(previous), 3600))
    if state.get("attempt_since") is not None:
        state["attempt_since"] = int(state["attempt_since"]) + shift
    record = state["redial"]
    if record.get("at") is not None:
        record["at"] = int(record["at"]) + shift


def follow_warp_flows(cfg: Config, state: dict, checks: dict, now: int) -> None:
    """Соединения, открытые через WARP, пока новые идут напрямую.

    Они остаются на WARP, пока он хоть как-то работает: перебой короче
    drain_seconds открытое соединение переживает. Обрываются они, когда один
    перебой длится дольше drain_seconds (считая от ухода с WARP или от начала
    перебоя, что позже) или туннель перестал отвечать совсем: тогда приложению
    лучше открыть соединение заново напрямую, чем ждать.
    """
    if not state["warp_flows"]:
        state["drain_until"] = None
        return
    if int(state["hard_run"]) >= cfg.fail_threshold:
        cut_connections(cfg, state, "warp")
        log("туннель WARP не отвечает: соединения клиентов через WARP оборваны")
        return
    if not checks.get("stall"):
        state["drain_until"] = None
        return
    start = max(int(state["stall_since"] or now), int(state["since"]))
    state["drain_until"] = start + cfg.drain_seconds
    if now >= state["drain_until"]:
        cut_connections(cfg, state, "warp")
        log("перебой WARP длится дольше срока ожидания: соединения клиентов через WARP оборваны")


def logic_failure(cfg: Config, state: dict, error: BaseException, now: int) -> None:
    """Ошибка в решении: новые соединения идут напрямую, ошибка видна в журнале, состоянии и Telegram.

    Ни одно действие здесь не бросает исключение дальше: проверки, туннель и
    правила отметок от решения не зависят, следующая проверка решает заново.
    """
    text = f"{type(error).__name__}: {error}"[:300]
    try:
        log(f"ошибка в логике выбора пути WARP, трафик напрямую: {text}")
        log(traceback.format_exc()[-2000:])
    except Exception:  # noqa: BLE001 - журнал не должен ронять сторожа
        pass
    try:
        remove_rules(switch_priorities(cfg))
    except Exception:  # noqa: BLE001
        pass
    try:
        # Накопленный срок снова с нуля: иначе туннель включался бы на следующей
        # же проверке и снова падал на той же ошибке.
        state["credit"] = 0
        if state.get("mode") == "warp":
            reason = f"ошибка в логике выбора пути: {text}"
            lasted = now - int(state.get("since") or now)
            state.update({"mode": "direct", "since": now, "reason": reason})
            record_event(cfg, now, "direct", reason, lasted)
        state["logic_error"] = text
        # О той же ошибке - не чаще раза в сутки; о новой - сразу.
        last = state.get("notified_error_at")
        repeat = not isinstance(last, int) or isinstance(last, bool) or now - last >= 86400
        if (state.get("notified_error") != text or repeat) and queue_notice(
            cfg, state, logic_error_message(cfg, text), now, kind="alert"
        ):
            state["notified_error"] = text
            state["notified_error_at"] = now
    except Exception:  # noqa: BLE001
        pass


def sync_legacy_fields(cfg: Config, state: dict, now: int) -> None:
    """Поля прежней логики с равнозначными значениями: --json, отчёты и откат версии их читают."""
    transport = str(state["transport"])
    hold, _why = hold_seconds(cfg, state, transport, now)
    state["recover_seconds"] = hold
    credit = int(state.get("credit") or 0)
    state["healthy_since"] = now - credit if state["mode"] in ("direct", "starting") and credit > 0 else None
    state["degraded"] = {name: list(state["departures"].get(name, [])) for name in TRANSPORTS}
    state["degraded_both"] = None


def tick(cfg: Config, now: int | None = None) -> dict:
    now = int(time.time()) if now is None else now
    state = read_state(cfg, now)
    state["checked"] = now
    noted = ", ".join(cfg.obsolete)
    if noted and state.get("obsolete_noted") != noted:
        log(f"настройки {noted} больше не используются: срок возврата на WARP считается по качеству туннеля")
    state["obsolete_noted"] = noted
    # Раньше всего остального: без регистрации и при сбое туннеля тоже.
    ensure_exceptions(cfg, state)

    profile, problem = read_profile(cfg)
    if profile is None:
        # Без регистрации туннеля нет: остаётся только прямой выход.
        if state["mode"] != "unregistered":
            enter_direct(cfg, state, "unregistered", problem, now)
        stop_return(cfg, state)
        state.update({"reason": problem, "problem": problem, "checks": {}})
        report_setup_problem(cfg, state, problem, now)
        finish_tick(cfg, state, now)
        return state

    known_id = str(state.get("profile_id") or "")
    if str(state.get("account") or "consumer") != profile["account"] or (
        known_id and known_id != profile_identity(profile)
    ):
        switch_profile(cfg, state, profile, now)
    elif not known_id:
        # Первая проверка этой версии: регистрация запоминается, ничего не меняется.
        state["profile_id"] = profile_identity(profile)
    report_account_note(cfg, state, str(profile.get("note") or ""), now)
    transport = current_transport(cfg, state, now)
    if state["mode"] == "warp" and not tunnel_intact(cfg, transport):
        # Туннель пропал, пока нёс трафик: служба MASQUE перезапустилась, сменился
        # протокол, интерфейс удалили. Это отказ, а не повод молча создать туннель
        # заново: соединения через WARP уже потеряли свой адрес. Трафик сразу
        # переводится на прямой выход, а вернётся обычным порядком.
        depart(cfg, state, transport, "hard", "туннель WARP пропал: его интерфейс создаётся заново", now)
    problem = ensure_masque(cfg, state) if transport == "masque" else ensure_tunnel(cfg, profile, state)
    if not problem:
        ensure_sticky(cfg, state)
    state["problem"] = problem
    if problem:
        checks = {"ok": False, "reason": problem, "uplink": True, "q": 0.0, "stall": True, "hard": True}
        report_setup_problem(cfg, state, problem, now)
    else:
        remember_problem(cfg, state, "")
        checks = check_health(cfg, now, state, transport)
    state["checks"] = checks
    if checks["ok"] or checks.get("uplink") is False:
        state["unanswered_since"] = now
    if checks["ok"] and transport == "wireguard":
        # У MASQUE сервер один и в переборе не участвует: записав его, сторож
        # забыл бы сервер, на котором работал WireGuard.
        remember_endpoint(cfg, str(checks.get("endpoint") or ""), str(profile["account"]))

    try:
        decide(cfg, state, profile, transport, checks, now)
        if state.get("logic_error"):
            log("решение о пути WARP снова принимается без ошибок")
            state["logic_error"] = ""
    except Exception as error:  # noqa: BLE001 - любая ошибка решения оставляет трафик на прямом выходе
        logic_failure(cfg, state, error, now)

    if state["mode"] != "warp":
        # Вне режима WARP переключаемых правил быть не должно ни при каких сбоях.
        remove_rules(switch_priorities(cfg))
        # Без связи у самого сервера молчание Cloudflare ничего не значит: круг
        # по серверам не считается.
        if state["transport"] == "wireguard" and transport == "wireguard" and not problem \
                and checks.get("uplink") is not False:
            rotate_endpoint(cfg, profile, state, checks.get("handshake_age"))
    finish_tick(cfg, state, now)
    return state


def finish_tick(cfg: Config, state: dict, now: int) -> None:
    """Записать состояние, затем отправить не больше одного сообщения и записать снова.

    Сначала запись: если отправка затянется и systemd остановит проверку,
    решение этой проверки уже сохранено.
    """
    try:
        sync_legacy_fields(cfg, state, now)
    except Exception as error:  # noqa: BLE001
        log(f"поля состояния для прежних версий не посчитаны: {type(error).__name__}: {error}")
    remember_degradation(cfg, state)
    write_state(cfg, state)
    if send_notices(cfg, state, now):
        write_state(cfg, state)


# --- Вывод ---


def format_bytes(count: int) -> str:
    for limit, unit in ((1 << 30, "ГБ"), (1 << 20, "МБ"), (1 << 10, "КБ")):
        if count >= limit:
            return f"{count / limit:.1f} {unit}"
    return f"{count} Б"


def format_age(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} с"
    if seconds < 5400:
        return f"{seconds // 60} мин"
    if seconds < 172800:
        return f"{seconds // 3600} ч"
    return f"{seconds // 86400} дн"


def format_span(seconds: int) -> str:
    """Длительность для сообщений: «40 с», «14 мин», «1 ч 42 мин»."""
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} с"
    if seconds < 3570:
        return f"{(seconds + 30) // 60} мин"
    seconds += 30
    hours, minutes = seconds // 3600, seconds % 3600 // 60
    return f"{hours} ч {minutes} мин" if minutes else f"{hours} ч"


def format_seconds(cfg: Config, value: float | None) -> str:
    """Время TLS-рукопожатия: «0.04 с», «нет данных за 4 с» или «нет ответа»."""
    if value is None:
        return "нет ответа"
    if float(value) >= cfg.probe_timeout:
        # Соединение открылось, а данные за отведённое время не пришли.
        return f"нет данных за {cfg.probe_timeout:g} с"
    return f"{float(value):.2f} с"


def format_time(stamp: int) -> str:
    return time.strftime("%m-%d %H:%M UTC", time.gmtime(int(stamp)))


def is_stale(state: dict, now: int) -> bool:
    """Сторож не работает: проверки не было совсем или она была слишком давно."""
    return state.get("checked") is None or now - int(state["checked"]) > STALE_SECONDS


def stale_text(state: dict) -> str:
    return (
        "сторож WARP ещё не выполнял проверку"
        if state.get("checked") is None
        else "сторож WARP не выполнял проверку последние три минуты и дольше"
    )


def exit_text(state: dict) -> tuple[str, str]:
    """Состояние и одна фраза о том, как трафик выходит в интернет."""
    mode = state["mode"]
    if mode == "warp":
        return "OK", "через WARP (MASQUE)" if state.get("transport") == "masque" else "через WARP"
    if mode == "off":
        return "INFO", "напрямую, WARP выключен командой exit-warp off"
    if mode == "starting":
        return "INFO", "напрямую, WARP включается после запуска"
    if mode == "unregistered":
        return "WARN", "напрямую, сервер не зарегистрирован в WARP"
    return "WARN", "напрямую, WARP не отвечает"


def check_rows(cfg: Config, state: dict) -> list[tuple[str, str, str]]:
    """Результаты последней проверки: метка, значение, состояние."""
    checks = state.get("checks") or {}
    if state.get("problem"):
        return [("Туннель", str(state["problem"]), "FAIL")]
    masque = checks.get("transport") == "masque"
    if "handshake_age" not in checks and not masque:
        return []
    trace = checks.get("trace") or ""
    reached, total = int(checks.get("reached") or 0), int(checks.get("total") or len(cfg.targets))
    if masque:
        # У MASQUE рукопожатие не спросить: исправность видна по службе и её интерфейсу.
        working = checks.get("service") == "active" and bool(checks.get("interface"))
        first = (
            "Служба MASQUE",
            "работает, интерфейс создан" if working
            else "не работает" if checks.get("service") != "active"
            else f"работает, интерфейс {cfg.interface} ещё не создан",
            "OK" if working else "FAIL",
        )
    else:
        age = checks["handshake_age"]
        first = (
            "Рукопожатие",
            "ещё не было" if age is None else f"{format_age(age)} назад",
            "OK" if age is not None and age <= cfg.handshake_max_age else "FAIL",
        )
    times = checks.get("times")
    detail = ""
    if isinstance(times, list) and times:
        # Время TLS-рукопожатия с каждым адресом: перегрузку видно по секундам.
        detail = f" · TLS {', '.join(format_seconds(cfg, value) for value in times)}"
        if int(checks.get("slow") or 0):
            detail += f"; дольше {cfg.probe_slow:g} с не считается"
    rows = [
        first,
        (
            "Адреса вне Cloudflare",
            f"через WARP отвечают {reached} из {total}, нужно {cfg.quorum}{detail}",
            "OK" if reached >= cfg.quorum else "FAIL",
        ),
    ]
    if checks.get("endpoint"):
        received, sent = int(checks.get("received") or 0), int(checks.get("sent") or 0)
        silent = sent > 0 and received == 0
        rows.insert(1, (
            "Сервер Cloudflare",
            f"{checks['endpoint']} · отправлено {format_bytes(sent)}, получено {format_bytes(received)}"
            + (": на запросы никто не отвечает" if silent else ""),
            "FAIL" if silent else "INFO",
        ))
    if checks.get("trace_asked", True):
        rows.append((
            "Страница Cloudflare",
            f"warp={trace}" if trace else "не отвечает через туннель",
            "OK" if trace in ("on", "plus") else "FAIL",
        ))
    else:
        # Страницу спрашивают последней и только у туннеля, прошедшего остальное.
        rows.append(("Страница Cloudflare", "не запрашивалась: туннель не прошёл проверки выше", "INFO"))
    if checks.get("uplink") is not None:
        rows.append((
            "Связь сервера",
            "напрямую те же адреса отвечают" if checks["uplink"] else "напрямую те же адреса не отвечают: сервер без связи",
            "OK" if checks["uplink"] else "FAIL",
        ))
    return rows


def transport_rows(cfg: Config, state: dict, now: int) -> list[tuple[str, str, str]]:
    """Каким протоколом держится туннель WARP, что не ответило и что отложено."""
    transport = str(state.get("transport") or "wireguard")
    title = TRANSPORT_TITLES.get(transport, transport)
    pin = transport_pin(cfg)
    if pin:
        rows = [("Протокол WARP", f"{title}, закреплён командой exit-warp transport {pin}", "INFO")]
        if pin == "masque" and not masque_available(cfg):
            rows = [(
                "Протокол WARP",
                "закреплён MASQUE, но он на этом сервере не установлен: работает WireGuard",
                "WARN",
            )]
        rows.append(("Автовыбор протокола", "exit-warp transport auto", ""))
        return rows
    if state.get("nothing_answers"):
        rows = [("Протокол WARP", nothing_answers_text(prefer_advice(cfg)), "WARN")]
        tried = state.get("wireguard_tried")
        if transport == "masque" and tried is not None:
            wait = max(0, int(tried) + cfg.masque_retry_wireguard - now)
            rows.append(("Сейчас пробуется", f"MASQUE; следующая попытка WireGuard через {format_age(wait)}", ""))
        else:
            rows.append(("Сейчас пробуется", title, ""))
        return rows
    if transport == "masque":
        if state.get("masque_reason") == "slow":
            rows = [("Протокол WARP", "MASQUE, запасной: WireGuard работал с перебоями", "INFO")]
        elif state.get("masque_reason") == "operator":
            rows = [("Протокол WARP", "MASQUE, выбран командой exit-warp transport", "INFO")]
        else:
            rows = [("Протокол WARP", "MASQUE, запасной: WireGuard не отвечает", "INFO")]
        rows += return_rows(cfg, state, now)
    elif state.get("masque_silent"):
        rows = [("Протокол WARP", "WireGuard, пробуется снова: MASQUE не отвечает", "WARN")]
    else:
        rows = [("Протокол WARP", "WireGuard", "")]
    return rows + trial_rows(cfg, state, transport, now)


def zerotrust_known(cfg: Config) -> bool:
    """Есть ли на этом сервере что сказать о Zero Trust: иначе строк о нём нет вовсе."""
    # Каталог регистраций закрыт для всех, кроме root, а exit-warp status работает
    # и без root: о Zero Trust судят по настройкам и выбору оператора.
    return cfg.account == "zerotrust" or bool(cfg.zerotrust_team) or bool(read_word(cfg.account_file))


def account_rows(cfg: Config, state: dict) -> list[tuple[str, str, str]]:
    """На какой учётной записи работает WireGuard. Без Zero Trust строк нет: вывод прежний."""
    if not zerotrust_known(cfg):
        return []
    chosen = account_choice(cfg)
    how = ", выбрана командой exit-warp account" if read_word(cfg.account_file) in ACCOUNTS else ""
    note = str(state.get("account_note") or "")
    if note:
        return [("Учётная запись WireGuard", note, "WARN")]
    if chosen == "zerotrust":
        team = f" (организация {cfg.zerotrust_team})" if cfg.zerotrust_team else ""
        rows = [("Учётная запись WireGuard", f"Zero Trust{team}{how}", "INFO")]
        trace = state.get("trace") if isinstance(state.get("trace"), dict) else {}
        gateway = str(trace.get("gateway") or "")
        if gateway and state.get("transport") == "wireguard":
            rows.append(("Шлюз Zero Trust", f"проверочная страница Cloudflare: gateway={gateway}", ""))
        if masque_available(cfg):
            rows.append(("Запасной протокол", "MASQUE на обычной регистрации WARP: если Zero Trust не отвечает", ""))
        else:
            rows.append((
                "Запасной протокол",
                "MASQUE на этом сервере не установлен: если Zero Trust не отвечает, трафик идёт напрямую",
                "WARN",
            ))
        return rows
    return [("Учётная запись WireGuard", f"{ACCOUNT_TITLES['consumer']}{how}", "")]


def return_rows(cfg: Config, state: dict, now: int) -> list[tuple[str, str, str]]:
    """Когда сторож вернёт трафик с запасного MASQUE на WireGuard или почему не раньше."""
    label = "Возврат на WireGuard"
    if not cfg.masque_return_enabled:
        return [(label, "выключен настройкой; вручную - exit-warp transport wireguard", "")]
    if state.get("mode") != "warp":
        # Пока трафик идёт напрямую, протокол выбирает проба (trial_rows).
        return []
    ret = state.get("wg_return") or {}
    hold = cfg.masque_return_hold * (2 if int(ret.get("len") or 0) > 0 else 1)
    if ret.get("phase") == "probing":
        clean = ret.get("clean_since")
        got = 0 if clean is None else max(0, min(hold, now - int(clean)))
        return [(
            label,
            f"WireGuard проверяется на служебном интерфейсе: без задержек {format_age(got)} из {format_age(hold)}",
            "",
        )]
    if ret.get("phase") == "ready":
        limit = int(ret.get("ready_at") or now) + cfg.masque_return_wait
        rate = ret.get("kbps")
        traffic = "" if rate is None else f" (сейчас {float(rate) / 1000:.1f} Мбит/с)"
        return [(
            label,
            f"WireGuard отвечает без задержек; сторож ждёт затишья в трафике{traffic}, не позже {format_time(limit)}",
            "",
        )]
    try:
        moment = return_not_before(cfg, state)
    except (KeyError, TypeError, ValueError):
        return []
    text = f"проверка WireGuard в {format_time(moment)}" if moment > now else "проверка WireGuard начнётся сейчас"
    note = str(ret.get("note") or "")
    if note:
        text += f"; в прошлый раз: {note}"
    return [(label, text, "")]


def trial_rows(cfg: Config, state: dict, transport: str, now: int) -> list[tuple[str, str, str]]:
    """Когда сторож попробует другой протокол или почему не раньше."""
    if state.get("mode") != "direct" or not masque_available(cfg):
        return []
    other = other_transport(transport)
    title = TRANSPORT_TITLES[other]
    backoff = (state.get("backoff") or {}).get(other) or {}
    until = int(backoff.get("until") or 0)
    if until > now:
        return [("Другой протокол", f"{title}: не раньше {format_time(until)}, на нём недавно были перебои", "")]
    since = state.get("attempt_since")
    if since is None:
        return []
    wait = cfg.transport_trial_soon_seconds if state.get("switch_soon") else cfg.transport_trial_seconds
    moment = max(now, int(since) + wait)
    return [("Другой протокол", f"{title}: проба в {format_time(moment)}, если WARP не вернётся", "")]


def quality_text(cfg: Config, state: dict, transport: str, now: int) -> tuple[str, str]:
    """Строка «Качество WARP»: оценка и сколько проверок за минуту были быстрыми."""
    score = int(round(float((state.get("quality") or {}).get(transport) or 0.0)))
    recent = [item for item in state.get("samples") or [] if now - int(item.get("at") or 0) <= 60]
    fast = sum(1 for item in recent if int(item.get("q") or 0) >= 100)
    text = f"{score} из 100"
    if recent:
        text += f" · за минуту быстрые {fast} из {len(recent)} проверок (TLS до {cfg.probe_good:g} с)"
    return text, "OK" if score >= cfg.quality_return else "WARN"


def hold_reason_text(cfg: Config, state: dict, transport: str, now: int) -> str:
    """Почему срок проверки до возврата такой: обычный, штраф за уходы, короткие затишья."""
    hold, why = hold_seconds(cfg, state, transport, now)
    departures = len([item for item in (state.get("departures") or {}).get(transport, []) if now - int(item) < DEPARTURE_WINDOW])
    tail = f"; за час уходов с WARP: {departures}" if departures else ""
    if why == "start":
        return f"{hold} с: первое включение"
    if why == "lull":
        longest = max(recent_lulls(cfg, state, now))
        factor = f"{cfg.lull_factor:g}".replace(".", ",")
        return f"{hold} с: затишья между перебоями за {format_age(cfg.lull_window)} были по {longest} с (×{factor}){tail}"
    if why == "penalty":
        return f"{hold} с: WARP часто уходил в перебои, срок растёт с каждым уходом и убывает за час без них{tail}"
    return f"{hold} с: обычный срок{tail}"


def episode_text(state: dict) -> str:
    episode = state.get("episode")
    if not isinstance(episode, dict):
        return ""
    count = int(episode.get("departures") or 0)
    return (
        f"с {format_time(int(episode['start']))} · уходов с WARP {count} · напрямую "
        f"{format_span(int(episode.get('direct_seconds') or 0))} · на медленном WARP "
        f"{format_span(int(episode.get('degraded_seconds') or 0))}"
    )


def state_rows(cfg: Config, state: dict, now: int, connections: dict | None = None) -> list[tuple[str, str, str]]:
    level, text = exit_text(state)
    mode = state["mode"]
    transport = str(state.get("transport") or "wireguard")
    rows = [("Выход в интернет", f"{text} · {format_age(now - int(state['since']))}", level)]
    if mode in ("direct", "unregistered") and state.get("reason"):
        rows.append(("Причина", str(state["reason"]), "WARN"))
    if state.get("logic_error"):
        rows.append(("Ошибка сторожа", f"{state['logic_error']}: трафик выходит напрямую", "FAIL"))
    if mode != "unregistered":
        # Учётная запись - отдельно от протокола: её строки видны и при
        # закреплённом протоколе, и когда не отвечает ничего. Без регистрации
        # говорить о ней нечего: причину называет строка выше.
        rows += transport_rows(cfg, state, now)
        rows += account_rows(cfg, state)
    if mode in ("direct", "starting") and nobody_answers(state):
        rows.append((
            "Серверы Cloudflare",
            f"ни один из {state['endpoint']['count']} не ответил на рукопожатие: хостер не пропускает "
            f"ответы на UDP-порт {cfg.listen_port} либо Cloudflare не отвечает адресу этого сервера "
            "(docs/exit-warp.md)",
            "WARN",
        ))
    if mode in ("warp", "direct", "starting"):
        value, quality_level = quality_text(cfg, state, transport, now)
        rows.append(("Качество WARP", value, quality_level if mode == "warp" else ""))
    if mode == "warp":
        rows.append(("Уход с WARP", f"если качество упадёт ниже {cfg.quality_leave:g} или туннель перестанет отвечать", ""))
    elif mode in ("direct", "starting"):
        hold, _why = hold_seconds(cfg, state, transport, now)
        score = int(round(float((state.get("quality") or {}).get(transport) or 0.0)))
        label = "Возврат на WARP" if mode == "direct" else "Включение"
        rows.append((
            label,
            f"сам, после {hold} с проверок без задержек: накоплено {int(state.get('credit') or 0)} с; "
            f"качество {score} из нужных {cfg.quality_return:g}",
            "",
        ))
        if mode == "direct":
            rows.append(("Срок проверки", hold_reason_text(cfg, state, transport, now), ""))
        drain = state.get("drain_until")
        if drain is not None:
            rows.append((
                "Соединения через WARP",
                f"остаются до {format_time(int(drain))}, затем обрываются, если перебой продолжается",
                "",
            ))
        elif state.get("warp_flows") and (state.get("sticky") or {}).get("ok"):
            rows.append((
                "Соединения через WARP",
                f"остаются на WARP; обрываются, только если перебой продлится дольше {format_age(cfg.drain_seconds)}",
                "",
            ))
        record = state.get("redial") or {}
        if record.get("count") and record.get("at") is not None:
            schedule = cfg.redial_schedule
            gap = schedule[min(int(record.get("step") or 0), len(schedule) - 1)]
            rows.append((
                "Переподключение",
                f"{format_time(int(record['at']))}: {record.get('what') or 'туннель'} · следующее не раньше "
                f"{format_time(int(record['at']) + gap)}, если перебои продолжатся",
                "",
            ))
    elif mode == "off":
        rows.append(("Включить", "exit-warp on", ""))
    elif mode == "unregistered":
        rows.append(("Регистрация", "повторяется при каждом kalimera-deploy --resume на ENTRY", ""))
    episode = episode_text(state)
    if episode and mode != "off":
        rows.append(("Перебои", episode, "WARN"))
    sticky = state.get("sticky") or {}
    if sticky.get("checked") and mode != "unregistered":
        if sticky.get("ok"):
            value = "каждое остаётся на своём пути при переключении"
            if connections is not None:
                value = (
                    f"через WARP {connections['warp']} · напрямую {connections['direct']}: {value}"
                )
            linger = state.get("linger_at")
            if mode == "warp" and linger is not None:
                value += f"; оставшиеся напрямую переводятся на WARP в {format_time(int(linger))}"
            rows.append(("Соединения клиентов", value, ""))
        else:
            rows.append((
                "Соединения клиентов",
                f"обрываются при каждом переключении: {sticky.get('reason') or 'отметки недоступны'}",
                "WARN",
            ))
    rows += exception_rows(cfg, state, mode, connections)
    beside = [
        part for part, wanted in (
            ("соединений к серверам каскада", bool(cfg.service_addresses)),
            ("сайтов из списка warp-bypass на ENTRY", bool(cfg.bypass_dscp)),
        ) if wanted
    ]
    rows.append((
        "Что идёт через WARP",
        "трафик клиентов каскада" + (" и запросы резолвера EXIT" if cfg.resolver_user else "")
        + (f", кроме {' и '.join(beside)}" if beside else "")
        + "; трафик самого сервера - всегда напрямую",
        "",
    ))
    if is_stale(state, now):
        rows.append(("Сторож", f"{stale_text(state)}: sudo systemctl status kalimera-exit-warp.timer", "FAIL"))
    else:
        rows.append(("Последняя проверка", f"{format_age(now - int(state['checked']))} назад", ""))
    return rows


def exception_rows(cfg: Config, state: dict, mode: str, connections: dict | None) -> list[tuple[str, str, str]]:
    """Строки о соединениях мимо WARP: адреса серверов каскада и список warp-bypass."""
    if not cfg.service_addresses and not cfg.bypass_dscp:
        return []
    exceptions = state.get("exceptions") or {}
    if not exceptions.get("ok", True):
        return [(
            "Мимо WARP",
            f"не действует: {exceptions.get('reason') or 'правила не созданы'}; эти соединения идут "
            "обычным путём",
            "WARN",
        )]
    rows = []
    if cfg.service_addresses:
        count = len(cfg.service_addresses)
        rows.append((
            "Серверы каскада",
            f"напрямую, мимо WARP: {count} {plural(count, 'адрес', 'адреса', 'адресов')} "
            f"(правило {cfg.service_priority})",
            "",
        ))
    if cfg.bypass_dscp:
        value = "сайты из списка warp-bypass на ENTRY - напрямую, с адреса этого сервера"
        if connections is not None and "bypass" in connections:
            value += f"; соединений сейчас: {connections['bypass']}"
        if mode in ("direct", "off", "unregistered"):
            value += "; сейчас и так весь трафик идёт напрямую"
        rows.append(("Обход WARP", value, ""))
    return rows


def plural(count: int, one: str, few: str, many: str) -> str:
    if count % 10 == 1 and count % 100 != 11:
        return one
    if 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
        return few
    return many


EVENT_TITLES = {
    "warp": "через WARP",
    "direct": "напрямую",
    "off": "напрямую, выключен оператором",
    "starting": "напрямую, WARP включается",
    "unregistered": "напрямую, нет регистрации",
}


def event_rows(cfg: Config, now: int, count: int = 5) -> list[list[str]]:
    rows = []
    for event in reversed(read_events(cfg)[-count:]):
        lasted = event.get("lasted")
        rows.append([
            format_time(int(event.get("at") or 0)),
            f"{format_age(now - int(event.get('at') or 0))} назад",
            EVENT_TITLES.get(str(event.get("to")), str(event.get("to"))),
            str(event.get("reason") or ""),
            f"прежнее состояние длилось {format_age(int(lasted))}" if lasted is not None else "",
        ])
    return rows


def status_lines(cfg: Config, state: dict, now: int, connections: dict | None = None) -> list[str]:
    """exit-warp status без оформления: в файл, по конвейеру и другим программам."""
    lines = [f"{label}: {value}" for label, value, _status in state_rows(cfg, state, now, connections)]
    lines += [f"Проверка, {label[:1].lower()}{label[1:]}: {value}" for label, value, _status in check_rows(cfg, state)]
    for moment, ago, target, reason, lasted in event_rows(cfg, now):
        tail = f"; {lasted}" if lasted else ""
        lines.append(f"Переключение {moment} ({ago}): {target}; {reason}{tail}")
    return lines


def report_row(cfg: Config, state: dict, now: int) -> tuple[str, str, str, str]:
    """Строка для cascade-check: состояние, проверка, значение, рекомендация."""
    label = "выход в интернет: "
    if is_stale(state, now):
        return (
            "WARN", label + "состояние неизвестно", stale_text(state),
            "на этом сервере: sudo systemctl status kalimera-exit-warp.timer",
        )
    level, text = exit_text(state)
    mode = state["mode"]
    since = f"с {format_time(int(state['since']))}"
    episode = state.get("episode")
    exceptions = state.get("exceptions") or {}
    note = ""
    if (cfg.service_addresses or cfg.bypass_dscp) and not exceptions.get("ok", True):
        # Сведения, а не новый уровень строки: соединения идут обычным путём.
        note = f"; мимо WARP не действует: {exceptions.get('reason') or 'правила не созданы'}"
    if state.get("account_note"):
        note += "; WireGuard на обычной регистрации WARP вместо Zero Trust"
    if mode == "warp":
        value = f"без перерыва {format_age(now - int(state['since']))}"
        if isinstance(episode, dict):
            value += f" · с перебоями с {format_time(int(episode['start']))}"
        return level, label + text, value + note, ""
    if mode == "off":
        return level, label + text, since + note, "включить на этом сервере: exit-warp on"
    if mode == "starting":
        return level, label + text, since + note, ""
    hint = (
        "повторить регистрацию: kalimera-deploy --resume на ENTRY"
        if mode == "unregistered"
        else "вернётся само; состояние на этом сервере: exit-warp status"
    )
    reason = f": {state['reason']}" if state.get("reason") else ""
    if mode == "direct" and state.get("nothing_answers"):
        # Причина последней проверки здесь говорит меньше, чем общий итог.
        reason = ": ни WireGuard, ни MASQUE не отвечают"
        # Этот сервер WARP получить не может: если может второй EXIT, серверы
        # стоит поменять ролями.
        advice = prefer_advice(cfg)
        if advice:
            hint = f"{hint}. {advice}"
    return level, label + text, since + reason + note, hint


def status_screen(cfg: Config, state: dict, now: int, ui: KalimeraUi, connections: dict | None = None) -> list[str]:
    """exit-warp status для терминала: разделы и итог внизу."""
    out = ui.header("выход через WARP", cfg.node)
    out += ui.section("СОСТОЯНИЕ") + ui.rows(state_rows(cfg, state, now, connections), label_width=22)
    checks = check_rows(cfg, state)
    if checks:
        out += ui.section("ПРОВЕРКИ") + ui.rows(checks, label_width=22)
    events = event_rows(cfg, now)
    if events:
        out += ui.section("ПОСЛЕДНИЕ ПЕРЕКЛЮЧЕНИЯ")
        out += ui.table(
            ["Когда", "Давно ли", "Выход", "Причина"],
            [[moment, ago, target, reason] for moment, ago, target, reason, _lasted in events],
        )
    level, label, value, hint = report_row(cfg, state, now)
    box: list = [value] if value else []
    if hint:
        box.append((f"→ {hint}", "WARN" if level == "WARN" else ""))
    return out + [""] + ui.box(level, f"exit-warp: {label}", box)


# --- Команды ---


def status_document(cfg: Config, state: dict, now: int, connections: dict | None) -> dict:
    """exit-warp status --json: всё состояние, прежние ключи с равнозначными значениями и итоги решения."""
    transport = str(state.get("transport") or "wireguard")
    hold, why = hold_seconds(cfg, state, transport, now)
    return {
        "operator": "off" if operator_off(cfg) else "auto",
        "transport_pin": transport_pin(cfg) or "auto",
        "account": account_choice(cfg),
        "account_pin": read_word(cfg.account_file) if read_word(cfg.account_file) in ACCOUNTS else "auto",
        "state": state,
        "logic": LOGIC_VERSION,
        "quality": round(float((state.get("quality") or {}).get(transport) or 0.0), 1),
        "credit": int(state.get("credit") or 0),
        "hold": hold,
        "hold_reason": why,
        "penalty": round(current_penalty(cfg, state, transport, now)),
        "connections": connections,
    }


def command_status(cfg: Config, args: argparse.Namespace) -> int:
    now = int(time.time())
    state = read_state(cfg, now)
    if args.json:
        print(json.dumps(status_document(cfg, state, now, connection_counts(cfg, state)), ensure_ascii=False))
    elif args.report:
        print("\x1f".join(report_row(cfg, state, now)))
    else:
        ui = KalimeraUi()
        connections = connection_counts(cfg, state)
        # Разделы и итоговая рамка - только в терминале. В файл, по конвейеру и
        # другим программам уходит простой текст.
        if ui.fancy:
            ui.out(status_screen(cfg, state, now, ui, connections))
        else:
            print("\n".join(status_lines(cfg, state, now, connections)))
    return 0


def check_quality_row(cfg: Config, checks: dict) -> tuple[str, str, str]:
    """Как эта проверка выглядит для решения: качество и задержка ли она."""
    names = {"G": "быстро", "S1": "с задержкой", "S2": "медленно", "F": "нет ответа"}
    classes = ", ".join(names.get(item, item) for item in checks.get("classes") or [])
    quality = int(round(float(checks.get("q") or 0.0) * 100))
    verdict = (
        "туннель не отвечает" if checks.get("hard")
        else "считается задержкой" if checks.get("stall")
        else "без задержки"
    )
    detail = f" ({classes})" if classes else ""
    return (
        "Качество проверки",
        f"{quality} из 100{detail}: {verdict}",
        "FAIL" if checks.get("stall") else "OK",
    )


def command_check(cfg: Config) -> int:
    """Выполнить все проверки сейчас и напечатать каждую; состояние не меняется."""
    profile, problem = read_profile(cfg)
    if profile is None:
        print(f"Проверять нечего: {problem}.")
        return 1
    if not interface_exists(cfg):
        print(f"Проверять нечего: интерфейса {cfg.interface} нет. Его создаёт очередная проверка сторожа.")
        return 1
    now = int(time.time())
    # Проверяется тот туннель, который сейчас есть: вид интерфейса называет протокол.
    checks = check_health(cfg, now, None, "masque" if interface_kind(cfg) == "tun" else "wireguard")
    rows = check_rows(cfg, {"checks": checks, "problem": ""}) + [check_quality_row(cfg, checks)]
    saved = read_state(cfg, now)
    score = (saved.get("quality") or {}).get(str(checks.get("transport") or "wireguard"))
    if saved.get("checked") is not None and score is not None:
        rows.append(("Качество WARP", f"{int(round(float(score)))} из 100 по проверкам сторожа", "INFO"))
    verdict = "туннель WARP исправен" if checks["ok"] else f"туннель WARP неисправен: {checks['reason']}"
    ui = KalimeraUi()
    if ui.fancy:
        ui.out(
            ui.header("проверка туннеля WARP", cfg.node)
            + ui.section("ПРОВЕРКИ")
            + ui.rows(rows, label_width=22)
            + [""]
            + ui.box("OK" if checks["ok"] else "FAIL", f"exit-warp: {verdict}")
        )
    else:
        for label, value, status in rows:
            # Строка-справка (сервер, счётчики) - не отказ: её состояние INFO.
            print(f"{status if status in ('OK', 'INFO') else 'FAIL'}\t{label}: {value}")
        print(verdict[:1].upper() + verdict[1:] + ".")
    return 0 if checks["ok"] else 1


def command_operator(cfg: Config, off: bool) -> int:
    """exit-warp off и exit-warp on.

    on снимает счёт прежних перебоев (штраф, отсрочки протоколов, затишья) и,
    если трафик идёт не через WARP, переподключает туннель сейчас: оператор
    вызывает команду, когда ждать автоматики не хочет.
    """
    now = int(time.time())
    write_operator(cfg, off)
    if off:
        tick(cfg, now)
        print(
            "Выход через WARP выключен: зарубежный трафик выходит с собственного адреса "
            "сервера, пока не выполнена команда exit-warp on."
        )
        return 0
    state = read_state(cfg, now)
    was_warp = state["mode"] == "warp"
    state["penalty"] = {"wireguard": 0.0, "masque": 0.0, "at": now}
    state["backoff"] = empty_backoff()
    state.update({"lulls": [], "clean_since": None, "switch_soon": False})
    state["departures"] = {name: [] for name in TRANSPORTS}
    count = int(state["redial"]["count"])
    if not was_warp and state["mode"] != "unregistered":
        state["redial"]["forced"] = True
        if state["mode"] == "direct":
            record_event(cfg, now, "starting", "включён командой exit-warp on", now - int(state["since"]))
            state.update({
                "mode": "starting", "since": now, "reason": "", "credit": 0, "fail": 0, "hard_run": 0,
                "attempt_since": now, "attempt_answered": False,
            })
    remember_degradation(cfg, state)
    write_state(cfg, state)
    state = tick(cfg, now)
    if state["mode"] == "warp":
        print(
            "Выход через WARP уже работает: зарубежный трафик идёт через WARP. Счёт прежних перебоев сброшен."
            if was_warp else "Выход через WARP включён: зарубежный трафик идёт через WARP."
        )
    else:
        redialed = "; туннель переподключён" if int(state["redial"]["count"]) > count else ""
        print(
            f"Автоматика включена{redialed}: трафик перейдёт на WARP после {format_age(cfg.start_seconds)} "
            "проверок без задержек. Состояние: exit-warp status."
        )
    return 0


def command_transport(cfg: Config, choice: str) -> int:
    """Закрепить протокол WARP или вернуть его автоматический выбор.

    Если трафик идёт через WARP другим протоколом, он на время смены уходит на
    прямой выход и возвращается после start_seconds проверок без задержек:
    смену выбрал оператор, это не отказ, штрафа нет.
    """
    now = int(time.time())
    if choice == "masque" and not masque_available(cfg):
        print(
            "MASQUE на этом сервере не установлен или не зарегистрирован: закрепить его нельзя. "
            "Он ставится вместе с выходом через WARP при kalimera-deploy --resume на ENTRY.",
            file=sys.stderr,
        )
        return 1
    write_word(cfg, cfg.transport_pin_file, "" if choice == "auto" else choice)
    if choice == "auto":
        print(
            "Протокол WARP выбирается автоматически: сторож пробует другой протокол, когда нынешний "
            "не отвечает или работает с перебоями, а с исправного MASQUE сам возвращается на WireGuard, "
            "когда тот снова отвечает без задержек. Состояние: exit-warp status."
        )
        return 0
    state = read_state(cfg, now)
    title = TRANSPORT_TITLES[choice]
    if state["transport"] == choice:
        print(f"Протокол WARP закреплён: {title}. Сейчас работает он же, ничего не меняется.")
        return 0
    if state["mode"] in ("warp", "direct"):
        # Из режима отказа - тоже как после запуска: туннель другого протокола - новый.
        enter_direct(cfg, state, "starting", f"протокол выбран командой exit-warp transport {choice}", now)
        state["fail"] = 0
    state["masque_reason"] = "operator" if choice == "masque" else ""
    remember_degradation(cfg, state)
    set_transport(state, choice, now)
    write_state(cfg, state)
    state = tick(cfg, now)
    if state["mode"] == "off":
        print(f"Протокол WARP закреплён: {title}. WARP выключен командой exit-warp off.")
    else:
        print(
            f"Протокол WARP закреплён: {title}. Трафик пойдёт через WARP после "
            f"{format_age(cfg.start_seconds)} проверок без задержек; до тех пор - напрямую. "
            "Состояние: exit-warp status."
        )
    return 0


def command_account(cfg: Config, choice: str) -> int:
    """Выбрать учётную запись WireGuard: Zero Trust, обычную регистрацию или ту, что задана deploy.

    Протокол выбирается по-прежнему сам: если WireGuard не отвечает, трафик
    уходит на MASQUE и возвращается. Смена учётной записи у туннеля, который
    несёт трафик, - как смена протокола командой: на время смены напрямую.
    """
    if choice == "zerotrust":
        profile, problem = load_profile(cfg.zerotrust_profile_path, "zerotrust", "устройство не зарегистрировано")
        if profile is None:
            print(
                f"Zero Trust выбрать нельзя: {problem}. Регистрацию в Zero Trust делает "
                "kalimera-deploy --resume --enable-warp-zero-trust на ENTRY.",
                file=sys.stderr,
            )
            return 1
    write_word(cfg, cfg.account_file, "" if choice == "auto" else choice)
    now = int(time.time())
    state = tick(cfg, now)
    used = str(state.get("account") or "consumer")
    if choice == "auto":
        print(
            f"Учётная запись WireGuard - по настройкам deploy: {ACCOUNT_TITLES[account_choice(cfg)]}. "
            "Состояние: exit-warp status."
        )
    elif state.get("account_note"):
        print(f"Выбрано: {ACCOUNT_TITLES[choice]}. {state['account_note']}.")
        return 1
    else:
        print(
            f"Учётная запись WireGuard: {ACCOUNT_TITLES[used]}. Если WireGuard не отвечает, трафик сам "
            "уходит на MASQUE. Состояние: exit-warp status."
        )
    return 0


def command_down(cfg: Config) -> int:
    tear_down(cfg)
    flush_connections(cfg)
    (cfg.state_dir / "state.json").unlink(missing_ok=True)
    return 0


def main(argv: list[str] | None = None, config_path: Path = CONFIG_PATH) -> int:
    # Путь к настройкам задаётся только в коде (тестами), а не командной строкой:
    # программу без пароля вызывает ограниченный администратор, а из настроек
    # берутся интерфейс, таблица маршрутов и команда уведомления, которые
    # использует root.
    parser = argparse.ArgumentParser(
        prog="exit-warp",
        description="Выход в интернет через Cloudflare WARP на этом EXIT.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("tick", help=argparse.SUPPRESS)
    commands.add_parser("down", help=argparse.SUPPRESS)
    status = commands.add_parser("status", help="как трафик выходит в интернет и почему")
    status.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    status.add_argument("--report", action="store_true", help=argparse.SUPPRESS)
    commands.add_parser("check", help="выполнить все проверки туннеля сейчас")
    commands.add_parser("on", help="вернуть автоматический выход через WARP и переподключить туннель сейчас")
    commands.add_parser("off", help="выходить напрямую, пока не выполнена команда on")
    transport = commands.add_parser("transport", help="закрепить протокол WARP или вернуть автоматический выбор")
    transport.add_argument("choice", choices=["wireguard", "masque", "auto"])
    account = commands.add_parser(
        "account", help="учётная запись WireGuard: Zero Trust, обычная регистрация WARP или по настройкам deploy",
    )
    account.add_argument("choice", choices=["zerotrust", "consumer", "auto"])
    args = parser.parse_args(argv)
    if args.command is None:
        args = parser.parse_args(["status"])
    try:
        cfg = load_config(config_path)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Настройки сторожа WARP не читаются: {error}", file=sys.stderr)
        return 2
    if args.command == "status":
        return command_status(cfg, args)
    if os.geteuid() != 0:
        print("Команда меняет маршрутизацию и требует прав root.", file=sys.stderr)
        return 2
    if args.command == "check":
        return command_check(cfg)
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    with open(cfg.state_dir / "lock", "w", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if args.command == "tick" else 0))
        except OSError:
            return 0
        if args.command == "tick":
            tick(cfg)
            return 0
        if args.command == "down":
            return command_down(cfg)
        if args.command == "transport":
            return command_transport(cfg, args.choice)
        if args.command == "account":
            return command_account(cfg, args.choice)
        return command_operator(cfg, args.command == "off")


if __name__ == "__main__":
    raise SystemExit(main())
