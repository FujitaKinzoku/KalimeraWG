#!/usr/bin/env python3
"""Автонастройка сессии SOAX на ENTRY.

RU-прокси каскада - SOAX. Без этой программы sing-box подключается к SOAX с
правилами в имени пользователя, и каждый новый узел SOAX выбирает сам. Программа
держит у SOAX одну именованную постоянную сессию (stateful session): регион,
город и оператор заданы владельцем, адрес выхода не меняется, пока узел
работает. sing-box подключается к ней под именем stateful-<имя сессии> с паролем
пакета.

Раз в полминуты программа смотрит на сессию через API SOAX и на проверки сторожа
RU-прокси (awg-ru-proxy-watch): он раз в 10 секунд делает запрос через прокси и
считает неудачи подряд. Если проход через прокси не работает, у сессии нет
адреса или адрес не в той стране, программа действует по шагам, одно действие за
проверку:

  1. просит у SOAX новый адрес на том же уровне правил (rotate);
  2. если и с ним не работает - переходит на следующий, более широкий уровень:
     другой оператор того же города -> следующий город региона -> любой город
     региона -> любой адрес в стране;
  3. на самом широком уровне остаётся и просит новый адрес не чаще, чем раз в
     несколько минут.

Через заданное время исправной работы на широком уровне программа пробует
вернуться к первому; если там не работает, сразу возвращается обратно.

Местные отказы цепочку не двигают. Пока sing-box не работает, нет его TUN,
не открыто хранилище секретов или sing-box входит в SOAX не под именем сессии,
проверки сторожа не учитываются. Перед новым адресом и расширением программа
проверяет пакет (активен ли, есть ли трафик) и, если неисправность видит только
сторож, сама проходит через сессию SOAX (SOCKS5 и запрос к checker.soax.com):
проходит - неисправность на ENTRY, сессию не трогают. Следующий уровень
берётся только после ответа SOAX «узла нет»; ключ, лимиты, сбои API перебор
останавливают.

Пока SOAX не работает, трафик не останавливается: сторож RU-прокси сам
переводит его напрямую с ENTRY (fail-open) и возвращает, когда прокси снова
отвечает. Программа этого не меняет.

Ключ API читается из файла, доступного только root, и передаётся только в
заголовке запроса: в командной строке, адресе запроса, состоянии и выводе его
нет. Пароль пакета и ссылка смены адреса, которые API возвращает вместе с
сессией, не сохраняются. Пароль пакета для входа в сессию лежит рядом с ключом,
тоже в файле только для root (его пишет deploy из Vault); программа читает его
только для своей проверки входа и никуда не записывает.

Какой вход получит sing-box, решает deploy командой choose-login (только для
root, шлюзу команд администратора не доступна). Правило одно: deploy не меняет
вход, с которым sing-box работает сейчас, на вход, который только что не прошёл
настоящую проверку через SOCKS5, - разве что и нынешний вход не проходит.
Под именем сессии sing-box начинает входить в SOAX, только когда сессия
подтверждена и вход ровно с тем именем, адресом шлюза и паролем, которые
получит sing-box, проверен через шлюз SOAX. Если sing-box уже входит в сессию
с этим паролем, он остаётся в ней, пока SOAX этот вход не отклонит: недоступный
API, перезагрузка ENTRY, узел без адреса или сбой шлюза его не уводят. Прежний
вход RU-прокси из Vault вместо работающей сессии (и при выключении
автонастройки) ставится, только если и он прошёл такую же проверку.

Состояние лежит в /run и после перезагрузки начинается заново; в /var/lib -
только последний исправный уровень, отпечаток настроек и уровень, который
программа последней записала у SOAX, и сведения о балансе аккаунта.

Баланс аккаунта SOAX (кредиты общие для всех пакетов) программа читает раз в
час, после работы с сессией и только если на это хватает обращений к API:
остаток, расход в сутки по тому, как убывает баланс, и на сколько хватит с
учётом сроков блоков кредитов. Когда остаток на исходе, она один раз сообщает
об этом в Telegram (awg-telegram-monitor --notify), напоминает не чаще раза в
сутки и сообщает о пополнении. Ошибки баланса и отправки на сессию не влияют.
"""

from __future__ import annotations

import argparse
import calendar
import fcntl
import hashlib
import hmac
import http.client
import json
import math
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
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

CONFIG_PATH = Path("/etc/kalimera-soax-auto/config.json")
# Коды регионов, городов и операторов SOAX: латиница, цифры, точка, дефис и
# подчёркивание. Такой же шаблон проверяет шлюз команд администратора.
CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
PACKAGE_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SESSION_NAME_RE = re.compile(r"^[a-z0-9]{1,16}$")
NETWORKS = ("mobile", "wifi", "any")
PLACEMENTS = ("eu", "na", "se")
# Правила, с которыми сессия держит узел, пока он работает, и при отказе узла
# получает похожий: тот же регион и оператор, если SOAX такой найдёт.
POLICY = {"rotation_trigger": "on-error", "error_handling": "replace", "lookalike": True}
GEO_FIELDS = ("region", "city", "isp")
# Поля сессии, которые программа сохраняет. Пароль пакета (connection_string) и
# ссылка смены адреса (rotation_url) - секреты, их здесь нет.
SESSION_FIELDS = (
    "id", "name", "status", "placement_region", "exit_ip", "network_type", "country",
    "region", "city", "isp", "bound_since",
)
RULESET_FIELDS = ("network_type", "country", "region", "city", "isp") + tuple(POLICY)
# Сколько секунд проверка сторожа RU-прокси считается свежей: файл старше значит,
# что сторож остановлен. Срок задаёт роль по периоду сторожа
# (watch_fresh_seconds); здесь - наименьший срок и срок для настроек без него.
# Раньше срок был только этим числом: с периодом сторожа от 45 секунд его файл
# почти всегда был «старым», и программа переставала чинить сессию.
WATCH_FRESH_SECONDS = 60
# Сколько секунд после возврата к первому уровню отказ прохода значит, что
# возврат не удался: тогда программа сразу уходит обратно, без новой попытки.
UPGRADE_GRACE_MIN = 120
# Состояние старше этого срока значит, что таймер программы не работает.
STALE_MIN = 180
# Сколько записей о действиях хранить для экрана состояния.
HISTORY = 8
# Сетевой тип узлов в запросах списков мест: в API SOAX списки принимают
# названия из ссылок подключения, а не из правил сессии.
LOCATION_NETWORK = {"mobile": "mobile", "wifi": "residential"}
# Проверка адреса выхода через прокси, которую называет документация SOAX.
PROBE_HOST = "checker.soax.com"
PROBE_PATH = "/api/ipinfo"
# Ответы SOAX «под эти правила узла нет»: только с ними программа переходит на
# следующий уровень. 502 и 503 - нет узла при включении и при создании; 400 -
# место не подходит пакету или своему родителю (город не в этом регионе,
# оператора нет в этом городе). 400 об ограничениях пакета (лимит сессий,
# пакет приостановлен, кончился трафик) уровень не исправит.
NO_NODE_STATUSES = (502, 503)
# Сколько секунд удачная проверка входа в сессию годится для первого перехода
# sing-box на неё. Команда choose-login проверяет вход заново перед каждым решением.
LOGIN_FRESH_SECONDS = 600
# Шлюз SOAX для входа в постоянную сессию по имени и паролю (документация
# SOAX: stateful-<имя>, пароль пакета, proxy.soax.com:1337).
SESSION_SERVER = "proxy.soax.com"
SESSION_PORT = 1337
# Сколько секунд запросу к API SOAX можно идти (SoaxApi) и сколько systemd даёт
# проверке таймера (TimeoutStartSec в kalimera-soax-auto.service.j2): по ним
# deploy считает, сколько ждать замок, который держит идущая проверка.
API_TIMEOUT = 15.0
TICK_TIMEOUT = 120
NO_NODE_400 = re.compile(r"region|city|isp|operator|carrier|location|parent|node", re.IGNORECASE)
ACCOUNT_400 = re.compile(r"limit|suspend|paus|credit|traffic|balance|quota", re.IGNORECASE)
# Баланс аккаунта SOAX (раздел «Баланс аккаунта»). Расход по изменению баланса
# считается, когда наблюдений не меньше 12 часов; история - 8 суток.
BALANCE_MIN_SPAN = 43200
BALANCE_HISTORY = 8 * 86400
# Из «на исходе» в «в порядке» - только с запасом в полтора порога: уровень не
# мечется у границы.
BALANCE_RECOVER_FACTOR = 1.5
# Неотправленное сообщение повторяется через 10 минут, а не каждую проверку.
BALANCE_NOTICE_RETRY = 600
# Нет связи или сбой API: следующая попытка через 10 минут. Нет права
# account:read: через сутки или сразу после смены ключа.
BALANCE_ERROR_RETRY = 600
BALANCE_SCOPE_RETRY = 86400
# Отметка «сделано тогда-то» (сообщение, чтение сведений, проверка баланса)
# позже нынешнего времени больше чем на 10 минут - сделано, пока часы спешили
# (например, до синхронизации времени после загрузки): такая отметка считается
# отсутствующей, иначе она держала бы напоминания и перечитывание сведений,
# пока часы её не догонят, - хоть годы.
BALANCE_FUTURE_MARGIN = 600
# Права ключа, сведения об аккаунте и подписке - раз в сутки; аналитика SOAX за
# 7 дней - раз в 6 часов.
BALANCE_DAILY = 86400
BALANCE_ANALYTICS = 21600
BALANCE_ANALYTICS_DAYS = 7
# Кредиты, которые сгорят неизрасходованными в ближайшие 14 дней, называются.
BALANCE_EXPIRY_NOTE_DAYS = 14
# После 60 секунд проверки баланс откладывается до следующей (её обрывают через
# TICK_TIMEOUT), и нужно не меньше 4 свободных обращений к API.
BALANCE_TICK_BUDGET = 60
BALANCE_CALLS = 4
# Сколько секунд действует отметка о том, с какого уровня продолжить перевод
# сессии, когда прошлой проверке не хватило обращений к API. Проверки идут раз в
# полминуты; отметка старше - уже о другой неисправности.
MOVE_RESUME_SECONDS = 600
# Всё, что делает шаг баланса, кончается к 105-й секунде проверки: запас 15 с до
# TICK_TIMEOUT на запись файлов. Обращение к API начинается, только если успеет
# до этого срока (API_TIMEOUT, с паузой после 429 - и она), иначе обновление
# продолжается в следующей проверке. Начатое обращение срок тоже не переживёт:
# его ждут не дольше, чем осталось до срока (bounded_call), вместе с поиском
# адреса, соединением, TLS и медленным телом ответа.
BALANCE_DEADLINE = 105
# Сообщение в Telegram: awg-telegram-monitor ждёт ответа до 30 с (curl
# --max-time 30), программа ждёт его до 40 с, чтобы медленная, но удачная
# отправка не считалась неудачной и не повторялась. Меньше 35 с до срока -
# сообщение уходит в следующей проверке.
NOTIFY_TIMEOUT = 40
NOTIFY_MIN_TIME = 35
# Состояния блоков кредитов, которые уже нельзя потратить. Список SOAX не описан.
BALANCE_SPENT_STATUSES = frozenset({
    "expired", "inactive", "cancelled", "canceled", "void", "depleted", "exhausted", "used", "refunded",
})
BALANCE_ORDER = {"ok": 0, "low": 1, "critical": 2, "empty": 3}
TELEGRAM_LIMIT = 4000
# Часы для срока проверки таймера; тесты подменяют.
clock = time.monotonic


class ConfigError(ValueError):
    """Настройки программы заданы неверно."""


def check_code(value: object, name: str) -> str:
    text = str(value or "").strip()
    if text and not CODE_RE.fullmatch(text):
        raise ConfigError(f"{name}: код SOAX из латиницы, цифр, точки, дефиса и подчёркивания")
    return text


class Config:
    def __init__(self, document: dict) -> None:
        self.api_base = str(document.get("api_base", "https://api.platform.soax.com/v1")).rstrip("/")
        if not self.api_base.startswith("https://"):
            raise ConfigError("адрес API SOAX должен начинаться с https://")
        self.package_id = str(document.get("package_id", "")).strip()
        if not PACKAGE_RE.fullmatch(self.package_id):
            raise ConfigError("идентификатор пакета SOAX: UUID строчными буквами")
        self.key_path = Path(str(document["key_path"]))
        # Пароль пакета для входа в сессию: файл только для root рядом с ключом.
        # Пустой путь - пароля нет, и sing-box на сессию не переходит.
        password_path = str(document.get("password_path", "") or "")
        self.password_path = Path(password_path) if password_path else None
        self.session_name = str(document.get("session_name", "")).strip()
        if not SESSION_NAME_RE.fullmatch(self.session_name):
            raise ConfigError("имя сессии: строчные латинские буквы и цифры, до 16 символов")
        # Шлюз SOAX, к которому sing-box подключается под именем сессии: тот
        # же адрес и порт, что в шаблоне sing-box.
        self.session_server = str(document.get("session_server", SESSION_SERVER) or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", self.session_server):
            raise ConfigError("шлюз SOAX для сессии: имя узла из латиницы, цифр, точки и дефиса")
        try:
            self.session_port = int(document.get("session_port", SESSION_PORT))
        except (TypeError, ValueError):
            raise ConfigError("порт шлюза SOAX для сессии: число от 1 до 65535") from None
        if not 1 <= self.session_port <= 65535:
            raise ConfigError("порт шлюза SOAX для сессии: число от 1 до 65535")
        self.placement = str(document.get("placement_region", "eu"))
        if self.placement not in PLACEMENTS:
            raise ConfigError("точка присутствия SOAX: eu, na или se")
        self.country = str(document.get("country", "ru")).strip().lower()
        if not re.fullmatch(r"[a-z]{2}", self.country):
            raise ConfigError("страна: двухбуквенный код")
        self.network = str(document.get("network", "mobile"))
        if self.network not in NETWORKS:
            raise ConfigError("тип сети: mobile, wifi или any")
        self.region = check_code(document.get("region", ""), "регион")
        self.cities, self.city_isps = self.city_list(document.get("cities", []))
        self.isps = self.codes(document.get("isps", []), "операторы")
        if self.cities and not self.region:
            raise ConfigError("города выбираются внутри региона: задайте регион")
        labels = document.get("labels", {})
        self.labels = (
            {str(key): str(value) for key, value in labels.items()} if isinstance(labels, dict) else {}
        )
        self.interval = int(document.get("interval", 30))
        self.upgrade_after = int(document.get("upgrade_after", 21600))
        self.settle = int(document.get("settle_seconds", 25))
        self.watch_failures = int(document.get("watch_failures", 2))
        self.watch_fresh = max(
            WATCH_FRESH_SECONDS, int(document.get("watch_fresh_seconds", WATCH_FRESH_SECONDS))
        )
        self.rotate_cooldown = int(document.get("rotate_cooldown", 300))
        self.max_calls = int(document.get("max_api_calls", 10))
        self.analytics_interval = int(document.get("analytics_interval", 3600))
        if self.interval < 10 or self.upgrade_after < 0 or self.settle < 0:
            raise ConfigError("интервал проверки - от 10 секунд, остальные сроки не меньше нуля")
        if self.watch_failures < 1 or self.max_calls < 3:
            raise ConfigError("порог сторожа - от 1, обращений к API за проверку - от 3")
        self.state_dir = Path(str(document["state_dir"]))
        self.data_dir = Path(str(document["data_dir"]))
        self.watch_dir = Path(str(document.get("watch_state_dir", "/run/awg-ru-proxy-watch")))
        self.manual_off_flag = Path(
            str(document.get("manual_off_flag", "/var/lib/awg-routing/ru-proxy.manual-off"))
        )
        self.timer_name = str(document.get("timer_name", "kalimera-soax-auto.timer"))
        # Местные условия, без которых проверка сторожа ничего не говорит о
        # SOAX: работающий sing-box, его интерфейс TUN и открытое хранилище
        # секретов. Отсюда же программа берёт вход в SOAX для своей проверки.
        self.singbox_config = Path(str(document.get("singbox_config", "/etc/sing-box/config.json")))
        self.singbox_service = str(document.get("singbox_service", "sing-box.service"))
        self.proxy_interface = str(document.get("proxy_interface", "sb-ru"))
        self.secrets_unit = str(document.get("secrets_unit", "") or "")
        self.net_dir = Path(str(document.get("net_dir", "/sys/class/net")))
        self.probe_host = str(document.get("probe_host", PROBE_HOST))
        self.probe_timeout = float(document.get("probe_timeout", 8))
        self.package_check_interval = int(document.get("package_check_interval", 120))
        self.probe_cache = int(document.get("probe_cache", 90))
        # Обход отказов SOAX (docs/proxy-refusals.md): его программа даёт строку
        # для экрана состояния. Пусто - обход выключен, строки нет.
        self.refusals_command = str(document.get("refusals_command", "") or "")
        self.balance_settings(document)

    def balance_settings(self, document: dict) -> None:
        """Баланс аккаунта. Нет ключа balance_enabled - баланс не отслеживается, как раньше."""
        self.balance_enabled = document.get("balance_enabled", False) is True
        try:
            self.balance_interval = int(document.get("balance_interval", 3600))
            self.balance_low_days = float(document.get("balance_low_days", 7))
            self.balance_critical_days = float(document.get("balance_critical_days", 2))
            self.balance_low_credits = float(document.get("balance_low_credits", 10))
            self.balance_critical_credits = float(document.get("balance_critical_credits", 2))
            self.balance_burn_window = int(document.get("balance_burn_window", 259200))
            self.balance_remind_seconds = int(document.get("balance_remind_seconds", 86400))
        except (TypeError, ValueError):
            raise ConfigError("пороги и сроки баланса SOAX: числа") from None
        if self.balance_interval < 600 or self.balance_burn_window < BALANCE_MIN_SPAN or self.balance_remind_seconds < 3600:
            raise ConfigError(
                "баланс SOAX: обновление не чаще раза в 10 минут, расход - за срок от 12 часов, "
                "напоминание - не чаще раза в час"
            )
        if not self.balance_low_days >= self.balance_critical_days >= 0 or                 not self.balance_low_credits >= self.balance_critical_credits >= 0:
            raise ConfigError("пороги баланса SOAX: «на исходе» не меньше «почти исчерпан», оба не меньше нуля")
        command = document.get("balance_notify_command", [])
        if not isinstance(command, list) or not all(isinstance(part, str) and part for part in command):
            raise ConfigError("команда сообщений о балансе SOAX: список строк")
        self.balance_notify_command = list(command)
        self.balance_telegram = str(document.get("balance_telegram", "none"))
        if self.balance_telegram not in ("on", "off", "none"):
            raise ConfigError("сообщения о балансе SOAX в Telegram: on, off или none")
        self.balance_label = document.get("balance_label", True) is True
        self.package_name = str(document.get("package_name", "") or "")[:50]

    @staticmethod
    def city_list(value: object) -> tuple[list[str], dict[str, list[str] | None]]:
        """Города по порядку и операторы каждого.

        Город - код строкой (тогда для него берутся общие операторы isps, как
        раньше) или {code, isps}: операторы именно этого города, их установщик
        берёт у SOAX по городу. Пустой список isps у города - любой оператор.
        """
        if value is None:
            return [], {}
        if isinstance(value, str) or not isinstance(value, (list, tuple)):
            raise ConfigError("города: нужен список кодов")
        cities: list[str] = []
        isps: dict[str, list[str] | None] = {}
        for item in value:
            if isinstance(item, dict):
                code = check_code(item.get("code", ""), "города")
                own = Config.codes(item.get("isps", []), "операторы города")
            else:
                code = check_code(item, "города")
                own = None
            if code and code not in cities:
                cities.append(code)
                isps[code] = own
        return cities, isps

    @staticmethod
    def codes(value: object, name: str) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str) or not isinstance(value, (list, tuple)):
            raise ConfigError(f"{name}: нужен список кодов")
        result: list[str] = []
        for item in value:
            code = check_code(item, name)
            if code and code not in result:
                result.append(code)
        return result

    @property
    def stale_seconds(self) -> int:
        return max(STALE_MIN, self.interval * 6)

    @property
    def upgrade_grace(self) -> int:
        return max(UPGRADE_GRACE_MIN, self.settle * 4)


def load_config(path: Path = CONFIG_PATH) -> Config:
    return Config(json.loads(path.read_text(encoding="utf-8")))


# --- Уровни правил ---


def build_chain(cfg: Config) -> list[dict]:
    """Уровни правил от самого точного к самому широкому.

    Для каждого города по порядку: каждый оператор этого города по порядку,
    затем любой оператор города. После всех городов - любой город региона, в
    конце - любой адрес в стране. Пустые списки укорачивают цепочку.
    """
    chain: list[dict] = []

    def add(region: str, city: str, isp: str) -> None:
        level = {"region": region or None, "city": city or None, "isp": isp or None}
        if level not in chain:
            chain.append(level)

    if cfg.cities:
        for city in cfg.cities:
            own = cfg.city_isps.get(city)
            for isp in cfg.isps if own is None else own:
                add(cfg.region, city, isp)
            add(cfg.region, city, "")
    else:
        for isp in cfg.isps:
            add(cfg.region, "", isp)
    if cfg.region:
        add(cfg.region, "", "")
    add("", "", "")
    return chain


def chain_id(cfg: Config, chain: list[dict]) -> str:
    """Отпечаток цепочки: изменились настройки - прежние номера уровней не годятся."""
    document = json.dumps([cfg.country, cfg.network, chain], sort_keys=True)
    return hashlib.sha256(document.encode("utf-8")).hexdigest()[:16]


def level_ruleset(cfg: Config, level: dict, clear: bool = False) -> dict:
    """Правила сессии для уровня.

    clear: для изменения сессии. Пустые поля передаются как null - так SOAX их
    очищает. Регион, город и оператор передаются всегда вместе: смена региона
    у SOAX очищает город и оператора, смена города - оператора, если их не
    передать в том же запросе.
    """
    ruleset: dict = {"network_type": cfg.network, "country": cfg.country}
    for field in GEO_FIELDS:
        if level.get(field):
            ruleset[field] = level[field]
        elif clear:
            ruleset[field] = None
    ruleset.update(POLICY)
    return ruleset


def normal(value: object) -> str:
    return str(value or "").strip().lower()


def place(value: object) -> str:
    """Код места для сравнения: регистр, пробелы, дефисы и подчёркивания не важны."""
    return re.sub(r"[\s_-]+", "_", normal(value)).strip("_")


def match_level(chain: list[dict], ruleset: object) -> int | None:
    """Номер уровня, правила которого сейчас у сессии; None - ни один не подходит."""
    if not isinstance(ruleset, dict):
        return None
    current = tuple(place(ruleset.get(field)) for field in GEO_FIELDS)
    for index, level in enumerate(chain):
        if tuple(place(level.get(field)) for field in GEO_FIELDS) == current:
            return index
    return None


def contradicts_every_level(cfg: Config, chain: list[dict], ruleset: object) -> bool:
    """Правила сессии противоречат стране или региону каждого уровня.

    Так выглядит сессия, которую изменил кто-то другой. Город и оператор здесь
    не сравниваются: SOAX может вернуть их не кодом, а названием, и это ещё не
    чужое изменение.
    """
    if not isinstance(ruleset, dict):
        return True
    country = place(ruleset.get("country"))
    if country and country != place(cfg.country):
        return True
    region = place(ruleset.get("region"))
    if not region:
        return False
    return all(place(level.get("region")) != region for level in chain)


def policy_matches(cfg: Config, ruleset: object) -> bool:
    """Тип сети, страна и правила смены узла у сессии те, что в настройках.

    Поле, которого SOAX в ответе не вернул, расхождением не считается.
    """
    if not isinstance(ruleset, dict):
        return False
    expected = {"network_type": cfg.network, "country": cfg.country, **POLICY}
    for field, value in expected.items():
        if field not in ruleset or ruleset[field] is None:
            continue
        if isinstance(value, bool):
            if bool(ruleset[field]) != value:
                return False
        elif place(ruleset[field]) != place(value):
            return False
    return True


def label(cfg: Config, code: object) -> str:
    text = str(code or "")
    name = cfg.labels.get(text, "")
    return f"{name} ({text})" if name and name != text else text


def describe_level(cfg: Config, level: dict) -> str:
    """Уровень словами: регион, город, оператор."""
    parts: list[str] = []
    if level.get("region"):
        parts.append(f"регион {label(cfg, level['region'])}")
    parts.append(f"город {label(cfg, level['city'])}" if level.get("city") else (
        "любой город" if level.get("region") else ""
    ))
    parts.append(f"оператор {label(cfg, level['isp'])}" if level.get("isp") else "любой оператор")
    parts = [part for part in parts if part]
    if not level.get("region") and not level.get("city") and not level.get("isp"):
        return f"любой адрес в стране {cfg.country.upper()}"
    return ", ".join(parts)


NETWORK_WORDS = {"mobile": "мобильные операторы", "wifi": "домашние подключения", "any": "любые сети"}


# --- API SOAX ---


class ApiError(Exception):
    """Ошибка обращения к API SOAX. status 0 - API недоступен по сети."""

    def __init__(self, status: int, detail: str, retry_after: float | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.retry_after = retry_after

    def __str__(self) -> str:
        if self.status == 0:
            return self.detail
        return f"API SOAX ответил {self.status}: {self.detail}"


class ApiNotJson(ApiError):
    """Удачный код, но ответ не в формате JSON (например, страница обслуживания
    CDN вместо API): сбой, который может пройти сам, а не перемена в ответах SOAX."""


class ApiBudgetError(ApiError):
    """Обращений к API за одну проверку больше, чем разрешено."""

    def __init__(self) -> None:
        super().__init__(-1, "лимит обращений к API за одну проверку исчерпан")


class ApiDeadlineError(ApiBudgetError):
    """Обращение не успело бы до срока проверки (SoaxApi.deadline): продолжение в следующей."""

    def __init__(self) -> None:
        ApiError.__init__(self, -1, "время проверки на исходе; продолжение в следующей")


class SessionGone(Exception):
    """Сессии с таким идентификатором у SOAX больше нет (404): создать её заново."""

    def __init__(self, level: int) -> None:
        super().__init__("сессия пропала у SOAX")
        self.level = level


class NoNodeAnywhere(ApiError):
    """SOAX не нашёл узла ни на одном уровне правил."""

    def __init__(self) -> None:
        super().__init__(503, "SOAX не нашёл узла ни на одном уровне правил")


def is_no_node(error: ApiError) -> bool:
    """Ответ SOAX значит «под эти правила сейчас нет узла» - можно шире."""
    if isinstance(error, ApiBudgetError):
        return False
    if error.status in NO_NODE_STATUSES:
        return True
    if error.status == 400:
        return bool(NO_NODE_400.search(error.detail)) and not ACCOUNT_400.search(error.detail)
    return False


def error_kind(error: ApiError) -> str:
    """Чем вызвана ошибка API: для итога и подсказки владельцу.

    network - API недоступен по сети; key - ключ не принят, у него нет права
    или он не допущен к пакету (404 пакета: пропавшую сессию программа создаёт
    заново сама); no_node - узла нет ни на одном уровне; package - ограничение
    пакета (лимит сессий, пакет приостановлен, трафик кончился); api - прочее.
    """
    if isinstance(error, NoNodeAnywhere):
        return "no_node"
    if error.status == 0:
        return "network"
    if error.status in (401, 403, 404):
        return "key"
    if error.status == 400 and ACCOUNT_400.search(error.detail):
        return "package"
    return "api"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Перенаправления не выполняются: urllib повторил бы запрос с тем же
    заголовком Authorization, в том числе на другой адрес."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def urllib_transport(method: str, url: str, headers: dict, data: bytes | None, timeout: float):
    """Один запрос HTTPS: (код, заголовки строчными буквами, тело)."""
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read()
    except urllib.error.HTTPError as error:
        body = error.read() if error.fp is not None else b""
        return error.code, {k.lower(): v for k, v in (error.headers or {}).items()}, body


def bounded_call(call, seconds: float):
    """call() не дольше seconds секунд по часам: иначе ApiDeadlineError.

    Тайм-аут urllib - на каждую операцию с сокетом, а поиск адреса им не
    ограничен вовсе: медленный DNS, несколько адресов, каждый до тайм-аута, или
    тело, которое приходит по байту, тянут обращение сколько угодно. Поэтому
    обращение идёт в отдельном потоке, а ждут его не дольше срока. Опоздавший
    поток бросается (daemon): запросы шага баланса только читают, его ответ
    никому не нужен, а процесс проверки вскоре кончается. Не SIGALRM: сигнал не
    прерывает getaddrinfo (обработчик выполняется, только когда libc вернёт
    управление) и мог бы сработать посреди записи файлов.
    """
    result: dict = {}

    def run() -> None:
        try:
            result["value"] = call()
        except BaseException as error:  # noqa: BLE001 - передаётся в вызывающий поток
            result["error"] = error

    worker = threading.Thread(target=run, name="soax-api", daemon=True)
    worker.start()
    worker.join(max(0.0, seconds))
    if worker.is_alive():
        raise ApiDeadlineError()
    if "error" in result:
        raise result["error"]
    return result["value"]


def error_detail(body: bytes) -> str:
    """Текст ошибки API: detail, error или список ошибок проверки полей."""
    try:
        document = json.loads(body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, ValueError):
        return "ответ не в формате JSON"
    detail = document.get("detail", document.get("error")) if isinstance(document, dict) else None
    if isinstance(detail, list):
        parts = []
        for item in detail[:3]:
            if isinstance(item, dict):
                where = ".".join(str(part) for part in item.get("loc", []) if part != "body")
                parts.append(f"{where}: {item.get('msg', '')}".strip(": "))
        detail = "; ".join(parts)
    text = " ".join(str(detail or "без описания").split())
    return text[:240]


def retry_after(headers: dict) -> float | None:
    try:
        return max(1.0, float(headers.get("retry-after", "")))
    except (TypeError, ValueError):
        return None


class SoaxApi:
    """Клиент API SOAX: ключ только в заголовке, ограниченное число обращений."""

    def __init__(
        self,
        base: str,
        key: str,
        package_id: str = "",
        transport=None,
        sleep=time.sleep,
        max_calls: int = 10,
        timeout: float = API_TIMEOUT,
    ) -> None:
        self.base = base.rstrip("/")
        self._key = key
        self.package_id = package_id
        self.transport = transport or urllib_transport
        self.sleep = sleep
        self.max_calls = max_calls
        self.timeout = timeout
        self.calls = 0
        # Срок по часам clock, после которого обращение не начинается и до
        # которого начатое ждут (None - без срока), и был ли в этой проверке ответ 429.
        self.deadline: float | None = None
        self.rate_limited = False

    def __repr__(self) -> str:  # ключ не должен попасть в вывод даже случайно
        return f"SoaxApi(base={self.base!r}, calls={self.calls})"

    def fingerprint(self, login: dict | None) -> str:
        """Отпечаток входа в SOAX (см. login_fingerprint); ключ не покидает клиент."""
        return login_fingerprint(self._key, login)

    @property
    def calls_left(self) -> int:
        return max(0, self.max_calls - self.calls)

    def in_time(self, pause: float = 0.0) -> bool:
        """Успеет ли обращение (после паузы pause) до срока проверки."""
        return self.deadline is None or clock() + pause + self.timeout <= self.deadline

    def request(self, method: str, path: str, query: dict | None = None, body: object = None):
        query = {key: value for key, value in (query or {}).items() if value not in (None, "")}
        url = self.base + path + ("?" + urllib.parse.urlencode(query) if query else "")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {self._key}",
            "Accept": "application/json",
            "User-Agent": "kalimera-soax-auto",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        for attempt in (1, 2):
            if self.calls >= self.max_calls:
                raise ApiBudgetError()
            # Со сроком (шаг баланса) обращение ждут не дольше, чем до срока
            # (bounded_call); без срока (работа с сессией) - как прежде.
            left = None if self.deadline is None else self.deadline - clock()
            if left is not None and left < self.timeout:
                raise ApiDeadlineError()
            self.calls += 1
            try:
                if left is None:
                    status, answer_headers, payload = self.transport(method, url, headers, data, self.timeout)
                else:
                    wait = min(self.timeout, left)
                    status, answer_headers, payload = bounded_call(
                        lambda: self.transport(method, url, headers, data, wait), left)
            except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as error:
                # HTTPException - оборванный или искажённый ответ (IncompleteRead,
                # LineTooLong, BadStatusLine): такой же сбой связи, как обрыв соединения.
                reason = getattr(error, "reason", error)
                raise ApiError(0, f"нет связи с API SOAX: {type(reason).__name__}") from None
            if status == 429:
                self.rate_limited = True
            if status == 429 and attempt == 1:
                # Ограничение частоты: подождать, сколько просит SOAX, и повторить один раз.
                pause = min(retry_after(answer_headers) or 1.0, 10.0)
                if not self.in_time(pause):
                    raise ApiDeadlineError()
                self.sleep(pause)
                continue
            if 300 <= status < 400:
                raise ApiError(status, "API SOAX перенаправил запрос; ключ по новому адресу не отправлялся")
            if status >= 400:
                raise ApiError(status, error_detail(payload), retry_after(answer_headers))
            if status == 204 or not payload:
                return None
            try:
                return json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise ApiNotJson(status, "ответ не в формате JSON") from None
        raise ApiError(429, "превышена частота обращений")  # pragma: no cover

    # Пути API.

    def sessions_path(self, *parts: str) -> str:
        tail = "".join("/" + urllib.parse.quote(part, safe="") for part in parts)
        return f"/proxy/packages/{self.package_id}/stateful-sessions{tail}"

    def find_session(self, name: str) -> dict | None:
        answer = self.request("GET", self.sessions_path(), {"search": name, "limit": 100})
        items = answer.get("data", []) if isinstance(answer, dict) else []
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and item.get("name") == name:
                return item
        return None

    def create_session(self, body: dict) -> dict | None:
        answer = self.request("POST", self.sessions_path(), body=body)
        items = answer.get("data", []) if isinstance(answer, dict) else []
        return items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else None

    def update_session(self, session_id: str, body: dict) -> dict:
        answer = self.request("PATCH", self.sessions_path(session_id), body=body)
        return answer if isinstance(answer, dict) else {}

    def rotate_session(self, session_id: str) -> dict:
        answer = self.request("POST", self.sessions_path(session_id, "rotate"))
        return answer if isinstance(answer, dict) else {}

    def key_info(self) -> dict:
        """Права ключа и пакеты, к которым он допущен (работает при любых правах)."""
        answer = self.request("GET", "/api-keys/me")
        return answer if isinstance(answer, dict) else {}

    def packages(self) -> list[dict]:
        answer = self.request("GET", "/proxy/packages", {"limit": 100})
        items = answer.get("data", []) if isinstance(answer, dict) else []
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def package(self, package_id: str) -> dict:
        answer = self.request("GET", f"/proxy/packages/{urllib.parse.quote(package_id, safe='')}")
        return answer if isinstance(answer, dict) else {}

    def locations(self, kind: str, country: str, network: str = "any", region: str = "", city: str = "") -> list[dict]:
        """Регионы, города или операторы пакета: [{code, name, rank, volume_level}]."""
        path = (
            f"/proxy/packages/{self.package_id}/locations/countries/"
            f"{urllib.parse.quote(country, safe='')}/{kind}"
        )
        query = {"network": LOCATION_NETWORK.get(network, ""), "region": region, "city": city}
        try:
            answer = self.request("GET", path, query)
        except ApiError as error:
            # Названия сетей в списках мест SOAX не описаны: если пакет не принял
            # название, список запрашивается без отбора по сети.
            if error.status != 400 or not query["network"] or "etwork" not in error.detail:
                raise
            query["network"] = ""
            answer = self.request("GET", path, query)
        items = answer.get("data", []) if isinstance(answer, dict) else []
        result = [item for item in items if isinstance(item, dict) and item.get("code")]
        return sorted(result, key=lambda item: (int(item.get("rank") or 10**6), str(item.get("name", ""))))

    def traffic_today(self, now: int) -> float:
        body = {
            "from_date": time.strftime("%Y-%m-%dT00:00:00Z", time.gmtime(now)),
            "to_date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "package_ids": [self.package_id],
        }
        answer = self.request("POST", "/proxy/analytics/summary", body=body)
        period = answer.get("selected_period", {}) if isinstance(answer, dict) else {}
        value = period.get("traffic_gb") if isinstance(period, dict) else None
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise ApiError(200, "в ответе нет объёма трафика")
        return float(value)

    # Баланс аккаунта (право account:read) и расход кредитов (proxy:analytics:read).

    def key_tag(self) -> str:
        """Отпечаток ключа: сменился ключ - сведения о его правах читаются заново."""
        return hmac.new(self._key.encode("utf-8"), b"kalimera-soax-balance\0", hashlib.sha256).hexdigest()[:16]

    def account_credits(self) -> list:
        """Блоки кредитов аккаунта: остаток и срок каждого (разбирает normalize_blocks)."""
        answer = self.request("GET", "/account/credits")
        if not isinstance(answer, list):
            raise ApiError(200, "в ответе нет списка блоков кредитов")
        return answer

    def account_info(self) -> dict:
        answer = self.request("GET", "/account")
        return answer if isinstance(answer, dict) else {}

    def account_subscription(self) -> dict:
        answer = self.request("GET", "/account/subscription")
        return answer if isinstance(answer, dict) else {}

    def usage_summary(self, from_ts: int, to_ts: int) -> dict:
        """Расход кредитов и трафик пакета этого каскада за срок (selected_period)."""
        body = {"from_date": api_time(from_ts), "to_date": api_time(to_ts), "package_ids": [self.package_id]}
        answer = self.request("POST", "/proxy/analytics/summary", body=body)
        period = answer.get("selected_period") if isinstance(answer, dict) else None
        return period if isinstance(period, dict) else {}

    def credits_burned(self, from_ts: int, to_ts: int, package_ids: list[str] | None = None) -> float:
        """Сколько кредитов потрачено за срок: сумма по дням и уровням."""
        body: dict = {"from_date": api_time(from_ts), "to_date": api_time(to_ts)}
        if package_ids is not None:
            body["package_ids"] = list(package_ids)
        answer = self.request("POST", "/proxy/analytics/credits-burned", body=body)
        if not isinstance(answer, list):
            raise ApiError(200, "в ответе нет расхода кредитов")
        total = 0.0
        for item in answer:
            data = item.get("data") if isinstance(item, dict) else None
            for entry in data if isinstance(data, list) else []:
                value = entry.get("value") if isinstance(entry, dict) else None
                if is_number(value):
                    total += float(value)
        return total


def api_time(stamp: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(stamp)))


def is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def read_key(path: Path) -> str:
    """Ключ API из файла root. Ошибка не называет ни ключ, ни его часть."""
    try:
        key = path.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise ConfigError(f"ключ API SOAX не читается ({type(error).__name__}): {path}") from None
    if not key or any(char.isspace() or ord(char) < 32 for char in key):
        raise ConfigError(f"в файле ключа API SOAX нет ключа в одну строку: {path}")
    return key


def read_session_password(cfg: Config) -> str:
    """Пароль пакета для входа в сессию из файла root. Ошибка его не называет."""
    if cfg.password_path is None:
        raise ConfigError("в настройках soax-auto нет пути к паролю пакета для входа в сессию")
    try:
        password = cfg.password_path.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise ConfigError(
            f"пароль пакета для входа в сессию не читается ({type(error).__name__}): {cfg.password_path}"
        ) from None
    if (
        not password or len(password.encode("utf-8")) > 255
        or any(char.isspace() or ord(char) < 32 for char in password)
    ):
        raise ConfigError(f"в файле пароля пакета нет пароля в одну строку: {cfg.password_path}")
    return password


def target_login(cfg: Config) -> dict:
    """Вход, с которым sing-box войдёт в сессию: шлюз, stateful-<имя>, пароль пакета.

    Те же значения, что подставит шаблон sing-box при подтверждённой сессии.
    """
    return {
        "server": cfg.session_server,
        "port": cfg.session_port,
        "username": f"stateful-{cfg.session_name}",
        "password": read_session_password(cfg),
    }


def login_fingerprint(key: str, login: dict | None) -> str:
    """Отпечаток входа: HMAC от шлюза, имени и пароля с ключом API.

    По нему состояние узнаёт, к какому входу относится проверка, а пароль в
    состояние не попадает: без ключа (он только у root) отпечаток не
    подобрать.
    """
    if not login or not key:
        return ""
    document = json.dumps(
        [str(login.get("server", "")), int(login.get("port") or 0),
         str(login.get("username", "")), str(login.get("password", ""))],
        ensure_ascii=False,
    )
    return hmac.new(key.encode("utf-8"), b"kalimera-soax-login\0" + document.encode("utf-8"),
                    hashlib.sha256).hexdigest()[:32]


def same_login(first: dict | None, second: dict | None) -> bool:
    if not first or not second:
        return False
    return all(str(first.get(field)) == str(second.get(field)) for field in ("server", "port", "username", "password"))


def slim_session(session: object) -> dict | None:
    """Сессия без секретов: только поля, которые нужны программе и экрану."""
    if not isinstance(session, dict):
        return None
    result = {field: session.get(field) for field in SESSION_FIELDS}
    ruleset = session.get("ruleset")
    result["ruleset"] = (
        {field: ruleset.get(field) for field in RULESET_FIELDS if field in ruleset}
        if isinstance(ruleset, dict) else {}
    )
    for field, value in list(result.items()):
        if value is not None and not isinstance(value, (str, int, float, bool, dict)):
            result[field] = str(value)
    return result


# --- Окружение: сторож RU-прокси, журнал, файлы ---


def run_command(argv: list[str], timeout: int = 10) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        return subprocess.CompletedProcess(argv, 1, "", str(error))


def run_quiet(argv: list[str], timeout: int = 15) -> int:
    """Код возврата команды без её вывода (отправка сообщения в Telegram)."""
    try:
        return subprocess.run(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, check=False
        ).returncode
    except (OSError, subprocess.SubprocessError):
        return 1


def log(message: str) -> None:
    logger = shutil.which("logger")
    if logger:
        run_command([logger, "-t", "kalimera-soax-auto", message])


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)


def unit_active(name: str) -> bool:
    return run_command(["systemctl", "is-active", "--quiet", name]).returncode == 0


def live_proxy_login(cfg: Config) -> dict | None:
    """Вход sing-box в SOAX из его действующих настроек (файл только для root).

    Пароль возвращается только вызывающему: в состояние, журнал и вывод он не
    попадает.
    """
    try:
        document = json.loads(cfg.singbox_config.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    outbounds = document.get("outbounds") if isinstance(document, dict) else None
    for outbound in outbounds if isinstance(outbounds, list) else []:
        if isinstance(outbound, dict) and outbound.get("tag") == "ru-socks":
            try:
                port = int(outbound.get("server_port"))
            except (TypeError, ValueError):
                return None
            return {
                "server": str(outbound.get("server") or ""),
                "port": port,
                "username": str(outbound.get("username") or ""),
                "password": str(outbound.get("password") or ""),
            }
    return None


def uses_session(cfg: Config, login: dict | None) -> bool:
    return bool(login) and login.get("username") == f"stateful-{cfg.session_name}"


def local_problem(cfg: Config) -> str:
    """Местная причина, по которой проверка сторожа ничего не говорит о SOAX."""
    if cfg.secrets_unit and not unit_active(cfg.secrets_unit):
        return "хранилище секретов ENTRY ещё не открыто"
    if not unit_active(cfg.singbox_service):
        return "sing-box не работает"
    if not (cfg.net_dir / cfg.proxy_interface).exists():
        return f"нет интерфейса {cfg.proxy_interface}"
    return ""


def read_watch(cfg: Config, now: int) -> dict:
    """Проверки сторожа RU-прокси: ok, failing или unknown.

    unknown - о SOAX проверки сторожа ничего не говорят: RU-прокси выключен
    вручную, сторож стоит, sing-box не работает или ещё не поднял интерфейс,
    хранилище секретов не открыто или sing-box входит в SOAX не под именем
    сессии. Тогда о проходе через прокси программа не судит.
    """
    if cfg.manual_off_flag.exists():
        return {"state": "unknown", "failures": 0, "mtime": None, "why": "RU-прокси выключен вручную"}
    problem = local_problem(cfg)
    if problem:
        return {"state": "unknown", "failures": 0, "mtime": None, "why": problem, "local": True}
    if not uses_session(cfg, live_proxy_login(cfg)):
        return {
            "state": "unknown", "failures": 0, "mtime": None,
            "why": "sing-box входит в SOAX не под именем сессии (переход - при следующем deploy)",
        }
    path = cfg.watch_dir / "failure.count"
    try:
        text = path.read_text(encoding="utf-8").strip()
        mtime = int(path.stat().st_mtime)
    except OSError:
        return {"state": "unknown", "failures": 0, "mtime": None, "why": "сторож ещё не проверял прокси"}
    failures = int(text) if text.isdigit() else 0
    if now - mtime > cfg.watch_fresh:
        return {"state": "unknown", "failures": failures, "mtime": mtime, "why": "сторож давно не проверял прокси"}
    state = "failing" if failures >= cfg.watch_failures else "ok"
    return {"state": state, "failures": failures, "mtime": mtime, "why": ""}


class ProbeError(Exception):
    def __init__(self, kind: str, why: str) -> None:
        super().__init__(why)
        self.kind = kind
        self.why = why


class ProbeClosed(Exception):
    """Прокси закрыл соединение. Чей это сбой, решает этап проверки (probe_session)."""


def _read_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ProbeClosed()
        data += chunk
    return data


SOCKS_REPLIES = {
    1: "общий отказ", 2: "запрещено правилами", 3: "сеть недоступна", 4: "узел недоступен",
    5: "в соединении отказано", 6: "истекло время", 7: "команда не поддерживается",
    8: "тип адреса не поддерживается",
}


def probe_session(login: dict, host: str = PROBE_HOST, timeout: float = 8.0) -> dict:
    """Своя проверка сессии: SOCKS5 к шлюзу SOAX под stateful-<имя>, затем HTTPS.

    Результат: {"ok": True, "ip", "country"} или {"ok": False, "kind", "why"}.
    kind: gateway - шлюз SOAX недоступен с ENTRY; auth - SOAX не принял имя
    или пароль (пакет, пароль, трафик); node - вход принят, но через узел
    сессии сайт не открылся. Пароль в результат не попадает.

    Без имени и пароля (прокси пускает ENTRY по адресу, так его задают
    --enable-ru-proxy и ru-proxy-set) проверка, как sing-box, предлагает только
    вход без проверки (метод 0x00). Имя без пароля или пароль без имени - auth.
    """
    username = login.get("username", "").encode("utf-8")
    password = login.get("password", "").encode("utf-8")
    no_auth = not username and not password
    if not no_auth and not (0 < len(username) < 256 and 0 < len(password) < 256):
        return {"ok": False, "kind": "auth", "why": "в настройках sing-box нет имени или пароля SOAX"}
    try:
        sock = socket.create_connection((login["server"], int(login["port"])), timeout=timeout)
    except OSError as error:
        return {"ok": False, "kind": "gateway", "why": f"шлюз SOAX недоступен: {type(error).__name__}"}
    # Этап проверки. Сбой относится к узлу сессии (node), только когда вход уже
    # принят. До этого шлюз либо не ответил (gateway: соединение TCP установлено,
    # а дальше тишина - перегруженный шлюз или замирание на пути к нему), либо
    # закрыл соединение в ответ на имя и пароль (auth: так шлюзы отвечают и на
    # неверный пароль вместо байта отказа). Раньше всё это называлось node, то
    # есть «вход принят»: замерший шлюз расширял сессию уровень за уровнем, а
    # неверный пароль прежнего входа считался проверенным.
    stage = "gateway"
    try:
        sock.settimeout(timeout)
        try:
            if no_auth:
                sock.sendall(b"\x05\x01\x00")
                if _read_exact(sock, 2) != b"\x05\x00":
                    raise ProbeError("auth", "прокси не пускает без имени и пароля (адрес ENTRY не разрешён)")
            else:
                sock.sendall(b"\x05\x01\x02")
                if _read_exact(sock, 2) != b"\x05\x02":
                    raise ProbeError("auth", "шлюз SOAX не принял вход по имени и паролю")
                sock.sendall(b"\x01" + bytes([len(username)]) + username + bytes([len(password)]) + password)
                stage = "auth"
                if _read_exact(sock, 2)[1] != 0:
                    raise ProbeError("auth", "SOAX не принял имя сессии или пароль пакета")
            stage = "node"
            target = host.encode("idna")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(target)]) + target + (443).to_bytes(2, "big"))
            head = _read_exact(sock, 4)
            if head[1] != 0:
                raise ProbeError("node", f"узел сессии не соединил: {SOCKS_REPLIES.get(head[1], head[1])}")
            kind = head[3]
            size = 4 if kind == 1 else 16 if kind == 4 else _read_exact(sock, 1)[0] if kind == 3 else -1
            if size < 0:
                raise ProbeError("node", "непонятный ответ шлюза SOAX")
            _read_exact(sock, size + 2)
            context = ssl.create_default_context()
            with context.wrap_socket(sock, server_hostname=host) as tls:
                tls.sendall(
                    f"GET {PROBE_PATH} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: kalimera-soax-auto\r\n"
                    "Accept: application/json\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                answer = b""
                while len(answer) < 65536:
                    chunk = tls.recv(65536 - len(answer))
                    if not chunk:
                        break
                    answer += chunk
        except ProbeError:
            raise
        except ProbeClosed:
            if stage == "node":
                raise ProbeError("node", "прокси закрыл соединение") from None
            if stage == "auth":
                raise ProbeError(
                    "auth", "шлюз SOAX закрыл соединение в ответ на имя сессии и пароль пакета"
                ) from None
            raise ProbeError("gateway", "шлюз SOAX закрыл соединение до входа") from None
        except (OSError, ssl.SSLError, ValueError) as error:
            if stage == "node":
                raise ProbeError(
                    "node", f"через узел сессии проверка не прошла: {type(error).__name__}"
                ) from None
            raise ProbeError("gateway", f"шлюз SOAX не ответил на вход: {type(error).__name__}") from None
    except ProbeError as error:
        return {"ok": False, "kind": error.kind, "why": error.why}
    finally:
        sock.close()
    head, _, body = answer.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.") or b" 200 " not in head.split(b"\r\n", 1)[0] + b" ":
        return {"ok": False, "kind": "node", "why": "проверка адреса ответила не 200"}
    if b"chunked" in head.lower():
        body = dechunk(body)
    try:
        data = json.loads(body.decode("utf-8")).get("data") or {}
    except (UnicodeDecodeError, ValueError, AttributeError):
        return {"ok": False, "kind": "node", "why": "проверка адреса ответила не JSON"}
    return {"ok": True, "ip": str(data.get("ip") or ""), "country": normal(data.get("country_code"))}


def dechunk(body: bytes) -> bytes:
    result = b""
    while body:
        size_line, _, body = body.partition(b"\r\n")
        try:
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            break
        if size == 0:
            break
        result += body[:size]
        body = body[size + 2:]
    return result


# --- Состояние ---


def empty_state() -> dict:
    return {
        "version": 1,
        "checked": None,
        "api_ok": None,
        "api_checked": None,
        "session": None,
        "level": None,
        "levels": 0,
        "chain_id": "",
        "level_since": None,
        # Новый адрес на этом уровне уже просили в нынешней неисправности.
        "rotated_level": None,
        "exhausted": False,
        "exhausted_rotate_at": None,
        # Последняя попытка вернуться к первому уровню: с какого и когда.
        "upgrade": None,
        # С какого уровня продолжить создание сессии, если прошлой проверке не
        # хватило обращений к API.
        "create_next": 0,
        # С какого уровня продолжить перевод сессии на другой уровень, если прошлой
        # проверке не хватило обращений к API: {"start", "index", "at"}.
        "move_next": None,
        # Уровень, который программа сама последний раз успешно записала у SOAX.
        "applied": None,
        # Настройки изменились: следующая проверка переводит сессию на новый
        # первый уровень.
        "pending_fix": False,
        # Последняя проверка пакета и своя проверка сессии через SOAX.
        "package": None,
        "probe": None,
        # Последняя проверка входа в сессию с паролем пакета: отпечаток входа,
        # сессия, результат. Пароля здесь нет.
        "login": None,
        "last_action": None,
        "history": [],
        "last_error": None,
        # Чем вызвана последняя ошибка: network, key, no_node, package, api.
        "error_kind": None,
        # Почему программа не трогает неисправную сессию: package, local,
        # account или gateway (см. repair_blocked).
        "blocked": None,
        "health": None,
        "watch": None,
        "warning": "",
        "note": "",
        "analytics": None,
    }


def read_state(cfg: Config) -> dict:
    state = empty_state()
    try:
        saved = json.loads((cfg.state_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return state
    if isinstance(saved, dict) and saved.get("version") == 1:
        for key in state:
            if key in saved:
                state[key] = saved[key]
    if not isinstance(state.get("history"), list):
        state["history"] = []
    return state


def write_state(cfg: Config, state: dict) -> None:
    atomic_write(cfg.state_dir / "state.json", json.dumps(state, ensure_ascii=False, sort_keys=True) + "\n")


def read_last_good(cfg: Config) -> dict | None:
    try:
        document = json.loads((cfg.data_dir / "last-good.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def save_last_good(cfg: Config, state: dict, chain: list[dict], now: int) -> None:
    """Последний исправный уровень: переживает перезагрузку, секретов в нём нет."""
    level = state.get("level")
    if not isinstance(level, int):
        return
    document = {
        "level": level,
        "rules": chain[level],
        "chain_id": state.get("chain_id", ""),
        "since": state.get("level_since") or now,
    }
    previous = read_last_good(cfg)
    if previous is not None and {key: previous.get(key) for key in document} == document:
        return
    try:
        atomic_write(cfg.data_dir / "last-good.json", json.dumps(document, ensure_ascii=False) + "\n")
    except OSError:
        pass


def read_control(cfg: Config) -> dict:
    """Отпечаток настроек и уровень, записанный программой: переживают перезагрузку."""
    try:
        document = json.loads((cfg.data_dir / "control.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return document if isinstance(document, dict) else {}


def save_control(cfg: Config, state: dict) -> None:
    document = {"chain_id": state.get("chain_id", ""), "applied": state.get("applied")}
    if read_control(cfg) == document:
        return
    try:
        atomic_write(cfg.data_dir / "control.json", json.dumps(document, ensure_ascii=False) + "\n")
    except OSError:
        pass


def applied(state: dict, level: int, now: int) -> None:
    """Запись правил уровня у SOAX прошла: дальше программа верит этому уровню."""
    state["applied"] = {"level": level, "at": now, "chain_id": state.get("chain_id", "")}


def applied_level(state: dict, chain: list[dict]) -> int | None:
    record_ = state.get("applied")
    if not isinstance(record_, dict) or record_.get("chain_id") != state.get("chain_id"):
        return None
    level = record_.get("level")
    return level if isinstance(level, int) and 0 <= level < len(chain) else None


def set_level(cfg: Config, state: dict, level: int, chain: list[dict], now: int) -> None:
    if state.get("level") == level and state.get("level_since"):
        return
    since = now
    # После перезагрузки /run пуст: время на уровне берётся из последнего
    # исправного, если уровень тот же.
    if state.get("level") is None:
        good = read_last_good(cfg)
        if good and good.get("rules") == chain[level] and isinstance(good.get("since"), int):
            since = min(int(good["since"]), now)
    state["level"] = level
    state["level_since"] = since


def record(state: dict, kind: str, reason: str, now: int, level: int | None, ok: bool = True) -> None:
    action = {"kind": kind, "reason": reason, "at": now, "level": level, "ok": ok}
    state["last_action"] = action
    state["history"] = ([action] + list(state.get("history") or []))[:HISTORY]
    words = ACTION_WORDS.get(kind, kind)
    where = f"; уровень {level + 1}" if isinstance(level, int) else ""
    log(f"{words}{where}: {reason}" + ("" if ok else " (SOAX отказал)"))


ACTION_WORDS = {
    "create": "сессия создана",
    "rotate": "запрошен новый адрес",
    "broaden": "правила расширены",
    "enable": "сессия включена",
    "upgrade": "возврат к первому уровню",
    "downgrade": "возврат на прежний уровень",
    "fix": "правила сессии приведены к настройкам",
}


# --- Одна проверка ---


def assess(cfg: Config, session: dict, watch: dict) -> list[str]:
    """Причины считать сессию неисправной; пустой список - исправна."""
    reasons: list[str] = []
    if normal(session.get("status")) not in ("", "enabled"):
        reasons.append("сессия выключена у SOAX")
    if not session.get("exit_ip"):
        reasons.append("у сессии нет адреса выхода")
    country = normal(session.get("country"))
    if country and country != cfg.country:
        reasons.append(f"адрес выхода в стране {country.upper()}, а не {cfg.country.upper()}")
    if watch.get("state") == "failing":
        reasons.append(f"проход через прокси не работает: неудачных проверок сторожа подряд - {watch['failures']}")
    return reasons


def move_to_level(
    cfg: Config, api: SoaxApi, state: dict, session: dict, chain: list[dict], start: int, now: int,
    extra: dict | None = None,
) -> tuple[dict, int]:
    """Перевести сессию на уровень start или, если там узла нет, на следующий.

    Дальше по цепочке программа идёт только после ответа «под эти правила узла
    нет» (502, 503, 400 о месте). Остальные ошибки - нет связи, ключ, частота
    обращений, сбой SOAX - прерывают перебор: уровень тут ни при чём. 404 -
    сессии больше нет, она создаётся заново на нужном уровне.

    Если обращений к API за проверку не хватило, перебор продолжается в следующей
    с того же уровня (move_next), как при создании сессии (create_next). Раньше он
    начинался заново: при длинной цепочке, где SOAX отказывает на каждом уровне,
    до последних уровней перебор не доходил никогда и тратил весь запас
    обращений в каждой проверке.
    """
    begin = start
    saved = state.get("move_next")
    if (
        isinstance(saved, dict) and saved.get("start") == start
        and isinstance(saved.get("index"), int) and start < saved["index"] < len(chain)
        and 0 <= now - int(saved.get("at") or 0) <= MOVE_RESUME_SECONDS
    ):
        begin = saved["index"]
    for index in range(begin, len(chain)):
        body = {"ruleset": level_ruleset(cfg, chain[index], clear=True), **(extra or {})}
        try:
            answer = api.update_session(str(session["id"]), body)
        except ApiBudgetError:
            state["move_next"] = {"start": start, "index": index, "at": now}
            raise
        except ApiError as error:
            state["move_next"] = None
            if error.status == 404:
                raise SessionGone(index) from None
            if not is_no_node(error):
                raise
            continue
        state["move_next"] = None
        applied(state, index, now)
        return answer, index
    state["move_next"] = None
    raise NoNodeAnywhere()


def create_session(
    cfg: Config, api: SoaxApi, chain: list[dict], state: dict, now: int, reason: str = "сессии у SOAX не было"
) -> dict:
    """Создать сессию с первого уровня, на котором у SOAX нашёлся узел."""
    start = int(state.get("create_next") or 0)
    start = start if 0 <= start < len(chain) else 0
    skipped: list[int] = []
    for index in range(start, len(chain)):
        body = {
            "placement_region": cfg.placement,
            "name": cfg.session_name,
            "ruleset": level_ruleset(cfg, chain[index]),
        }
        try:
            session = api.create_session(body)
        except ApiBudgetError:
            state["create_next"] = index
            raise
        except ApiError as error:
            # Узла под эти правила сейчас нет: пробуется следующий уровень.
            # Остальные отказы (лимит сессий, пакет, ключ) уровень не исправит.
            if not is_no_node(error):
                state["create_next"] = 0
                raise
            session = None
        if session is None:
            skipped.append(index)
            continue
        state["create_next"] = 0
        if skipped:
            reason += "; на уровнях " + ", ".join(str(item + 1) for item in skipped) + " нет узлов"
        set_level(cfg, state, index, chain, now)
        state["rotated_level"] = None
        state["pending_fix"] = False
        applied(state, index, now)
        record(state, "create", reason, now, index)
        return session
    state["create_next"] = 0
    raise NoNodeAnywhere()


def check_package(cfg: Config, api: SoaxApi, state: dict, now: int) -> str:
    """Состояние пакета: не приостановлен ли он и есть ли трафик.

    Пока пакет не работает, новый адрес и другие уровни бесполезны. Ответ
    хранится package_check_interval секунд: проверка не тратит обращения к API
    каждые полминуты.
    """
    cached = state.get("package") if isinstance(state.get("package"), dict) else {}
    # Отметка из будущего (часы перевели назад) ответ не продлевает.
    if cached.get("at") is None or not 0 <= now - int(cached["at"]) < cfg.package_check_interval:
        info = api.package(cfg.package_id)
        left = info.get("traffic_left")
        # У пакета без ограничения трафика (так установщик создаёт пакет по Enter)
        # остаток ничего не значит: SOAX может отдавать для него и ноль. «Трафик
        # кончился» - только у пакета с ограничением, иначе сессию такого пакета
        # программа не чинила бы никогда.
        limit = info.get("traffic_limit")
        unlimited = "traffic_limit" in info and not (
            isinstance(limit, (int, float)) and not isinstance(limit, bool) and limit > 0
        )
        if unlimited:
            left = None
        cached = {
            "at": now,
            "status": normal(info.get("status")),
            "traffic_left": left if isinstance(left, (int, float)) and not isinstance(left, bool) else None,
            "reason": " ".join(str(info.get("status_reason") or "").split())[:120],
        }
        state["package"] = cached
    problems: list[str] = []
    if cached.get("status") and cached["status"] != "active":
        problems.append(f"пакет SOAX в состоянии {cached['status']}" + (f" ({cached['reason']})" if cached.get("reason") else ""))
    if cached.get("traffic_left") is not None and cached["traffic_left"] <= 0:
        problems.append("у пакета SOAX кончился трафик")
    return "; ".join(problems)


def default_probe(cfg: Config) -> dict | None:
    """Своя проверка сессии с тем входом, который сейчас у sing-box."""
    login = live_proxy_login(cfg)
    if not uses_session(cfg, login):
        return None
    return probe_session(login, cfg.probe_host, cfg.probe_timeout)


def repair_blocked(cfg: Config, api: SoaxApi, state: dict, session: dict, reasons: list[str], now: int, probe) -> dict | None:
    """Почему не просить новый адрес и не расширять правила; None - можно.

    Сначала пакет: приостановленный пакет или кончившийся трафик уровни не
    исправят. Если о неисправности говорит только сторож, программа сама
    проверяет сессию через SOAX: проверка прошла - сессия в порядке, а
    неисправность на ENTRY (sing-box, маршруты); SOAX не принял вход -
    неисправность учётной записи; шлюз SOAX недоступен - тоже не дело уровня.
    """
    problem = check_package(cfg, api, state, now)
    if problem:
        return {"kind": "package", "why": problem}
    if not all(item.startswith("проход через прокси") for item in reasons):
        return None
    cached = state.get("probe") if isinstance(state.get("probe"), dict) else {}
    last_at = int((state.get("last_action") or {}).get("at") or 0)
    if (
        cached.get("at") is not None and now - int(cached["at"]) < cfg.probe_cache
        and int(cached["at"]) >= last_at and cached.get("exit_ip") == session.get("exit_ip")
    ):
        result = cached
    else:
        result = probe(cfg)
        if result is None:
            return None
        state["probe"] = {
            "at": now, "exit_ip": session.get("exit_ip"),
            **{field: result.get(field) for field in ("ok", "kind", "why", "ip", "country") if field in result},
        }
        # sing-box входит ровно с тем паролем, что лежит для сессии: проверка
        # говорит и о самом входе (session_ready её учитывает).
        live = live_proxy_login(cfg)
        try:
            target = target_login(cfg)
        except ConfigError:
            target = None
        if uses_session(cfg, live) and same_login(live, target):
            remember_login(state, api.fingerprint(target), session, result, now, "check")
    if result.get("ok"):
        country = normal(result.get("country"))
        if country and country != cfg.country:
            return None
        shown = f" (адрес {result['ip']})" if result.get("ip") else ""
        return {
            "kind": "local",
            "why": "проход через sing-box не работает, а своя проверка через сессию SOAX проходит"
                   f"{shown}: неисправность на ENTRY, а не у SOAX",
        }
    if result.get("kind") == "auth":
        return {
            "kind": "account",
            "why": f"{result.get('why') or 'SOAX не принял вход'}: проверьте пароль и трафик пакета в кабинете SOAX",
        }
    if result.get("kind") == "gateway":
        return {"kind": "gateway", "why": str(result.get("why") or "шлюз SOAX недоступен с ENTRY")}
    return None


def fix(cfg: Config, api: SoaxApi, chain: list[dict], state: dict, session: dict, now: int, reason: str) -> dict:
    """Записать у сессии правила нового первого уровня."""
    session, index = move_to_level(cfg, api, state, session, chain, 0, now)
    set_level(cfg, state, index, chain, now)
    state["rotated_level"] = None
    state["pending_fix"] = False
    record(state, "fix", reason, now, index)
    return session


def maintain(
    cfg: Config, api: SoaxApi, chain: list[dict], state: dict, session: dict, watch: dict, now: int, probe=None
) -> dict:
    """Проверить существующую сессию и сделать не больше одного действия."""
    probe = probe or default_probe
    ruleset = session.get("ruleset")
    level = match_level(chain, ruleset)
    policy_ok = policy_matches(cfg, ruleset)
    state["warning"] = ""
    if state.get("pending_fix"):
        if level == 0 and policy_ok:
            state["pending_fix"] = False
        else:
            return fix(cfg, api, chain, state, session, now, "настройки изменились: сессия переходит на новый первый уровень")
    if level is None or not policy_ok:
        trusted = applied_level(state, chain)
        if trusted is not None and not contradicts_every_level(cfg, chain, ruleset):
            # Последняя запись программы прошла, а SOAX возвращает правила в
            # другом виде (название вместо кода, другой регистр): программа
            # верит своей записи и ничего не переписывает.
            level = trusted
            state["warning"] = (
                "SOAX возвращает правила сессии не в том виде, в каком их записала программа; "
                "уровень взят из её последней записи"
            )
        else:
            last = state.get("last_action") or {}
            if last.get("kind") == "fix" and now - int(last.get("at") or 0) < 3600:
                state["warning"] = (
                    "правила сессии у SOAX снова не совпадают с настройками: их меняет кто-то ещё. "
                    "Если пакетом пользуются несколько каскадов, у каждого должно быть своё имя сессии"
                )
                if trusted is None:
                    return session
                level = trusted
            else:
                return fix(cfg, api, chain, state, session, now, "правила сессии не совпадают с настройками")
    set_level(cfg, state, level, chain, now)
    reasons = assess(cfg, session, watch)
    state["health"] = {"ok": not reasons, "reasons": reasons}
    last = state.get("last_action") or {}
    last_at = int(last.get("at") or 0)
    # Часы перевели назад (синхронизация времени после загрузки): действие «из
    # будущего» считается давним. Иначе до тех пор, пока часы его не догонят,
    # программа «ждала бы результата прошлого действия» и ничего не чинила.
    if last_at > now:
        last_at = 0
    if int(state.get("exhausted_rotate_at") or 0) > now:
        state["exhausted_rotate_at"] = None

    if not reasons:
        state["rotated_level"] = None
        state["exhausted"] = False
        state["exhausted_rotate_at"] = None
        state["blocked"] = None
        # Прокси снова исправен, значит, sing-box в сессию входит: неудачная своя
        # проверка входа или шлюза времён неисправности устарела. Без этого
        # soax-auto status показывал «шлюз SOAX недоступен» до следующего deploy.
        # Запись проверки при deploy остаётся: о ней решает выбор входа.
        login = state.get("login") if isinstance(state.get("login"), dict) else None
        if login and login.get("source") == "check" and login.get("ok") is False:
            state["login"] = None
        save_last_good(cfg, state, chain, now)
        return maybe_upgrade(cfg, api, chain, state, session, now)

    reason = "; ".join(reasons)
    if now - last_at < cfg.settle:
        state["note"] = f"ждём результата прошлого действия ({format_age(now - last_at)} назад)"
        return session
    only_watch = all(item.startswith("проход через прокси") for item in reasons)
    if only_watch and last_at and (watch.get("mtime") or 0) <= last_at:
        state["note"] = "сторож ещё не проверил прокси после прошлого действия"
        return session
    blocked = repair_blocked(cfg, api, state, session, reasons, now, probe)
    if blocked:
        state["blocked"] = {**blocked, "at": now}
        state["note"] = f"новый адрес и другие уровни не помогут: {blocked['why']}"
        return session
    state["blocked"] = None
    upgrade = state.get("upgrade") or {}
    if (
        last.get("kind") == "upgrade" and last.get("ok", True) and level == 0
        and now - last_at <= cfg.upgrade_grace and isinstance(upgrade.get("from"), int)
    ):
        back = min(int(upgrade["from"]), len(chain) - 1)
        session, index = move_to_level(cfg, api, state, session, chain, back, now)
        set_level(cfg, state, index, chain, now)
        state["rotated_level"] = None
        record(state, "downgrade", f"на первом уровне: {reason}", now, index)
        return session
    if normal(session.get("status")) not in ("", "enabled"):
        try:
            session = api.update_session(str(session["id"]), {"status": "enabled"})
            record(state, "enable", reason, now, level)
        except ApiBudgetError:
            raise
        except ApiError as error:
            if error.status == 404:
                raise SessionGone(level) from None
            # 502: включить не удалось, узла под эти правила нет.
            if not is_no_node(error):
                raise
            if level + 1 >= len(chain):
                raise NoNodeAnywhere() from None
            session, index = move_to_level(cfg, api, state, session, chain, level + 1, now, {"status": "enabled"})
            set_level(cfg, state, index, chain, now)
            record(state, "broaden", f"{reason}; на уровне {level + 1} узла нет", now, index)
        return session
    if state.get("rotated_level") != level:
        return rotate_as_step(cfg, api, state, session, reason, now, level, level + 1 >= len(chain))
    if level + 1 < len(chain):
        session, index = move_to_level(cfg, api, state, session, chain, level + 1, now)
        set_level(cfg, state, index, chain, now)
        state["rotated_level"] = None
        record(state, "broaden", f"новый адрес не помог: {reason}", now, index)
        return session
    # Самый широкий уровень: шире некуда, новый адрес - не чаще срока.
    state["exhausted"] = True
    since = int(state.get("exhausted_rotate_at") or 0)
    if now - since >= cfg.rotate_cooldown:
        return rotate_as_step(
            cfg, api, state, session, f"все уровни перепробованы: {reason}", now, level, True, mark_level=False
        )
    state["note"] = (
        "все уровни перепробованы; следующий новый адрес через "
        f"{format_age(cfg.rotate_cooldown - (now - since))}"
    )
    return session


def rotate_as_step(
    cfg: Config, api: SoaxApi, state: dict, session: dict, reason: str, now: int, level: int,
    widest: bool, mark_level: bool = True,
) -> dict:
    """Новый адрес как шаг починки: отметки о нём остаются, только если шаг состоялся.

    Отметки (на этом уровне адрес уже меняли; когда меняли на самом широком)
    ставятся до обращения к API, а rotate() при сбое связи, ключа, частоты
    обращений и при сбое SOAX поднимает исключение: шагом это не считается.
    Раньше отметки при этом оставались, и следующая проверка расширяла сессию,
    хотя нового адреса у SOAX так и не попросили, а на самом широком уровне
    неудавшееся обращение отсчитывало срок до следующего.
    """
    before = (state.get("rotated_level"), state.get("exhausted_rotate_at"))
    if mark_level:
        state["rotated_level"] = level
    if widest:
        state["exhausted_rotate_at"] = now
    try:
        return rotate(cfg, api, state, session, reason, now, level)
    except SessionGone:
        raise
    except ApiError:
        state["rotated_level"], state["exhausted_rotate_at"] = before
        raise


def rotate(cfg: Config, api: SoaxApi, state: dict, session: dict, reason: str, now: int, level: int | None) -> dict:  # noqa: ARG001
    """Попросить у SOAX новый адрес на том же уровне.

    Отказ SOAX по существу (например, другого узла нет) - тоже результат:
    следующая проверка пойдёт дальше по цепочке. Нет связи, ключ, частота
    обращений и сбой SOAX шагом не считаются; 404 - сессия создаётся заново.
    """
    try:
        answer = api.rotate_session(str(session["id"]))
    except ApiBudgetError:
        raise
    except ApiError as error:
        if error.status == 404:
            raise SessionGone(level if isinstance(level, int) else 0) from None
        if error.status in (0, 401, 403, 429) or (error.status >= 500 and error.status not in NO_NODE_STATUSES):
            raise
        state["last_error"] = {"at": now, "text": str(error)}
        record(state, "rotate", reason, now, level, ok=False)
        return session
    record(state, "rotate", reason, now, level)
    return answer or session


def maybe_upgrade(cfg: Config, api: SoaxApi, chain: list[dict], state: dict, session: dict, now: int) -> dict:
    """Вернуться к первому уровню после upgrade_after исправной работы на широком."""
    level = state.get("level")
    if not isinstance(level, int) or level == 0 or cfg.upgrade_after <= 0:
        return session
    upgrade = state.get("upgrade") or {}
    if now - int(state.get("level_since") or now) < cfg.upgrade_after:
        return session
    if now - int(upgrade.get("at") or 0) < cfg.upgrade_after:
        return session
    held = format_age(now - int(state.get("level_since") or now))
    reason = f"{held} исправной работы на уровне {level + 1}"
    # Отметка о попытке возврата остаётся, только если SOAX ответил по существу.
    # Сбой связи или SOAX попыткой не считается: иначе один ответ 5xx откладывал
    # бы следующую попытку на весь срок upgrade_after.
    previous_upgrade = state.get("upgrade")
    state["upgrade"] = {"from": level, "at": now}
    try:
        answer = api.update_session(str(session["id"]), {"ruleset": level_ruleset(cfg, chain[0], clear=True)})
    except ApiBudgetError:
        state["upgrade"] = previous_upgrade
        raise
    except ApiError as error:
        if error.status == 404:
            raise SessionGone(level) from None
        if not is_no_node(error):
            state["upgrade"] = previous_upgrade
            raise
        state["last_error"] = {"at": now, "text": str(error)}
        record(state, "upgrade", reason, now, 0, ok=False)
        return session
    applied(state, 0, now)
    problems = [item for item in assess(cfg, answer, {"state": "ok"}) if not item.startswith("проход")]
    if problems:
        # На первом уровне нет подходящего адреса: сразу обратно.
        back, index = move_to_level(cfg, api, state, answer, chain, level, now)
        set_level(cfg, state, index, chain, now)
        record(state, "downgrade", "на первом уровне: " + "; ".join(problems), now, index)
        return back
    state["level"] = 0
    state["level_since"] = now
    state["rotated_level"] = None
    record(state, "upgrade", reason, now, 0)
    return answer


def maybe_analytics(cfg: Config, api: SoaxApi, state: dict, now: int) -> None:
    """Трафик пакета за сегодня (UTC) раз в analytics_interval."""
    if api.calls_left < 1:
        return
    previous = state.get("analytics") or {}
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    if previous.get("day") == day and now - int(previous.get("at") or 0) < cfg.analytics_interval:
        return
    try:
        state["analytics"] = {"at": now, "day": day, "traffic_gb": api.traffic_today(now)}
    except ApiBudgetError:
        return
    except ApiError as error:
        text = "у ключа нет права proxy:analytics:read" if error.status == 403 else str(error)
        state["analytics"] = {"at": now, "day": day, "error": text}


# --- Баланс аккаунта ---
#
# Кредиты SOAX общие для всех пакетов аккаунта, и при нуле SOAX останавливает
# все пакеты (407 PACKAGE_NO_CREDITS). Ключ, ограниченный пакетом, в аналитике
# видит только свой пакет, поэтому расход всего аккаунта программа считает сама:
# по тому, как между чтениями убывают блоки кредитов. Сгоревшие по сроку блоки
# расходом не считаются, пополнение замечается отдельно. Аналитика SOAX - только
# пока наблюдений меньше 12 часов. Состояние - /var/lib/kalimera-soax-auto/
# balance.json, без секретов: переживает перезагрузку, и вместе с ним - то, о
# чём уже сообщено в Telegram.


def empty_balance() -> dict:
    return {
        "version": 1,
        # Отпечаток ключа (SoaxApi.key_tag): по нему видно, что deploy поставил новый ключ.
        "key_tag": "",
        "key": None,
        # Последнее удачное чтение кредитов и когда обновлять дальше.
        "checked": None,
        "next_at": 0,
        "forced_at": 0,
        "error": None,
        "warning": "",
        "blocks": [],
        "usable": 0.0,
        # Счётчик потраченного с начала наблюдений и его значения по времени.
        "burned_total": 0.0,
        "samples": [],
        "rate": None,
        "package_burn": None,
        "bootstrap": None,
        "runway": None,
        "account": None,
        "subscription": None,
        "topped_up_at": None,
        "level": "unknown",
        "alert": empty_alert(),
    }


def empty_alert() -> dict:
    return {"episode_level": None, "since": None, "notified_at": None, "last": None, "pending": None}


def balance_path(cfg: Config) -> Path:
    return cfg.data_dir / "balance.json"


# Вид записей balance.json: поле - допустимые типы (i - целое, t - время в
# секундах от 1970 года, от 0 до 2**33 (год 2242), n - конечное число, s -
# строка, b - да/нет, z - null, d - объект, l - список). Испорченный файл не
# должен ронять ни проверку, ни экраны: запись не того вида считается
# отсутствующей, а испорченные цифры - неизвестными.
TIME_LIMIT = 2 ** 33
SHAPE_KINDS = {
    "i": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "t": lambda value: isinstance(value, int) and not isinstance(value, bool) and 0 <= value < TIME_LIMIT,
    "n": lambda value: is_number(value) and math.isfinite(float(value)),
    "s": lambda value: isinstance(value, str),
    "b": lambda value: isinstance(value, bool),
    "z": lambda value: value is None,
    "d": lambda value: isinstance(value, dict),
    "l": lambda value: isinstance(value, list),
}
BLOCK_SHAPE = {"id": "s", "balance": "n", "initial": "nz", "expiry": "tz", "effective": "tz", "status": "s",
               "usable": "b"}
RATE_SHAPE = {"per_day": "n", "source": "s", "span": "i"}
RUNWAY_SHAPE = {"days_left": "nz", "runs_out_at": "tz", "expiring": "dz"}
EXPIRING_SHAPE = {"amount": "n", "lost": "nz", "at": "t"}
KEY_SHAPE = {"at": "t", "restricted": "bz", "scopes": "lz"}
ERROR_SHAPE = {"kind": "s", "text": "s", "at": "t"}
DETAIL_SHAPES = {
    "account": {"status": "s", "plan": "s"},
    "subscription": {"plan": "s", "status": "s", "period_end": "tz", "end_date": "tz"},
    "package_burn": {"per_day": "n", "traffic_gb": "nz", "days": "i"},
    "bootstrap": {"per_day": "n"},
}
ALERT_SHAPE = {"since": "tz", "notified_at": "tz", "last": "dz", "pending": "dz"}
LAST_SHAPE = {"kind": "s", "level": "s", "at": "t", "title": "s", "sent": "b"}
PENDING_SHAPE = {"kind": "s", "retry_at": "t"}
BALANCE_FIGURES = ("checked", "blocks", "usable", "burned_total", "samples", "rate", "runway", "topped_up_at", "level")


def shaped(value: object, shape: dict, required: tuple = ()) -> bool:
    """Объект этого вида: обязательные поля есть, у каждого поля допустимый тип."""
    if not isinstance(value, dict) or any(field not in value for field in required):
        return False
    return all(field not in value or any(SHAPE_KINDS[kind](value[field]) for kind in kinds)
               for field, kinds in shape.items())


def balance_figures_ok(data: dict) -> bool:
    runway_ = data.get("runway")
    return (
        data.get("checked") is None or SHAPE_KINDS["t"](data.get("checked"))
    ) and (
        isinstance(data.get("blocks"), list)
        and all(shaped(item, BLOCK_SHAPE, ("balance", "usable")) for item in data["blocks"])
    ) and SHAPE_KINDS["n"](data.get("usable")) and SHAPE_KINDS["n"](data.get("burned_total")) and (
        data.get("rate") is None or shaped(data["rate"], RATE_SHAPE, ("per_day",))
    ) and (
        runway_ is None or (shaped(runway_, RUNWAY_SHAPE) and (
            runway_.get("expiring") is None or shaped(runway_["expiring"], EXPIRING_SHAPE, ("amount", "at"))))
    ) and (
        data.get("topped_up_at") is None or SHAPE_KINDS["t"](data.get("topped_up_at"))
    ) and data.get("level") in (*BALANCE_ORDER, "unknown")


def clean_balance(data: dict) -> dict:
    """Привести прочитанный balance.json к ожидаемому виду (см. SHAPE_KINDS)."""
    blank = empty_balance()
    if not balance_figures_ok(data):
        for key in BALANCE_FIGURES:
            data[key] = blank[key]
    data["samples"] = [item for item in data.get("samples") or []
                       if isinstance(item, list) and len(item) == 2 and SHAPE_KINDS["t"](item[0])
                       and SHAPE_KINDS["n"](item[1])] if isinstance(data.get("samples"), list) else []
    for key in ("key_tag", "warning"):
        if not isinstance(data.get(key), str):
            data[key] = blank[key]
    for key in ("next_at", "forced_at"):
        if not SHAPE_KINDS["t"](data.get(key)):
            data[key] = 0
    if not (data.get("key") is None or shaped(data["key"], KEY_SHAPE)) or not all(
            isinstance(scope, str) for scope in (data["key"] or {}).get("scopes") or []):
        data["key"] = None
    if not (data.get("error") is None or shaped(data["error"], ERROR_SHAPE)):
        data["error"] = None
    for name, shape in DETAIL_SHAPES.items():
        record = data.get(name)
        if record is not None and not shaped(record, {"at": "t", "error": "s", "retry_at": "t", **shape}, ("at",)):
            data[name] = None
    alert = data.get("alert")
    if not shaped(alert, ALERT_SHAPE) or alert.get("episode_level") not in (*BALANCE_ORDER, None) or not (
        alert.get("last") is None or shaped(alert["last"], LAST_SHAPE)
    ) or not (alert.get("pending") is None or shaped(alert["pending"], PENDING_SHAPE)):
        data["alert"] = empty_alert()
    for key, value in empty_alert().items():
        data["alert"].setdefault(key, value)
    return data


def load_balance(cfg: Config) -> tuple[dict, bool]:
    """Сведения balance.json и признак, что файл был испорчен и приведён к виду."""
    data = empty_balance()
    try:
        saved = json.loads(balance_path(cfg).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return data, False
    if not isinstance(saved, dict) or saved.get("version") != 1:
        return data, False
    for key in data:
        if key in saved:
            data[key] = saved[key]
    before = json.dumps(data, sort_keys=True, default=repr)
    data = clean_balance(data)
    return data, json.dumps(data, sort_keys=True, default=repr) != before


def read_balance(cfg: Config) -> dict:
    return load_balance(cfg)[0]


def write_balance(cfg: Config, data: dict) -> None:
    atomic_write(balance_path(cfg), json.dumps(data, ensure_ascii=False, sort_keys=True) + "\n")


def scope_names(value: object) -> list[str] | None:
    """Права ключа из ответа /api-keys/me; None - определить нельзя."""
    if isinstance(value, str):
        items: list = re.split(r"[\s,]+", value)
    elif isinstance(value, list):
        items = [item.get("name") if isinstance(item, dict) else item for item in value]
    else:
        return None
    names = [item.strip() for item in items if isinstance(item, str) and item.strip()]
    return names or None


def parse_time(value: object) -> int | None:
    """Дата ISO 8601 (Z или смещение) в секундах; без пояса - UTC; не разобрать - None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    try:
        return int(stamp.timestamp())
    except (OverflowError, OSError, ValueError):
        return None


def credit_number(value: object) -> float | None:
    """Число кредитов: число или строка с конечным числом («120.0»); иначе None."""
    if isinstance(value, str):
        try:
            value = float(value.strip())
        except ValueError:
            return None
    if not is_number(value) or not math.isfinite(float(value)):
        return None
    return float(value)


BLOCK_UNREADABLE = "SOAX вернул блок кредитов без числа"


def normalize_blocks(raw: list, now: int) -> tuple[list[dict], str]:
    """Блоки кредитов в своём виде и ошибка, если какой-то блок не разобран.

    Тратить можно блок с остатком больше нуля, сроком позже нынешнего (или без
    срока) и не в одном из состояний «потрачен», «истёк» и подобных. Блок, срок
    действия которого ещё не начался, тоже считается: так проще, а SOAX его
    состояния не описывает. Блок без числа остатка не пропускается молча:
    без него сумма была бы меньше настоящей, вплоть до ложного «кредиты
    кончились», поэтому такой ответ целиком считается неудачным чтением.
    Начальный остаток (initial_balance) в расчётах не участвует и может
    отсутствовать.
    """
    blocks: list[dict] = []
    for index, item in enumerate(raw):
        balance = credit_number(item.get("balance")) if isinstance(item, dict) else None
        if balance is None:
            return [], BLOCK_UNREADABLE
        expiry = parse_time(item.get("expiry_date"))
        status = normal(item.get("status"))
        block = {
            "id": str(item.get("id") or f"#{index}")[:64],
            "balance": max(0.0, balance),
            "initial": credit_number(item.get("initial_balance")),
            "expiry": expiry,
            "effective": parse_time(item.get("effective_date")),
            "status": status[:32],
        }
        block["usable"] = (
            block["balance"] > 0 and (expiry is None or expiry > now) and status not in BALANCE_SPENT_STATUSES
        )
        blocks.append(block)
    return blocks, ""


def usable_total(blocks: list[dict]) -> float:
    return round(sum(float(block.get("balance") or 0) for block in blocks if block.get("usable")), 6)


def burn_increment(previous: list[dict], blocks: list[dict], now: int) -> float:
    """Сколько кредитов потрачено между двумя чтениями.

    Блок есть в обоих: убыль остатка (если блок не истёк - сгоревшее по сроку не
    расход). Блок пропал: истёк его срок (не позже чем через час) - не расход,
    иначе потрачен весь остаток. Новые блоки и рост остатка - пополнение.
    """
    current = {str(block.get("id")): block for block in blocks}
    burned = 0.0
    for old in previous:
        if not isinstance(old, dict):
            continue
        before = float(old.get("balance") or 0)
        expiry = old.get("expiry")
        new = current.get(str(old.get("id")))
        if new is None:
            if isinstance(expiry, int) and expiry <= now + 3600:
                continue
            burned += before
            continue
        expired = (isinstance(new.get("expiry"), int) and new["expiry"] <= now + 3600) or \
            new.get("status") in BALANCE_SPENT_STATUSES - {"depleted", "exhausted", "used"}
        if not expired:
            burned += max(0.0, before - float(new.get("balance") or 0))
    return round(burned, 6)


def balance_span(cfg: Config, data: dict, now: int) -> tuple[int, float] | None:
    """Самое раннее наблюдение в окне расхода: (секунд назад, счётчик тогда)."""
    start = now - cfg.balance_burn_window
    for sample in data.get("samples") or []:
        if isinstance(sample, list) and len(sample) == 2 and isinstance(sample[0], int) and sample[0] >= start:
            return now - sample[0], float(sample[1])
    return None


def burn_rate(cfg: Config, data: dict, now: int) -> dict | None:
    """Расход в сутки: по изменению баланса, аналитика аккаунта или пакета; None - неизвестен."""
    first = balance_span(cfg, data, now)
    if first is not None and first[0] >= BALANCE_MIN_SPAN:
        span, burned_then = first
        per_day = max(0.0, float(data.get("burned_total") or 0) - burned_then) / span * 86400
        return {"per_day": round(per_day, 4), "source": "balance", "span": span}
    key = data.get("key") if isinstance(data.get("key"), dict) else {}
    boot = data.get("bootstrap") if isinstance(data.get("bootstrap"), dict) else {}
    if key.get("restricted") is False and is_number(boot.get("per_day")):
        return {"per_day": float(boot["per_day"]), "source": "analytics_account", "span": BALANCE_ANALYTICS_DAYS * 86400}
    package = data.get("package_burn") if isinstance(data.get("package_burn"), dict) else {}
    if is_number(package.get("per_day")):
        return {"per_day": float(package["per_day"]), "source": "analytics_package",
                "span": BALANCE_ANALYTICS_DAYS * 86400}
    return None


def runway(blocks: list[dict], per_day: float | None, now: int) -> dict:
    """На сколько хватит кредитов, если тратить их в порядке SOAX.

    SOAX сначала тратит блок, срок которого кончается раньше; блоки без срока -
    последними. Остаток блока, срок которого кончится раньше, чем его потратят,
    сгорает: такие кредиты не продлевают срок, и первый такой блок называется.
    """
    usable = sorted(
        ((float(block["balance"]), block.get("expiry")) for block in blocks if block.get("usable")),
        key=lambda item: (item[1] is None, item[1] or 0),
    )
    note_until = now + BALANCE_EXPIRY_NOTE_DAYS * 86400
    if not per_day or per_day <= 0:
        expiring = next(
            ({"amount": round(amount, 4), "lost": None, "at": expiry}
             for amount, expiry in usable if expiry is not None and expiry <= note_until),
            None,
        )
        return {"days_left": None, "runs_out_at": None, "expiring": expiring}
    rate = per_day / 86400
    moment = float(now)
    expiring: dict | None = None
    for amount, expiry in usable:
        if expiry is not None and expiry <= moment:
            lost = amount
        elif expiry is None or moment + amount / rate <= expiry:
            moment += amount / rate
            continue
        else:
            lost = amount - (expiry - moment) * rate
            moment = float(expiry)
        if expiring is None:
            expiring = {"amount": round(amount, 4), "lost": round(lost, 4), "at": expiry}
    if expiring is not None and expiring["at"] > note_until:
        expiring = None
    return {"days_left": round((moment - now) / 86400, 4), "runs_out_at": int(moment), "expiring": expiring}


def balance_level(cfg: Config, data: dict, previous: str | None) -> str:
    """ok, low (на исходе), critical (почти исчерпан), empty (кончились) или unknown."""
    if data.get("checked") is None:
        return "unknown"
    usable = float(data.get("usable") or 0)
    days = (data.get("runway") or {}).get("days_left")
    if usable <= 0.005:
        return "empty"
    if (days is not None and days < cfg.balance_critical_days) or (
        cfg.balance_critical_credits > 0 and usable < cfg.balance_critical_credits
    ):
        return "critical"
    if (days is not None and days < cfg.balance_low_days) or (
        cfg.balance_low_credits > 0 and usable < cfg.balance_low_credits
    ):
        return "low"
    if previous in ("low", "critical", "empty"):
        days_ok = days is None or days >= cfg.balance_low_days * BALANCE_RECOVER_FACTOR
        credits_ok = cfg.balance_low_credits == 0 or usable >= cfg.balance_low_credits * BALANCE_RECOVER_FACTOR
        if not (days_ok and credits_ok):
            return "low"
    return "ok"


def balance_error(cfg: Config, data: dict, error: ApiError, now: int) -> None:
    """Чтение не удалось: прежние цифры остаются, с пометкой об ошибке."""
    if error.status == 403:
        detail = error.detail if "account" in error.detail.lower() else ""
        text = f"у ключа нет права account:read ({detail})" if detail else "у ключа нет права account:read"
        data["error"] = {"kind": "scope", "text": text[:200], "at": now}
        data["next_at"] = now + BALANCE_SCOPE_RETRY
        return
    if error.status == 401:
        data["error"] = {"kind": "key", "text": str(error)[:200], "at": now}
        data["next_at"] = now + cfg.balance_interval
        return
    kind = "network" if error.status == 0 else "api"
    data["error"] = {"kind": kind, "text": str(error)[:200], "at": now}
    data["next_at"] = now + BALANCE_ERROR_RETRY


def has_scope(data: dict, scope: str) -> bool:
    """Есть ли у ключа право; права неизвестны - считается, что есть (ответ скажет)."""
    scopes = (data.get("key") or {}).get("scopes")
    return not isinstance(scopes, list) or scope in scopes


def past_stamp(value: object, now: int) -> int | None:
    """Отметка времени, если она не впереди часов (см. BALANCE_FUTURE_MARGIN); иначе None."""
    if isinstance(value, int) and not isinstance(value, bool) and value <= now + BALANCE_FUTURE_MARGIN:
        return value
    return None


def is_fresh(record: object, now: int, seconds: int) -> bool:
    stamp = past_stamp(record.get("at"), now) if isinstance(record, dict) else None
    return stamp is not None and now - stamp < seconds


def refresh_balance(cfg: Config, api: SoaxApi, data: dict, now: int, tag: str) -> None:
    """Прочитать у SOAX кредиты и всё, что нужно для расхода; посчитать уровень.

    Обязательны два обращения: права ключа (раз в сутки) и кредиты. Остальные
    (аккаунт, подписка, аналитика) - только если на них хватает обращений: иначе
    они будут при следующем обновлении.
    """
    if data.get("key_tag") != tag:
        data["key_tag"] = tag
        data["key"] = None
    if not is_fresh(data.get("key"), now, BALANCE_DAILY):
        try:
            info = api.key_info()
        except ApiBudgetError:
            raise
        except ApiError as error:
            balance_error(cfg, data, error, now)
            return
        data["key"] = {"at": now, "restricted": info.get("package_ids") is not None,
                       "scopes": scope_names(info.get("scopes"))}
    scopes = data["key"].get("scopes")
    if isinstance(scopes, list) and "account:read" not in scopes:
        data["error"] = {"kind": "scope", "text": "у ключа нет права account:read", "at": now}
        data["next_at"] = now + BALANCE_SCOPE_RETRY
        return
    try:
        raw = api.account_credits()
    except ApiBudgetError:
        raise
    except ApiError as error:
        balance_error(cfg, data, error, now)
        return
    blocks, problem = normalize_blocks(raw, now)
    if problem:
        # Прежние цифры и уровень остаются, сообщения нет; повтор через 10 минут.
        data["error"] = {"kind": "api", "text": problem, "at": now}
        data["next_at"] = now + BALANCE_ERROR_RETRY
        return
    usable = usable_total(blocks)
    if data.get("checked") is not None:
        data["burned_total"] = round(float(data.get("burned_total") or 0)
                                     + burn_increment(data.get("blocks") or [], blocks, now), 6)
        before = float(data.get("usable") or 0)
        if usable - before >= max(1.0, before * 0.05):
            data["topped_up_at"] = now
    samples = [item for item in data.get("samples") or []
               if isinstance(item, list) and len(item) == 2 and isinstance(item[0], int)
               and now - BALANCE_HISTORY <= item[0] < now]
    data["samples"] = (samples + [[now, float(data.get("burned_total") or 0)]])[-500:]
    data.update(blocks=blocks, usable=usable, warning="", error=None)
    retry = refresh_details(cfg, api, data, now)
    data["rate"] = burn_rate(cfg, data, now)
    data["runway"] = runway(blocks, (data["rate"] or {}).get("per_day"), now)
    data["checked"] = now
    data["level"] = balance_level(cfg, data, data.get("level"))
    data["next_at"] = now + {"tick": 0, "soon": BALANCE_ERROR_RETRY}.get(retry, cfg.balance_interval)


def detail_fresh(record: object, now: int, seconds: int) -> bool:
    """Свежи ли сведения; после временного сбоя - до срока повтора (retry_at).

    Срок повтора дальше 10 минут вперёд (часы перевели назад или файл испорчен)
    сведения не держит: они читаются снова.
    """
    if isinstance(record, dict) and isinstance(record.get("retry_at"), int):
        return now < record["retry_at"] <= now + BALANCE_ERROR_RETRY + BALANCE_FUTURE_MARGIN
    return is_fresh(record, now, seconds)


def detail_error_passes(error: ApiError) -> bool:
    """Сбой, который может пройти сам: нет связи (и тайм-аут), 408, 429, 5xx или
    ответ не в формате JSON (страница обслуживания). Ответ JSON без нужных полей -
    перемена в ответах SOAX: сам не пройдёт."""
    return isinstance(error, ApiNotJson) or error.status in (0, 408, 429) or 500 <= error.status < 600


def refresh_details(cfg: Config, api: SoaxApi, data: dict, now: int) -> str:
    """Аккаунт и подписка раз в сутки, аналитика раз в 6 часов; ошибки - у каждого свои.

    Ответ: "" - всё прочитано или ждёт своего срока; "tick" - обращения или время
    этой проверки кончились, продолжение в следующей; "soon" - временный сбой
    (408, 429, 5xx, нет связи, ответ не JSON), повтор через 10 минут. Остальные
    ошибки (400, 401, 403, 404, ответ JSON не того вида) сами не пройдут: долгий
    перерыв, сутки или 6 часов.
    """
    week = BALANCE_ANALYTICS_DAYS * 86400
    steps: list[tuple[str, int, object]] = [
        ("account", BALANCE_DAILY, lambda: account_record(api.account_info(), now)),
        ("subscription", BALANCE_DAILY, lambda: subscription_record(api.account_subscription(), now)),
    ]
    if has_scope(data, "proxy:analytics:read"):
        steps.append(("package_burn", BALANCE_ANALYTICS, lambda: package_burn_record(api.usage_summary(now - week, now), now)))
        first = balance_span(cfg, data, now)
        if (data.get("key") or {}).get("restricted") is False and (first is None or first[0] < BALANCE_MIN_SPAN):
            steps.append(("bootstrap", BALANCE_ANALYTICS, lambda: {
                "at": now, "per_day": round(api.credits_burned(now - week, now) / BALANCE_ANALYTICS_DAYS, 4),
            }))
    retry = ""
    for name, seconds, read in steps:
        if detail_fresh(data.get(name), now, seconds):
            continue
        if api.calls_left < 1 or not api.in_time():
            return "tick"
        try:
            data[name] = read()
        except ApiBudgetError:
            return "tick"
        except ApiError as error:
            if error.status == 404 and name == "subscription":
                data[name] = {"at": now, "error": "подписки нет"}
            elif error.status == 403:
                data[name] = {"at": now, "error": "у ключа нет права " + (
                    "account:read" if name in ("account", "subscription") else "proxy:analytics:read")}
            elif detail_error_passes(error):
                # Временный сбой: прежние удачные сведения остаются (они уже не
                # свежи и читаются снова при следующем обновлении), повтор через 10 минут.
                previous = data.get(name)
                if not isinstance(previous, dict) or previous.get("error"):
                    data[name] = {"at": now, "error": str(error)[:200], "retry_at": now + BALANCE_ERROR_RETRY}
                retry = "soon"
            else:
                # 400, 401, 404, прочие 4xx и ответ JSON не того вида (код 200): сами не
                # пройдут, повтор - в свой срок (сутки или 6 часов), кредиты из-за
                # них не перечитываются каждые 10 минут.
                data[name] = {"at": now, "error": str(error)[:200]}
    return retry


def account_record(info: dict, now: int) -> dict:
    return {"at": now, "status": normal(info.get("status"))[:32], "plan": str(info.get("plan") or "")[:60]}


def subscription_record(info: dict, now: int) -> dict:
    return {
        "at": now, "plan": str(info.get("plan") or "")[:60], "status": normal(info.get("status"))[:32],
        "period_end": parse_time(info.get("current_billing_period_end_date")),
        "end_date": parse_time(info.get("end_date")),
    }


def package_burn_record(period: dict, now: int) -> dict:
    burned, traffic = period.get("credits_burned"), period.get("traffic_gb")
    if not is_number(burned):
        raise ApiError(200, "в ответе нет расхода кредитов пакета")
    return {
        "at": now, "per_day": round(float(burned) / BALANCE_ANALYTICS_DAYS, 4),
        "traffic_gb": float(traffic) if is_number(traffic) else None, "days": BALANCE_ANALYTICS_DAYS,
    }


def balance_due(
    cfg: Config, data: dict, now: int, tag: str, state: dict | None = None, api: SoaxApi | None = None,
    started: float | None = None, force: bool = False,
) -> bool:
    """Пора ли обновлять баланс в этой проверке.

    Никогда - если свободных обращений к API меньше BALANCE_CALLS, в этой
    проверке SOAX уже ответил 429 (ограничение частоты) или проверка идёт
    дольше BALANCE_TICK_BUDGET секунд. Без force - ещё и если эта проверка уже
    чинила сессию. Иначе - по сроку или сразу после смены ключа.
    """
    if api is not None and (api.calls_left < BALANCE_CALLS or api.rate_limited):
        return False
    if started is not None and clock() - started > BALANCE_TICK_BUDGET:
        return False
    if force:
        return True
    last = (state or {}).get("last_action") or {}
    if isinstance(last, dict) and last.get("at") == now:
        return False
    if data.get("key_tag") != tag:
        return True
    next_at = int(data.get("next_at") or 0)
    # Срок дальше самого долгого перерыва (часы перевели назад или файл испорчен)
    # не откладывает обновление навсегда.
    return now >= next_at or next_at > now + max(cfg.balance_interval, BALANCE_SCOPE_RETRY)


def credit_signal(state: dict, now: int) -> bool:
    """Эта проверка увидела ответ SOAX о кредитах: баланс стоит проверить сразу."""
    package = state.get("package") if isinstance(state.get("package"), dict) else {}
    error = state.get("last_error") if isinstance(state.get("last_error"), dict) else {}
    texts = []
    if package.get("at") == now:
        texts.append(str(package.get("reason") or ""))
    if error.get("at") == now:
        texts.append(str(error.get("text") or ""))
    return any(re.search(r"credit", text, re.IGNORECASE) for text in texts)


def maybe_balance(
    cfg: Config, api: SoaxApi, state: dict, now: int, started: float | None = None, force: bool = False,
) -> None:
    """Обновить баланс, если пора, и решить, сообщать ли о нём. Ничего не выбрасывает.

    Всё, включая отправку сообщения, кончается к BALANCE_DEADLINE секунд от
    начала проверки (started): обращение к API, которое не успеет, переносится
    в следующую проверку, прежние цифры при этом остаются.
    """
    if not cfg.balance_enabled:
        return
    deadline = None if started is None else started + BALANCE_DEADLINE
    try:
        data, repaired = load_balance(cfg)
        if repaired:
            # Испорченный файл переписывается сразу, а не при следующем обновлении:
            # иначе испорченное держалось бы в нём, пока баланс не положено обновлять.
            write_balance(cfg, data)
        tag = api.key_tag()
        # Ответ SOAX о кредитах (в том числе отказ 403 с ним) - повод обновить баланс
        # сразу, не чаще раза в 10 минут. Без такого ответа сбой сети или ключа
        # в этой проверке баланс пропускает.
        forced_at = int(data.get("forced_at") or 0)
        signal = (not force and credit_signal(state, now)
                  and (now - forced_at >= BALANCE_ERROR_RETRY or forced_at > now))
        if not force and not signal and state.get("error_kind") in ("network", "key"):
            return
        if signal:
            force = True
            data["forced_at"] = now
        if balance_due(cfg, data, now, tag, state, api, started, force):
            api.deadline = deadline
            try:
                refresh_balance(cfg, api, data, now, tag)
            except ApiBudgetError:
                # Обращения или время кончились посреди обновления: прежние цифры
                # остаются, продолжение в следующей проверке.
                data["next_at"] = now
            finally:
                api.deadline = None
            write_balance(cfg, data)
        send_balance_notice(cfg, data, now, deadline)
    except Exception as error:  # noqa: BLE001 - баланс не должен ломать проверку сессии
        log(f"баланс SOAX: {type(error).__name__}: {str(error)[:200]}")
        try:
            data = read_balance(cfg)
            data["error"] = {"kind": "api", "text": f"сбой программы: {type(error).__name__}", "at": now}
            data["next_at"] = now + BALANCE_ERROR_RETRY
            write_balance(cfg, data)
        except Exception:  # noqa: BLE001
            pass


# Сообщения в Telegram. Метку каскада (awg_telegram_label) ставит в начало сама
# awg-telegram-monitor --notify; адресов, ключа и пароля в тексте нет.

BALANCE_TITLES = {
    "low": "баланс SOAX на исходе",
    "critical": "баланс SOAX почти исчерпан",
    "empty": "кредиты SOAX кончились",
}
BALANCE_REMIND_TITLES = {
    "low": "напоминание - баланс SOAX на исходе",
    "critical": "напоминание - баланс SOAX почти исчерпан",
    "empty": "напоминание - кредиты SOAX всё ещё не пополнены",
}


def balance_decision(cfg: Config, data: dict, now: int) -> tuple[str, str] | None:
    """Какое сообщение положено сейчас: (enter|remind|recover, уровень) или None.

    Неизвестный уровень или неудачное последнее обновление - ничего. Начало
    эпизода и подъём выше уже сообщённого уровня - по одному сообщению; пока
    остаток низкий - напоминание не чаще remind_seconds; возврат к «в порядке» -
    одно сообщение. Спуск, не дошедший до «в порядке», - тишина.
    """
    level = data.get("level")
    if level not in BALANCE_ORDER or data.get("error"):
        return None
    alert = data.get("alert") or {}
    episode = alert.get("episode_level")
    if episode not in BALANCE_ORDER or episode == "ok":
        return ("enter", level) if BALANCE_ORDER[level] > 0 else None
    if level == "ok":
        return "recover", level
    if BALANCE_ORDER[level] > BALANCE_ORDER[episode]:
        return "enter", level
    # Отметка последнего сообщения впереди часов (BALANCE_FUTURE_MARGIN) напоминания не держит.
    if now - (past_stamp(alert.get("notified_at"), now) or 0) >= cfg.balance_remind_seconds:
        return "remind", level
    return None


def notice_title(data: dict, kind: str, level: str, now: int | None = None) -> str:
    if kind == "recover":
        # Отметки впереди часов (BALANCE_FUTURE_MARGIN) - как отсутствующие.
        clock_now = TIME_LIMIT if now is None else now
        alert = data.get("alert") or {}
        topped = past_stamp(data.get("topped_up_at"), clock_now)
        if topped is not None and topped >= (past_stamp(alert.get("since"), clock_now) or 0):
            return "баланс SOAX пополнен"
        return "баланс SOAX больше не на исходе"
    return (BALANCE_REMIND_TITLES if kind == "remind" else BALANCE_TITLES)[level]


def balance_notice(cfg: Config, data: dict, now: int) -> tuple[str, str] | None:
    """Сообщение, которое положено отправить сейчас: (вид, текст) или None."""
    decision = balance_decision(cfg, data, now)
    if decision is None:
        return None
    kind, level = decision
    return kind, balance_message(cfg, data, now, kind, level)


def balance_message(cfg: Config, data: dict, now: int, kind: str, level: str) -> str:
    title = "AWG ENTRY: " + notice_title(data, kind, level, now)
    if kind == "recover":
        body = balance_recovery_body(data)
    else:
        body = balance_message_body(cfg, data, now, level)
    return (title + "\n" + body)[:TELEGRAM_LIMIT]


def credits(value: object) -> str:
    return f"{float(value or 0):.1f}"


def day_stamp(stamp: object) -> str:
    try:
        return time.strftime("%m-%d UTC", time.gmtime(int(stamp or 0)))
    except (TypeError, ValueError, OverflowError, OSError):
        return "дата неизвестна"


def plural(count: int, one: str, few: str, many: str) -> str:
    tail = count % 100
    if 11 <= tail <= 14:
        return many
    return {1: one, 2: few, 3: few, 4: few}.get(count % 10, many)


def days_words(days: float, upper: bool = False) -> str:
    """«примерно на 4 дн.» или, если это верхняя граница, «не больше чем на 4 дн.»."""
    if days < 1:
        return "не больше суток" if upper else "меньше чем на сутки"
    return f"{'не больше чем' if upper else 'примерно'} на {int(days)} дн."


def span_words(seconds: int) -> str:
    return f"{int(seconds) // 3600} ч" if seconds < 2 * 86400 else f"{int(seconds) // 86400} сут."


def rate_source(rate: dict) -> str:
    return {
        "balance": f"по изменению баланса за {span_words(int(rate.get('span') or 0))}",
        "analytics_account": f"аналитика SOAX за {BALANCE_ANALYTICS_DAYS} сут., весь аккаунт",
        "analytics_package": "только пакет этого каскада; аккаунт может тратить больше",
    }.get(str(rate.get("source")), "")


def balance_message_body(cfg: Config, data: dict, now: int, level: str) -> str:  # noqa: ARG001
    lines = [f"Остаток кредитов на аккаунте SOAX (общий для всех пакетов): {credits(data.get('usable'))}."]
    rate = data.get("rate") if isinstance(data.get("rate"), dict) else None
    way = data.get("runway") if isinstance(data.get("runway"), dict) else {}
    days = way.get("days_left")
    if rate is None:
        lines.append("Расход ещё не измерен: нужно 12 ч наблюдений.")
    elif rate.get("source") == "analytics_package":
        tail = f" - хватит {days_words(days, upper=True)}" if days is not None else ""
        lines.append(f"Расход пакета этого каскада {credits(rate['per_day'])} в сутки{tail}; "
                     "другие пакеты аккаунта тратят тот же баланс.")
    else:
        tail = (f" - хватит {days_words(days)}, до {day_stamp(way.get('runs_out_at'))}"
                if days is not None else "")
        lines.append(f"Расход {credits(rate['per_day'])} в сутки ({rate_source(rate)}){tail}.")
    package = data.get("package_burn") if isinstance(data.get("package_burn"), dict) else {}
    if is_number(package.get("per_day")) and (rate or {}).get("source") != "analytics_package":
        lines.append(f"Пакет этого каскада тратит {credits(package['per_day'])} в сутки.")
    expiring = way.get("expiring") if isinstance(way.get("expiring"), dict) else None
    if expiring:
        if is_number(expiring.get("lost")):
            lines.append(f"{credits(expiring['lost'])} кредита сгорят {day_stamp(expiring['at'])} неизрасходованными: "
                         "срок блока кончается раньше.")
        else:
            lines.append(f"{credits(expiring['amount'])} кредита могут сгореть {day_stamp(expiring['at'])}: "
                         "срок блока кончается.")
    if level == "empty":
        lines.append("SOAX остановил пакеты аккаунта; RU-прокси работает напрямую с ENTRY. "
                     "После пополнения пакеты возобновятся сами.")
    else:
        lines.append("Без кредитов SOAX останавливает все пакеты аккаунта; RU-прокси тогда работает напрямую с ENTRY.")
    lines.append("→ пополнить: кабинет SOAX, Settings → Credits (там же Auto Top-Up); подробно: soax-auto balance")
    return "\n".join(lines)


def balance_recovery_body(data: dict) -> str:
    days = (data.get("runway") or {}).get("days_left")
    tail = f"; при нынешнем расходе хватит {days_words(days)}" if days is not None else ""
    return f"Остаток кредитов: {credits(data.get('usable'))}{tail}."


def send_balance_notice(cfg: Config, data: dict, now: int, deadline: float | None = None) -> None:
    """Отправить положенное сообщение и записать, о чём сообщено.

    Перед отправкой записывается отложенная попытка: если проверку оборвут
    посреди отправки, повтор будет не раньше чем через 10 минут. Не отправилось
    (в том числе код 3 - Telegram не настроен или хранилище закрыто) - повтор
    через 10 минут, текст тогда собирается заново по свежим цифрам. Без команды
    отправки (Telegram выключен или сообщения с этого каскада выключены) эпизод
    всё равно ведётся: экран его показывает. До срока проверки (deadline) меньше
    NOTIFY_MIN_TIME секунд - сообщение ждёт следующей проверки.
    """
    alert = data["alert"]
    pending = alert.get("pending") if isinstance(alert.get("pending"), dict) else None
    # Срок повтора дальше 10 минут вперёд (часы перевели назад или файл испорчен)
    # не держит сообщение: попытка - сейчас.
    if pending and now < int(pending.get("retry_at") or 0) <= now + BALANCE_NOTICE_RETRY:
        return
    notice = balance_notice(cfg, data, now)
    if notice is None:
        if pending:
            alert["pending"] = None
            write_balance(cfg, data)
        return
    kind, text = notice
    level = str(data.get("level"))
    title = notice_title(data, kind, level, now)
    if cfg.balance_notify_command:
        timeout = NOTIFY_TIMEOUT
        if deadline is not None:
            left = deadline - clock()
            if left < NOTIFY_MIN_TIME:
                return
            timeout = int(min(timeout, left))
        alert["pending"] = {"kind": kind, "retry_at": now + BALANCE_NOTICE_RETRY}
        write_balance(cfg, data)
        if run_quiet(cfg.balance_notify_command + [text], timeout=timeout) != 0:
            log(f"баланс SOAX: сообщение «{title}» не отправлено; повтор через 10 мин")
            return
        alert["last"] = {"kind": kind, "level": level, "at": now, "title": title, "sent": True}
    else:
        alert["last"] = {"kind": kind, "level": level, "at": now, "title": title, "sent": False}
    alert["pending"] = None
    if kind == "enter":
        if alert.get("episode_level") not in BALANCE_ORDER or alert.get("episode_level") == "ok":
            alert["since"] = now
        alert["episode_level"] = level
        alert["notified_at"] = now
    elif kind == "remind":
        alert["notified_at"] = now
    else:
        alert.update(episode_level=None, since=None, notified_at=now)
    log(f"баланс SOAX: {title}" + ("" if cfg.balance_notify_command else " (в Telegram с этого каскада не сообщается)"))
    write_balance(cfg, data)


# Экран баланса: soax-auto balance, раздел «БАЛАНС SOAX» в soax-auto status и
# строка для kalimera и cascade-check (balance --report).

BALANCE_CHECKS = {
    "low": "баланс SOAX: на исходе",
    "critical": "баланс SOAX: почти исчерпан",
    "empty": "баланс SOAX: кредиты кончились",
}
BALANCE_WORDS = {"ok": "в порядке", "low": "на исходе", "critical": "почти исчерпан", "empty": "кредиты кончились"}
BALANCE_TOPUP_HINT = "пополнить: кабинет SOAX, Settings → Credits"
BALANCE_SCOPE_HINT = (
    "ключ без права account:read: новый ключ с этим правом - kalimera-deploy --resume --enable-soax-auto "
    "(см. docs/soax-package.md: ключ можно выпустить установщиком)"
)


def balance_stale(cfg: Config, data: dict, now: int) -> bool:
    """Сведения старше трёх сроков обновления или проверены впереди часов (BALANCE_FUTURE_MARGIN)."""
    checked = past_stamp(data.get("checked"), now)
    return checked is None or now - checked > 3 * cfg.balance_interval


def balance_value(data: dict) -> str:
    """«12.4 кредита, хватит примерно на 4 дн.»"""
    text = f"{credits(data.get('usable'))} кредита"
    days = (data.get("runway") or {}).get("days_left")
    if days is not None:
        upper = (data.get("rate") or {}).get("source") == "analytics_package"
        text += f", хватит {days_words(days, upper)}"
    return text


def balance_summary(cfg: Config, data: dict, now: int) -> tuple[str, str, str, str]:
    """Итог одной строкой: состояние, проверка, значение, подсказка. FAIL не бывает.

    Сведения старше трёх сроков обновления (balance_stale) или ключ без права
    account:read - «устарели» или «неизвестен» с последним известным остатком,
    а не прежнее «на исходе» как нынешнее.
    """
    if not cfg.balance_enabled:
        return "INFO", "баланс SOAX: не отслеживается", "", "entry_soax_auto_balance_enabled"
    level = data.get("level")
    error = data.get("error") if isinstance(data.get("error"), dict) else {}
    checked = data.get("checked")
    if level not in BALANCE_ORDER or not isinstance(checked, int):
        hint = BALANCE_SCOPE_HINT if error.get("kind") == "scope" else "soax-auto balance --refresh"
        return "INFO", "баланс SOAX: неизвестен", str(error.get("text") or "сведений ещё нет"), hint
    # Старые цифры не выдаются за нынешние: ключ без права account:read их уже не
    # обновит, устаревшие могли измениться. Прежний низкий остаток остаётся
    # замечанием, с пометкой, что это последнее известное.
    tone = "WARN" if level in BALANCE_CHECKS else "INFO"
    last = f"последнее известное ({format_age(now - checked)} назад): {BALANCE_WORDS[level]}, {balance_value(data)}"
    if error.get("kind") == "scope":
        return tone, "баланс SOAX: неизвестен, у ключа нет права account:read", last, BALANCE_SCOPE_HINT
    if balance_stale(cfg, data, now):
        return tone, "баланс SOAX: сведения устарели", last, "soax-auto balance --refresh"
    if level in BALANCE_CHECKS:
        return "WARN", BALANCE_CHECKS[level], balance_value(data), BALANCE_TOPUP_HINT
    days = (data.get("runway") or {}).get("days_left")
    if days is None:
        return "OK", f"баланс SOAX: {credits(data.get('usable'))} кредита", "", ""
    upper = (data.get("rate") or {}).get("source") == "analytics_package"
    return "OK", f"баланс SOAX: хватит {days_words(days, upper)}", f"{credits(data.get('usable'))} кредита", ""


def balance_rows(cfg: Config, data: dict, now: int) -> list[tuple[str, str, str]]:
    if not cfg.balance_enabled:
        return [("Баланс аккаунта", "не отслеживается (entry_soax_auto_balance_enabled: false)", "")]
    rows: list[tuple[str, str, str]] = []
    level = str(data.get("level"))
    tone = "WARN" if level in BALANCE_CHECKS else "OK" if level == "ok" else "INFO"
    error = data.get("error") if isinstance(data.get("error"), dict) else {}
    if data.get("checked") is None:
        if error.get("kind") == "scope":
            text = "неизвестен: у ключа нет права account:read"
        else:
            text = f"неизвестен: {error.get('text') or 'сведений ещё нет'}"
        rows.append(("Баланс аккаунта", text, "INFO"))
    else:
        count = len([block for block in data.get("blocks") or [] if block.get("usable")])
        rows.append((
            "Баланс аккаунта",
            f"{credits(data.get('usable'))} кредита · {count} {plural(count, 'блок', 'блока', 'блоков')} · "
            "общий для всех пакетов",
            tone,
        ))
        rate = data.get("rate") if isinstance(data.get("rate"), dict) else None
        rows.append((
            "Расход",
            f"{credits(rate['per_day'])} в сутки ({rate_source(rate)})" if rate
            else "ещё не измерен: нужно 12 ч наблюдений",
            "",
        ))
        way = data.get("runway") if isinstance(data.get("runway"), dict) else {}
        if way.get("days_left") is not None:
            upper = (rate or {}).get("source") == "analytics_package"
            rows.append(("Хватит", f"{days_words(way['days_left'], upper)}, до {day_stamp(way.get('runs_out_at'))}",
                         "WARN" if level in BALANCE_CHECKS else ""))
        elif rate is not None:
            rows.append(("Хватит", "расхода за последнее время нет", ""))
        expiring = way.get("expiring") if isinstance(way.get("expiring"), dict) else None
        if expiring:
            lost = (f" (неизрасходованными ~{credits(expiring['lost'])})" if is_number(expiring.get("lost"))
                    else " (может сгореть)")
            rows.append(("Сгорит", f"{credits(expiring['amount'])} кредита {day_stamp(expiring['at'])}{lost}", ""))
        if data.get("warning"):
            rows.append(("Внимание", str(data["warning"]), ""))
    package = data.get("package_burn") if isinstance(data.get("package_burn"), dict) else None
    if package is not None or cfg.package_name:
        name = f"«{cfg.package_name}» · " if cfg.package_name else ""
        if package is None:
            text = name + "расход ещё не читался"
        elif package.get("error"):
            text = name + str(package["error"])
        else:
            traffic = (f", трафик {float(package['traffic_gb']):.3f} ГБ за {BALANCE_ANALYTICS_DAYS} сут."
                       if is_number(package.get("traffic_gb")) else "")
            text = f"{name}{credits(package.get('per_day'))} в сутки{traffic}"
        rows.append(("Пакет каскада", text, ""))
    subscription = data.get("subscription") if isinstance(data.get("subscription"), dict) else None
    if subscription is not None:
        if subscription.get("error"):
            text = str(subscription["error"])
        else:
            parts = [part for part in (subscription.get("plan"), subscription.get("status")) if part]
            end = subscription.get("period_end") or subscription.get("end_date")
            if isinstance(end, int):
                parts.append(f"период до {day_stamp(end).removesuffix(' UTC')}")
            text = ", ".join(parts) or "сведений нет"
        rows.append(("Подписка", text, ""))
    account = data.get("account") if isinstance(data.get("account"), dict) else {}
    if account.get("status") and account["status"] != "active":
        rows.append(("Аккаунт", str(account["status"]), "WARN"))
    rows.append((
        "Пороги",
        f"на исходе: < {cfg.balance_low_days:g} дн. или < {credits(cfg.balance_low_credits)}; "
        f"почти исчерпан: < {cfg.balance_critical_days:g} дн. или < {credits(cfg.balance_critical_credits)}",
        "",
    ))
    rows.extend(telegram_rows(cfg, data, now))
    rows.append(updated_row(cfg, data, now))
    return rows


def telegram_rows(cfg: Config, data: dict, now: int) -> list[tuple[str, str, str]]:
    if cfg.balance_telegram == "off":
        return [("Telegram", "с этого каскада не сообщает (entry_soax_auto_balance_notify)", "")]
    if cfg.balance_telegram != "on":
        return [("Telegram", "не настроен: kalimera-deploy --resume --enable-telegram", "")]
    alert = data.get("alert") or {}
    text = "сообщает"
    last = alert.get("last") if isinstance(alert.get("last"), dict) else None
    if last and last.get("at"):
        text += f"; последнее: «{last.get('title', '')}» {format_time(int(last['at']))}"
    pending = alert.get("pending") if isinstance(alert.get("pending"), dict) else None
    if pending and pending.get("retry_at"):
        text += f"; не отправлено, повтор после {format_time(int(pending['retry_at']))}"
    rows = [("Telegram", text, "WARN" if pending else "")]
    if not cfg.balance_label:
        rows.append(("Метка каскада", "Метка каскада в Telegram не задана (awg_telegram_label): "
                     "сообщения двух каскадов не различить", "INFO"))
    return rows


def updated_row(cfg: Config, data: dict, now: int) -> tuple[str, str, str]:
    error = data.get("error") if isinstance(data.get("error"), dict) else {}
    checked = data.get("checked")
    failed = (f"; попытка {format_age(now - int(error.get('at') or now))} назад не удалась: {error.get('text', '')}"
              if error and isinstance(checked, int) else "")
    if isinstance(checked, int) and balance_stale(cfg, data, now):
        return ("Обновлено", f"{format_age(now - checked)} назад: сведения устарели: soax-auto balance --refresh"
                + failed, "WARN")
    upcoming = max(0, int(data.get("next_at") or 0) - now)
    following = f"следующее через {format_age(upcoming)}" if upcoming else "следующее - при ближайшей проверке"
    if not isinstance(checked, int):
        return ("Обновлено", f"ещё не обновлялось; {following}", "")
    return ("Обновлено", f"{format_age(now - checked)} назад; {following}{failed}", "")


def balance_json(cfg: Config) -> dict:
    data = read_balance(cfg)
    data.pop("samples", None)
    return {"enabled": cfg.balance_enabled, "level": data.get("level"), "data": data}


def run_cycle(
    cfg: Config, api: SoaxApi, now: int | None = None, watch: dict | None = None, action: str = "", probe=None
) -> dict:
    """Одна проверка: найти или создать сессию, оценить, сделать одно действие.

    action == "rotate": по команде владельца попросить новый адрес на том же уровне.
    """
    now = int(time.time()) if now is None else now
    started = clock()
    state = read_state(cfg)
    chain = build_chain(cfg)
    identity = chain_id(cfg, chain)
    control = read_control(cfg)
    if state.get("applied") is None and isinstance(control.get("applied"), dict):
        # После перезагрузки /run пуст: запись программы берётся из /var/lib.
        state["applied"] = control["applied"]
    previous = state.get("chain_id") or str(control.get("chain_id") or "")
    if state.get("chain_id") != identity:
        # Номера уровней прежней цепочки ничего не значат. Если настройки
        # действительно изменились (а не просто /run пуст после перезагрузки),
        # следующая проверка переводит сессию на новый первый уровень.
        state.update({
            "chain_id": identity, "level": None, "level_since": None, "rotated_level": None,
            "exhausted": False, "exhausted_rotate_at": None, "upgrade": None, "create_next": 0,
            "move_next": None,
            "pending_fix": bool(state.get("pending_fix")) or (bool(previous) and previous != identity),
        })
    state["levels"] = len(chain)
    watch = read_watch(cfg, now) if watch is None else watch
    state["watch"] = watch
    state["checked"] = now
    state["note"] = ""
    created = False
    try:
        try:
            session = api.find_session(cfg.session_name)
            if session is None:
                session = create_session(cfg, api, chain, state, now)
                created = True
            elif action == "rotate":
                level = match_level(chain, session.get("ruleset"))
                level = applied_level(state, chain) if level is None else level
                if level is not None:
                    set_level(cfg, state, level, chain, now)
                session = rotate(cfg, api, state, session, "по команде владельца", now, level)
            else:
                session = maintain(cfg, api, chain, state, session, watch, now, probe)
        except SessionGone as gone:
            state["create_next"] = gone.level
            session = create_session(cfg, api, chain, state, now, "сессия пропала у SOAX")
            created = True
        if created:
            # Сторожа о новой сессии не спрашивают: его проверки были о прежней.
            reasons = assess(cfg, session, {"state": "ok"})
            state["health"] = {"ok": not reasons, "reasons": reasons}
        state["session"] = slim_session(session)
        state["api_ok"] = True
        state["error_kind"] = None
        maybe_analytics(cfg, api, state, now)
    except ApiBudgetError:
        state["api_ok"] = True
        state["note"] = "за эту проверку исчерпан лимит обращений к API; продолжение в следующей"
    except ApiError as error:
        kind = error_kind(error)
        state["api_ok"] = kind in ("no_node", "package")
        state["error_kind"] = kind
        state["last_error"] = {"at": now, "text": str(error)}
        log(f"ошибка: {error}")
    state["api_checked"] = now
    write_state(cfg, state)
    save_control(cfg, state)
    # Баланс - после сессии и вне её обработки ошибок: сбой баланса или отправки
    # сообщения на сессию и её итог не влияет.
    if cfg.balance_enabled:
        maybe_balance(cfg, api, state, now, started)
    return state


def remember_login(state: dict, fingerprint: str, session: dict | None, result: dict, now: int, source: str) -> None:
    """Запомнить проверку входа в сессию: к какому входу и сессии она относится."""
    state["login"] = {
        "at": now,
        "fingerprint": fingerprint,
        "session_id": (session or {}).get("id"),
        "source": source,
        **{field: result.get(field) for field in ("ok", "kind", "why", "ip", "country") if field in result},
    }


def session_confirmed(cfg: Config, state: dict, now: int, login: dict | None = None) -> tuple[bool, str]:
    """Подтвердил ли API SOAX сессию (сам вход здесь не проверяется).

    Да - если сессия есть, включена, у неё адрес выхода в нужной стране и это
    подтвердил API при последней проверке. Если API сейчас не ответил, а
    sing-box уже входит в эту сессию и при последнем ответе она была исправна,
    сессия считается подтверждённой: иначе deploy сам оборвал бы рабочее
    подключение.
    """
    if is_stale(cfg, state, now):
        return False, "проверка сессии не выполнялась"
    session = state.get("session")
    if not isinstance(session, dict) or not session.get("id"):
        text = (state.get("last_error") or {}).get("text", "") if state.get("error_kind") else ""
        return False, "сессии у SOAX нет" + (f": {text}" if text else "")
    if normal(session.get("status")) not in ("", "enabled"):
        return False, "сессия выключена у SOAX"
    if not session.get("exit_ip"):
        return False, "у сессии нет адреса выхода"
    country = normal(session.get("country"))
    if country and country != cfg.country:
        return False, f"адрес выхода в стране {country.upper()}, а не {cfg.country.upper()}"
    if state.get("api_ok") and not state.get("error_kind"):
        return True, "сессия подтверждена API SOAX"
    if uses_session(cfg, login):
        return True, "API SOAX сейчас не ответил, но sing-box уже входит в эту сессию, и она была исправна"
    return False, "API SOAX не подтвердил сессию: " + str((state.get("last_error") or {}).get("text", ""))


def session_ready(
    cfg: Config, state: dict, now: int, login: dict | None = None, fingerprints: tuple[str, str] = ("", "")
) -> tuple[bool, str]:
    """Можно ли sing-box входить в SOAX под именем сессии.

    Нужны оба условия: сессию подтвердил API (session_confirmed) и вход с тем
    паролем, адресом шлюза и именем, которые получит sing-box, проверен через
    шлюз SOAX. fingerprints - отпечатки этого входа и нынешнего входа sing-box
    (login_fingerprint). Последняя проверка этого входа в эту сессию:

    - SOAX не принял вход или шлюз недоступен - нет, всегда;
    - прошла, недавно и адрес в нужной стране - да;
    - вход принят, но узел не открыл сайт (или проверка давняя) - да, только
      если sing-box уже входит в сессию с этим же паролем: вход работает, узел
      чинит soax-auto, а deploy не уводит sing-box с рабочего входа. Для
      первого перехода нужна прошедшая проверка.
    """
    confirmed, why = session_confirmed(cfg, state, now, login)
    if not confirmed:
        return False, why
    target_fp, live_fp = fingerprints
    if not target_fp:
        return False, "нет пароля пакета для входа в сессию: kalimera-deploy --resume --enable-soax-auto"
    record = state.get("login")
    session_id = (state.get("session") or {}).get("id")
    if (
        not isinstance(record, dict) or record.get("fingerprint") != target_fp
        or record.get("session_id") != session_id
    ):
        return False, "вход в сессию с паролем пакета ещё не проверен"
    detail = str(record.get("why") or "")
    if not record.get("ok") and record.get("kind") in ("auth", "gateway"):
        return False, "проверка входа в сессию не прошла: " + (detail or "SOAX не принял вход")
    on_session = uses_session(cfg, login) and bool(live_fp) and live_fp == target_fp
    country = normal(record.get("country"))
    fresh = now - int(record.get("at") or 0) <= LOGIN_FRESH_SECONDS
    if record.get("ok") and fresh and (not country or country == cfg.country):
        shown = f", адрес {record['ip']}" if record.get("ip") else ""
        return True, f"{why}; вход в сессию проверен{shown}"
    if on_session:
        return True, f"{why}; sing-box уже входит в сессию с этим паролем, и SOAX вход принимает"
    if not record.get("ok"):
        return False, "проверка входа в сессию не прошла: " + (detail or "узел сессии не ответил")
    if not fresh:
        return False, "проверка входа в сессию устарела"
    return False, f"через сессию адрес в стране {country.upper()}, а не {cfg.country.upper()}"


def login_fingerprints(cfg: Config, live: dict | None) -> tuple[str, str]:
    """Отпечатки входа для сессии и нынешнего входа sing-box; ("", "") - не прочитать."""
    try:
        target = target_login(cfg)
        key = read_key(cfg.key_path)
    except ConfigError:
        return "", ""
    return login_fingerprint(key, target), login_fingerprint(key, live)


def command_ready_work(cfg: Config, api: SoaxApi, now: int | None = None, probe=None) -> dict:
    """Решение deploy: входить ли sing-box в SOAX под именем сессии.

    Если sing-box уже входит в эту сессию ровно с тем входом, который получил
    бы сейчас (шлюз, имя, пароль пакета), вход проверяется заново, и сессия
    остаётся, пока SOAX этот вход не отклонит (kind auth). Недоступный API,
    пустое состояние после перезагрузки, сессия без адреса, сбой узла или
    шлюза рабочий вход не меняют: soax-auto чинит сессию сам, а прежний вход
    RU-прокси никто не проверял.

    Для первого перехода нужно больше: API подтвердил сессию, и вход
    проверен заново (SOCKS5 к шлюзу SOAX и запрос к checker.soax.com).
    Результат проверки запоминается в состоянии (без пароля).
    """
    now = int(time.time()) if now is None else now
    probe = probe or (lambda login: probe_session(login, cfg.probe_host, cfg.probe_timeout))
    state = read_state(cfg)
    live = live_proxy_login(cfg)
    confirmed, why = session_confirmed(cfg, state, now, live)
    answer = {"ready": False, "ready_reason": why, "uses_session": uses_session(cfg, live)}
    try:
        target = target_login(cfg)
        target_error = None
    except ConfigError as error:
        target, target_error = None, error
    if target is not None and uses_session(cfg, live) and same_login(live, target):
        result = probe(target)
        remember_login(state, api.fingerprint(target), state.get("session"), result, now, "deploy")
        write_state(cfg, state)
        detail = str(result.get("why") or "")
        if not result.get("ok") and result.get("kind") == "auth":
            answer["ready_reason"] = "проверка входа в сессию не прошла: " + (detail or "SOAX не принял вход")
            return answer
        if result.get("ok") or result.get("kind") == "node":
            kept = "sing-box уже входит в сессию с этим паролем, и SOAX вход принимает"
        else:
            kept = f"sing-box уже входит в сессию с этим паролем, а проверка не дошла до SOAX ({detail})"
        if not confirmed:
            log(f"deploy: {why}; {kept}: вход sing-box не меняется")
        answer.update(ready=True, ready_reason=f"{why}; {kept}; вход не меняется")
        return answer
    if not confirmed:
        return answer
    if target is None:
        answer["ready_reason"] = f"{target_error}: kalimera-deploy --resume --enable-soax-auto"
        return answer
    result = probe(target)
    remember_login(state, api.fingerprint(target), state.get("session"), result, now, "deploy")
    write_state(cfg, state)
    ready, why = session_ready(cfg, state, now, live, (api.fingerprint(target), api.fingerprint(live)))
    answer.update(ready=ready, ready_reason=why)
    return answer


# --- Выбор входа sing-box для deploy (choose-login) ---


def deploy_lock_wait(cfg: Config) -> int:
    """Сколько секунд deploy ждёт замок: идущая проверка держит его не дольше.

    Проверку таймера systemd обрывает через TICK_TIMEOUT; проверка по команде
    владельца ограничена числом обращений к API и своими проверками входа.
    """
    longest = max(TICK_TIMEOUT, cfg.max_calls * API_TIMEOUT + 4 * cfg.probe_timeout)
    return int(longest) + 30


def login_from(document: object) -> dict | None:
    """Вход SOCKS5 из данных deploy: шлюз, порт, имя и пароль; None - задан неверно."""
    if not isinstance(document, dict):
        return None
    server = str(document.get("server") or "").strip()
    try:
        port = int(document.get("port", document.get("server_port")))
    except (TypeError, ValueError):
        return None
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", server) or not 1 <= port <= 65535:
        return None
    return {
        "server": server, "port": port,
        "username": str(document.get("username") or ""), "password": str(document.get("password") or ""),
    }


def on_some_session(login: dict | None) -> bool:
    """sing-box входит в какую-либо постоянную сессию SOAX (stateful-<имя>)."""
    return bool(login) and str(login.get("username") or "").startswith("stateful-")


def login_rank(result: object) -> int:
    """2 - проверка прошла; 1 - SOAX принял вход, но узел не открыл сайт; 0 - нет."""
    if not isinstance(result, dict):
        return 0
    if result.get("ok"):
        return 2
    return 1 if result.get("kind") == "node" else 0


def check_text(result: dict) -> str:
    if result.get("ok"):
        return "проверка прошла" + (f", адрес {result['ip']}" if result.get("ip") else "")
    return str(result.get("why") or "проверка не прошла")


def legacy_as_rendered(legacy: dict | None) -> dict | str:
    """Прежний вход RU-прокси так, как его подставит шаблон sing-box; строка - почему проверять нечего.

    Шаблон пишет имя и пароль, только если имя не пустое: без имени sing-box
    входит без проверки (метод SOCKS5 0x00), даже если пароль задан, - так же
    проверяется и здесь. Имя без пароля шаблон подставил бы с пустым паролем:
    такой вход не принимает никто (и проверка sing_box останавливает deploy).
    """
    if legacy is None:
        return "адрес или порт прежнего входа RU-прокси заданы неверно"
    if not legacy["username"]:
        return {**legacy, "username": "", "password": ""}
    if not legacy["password"]:
        return "у прежнего входа RU-прокси имя пользователя без пароля"
    return legacy


# Пауза перед повторной проверкой прежнего входа при выключении: одна неудача
# (миг недоступности шлюза) не должна останавливать deploy.
LEGACY_RETRY_PAUSE = 3.0


def check_legacy(legacy: dict | None, probe, retry: bool = False) -> dict:
    """Своя проверка прежнего входа RU-прокси ровно с теми значениями, что подставит шаблон.

    retry - не прошедшую проверку (ранг 0) повторить один раз после короткой паузы.
    """
    login = legacy_as_rendered(legacy)
    if isinstance(login, str):
        return {"ok": False, "kind": "auth", "why": login}
    result = probe(login)
    if retry and login_rank(result) == 0:
        time.sleep(LEGACY_RETRY_PAUSE)
        result = probe(login)
    return result


def session_rank(result: object, country: str = "") -> int:
    """Ранг проверки нового входа в сессию: 2 - только с адресом в нужной стране."""
    rank = login_rank(result)
    if rank == 2 and isinstance(result, dict) and country and normal(result.get("country")) not in ("", country):
        return 1
    return rank


def public_check(result: dict) -> dict:
    return {field: result.get(field) for field in ("ok", "kind", "why", "ip", "country") if field in result}


LEGACY_FIX = (
    "введите нынешний пароль пакета SOAX для прежнего входа: kalimera-deploy --resume --enable-ru-proxy"
)
# Прежний вход задан локальным переопределением ru-proxy-set: оно выше Vault, и
# --enable-ru-proxy его не меняет.
LEGACY_FIX_OVERRIDE = (
    "прежний вход задан локальным переопределением ru-proxy-set на ENTRY, оно выше Vault: удалите его "
    "(ru-proxy-set reset) или задайте в нём нынешний пароль пакета SOAX (ru-proxy-set)"
)


def legacy_source(override: bool) -> str:
    return "из локального переопределения ru-proxy-set" if override else "из Vault"


def choose_login(
    legacy: dict | None, live: dict | None, probe, ready: bool = False, disable: bool = False,
    target: dict | None = None, country: str = "", override: bool = False,
) -> dict:
    """Какой вход получит sing-box: session, legacy, keep или (при выключении) refuse.

    session - вход в сессию (ready: сессия и вход проверены, или sing-box уже в
    ней и SOAX вход не отклонил). legacy - прежний вход RU-прокси (локальное
    переопределение ru-proxy-set, затем Vault; override - он из переопределения).
    keep - ровно нынешний вход sing-box, без изменений. Пароли в ответ не
    попадают.

    Сессия не готова (включение): проверяются нынешний вход sing-box, прежний
    вход и, если нынешний не прошёл проверку целиком, новый вход в сессию
    target (пароль пакета из Vault). Берётся вход с лучшим рангом (login_rank:
    2 - прошёл, 1 - SOAX принял вход, но узел не открыл сайт, 0 - нет); при
    равенстве - нынешний вход без изменений, затем сессия, затем прежний.
    Вход с рангом 0 никогда не ставится вместо лучшего. Новый вход в сессию без
    подтверждения API ставится, только если проверка прошла (ранг 2, адрес в
    стране country) и нынешний вход хуже, или если SOAX его принял (ранг 1), а
    нынешний вход SOAX уже не принимает (ранг 0): принятый пароль лучше
    отклонённого, а узел soax-auto починит сам.

    sing-box не в сессии (и при включении, и при выключении): см.
    choose_outside_session. Выключение, sing-box в сессии: см. choose_disable.
    """
    if ready and not disable:
        return {"login": "session", "login_reason": "вход в сессию проверен"}
    if not on_some_session(live):
        # И при выключении: прежний вход, отличный от нынешнего (в Vault мог
        # появиться пароль нового пакета), ставится только после проверки.
        answer = choose_outside_session(legacy, live, probe, override)
        log(f"deploy: вход sing-box - {answer['login']}: {answer['login_reason']}")
        return answer
    if disable:
        answer = choose_disable(legacy, live, probe, override)
        log(f"deploy: вход sing-box - {answer['login']}: {answer['login_reason']}")
        return answer
    fix = LEGACY_FIX_OVERRIDE if override else LEGACY_FIX
    old = check_legacy(legacy, probe)
    current = probe(live)
    answer: dict = {"legacy_check": public_check(old), "live_check": public_check(current)}
    ranks = {"keep": login_rank(current), "legacy": login_rank(old)}
    fresh: dict | None = None
    if target is not None and not same_login(target, live) and ranks["keep"] < 2:
        fresh = probe(target)
        answer["session_check"] = public_check(fresh)
        ranks["session"] = session_rank(fresh, country)
    best = max(ranks.values())
    choice = next(name for name in ("keep", "session", "legacy") if ranks.get(name) == best)
    texts = [f"нынешний вход sing-box: {check_text(current)}",
             f"прежний вход RU-прокси {legacy_source(override)}: {check_text(old)}"]
    if fresh is not None:
        texts.append(f"новый вход в сессию с паролем пакета из Vault: {check_text(fresh)}")
    checks = "; ".join(texts)
    if best == 0:
        reason = f"не прошёл проверку ни один вход ({checks}): вход sing-box не меняется"
    elif choice == "keep":
        reason = f"sing-box остаётся на нынешнем входе в сессию ({checks})"
        if ranks["legacy"] == 0:
            reason += f"; {fix}"
    elif choice == "session":
        reason = f"новый вход в сессию проверен и лучше нынешнего ({checks})"
    else:
        reason = f"прежний вход RU-прокси лучше нынешнего входа sing-box ({checks})"
    answer.update(login=choice, login_reason=reason)
    log(f"deploy: вход sing-box - {answer['login']}: {answer['login_reason']}")
    return answer


def choose_outside_session(legacy: dict | None, live: dict | None, probe, override: bool = False) -> dict:
    """Сессия не готова, sing-box не в сессии: legacy или keep.

    Нынешнего входа нет (первая установка) или прежний вход, как его подставит
    шаблон, совпадает с ним - legacy без проверки: вход не меняется. Иначе (в
    Vault или в переопределении ru-proxy-set новый пароль) прежний вход
    проверяется (не прошёл - ещё раз после короткой паузы): принят SOAX (ранг 1
    или 2) - legacy, это вход, который задал владелец. Не принят - keep:
    непроверенный вход не ставится вместо нынешнего.
    """
    rendered = legacy_as_rendered(legacy)
    if not live or (isinstance(rendered, dict) and same_login(rendered, live)):
        return {"login": "legacy", "login_reason": "sing-box не входит в сессию SOAX: прежний вход RU-прокси"}
    old = check_legacy(legacy, probe, retry=True)
    answer: dict = {"legacy_check": public_check(old)}
    source = legacy_source(override)
    if login_rank(old) > 0:
        answer.update(login="legacy", login_reason=f"новый прежний вход RU-прокси {source} принят ({check_text(old)})")
        return answer
    current = probe(live)
    answer["live_check"] = public_check(current)
    fix = LEGACY_FIX_OVERRIDE if override else LEGACY_FIX
    answer.update(login="keep", login_reason=(
        f"новый прежний вход RU-прокси {source} не прошёл проверку ({check_text(old)}), нынешний вход "
        f"sing-box: {check_text(current)}; вход sing-box не меняется; {fix}"
    ))
    return answer


def choose_disable(legacy: dict | None, live: dict, probe, override: bool = False) -> dict:
    """Выключение автонастройки, sing-box в сессии: legacy, refuse или keep.

    Прежний вход совпадает с нынешним входом sing-box - legacy без проверки:
    вход не меняется. Иначе прежний вход проверяется (не прошёл - ещё раз после
    короткой паузы); принят SOAX (ранг 1 или 2) - legacy. Не принят, а нынешний
    вход работает (ранг 1 или 2) - refuse: deploy останавливается, не трогая
    sing-box. Не работают оба - keep.
    """
    rendered = legacy_as_rendered(legacy)
    if isinstance(rendered, dict) and same_login(rendered, live):
        return {"login": "legacy", "login_reason": "прежний вход RU-прокси совпадает с нынешним входом sing-box"}
    old = check_legacy(legacy, probe, retry=True)
    answer: dict = {"legacy_check": public_check(old)}
    source = legacy_source(override)
    if login_rank(old) > 0:
        answer.update(login="legacy", login_reason=f"прежний вход RU-прокси {source} принят ({check_text(old)})")
        return answer
    current = probe(live)
    answer["live_check"] = public_check(current)
    if login_rank(current) > 0:
        answer.update(login="refuse", login_reason=(
            f"прежний вход RU-прокси {source} не прошёл проверку ({check_text(old)}), а нынешний вход "
            f"sing-box в постоянную сессию работает ({check_text(current)})"
        ))
    else:
        answer.update(login="keep", login_reason=(
            f"не прошёл проверку ни прежний вход RU-прокси {source} ({check_text(old)}), ни нынешний вход "
            f"sing-box ({check_text(current)}): вход sing-box не меняется"
        ))
    return answer


def read_deploy_input(stream) -> dict:
    """Данные deploy из stdin (JSON): пароли не попадают в командную строку."""
    text = stream.read(65536)
    document = json.loads(text) if text.strip() else {}
    if not isinstance(document, dict):
        raise ValueError("нужен объект JSON")
    return document


def command_choose_login(args: argparse.Namespace, config_path: Path, api_factory=None, stdin=None, probe=None) -> int:
    """Служебная команда deploy: какой вход получит sing-box (JSON в stdout).

    В stdin - прежний вход RU-прокси, как его подставит шаблон sing-box, а при
    --disable и нынешний вход sing-box (настроек автонастройки тогда может уже
    не быть). Только root; шлюз команд администратора её не пропускает.
    """
    if os.geteuid() != 0:
        print("Команда выполняется от root (её вызывает deploy).", file=sys.stderr)
        return 2
    try:
        document = read_deploy_input(stdin or sys.stdin)
    except (OSError, ValueError, UnicodeDecodeError) as error:
        print(f"Данные deploy не читаются: {type(error).__name__}", file=sys.stderr)
        return 2
    legacy = login_from(document.get("legacy"))
    override = document.get("legacy_override") is True
    if args.disable:
        check = probe or (lambda login: probe_session(login, PROBE_HOST, 8.0))
        answer = choose_login(legacy, login_from(document.get("live")), check, disable=True, override=override)
        print(json.dumps(answer, ensure_ascii=False))
        return 0
    try:
        cfg = load_config(config_path)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Настройки soax-auto не читаются: {error}", file=sys.stderr)
        return 2
    single = probe or (lambda login: probe_session(login, cfg.probe_host, cfg.probe_timeout))
    seen: dict[tuple, dict] = {}

    def check(login: dict) -> dict:
        # Один и тот же вход за один deploy проверяется один раз.
        key = tuple(str(login.get(field)) for field in ("server", "port", "username", "password"))
        if key not in seen:
            seen[key] = single(login)
        return dict(seen[key])

    try:
        api = (api_factory or make_api)(cfg)
        api_error = None
    except ConfigError as error:
        api, api_error = None, error

    def work() -> int:
        if api is None:
            answer = {"ready": False, "ready_reason": f"{api_error}: kalimera-deploy --resume --enable-soax-auto",
                      "uses_session": uses_session(cfg, live_proxy_login(cfg))}
        else:
            answer = command_ready_work(cfg, api, probe=check)
        try:
            target = target_login(cfg)
        except ConfigError:
            target = None
        choice = choose_login(legacy, live_proxy_login(cfg), check, ready=bool(answer["ready"]), target=target,
                              country=cfg.country, override=override)
        if choice["login"] == "session" and not answer["ready"]:
            # Сессию API не подтвердил, но новый вход в неё проверен и лучше нынешнего.
            answer.update(ready=True, ready_reason=f"{answer['ready_reason']}; {choice['login_reason']}")
        answer.update(choice)
        print(json.dumps(answer, ensure_ascii=False))
        return 0

    return run_locked(cfg, work, wait=True, seconds=deploy_lock_wait(cfg))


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


def format_bound(value: object, now: int) -> str:
    """Время привязки к узлу из ответа SOAX: дата ISO 8601."""
    text = str(value or "")
    if not text:
        return "неизвестно"
    match = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(:\d{2}(\.\d+)?)?(Z|[+-]00:?00)?$", text)
    if not match:
        return text[:40]
    shown = f"{match.group(1)} {match.group(2)}"
    if not match.group(5):
        # Часовой пояс не указан: время показывается как есть.
        return shown
    try:
        stamp = calendar.timegm(time.strptime(shown, "%Y-%m-%d %H:%M"))
    except (ValueError, OverflowError):
        return shown + " UTC"
    return f"{shown} UTC ({format_age(now - stamp)} назад)" if stamp <= now else shown + " UTC"


def is_stale(cfg: Config, state: dict, now: int) -> bool:
    return state.get("checked") is None or now - int(state["checked"]) > cfg.stale_seconds


def action_text(action: dict, now: int) -> str:
    words = ACTION_WORDS.get(str(action.get("kind")), str(action.get("kind")))
    level = action.get("level")
    where = f" (уровень {int(level) + 1})" if isinstance(level, int) else ""
    failed = "; SOAX отказал" if action.get("ok") is False else ""
    return f"{format_age(now - int(action.get('at') or now))} назад: {words}{where}{failed}. Почему: {action.get('reason', '')}"


def exit_text(session: dict | None) -> str:
    if not session or not session.get("exit_ip"):
        return "нет"
    place = ", ".join(
        str(session[field]) for field in ("country", "region", "city", "isp") if session.get(field)
    )
    return f"{session['exit_ip']}" + (f" · {place}" if place else "")


BLOCKED_TITLES = {
    "package": "soax-auto: ограничение пакета SOAX",
    "local": "soax-auto: неисправность на ENTRY, не у SOAX",
    "account": "soax-auto: SOAX не принимает вход в сессию",
    "gateway": "soax-auto: шлюз SOAX недоступен с ENTRY",
}
BLOCKED_HINTS = {
    "package": "состояние и трафик пакета - в кабинете SOAX; пока трафик идёт напрямую с ENTRY",
    "local": "проверьте sing-box: ru-proxy status; уровень и адрес сессии не меняются",
    "account": "пароль пакета и трафик - в кабинете SOAX; пароль заново: kalimera-deploy --resume --enable-soax-auto",
    "gateway": "проверьте сеть ENTRY; пока трафик идёт напрямую с ENTRY",
}
ERROR_SUMMARY = {
    "network": ("soax-auto: API SOAX недоступен", "soax-auto run"),
    "key": ("soax-auto: API SOAX не принял ключ", "новый ключ: kalimera-deploy --resume --enable-soax-auto"),
    "package": ("soax-auto: ограничение пакета SOAX", "состояние, лимит сессий и трафик пакета - в кабинете SOAX"),
    "no_node": (
        "soax-auto: у SOAX нет узла ни на одном уровне",
        "пока трафик идёт напрямую с ENTRY; повтор при каждой проверке; другие места: kalimera-deploy --resume --enable-soax-auto",
    ),
    "api": ("soax-auto: ошибка API SOAX", "soax-auto run"),
}


def summary(cfg: Config, state: dict, now: int) -> tuple[str, str, str, str]:
    """Итог одной строкой: состояние, проверка, значение, подсказка.

    FAIL здесь не бывает: при отказе SOAX трафик сам идёт напрямую с ENTRY.
    Отдельно названы: API недоступен, ключ не принят, ограничение пакета, нет
    узла ни на одном уровне и неисправность не у SOAX.
    """
    chain = build_chain(cfg)
    if is_stale(cfg, state, now):
        return (
            "WARN", "soax-auto: состояние неизвестно",
            "проверка ещё не выполнялась" if state.get("checked") is None
            else f"последняя проверка {format_age(now - int(state['checked']))} назад",
            f"таймер: systemctl status {cfg.timer_name}; проверка сейчас: soax-auto run",
        )
    kind = state.get("error_kind")
    if kind in ERROR_SUMMARY:
        error = (state.get("last_error") or {}).get("text", "")
        title, hint = ERROR_SUMMARY[kind]
        return "WARN", title, error, hint
    if state.get("api_ok") is False:
        error = (state.get("last_error") or {}).get("text", "")
        return "WARN", "soax-auto: API SOAX недоступен", error, "soax-auto run"
    level = state.get("level")
    if not isinstance(level, int) or state.get("session") is None:
        return "WARN", "soax-auto: сессии нет", state.get("note") or (state.get("last_error") or {}).get("text", ""), "soax-auto run"
    where = f"уровень {level + 1} из {len(chain)}"
    login = state.get("login") if isinstance(state.get("login"), dict) else None
    if (
        login and login.get("ok") is False and login.get("kind") in ("auth", "gateway")
        and login.get("session_id") == (state.get("session") or {}).get("id")
    ):
        # Вход в сессию не прошёл: sing-box на неё не переходит (или уходит с
        # неё при следующем deploy), и это надо видеть, даже если API доволен.
        kind = "account" if login["kind"] == "auth" else "gateway"
        return (
            "WARN", f"{BLOCKED_TITLES[kind]}, {where}",
            str(login.get("why") or ""), BLOCKED_HINTS[kind],
        )
    health = state.get("health") or {}
    blocked = state.get("blocked") if isinstance(state.get("blocked"), dict) else None
    if health.get("ok") is False and blocked and blocked.get("kind") in BLOCKED_TITLES:
        return (
            "WARN", f"{BLOCKED_TITLES[blocked['kind']]}, {where}",
            str(blocked.get("why", "")), BLOCKED_HINTS[blocked["kind"]],
        )
    if health.get("ok") is False:
        tail = "все уровни перепробованы; " if state.get("exhausted") else ""
        return (
            "WARN", f"soax-auto: прокси неисправен, {where}",
            tail + "; ".join(health.get("reasons", [])),
            "пока прокси неисправен, трафик идёт напрямую с ENTRY; подробно: soax-auto status",
        )
    if level > 0:
        return "INFO", f"soax-auto: исправен на широком уровне, {where}", describe_level(cfg, chain[level]), ""
    return "OK", f"soax-auto: исправен, {where}", describe_level(cfg, chain[level]), ""


def refusals_row(cfg: Config) -> tuple[str, str, str] | None:
    """Строка «Отказы SOAX»: сколько сайтов SOAX не пускает и они идут напрямую с ENTRY.

    SOAX по своим правилам отказывает части назначений (финансы, государственные
    зоны); смена адреса и уровня правил этого не исправит. Строку собирает
    программа обхода отказов (report, поля через US).
    """
    if not cfg.refusals_command or not os.access(cfg.refusals_command, os.X_OK):
        return None
    result = run_command([cfg.refusals_command, "report"])
    # Без strip(): Python считает US (\x1f) пробелом и срезал бы пустые поля в конце.
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    fields = (lines[0] if lines else "").split("\x1f")
    if result.returncode != 0 or len(fields) < 3 or fields[0] not in ("OK", "WARN"):
        return ("Отказы SOAX", "состояние не прочитано: ru-proxy refused", "WARN")
    label = fields[1].removeprefix("отказы SOAX: ")
    text = f"{label}; подробно: ru-proxy refused" + (f"; {fields[3]}" if len(fields) > 3 and fields[3] else "")
    return ("Отказы SOAX", text, "WARN" if fields[0] == "WARN" else "")


def state_rows(cfg: Config, state: dict, now: int) -> list[tuple[str, str, str]]:
    chain = build_chain(cfg)
    rows: list[tuple[str, str, str]] = []
    session = state.get("session") or {}
    level = state.get("level")
    status_word = {"enabled": "включена", "disabled": "выключена"}.get(normal(session.get("status")), "нет")
    rows.append(("Сессия", f"stateful-{cfg.session_name}; у SOAX: {status_word}", "" if status_word == "включена" else "WARN"))
    if isinstance(level, int) and 0 <= level < len(chain):
        rows.append((
            "Уровень",
            f"{level + 1} из {len(chain)}: {describe_level(cfg, chain[level])}",
            "OK" if level == 0 else "INFO",
        ))
        if state.get("level_since"):
            rows.append(("На уровне", f"с {format_time(int(state['level_since']))} ({format_age(now - int(state['level_since']))})", ""))
    else:
        rows.append(("Уровень", "неизвестен: сессии ещё нет", "WARN"))
    rows.append(("Сеть", NETWORK_WORDS.get(cfg.network, cfg.network), ""))
    rows.append(("Адрес выхода", exit_text(session), "" if session.get("exit_ip") else "WARN"))
    if session:
        rows.append(("Привязан к узлу", format_bound(session.get("bound_since"), now), ""))
    health = state.get("health") or {}
    if health.get("ok") is False:
        rows.append(("Неисправность", "; ".join(health.get("reasons", [])), "WARN"))
    watch = state.get("watch") or {}
    watch_text = {
        "ok": "проход через прокси работает",
        "failing": f"проход через прокси не работает ({watch.get('failures', 0)} неудачных проверок подряд)",
    }.get(str(watch.get("state")), f"не судим: {watch.get('why') or 'сторож не проверял прокси'}")
    rows.append(("Сторож RU-прокси", watch_text, "OK" if watch.get("state") == "ok" else "WARN" if watch.get("state") == "failing" else ""))
    refusals = refusals_row(cfg)
    if refusals:
        rows.append(refusals)
    if state.get("exhausted"):
        rows.append(("Цепочка", "все уровни перепробованы, сессия на самом широком", "WARN"))
    if state.get("warning"):
        rows.append(("Внимание", str(state["warning"]), "WARN"))
    if state.get("note"):
        rows.append(("Сейчас", str(state["note"]), ""))
    return rows


def change_rows(cfg: Config, state: dict, now: int) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    action = state.get("last_action")
    rows.append((
        "Последнее действие",
        action_text(action, now) if isinstance(action, dict) else "действий ещё не было",
        "",
    ))
    upgrade = state.get("upgrade")
    level = state.get("level")
    if isinstance(level, int) and level > 0 and cfg.upgrade_after > 0:
        since = int(state.get("level_since") or now)
        due = max(since, int((upgrade or {}).get("at") or 0)) + cfg.upgrade_after
        rows.append(("Возврат к первому", f"попытка не раньше {format_time(due)}", ""))
    error = state.get("last_error")
    if isinstance(error, dict) and error.get("text"):
        rows.append(("Последняя ошибка", f"{format_age(now - int(error.get('at') or now))} назад: {error['text']}", ""))
    return rows


def api_rows(cfg: Config, state: dict, now: int) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    checked = state.get("api_checked")
    if state.get("api_ok") is None or checked is None:
        rows.append(("API SOAX", "ещё не проверялся", ""))
    else:
        word = "доступен" if state.get("api_ok") else "недоступен"
        rows.append(("API SOAX", f"{word}; проверен {format_age(now - int(checked))} назад", "OK" if state.get("api_ok") else "WARN"))
    analytics = state.get("analytics")
    if isinstance(analytics, dict):
        if "traffic_gb" in analytics:
            rows.append((
                "Трафик за сегодня",
                f"{float(analytics['traffic_gb']):.3f} ГБ на {format_time(int(analytics['at']))} (весь пакет, сутки по UTC)",
                "",
            ))
        elif analytics.get("error"):
            rows.append(("Трафик за сегодня", f"неизвестен: {analytics['error']}", ""))
    package = state.get("package")
    if isinstance(package, dict) and package.get("at") is not None:
        left = package.get("traffic_left")
        words = f"{package.get('status') or 'состояние неизвестно'}" + (
            f"; осталось трафика: {left}" if left is not None else ""
        )
        rows.append(("Пакет", f"{words}; проверен {format_age(now - int(package['at']))} назад", ""))
    probe = state.get("probe")
    if isinstance(probe, dict) and probe.get("at") is not None:
        text = (f"прошла, адрес {probe.get('ip') or 'неизвестен'}" if probe.get("ok")
                else f"не прошла: {probe.get('why') or probe.get('kind') or ''}")
        rows.append(("Своя проверка", f"{text}; {format_age(now - int(probe['at']))} назад", ""))
    login = state.get("login")
    if isinstance(login, dict) and login.get("at") is not None:
        if login.get("ok"):
            text = "SOAX принял вход" + (f", адрес {login['ip']}" if login.get("ip") else "")
        elif login.get("kind") == "node":
            text = f"SOAX принял вход, узел не ответил: {login.get('why') or ''}"
        else:
            text = f"не прошла: {login.get('why') or login.get('kind') or ''}"
        rows.append((
            "Вход в сессию", f"{text}; {format_age(now - int(login['at']))} назад",
            "WARN" if login.get("kind") in ("auth", "gateway") and not login.get("ok") else "",
        ))
    if is_stale(cfg, state, now):
        rows.append(("Таймер", f"проверка не выполнялась: systemctl status {cfg.timer_name}", "WARN"))
    else:
        rows.append(("Последняя проверка", f"{format_age(now - int(state['checked']))} назад", ""))
    return rows


def level_table(cfg: Config, state: dict) -> tuple[list[str], list[list]]:
    chain = build_chain(cfg)
    rows: list[list] = []
    for index, level in enumerate(chain):
        current = state.get("level") == index
        mark = "← сейчас" if current else ""
        rows.append([str(index + 1), (describe_level(cfg, level), "strong" if current else ""), (mark, "OK" if current else "")])
    return ["№", "правила", ""], rows


def status_lines(cfg: Config, state: dict, now: int) -> list[str]:
    """soax-auto status без оформления: в файл, по конвейеру и другим программам."""
    lines = [f"{label_}: {value}" for label_, value, _ in state_rows(cfg, state, now) + change_rows(cfg, state, now) + api_rows(cfg, state, now)]
    chain = build_chain(cfg)
    for index, level in enumerate(chain):
        mark = " (сейчас)" if state.get("level") == index else ""
        lines.append(f"Уровень {index + 1}: {describe_level(cfg, level)}{mark}")
    if cfg.balance_enabled:
        data = read_balance(cfg)
        lines += [f"{label_}: {value}" for label_, value, _ in balance_rows(cfg, data, now)]
    level_, check, value, hint = summary(cfg, state, now)
    lines.append(f"Итог: {level_} {check}" + (f"; {value}" if value else ""))
    return lines


def status_screen(cfg: Config, state: dict, now: int, ui: KalimeraUi) -> list[str]:
    out = ui.header("автонастройка SOAX", "ENTRY")
    out += ui.section("СЕССИЯ") + ui.rows(state_rows(cfg, state, now), label_width=18)
    out += ui.section("ИЗМЕНЕНИЯ") + ui.rows(change_rows(cfg, state, now), label_width=18)
    out += ui.section("API И ТРАФИК") + ui.rows(api_rows(cfg, state, now), label_width=18)
    money: tuple[str, str, str, str] | None = None
    if cfg.balance_enabled:
        data = read_balance(cfg)
        out += ui.section("БАЛАНС SOAX", "общий для всех пакетов") + ui.rows(balance_rows(cfg, data, now), label_width=18)
        money = balance_summary(cfg, data, now)
    headers, rows = level_table(cfg, state)
    out += ui.section("УРОВНИ", "от точного к широкому") + ui.table(headers, rows)
    level, check, value, hint = summary(cfg, state, now)
    box: list = [value] if value else []
    if hint:
        box.append(f"→ {hint}")
    # Деньги в итог сессии не входят (её отчёт не становится WARN), но низкий
    # остаток виден и здесь.
    if money is not None and money[0] == "WARN":
        box.append((f"! {money[1]}" + (f": {money[2]}" if money[2] else ""), "WARN"))
    return out + [""] + ui.box(level, check, box)


def show_balance(cfg: Config, data: dict) -> None:
    now = int(time.time())
    ui = KalimeraUi()
    level, check, value, hint = balance_summary(cfg, data, now)
    if ui.fancy:
        out = ui.header("баланс SOAX", "ENTRY")
        out += ui.section("БАЛАНС SOAX", "общий для всех пакетов") + ui.rows(balance_rows(cfg, data, now), label_width=18)
        box: list = [value] if value else []
        if hint:
            box.append(f"→ {hint}")
        ui.out(out + [""] + ui.box(level, check, box))
        return
    lines = [f"{label_}: {text}" for label_, text, _ in balance_rows(cfg, data, now)]
    lines.append(f"Итог: {level} {check}" + (f"; {value}" if value else "") + (f" ({hint})" if hint else ""))
    print("\n".join(lines))


def show_state(cfg: Config, state: dict) -> None:
    now = int(time.time())
    ui = KalimeraUi()
    if ui.fancy:
        ui.out(status_screen(cfg, state, now, ui))
    else:
        print("\n".join(status_lines(cfg, state, now)))


# --- Команды ---


def make_api(cfg: Config) -> SoaxApi:
    return SoaxApi(cfg.api_base, read_key(cfg.key_path), cfg.package_id, max_calls=cfg.max_calls)


def command_status(cfg: Config, args: argparse.Namespace) -> int:
    now = int(time.time())
    state = read_state(cfg)
    if args.json:
        # Решение по последней сохранённой проверке входа, без новой: заново
        # вход проверяет команда choose-login, её вызывает deploy. Вход sing-box,
        # пароль пакета и ключ читаются из файлов только для root.
        root = os.geteuid() == 0
        login = live_proxy_login(cfg) if root else None
        fingerprints = login_fingerprints(cfg, login) if root else ("", "")
        ready, why = session_ready(cfg, state, now, login, fingerprints)
        print(json.dumps({
            "ready": ready, "ready_reason": why, "uses_session": uses_session(cfg, login),
            "stale": is_stale(cfg, state, now), "state": state, "balance": balance_json(cfg),
        }, ensure_ascii=False))
    elif args.report:
        print("\x1f".join(summary(cfg, state, now)))
    else:
        show_state(cfg, state)
    return 0


def command_locations(cfg: Config, args: argparse.Namespace, api: SoaxApi) -> int:
    if args.city:
        kind, title = "isps", f"операторы: регион {args.region}, город {args.city}"
    elif args.region:
        kind, title = "cities", f"города региона {args.region}"
    else:
        kind, title = "regions", f"регионы страны {cfg.country.upper()}"
    api.max_calls = 4
    try:
        items = api.locations(kind, cfg.country, cfg.network, args.region or "", args.city or "")
        operators = api.locations("isps", cfg.country, cfg.network, args.region, "") if kind == "cities" else []
    except ApiError as error:
        print(f"Список не получен: {error}", file=sys.stderr)
        return 1
    ui = KalimeraUi()
    out = ui.header(f"места SOAX · {NETWORK_WORDS.get(cfg.network, cfg.network)}", "ENTRY")
    sections = [(title, items)] + ([(f"операторы региона {args.region}", operators)] if operators else [])
    for heading, values in sections:
        out += ui.section(heading.upper(), f"всего: {len(values)}")
        if values:
            out += ui.table(
                ["код", "название", "объём", "место"],
                [[str(item.get("code", "")), str(item.get("name", "")), str(item.get("volume_level", "")), str(item.get("rank", ""))] for item in values],
            )
        else:
            out += ["  нет"]
    out += [""] + ui.hint(
        "коды задаются при включении: kalimera-deploy --resume --enable-soax-auto; "
        "«объём» и «место» - оценки SOAX, наличие узла в каждую минуту они не обещают"
    )
    ui.out(out)
    return 0


def command_balance(cfg: Config, args: argparse.Namespace, api_factory=None) -> int:
    """soax-auto balance: сохранённые сведения о балансе; --refresh - обновить у SOAX сейчас (root)."""
    if args.refresh:
        if os.geteuid() != 0:
            print("Команда выполняется от root. Администратор каскада запускает её без sudo: "
                  "soax-auto balance --refresh", file=sys.stderr)
            return 2
        if not cfg.balance_enabled:
            print("Баланс SOAX не отслеживается: entry_soax_auto_balance_enabled: false.", file=sys.stderr)
            return 1
        try:
            api = (api_factory or make_api)(cfg)
        except ConfigError as error:
            print(str(error), file=sys.stderr)
            return 2
        api.max_calls = 6

        def work() -> int:
            maybe_balance(cfg, api, read_state(cfg), int(time.time()), clock(), force=True)
            return 0

        code = run_locked(cfg, work, wait=True)
        if code != 0:
            return code
    data = read_balance(cfg)
    if args.json:
        print(json.dumps(balance_json(cfg), ensure_ascii=False))
    elif args.report:
        print("\x1f".join(balance_summary(cfg, data, int(time.time()))))
    else:
        show_balance(cfg, data)
    return 0


def run_locked(cfg: Config, work, wait: bool, seconds: int = 60) -> int:
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    with open(cfg.state_dir / "lock", "w", encoding="utf-8") as lock:
        deadline = time.monotonic() + (seconds if wait else 0)
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    if wait:
                        print("Идёт другая проверка soax-auto; повторите через минуту.", file=sys.stderr)
                        return 1
                    return 0
                time.sleep(1)
        return work()


def main(argv: list[str] | None = None, config_path: Path = CONFIG_PATH, api_factory=None) -> int:
    # Путь к настройкам задаётся только в коде (тестами), а не командной строкой:
    # программу без пароля вызывает ограниченный администратор, а из настроек
    # берутся путь к ключу и каталоги, куда пишет root.
    parser = argparse.ArgumentParser(
        prog="soax-auto",
        description="Автонастройка сессии SOAX: регион, город и оператор с отступлением по шагам.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("tick", help=argparse.SUPPRESS)
    # choose-login - для deploy: проверить входы и ответить JSON, какой вход
    # получит sing-box. Только root; шлюз команд администратора эту форму не
    # пропускает. Пароли - только в stdin.
    choose = commands.add_parser("choose-login", help=argparse.SUPPRESS)
    choose.add_argument("--disable", action="store_true", help=argparse.SUPPRESS)
    status = commands.add_parser("status", help="уровень, адрес выхода и последние действия")
    status.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    status.add_argument("--report", action="store_true", help=argparse.SUPPRESS)
    commands.add_parser("run", help="выполнить проверку сейчас")
    commands.add_parser("rotate", help="новый адрес сейчас, на том же уровне")
    locations = commands.add_parser("locations", help="регионы, города и операторы пакета")
    locations.add_argument("--region", metavar="КОД")
    locations.add_argument("--city", metavar="КОД")
    balance = commands.add_parser("balance", help="баланс аккаунта SOAX, расход и на сколько хватит")
    balance.add_argument("--refresh", action="store_true", help="обновить сведения у SOAX сейчас")
    balance.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    balance.add_argument("--report", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.command is None:
        args = parser.parse_args(["status"])
    if args.command == "choose-login":
        return command_choose_login(args, config_path, api_factory)
    if args.command == "locations":
        for name in ("region", "city"):
            value = getattr(args, name)
            if value is not None and not CODE_RE.fullmatch(value):
                parser.error(f"--{name}: код SOAX из латиницы, цифр, точки, дефиса и подчёркивания")
        if args.city and not args.region:
            parser.error("--city указывается вместе с --region")
    try:
        cfg = load_config(config_path)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Настройки soax-auto не читаются: {error}", file=sys.stderr)
        return 2
    if args.command == "status":
        return command_status(cfg, args)
    if args.command == "balance":
        # Без --refresh - только сохранённые сведения: работает и без root.
        return command_balance(cfg, args, api_factory)
    if os.geteuid() != 0:
        print(
            f"Команда выполняется от root. Администратор каскада запускает её без sudo: soax-auto {args.command}",
            file=sys.stderr,
        )
        return 2
    factory = api_factory or make_api
    try:
        api = factory(cfg)
    except ConfigError as error:
        if args.command == "tick":
            state = read_state(cfg)
            state.update({"checked": int(time.time()), "api_ok": False, "last_error": {"at": int(time.time()), "text": str(error)}})
            write_state(cfg, state)
            return 0
        print(str(error), file=sys.stderr)
        return 2
    if args.command == "locations":
        return command_locations(cfg, args, api)
    action = "rotate" if args.command == "rotate" else ""

    def work() -> int:
        state = run_cycle(cfg, api, action=action)
        if args.command == "tick":
            return 0
        show_state(cfg, state)
        return 0 if state.get("api_ok") else 1

    return run_locked(cfg, work, wait=args.command != "tick")


if __name__ == "__main__":
    raise SystemExit(main())
