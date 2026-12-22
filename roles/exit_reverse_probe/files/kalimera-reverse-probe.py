#!/usr/bin/env python3
"""Обратная проверка на EXIT.

Туннель ENTRY - EXIT всегда начинает ENTRY. Когда адрес EXIT заблокирован, по
проверкам с ENTRY не видно, закрыто ли и обратное направление: проходят ли
соединения, которые начинает сам EXIT. От этого зависит, имеет ли смысл обратный
туннель. Эта программа отвечает на вопрос измерением и больше ничего не делает:
маршруты, туннель и межсетевой экран она не трогает.

Раз в полминуты программа смотрит, приходят ли от ENTRY пакеты туннеля: растёт
ли счётчик принятых байт интерфейса. Пока ENTRY слышен, наружу не уходит ничего.
Когда ENTRY не слышен дольше заданного времени, EXIT отправляет на адрес ENTRY
два коротких запроса:

  * TCP-соединение. ENTRY отвечает на него отказом, и отказ - тоже ответ: пакет
    дошёл и вернулся. Молчание до истечения срока - ответа нет;
  * одну датаграмму UDP случайной длины со случайным содержимым. ENTRY отвечает
    сообщением «порт недоступен». Его отсутствие потерю не доказывает: такие
    сообщения часто отбрасывают по дороге.

На ENTRY никто не слушает: запросы считает правило межсетевого экрана, которое
отвечает отказом только адресам EXIT (переключатель путей, exit-path status).

Портов два. Запрос идёт на первый; если на предыдущий запрос того же протокола
ENTRY ответил, следующий идёт на второй. Так ENTRY узнаёт, что его ответы
доходят до EXIT: пакет на втором порту появляется, только когда ответ получен.

Первые минуты молчания запросы идут раз в 30-60 секунд, дальше - раз в несколько
минут: сервер, который отдыхает в холодном резерве, не слышит ENTRY часами, и
шуметь больше, чем сердцебиение самого ENTRY, ему незачем. Сроки случайные. За
одну проверку уходит не больше одной пары запросов. Когда ENTRY снова слышен,
запросы прекращаются.

Запросы отправляет сама программа от имени root: это собственный трафик сервера,
и через WARP он не идёт (туда направляется только трафик клиентов и резолвера).

Состояние лежит в /run и после перезагрузки начинается заново: первая проверка
после загрузки считает, что ENTRY слышен сейчас.
"""

from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import time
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

CONFIG_PATH = Path("/etc/kalimera-reverse-probe/config.json")
PROTOCOLS = ("tcp", "udp")
# Состояние старше этого срока значит, что таймер программы не работает.
STALE_SECONDS = 180


def read_range(value: object, low: int, name: str) -> tuple[int, int]:
    """Диапазон из двух чисел, первое не больше второго."""
    try:
        first, second = (int(item) for item in value)  # type: ignore[union-attr]
    except (TypeError, ValueError) as error:
        raise ValueError(f"{name}: нужен список из двух чисел") from error
    if not low <= first <= second:
        raise ValueError(f"{name}: от {low}, первое число не больше второго")
    return first, second


class Config:
    def __init__(self, document: dict) -> None:
        self.node = str(document.get("node", "EXIT"))
        # «основной EXIT» или «резервный EXIT»; пусто, если EXIT в каскаде один.
        self.server_label = str(document.get("server_label", ""))
        # Отдыхает ли сервер в холодном резерве, решает ENTRY; здесь известно
        # только, что режим включён и долгое молчание ENTRY может быть обычным.
        self.cold_standby = bool(document.get("cold_standby", False))
        self.peer = str(ipaddress.IPv4Address(str(document["peer_ipv4"])))
        self.awg_interface = str(document["awg_interface"])
        self.port = int(document["port"])
        self.confirm_port = int(document["confirm_port"])
        # Сколько секунд ENTRY должен молчать, прежде чем уйдёт первый запрос.
        # Больше интервала keepalive туннеля: исправный туннель не молчит.
        self.quiet_seconds = int(document.get("quiet_seconds", 90))
        # Сколько секунд молчания запросы идут часто и с какими сроками потом.
        self.fast_seconds = int(document.get("fast_seconds", 600))
        self.fast_interval = read_range(
            document.get("fast_interval_seconds", [30, 60]), 10, "частые запросы"
        )
        self.slow_interval = read_range(
            document.get("slow_interval_seconds", [180, 540]), 60, "редкие запросы"
        )
        self.tcp_timeout = float(document.get("tcp_timeout_seconds", 4))
        self.udp_wait = float(document.get("udp_wait_seconds", 2))
        self.payload_range = read_range(
            document.get("udp_payload_bytes", [32, 96]), 1, "длина датаграммы"
        )
        self.state_dir = Path(document["state_dir"])
        if not all(1 <= port <= 65535 for port in (self.port, self.confirm_port)):
            raise ValueError("порты обратной проверки должны быть от 1 до 65535")
        if self.port == self.confirm_port:
            raise ValueError("порт запроса и порт подтверждения должны различаться")
        if self.quiet_seconds < 30 or self.fast_seconds < 0:
            raise ValueError("время молчания ENTRY до первого запроса: не меньше 30 секунд")
        if not 0 < self.tcp_timeout <= 15 or not 0 < self.udp_wait <= 15:
            raise ValueError("сроки ожидания ответа: больше нуля и не больше 15 секунд")
        if self.payload_range[1] > 1200:
            raise ValueError("датаграмма длиннее 1200 байт могла бы не пройти целиком")

    def port_of(self, kind: str) -> int:
        return self.confirm_port if kind == "confirm" else self.port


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
        run([logger, "-t", "kalimera-reverse-probe", message])


def atomic_write(path: Path, text: str) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)


# --- Состояние ---


def empty_state(now: int) -> dict:
    return {
        # Счётчик принятых байт туннеля на прошлой проверке и читается ли он.
        "rx": None,
        "interface_ok": True,
        # Когда ENTRY был слышен в последний раз. Состояние лежит в /run и после
        # перезагрузки создаётся заново: тогда ENTRY считается слышным сейчас.
        "heard_at": now,
        "checked": None,
        # Текущее молчание: сколько пар запросов ушло и когда следующая.
        "sent": 0,
        "next_probe_at": 0,
        # Ответил ли ENTRY на предыдущий запрос протокола в этом молчании: тогда
        # следующий идёт на порт подтверждения.
        "confirm": {"tcp": False, "udp": False},
        # Последний запрос каждого протокола: когда, на какой порт и чем кончился.
        "last": {"tcp": None, "udp": None},
        # Прошлое молчание, во время которого уходили запросы.
        "previous": None,
    }


def read_probe(value: object) -> dict | None:
    """Запись о последнем запросе из файла состояния; None, если она не годится."""
    if not isinstance(value, dict):
        return None
    try:
        record = {
            "at": int(value["at"]),
            "kind": str(value["kind"]),
            "port": int(value["port"]),
            "answer": str(value["answer"]),
        }
    except (KeyError, TypeError, ValueError):
        return None
    if record["kind"] not in ("probe", "confirm") or record["answer"] not in (
        "answered", "silent", "no_answer",
    ):
        return None
    return record


def read_state(cfg: Config, now: int) -> dict:
    state = empty_state(now)
    try:
        saved = json.loads((cfg.state_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return state
    if not isinstance(saved, dict) or not isinstance(saved.get("heard_at"), int):
        return state
    for key in ("rx", "heard_at", "checked", "sent", "next_probe_at"):
        value = saved.get(key)
        # Отметки времени и счётчики: число или «ещё не было».
        if isinstance(value, int) and not isinstance(value, bool):
            state[key] = value
    state["interface_ok"] = saved.get("interface_ok") is not False
    confirm = saved.get("confirm") if isinstance(saved.get("confirm"), dict) else {}
    last = saved.get("last") if isinstance(saved.get("last"), dict) else {}
    for protocol in PROTOCOLS:
        state["confirm"][protocol] = confirm.get(protocol) is True
        state["last"][protocol] = read_probe(last.get(protocol))
    previous = saved.get("previous")
    if isinstance(previous, dict) and all(
        isinstance(previous.get(key), int) for key in ("from", "to", "sent")
    ):
        state["previous"] = {key: previous[key] for key in ("from", "to", "sent")}
    # Часы сервера перевели назад: молчание не может начаться в будущем.
    state["heard_at"] = min(int(state["heard_at"]), now)
    return state


def write_state(cfg: Config, state: dict) -> None:
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(cfg.state_dir / "state.json", json.dumps(state, ensure_ascii=False) + "\n")


# --- Что видит и что отправляет сервер ---


def read_rx(cfg: Config) -> int | None:
    """Сколько байт туннель принял от ENTRY; None, если интерфейс не отвечает."""
    result = run(["awg", "show", cfg.awg_interface, "transfer"])
    if result.returncode != 0:
        return None
    total = 0
    for line in result.stdout.splitlines():
        words = line.split()
        if len(words) == 3 and words[1].isdigit():
            total += int(words[1])
    return total


def spread(low: int, high: int) -> int:
    """Случайное целое из диапазона: сроки и длины не должны повторяться."""
    return random.SystemRandom().randint(int(low), int(high))


def tcp_probe(host: str, port: int, timeout: float) -> str:
    """TCP-соединение с ENTRY: answered или silent.

    Отказ (RST) - тоже ответ: пакет дошёл до ENTRY и вернулся. Соединение, которое
    вдруг открылось, сразу закрывается: данных в нём нет.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect((host, port))
    except ConnectionRefusedError:
        return "answered"
    except (OSError, OverflowError, ValueError):
        return "silent"
    return "answered"


def udp_probe(host: str, port: int, wait: float, payload: bytes) -> str:
    """Одна датаграмма UDP на адрес ENTRY: answered или no_answer.

    Сокет соединён с адресом ENTRY, поэтому сообщение «порт недоступен» ядро
    передаёт программе как отказ при следующем чтении. Его отсутствие - не
    доказательство потери: такие сообщения часто отбрасывают по дороге.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
            connection.settimeout(wait)
            connection.connect((host, port))
            connection.send(payload)
            connection.recv(16)
    except ConnectionRefusedError:
        return "answered"
    except (OSError, OverflowError, ValueError):
        return "no_answer"
    # На порту ENTRY никто не слушает; пришедшая датаграмма - всё равно ответ.
    return "answered"


def silence_seconds(state: dict, now: int) -> int:
    return max(0, now - int(state["heard_at"]))


def is_silent(cfg: Config, state: dict, now: int) -> bool:
    """ENTRY не слышен дольше срока, после которого уходят запросы."""
    return silence_seconds(state, now) >= cfg.quiet_seconds


def next_delay(cfg: Config, state: dict, now: int) -> int:
    """Через сколько секунд следующая пара запросов."""
    low, high = (
        cfg.fast_interval if silence_seconds(state, now) < cfg.fast_seconds else cfg.slow_interval
    )
    return spread(low, high)


def send_probes(cfg: Config, state: dict, now: int) -> None:
    """Отправить одну пару запросов: TCP и UDP."""
    if not int(state["sent"]):
        log(
            f"ENTRY не слышен {format_age(silence_seconds(state, now))}: начаты запросы "
            "обратной проверки"
        )
    for protocol in PROTOCOLS:
        kind = "confirm" if state["confirm"][protocol] else "probe"
        port = cfg.port_of(kind)
        if protocol == "tcp":
            answer = tcp_probe(cfg.peer, port, cfg.tcp_timeout)
        else:
            payload = os.urandom(spread(*cfg.payload_range))
            answer = udp_probe(cfg.peer, port, cfg.udp_wait, payload)
        state["last"][protocol] = {"at": now, "kind": kind, "port": port, "answer": answer}
        state["confirm"][protocol] = answer == "answered"
    state["sent"] = int(state["sent"]) + 1
    state["next_probe_at"] = now + next_delay(cfg, state, now)


def hear(state: dict, now: int) -> None:
    """ENTRY снова слышен: запросы прекращаются, молчание записывается."""
    sent = int(state["sent"])
    if sent:
        started = int(state["heard_at"])
        state["previous"] = {"from": started, "to": now, "sent": sent}
        log(
            f"ENTRY снова слышен: молчал {format_age(now - started)}, запросов обратной "
            f"проверки отправлено {sent}"
        )
    state.update(
        {
            "heard_at": now,
            "sent": 0,
            "next_probe_at": 0,
            # Следующее молчание начинается с порта запроса: ответ, полученный
            # часы назад, о нынешнем состоянии связи ничего не говорит.
            "confirm": {"tcp": False, "udp": False},
        }
    )


def tick(cfg: Config, now: int | None = None) -> dict:
    now = int(time.time()) if now is None else now
    state = read_state(cfg, now)
    rx = read_rx(cfg)
    state["interface_ok"] = rx is not None
    heard = False
    if rx is not None:
        # Растущий счётчик - ENTRY на связи. Первое чтение после запуска и сброс
        # счётчика при перезапуске интерфейса связью не считаются.
        heard = state["rx"] is not None and rx > int(state["rx"])
        state["rx"] = rx
    if heard:
        hear(state, now)
    elif is_silent(cfg, state, now) and now >= int(state["next_probe_at"]):
        send_probes(cfg, state, now)
    state["checked"] = now
    write_state(cfg, state)
    return state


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
    return time.strftime("%m-%d %H:%M UTC", time.gmtime(int(stamp)))


def is_stale(state: dict, now: int) -> bool:
    """Таймер не работает: проверки не было совсем или она была слишком давно."""
    return state.get("checked") is None or now - int(state["checked"]) > STALE_SECONDS


def stale_text(state: dict) -> str:
    return (
        "проверка ещё не выполнялась"
        if state.get("checked") is None
        else "проверка не выполнялась последние три минуты и дольше"
    )


ANSWER_TEXT = {
    ("tcp", "answered"): "ENTRY ответил",
    ("tcp", "silent"): "ответа нет",
    ("udp", "answered"): "ENTRY ответил",
    ("udp", "no_answer"): "ответа нет; для UDP это потерю не доказывает",
}
ANSWER_SHORT = {"answered": "ответ есть", "silent": "ответа нет", "no_answer": "ответа нет"}


def probe_text(protocol: str, record: dict, now: int) -> tuple[str, str]:
    """Последний запрос протокола одной фразой и состояние строки."""
    kind = "порт подтверждения" if record["kind"] == "confirm" else "порт запроса"
    answer = ANSWER_TEXT.get((protocol, record["answer"]), "ответа нет")
    text = f"{format_age(now - int(record['at']))} назад на {kind} {record['port']}: {answer}"
    return text, "OK" if record["answer"] == "answered" else "INFO"


def answers_text(state: dict) -> str:
    """Чем кончились последние запросы текущего молчания, коротко."""
    parts = []
    for protocol in PROTOCOLS:
        record = state["last"].get(protocol)
        if record is not None and int(record["at"]) >= int(state["heard_at"]):
            parts.append(f"{protocol.upper()}: {ANSWER_SHORT.get(record['answer'], 'ответа нет')}")
    return "; ".join(parts)


def state_rows(cfg: Config, state: dict, now: int) -> list[tuple[str, str, str]]:
    """Строки состояния: метка, значение, состояние."""
    rows: list[tuple[str, str, str]] = []
    silence = silence_seconds(state, now)
    if not is_silent(cfg, state, now):
        rows.append(("ENTRY", f"слышен: пакеты туннеля приходили {format_age(silence)} назад", "OK"))
        rows.append((
            "Запросы",
            f"не отправляются, пока ENTRY слышен; начнутся через {cfg.quiet_seconds} с его "
            "молчания",
            "",
        ))
    else:
        rows.append((
            "ENTRY",
            f"не слышен с {format_time(int(state['heard_at']))} ({format_age(silence)})",
            "INFO",
        ))
        if cfg.cold_standby:
            rows.append((
                "Холодный резерв",
                "включён: сервер, который не несёт трафик, не слышит ENTRY часами, и это "
                "обычное состояние",
                "",
            ))
        sent = int(state["sent"])
        wait = int(state["next_probe_at"]) - now
        following = f"следующий через {format_age(wait)}" if wait > 0 else "следующий при ближайшей проверке"
        rows.append(("Запросы", f"отправлено пар: {sent}; {following}", ""))
    if not state.get("interface_ok", True):
        rows.append((
            "Туннель",
            f"интерфейс {cfg.awg_interface} не отвечает: слышен ли ENTRY, узнать не по чему",
            "INFO",
        ))
    for protocol in PROTOCOLS:
        record = state["last"].get(protocol)
        if record is None:
            continue
        text, status = probe_text(protocol, record, now)
        # Запрос прошлого молчания о нынешней связи не говорит.
        if int(record["at"]) < int(state["heard_at"]):
            text, status = f"{text} (до того как ENTRY снова стал слышен)", ""
        rows.append((f"Последний {protocol.upper()}", text, status))
    previous = state.get("previous")
    if isinstance(previous, dict):
        rows.append((
            "Прошлое молчание",
            f"с {format_time(previous['from'])}, длилось "
            f"{format_age(int(previous['to']) - int(previous['from']))}; отправлено пар: "
            f"{previous['sent']}",
            "",
        ))
    rows.append((
        "Куда идут запросы",
        f"{cfg.peer}, TCP и UDP, порты {cfg.port} и {cfg.confirm_port}; с собственного адреса "
        "сервера",
        "",
    ))
    if is_stale(state, now):
        rows.append((
            "Таймер",
            f"{stale_text(state)}: sudo systemctl status kalimera-reverse-probe.timer",
            "INFO",
        ))
    else:
        rows.append(("Последняя проверка", f"{format_age(now - int(state['checked']))} назад", ""))
    return rows


def status_lines(cfg: Config, state: dict, now: int) -> list[str]:
    """reverse-probe status без оформления: в файл, по конвейеру и другим программам."""
    return [f"{label}: {value}" for label, value, _status in state_rows(cfg, state, now)]


def report_row(cfg: Config, state: dict, now: int) -> tuple[str, str, str, str]:
    """Строка для cascade-check: состояние, проверка, значение, рекомендация.

    Состояние всегда INFO: это измерение, а не признак неисправности каскада.
    """
    label = "обратная проверка: "
    if is_stale(state, now):
        return (
            "INFO", label + "состояние неизвестно", stale_text(state),
            "на этом сервере: sudo systemctl status kalimera-reverse-probe.timer",
        )
    if not is_silent(cfg, state, now):
        return "INFO", label + "ENTRY слышен", "запросы не отправляются", ""
    value = f"запросов отправлено: {int(state['sent'])}"
    answers = answers_text(state)
    if answers:
        value += f"; {answers}"
    return (
        "INFO",
        label + f"ENTRY не слышен {format_age(silence_seconds(state, now))}",
        value,
        "что дошло до ENTRY, показывает exit-path status на ENTRY",
    )


def status_screen(cfg: Config, state: dict, now: int, ui: KalimeraUi) -> list[str]:
    """reverse-probe status для терминала: раздел и итог внизу."""
    out = ui.header("обратная проверка", cfg.server_label or cfg.node)
    out += ui.section("СОСТОЯНИЕ") + ui.rows(state_rows(cfg, state, now), label_width=20)
    level, label, value, hint = report_row(cfg, state, now)
    box: list = [value] if value else []
    if hint:
        box.append(f"→ {hint}")
    return out + [""] + ui.box(level, f"reverse-probe: {label}", box)


# --- Команды ---


def command_status(cfg: Config, args: argparse.Namespace) -> int:
    now = int(time.time())
    state = read_state(cfg, now)
    if args.json:
        print(
            json.dumps(
                {
                    "silent": is_silent(cfg, state, now) and not is_stale(state, now),
                    "silence_seconds": silence_seconds(state, now),
                    "stale": is_stale(state, now),
                    "state": state,
                },
                ensure_ascii=False,
            )
        )
    elif args.report:
        print("\x1f".join(report_row(cfg, state, now)))
    else:
        ui = KalimeraUi()
        # Разделы и итоговая рамка - только в терминале. В файл, по конвейеру и
        # другим программам уходит простой текст.
        if ui.fancy:
            ui.out(status_screen(cfg, state, now, ui))
        else:
            print("\n".join(status_lines(cfg, state, now)))
    return 0


def main(argv: list[str] | None = None, config_path: Path = CONFIG_PATH) -> int:
    # Путь к настройкам задаётся только в коде (тестами), а не командной строкой:
    # программу без пароля вызывает ограниченный администратор, а из настроек
    # берутся адрес, на который уходят запросы, и каталог, куда пишет root.
    parser = argparse.ArgumentParser(
        prog="reverse-probe",
        description="Обратная проверка: доходят ли до ENTRY запросы этого EXIT.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("tick", help=argparse.SUPPRESS)
    status = commands.add_parser("status", help="слышен ли ENTRY и чем кончились запросы")
    status.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    status.add_argument("--report", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.command is None:
        args = parser.parse_args(["status"])
    try:
        cfg = load_config(config_path)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Настройки обратной проверки не читаются: {error}", file=sys.stderr)
        return 2
    if args.command == "status":
        return command_status(cfg, args)
    if os.geteuid() != 0:
        print("Команда выполняется от root.", file=sys.stderr)
        return 2
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    with open(cfg.state_dir / "lock", "w", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 0
        tick(cfg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
