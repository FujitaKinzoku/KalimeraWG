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
Программа раз в несколько секунд проверяет туннель и решает, куда направить
трафик:

  * через WARP - пока туннель исправен;
  * напрямую, с собственного адреса сервера, - после нескольких неудачных
    проверок подряд;
  * обратно через WARP - когда туннель непрерывно исправен заданное время. После
    каждого повторного отказа в течение часа это время удваивается: трафик не
    должен метаться между двумя адресами.

Туннель исправен, когда выполнены все три условия: свежее рукопожатие с
Cloudflare (у MASQUE вместо него - работающая служба и её интерфейс);
проверочная страница Cloudflare, запрошенная через туннель, отвечает warp=on;
адреса вне сети Cloudflare быстро завершают через туннель TLS-рукопожатие. Одного
рукопожатия WireGuard мало: оно есть и тогда, когда через туннель ничего не
проходит. Одного открытия TCP-соединения тоже мало: на перегруженном узле
Cloudflare короткие пакеты проходят сразу, а пакеты с данными стоят в очереди
секундами. Если те же адреса не отвечают и напрямую, у сервера нет связи
совсем: тогда ничего не меняется и сообщение не отправляется.

Когда WireGuard дважды за час уходит с WARP при живом туннеле (рукопожатие есть,
а данные не идут или идут с задержкой), сторож пробует MASQUE: серверы WireGuard
перебирать бесполезно, все они ведут на тот же узел Cloudflare. Оператор может
закрепить протокол командой exit-warp transport.

Направление задают два правила маршрутизации, которые существуют, только пока
трафик идёт через WARP. Интерфейс, таблица маршрутов, подмена адреса и ограничение
MSS остаются всегда: без переключаемых правил через них ничего не идёт.

Состояние лежит в /run и после перезагрузки начинается заново. Выбор оператора
(exit-warp off), журнал переключений и протокол, на котором туннель работал в
последний раз, хранятся в /var/lib.
"""

from __future__ import annotations

import argparse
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
            width = _ui_shutil.get_terminal_size((100, 24)).columns - 1
        self.width = max(48, min(100, int(width)))

    def paint(self, text, tone):
        code = self.TONES.get(tone, "") if self.fancy else ""
        return f"{code}{text}{self.RESET}" if code else str(text)

    @staticmethod
    def fit(text, width):
        """Обрезать строку до ширины: длинное значение не должно ломать вёрстку."""
        text = str(text)
        if width <= 0:
            return ""
        return text if len(text) <= width else text[: max(0, width - 1)] + "…"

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
        """Заголовок раздела: пустая строка, название и линия до правого края."""
        title = self.fit(title, self.width - 5)
        note = self.fit(note, max(0, self.width - len(title) - 8))
        tail = f" {note}" if note else ""
        fill = max(2, self.width - len(title) - len(tail) - 3)
        line = self.paint("▌ ", "brand") + self.paint(title, "title") + " " + self.paint("─" * fill, "muted")
        if note:
            line += " " + self.paint(note, tone)
        return ["", line]

    def rows(self, items, label_width=None):
        """Строки «метка - значение». items: (метка, значение[, состояние])."""
        items = [(tuple(item) + ("", ""))[:3] for item in items]
        if label_width is None:
            label_width = min(24, max((len(str(item[0])) for item in items), default=0))
        lines = []
        for label, value, status in items:
            sign = self.mark(status)
            lead = 2 if sign else 0
            width = max(16, self.width - label_width - 4 - lead)
            chunks = _ui_textwrap.wrap(str(value), width=width, break_on_hyphens=False) or [""]
            for index, chunk in enumerate(chunks):
                name = self.fit(label, label_width) if index == 0 else ""
                prefix = (sign + " ") if sign and index == 0 else " " * lead
                text = self.paint(chunk, status) if status in ("WARN", "FAIL", "REBOOT", "OFF") else chunk
                lines.append("  " + self.paint(name.ljust(label_width), "muted") + "  " + prefix + text)
        return lines

    def table(self, headers, rows):
        """Таблица без рамок. Ячейка - текст или пара (текст, состояние)."""
        cells = [[cell if isinstance(cell, tuple) else (cell, "") for cell in row] for row in rows]
        widths = [len(str(head)) for head in headers]
        for row in cells:
            for index, (text, _status) in enumerate(row):
                widths[index] = max(widths[index], len(str(text)))
        over = sum(widths) + 2 * (len(widths) - 1) + 2 - self.width
        while over > 0 and max(widths) > 6:
            # Ужимается самый широкий столбец: остальные остаются читаемыми.
            index = widths.index(max(widths))
            cut = min(over, widths[index] - 6)
            widths[index] -= cut
            over -= cut
        head = "  ".join(self.fit(head, size).ljust(size) for head, size in zip(headers, widths))
        lines = ["  " + self.paint(head.rstrip(), "muted")]
        for row in cells:
            parts = []
            for (text, status), size in zip(row, widths):
                shown = self.fit(text, size).ljust(size)
                parts.append(self.paint(shown, status) if status else shown)
            lines.append("  " + "  ".join(parts))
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
        return ["  " + self.paint("→ " + str(text), "muted")]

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
EVENTS_KEPT = 20
# Удвоение срока возврата: отказ в течение часа после предыдущего. Через шесть
# часов без отказов срок возвращается к исходному.
PENALTY_WINDOW_SECONDS = 3600
PENALTY_RESET_SECONDS = 6 * 3600
# Во сколько раз самое большее замедляется перебор серверов Cloudflare, когда
# не отвечает ни один: при шаге в 4 проверки по 10 секунд это около 11 минут.
ROTATE_SLOWDOWN_LIMIT = 16
# Неотправленное сообщение повторяется при следующих проверках не дольше этого.
NOTICE_KEEP_SECONDS = 6 * 3600
NOTICES_KEPT = 4
# Состояние старше этого срока значит, что сторож не работает.
STALE_SECONDS = 180
# Протоколы туннеля WARP: WireGuard из ядра и MASQUE, который держит usque.
TRANSPORTS = ("wireguard", "masque")
TRANSPORT_TITLES = {"wireguard": "WireGuard", "masque": "MASQUE"}
# Сколько уходов с WARP при живом туннеле за PENALTY_WINDOW_SECONDS переводят
# сторожа на другой протокол.
DEGRADED_SWITCH_COUNT = 2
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
        self.listen_port = int(document["listen_port"])
        self.profile_path = Path(document["profile_path"])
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
        self.fail_threshold = int(document.get("fail_threshold", 3))
        self.recover_seconds = int(document.get("recover_seconds", 300))
        self.recover_max_seconds = int(document.get("recover_max_seconds", 3600))
        # Первое включение после запуска сервера: отказа ещё не было, ждать
        # полный срок возврата незачем.
        self.start_seconds = int(document.get("start_seconds", 60))
        self.endpoint_ports = [int(port) for port in document.get("endpoint_ports", [2408, 500, 1701, 4500])]
        self.endpoint_rotate_ticks = int(document.get("endpoint_rotate_ticks", 4))
        # Другие адреса серверов Cloudflare: их пробуют, когда адрес из профиля
        # не отвечает на рукопожатие.
        self.endpoint_addresses = [
            str(ipaddress.IPv4Address(str(item))) for item in document.get("endpoint_addresses", [])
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
        # Сколько секунд туннель MASQUE может быть неисправен, прежде чем сторож
        # снова попробует WireGuard, и как редко он пробует WireGuard, когда не
        # отвечают оба протокола.
        self.masque_give_up = int(masque.get("give_up_seconds", 900))
        self.masque_retry_wireguard = int(masque.get("retry_wireguard_seconds", 21600))
        if not re.fullmatch(r"[A-Za-z0-9@_.-]{1,200}\.service", self.masque_unit):
            raise ValueError("имя службы MASQUE задано неверно")
        if self.masque_give_up < 1 or self.masque_retry_wireguard < 1 or not 1 <= self.masque_port <= 65535:
            raise ValueError("сроки и порт MASQUE должны быть положительными")
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,14}", self.interface):
            raise ValueError("имя интерфейса WARP задано неверно")
        if not self.targets or not 1 <= self.quorum <= len(self.targets):
            raise ValueError("число проверочных адресов меньше требуемого числа ответов")
        if not 0 < self.probe_slow <= self.probe_timeout:
            raise ValueError("предел TLS-рукопожатия должен быть положительным и не больше тайм-аута проверки")
        if self.fail_threshold < 1 or self.recover_seconds < 1 or self.start_seconds < 0:
            raise ValueError("пороги переключения должны быть положительными")
        if self.recover_max_seconds < self.recover_seconds:
            raise ValueError("наибольший срок возврата меньше исходного")
        if not 1 <= self.listen_port <= 65535 or not self.endpoint_ports:
            raise ValueError("порты туннеля WARP заданы неверно")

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
        """Почему работает MASQUE и когда с перебоями работали оба протокола: переживает перезагрузку."""
        return self.data_dir / "degradation.json"

    @property
    def transport_reported_file(self) -> Path:
        """О каком событии с протоколами уже ушло сообщение: masque или nothing."""
        return self.data_dir / "transport-reported"

    @property
    def priorities(self) -> list[int]:
        return [self.rule_priority + offset for offset in range(4)]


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


def empty_state(cfg: Config, now: int) -> dict:
    remembered = remembered_degradation(cfg)
    return {
        "mode": "starting",
        "since": now,
        "reason": "",
        "fail": 0,
        "healthy_since": None,
        "recover_seconds": cfg.recover_seconds,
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
        # Что не ответило с последнего успеха. Оба сразу - «ничего не отвечает».
        "wireguard_silent": False,
        "masque_silent": False,
        "nothing_answers": False,
        # Когда закончился последний круг WireGuard без ответа.
        "wireguard_tried": None,
        # Уходы с WARP при живом туннеле: по протоколам, отметки времени за час.
        "degraded": {"wireguard": [], "masque": []},
        # Почему работает MASQUE: silent - WireGuard не ответил, slow - работал с
        # перебоями, operator - выбран командой exit-warp transport. Это и следующее
        # поле после перезагрузки берутся из /var/lib (remember_degradation).
        "masque_reason": remembered.get("masque_reason", ""),
        # Когда с перебоями работали оба протокола: смена протокола по перебоям
        # откладывается на masque_retry_wireguard.
        "degraded_both": remembered.get("degraded_both"),
    }


MASQUE_REASONS = ("", "silent", "slow", "operator")


def remembered_degradation(cfg: Config) -> dict:
    """Причина MASQUE и пауза смены протокола из /var/lib; пустой словарь, если их нет."""
    try:
        document = json.loads(cfg.degradation_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(document, dict):
        return {}
    result: dict = {}
    if document.get("masque_reason") in MASQUE_REASONS:
        result["masque_reason"] = document["masque_reason"]
    if isinstance(document.get("degraded_both"), int) and not isinstance(document.get("degraded_both"), bool):
        result["degraded_both"] = document["degraded_both"]
    return result


def remember_degradation(cfg: Config, state: dict) -> None:
    """Записать причину MASQUE и паузу смены протокола в /var/lib."""
    document = {"masque_reason": state.get("masque_reason") or "", "degraded_both": state.get("degraded_both")}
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


def read_state(cfg: Config, now: int) -> dict:
    state = empty_state(cfg, now)
    try:
        saved = json.loads((cfg.state_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return state
    if not isinstance(saved, dict) or saved.get("mode") not in MODES:
        return state
    for key, default in list(state.items()):
        value = saved.get(key, default)
        if default is None:
            # Отметки времени: число или «ещё не было».
            state[key] = value if isinstance(value, int) else None
        elif isinstance(value, type(default)):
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
    if state["transport"] not in TRANSPORTS:
        state["transport"] = "wireguard"
    degraded = state["degraded"]
    state["degraded"] = {
        name: [int(item) for item in degraded.get(name, []) if isinstance(item, int)]
        if isinstance(degraded.get(name), list) else []
        for name in TRANSPORTS
    }
    if state["masque_reason"] not in MASQUE_REASONS:
        state["masque_reason"] = ""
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


def read_profile(cfg: Config) -> tuple[dict | None, str]:
    """Профиль и причина, по которой его нет."""
    try:
        text = cfg.profile_path.read_text(encoding="utf-8")
    except OSError:
        return None, "сервер не зарегистрирован в Cloudflare WARP"
    try:
        return parse_profile(text), ""
    except ValueError as error:
        return None, f"профиль WARP не читается: {error}"


def profile_digest(cfg: Config, profile: dict) -> str:
    material = json.dumps([profile, cfg.listen_port, cfg.keepalive], sort_keys=True)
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


def interface_kind(cfg: Config) -> str:
    """Чей это интерфейс: wireguard, tun (его создаёт usque), other или '' - его нет."""
    described = read_sysfs(cfg.interface, "uevent")
    if described is None:
        return ""
    if read_sysfs(cfg.interface, "tun_flags") is not None:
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
    for address in [endpoint_address(cfg, profile, state), *cfg.endpoint_addresses]:
        if address and address not in addresses:
            addresses.append(address)
    return [f"{address}:{port}" for port in endpoint_ports(cfg, profile) for address in addresses]


def remembered_endpoint(cfg: Config) -> str:
    try:
        return cfg.endpoint_file.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def remember_endpoint(cfg: Config, endpoint: str) -> None:
    """Запомнить сервер, на котором туннель исправен: после перезагрузки начать с него."""
    if not endpoint or remembered_endpoint(cfg) == endpoint:
        return
    try:
        cfg.data_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_write(cfg.endpoint_file, endpoint + "\n")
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
        known = remembered_endpoint(cfg)
        endpoint["index"] = candidates.index(known) if known in candidates else 0
        endpoint["chosen"] = True
    target = candidates[int(endpoint["index"]) % len(candidates)]
    text = (
        "[Interface]\n"
        f"PrivateKey = {profile['private_key']}\n"
        f"ListenPort = {cfg.listen_port}\n"
        "[Peer]\n"
        f"PublicKey = {profile['public_key']}\n"
        "AllowedIPs = 0.0.0.0/0\n"
        f"Endpoint = {target}\n"
        f"PersistentKeepalive = {cfg.keepalive}\n"
    )
    cfg.state_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    path = cfg.state_dir / "wg.conf"
    try:
        # Файл с закрытым ключом создаётся сразу с правами 0600 и живёт, пока
        # его читает wg.
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(path, 0o600)
        result = run(["wg", "setconf", cfg.interface, str(path)])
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
    if kind != "tun":
        return ""
    return ensure_routing(cfg)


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
    digest = profile_digest(cfg, profile)
    if created or state.get("configured") != digest or not tunnel_configured(cfg, profile):
        problem = configure_tunnel(cfg, profile, state)
        if problem:
            return problem
        state["configured"] = digest
    addresses = run(["ip", "-4", "-o", "address", "show", "dev", cfg.interface])
    if profile["address"] not in addresses.stdout.split():
        if run(["ip", "-4", "address", "replace", profile["address"], "dev", cfg.interface]).returncode != 0:
            return f"адрес интерфейса {cfg.interface} не назначен"
    link = run(["ip", "-o", "link", "show", "dev", cfg.interface]).stdout
    flags = link.partition("<")[2].partition(">")[0].split(",")
    if f" mtu {cfg.mtu} " not in link or "UP" not in flags:
        if run(["ip", "link", "set", "dev", cfg.interface, "mtu", str(cfg.mtu), "up"]).returncode != 0:
            return f"интерфейс {cfg.interface} не поднимается"
    return ensure_routing(cfg)


def tear_down(cfg: Config) -> None:
    """Убрать всё, что программа создала в сети сервера: правила, таблицу, интерфейс."""
    remove_rules(cfg.priorities)
    remove_firewall(cfg)
    run(["ip", "-4", "route", "flush", "table", str(cfg.table)])
    # Интерфейс MASQUE исчезает вместе со своей службой.
    stop_masque(cfg)
    if interface_exists(cfg):
        run(["ip", "link", "delete", "dev", cfg.interface])


def flush_connections(cfg: Config) -> None:
    """Забыть соединения клиентов, открытые через прежний выход.

    Запись conntrack продолжала бы подставлять адрес прежнего выхода, и такие
    пакеты терялись бы до тайм-аута. Без записи следующий пакет выходит уже с
    новым адресом, сайт отвечает сбросом, и приложение открывает соединение
    заново. Резолвер заодно забывает, какие серверы имён считал недоступными.
    """
    conntrack = shutil.which("conntrack")
    if conntrack:
        run([conntrack, "-D", "--orig-src", cfg.transit_subnet])
        if cfg.peer_address:
            run([conntrack, "-D", "--orig-src", cfg.peer_address])
    control = shutil.which("unbound-control") if cfg.resolver_user else None
    if control:
        run([control, "flush_infra", "all"])


# --- Проверки ---


def handshake_age(cfg: Config, now: int) -> int | None:
    """Сколько секунд назад туннель обменялся ключами с Cloudflare; None - ни разу."""
    result = run(["wg", "show", cfg.interface, "latest-handshakes"])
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


def trace_value(text: str | None) -> str:
    """Значение строки warp= из ответа проверочной страницы: on, plus, off или ''."""
    for line in (text or "").splitlines():
        if line.startswith("warp="):
            return line[len("warp="):].strip()
    return ""


def read_trace(cfg: Config) -> str:
    """Что проверочная страница Cloudflare говорит о запросе через туннель."""
    for host in cfg.trace_hosts:
        value = trace_value(fetch_trace(cfg.interface, host, cfg.trace_timeout))
        if value:
            return value
    return ""


def count_answers(cfg: Config, interface: str | None) -> int:
    """Сколько проверочных адресов открыло TCP-соединение: через интерфейс или напрямую."""
    with ThreadPoolExecutor(max_workers=len(cfg.targets)) as pool:
        answers = list(
            pool.map(lambda target: tcp_connect(interface, target[0], target[1], cfg.probe_timeout), cfg.targets)
        )
    return sum(1 for answer in answers if answer)


def probe_tunnel(cfg: Config) -> list[float | None]:
    """Время TLS-рукопожатия с каждым проверочным адресом через туннель; None - нет ответа."""
    with ThreadPoolExecutor(max_workers=len(cfg.targets)) as pool:
        return list(
            pool.map(lambda target: tls_probe(cfg.interface, target[0], target[1], cfg.probe_timeout), cfg.targets)
        )


def fast_answers(cfg: Config, times: list) -> int:
    """Сколько адресов завершили TLS-рукопожатие не дольше предела."""
    return sum(1 for value in times if value is not None and value <= cfg.probe_slow)


def slow_answers(cfg: Config, times: list) -> int:
    """Сколько адресов ответили, но дольше предела: данные идут с задержкой."""
    return sum(1 for value in times if value is not None and value > cfg.probe_slow)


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


def probe_failure(cfg: Config, reached: int, slow: int) -> str:
    """Причина отказа проверки адресов вне Cloudflare."""
    total = len(cfg.targets)
    if slow:
        return (
            f"через WARP данные идут с задержкой: TLS-рукопожатие за {cfg.probe_slow:g} с завершают "
            f"{reached} из {total} адресов вне сети Cloudflare, ещё у {slow} соединение открывается, "
            "а данные идут медленнее"
        )
    return f"через WARP отвечают {reached} из {total} проверочных адресов вне сети Cloudflare"


def current_trace(cfg: Config, state: dict | None, now: int) -> str:
    """Ответ проверочной страницы: свежий либо недавний, если он был хорошим.

    Страницу незачем спрашивать при каждой проверке: мёртвый туннель сразу
    видят проверочные адреса, а её дело - заметить, что запросы идут мимо WARP.
    """
    saved = state.get("trace") if isinstance(state, dict) else None
    if (
        cfg.trace_interval > 0
        and isinstance(saved, dict)
        and saved.get("value") in ("on", "plus")
        and 0 <= now - int(saved.get("at") or 0) < cfg.trace_interval
    ):
        return str(saved["value"])
    value = read_trace(cfg)
    if isinstance(state, dict):
        state["trace"] = {"value": value, "at": now}
    return value


def check_health(cfg: Config, now: int, state: dict | None = None, transport: str = "wireguard") -> dict:
    """Выполнить все проверки туннеля. Ключ ok - исправен ли он; reason - что не так.

    Проверочную страницу спрашивают последней и только когда остальное в
    порядке: при мёртвом туннеле её тайм-ауты лишь затянули бы переключение.
    """
    if transport == "masque":
        return check_masque_health(cfg, now, state)
    age = handshake_age(cfg, now)
    endpoint, received, sent = tunnel_counters(cfg)
    times = probe_tunnel(cfg)
    reached = fast_answers(cfg, times)
    fresh = age is not None and age <= cfg.handshake_max_age
    alive = fresh and reached >= cfg.quorum
    trace = current_trace(cfg, state, now) if alive else ""
    if not alive and isinstance(state, dict):
        state["trace"] = {"value": "", "at": 0}
    checks = {
        "transport": "wireguard",
        "handshake_age": age,
        "trace": trace,
        "trace_asked": alive,
        "endpoint": endpoint,
        "received": received,
        "sent": sent,
        "reached": reached,
        "slow": slow_answers(cfg, times),
        "times": [None if value is None else round(value, 3) for value in times],
        "total": len(cfg.targets),
        "uplink": None,
        "ok": False,
        # Туннель жив (рукопожатие свежее), но данные через него не идут или идут
        # с задержкой: перебор серверов WireGuard тут не поможет.
        "degraded": False,
        "reason": "",
    }
    if age is None:
        checks["reason"] = "рукопожатия с Cloudflare ещё не было"
    elif age > cfg.handshake_max_age:
        checks["reason"] = f"последнее рукопожатие с Cloudflare было {format_age(age)} назад"
    elif reached < cfg.quorum:
        checks["reason"] = probe_failure(cfg, reached, checks["slow"])
    elif trace not in ("on", "plus"):
        checks["reason"] = (
            f"проверочная страница Cloudflare отвечает warp={trace}: запрос идёт не через WARP"
            if trace
            else "проверочная страница Cloudflare через туннель не отвечает"
        )
    else:
        checks["ok"] = True
    checks["degraded"] = degraded_tunnel(fresh, checks)
    if not checks["ok"]:
        # Те же адреса напрямую: отличить отказ WARP от потери связи сервером.
        checks["uplink"] = count_answers(cfg, None) >= cfg.quorum
    return checks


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
    reached = fast_answers(cfg, times)
    running = service == "active" and present
    alive = running and reached >= cfg.quorum
    trace = current_trace(cfg, state, now) if alive else ""
    if not alive and isinstance(state, dict):
        state["trace"] = {"value": "", "at": 0}
    checks = {
        "transport": "masque",
        "service": service,
        "interface": present,
        "trace": trace,
        "trace_asked": alive,
        "endpoint": endpoint,
        "received": received,
        "sent": sent,
        "reached": reached,
        "slow": slow_answers(cfg, times),
        "times": [None if value is None else round(value, 3) for value in times],
        "total": len(cfg.targets),
        "uplink": None,
        "ok": False,
        "degraded": False,
        "reason": "",
    }
    if service != "active":
        checks["reason"] = "служба туннеля MASQUE не работает"
    elif not present:
        checks["reason"] = f"служба туннеля MASQUE ещё не создала интерфейс {cfg.interface}"
    elif reached < cfg.quorum:
        checks["reason"] = probe_failure(cfg, reached, checks["slow"])
    elif trace not in ("on", "plus"):
        checks["reason"] = (
            f"проверочная страница Cloudflare отвечает warp={trace}: запрос идёт не через WARP"
            if trace
            else "проверочная страница Cloudflare через туннель не отвечает"
        )
    else:
        checks["ok"] = True
    checks["degraded"] = degraded_tunnel(running, checks)
    if not checks["ok"]:
        checks["uplink"] = count_answers(cfg, None) >= cfg.quorum
    return checks


# --- Сообщения ---


def server_note(cfg: Config) -> str:
    return f" Сервер: {cfg.server_label}." if cfg.server_label else ""


def fallback_message(cfg: Config, reason: str, recover_seconds: int, started: bool) -> str:
    head = "выход через WARP отключён" if started else "выход через WARP не включился"
    return (
        f"AWG {cfg.node}: {head}. Причина: {reason}. Зарубежный трафик выходит с собственного "
        f"адреса сервера. Выход через WARP вернётся сам, когда туннель будет исправен "
        f"{format_age(recover_seconds)} подряд.{server_note(cfg)}"
    )


def recovery_message(cfg: Config, lasted: int) -> str:
    return (
        f"AWG {cfg.node}: выход через WARP восстановлен. Перерыв длился {format_age(lasted)}: "
        f"всё это время зарубежный трафик выходил с собственного адреса сервера.{server_note(cfg)}"
    )


def setup_message(cfg: Config, problem: str) -> str:
    return (
        f"AWG {cfg.node}: выход через WARP не работает: {problem}. Зарубежный трафик выходит с "
        f"собственного адреса сервера. Исправить: kalimera-deploy --resume на ENTRY.{server_note(cfg)}"
    )


def masque_message(cfg: Config) -> str:
    return (
        f"AWG {cfg.node}: вариант WireGuard этому серверу не отвечает: включён второй протокол "
        f"WARP, MASQUE. Трафик перейдёт на WARP, когда туннель MASQUE подтвердит исправность."
        f"{server_note(cfg)}"
    )


def slow_message(cfg: Config, count: int) -> str:
    return (
        f"AWG {cfg.node}: WARP по WireGuard работает с перебоями: за час {count} раза туннель был жив, "
        f"а данные через него не шли или шли с задержкой в секунды. Включён второй протокол WARP, "
        f"MASQUE. Трафик перейдёт на WARP, когда туннель MASQUE подтвердит исправность.{server_note(cfg)}"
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
        f"на ENTRY выполните exit-path prefer {name}"
    )


def nothing_message(cfg: Config, extra: str = "") -> str:
    return (
        f"AWG {cfg.node}: {nothing_answers_text(extra)}. Сторож продолжает попытки: MASQUE - "
        f"постоянно, WireGuard - раз в {format_age(cfg.masque_retry_wireguard)}.{server_note(cfg)}"
    )


def queue_notice(state: dict, text: str, now: int) -> None:
    state["notices"] = (state["notices"] + [{"text": text, "at": now}])[-NOTICES_KEPT:]


def send_notices(cfg: Config, state: dict, now: int) -> None:
    """Отправить накопленные сообщения; неотправленные остаются до следующей проверки.

    Код возврата 3 - Telegram на сервере не настроен: это не ошибка, повторять нечего.
    """
    if not cfg.notify_command:
        state["notices"] = []
        return
    kept: list[dict] = []
    for notice in state["notices"]:
        if now - int(notice.get("at") or 0) > NOTICE_KEEP_SECONDS:
            continue
        # После первой неудачи остальные сообщения ждут следующей проверки: на
        # всю проверку у службы полторы минуты.
        if kept or run(cfg.notify_command + [str(notice["text"])], timeout=45).returncode not in (0, 3):
            kept.append(notice)
    state["notices"] = kept


# --- Переключение ---


def enter_direct(cfg: Config, state: dict, mode: str, reason: str, now: int) -> None:
    """Перевести трафик на собственный адрес сервера и записать, почему."""
    previous = state["mode"]
    lasted = now - int(state["since"])
    if remove_rules(switch_priorities(cfg)):
        flush_connections(cfg)
    state.update({"mode": mode, "since": now, "reason": reason, "healthy_since": None})
    if previous != mode:
        record_event(cfg, now, mode, reason, lasted)


def fall_back(cfg: Config, state: dict, reason: str, now: int, degraded: bool = False) -> None:
    """Отказ WARP: трафик идёт напрямую, срок возврата растёт при повторных отказах.

    degraded - туннель был жив, но данные не шли или шли с задержкой. Такие
    уходы с WARP считаются по протоколам: по ним сторож решает, не сменить ли
    протокол (choose_transport).
    """
    started = state["mode"] == "warp"
    last = state.get("last_fallback")
    if last is not None and now - int(last) <= PENALTY_WINDOW_SECONDS:
        state["recover_seconds"] = min(cfg.recover_max_seconds, int(state["recover_seconds"]) * 2)
    state["last_fallback"] = now
    if degraded and started:
        transport = str(state["transport"])
        recent = [stamp for stamp in state["degraded"].get(transport, []) if now - stamp <= PENALTY_WINDOW_SECONDS]
        state["degraded"][transport] = recent + [now]
    enter_direct(cfg, state, "direct", reason, now)
    message = fallback_message(cfg, reason, int(state["recover_seconds"]), started)
    log(message)
    # О туннеле, который не настраивается, уже ушло отдельное сообщение с этой причиной.
    if state.get("notified") != reason:
        queue_notice(state, message, now)


def switch_on(cfg: Config, state: dict, now: int) -> bool:
    """Направить трафик через WARP. False, если правила не создались."""
    ready, _changed = ensure_rules(switch_rules(cfg))
    if not ready:
        remove_rules(switch_priorities(cfg))
        return False
    previous = state["mode"]
    lasted = now - int(state["since"])
    flush_connections(cfg)
    state.update({"mode": "warp", "since": now, "reason": "", "fail": 0})
    transport_works(cfg, state)
    if previous == "direct":
        record_event(cfg, now, "warp", "туннель снова исправен", lasted)
        message = recovery_message(cfg, lasted)
        log(message)
        queue_notice(state, message, now)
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


# --- Выбор протокола туннеля ---


def set_transport(state: dict, transport: str, now: int) -> None:
    state.update({"transport": transport, "unanswered_since": now, "healthy_since": None})
    state["trace"] = {"value": "", "at": 0}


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
            remember_degradation(cfg, state)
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
    # MASQUE работает потому, что WireGuard не ответил: это сообщение остаётся в
    # силе. Отметка «ничего не отвечает» снимается: следующий такой случай - новый.
    write_word(cfg, cfg.transport_reported_file, "masque" if state["transport"] == "masque" else "")


def report_transport(cfg: Config, state: dict, fact: str, message: str, now: int) -> None:
    """Сообщить о событии с протоколами один раз; отметка в /var/lib переживает перезагрузку.

    Событий два: masque - WireGuard не ответил, включён MASQUE; nothing - не
    отвечают оба. После второго о первом сообщать уже незачем.
    """
    log(message)
    known = read_word(cfg.transport_reported_file)
    if known == fact or known == "nothing" or state["mode"] == "off":
        # Пока WARP выключен оператором, о его протоколах не сообщается.
        return
    write_word(cfg, cfg.transport_reported_file, fact)
    queue_notice(state, message, now)


def declare_nothing_answers(cfg: Config, state: dict, now: int) -> None:
    state["nothing_answers"] = True
    report_transport(cfg, state, "nothing", nothing_message(cfg, prefer_advice(cfg)), now)


def choose_transport(cfg: Config, state: dict, checks: dict, now: int) -> None:
    """Сменить протокол туннеля, когда нынешний не отвечает. Трафик при этом идёт напрямую.

    WireGuard уступает MASQUE после полного круга по серверам Cloudflare без
    ответа. MASQUE уступает WireGuard на один круг, когда туннель неисправен
    дольше заданного срока. Когда так не ответили оба, сторож остаётся на MASQUE
    и пробует WireGuard редко: MASQUE переподключается сам и серверы Cloudflare
    запросами не перебирает.

    Отдельно - перебои: протокол, который за час дважды ушёл с WARP при живом
    туннеле, уступает другому. Протокол, закреплённый оператором, не меняется.
    """
    if transport_pin(cfg):
        return
    if switch_on_degradation(cfg, state, now):
        return
    if checks.get("ok") or checks.get("uplink") is False:
        return
    if state["transport"] == "wireguard":
        # Проба WireGuard после отказа MASQUE кончается и тогда, когда WireGuard
        # отвечает на рукопожатие, а туннель всё равно неисправен: иначе сторож
        # остался бы на нём навсегда и не узнал бы, что MASQUE снова работает.
        trial_over = (
            bool(state["masque_silent"])
            and now - int(state["unanswered_since"]) >= cfg.masque_give_up
        )
        if not (nobody_answers(state) or trial_over) or not masque_available(cfg):
            return
        state.update({"wireguard_silent": True, "wireguard_tried": now, "masque_reason": "silent"})
        remember_degradation(cfg, state)
        # Следующий круг WireGuard считается с начала и идёт в обычном темпе.
        state["endpoint"].update({"steps": 0, "stale_ticks": 0})
        set_transport(state, "masque", now)
        if not state["masque_silent"]:
            report_transport(cfg, state, "masque", masque_message(cfg), now)
        elif not state["nothing_answers"]:
            declare_nothing_answers(cfg, state, now)
        return
    if now - int(state["unanswered_since"]) < cfg.masque_give_up:
        return
    state["masque_silent"] = True
    if state.get("masque_reason") == "slow":
        # MASQUE, выбранный из-за перебоев WireGuard, так и не заработал: без паузы
        # сторож через час снова ушёл бы на него с тем же сообщением.
        state["degraded_both"] = now
        state["masque_reason"] = ""
        remember_degradation(cfg, state)
    if state["wireguard_silent"] and not state["nothing_answers"]:
        declare_nothing_answers(cfg, state, now)
    if state["nothing_answers"]:
        tried = state.get("wireguard_tried")
        if tried is not None and now - int(tried) < cfg.masque_retry_wireguard:
            return
    set_transport(state, "wireguard", now)
    log(
        f"туннель MASQUE неисправен {format_age(cfg.masque_give_up)} и дольше: "
        "сторож снова пробует WireGuard, один круг по серверам Cloudflare"
    )


def recent_degraded(state: dict, transport: str, now: int) -> list[int]:
    """Уходы протокола с WARP при живом туннеле за последний час."""
    return [stamp for stamp in state["degraded"].get(transport, []) if now - stamp <= PENALTY_WINDOW_SECONDS]


def degradation_pause(cfg: Config, state: dict, now: int) -> int:
    """Сколько секунд ещё не менять протокол по перебоям: оба уже работали с ними."""
    both = state.get("degraded_both")
    if both is None:
        return 0
    return max(0, int(both) + cfg.masque_retry_wireguard - now)


def switch_on_degradation(cfg: Config, state: dict, now: int) -> bool:
    """Сменить протокол, который часто уходит с WARP при живом туннеле. True - сменён.

    Перебор серверов WireGuard тут не помогает: все адреса Cloudflare ведут на
    ближайший узел, и перегружен именно он. MASQUE - другой протокол и другие
    серверы. Если и он работает с перебоями, сторож возвращается к WireGuard и
    по перебоям протокол больше не меняет masque_retry_wireguard секунд: дальше
    действует обычное удвоение срока возврата.
    """
    if state["mode"] != "direct" or degradation_pause(cfg, state, now) > 0:
        return False
    transport = str(state["transport"])
    count = len(recent_degraded(state, transport, now))
    if count < DEGRADED_SWITCH_COUNT:
        return False
    if transport == "wireguard":
        if not masque_available(cfg):
            return False
        state["degraded"]["wireguard"] = []
        state["masque_reason"] = "slow"
        remember_degradation(cfg, state)
        state["endpoint"].update({"steps": 0, "stale_ticks": 0})
        set_transport(state, "masque", now)
        report_transport(cfg, state, "slow", slow_message(cfg, count), now)
        return True
    state["degraded"] = {name: [] for name in TRANSPORTS}
    state["degraded_both"] = now
    state["masque_reason"] = ""
    remember_degradation(cfg, state)
    set_transport(state, "wireguard", now)
    log(
        f"MASQUE тоже работает с перебоями ({count} раза за час): сторож вернулся к WireGuard и "
        f"не меняет протокол по перебоям {format_age(cfg.masque_retry_wireguard)}"
    )
    return True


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


def report_setup_problem(cfg: Config, state: dict, problem: str, now: int) -> None:
    """Сообщить один раз, что WARP не настраивается; повтор - только о новой причине."""
    known = reported_problem(cfg, state)
    if known == problem:
        # Отметка в состоянии нужна fall_back: о той же причине он не сообщает снова.
        state["notified"] = problem
        return
    remember_problem(cfg, state, problem)
    message = setup_message(cfg, problem)
    log(message)
    queue_notice(state, message, now)


def tick(cfg: Config, now: int | None = None) -> dict:
    now = int(time.time()) if now is None else now
    state = read_state(cfg, now)
    state["checked"] = now
    last = state.get("last_fallback")
    if last is not None and now - int(last) >= PENALTY_RESET_SECONDS:
        state["recover_seconds"] = cfg.recover_seconds

    profile, problem = read_profile(cfg)
    if profile is None:
        # Без регистрации туннеля нет: остаётся только прямой выход.
        if state["mode"] != "unregistered":
            enter_direct(cfg, state, "unregistered", problem, now)
        state.update({"reason": problem, "problem": problem, "checks": {}})
        report_setup_problem(cfg, state, problem, now)
        send_notices(cfg, state, now)
        write_state(cfg, state)
        return state

    transport = current_transport(cfg, state, now)
    if state["mode"] == "warp" and not tunnel_intact(cfg, transport):
        # Туннель пропал, пока нёс трафик: служба MASQUE перезапустилась, сменился
        # протокол, интерфейс удалили. Это отказ, а не повод молча создать туннель
        # заново: соединения клиентов уже пошли с другого адреса. Трафик сразу
        # переводится на прямой выход, а вернётся обычным порядком.
        fall_back(cfg, state, "туннель WARP пропал: его интерфейс создаётся заново", now)
    problem = ensure_masque(cfg, state) if transport == "masque" else ensure_tunnel(cfg, profile, state)
    state["problem"] = problem
    if problem:
        checks = {"ok": False, "reason": problem, "uplink": True}
        report_setup_problem(cfg, state, problem, now)
    else:
        remember_problem(cfg, state, "")
        checks = check_health(cfg, now, state, transport)
    state["checks"] = checks
    if checks["ok"] or checks.get("uplink") is False:
        # Туннель исправен либо сервер сам без связи: срок, после которого сторож
        # оставляет нынешний протокол, отсчитывается заново.
        state["unanswered_since"] = now

    if checks["ok"]:
        state["fail"] = 0
        if state["healthy_since"] is None:
            state["healthy_since"] = now
        if transport == "wireguard":
            # У MASQUE сервер один и в переборе не участвует: записав его, сторож
            # забыл бы сервер, на котором работал WireGuard.
            remember_endpoint(cfg, str(checks.get("endpoint") or ""))
    else:
        state["healthy_since"] = None
        # Сервер сам без связи: отказ WARP отсюда не определить, счёт не растёт.
        if checks.get("uplink") is not False:
            state["fail"] = int(state["fail"]) + 1

    if operator_off(cfg):
        if state["mode"] != "off":
            enter_direct(cfg, state, "off", "выключен командой exit-warp off", now)
            log("выход через WARP выключен оператором: зарубежный трафик выходит напрямую")
        state["fail"] = 0
    else:
        if state["mode"] in ("off", "unregistered"):
            # Оператор вернул автоматику или регистрация появилась: как после запуска.
            cause = (
                "включён командой exit-warp on"
                if state["mode"] == "off"
                else "сервер зарегистрирован в WARP"
            )
            record_event(cfg, now, "starting", cause, now - int(state["since"]))
            state.update({"mode": "starting", "since": now, "reason": "", "fail": 0})
            # О протоколах, которые не ответили, пока WARP был выключен, сторож
            # узнаёт и сообщает заново.
            state.update({"wireguard_silent": False, "masque_silent": False, "nothing_answers": False})
            state["unanswered_since"] = now
            state["healthy_since"] = now if checks["ok"] else None
        if state["mode"] == "warp":
            if state["fail"] >= cfg.fail_threshold:
                fall_back(cfg, state, checks["reason"], now, bool(checks.get("degraded")))
            else:
                # Правила могли пропасть, например при перезапуске сетевой службы.
                ready, changed = ensure_rules(switch_rules(cfg))
                if changed and ready:
                    flush_connections(cfg)
                    log("переключаемые правила маршрутизации WARP восстановлены")
        else:
            wait = int(state["recover_seconds"]) if state["mode"] == "direct" else cfg.start_seconds
            healthy_for = now - int(state["healthy_since"]) if state["healthy_since"] is not None else -1
            if checks["ok"] and healthy_for >= wait:
                if not switch_on(cfg, state, now):
                    state["problem"] = "переключаемые правила маршрутизации WARP не создаются"
            elif state["mode"] == "starting" and state["fail"] >= cfg.fail_threshold:
                fall_back(cfg, state, checks["reason"], now)

    if state["mode"] != "warp":
        # Вне режима WARP переключаемых правил быть не должно ни при каких сбоях.
        remove_rules(switch_priorities(cfg))
        # Без связи у самого сервера молчание Cloudflare ничего не значит: круг
        # по серверам не считается, иначе обрыв связи увёл бы туннель на MASQUE.
        if transport == "wireguard" and not problem and checks.get("uplink") is not False:
            rotate_endpoint(cfg, profile, state, checks.get("handshake_age"))
        choose_transport(cfg, state, checks, now)
    send_notices(cfg, state, now)
    write_state(cfg, state)
    return state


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
    """Каким протоколом держится туннель WARP и что не ответило."""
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
            return [("Протокол WARP", "MASQUE, запасной: WireGuard работал с перебоями", "INFO")]
        if state.get("masque_reason") == "operator":
            return [(
                "Протокол WARP",
                "MASQUE, выбран командой exit-warp transport; сам на WireGuard сторож не вернётся, "
                "пока MASQUE работает",
                "INFO",
            )]
        return [("Протокол WARP", "MASQUE, запасной: WireGuard не отвечает", "INFO")]
    if state.get("masque_silent"):
        return [("Протокол WARP", "WireGuard, пробуется снова: MASQUE не отвечает", "WARN")]
    pause = degradation_pause(cfg, state, now) if isinstance(state.get("degraded"), dict) else 0
    if pause:
        return [(
            "Протокол WARP",
            f"WireGuard; MASQUE тоже работал с перебоями, протокол не меняется ещё {format_age(pause)}",
            "WARN",
        )]
    return [("Протокол WARP", "WireGuard", "")]


def state_rows(cfg: Config, state: dict, now: int) -> list[tuple[str, str, str]]:
    level, text = exit_text(state)
    mode = state["mode"]
    rows = [("Выход в интернет", f"{text} · {format_age(now - int(state['since']))}", level)]
    if mode in ("direct", "unregistered") and state.get("reason"):
        rows.append(("Причина", str(state["reason"]), "WARN"))
    if mode != "unregistered":
        rows += transport_rows(cfg, state, now)
    if mode in ("direct", "starting") and nobody_answers(state):
        rows.append((
            "Серверы Cloudflare",
            f"ни один из {state['endpoint']['count']} не ответил на рукопожатие: хостер не пропускает "
            f"ответы на UDP-порт {cfg.listen_port} либо Cloudflare не отвечает адресу этого сервера "
            "(docs/exit-warp.md)",
            "WARN",
        ))
    if mode == "direct":
        wait = int(state["recover_seconds"])
        since = state.get("healthy_since")
        progress = f"исправен {format_age(now - int(since))}" if since is not None else "сейчас не исправен"
        rows.append(("Возврат на WARP", f"сам, когда туннель исправен {format_age(wait)} подряд; {progress}", ""))
    elif mode == "starting":
        rows.append(("Включение", f"когда туннель исправен {format_age(cfg.start_seconds)} подряд", ""))
    elif mode == "off":
        rows.append(("Включить", "exit-warp on", ""))
    elif mode == "unregistered":
        rows.append(("Регистрация", "повторяется при каждом kalimera-deploy --resume на ENTRY", ""))
    if mode == "warp" and int(state.get("fail") or 0) > 0:
        rows.append((
            "Неудачных проверок",
            f"{state['fail']} подряд из {cfg.fail_threshold} до перехода на прямой выход",
            "WARN",
        ))
    rows.append((
        "Что идёт через WARP",
        "трафик клиентов каскада" + (" и запросы резолвера EXIT" if cfg.resolver_user else "")
        + "; трафик самого сервера - всегда напрямую",
        "",
    ))
    if is_stale(state, now):
        rows.append(("Сторож", f"{stale_text(state)}: sudo systemctl status kalimera-exit-warp.timer", "FAIL"))
    else:
        rows.append(("Последняя проверка", f"{format_age(now - int(state['checked']))} назад", ""))
    return rows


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


def status_lines(cfg: Config, state: dict, now: int) -> list[str]:
    """exit-warp status без оформления: в файл, по конвейеру и другим программам."""
    lines = [f"{label}: {value}" for label, value, _status in state_rows(cfg, state, now)]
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
    if mode == "warp":
        return level, label + text, f"без перерыва {format_age(now - int(state['since']))}", ""
    if mode == "off":
        return level, label + text, since, "включить на этом сервере: exit-warp on"
    if mode == "starting":
        return level, label + text, since, ""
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
    return level, label + text, since + reason, hint


def status_screen(cfg: Config, state: dict, now: int, ui: KalimeraUi) -> list[str]:
    """exit-warp status для терминала: разделы и итог внизу."""
    out = ui.header("выход через WARP", cfg.node)
    out += ui.section("СОСТОЯНИЕ") + ui.rows(state_rows(cfg, state, now), label_width=22)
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


def command_status(cfg: Config, args: argparse.Namespace) -> int:
    now = int(time.time())
    state = read_state(cfg, now)
    if args.json:
        print(json.dumps(
            {
                "operator": "off" if operator_off(cfg) else "auto",
                "transport_pin": transport_pin(cfg) or "auto",
                "state": state,
            },
            ensure_ascii=False,
        ))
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
    rows = check_rows(cfg, {"checks": checks, "problem": ""})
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
    write_operator(cfg, off)
    state = tick(cfg)
    if off:
        print(
            "Выход через WARP выключен: зарубежный трафик выходит с собственного адреса "
            "сервера, пока не выполнена команда exit-warp on."
        )
    elif state["mode"] == "warp":
        print("Выход через WARP включён: зарубежный трафик идёт через WARP.")
    else:
        print(
            "Автоматика включена: трафик перейдёт на WARP, когда туннель будет исправен "
            f"{format_age(cfg.start_seconds)} подряд. Состояние: exit-warp status."
        )
    return 0


def command_transport(cfg: Config, choice: str) -> int:
    """Закрепить протокол WARP или вернуть его автоматический выбор.

    Если трафик идёт через WARP другим протоколом, он на время смены уходит на
    прямой выход и возвращается, когда новый туннель исправен start_seconds
    подряд: смену выбрал оператор, это не отказ, и срок возврата не растёт.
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
            "Протокол WARP выбирается автоматически: сторож переходит на MASQUE, когда WireGuard "
            "не отвечает или работает с перебоями. Состояние: exit-warp status."
        )
        return 0
    state = read_state(cfg, now)
    title = TRANSPORT_TITLES[choice]
    if state["transport"] == choice:
        print(f"Протокол WARP закреплён: {title}. Сейчас работает он же, ничего не меняется.")
        return 0
    if state["mode"] in ("warp", "direct"):
        # Из режима отказа - тоже как после запуска: ждать удвоенный срок возврата
        # незачем, туннель другого протокола - новый.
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
            f"Протокол WARP закреплён: {title}. Трафик пойдёт через WARP, когда туннель будет "
            f"исправен {format_age(cfg.start_seconds)} подряд; до тех пор - напрямую. "
            "Состояние: exit-warp status."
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
    commands.add_parser("on", help="вернуть автоматический выход через WARP")
    commands.add_parser("off", help="выходить напрямую, пока не выполнена команда on")
    transport = commands.add_parser("transport", help="закрепить протокол WARP или вернуть автоматический выбор")
    transport.add_argument("choice", choices=["wireguard", "masque", "auto"])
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
        return command_operator(cfg, args.command == "off")


if __name__ == "__main__":
    raise SystemExit(main())
