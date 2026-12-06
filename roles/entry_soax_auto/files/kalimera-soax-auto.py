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
программа последней записала у SOAX.
"""

from __future__ import annotations

import argparse
import calendar
import fcntl
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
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
# Сколько секунд проверка сторожа RU-прокси считается свежей: он работает раз в
# 10 секунд, файл старше значит, что сторож остановлен.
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


class ApiBudgetError(ApiError):
    """Обращений к API за одну проверку больше, чем разрешено."""

    def __init__(self) -> None:
        super().__init__(-1, "лимит обращений к API за одну проверку исчерпан")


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

    def __repr__(self) -> str:  # ключ не должен попасть в вывод даже случайно
        return f"SoaxApi(base={self.base!r}, calls={self.calls})"

    def fingerprint(self, login: dict | None) -> str:
        """Отпечаток входа в SOAX (см. login_fingerprint); ключ не покидает клиент."""
        return login_fingerprint(self._key, login)

    @property
    def calls_left(self) -> int:
        return max(0, self.max_calls - self.calls)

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
            self.calls += 1
            try:
                status, answer_headers, payload = self.transport(method, url, headers, data, self.timeout)
            except (urllib.error.URLError, OSError, ValueError) as error:
                reason = getattr(error, "reason", error)
                raise ApiError(0, f"нет связи с API SOAX: {type(reason).__name__}") from None
            if status == 429 and attempt == 1:
                # Ограничение частоты: подождать, сколько просит SOAX, и повторить один раз.
                self.sleep(min(retry_after(answer_headers) or 1.0, 10.0))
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
                raise ApiError(status, "ответ не в формате JSON") from None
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
    if now - mtime > WATCH_FRESH_SECONDS:
        return {"state": "unknown", "failures": failures, "mtime": mtime, "why": "сторож давно не проверял прокси"}
    state = "failing" if failures >= cfg.watch_failures else "ok"
    return {"state": state, "failures": failures, "mtime": mtime, "why": ""}


class ProbeError(Exception):
    def __init__(self, kind: str, why: str) -> None:
        super().__init__(why)
        self.kind = kind
        self.why = why


def _read_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ProbeError("node", "прокси закрыл соединение")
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
                if _read_exact(sock, 2)[1] != 0:
                    raise ProbeError("auth", "SOAX не принял имя сессии или пароль пакета")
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
        except (OSError, ssl.SSLError, ValueError) as error:
            raise ProbeError("node", f"через узел сессии проверка не прошла: {type(error).__name__}") from None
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
    """
    for index in range(start, len(chain)):
        body = {"ruleset": level_ruleset(cfg, chain[index], clear=True), **(extra or {})}
        try:
            answer = api.update_session(str(session["id"]), body)
        except ApiBudgetError:
            raise
        except ApiError as error:
            if error.status == 404:
                raise SessionGone(index) from None
            if not is_no_node(error):
                raise
            continue
        applied(state, index, now)
        return answer, index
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
    if cached.get("at") is None or now - int(cached["at"]) >= cfg.package_check_interval:
        info = api.package(cfg.package_id)
        left = info.get("traffic_left")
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

    if not reasons:
        state["rotated_level"] = None
        state["exhausted"] = False
        state["exhausted_rotate_at"] = None
        state["blocked"] = None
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
        state["rotated_level"] = level
        if level + 1 >= len(chain):
            state["exhausted_rotate_at"] = now
        return rotate(cfg, api, state, session, reason, now, level)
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
        state["exhausted_rotate_at"] = now
        return rotate(cfg, api, state, session, f"все уровни перепробованы: {reason}", now, level)
    state["note"] = (
        "все уровни перепробованы; следующий новый адрес через "
        f"{format_age(cfg.rotate_cooldown - (now - since))}"
    )
    return session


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
    state["upgrade"] = {"from": level, "at": now}
    try:
        answer = api.update_session(str(session["id"]), {"ruleset": level_ruleset(cfg, chain[0], clear=True)})
    except ApiBudgetError:
        raise
    except ApiError as error:
        if error.status == 404:
            raise SessionGone(level) from None
        if not is_no_node(error):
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


def run_cycle(
    cfg: Config, api: SoaxApi, now: int | None = None, watch: dict | None = None, action: str = "", probe=None
) -> dict:
    """Одна проверка: найти или создать сессию, оценить, сделать одно действие.

    action == "rotate": по команде владельца попросить новый адрес на том же уровне.
    """
    now = int(time.time()) if now is None else now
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

    Выключение (disable): см. choose_disable.
    """
    if ready and not disable:
        return {"login": "session", "login_reason": "вход в сессию проверен"}
    if not on_some_session(live) and not disable:
        answer = choose_outside_session(legacy, live, probe, override)
        log(f"deploy: вход sing-box - {answer['login']}: {answer['login_reason']}")
        return answer
    if not on_some_session(live):
        return {"login": "legacy", "login_reason": "sing-box не входит в сессию SOAX: прежний вход RU-прокси"}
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
    return time.strftime("%m-%d %H:%M UTC", time.gmtime(int(stamp)))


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
    level_, check, value, hint = summary(cfg, state, now)
    lines.append(f"Итог: {level_} {check}" + (f"; {value}" if value else ""))
    return lines


def status_screen(cfg: Config, state: dict, now: int, ui: KalimeraUi) -> list[str]:
    out = ui.header("автонастройка SOAX", "ENTRY")
    out += ui.section("СЕССИЯ") + ui.rows(state_rows(cfg, state, now), label_width=18)
    out += ui.section("ИЗМЕНЕНИЯ") + ui.rows(change_rows(cfg, state, now), label_width=18)
    out += ui.section("API И ТРАФИК") + ui.rows(api_rows(cfg, state, now), label_width=18)
    headers, rows = level_table(cfg, state)
    out += ui.section("УРОВНИ", "от точного к широкому") + ui.table(headers, rows)
    level, check, value, hint = summary(cfg, state, now)
    box: list = [value] if value else []
    if hint:
        box.append(f"→ {hint}")
    return out + [""] + ui.box(level, check, box)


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
            "stale": is_stale(cfg, state, now), "state": state,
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
