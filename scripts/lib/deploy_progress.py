"""Ход deploy: проценты выполнения и приблизительное время до конца.

Deploy - это несколько запусков ansible-playbook подряд (этапы). Установщик
знает их порядок и ведёт общий счёт, а внутри этапа счёт ведёт плагин обратного
вызова Ansible (scripts/callback_plugins/kalimera_progress.py): только он видит,
какая задача выполняется. Здесь лежит то, что нужно обоим, и ничего от Ansible:
расчёты проверяются обычными тестами.

Откуда берётся оценка времени:

1. журнал прошлого deploy на этом же управляющем компьютере (сколько длилась
   каждая задача и каждый этап);
2. если журнала нет - образец из репозитория (deploy_timing_baseline.json),
   когда он есть;
3. иначе - грубые веса по виду задачи и длительность этапа по умолчанию.

Первый deploy на новом компьютере идёт по пунктам 2-3, поэтому его оценка
приблизительна и уточняется на ходу по фактической скорости. Журнал не содержит
секретов: только названия задач и секунды.
"""

from __future__ import annotations

import collections
import json
import os
import secrets
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

PROFILE_VERSION = 1
PROFILE_NAME = "deploy-timing.json"
BASELINE_PATH = Path(__file__).resolve().parent / "deploy_timing_baseline.json"
PLUGIN_NAME = "kalimera_progress"
PLUGIN_DIR = Path(__file__).resolve().parents[1] / "callback_plugins"

# Имена переменных окружения, которыми установщик передаёт плагину место этапа
# в общем deploy.
ENV_STAGE = "KALIMERA_PROGRESS_STAGE"
ENV_LABEL = "KALIMERA_PROGRESS_LABEL"
ENV_BEFORE = "KALIMERA_PROGRESS_BEFORE"
ENV_BUDGET = "KALIMERA_PROGRESS_BUDGET"
ENV_AFTER = "KALIMERA_PROGRESS_AFTER"
ENV_ELAPSED = "KALIMERA_PROGRESS_ELAPSED"
ENV_FLOOR = "KALIMERA_PROGRESS_FLOOR"
ENV_PROFILE = "KALIMERA_PROGRESS_PROFILE"
ENV_GROUPS = "KALIMERA_PROGRESS_GROUPS"
ENV_INTERVAL = "KALIMERA_PROGRESS_INTERVAL"
# KALIMERA_PROGRESS=0 выключает строки о ходе deploy.
ENV_SWITCH = "KALIMERA_PROGRESS"
# KALIMERA_DEPLOY_VIEW=plain оставляет прежний вид: вывод Ansible идёт в терминал
# как есть, а ход deploy печатается строками в его потоке. Прежнее имя
# переключателя, KALIMERA_PROGRESS_FOOTER=0, действует так же.
ENV_VIEW = "KALIMERA_DEPLOY_VIEW"
ENV_FOOTER = "KALIMERA_PROGRESS_FOOTER"
# Файл, в который плагин пишет события для экрана хода deploy (строки JSON).
ENV_EVENTS = "KALIMERA_PROGRESS_EVENTS"
# Каталог журналов deploy вместо /run/kalimera-deploy: нужен тестам.
ENV_LOG_DIR = "KALIMERA_DEPLOY_LOG_DIR"

# ansible-core 2.19-2.21 при каждом запуске подключает из cryptography ключи DSA,
# а cryptography 51 печатает на это предупреждение в stderr. Две его строки шли в
# журнал deploy, а когда шаг не мог начаться, занимали на экране место причины
# ошибки. Фильтр снимает одно это сообщение одного модуля Ansible: остальные
# предупреждения Python видны как раньше. Класс назван UserWarning: класс из
# cryptography интерпретатор по имени из PYTHONWARNINGS загрузить не может и
# такой фильтр отбрасывает. Та же строка стоит в ./deploy.
ANSIBLE_DSA_WARNING_FILTER = (
    "ignore:DSA is deprecated and support will be removed:UserWarning:ansible._internal._ssh._ssh_agent"
)


def quiet_ansible_dsa_warning(env) -> None:
    """Добавить фильтр в PYTHONWARNINGS окружения env; заданное владельцем остаётся."""
    filters = [item for item in str(env.get("PYTHONWARNINGS", "")).split(",") if item.strip()]
    if ANSIBLE_DSA_WARNING_FILTER not in filters:
        filters.append(ANSIBLE_DSA_WARNING_FILTER)
    env["PYTHONWARNINGS"] = ",".join(filters)


# Как часто строка о ходе печатается в поток вывода, когда экрана нет (вывод идёт
# в файл или через tee) и в журнал deploy, секунды.
LINE_INTERVAL_SECONDS = 15.0
# Как часто плагин сообщает экрану процент и остаток времени.
EVENT_INTERVAL_SECONDS = 1.0
# Как часто установщик читает события и перерисовывает экран.
VIEW_INTERVAL_SECONDS = 0.25
# В меньшем терминале экран не помещается: остаётся прежний вывод.
VIEW_MIN_ROWS = 12
VIEW_MIN_COLUMNS = 60
# Сколько последних изменений и ошибок помнит экран и сколько журналов остаётся.
VIEW_EVENTS_KEPT = 8
LOGS_KEPT = 3
# Название раздела и задачи на экране не обрезается, а переносится. Больше
# стольких строк оно не занимает: самое длинное название задачи в проекте (105
# знаков с ролью) входит в три строки и на терминале в 60 столбцов.
VIEW_PLAY_ROWS = 2
VIEW_TASK_ROWS = 3
# В терминале уже этого экран не рисуется: строка шире окна сбила бы счёт строк
# при перерисовке. Остаётся одна строка с процентом и шагом.
VIEW_NARROW_COLUMNS = 49

# Длительность этапов по умолчанию, секунды: только для первого deploy, пока нет
# ни журнала, ни образца. Повторное применение, проверка и запуск мониторинга
# измерены на работающем каскаде из четырёх серверов (12 мин, 5 с и 3 с);
# установка серверов и аудит на настоящих серверах ещё не измерялись.
DEFAULT_STAGE_SECONDS = {
    "audit.yml": 30,
    "install:site.yml": 1200,
    "apply:site.yml": 720,
    "verify.yml": 10,
    "finalize-monitoring.yml": 5,
    "terminal.yml": 60,
    "entry.yml": 240,
}
DEFAULT_OTHER_STAGE_SECONDS = 120
# Завершение после последнего этапа: возврат таймеров APT и копия состояния.
TAIL_SECONDS = 30

STAGE_TITLES = {
    "audit.yml": "аудит серверов",
    "install:site.yml": "установка серверов",
    "apply:site.yml": "настройка серверов",
    "verify.yml": "проверка каскада",
    "finalize-monitoring.yml": "запуск мониторинга",
    "front.yml": "настройка FRONT",
    "terminal.yml": "оформление терминала",
    "entry.yml": "настройка ENTRY",
    "entry-move.yml": "связь с новым адресом ENTRY",
}

# Вес задачи без журнала, секунды, по виду модуля. Хосты одной задачи работают
# параллельно, поэтому число серверов вес не умножает.
MODULE_WEIGHTS = {
    "apt": 20.0,
    "apt_repository": 8.0,
    "package_facts": 4.0,
    "get_url": 6.0,
    "unarchive": 4.0,
    "setup": 4.0,
    "gather_facts": 4.0,
    "service_facts": 4.0,
    "wait_for": 6.0,
    "wait_for_connection": 6.0,
    "command": 2.5,
    "shell": 2.5,
    "script": 2.5,
    "include_tasks": 3.0,
    "include_role": 3.0,
    "import_tasks": 3.0,
    "import_role": 3.0,
    "assert": 0.3,
    "set_fact": 0.3,
    "debug": 0.3,
    "fail": 0.3,
    "meta": 0.3,
    "include_vars": 0.3,
}
DEFAULT_MODULE_WEIGHT = 1.5
# Задача, которой в журнале прошлого deploy нет: в прошлый раз она не выполнялась
# (другая роль сервера, выключенная функция) либо появилась только что.
UNSEEN_TASK_WEIGHT = 0.2
# Самые долгие задачи первой установки: пакеты базовой системы и пакеты
# AmneziaWG, при установке которых собирается модуль ядра. Названы поимённо:
# признак вроде «DKMS в названии» захватывал и быстрые проверки.
NAMED_WEIGHTS = (
    ("Установка выбранных версий пакетов AmneziaWG", 120.0),
    ("Сборка DKMS-модулей для текущего ядра", 60.0),
    ("Установка: базовая система", 60.0),
)


def enabled(environment: dict[str, str] | None = None) -> bool:
    env = os.environ if environment is None else environment
    return str(env.get(ENV_SWITCH, "1")).strip().lower() not in ("0", "no", "off", "false")


def stage_kind(playbook: str, extra_vars: dict[str, object] | None = None) -> str:
    """Вид этапа по имени playbook: от него зависят журнал и оценка времени.

    site.yml с подготовкой APT - первая установка серверов: ставятся пакеты и
    собирается модуль ядра. Без неё - повторное применение, оно в разы короче.
    """
    name = Path(str(playbook)).name
    if name == "site.yml":
        prepare = (extra_vars or {}).get("awg_prepare_apt")
        return ("install:" if prepare is True else "apply:") + name
    return name


def stage_title(kind: str) -> str:
    return STAGE_TITLES.get(kind, Path(kind.split(":")[-1]).stem)


def module_weight(action: str, name: str = "") -> float:
    """Вес задачи без журнала: по модулю, а для нескольких долгих задач - по названию."""
    for fragment, weight in NAMED_WEIGHTS:
        if fragment in (name or ""):
            return weight
    module = str(action or "").rsplit(".", 1)[-1]
    return MODULE_WEIGHTS.get(module, DEFAULT_MODULE_WEIGHT)


def format_duration(seconds: float) -> str:
    """Длительность словами: «40 с», «7 мин», «1 ч 05 мин»."""
    seconds = max(0, int(round(seconds)))
    if seconds < 60:
        return f"{seconds} с"
    minutes = (seconds + 30) // 60
    if minutes < 60:
        return f"{minutes} мин"
    return f"{minutes // 60} ч {minutes % 60:02d} мин"


def format_remaining(seconds: float) -> str:
    """Оценка остатка: округлена, чтобы не изображать точность, которой нет."""
    if seconds < 45:
        return "меньше минуты"
    return "около " + format_duration(seconds)


def load_profile(path: Path | None) -> dict:
    """Журнал времени deploy; при любой ошибке - пустой: оценка пойдёт по умолчаниям."""
    empty = {"version": PROFILE_VERSION, "stages": {}}
    if path is None:
        return empty
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return empty
    if not isinstance(document, dict) or document.get("version") != PROFILE_VERSION:
        return empty
    stages = document.get("stages")
    if not isinstance(stages, dict):
        return empty
    clean: dict[str, dict] = {}
    for kind, record in stages.items():
        if not isinstance(record, dict):
            continue
        tasks = record.get("tasks")
        seconds = record.get("seconds")
        clean[str(kind)] = {
            "seconds": float(seconds) if isinstance(seconds, (int, float)) and seconds > 0 else None,
            "tasks": {
                str(key): float(value)
                for key, value in (tasks.items() if isinstance(tasks, dict) else [])
                if isinstance(value, (int, float)) and value >= 0
            },
        }
    return {"version": PROFILE_VERSION, "stages": clean}


def save_stage(path: Path | None, kind: str, seconds: float, tasks: dict[str, float]) -> bool:
    """Записать измеренный этап в журнал. Ошибка записи deploy не останавливает."""
    if path is None:
        return False
    path = Path(path)
    document = load_profile(path)
    document["stages"][kind] = {
        "seconds": round(float(seconds), 1),
        "tasks": {key: round(float(value), 2) for key, value in tasks.items()},
        "recorded": time.strftime("%Y-%m-%d", time.gmtime()),
    }
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(
            json.dumps(document, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8"
        )
        os.replace(temporary, path)
    except OSError:
        try:
            temporary.unlink()
        except OSError:
            pass
        return False
    return True


def stage_record(kind: str, profile: dict, baseline: dict | None = None) -> dict | None:
    """Запись этапа: из журнала этого компьютера, иначе из образца репозитория."""
    for source in (profile, baseline or {}):
        record = (source.get("stages") or {}).get(kind)
        if isinstance(record, dict) and (record.get("tasks") or record.get("seconds")):
            return record
    return None


def stage_seconds(kind: str, profile: dict, baseline: dict | None = None) -> float:
    record = stage_record(kind, profile, baseline)
    if record and record.get("seconds"):
        return float(record["seconds"])
    return float(DEFAULT_STAGE_SECONDS.get(kind, DEFAULT_OTHER_STAGE_SECONDS))


class PlannedTask(NamedTuple):
    """Задача этапа, известная до его начала: ключ журнала, модуль и название."""

    key: str
    action: str
    name: str
    # Задача ветки rescue либо play, для которого в inventory нет серверов: в
    # обычном deploy не выполняется и в оценку не входит.
    idle: bool = False


def task_keys(names: list[tuple[str, str]]) -> list[str]:
    """Ключи журнала для задач по порядку: play, название и номер повтора.

    Одинаково названные задачи одного play различаются номером: порядок задач
    между запусками один и тот же.
    """
    seen: dict[tuple[str, str], int] = {}
    keys: list[str] = []
    for play, name in names:
        index = seen.get((play, name), 0)
        seen[(play, name)] = index + 1
        keys.append(f"{play} | {name} #{index}")
    return keys


class StageTimeline:
    """Положение внутри этапа: сколько ожидаемых секунд уже позади.

    Вес задачи - её длительность в прошлом deploy, а без журнала - вес по виду
    модуля. Положение не убывает: задача, начавшаяся позже по плану, сдвигает
    его вперёд на всё, что стояло перед ней, включая пропущенное.
    """

    def __init__(self, tasks: list[PlannedTask], record: dict | None = None) -> None:
        known = (record or {}).get("tasks") or {}
        weights: list[float] = []
        for task in tasks:
            if task.idle:
                weights.append(0.0)
            elif known:
                weights.append(float(known.get(task.key, UNSEEN_TASK_WEIGHT)))
            else:
                weights.append(module_weight(task.action, task.name))
        self.tasks = list(tasks)
        self.weights = weights
        self.offsets: list[float] = []
        total = 0.0
        for weight in weights:
            self.offsets.append(total)
            total += weight
        self.total = total
        self.from_history = bool(known)
        self.index = -1
        self.started_at = 0.0
        self.durations: dict[str, float] = {}
        self.finished = False

    def start(self, index: int, now: float) -> None:
        """Началась задача плана с номером index."""
        if index <= self.index or not 0 <= index < len(self.tasks):
            return
        self._close(now)
        self.index = index
        self.started_at = now

    def finish(self, now: float) -> None:
        self._close(now)
        self.finished = True

    def _close(self, now: float) -> None:
        if 0 <= self.index < len(self.tasks):
            key = self.tasks[self.index].key
            self.durations[key] = self.durations.get(key, 0.0) + max(0.0, now - self.started_at)

    def done(self, now: float) -> float:
        """Ожидаемые секунды позади, включая выполненную часть текущей задачи."""
        if self.finished:
            return self.total
        if self.index < 0:
            return 0.0
        inside = min(max(0.0, now - self.started_at), self.weights[self.index])
        return self.offsets[self.index] + inside

    def fraction(self, now: float) -> float:
        if self.finished:
            return 1.0
        if self.total <= 0:
            return 0.0
        return min(1.0, self.done(now) / self.total)


class Estimate(NamedTuple):
    percent: int
    elapsed: float
    remaining: float


def estimate(
    fraction: float,
    stage_elapsed: float,
    *,
    before: float,
    budget: float,
    after: float,
    elapsed_before: float = 0.0,
    floor: int = 0,
) -> Estimate:
    """Общий процент deploy и время до конца по положению внутри этапа.

    before, budget и after - ожидаемые секунды этапов до текущего, текущего и
    после него. Процент считается по этим долям и потому не убывает между
    этапами. Остаток текущего этапа сначала берётся из ожидаемой длительности, а
    по мере выполнения - из фактической скорости: на середине этапа ей уже
    верят полностью.
    """
    fraction = min(1.0, max(0.0, fraction))
    whole = before + budget + after
    share = (before + fraction * budget) / whole if whole > 0 else 1.0
    percent = max(int(floor), min(99, int(share * 100)))
    if fraction >= 1.0:
        stage_left = 0.0
    elif fraction < 0.05 or stage_elapsed < 15:
        stage_left = (1.0 - fraction) * budget
    else:
        trust = min(1.0, fraction / 0.5)
        pace = stage_elapsed / fraction
        stage_left = (1.0 - fraction) * (trust * pace + (1.0 - trust) * budget)
    return Estimate(percent, elapsed_before + stage_elapsed, stage_left + after)


def progress_line(label: str, value: Estimate) -> str:
    parts = [f"Выполнено {value.percent}%"]
    if label:
        parts.append(label)
    parts.append(f"прошло {format_duration(value.elapsed)}")
    parts.append(f"осталось {format_remaining(value.remaining)}")
    return " · ".join(parts)


def format_clock(seconds: float) -> str:
    """Время для закреплённой строки: «07:12», от часа - «1:07:12». Идёт посекундно."""
    seconds = max(0, int(seconds))
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    return f"{hours}:{minutes:02d}:{seconds:02d}" if hours else f"{minutes:02d}:{seconds:02d}"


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


# --- Экран хода deploy ---
#
# В терминале шаг deploy показывается экраном, который перерисовывается на месте:
# шаги с отметками, текущая задача, счёт по серверам, последние изменения и общая
# шкала. В терминал при этом пишет только установщик. Вывод ansible-playbook идёт
# в файл журнала, а события (началась задача, сервер ответил) плагин передаёт
# через отдельный файл. Раньше строку о ходе рисовал сам процесс Ansible поверх
# собственного вывода и полагался на область прокрутки терминала: там, где
# терминал её не удерживал, строка размножалась и налезала на текст задач.


def switched_off(value: object) -> bool:
    return str(value).strip().lower() in ("0", "no", "off", "false", "plain")


def live_view_supported(stream, environment: dict[str, str] | None = None) -> bool:
    """Показывать ли экран: вывод идёт в настоящий терминал подходящего размера."""
    env = os.environ if environment is None else environment
    if switched_off(env.get(ENV_VIEW, "1")) or switched_off(env.get(ENV_FOOTER, "1")):
        return False
    if env.get("TERM", "dumb") in ("", "dumb"):
        return False
    try:
        if not stream.isatty():
            return False
        size = os.get_terminal_size(stream.fileno())
    except (AttributeError, OSError, ValueError):
        return False
    return size.lines >= VIEW_MIN_ROWS and size.columns >= VIEW_MIN_COLUMNS


def log_directory_candidates(environment: dict[str, str] | None = None) -> list[Path]:
    """Где может лежать каталог журналов deploy, по порядку предпочтения."""
    env = os.environ if environment is None else environment
    candidates: list[Path] = []
    if env.get(ENV_LOG_DIR):
        candidates.append(Path(env[ENV_LOG_DIR]))
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        candidates.append(Path("/run/kalimera-deploy"))
    owner = os.getuid() if hasattr(os, "getuid") else 0
    candidates.append(Path(tempfile.gettempdir()) / f"kalimera-deploy-{owner}")
    return candidates


def owned_directory(path: Path, private: bool = False) -> bool:
    """Каталог (не ссылка) принадлежит этому пользователю; private - и закрыт от других.

    Запасной каталог в /tmp мог заранее создать другой пользователь или оставить
    там ссылку: root не должен ни писать туда журналы, ни менять права по ссылке.
    """
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        return False
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        return False
    return not (private and hasattr(os, "geteuid") and info.st_mode & 0o077)


def log_directory(environment: dict[str, str] | None = None) -> Path | None:
    """Каталог журналов deploy: в памяти (/run), доступен только владельцу."""
    for path in log_directory_candidates(environment):
        try:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not owned_directory(path):
                continue
            os.chmod(path, 0o700)
            return path
        except OSError:
            continue
    return None


def new_log_file(directory: Path) -> Path | None:
    """Новый файл журнала; от прежних запусков остаются последние LOGS_KEPT."""
    try:
        old = sorted(directory.glob("deploy-*.log"))
        for stale in old[: max(0, len(old) - LOGS_KEPT + 1)]:
            stale.unlink()
        path = directory / f"deploy-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}.log"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        return path
    except OSError:
        return None


RESULT_WORDS = {
    "changed": ("изменено", "INFO"),
    "failed": ("ошибка", "FAIL"),
    "unreachable": ("недоступен", "FAIL"),
    "ignored": ("ошибка пропущена", "OFF"),
}


class StageView:
    """Состояние одного шага deploy для экрана; собирается из событий плагина."""

    def __init__(
        self,
        titles: list[str],
        index: int,
        done_seconds: list[float | None],
        *,
        percent: int = 0,
        elapsed_before: float = 0.0,
        log_path: Path | None = None,
        clock=time.monotonic,
        wall=time.strftime,
    ) -> None:
        self.titles = list(titles)
        self.index = index
        self.done_seconds = list(done_seconds)
        self.percent = percent
        self.elapsed_before = elapsed_before
        self.log_path = log_path
        self.clock = clock
        self.wall = wall
        self.started = clock()
        self.remaining: float | None = None
        self.play = ""
        self.role = ""
        self.task = ""
        self.hosts: dict[str, dict[str, int]] = {}
        self.events: collections.deque = collections.deque(maxlen=VIEW_EVENTS_KEPT)
        self.failure: dict[str, str] | None = None
        # Высота блоков с переносом строк на экране только растёт: иначе строки
        # под ними прыгали бы вверх и вниз на каждой задаче и каждом событии.
        self.play_rows = 1
        self.task_rows = 1
        self.event_rows = 0

    def stage_seconds(self) -> float:
        return max(0.0, self.clock() - self.started)

    def apply(self, event: dict) -> None:
        kind = event.get("e")
        if kind == "play":
            self.play = str(event.get("name") or "")
        elif kind == "task":
            name = str(event.get("name") or "")
            self.role, _, task = name.rpartition(" : ")
            self.task = task or name
        elif kind == "progress":
            try:
                self.percent = max(self.percent, min(99, int(event.get("percent", 0))))
                self.remaining = float(event["remaining"]) if event.get("remaining") is not None else None
            except (TypeError, ValueError):
                pass
        elif kind == "result":
            host = str(event.get("host") or "?")
            status = str(event.get("status") or "ok")
            counts = self.hosts.setdefault(host, {"ok": 0, "changed": 0, "skipped": 0, "failed": 0})
            if status in ("failed", "unreachable"):
                counts["failed"] += 1
                self.failure = {
                    "host": host,
                    "task": str(event.get("task") or self.task),
                    "message": str(event.get("message") or ""),
                    "status": status,
                }
            elif status == "skipped":
                counts["skipped"] += 1
            else:
                counts["ok"] += 1
                if status == "changed":
                    counts["changed"] += 1
            if status in RESULT_WORDS:
                self.events.append(
                    (self.wall("%H:%M:%S"), host, status, str(event.get("task") or self.task))
                )

    def changed_total(self) -> int:
        return sum(counts["changed"] for counts in self.hosts.values())

    # Строки экрана.

    def _step_lines(self, ui: KalimeraUi, compact: bool) -> list[str]:
        lines = []
        for number, title in enumerate(self.titles):
            if compact and number != self.index:
                continue
            label = f"{number + 1}  {title}"
            if number < self.index:
                seconds = self.done_seconds[number] if number < len(self.done_seconds) else None
                took = format_duration(seconds) if seconds is not None else ""
                lines.append(f"  {ui.paint('✓', 'OK')} {label.ljust(34)} {ui.paint(took, 'muted')}")
            elif number == self.index:
                took = format_clock(self.stage_seconds())
                lines.append(
                    f"  {ui.paint('▶', 'title')} {ui.paint(label.ljust(34), 'strong')} {ui.paint(took, 'title')}"
                )
            else:
                lines.append("  " + ui.paint(f"· {label}", "muted"))
        return lines

    def _host_lines(self, ui: KalimeraUi) -> list[str]:
        rows = []
        for host, counts in self.hosts.items():
            failed = counts["failed"]
            rows.append([
                (host, "FAIL" if failed else ""),
                str(counts["ok"]),
                (str(counts["changed"]), "INFO" if counts["changed"] else "OFF"),
                (str(counts["skipped"]), "OFF"),
                (str(failed), "FAIL" if failed else "OFF"),
            ])
        return ui.table(["Сервер", "Готово", "Изменено", "Пропущено", "Ошибки"], rows)

    def _event_lines(self, ui: KalimeraUi, room: int) -> list[str]:
        """Последние изменения и ошибки, сколько целиком входит в room строк.

        Название задачи не обрезается: что не вошло в строку, переносится под
        свой же столбец, а время, сервер и итог остаются в первой строке записи.
        В узком окне задача идёт отдельными строками под записью.
        """
        events = list(self.events)
        if room <= 0 or not events:
            self.event_rows = 0
            return []
        host_width = min(20, max(len(host) for _clock, host, _status, _task in events))
        blocks: list[list[str]] = []
        used = 0
        for clock, host, status, task in reversed(events):
            word, tone = RESULT_WORDS[status]
            hosts = ui.wrap(host, host_width)
            lead = 2 + len(clock) + 2 + host_width + 2 + len(word) + 2
            # Столбец уже 30 знаков вытянул бы каждое название на 4-5 строк.
            beside = ui.width - lead >= 30
            chunks = ui.wrap(task, ui.width - lead if beside else ui.width - 6)
            block = []
            # Видимая ширина каждой строки записи: цвет в неё не входит.
            sizes = []
            for level in range(max(len(hosts), len(chunks) if beside else 1)):
                head = ui.paint(clock, "muted") if level == 0 else " " * len(clock)
                name = (hosts[level] if level < len(hosts) else "").ljust(host_width)
                result = ui.paint(word, tone) if level == 0 else " " * len(word)
                text = chunks[level] if beside and level < len(chunks) else ""
                block.append(("  " + head + "  " + name + "  " + result + "  " + text).rstrip())
                sizes.append(lead + len(text))
            if not beside:
                block += ["      " + chunk for chunk in chunks]
                sizes += [6 + len(chunk) for chunk in chunks]
            if used + len(block) > room:
                if not blocks:
                    # Самое новое событие не входит целиком: показывается его начало
                    # с пометкой «…». Без этого в низком окне не было бы видно и
                    # события об ошибке.
                    block = block[:room]
                    block[-1] = self._cut_mark(block[-1], sizes[room - 1], ui.width)
                    blocks.append(block)
                break
            blocks.append(block)
            used += len(block)
        lines = [line for block in reversed(blocks) for line in block]
        self.event_rows = min(room, max(self.event_rows, len(lines)))
        return lines + [""] * (self.event_rows - len(lines))

    @staticmethod
    def _cut_mark(line: str, visible: int, width: int) -> str:
        """Пометить строку знаком «…» как оборванную, не выходя за ширину окна.

        visible - видимая ширина строки. Хвост строки укорачивается, только если
        он обычный текст: управляющая последовательность цвета не разрезается.
        """
        over = visible + 2 - width
        if over > 0:
            escape = line.rfind("\033")
            plain_from = line.find("m", escape) + 1 if escape >= 0 else 0
            if len(line) - over < plain_from:
                return line
            line = line[: len(line) - over].rstrip()
        return line + " …"

    @staticmethod
    def _wrapped_row(ui: KalimeraUi, label: str, value: str, rows: int, floor: int) -> tuple[list[str], int]:
        """Строка «метка - значение» высотой не больше rows и не меньше floor строк.

        Возвращает строки и новую наименьшую высоту. Значение переносится под свой
        столбец; обрезается только то, что не вошло и в rows строк.
        """
        width = max(16, ui.width - 12)
        chunks = ui.wrap(value, width)
        if len(chunks) > rows:
            chunks = chunks[: rows - 1] + [ui.fit(" ".join(chunks[rows - 1:]), width)]
        floor = min(rows, max(floor, len(chunks)))
        chunks += [""] * (floor - len(chunks))
        lines = ["  " + ui.paint(label.ljust(8), "muted") + "  " + chunks[0]]
        lines += [("  " + " " * 8 + "  " + chunk).rstrip() for chunk in chunks[1:]]
        return lines, floor

    def _progress_line(self, ui: KalimeraUi) -> str:
        elapsed = self.elapsed_before + self.stage_seconds()
        times = f"прошло {format_clock(elapsed)}"
        if self.remaining is not None:
            times += f" · осталось {format_remaining(self.remaining)}"
        percent = ui.paint(f"{self.percent:>3}%", "strong")
        bar_width = min(40, ui.width - len(times) - 10)
        if bar_width < 8:
            # Узкое окно: шкала уступает место, процент и время остаются.
            return f"  {percent}  {ui.fit(times, ui.width - 8)}"
        return f"  {percent} {ui.bar(self.percent, bar_width)}  {times}"

    def narrow_line(self, width: int) -> list[str]:
        """Весь экран одной строкой не шире width: для окна уже VIEW_NARROW_COLUMNS.

        Обычный экран не бывает уже 48 знаков. В окне меньшей ширины терминал
        сам перенёс бы каждую его строку, перерисовка поднималась бы не на то
        число строк, и экран уходил бы вверх копиями самого себя.
        """
        elapsed = format_clock(self.elapsed_before + self.stage_seconds())
        text = f"{self.percent:>3}% · шаг {self.index + 1} из {len(self.titles)} · {elapsed}"
        return [KalimeraUi.fit(text, max(1, width))]

    def lines(self, ui: KalimeraUi, rows: int) -> list[str]:
        """Экран шага не выше rows строк: при нехватке места уходят события, потом серверы."""
        head = ui.header("deploy", f"шаг {self.index + 1} из {len(self.titles)}")
        play_text = self.play or "запуск Ansible"
        task_text = " · ".join(part for part in (self.role, self.task) if part) or "…"
        play, self.play_rows = self._wrapped_row(ui, "Раздел", play_text, VIEW_PLAY_ROWS, self.play_rows)
        task, self.task_rows = self._wrapped_row(ui, "Задача", task_text, VIEW_TASK_ROWS, self.task_rows)
        now = ui.section("СЕЙЧАС") + play + task
        foot = ["", self._progress_line(ui)]
        if self.log_path is not None:
            log_line = f"Полный журнал: {self.log_path}"
            if len(log_line) <= ui.width - 2:
                foot.append("  " + ui.paint(log_line, "muted"))
            else:
                # Путь не обрезается: его копируют. Не вошёл в строку - идёт своей.
                foot.append("  " + ui.paint("Полный журнал:", "muted"))
                foot.append("  " + ui.paint(ui.fit(str(self.log_path), ui.width - 2), "muted"))
        hosts = ui.section("СЕРВЕРЫ") + self._host_lines(ui) if self.hosts else []
        budget = max(0, rows - 1)
        steps = self._step_lines(ui, compact=False)
        fixed = len(head) + len(steps) + len(now) + len(foot)
        if fixed + len(hosts) > budget:
            steps = self._step_lines(ui, compact=True)
            fixed = len(head) + len(steps) + len(now) + len(foot)
        if fixed + len(hosts) > budget:
            hosts = []
        if fixed > budget:
            # Низкое окно (12-14 строк): раздел и задача занимают по одной строке,
            # иначе за край ушли бы шкала хода и путь журнала.
            play, _floor = self._wrapped_row(ui, "Раздел", play_text, 1, 1)
            task, _floor = self._wrapped_row(ui, "Задача", task_text, 1, 1)
            now = ui.section("СЕЙЧАС") + play + task
            fixed = len(head) + len(steps) + len(now) + len(foot)
        room = budget - fixed - len(hosts) - 2
        events = self._event_lines(ui, room)
        body = head + steps + now + hosts
        if events:
            body += ui.section("ИЗМЕНЕНИЯ И ОШИБКИ") + events
        return (body + foot)[:budget] if budget else []

    def summary(self, ui: KalimeraUi, ok: bool, log_tail: list[str] | None = None) -> list[str]:
        """Что остаётся на экране после шага: одна строка, при ошибке - её описание."""
        place = f"шаг {self.index + 1} из {len(self.titles)} · {self.titles[self.index]}"
        took = format_duration(self.stage_seconds())
        if ok:
            changed = self.changed_total()
            tail = f"изменений: {changed}" if changed else "без изменений"
            return [f"  {ui.paint('✓', 'OK')} {place} · {took} · {ui.paint(tail, 'muted')}"]
        lines = [f"  {ui.paint('✗ ' + place + ' · ' + took, 'FAIL')}"]
        items: list[tuple[str, str, str]] = []
        if self.failure is not None:
            word = "сервер недоступен" if self.failure["status"] == "unreachable" else "задача не выполнена"
            items.append(("Сервер", f"{self.failure['host']} · {word}", ""))
            items.append(("Задача", self.failure["task"], ""))
            if self.failure["message"]:
                items.append(("Ошибка", self.failure["message"], "FAIL"))
        elif log_tail:
            items.append(("Вывод", " ".join(log_tail), "FAIL"))
        if self.log_path is not None:
            items.append(("Журнал", str(self.log_path), ""))
        return lines + ui.rows(items, label_width=8)


class LivePainter:
    """Перерисовка блока строк на месте.

    Нужны только перевод курсора вверх и стирание строки: это умеет любой
    терминал, область прокрутки не используется. Ни одна строка не длиннее
    ширины терминала, иначе перенос сбил бы счёт строк.
    """

    HIDE_CURSOR = "\033[?25l"
    SHOW_CURSOR = "\033[?25h"

    def __init__(self, stream) -> None:
        self.stream = stream
        self.height = 0
        self.last: list[str] | None = None
        self.cursor_hidden = False

    def paint(self, lines: list[str]) -> None:
        if lines == self.last:
            return
        parts = []
        if not self.cursor_hidden:
            parts.append(self.HIDE_CURSOR)
            self.cursor_hidden = True
        if self.height:
            parts.append(f"\033[{self.height}A")
        parts.append("\r")
        parts.extend("\033[2K" + line + "\n" for line in lines)
        if len(lines) < self.height:
            parts.append("\033[J")
        self.stream.write("".join(parts))
        self.stream.flush()
        self.height = len(lines)
        self.last = list(lines)

    def release(self) -> None:
        """Оставить нарисованное на экране: следующий вывод пойдёт ниже."""
        self.height = 0
        self.last = None
        if self.cursor_hidden:
            self.cursor_hidden = False
            try:
                self.stream.write(self.SHOW_CURSOR)
                self.stream.flush()
            except (OSError, ValueError):
                pass


def read_events(handle) -> list[dict]:
    """Новые события из файла плагина; неполная последняя строка ждёт следующего раза."""
    events = []
    while True:
        position = handle.tell()
        line = handle.readline()
        if not line:
            break
        if not line.endswith("\n"):
            handle.seek(position)
            break
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def tail_lines(path: Path | None, count: int = 4, width: int = 200) -> list[str]:
    """Последние непустые строки журнала: когда ansible-playbook упал, не начав задач."""
    if path is None:
        return []
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - 8192))
            text = handle.read().decode("utf-8", "replace")
    except OSError:
        return []
    # Строка «=== шаг ... ===» - заголовок шага, который пишет сам установщик.
    lines = [
        line.strip()[:width] for line in text.splitlines()
        if line.strip() and not line.startswith("=== ")
    ]
    return lines[-count:]


class DeployProgress:
    """Общий счёт deploy на стороне установщика.

    Получает план - виды этапов по порядку - и перед каждым запуском
    ansible-playbook выдаёт окружение, по которому плагин знает место этапа в
    общем deploy. Незапланированный запуск (откат, повтор после восстановления
    доступа) встаёт в план на текущее место: процент при этом не убывает.
    """

    def __init__(
        self,
        stages: list[str],
        profile_path: Path | None,
        *,
        groups: list[str] | None = None,
        baseline_path: Path | None = BASELINE_PATH,
        environment: dict[str, str] | None = None,
    ) -> None:
        self.stages = list(stages)
        self.profile_path = Path(profile_path) if profile_path else None
        self.groups = list(groups or [])
        self.active = enabled(environment)
        # Журнал читается один раз: ожидаемая длительность этапов не меняется до
        # конца deploy. Пересчёт на ходу сдвигал бы доли этапов, и процент
        # замирал бы на месте, пока новая доля не догонит уже показанную.
        self.profile = load_profile(self.profile_path)
        self.baseline = load_profile(baseline_path) if baseline_path else None
        self.cursor = 0
        self.current: int | None = None
        self.elapsed = 0.0
        self.floor = 0
        self.runs = 0
        # Сколько занял каждый завершённый этап: для итоговой строки и для экрана.
        self.measured: list[tuple[str, float]] = []
        self.took: dict[int, float] = {}
        # Экран хода: журнал один на весь deploy, рисовальщик - на текущий шаг.
        self.log_path: Path | None = None
        self.painter: LivePainter | None = None
        # Защищённая фаза deploy (deploy_detach.DeploySession): запускает шаг в
        # собственном сеансе, передаёт ему Ctrl+C и знает, жив ли терминал.
        self.supervisor = None

    def seconds(self, kind: str) -> float:
        return stage_seconds(kind, self.profile, self.baseline)

    def begin(self, kind: str) -> dict[str, str]:
        """Начать этап: переменные окружения для ansible-playbook."""
        try:
            index = self.stages.index(kind, self.cursor)
        except ValueError:
            index = self.cursor
            self.stages.insert(index, kind)
        self.current = index
        self.runs += 1
        before = sum(self.seconds(item) for item in self.stages[:index])
        after = sum(self.seconds(item) for item in self.stages[index + 1:]) + TAIL_SECONDS
        budget = self.seconds(kind)
        label = f"шаг {index + 1} из {len(self.stages)}: {stage_title(kind)}"
        return {
            ENV_STAGE: kind,
            ENV_LABEL: label,
            ENV_BEFORE: f"{before:.1f}",
            ENV_BUDGET: f"{budget:.1f}",
            ENV_AFTER: f"{after:.1f}",
            ENV_ELAPSED: f"{self.elapsed:.1f}",
            ENV_FLOOR: str(self.floor),
            ENV_PROFILE: str(self.profile_path or ""),
            ENV_GROUPS: ",".join(self.groups),
        }

    def end(self, seconds: float, ok: bool = True) -> None:
        """Этап закончился: время идёт в общий счёт, следующий этап - дальше по плану."""
        self.elapsed += max(0.0, seconds)
        if self.current is None:
            return
        index = self.current
        self.current = None
        if not ok:
            return
        self.measured.append((self.stages[index], max(0.0, seconds)))
        self.took[index] = max(0.0, seconds)
        self.cursor = index + 1
        done = sum(self.seconds(item) for item in self.stages[: index + 1])
        whole = sum(self.seconds(item) for item in self.stages) + TAIL_SECONDS
        self.floor = max(self.floor, min(99, int(done * 100 / whole))) if whole > 0 else self.floor

    def environment(self, base: dict[str, str], kind: str) -> dict[str, str]:
        """Полное окружение запуска ansible-playbook с включённым плагином."""
        env = dict(base)
        quiet_ansible_dsa_warning(env)
        env.update(self.begin(kind))
        for name, value in (("ANSIBLE_CALLBACK_PLUGINS", str(PLUGIN_DIR)), ("ANSIBLE_CALLBACKS_ENABLED", PLUGIN_NAME)):
            separator = ":" if name == "ANSIBLE_CALLBACK_PLUGINS" else ","
            current = [item for item in str(env.get(name, "")).split(separator) if item]
            if value not in current:
                current.append(value)
            env[name] = separator.join(current)
        return env

    def run_stage(self, argv: list[str], kind: str, base_env: dict[str, str], stream) -> int | None:
        """Выполнить шаг с экраном хода; возвращает код возврата ansible-playbook.

        None - экран завести не удалось (нет места для журнала): шаг не запускался,
        вызывающий выполняет его прежним способом. Вывод ansible-playbook идёт в
        журнал, в терминал пишет только этот метод.

        Если связь с терминалом оборвалась (supervisor.detached), экран не
        рисуется: шаг идёт дальше, ход пишет плагин строками в журнал, а итог шага
        печатается одной строкой без управляющих символов.
        """
        supervisor = self.supervisor

        def detached() -> bool:
            return supervisor is not None and bool(supervisor.detached)

        if self.log_path is None and supervisor is not None and supervisor.log_path is not None:
            # Установщик уже отсоединился и пишет в свой журнал: шаги идут туда же.
            self.log_path = Path(supervisor.log_path)
        if self.log_path is None:
            directory = log_directory(base_env)
            self.log_path = new_log_file(directory) if directory is not None else None
        if self.log_path is None:
            return None
        events_path = self.log_path.with_suffix(".events")
        try:
            descriptor = os.open(events_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(descriptor)
        except OSError:
            return None
        env = self.environment(base_env, kind)
        env.update({ENV_EVENTS: str(events_path), "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"})
        index = self.current if self.current is not None else self.cursor
        titles = [stage_title(item) for item in self.stages]
        view = StageView(
            titles,
            index,
            [self.took.get(number) for number in range(len(titles))],
            percent=self.floor,
            elapsed_before=self.elapsed,
            log_path=self.log_path,
        )
        ui = KalimeraUi(stream, fancy=False, width=100) if detached() else KalimeraUi(stream)
        painter = self.painter = None if detached() else LivePainter(stream)

        def drop_painter() -> None:
            # Терминала уже нет: курсор возвращать некому, а в журнал не должны
            # попасть управляющие последовательности.
            nonlocal painter, ui
            if painter is not None:
                painter.cursor_hidden = False
            painter = self.painter = None
            ui = KalimeraUi(stream, fancy=False, width=100)

        def screen() -> tuple[int, int]:
            try:
                size = os.get_terminal_size(stream.fileno())
                return size.lines, size.columns
            except (AttributeError, OSError, ValueError):
                return 24, 100

        code: int | None = None
        try:
            with open(self.log_path, "ab") as log, open(events_path, encoding="utf-8") as events:
                log.write(f"\n=== {env[ENV_LABEL]} ===\n".encode("utf-8"))
                log.flush()
                if supervisor is not None:
                    process = supervisor.start(argv, env=env, stdout=log)
                else:
                    process = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
                try:
                    if supervisor is not None:
                        # Граница шага: файл состояния называет новый шаг сразу. Уже
                        # внутри try: Ctrl+C во время этой записи тоже передаётся
                        # шагу, иначе ansible-playbook в своём сеансе остался бы
                        # работать без установщика.
                        supervisor.tick(view, force=True)
                    while True:
                        code = process.poll()
                        for event in read_events(events):
                            view.apply(event)
                        if supervisor is not None:
                            supervisor.tick(view)
                        if painter is not None and detached():
                            drop_painter()
                        if painter is not None:
                            rows, columns = screen()
                            if columns < VIEW_NARROW_COLUMNS:
                                frame = view.narrow_line(columns - 1)
                            else:
                                ui.width = max(48, min(100, columns - 1))
                                frame = view.lines(ui, rows)
                            try:
                                painter.paint(frame)
                            except OSError:
                                if supervisor is None:
                                    raise
                                supervisor.detach()
                                drop_painter()
                        if code is not None:
                            break
                        time.sleep(VIEW_INTERVAL_SECONDS)
                except BaseException:
                    if supervisor is not None:
                        # Шаг идёт в своём сеансе: Ctrl+C и SIGTERM ему передаёт установщик.
                        supervisor.stop_child(process)
                    else:
                        # Ctrl+C получает и ansible-playbook: дать ему завершиться самому.
                        try:
                            process.wait(timeout=15)
                        except (subprocess.TimeoutExpired, KeyboardInterrupt):
                            process.terminate()
                    raise
        finally:
            ok = code == 0
            self.floor = max(self.floor, view.percent)
            if supervisor is not None:
                supervisor.tick(view, force=True)
            if painter is not None and detached():
                drop_painter()
            summary = view.summary(ui, ok, None if ok else tail_lines(self.log_path))
            if painter is not None:
                try:
                    painter.paint(summary)
                except (OSError, ValueError):
                    pass
                painter.release()
            else:
                try:
                    stream.write("\n".join(summary) + "\n")
                    stream.flush()
                except (OSError, ValueError):
                    pass
            self.painter = None
            try:
                events_path.unlink()
            except OSError:
                pass
        return code

    def release_view(self) -> None:
        """Вернуть терминалу курсор, если установщик остановился посреди шага."""
        painter, self.painter = self.painter, None
        if painter is not None:
            painter.release()

    def summary(self) -> str:
        """Итог: общее время работы Ansible и время каждого этапа.

        Ожидание ответов оператора между этапами в это время не входит.
        """
        text = f"Deploy занял {format_duration(self.elapsed)}."
        if len(self.measured) > 1:
            stages = " · ".join(
                f"{stage_title(kind)} {format_duration(seconds)}" for kind, seconds in self.measured
            )
            text += f" Шаги: {stages}."
        return text
