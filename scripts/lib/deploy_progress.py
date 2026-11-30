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

import json
import os
import secrets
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
# KALIMERA_PROGRESS_FOOTER=0 оставляет только строки в потоке вывода, без
# закреплённой строки внизу терминала.
ENV_FOOTER = "KALIMERA_PROGRESS_FOOTER"
# Между шагами deploy закреплённая строка остаётся на месте: шаг, закончившийся
# успешно, её не снимает (HOLD), а следующий шаг знает, что она уже закреплена
# (HELD). Иначе на каждой смене шага строка пропадала на несколько секунд, пока
# запускался следующий ansible-playbook.
ENV_HOLD = "KALIMERA_PROGRESS_HOLD"
ENV_HELD = "KALIMERA_PROGRESS_HELD"

# Как часто строка о ходе печатается в поток вывода, когда закрепить её внизу
# терминала нельзя (вывод идёт в файл или через tee), секунды.
LINE_INTERVAL_SECONDS = 15.0
# Как часто перерисовывается закреплённая строка: время в ней идёт на глазах.
FOOTER_INTERVAL_SECONDS = 1.0
# Меньший терминал оставляет слишком мало места и для вывода, и для строки.
FOOTER_MIN_ROWS = 10
FOOTER_MIN_COLUMNS = 40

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
    "terminal.yml": "оформление терминала",
    "entry.yml": "настройка ENTRY",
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


def progress_bar(percent: int, width: int) -> str:
    filled = max(0, min(width, int(round(percent * width / 100))))
    return "█" * filled + "░" * (width - filled)


def footer_text(label: str, value: Estimate, columns: int) -> str:
    """Текст закреплённой строки, не длиннее columns знаков.

    Процент, сколько прошло и сколько осталось остаются при любой ширине; шкала
    и название шага уступают место, когда терминал узок.
    """
    head = f" {value.percent:>3}% "
    times = f"прошло {format_clock(value.elapsed)} · осталось {format_remaining(value.remaining)}"
    bar_width = 24 if columns >= 120 else 12 if columns >= 90 else 0
    variants = []
    if bar_width:
        variants.append(head + progress_bar(value.percent, bar_width) + " " + " · ".join(filter(None, [label, times])))
    variants.append(head + " · ".join(filter(None, [label, times])))
    variants.append(head + times)
    for text in variants:
        if len(text) <= columns:
            return text
    return variants[-1][:max(0, columns)]


SAVE_CURSOR = "\0337"
RESTORE_CURSOR = "\0338"
# Вернуть терминалу прокрутку всего экрана и стереть всё ниже курсора: там может
# быть только закреплённая строка. Установка и сброс области прокрутки уводят
# курсор в левый верхний угол, поэтому он сохраняется и возвращается.
FOOTER_RESET = SAVE_CURSOR + "\033[r" + RESTORE_CURSOR + "\033[J"
FOOTER_STYLE = "\033[30;46m"
STYLE_RESET = "\033[0m"


def terminal_supports_footer(stream, environment: dict[str, str] | None = None) -> bool:
    """Можно ли закрепить строку: вывод идёт в настоящий терминал, не в файл."""
    env = os.environ if environment is None else environment
    if str(env.get(ENV_FOOTER, "1")).strip().lower() in ("0", "no", "off", "false"):
        return False
    if env.get("TERM", "dumb") in ("", "dumb"):
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def reset_terminal(stream, environment: dict[str, str] | None = None) -> None:
    """Снять закреплённую строку после запуска ansible-playbook.

    Плагин снимает её сам, когда запуск закончился обычным образом. Если он был
    прерван (Ctrl+C, ошибка самого Ansible), терминал остался бы с урезанной
    областью прокрутки. Последовательность безвредна и там, где строки не было.
    """
    if not terminal_supports_footer(stream, environment):
        return
    try:
        stream.write(FOOTER_RESET)
        stream.flush()
    except (OSError, ValueError):
        pass


class Footer:
    """Закреплённая строка внизу терминала: вывод прокручивается над ней.

    Тот же приём, что у индикатора apt: область прокрутки терминала сужается на
    одну строку, а в освободившейся последней строке рисуется состояние. Каждая
    запись - одна строка управляющих последовательностей под общим замком
    вывода, поэтому она не перемешивается с текстом Ansible.
    """

    def __init__(self, stream, lock=None, *, color: bool = True, size=None) -> None:
        self.stream = stream
        self.lock = lock
        self.color = color
        self._size = size or self._terminal_size
        self.rows = 0
        self.active = False

    def _terminal_size(self) -> tuple[int, int]:
        try:
            size = os.get_terminal_size(self.stream.fileno())
        except (AttributeError, OSError, ValueError):
            return 0, 0
        return size.lines, size.columns

    def _write(self, data: str) -> None:
        if self.lock is not None:
            with self.lock:
                self.stream.write(data)
                self.stream.flush()
        else:
            self.stream.write(data)
            self.stream.flush()

    def open(self, held: bool = False) -> bool:
        """Занять последнюю строку терминала. False - терминал для этого мал.

        held - строку уже закрепил предыдущий шаг deploy: курсор стоит внутри
        области прокрутки, и освобождать последнюю строку переводом не нужно.
        """
        rows, columns = self._size()
        if rows < FOOTER_MIN_ROWS or columns < FOOTER_MIN_COLUMNS:
            return False
        try:
            if held:
                self._write(SAVE_CURSOR + f"\033[1;{rows - 1}r" + RESTORE_CURSOR)
            else:
                # Перевод строки освобождает последнюю строку, если курсор стоял на
                # ней; затем курсор возвращается внутрь области прокрутки.
                self._write("\n" + SAVE_CURSOR + f"\033[1;{rows - 1}r" + RESTORE_CURSOR + "\033[1A")
        except (OSError, ValueError):
            return False
        self.rows = rows
        self.active = True
        return True

    def draw(self, text_for_width) -> None:
        """Перерисовать строку. text_for_width(columns) возвращает её текст."""
        if not self.active:
            return
        rows, columns = self._size()
        try:
            if rows != self.rows:
                # Окно изменило размер: прежняя строка стоит не на месте.
                self.close()
                if not self.open():
                    return
                rows, columns = self._size()
            width = max(0, columns - 1)
            text = str(text_for_width(width))[:width].ljust(width)
            style, reset = (FOOTER_STYLE, STYLE_RESET) if self.color else ("", "")
            self._write(SAVE_CURSOR + f"\033[{rows};1H" + style + text + reset + "\033[K" + RESTORE_CURSOR)
        except (OSError, ValueError):
            self.active = False

    def detach(self) -> None:
        """Перестать рисовать, оставив строку на экране следующему шагу deploy."""
        self.active = False

    def close(self) -> None:
        """Вернуть терминалу обычную прокрутку и убрать строку."""
        if not self.active:
            return
        self.active = False
        try:
            self._write(FOOTER_RESET)
        except (OSError, ValueError):
            pass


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
        # Закреплённая строка оставлена на экране до следующего шага.
        self.footer_held = False
        # Сколько занял каждый завершённый этап: для итоговой строки.
        self.measured: list[tuple[str, float]] = []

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
            # Последний шаг плана снимает строку сам.
            ENV_HOLD: "1" if index + 1 < len(self.stages) else "0",
            ENV_HELD: "1" if self.footer_held else "0",
        }

    def end(self, seconds: float, ok: bool = True) -> None:
        """Этап закончился: время идёт в общий счёт, следующий этап - дальше по плану."""
        self.elapsed += max(0.0, seconds)
        if self.current is None:
            return
        index = self.current
        self.current = None
        if not ok:
            self.footer_held = False
            return
        self.measured.append((self.stages[index], max(0.0, seconds)))
        self.cursor = index + 1
        # Впереди есть шаги: строка остаётся закреплённой, её снимет последний
        # шаг или сам установщик.
        self.footer_held = self.cursor < len(self.stages)
        done = sum(self.seconds(item) for item in self.stages[: index + 1])
        whole = sum(self.seconds(item) for item in self.stages) + TAIL_SECONDS
        self.floor = max(self.floor, min(99, int(done * 100 / whole))) if whole > 0 else self.floor

    def environment(self, base: dict[str, str], kind: str) -> dict[str, str]:
        """Полное окружение запуска ansible-playbook с включённым плагином."""
        env = dict(base)
        env.update(self.begin(kind))
        for name, value in (("ANSIBLE_CALLBACK_PLUGINS", str(PLUGIN_DIR)), ("ANSIBLE_CALLBACKS_ENABLED", PLUGIN_NAME)):
            separator = ":" if name == "ANSIBLE_CALLBACK_PLUGINS" else ","
            current = [item for item in str(env.get(name, "")).split(separator) if item]
            if value not in current:
                current.append(value)
            env[name] = separator.join(current)
        return env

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
