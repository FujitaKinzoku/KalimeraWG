"""Плагин Ansible: проценты выполнения deploy и приблизительное время до конца.

Включается только установщиком (scripts/lib/interactive_deploy.py) через
переменные окружения; без них ничего не делает. Расчёты лежат в
scripts/lib/deploy_progress.py, здесь - только связь с Ansible: план задач до
начала этапа, отметка начавшейся задачи и показ хода. Экран хода рисует сам
установщик: ему плагин передаёт события (задача началась, сервер ответил,
процент и остаток времени) через файл. В поток вывода Ansible - в журнал deploy
или в терминал, когда экрана нет, - идёт обычная строка раз в четверть минуты.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import threading
import time
from pathlib import Path

from ansible.playbook.block import Block
from ansible.plugins.callback import CallbackBase


def _load_deploy_progress():
    """Расчёты лежат в scripts/lib, рядом с установщиком.

    Модуль загружается по пути к файлу: каталог scripts/lib в путь поиска
    процесса ansible-playbook не добавляется, чтобы его файлы не могли заслонить
    чужой модуль с таким же именем.
    """
    name = "kalimera_deploy_progress"
    if name in sys.modules:
        return sys.modules[name]
    path = Path(__file__).resolve().parents[1] / "lib" / "deploy_progress.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


deploy_progress = _load_deploy_progress()

DOCUMENTATION = """
    name: kalimera_progress
    type: aggregate
    short_description: Проценты выполнения и время до конца deploy KalimeraWG
    description:
      - Печатает строку о ходе deploy. Место этапа в общем deploy передаёт установщик
        переменными окружения KALIMERA_PROGRESS_*; без них плагин ничего не делает.
"""

CASCADE_GROUPS = frozenset({"entry", "exit", "front"})


def _number(name: str, default: float = 0.0) -> float:
    try:
        return float(os.environ.get(name, ""))
    except ValueError:
        return default


def flatten(blocks: list, idle: bool = False):
    """Задачи блоков по порядку выполнения; для ветки rescue - с отметкой idle."""
    for block in blocks:
        for section, rescue in ((block.block, False), (block.rescue, True), (block.always, False)):
            for item in section or []:
                if isinstance(item, Block):
                    yield from flatten([item], idle or rescue)
                else:
                    yield item, idle or rescue


def play_has_no_servers(play, groups: set[str]) -> bool:
    """Play для группы каскада, которой в inventory нет (FRONT в каскаде без FRONT).

    Узнаются только группы каскада. Любое другое значение hosts (all, localhost,
    имя сервера, шаблон) считается выполняемым: ошибиться в эту сторону - значит
    лишь завысить оценку, а в обратную - обнулить вес задач, которые выполняются.
    """
    if not groups:
        return False
    hosts = getattr(play, "hosts", None)
    names = [hosts] if isinstance(hosts, str) else list(hosts or [])
    if not names or not all(isinstance(name, str) and name in CASCADE_GROUPS for name in names):
        return False
    return not any(name in groups for name in names)


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "kalimera_progress"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self) -> None:
        super().__init__()
        self.kind = os.environ.get(deploy_progress.ENV_STAGE, "")
        self.active = bool(self.kind) and deploy_progress.enabled()
        self.label = os.environ.get(deploy_progress.ENV_LABEL, "")
        self.before = _number(deploy_progress.ENV_BEFORE)
        self.budget = _number(deploy_progress.ENV_BUDGET, deploy_progress.DEFAULT_OTHER_STAGE_SECONDS)
        self.after = _number(deploy_progress.ENV_AFTER)
        self.elapsed_before = _number(deploy_progress.ENV_ELAPSED)
        self.floor = int(_number(deploy_progress.ENV_FLOOR))
        self.interval = max(1.0, _number(deploy_progress.ENV_INTERVAL, deploy_progress.LINE_INTERVAL_SECONDS))
        # Файл событий для экрана установщика; без него плагин только печатает строки.
        self.events_path = os.environ.get(deploy_progress.ENV_EVENTS, "")
        self.events = None
        self.events_lock = threading.Lock()
        # Сообщение об ошибке элемента цикла: итог задачи называет только «One or
        # more items failed».
        self.item_failures: dict[str, str] = {}
        profile = os.environ.get(deploy_progress.ENV_PROFILE, "")
        self.profile_path = Path(profile) if profile else None
        self.groups = {name for name in os.environ.get(deploy_progress.ENV_GROUPS, "").split(",") if name}
        self.timeline: deploy_progress.StageTimeline | None = None
        self.index_by_uuid: dict[str, int] = {}
        self.first_index_of_play: dict[str, int] = {}
        self.started = time.monotonic()
        self.last_line = 0.0
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.heartbeat: threading.Thread | None = None

    # План этапа.

    def v2_playbook_on_start(self, playbook) -> None:
        if not self.active:
            return
        self.started = time.monotonic()
        try:
            self._plan(playbook)
        except Exception as error:  # noqa: BLE001 - ход deploy не должен его останавливать
            self.active = False
            self._display.vv(f"kalimera_progress: план этапа не построен: {error}")
            return
        self._open_events()
        self._line(force=True)
        self._emit_progress()
        self.heartbeat = threading.Thread(target=self._beat, name="kalimera-progress", daemon=True)
        self.heartbeat.start()

    # События для экрана установщика.

    def _open_events(self) -> None:
        if not self.events_path:
            return
        try:
            self.events = open(self.events_path, "a", encoding="utf-8")  # noqa: SIM115 - живёт до конца запуска
        except OSError:
            self.events = None

    def _emit(self, **event) -> None:
        """Одно событие - одна строка JSON. Ошибка записи deploy не останавливает."""
        if self.events is None:
            return
        try:
            with self.events_lock:
                self.events.write(json.dumps(event, ensure_ascii=False) + "\n")
                self.events.flush()
        except (OSError, ValueError):
            self.events = None

    def _emit_progress(self) -> None:
        if self.events is None or not self.active or self.timeline is None:
            return
        with self.lock:
            value = self._estimate(time.monotonic())
        self._emit(e="progress", percent=value.percent, elapsed=round(value.elapsed, 1), remaining=round(value.remaining, 1))

    @staticmethod
    def _failure_text(result) -> str:
        """Короткая причина ошибки для экрана. Вывод задач no_log не показывается."""
        data = getattr(result, "_result", None) or {}
        if data.get("censored") or getattr(getattr(result, "_task", None), "no_log", False):
            return "вывод скрыт: задача отмечена no_log"
        for key in ("msg", "stderr", "module_stderr", "stdout"):
            value = data.get(key)
            if isinstance(value, (list, tuple)):
                value = "; ".join(str(item) for item in value)
            if isinstance(value, str) and value.strip():
                return " ".join(value.split())[:400]
        return ""

    def _result(self, result, status: str, message: str = "") -> None:
        if self.events is None:
            return
        try:
            host = str(result._host.get_name())
            task = str(result._task.get_name())
        except AttributeError:
            return
        self._emit(e="result", host=host, status=status, task=task, message=message)

    def v2_runner_on_ok(self, result) -> None:
        changed = bool((getattr(result, "_result", None) or {}).get("changed"))
        self._result(result, "changed" if changed else "ok")

    def v2_runner_on_skipped(self, result) -> None:
        self._result(result, "skipped")

    def v2_runner_on_unreachable(self, result) -> None:
        self._result(result, "unreachable", self._failure_text(result))

    def v2_runner_item_on_failed(self, result) -> None:
        if self.events is None:
            return
        try:
            self.item_failures[str(result._host.get_name())] = self._failure_text(result)
        except AttributeError:
            pass

    def v2_runner_on_failed(self, result, ignore_errors=False) -> None:
        if self.events is None:
            return
        message = self._failure_text(result)
        try:
            item_message = self.item_failures.pop(str(result._host.get_name()), "")
        except AttributeError:
            item_message = ""
        if item_message and (not message or "items failed" in message):
            message = item_message
        self._result(result, "ignored" if ignore_errors else "failed", message)

    def _plan(self, playbook) -> None:
        names: list[tuple[str, str]] = []
        planned: list[tuple[str, str, bool]] = []
        uuids: list[str] = []
        for play in playbook.get_plays():
            play_name = str(play.get_name())
            unused = play_has_no_servers(play, self.groups)
            self.first_index_of_play.setdefault(str(play._uuid), len(planned))
            for task, idle in flatten(play.compile()):
                names.append((play_name, str(task.get_name())))
                planned.append((str(task.action or ""), str(task.get_name()), idle or unused))
                uuids.append(str(task._uuid))
        keys = deploy_progress.task_keys(names)
        tasks = [
            deploy_progress.PlannedTask(key, action, name, idle)
            for key, (action, name, idle) in zip(keys, planned)
        ]
        profile = deploy_progress.load_profile(self.profile_path)
        baseline = deploy_progress.load_profile(deploy_progress.BASELINE_PATH)
        record = deploy_progress.stage_record(self.kind, profile, baseline)
        self.timeline = deploy_progress.StageTimeline(tasks, record)
        self.index_by_uuid = {uuid: index for index, uuid in enumerate(uuids)}

    # События Ansible.

    def v2_playbook_on_play_start(self, play) -> None:
        if self.events is not None:
            self._emit(e="play", name=str(play.get_name()))
        index = self.first_index_of_play.get(str(getattr(play, "_uuid", "")))
        if index is not None:
            self._advance(index)

    def v2_playbook_on_task_start(self, task, is_conditional) -> None:
        if self.events is not None:
            self._emit(e="task", name=str(task.get_name()))
        index = self.index_by_uuid.get(str(getattr(task, "_uuid", "")))
        if index is not None:
            self._advance(index)

    def v2_playbook_on_stats(self, stats) -> None:
        if not self.active or self.timeline is None:
            return
        self.stop.set()
        now = time.monotonic()
        failed = bool(getattr(stats, "failures", None)) or bool(getattr(stats, "dark", None))
        with self.lock:
            self.timeline.finish(now)
            durations = dict(self.timeline.durations)
            final = self._estimate(now)
        self._emit(e="progress", percent=final.percent, elapsed=round(final.elapsed, 1), remaining=round(final.remaining, 1))
        self._emit(e="end", failed=failed)
        if failed:
            return
        deploy_progress.save_stage(self.profile_path, self.kind, now - self.started, durations)
        self._line(force=True)

    # Строка о ходе.

    def _advance(self, index: int) -> None:
        if not self.active or self.timeline is None:
            return
        with self.lock:
            self.timeline.start(index, time.monotonic())
        self._show()

    def _show(self) -> None:
        """Обновить то, что видит оператор: событие для экрана и строку в потоке."""
        self._emit_progress()
        self._line()

    def _beat(self) -> None:
        # Отдельный поток: событий Ansible нет, пока идёт одна долгая задача.
        # Любая ошибка здесь только прекращает строки, deploy идёт дальше.
        while not self.stop.wait(
            deploy_progress.EVENT_INTERVAL_SECONDS if self.events is not None else self.interval
        ):
            try:
                self._show()
            except Exception:  # noqa: BLE001
                self.active = False
                return

    def _estimate(self, now: float):
        """Оценка на момент now. Вызывается под self.lock."""
        value = deploy_progress.estimate(
            self.timeline.fraction(now),
            now - self.started,
            before=self.before,
            budget=self.budget,
            after=self.after,
            elapsed_before=self.elapsed_before,
            floor=self.floor,
        )
        self.floor = max(self.floor, value.percent)
        return value

    def _line(self, force: bool = False) -> None:
        if not self.active or self.timeline is None:
            return
        now = time.monotonic()
        with self.lock:
            if not force and now - self.last_line < self.interval:
                return
            self.last_line = now
            value = self._estimate(now)
        self._display.display(deploy_progress.progress_line(self.label, value), color="bright cyan")
