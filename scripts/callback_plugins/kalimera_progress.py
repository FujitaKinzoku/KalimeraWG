"""Плагин Ansible: проценты выполнения deploy и приблизительное время до конца.

Включается только установщиком (scripts/lib/interactive_deploy.py) через
переменные окружения; без них ничего не делает. Расчёты лежат в
scripts/lib/deploy_progress.py, здесь - только связь с Ansible: план задач до
начала этапа, отметка начавшейся задачи и показ хода. В терминале это строка,
закреплённая внизу экрана и обновляемая каждую секунду; когда вывод идёт в
файл - обычная строка в потоке раз в четверть минуты.
"""

from __future__ import annotations

import atexit
import importlib.util
import os
import sys
import threading
import time
from pathlib import Path

from ansible import constants as C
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
        self.footer: deploy_progress.Footer | None = None
        self.hold = os.environ.get(deploy_progress.ENV_HOLD, "") == "1"
        self.held = os.environ.get(deploy_progress.ENV_HELD, "") == "1"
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
        self._line(force=True)
        self._open_footer()
        self.heartbeat = threading.Thread(target=self._beat, name="kalimera-progress", daemon=True)
        self.heartbeat.start()

    def _open_footer(self) -> None:
        """Закрепить строку о ходе внизу терминала, если вывод идёт в терминал.

        Поток задач Ansible быстро уносит обычную строку вверх. Закреплённая
        остаётся на месте и обновляется каждую секунду. В файл или через tee
        управляющие последовательности не пишутся: там остаются обычные строки.
        """
        if not deploy_progress.terminal_supports_footer(sys.stdout):
            return
        footer = deploy_progress.Footer(sys.stdout, self._display._lock, color=not C.ANSIBLE_NOCOLOR)
        if not footer.open(held=self.held):
            return
        self.footer = footer
        # Запуск, прерванный до итогов (Ctrl+C), не должен оставить терминал с
        # урезанной областью прокрутки.
        atexit.register(footer.close)
        self._draw_footer()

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
        index = self.first_index_of_play.get(str(getattr(play, "_uuid", "")))
        if index is not None:
            self._advance(index)

    def v2_playbook_on_task_start(self, task, is_conditional) -> None:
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
        footer, self.footer = self.footer, None
        if footer is not None:
            if self.hold and not failed:
                # Впереди следующий шаг: строка остаётся на экране с итогом этого
                # шага, а не пропадает на время запуска следующего ansible-playbook.
                footer.draw(lambda columns: deploy_progress.footer_text(self.label, final, columns))
                footer.detach()
            else:
                footer.close()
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

    def _footer_shown(self) -> bool:
        footer = self.footer
        return footer is not None and footer.active

    def _show(self) -> None:
        """Обновить то, что видит оператор: закреплённую строку либо строку в потоке.

        Окно, ставшее слишком маленьким, закреплённую строку снимает: тогда ход
        снова печатается обычными строками.
        """
        if self._footer_shown():
            self._draw_footer()
        else:
            self._line()

    def _beat(self) -> None:
        # Отдельный поток: событий Ansible нет, пока идёт одна долгая задача.
        # Любая ошибка здесь только прекращает строки, deploy идёт дальше.
        while not self.stop.wait(
            deploy_progress.FOOTER_INTERVAL_SECONDS if self._footer_shown() else self.interval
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

    def _draw_footer(self) -> None:
        footer = self.footer
        if footer is None or not self.active or self.timeline is None:
            return
        with self.lock:
            value = self._estimate(time.monotonic())
        footer.draw(lambda columns: deploy_progress.footer_text(self.label, value, columns))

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
