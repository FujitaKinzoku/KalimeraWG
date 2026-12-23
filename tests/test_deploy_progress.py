"""Ход deploy: проценты выполнения и приблизительное время до конца.

Требование владельца: установка и --resume показывают, сколько сделано и сколько
осталось, хотя бы приблизительно, и показывают это постоянно: строку в потоке
вывода Ansible уносит вверх раньше, чем её удаётся прочитать. Поэтому в
терминале шаг deploy показывается экраном, который перерисовывается на месте:
шаги, текущая задача, серверы, последние изменения, процент и время. В терминал
при этом пишет только установщик, вывод Ansible идёт в журнал. Прежняя строка,
закреплённая внизу экрана самим процессом Ansible, в части терминалов
размножалась и налезала на вывод задач.

Расчёты (scripts/lib/deploy_progress.py) проверяются напрямую. Плагин Ansible
запускается настоящим ansible-playbook на локальном плейбуке: только так видно,
что план задач строится до начала этапа, ход показывается и во время одной
долгой задачи, а журнал времени записывается. Экран проверяется тем же
запуском в псевдотерминале: записанное в него проходит через маленький эмулятор
терминала, и сверяется то, что осталось на экране.
"""

from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import deploy_progress as progress  # noqa: E402

DEPLOY_SPEC = importlib.util.spec_from_file_location(
    "interactive_deploy_progress", ROOT / "scripts" / "lib" / "interactive_deploy.py"
)
deploy = importlib.util.module_from_spec(DEPLOY_SPEC)
DEPLOY_SPEC.loader.exec_module(deploy)

PLAN = [
    progress.PlannedTask("play | fast #0", "ansible.builtin.template", "fast"),
    progress.PlannedTask("play | packages #0", "ansible.builtin.apt", "packages"),
    progress.PlannedTask("play | fallback #0", "ansible.builtin.command", "fallback", idle=True),
    progress.PlannedTask("play | check #0", "ansible.builtin.assert", "check"),
]


class NamesAndFormatTests(unittest.TestCase):
    def test_first_install_and_reapply_are_different_stages(self) -> None:
        # Первая установка ставит пакеты и собирает модуль ядра: её время нельзя
        # оценивать по повторному применению, и наоборот.
        self.assertEqual(progress.stage_kind("playbooks/site.yml", {"awg_prepare_apt": True}), "install:site.yml")
        self.assertEqual(progress.stage_kind("playbooks/site.yml", {"awg_prepare_apt": False}), "apply:site.yml")
        self.assertEqual(progress.stage_kind("playbooks/site.yml", {}), "apply:site.yml")
        self.assertEqual(progress.stage_kind("playbooks/site.yml"), "apply:site.yml")
        self.assertEqual(progress.stage_kind("/root/KalimeraWG/playbooks/verify.yml", None), "verify.yml")

    def test_every_planned_stage_has_a_title_and_a_default_duration(self) -> None:
        for kind in set(deploy.CLEAN_INSTALL_STAGES + deploy.RESUME_STAGES + ["terminal.yml", "install:site.yml"]):
            with self.subTest(kind=kind):
                self.assertIn(kind, progress.STAGE_TITLES)
                self.assertIn(kind, progress.DEFAULT_STAGE_SECONDS)
        self.assertEqual(progress.stage_title("playbooks/unknown-thing.yml"), "unknown-thing")

    def test_durations_are_rounded_to_what_is_actually_known(self) -> None:
        self.assertEqual(progress.format_duration(0), "0 с")
        self.assertEqual(progress.format_duration(59), "59 с")
        self.assertEqual(progress.format_duration(60), "1 мин")
        self.assertEqual(progress.format_duration(449), "7 мин")
        self.assertEqual(progress.format_duration(3900), "1 ч 05 мин")
        self.assertEqual(progress.format_remaining(20), "меньше минуты")
        self.assertEqual(progress.format_remaining(540), "около 9 мин")

    def test_line_names_percent_stage_elapsed_and_remaining(self) -> None:
        line = progress.progress_line("шаг 2 из 6: установка серверов", progress.Estimate(41, 420, 540))
        self.assertEqual(
            line, "Выполнено 41% · шаг 2 из 6: установка серверов · прошло 7 мин · осталось около 9 мин"
        )

    def test_same_named_tasks_of_a_play_get_distinct_keys(self) -> None:
        keys = progress.task_keys([("A", "meta"), ("A", "copy"), ("A", "meta"), ("B", "meta")])
        self.assertEqual(keys, ["A | meta #0", "A | copy #0", "A | meta #1", "B | meta #0"])


class FakeTerminal:
    """Терминал заданного размера: запоминает всё, что в него записано."""

    def __init__(self, rows: int = 24, columns: int = 100, tty: bool = True) -> None:
        self.rows, self.columns, self.tty = rows, columns, tty
        self.data = ""
        self.flushes = 0
        self.broken = False

    def isatty(self) -> bool:
        return self.tty

    def write(self, text: str) -> None:
        if self.broken:
            raise OSError("terminal is gone")
        self.data += text

    def flush(self) -> None:
        self.flushes += 1

    def size(self) -> tuple[int, int]:
        return self.rows, self.columns


class Screen:
    """Маленький эмулятор терминала: только то, чем пользуется экран хода deploy.

    Перевод курсора вверх, стирание строки и стирание до конца экрана. Строка
    шире терминала - ошибка: настоящий терминал перенёс бы её, и счёт строк
    при следующей перерисовке сбился бы.
    """

    def __init__(self, columns: int = 100) -> None:
        self.columns = columns
        self.lines: list[str] = [""]
        self.row = 0
        self.column = 0
        self.cursor_visible = True

    def feed(self, text: str) -> "Screen":
        for token in re.findall(r"\x1b\[[0-9;?]*[A-Za-z]|\r|\n|[^\x1b\r\n]+", text):
            if token == "\r":
                self.column = 0
            elif token == "\n":
                self.row += 1
                self.column = 0
                if self.row == len(self.lines):
                    self.lines.append("")
            elif token.startswith("\x1b["):
                body, final = token[2:-1], token[-1]
                if final == "A":
                    assert self.row - int(body or 1) >= 0, "курсор ушёл выше начала экрана"
                    self.row -= int(body or 1)
                elif final == "K":
                    self.lines[self.row] = ""
                elif final == "J":
                    del self.lines[self.row + 1:]
                    self.lines[self.row] = self.lines[self.row][: self.column]
                elif final in "hl" and body == "?25":
                    self.cursor_visible = final == "h"
                elif final != "m":
                    raise AssertionError(f"неожиданная управляющая последовательность: {token!r}")
            else:
                line = self.lines[self.row]
                line = line[: self.column].ljust(self.column) + token + line[self.column + len(token):]
                assert len(line) <= self.columns, f"строка шире терминала: {len(line)} > {self.columns}"
                self.lines[self.row] = line
                self.column += len(token)
        return self

    def text(self) -> str:
        return "\n".join(self.lines)


def plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


class ClockTests(unittest.TestCase):
    def test_clock_ticks_by_the_second(self) -> None:
        self.assertEqual(progress.format_clock(0), "00:00")
        self.assertEqual(progress.format_clock(432.9), "07:12")
        self.assertEqual(progress.format_clock(4032), "1:07:12")


class StageViewTests(unittest.TestCase):
    """Экран шага: что на нём показано и как он ужимается в маленьком терминале."""

    TITLES = ["аудит серверов", "установка серверов", "настройка серверов", "проверка каскада"]

    def view(self, **kwargs) -> progress.StageView:
        now = [1000.0]
        view = progress.StageView(
            self.TITLES, 1, [58.0, None, None, None], percent=12, elapsed_before=58.0,
            log_path=Path("/run/kalimera-deploy/deploy-x.log"), clock=lambda: now[0],
            wall=lambda _format: "12:04:31", **kwargs,
        )
        view.now = now
        return view

    def feed(self, view: progress.StageView) -> None:
        for event in (
            {"e": "play", "name": "Настройка ENTRY"},
            {"e": "task", "name": "health : Установка: самовосстановление - модули systemd"},
            {"e": "result", "host": "entry-managed", "status": "ok", "task": "health : первая"},
            {"e": "result", "host": "entry-managed", "status": "changed", "task": "fail2ban : Включение"},
            {"e": "result", "host": "exit-managed", "status": "skipped", "task": "x"},
            {"e": "result", "host": "exit-managed", "status": "ignored", "task": "y : проба", "message": "rc 1"},
            {"e": "progress", "percent": 41, "elapsed": 432.0, "remaining": 540.0},
        ):
            view.apply(event)
        view.now[0] += 374.0

    def lines(self, view: progress.StageView, rows: int = 40, width: int = 99) -> list[str]:
        return view.lines(progress.KalimeraUi(fancy=False, width=width), rows)

    def test_screen_names_steps_task_servers_changes_and_time(self) -> None:
        view = self.view()
        self.feed(view)
        text = "\n".join(self.lines(view))
        self.assertIn("KalimeraWG · deploy", text)
        self.assertIn("шаг 2 из 4", text)
        self.assertRegex(text, r"✓ 1  аудит серверов +58 с")
        self.assertRegex(text, r"▶ 2  установка серверов +06:14")
        self.assertIn("· 3  настройка серверов", text)
        self.assertRegex(text, r"Раздел +Настройка ENTRY")
        self.assertRegex(text, r"Задача +health · Установка: самовосстановление - модули systemd")
        self.assertRegex(text, r"entry-managed +2 +1 +0 +0")
        self.assertRegex(text, r"exit-managed +1 +0 +1 +0")
        self.assertRegex(text, r"12:04:31 +entry-managed +изменено +fail2ban : Включение")
        self.assertRegex(text, r"12:04:31 +exit-managed +ошибка пропущена +y : проба")
        # Общее время: прежние шаги плюс этот шаг; остаток - из события плагина.
        self.assertRegex(text, r" 41% [█░]+  прошло 07:12 · осталось около 9 мин")
        self.assertIn("Полный журнал: /run/kalimera-deploy/deploy-x.log", text)

    def test_percent_never_goes_back(self) -> None:
        view = self.view()
        view.apply({"e": "progress", "percent": 41, "remaining": 100})
        view.apply({"e": "progress", "percent": 30, "remaining": 100})
        view.apply({"e": "progress", "percent": "мусор"})
        self.assertEqual(view.percent, 41)

    def test_no_line_is_wider_than_the_terminal(self) -> None:
        view = self.view()
        self.feed(view)
        view.apply({"e": "task", "name": "роль : " + "очень длинное название задачи " * 12})
        view.apply({"e": "result", "host": "h" * 60, "status": "changed", "task": "z" * 300})
        for width in (48, 60, 80, 99):
            for line in self.lines(view, width=width):
                self.assertLessEqual(len(line), width, line)

    # Обрезка строк. Владелец показал экран deploy, где названия задач в
    # «ИЗМЕНЕНИЯ И ОШИБКИ» заканчивались многоточием («security : Установка шлюза
    # команд, которым нужен пароль…»). Название не обрезается: оно переносится
    # под свой столбец, а высота блоков не уменьшается, чтобы экран не прыгал.

    LONG_TASK = (
        "security : Установка шлюза команд, которым нужен пароль sudo администратора, на каждый сервер каскада"
    )
    LONGEST_NAME = (
        "operations : Связывание запуска клиентских и базового EXIT интерфейса с восстановлением peers и маршрутов"
    )

    def test_long_task_names_are_wrapped_not_cut(self) -> None:
        view = self.view()
        view.apply({"e": "play", "name": "Обновление терминального интерфейса KalimeraWG без изменения каскада"})
        view.apply({"e": "task", "name": self.LONGEST_NAME})
        view.apply({"e": "result", "host": "entry-managed", "status": "changed", "task": self.LONG_TASK})
        view.apply({"e": "result", "host": "exit-standby-managed", "status": "changed", "task": "sing_box : Каталог"})
        for width in (60, 80, 99):
            with self.subTest(width=width):
                lines = self.lines(view, width=width)
                text = "\n".join(lines)
                self.assertNotIn("…", text)
                flat = " ".join(text.split())
                self.assertIn(self.LONG_TASK, flat)
                self.assertIn(self.LONGEST_NAME.replace(" : ", " · "), flat)
                self.assertIn("Обновление терминального интерфейса KalimeraWG без изменения каскада", flat)
                for line in lines:
                    self.assertLessEqual(len(line), width, line)
        # Продолжение названия стоит под своим столбцом: время, сервер и итог - только в первой строке.
        lines = self.lines(view, width=99)
        first = [index for index, line in enumerate(lines) if "security : Установка" in line][0]
        column = lines[first].index("security")
        self.assertEqual(lines[first + 1][:column].strip(), "")
        self.assertNotEqual(lines[first + 1][column:column + 1], " ")
        self.assertRegex(lines[first + 2], r"^  12:04:31  exit-standby-managed  изменено  sing_box : Каталог$")

    def test_wrapped_blocks_do_not_shrink_between_frames(self) -> None:
        view = self.view()
        view.apply({"e": "task", "name": "роль : " + "длинное название задачи " * 6})
        view.apply({"e": "result", "host": "entry-managed", "status": "changed", "task": self.LONG_TASK})
        tall = self.lines(view)
        view.apply({"e": "task", "name": "роль : коротко"})
        for _ in range(progress.VIEW_EVENTS_KEPT):
            view.apply({"e": "result", "host": "entry-managed", "status": "changed", "task": "коротко"})
        short = self.lines(view)
        self.assertGreaterEqual(len(short), len(tall))
        # Шкала хода стоит на той же строке или ниже: вверх она не прыгает.
        bar = [index for index, line in enumerate(short) if "прошло" in line][0]
        self.assertGreaterEqual(bar, [index for index, line in enumerate(tall) if "прошло" in line][0])

    def test_events_that_do_not_fit_whole_wait_and_newest_stay(self) -> None:
        view = self.view()
        for number in range(progress.VIEW_EVENTS_KEPT):
            view.apply({"e": "result", "host": "entry-managed", "status": "changed", "task": f"{number} " + self.LONG_TASK})
        ui = progress.KalimeraUi(fancy=False, width=99)
        lines = view._event_lines(ui, 5)
        self.assertLessEqual(len(lines), 5)
        text = " ".join(" ".join(lines).split())
        self.assertIn(f"{progress.VIEW_EVENTS_KEPT - 1} security", text)
        self.assertNotIn("…", text)
        self.assertEqual(view._event_lines(ui, 0), [])

    def test_newest_event_is_shown_even_when_it_does_not_fit_whole(self) -> None:
        # Раньше запись, не вошедшая целиком, не показывалась вовсе: в низком окне
        # не было видно и события об ошибке. Теперь видно её начало с пометкой «…».
        event = {"e": "result", "host": "entry-managed", "status": "failed", "task": self.LONG_TASK * 3,
                 "message": "rc 1"}
        for width in (60, 99):
            for fancy in (False, True):
                with self.subTest(width=width, fancy=fancy):
                    ui = progress.KalimeraUi(fancy=fancy, width=width)
                    whole = self.view()
                    whole.apply(event)
                    self.assertGreater(len(whole._event_lines(ui, 40)), 2)
                    for room in (1, 2):
                        view = self.view()
                        view.apply(event)
                        lines = view._event_lines(ui, room)
                        self.assertEqual(len(lines), room)
                        plain = [re.sub(r"\033\[[0-9;]*m", "", line) for line in lines]
                        self.assertRegex(plain[0], r"^  12:04:31  entry-managed  \S")
                        self.assertTrue(plain[-1].endswith(" …"), plain)
                        for line in plain:
                            self.assertLessEqual(len(line), width, line)
                            # Управляющая последовательность цвета не разрезана.
                            self.assertNotIn("\033", line)

    def test_low_terminal_keeps_the_progress_bar_and_the_log_path(self) -> None:
        # Окно в 12-14 строк с длинными названиями раздела и задачи: раньше они
        # занимали по две-три строки, и шкала хода с путём журнала уходили за край.
        view = self.view()
        view.apply({"e": "play", "name": "Обновление терминального интерфейса KalimeraWG без изменения каскада " * 2})
        view.apply({"e": "task", "name": self.LONGEST_NAME + " и повторно " + self.LONGEST_NAME})
        view.apply({"e": "result", "host": "entry-managed", "status": "failed", "task": self.LONG_TASK, "message": "x"})
        view.apply({"e": "progress", "percent": 41, "elapsed": 432.0, "remaining": 540.0})
        view.log_path = Path("/run/kalimera-deploy/deploy-20261222-120636-b219.log")
        for rows in (12, 13, 14, 16):
            for width in (60, 80, 99):
                with self.subTest(rows=rows, width=width):
                    lines = self.lines(view, rows=rows, width=width)
                    self.assertLess(len(lines), rows)
                    text = "\n".join(lines)
                    self.assertIn("▶ 2  установка серверов", text)
                    self.assertRegex(text, r" 41% ")
                    self.assertIn("deploy-20261222-120636-b219.log", text)
                    self.assertRegex(text, r"Раздел +Обновление")
                    self.assertRegex(text, r"Задача +operations")
        # В окне обычной высоты раздел и задача по-прежнему переносятся целиком.
        tall = " ".join("\n".join(self.lines(view, rows=40, width=99)).split())
        self.assertEqual(tall.count("с восстановлением peers и маршрутов"), 2)
        self.assertEqual(tall.count("без изменения каскада"), 2)

    def test_window_narrower_than_the_screen_gets_one_line(self) -> None:
        view = self.view()
        self.feed(view)
        for width in (20, 30, 47):
            (line,) = view.narrow_line(width)
            self.assertLessEqual(len(line), width)
            self.assertIn("41%", line)
        self.assertIn("шаг 2 из 4", view.narrow_line(47)[0])

    def test_log_path_is_never_cut(self) -> None:
        view = self.view()
        view.log_path = Path("/run/kalimera-deploy/deploy-20261222-120636-b219.log")
        text = "\n".join(self.lines(view, width=60))
        self.assertIn("Полный журнал:\n  /run/kalimera-deploy/deploy-20261222-120636-b219.log", text)
        self.assertIn("Полный журнал: /run/kalimera-deploy/deploy-20261222-120636-b219.log", "\n".join(self.lines(view)))

    def test_small_terminal_drops_changes_then_servers_then_other_steps(self) -> None:
        view = self.view()
        self.feed(view)
        full = self.lines(view, rows=40)
        for rows in (40, 24, 18, 14, 12):
            with self.subTest(rows=rows):
                lines = self.lines(view, rows=rows)
                # Экран всегда ниже терминала: иначе курсор не вернулся бы к его началу.
                self.assertLess(len(lines), rows)
                text = "\n".join(lines)
                self.assertIn("▶ 2  установка серверов", text)
                self.assertRegex(text, r" 41% ")
        self.assertIn("ИЗМЕНЕНИЯ И ОШИБКИ", "\n".join(full))
        small = "\n".join(self.lines(view, rows=12))
        self.assertNotIn("ИЗМЕНЕНИЯ И ОШИБКИ", small)
        self.assertNotIn("СЕРВЕРЫ", small)
        self.assertNotIn("аудит серверов", small)

    def test_finished_step_leaves_one_line(self) -> None:
        view = self.view()
        self.feed(view)
        summary = view.summary(progress.KalimeraUi(fancy=False, width=99), ok=True)
        self.assertEqual(summary, ["  ✓ шаг 2 из 4 · установка серверов · 6 мин · изменений: 1"])
        calm = self.view()
        self.assertIn("без изменений", calm.summary(progress.KalimeraUi(fancy=False, width=99), ok=True)[0])

    def test_failed_step_names_server_task_reason_and_log(self) -> None:
        view = self.view()
        self.feed(view)
        view.apply({
            "e": "result", "host": "exit-managed", "status": "failed",
            "task": "awg3_transit : Сборка", "message": "non-zero return code",
        })
        text = "\n".join(view.summary(progress.KalimeraUi(fancy=False, width=99), ok=False))
        self.assertIn("✗ шаг 2 из 4 · установка серверов", text)
        self.assertRegex(text, r"Сервер +exit-managed · задача не выполнена")
        self.assertRegex(text, r"Задача +awg3_transit : Сборка")
        self.assertRegex(text, r"Ошибка +✗ non-zero return code")
        self.assertRegex(text, r"Журнал +/run/kalimera-deploy/deploy-x.log")
        gone = self.view()
        gone.apply({"e": "result", "host": "front-managed", "status": "unreachable", "task": "t", "message": "timeout"})
        self.assertIn("front-managed · сервер недоступен", "\n".join(gone.summary(progress.KalimeraUi(fancy=False), ok=False)))

    def test_failure_before_the_first_task_shows_the_end_of_the_log(self) -> None:
        view = self.view()
        text = "\n".join(view.summary(
            progress.KalimeraUi(fancy=False, width=99), ok=False, log_tail=["ERROR! the playbook could not be found"]
        ))
        self.assertRegex(text, r"Вывод +✗ ERROR! the playbook could not be found")


class LivePainterTests(unittest.TestCase):
    """Перерисовка на месте: что уходит в терминал и что остаётся на экране."""

    def test_repaint_replaces_the_block_and_leaves_no_old_lines(self) -> None:
        terminal = FakeTerminal()
        painter = progress.LivePainter(terminal)
        painter.paint(["первая", "вторая", "третья"])
        painter.paint(["новая первая", "новая вторая"])
        screen = Screen().feed(terminal.data)
        self.assertEqual(screen.lines, ["новая первая", "новая вторая", ""])
        # Ни области прокрутки, ни сохранения курсора: только то, что умеет любой терминал.
        self.assertNotRegex(terminal.data, r"\x1b\[\d*;\d*r|\x1b7|\x1b8|\x1b\[\d+;\d+H")

    def test_same_lines_are_not_written_again(self) -> None:
        terminal = FakeTerminal()
        painter = progress.LivePainter(terminal)
        painter.paint(["а", "б"])
        written = terminal.data
        painter.paint(["а", "б"])
        self.assertEqual(terminal.data, written)

    def test_one_paint_is_one_write(self) -> None:
        terminal = FakeTerminal()
        painter = progress.LivePainter(terminal)
        painter.paint(["а", "б"])
        self.assertEqual(terminal.flushes, 1)

    def test_released_block_stays_and_the_next_one_goes_below(self) -> None:
        terminal = FakeTerminal()
        painter = progress.LivePainter(terminal)
        painter.paint(["шаг 1: много", "строк"])
        painter.paint(["✓ шаг 1"])
        painter.release()
        self.assertTrue(Screen().feed(terminal.data).cursor_visible)
        second = progress.LivePainter(terminal)
        second.paint(["шаг 2", "идёт"])
        screen = Screen().feed(terminal.data)
        self.assertEqual(screen.lines, ["✓ шаг 1", "шаг 2", "идёт", ""])
        self.assertFalse(screen.cursor_visible)
        second.release()
        self.assertTrue(Screen().feed(terminal.data).cursor_visible)

    def test_screen_is_only_for_a_real_terminal_of_enough_size(self) -> None:
        terminal = FakeTerminal()
        terminal.fileno = lambda: 1
        size = os.terminal_size((100, 24))
        with mock.patch.object(progress.os, "get_terminal_size", return_value=size):
            self.assertTrue(progress.live_view_supported(terminal, {"TERM": "xterm"}))
            self.assertFalse(progress.live_view_supported(terminal, {"TERM": "dumb"}))
            self.assertFalse(progress.live_view_supported(terminal, {}))
            # Владелец может вернуть прежний вывод Ansible; прежнее имя переключателя действует.
            self.assertFalse(progress.live_view_supported(terminal, {"TERM": "xterm", progress.ENV_VIEW: "plain"}))
            self.assertFalse(progress.live_view_supported(terminal, {"TERM": "xterm", progress.ENV_FOOTER: "0"}))
            terminal.tty = False
            self.assertFalse(progress.live_view_supported(terminal, {"TERM": "xterm"}))
        terminal.tty = True
        for small in (os.terminal_size((100, 11)), os.terminal_size((59, 24))):
            with mock.patch.object(progress.os, "get_terminal_size", return_value=small):
                self.assertFalse(progress.live_view_supported(terminal, {"TERM": "xterm"}))

    def test_events_are_read_line_by_line_and_a_half_written_line_waits(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events"
            path.write_text('{"e": "play", "name": "A"}\nмусор\n[1]\n{"e": "task", "na', encoding="utf-8")
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(progress.read_events(handle), [{"e": "play", "name": "A"}])
                with open(path, "a", encoding="utf-8") as writer:
                    writer.write('me": "B"}\n')
                self.assertEqual(progress.read_events(handle), [{"e": "task", "name": "B"}])

    def test_log_is_private_kept_in_memory_and_old_ones_are_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = progress.log_directory({progress.ENV_LOG_DIR: str(Path(temporary) / "logs")})
            self.assertEqual(directory, Path(temporary) / "logs")
            if os.name == "posix":
                self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            for number in range(5):
                (directory / f"deploy-2026010{number}-000000-aaaa.log").write_text("x", encoding="utf-8")
            created = progress.new_log_file(directory)
            names = sorted(item.name for item in directory.glob("deploy-*.log"))
            self.assertEqual(len(names), progress.LOGS_KEPT)
            self.assertIn(created.name, names)
            self.assertNotIn("deploy-20260100-000000-aaaa.log", names)
            if os.name == "posix":
                self.assertEqual(created.stat().st_mode & 0o777, 0o600)
        # Без переменной журнал root лежит в /run: в памяти, до перезагрузки.
        source = (ROOT / "scripts" / "lib" / "deploy_progress.py").read_text(encoding="utf-8")
        self.assertIn('Path("/run/kalimera-deploy")', source)


class TimelineTests(unittest.TestCase):
    def test_without_history_tasks_weigh_by_module(self) -> None:
        timeline = progress.StageTimeline(PLAN)
        self.assertFalse(timeline.from_history)
        self.assertEqual(timeline.weights, [1.5, 20.0, 0.0, 0.3])
        self.assertAlmostEqual(timeline.total, 21.8)

    def test_longest_install_tasks_are_named(self) -> None:
        self.assertEqual(
            progress.module_weight("ansible.builtin.apt", "amneziawg : Установка выбранных версий пакетов AmneziaWG"),
            120.0,
        )
        # Быстрая проверка с тем же словом в названии тяжёлой не считается.
        self.assertEqual(
            progress.module_weight("ansible.builtin.command", "Подготовка DKMS для текущего и следующего ядра"), 2.5
        )
        self.assertEqual(progress.module_weight("community.general.ufw", "x"), progress.DEFAULT_MODULE_WEIGHT)

    def test_history_replaces_the_guess_and_unseen_tasks_weigh_little(self) -> None:
        record = {"seconds": 100.0, "tasks": {"play | fast #0": 2.0, "play | packages #0": 90.0}}
        timeline = progress.StageTimeline(PLAN, record)
        self.assertTrue(timeline.from_history)
        self.assertEqual(timeline.weights, [2.0, 90.0, 0.0, progress.UNSEEN_TASK_WEIGHT])

    def test_position_moves_inside_a_long_task_but_not_past_its_weight(self) -> None:
        timeline = progress.StageTimeline(PLAN)
        timeline.start(0, 100.0)
        timeline.start(1, 101.0)
        self.assertAlmostEqual(timeline.done(101.0), 1.5)
        self.assertAlmostEqual(timeline.done(111.0), 11.5)
        # Задача идёт дольше ожидаемого: положение ждёт у её конца.
        self.assertAlmostEqual(timeline.done(500.0), 21.5)
        self.assertLess(timeline.fraction(500.0), 1.0)

    def test_position_never_goes_back_and_skipped_tasks_are_passed(self) -> None:
        timeline = progress.StageTimeline(PLAN)
        timeline.start(3, 10.0)
        before = timeline.done(10.0)
        self.assertAlmostEqual(before, 21.5)
        timeline.start(1, 11.0)
        timeline.start(99, 11.0)
        self.assertEqual(timeline.index, 3)
        self.assertGreaterEqual(timeline.done(11.0), before)

    def test_measured_durations_cover_the_time_until_the_next_planned_task(self) -> None:
        # Включённые задачи и обработчики в план не входят: их время достаётся
        # задаче, после которой они выполнялись.
        timeline = progress.StageTimeline(PLAN)
        timeline.start(0, 100.0)
        timeline.start(1, 102.0)
        timeline.start(3, 150.0)
        timeline.finish(151.0)
        self.assertEqual(
            timeline.durations, {"play | fast #0": 2.0, "play | packages #0": 48.0, "play | check #0": 1.0}
        )
        self.assertEqual(timeline.fraction(151.0), 1.0)

    def test_empty_plan_does_not_divide_by_zero(self) -> None:
        timeline = progress.StageTimeline([])
        self.assertEqual(timeline.fraction(5.0), 0.0)
        timeline.finish(6.0)
        self.assertEqual(timeline.fraction(6.0), 1.0)


class EstimateTests(unittest.TestCase):
    def test_percent_is_the_share_of_expected_time(self) -> None:
        value = progress.estimate(0.5, 100.0, before=100.0, budget=200.0, after=100.0)
        self.assertEqual(value.percent, 50)

    def test_percent_does_not_drop_between_stages(self) -> None:
        # Бюджеты этапов на весь deploy одни: конец этапа и начало следующего -
        # одна и та же доля.
        end_of_first = progress.estimate(1.0, 50.0, before=0.0, budget=45.0, after=1290.0)
        start_of_second = progress.estimate(0.0, 0.0, before=45.0, budget=900.0, after=390.0, elapsed_before=50.0)
        self.assertEqual(end_of_first.percent, start_of_second.percent)

    def test_percent_never_reaches_100_before_the_installer_says_so(self) -> None:
        self.assertEqual(progress.estimate(1.0, 10.0, before=90.0, budget=10.0, after=0.0).percent, 99)

    def test_floor_keeps_the_shown_percent(self) -> None:
        self.assertEqual(progress.estimate(0.0, 0.0, before=0.0, budget=100.0, after=0.0, floor=37).percent, 37)

    def test_remaining_starts_from_the_expected_duration(self) -> None:
        value = progress.estimate(0.0, 0.0, before=45.0, budget=900.0, after=390.0)
        self.assertAlmostEqual(value.remaining, 1290.0)

    def test_remaining_follows_the_actual_pace_from_the_middle_of_the_stage(self) -> None:
        # Половина этапа заняла 600 с вместо ожидаемых 450: остаток - ещё 600, а не 450.
        value = progress.estimate(0.5, 600.0, before=0.0, budget=900.0, after=100.0)
        self.assertAlmostEqual(value.remaining, 700.0)
        # В начале этапа скорости ещё не верят полностью.
        early = progress.estimate(0.1, 180.0, before=0.0, budget=900.0, after=0.0)
        self.assertGreater(early.remaining, 0.9 * 900 * 0.99)
        self.assertLess(early.remaining, 0.9 * 1800)

    def test_elapsed_adds_the_finished_stages(self) -> None:
        self.assertEqual(progress.estimate(0.2, 30.0, before=1.0, budget=1.0, after=1.0, elapsed_before=400.0).elapsed, 430.0)

    def test_finished_stage_leaves_only_the_later_stages(self) -> None:
        self.assertEqual(progress.estimate(1.0, 77.0, before=10.0, budget=80.0, after=45.0).remaining, 45.0)


class ProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "state" / progress.PROFILE_NAME

    def test_saved_stage_is_read_back(self) -> None:
        self.assertTrue(progress.save_stage(self.path, "apply:site.yml", 312.44, {"a | b #0": 1.234}))
        self.assertTrue(progress.save_stage(self.path, "verify.yml", 40.0, {}))
        profile = progress.load_profile(self.path)
        self.assertEqual(profile["stages"]["apply:site.yml"]["seconds"], 312.4)
        self.assertEqual(profile["stages"]["apply:site.yml"]["tasks"], {"a | b #0": 1.23})
        self.assertEqual(progress.stage_seconds("apply:site.yml", profile), 312.4)
        self.assertEqual(progress.stage_seconds("verify.yml", profile), 40.0)

    def test_journal_holds_only_names_and_seconds(self) -> None:
        progress.save_stage(self.path, "verify.yml", 40.0, {"play | task #0": 2.0})
        document = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(set(document), {"version", "stages"})
        self.assertEqual(set(document["stages"]["verify.yml"]), {"seconds", "tasks", "recorded"})

    def test_missing_broken_or_foreign_journal_means_defaults(self) -> None:
        empty = {"version": progress.PROFILE_VERSION, "stages": {}}
        self.assertEqual(progress.load_profile(self.path), empty)
        self.assertEqual(progress.load_profile(None), empty)
        self.path.parent.mkdir(parents=True)
        for text in ("{not json", "[]", json.dumps({"version": 99, "stages": {"verify.yml": {"seconds": 5}}}),
                     json.dumps({"version": progress.PROFILE_VERSION, "stages": "x"})):
            self.path.write_text(text, encoding="utf-8")
            with self.subTest(text=text):
                self.assertEqual(progress.load_profile(self.path), empty)
        self.assertEqual(
            progress.stage_seconds("install:site.yml", empty), progress.DEFAULT_STAGE_SECONDS["install:site.yml"]
        )
        self.assertEqual(progress.stage_seconds("something.yml", empty), progress.DEFAULT_OTHER_STAGE_SECONDS)

    def test_unusable_values_are_dropped_from_the_journal(self) -> None:
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps({"version": progress.PROFILE_VERSION, "stages": {
            "verify.yml": {"seconds": -5, "tasks": {"good": 1.5, "bad": "x", "negative": -1}},
            "broken": 7,
        }}), encoding="utf-8")
        profile = progress.load_profile(self.path)
        self.assertEqual(profile["stages"], {"verify.yml": {"seconds": None, "tasks": {"good": 1.5}}})

    def test_journal_that_cannot_be_written_does_not_stop_the_deploy(self) -> None:
        blocker = Path(self.tmp.name) / "file"
        blocker.write_text("x", encoding="utf-8")
        self.assertFalse(progress.save_stage(blocker / "inside" / "timing.json", "verify.yml", 1.0, {}))
        self.assertFalse(progress.save_stage(None, "verify.yml", 1.0, {}))

    def test_sample_from_the_repository_serves_until_there_is_a_journal(self) -> None:
        baseline = {"version": 1, "stages": {"install:site.yml": {"seconds": 700.0, "tasks": {"k": 3.0}}}}
        empty = progress.load_profile(None)
        self.assertEqual(progress.stage_seconds("install:site.yml", empty, baseline), 700.0)
        self.assertEqual(progress.stage_record("install:site.yml", empty, baseline)["tasks"], {"k": 3.0})
        progress.save_stage(self.path, "install:site.yml", 820.0, {"k": 5.0})
        own = progress.load_profile(self.path)
        self.assertEqual(progress.stage_seconds("install:site.yml", own, baseline), 820.0)


class TrackerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / progress.PROFILE_NAME

    def tracker(self, stages: list[str], **kwargs) -> progress.DeployProgress:
        return progress.DeployProgress(stages, self.path, baseline_path=None, environment={}, **kwargs)

    def test_stage_gets_its_place_in_the_whole_deploy(self) -> None:
        tracker = self.tracker(list(deploy.CLEAN_INSTALL_STAGES), groups=["entry", "exit"])
        env = tracker.begin("audit.yml")
        self.assertEqual(env[progress.ENV_STAGE], "audit.yml")
        self.assertEqual(env[progress.ENV_LABEL], "шаг 1 из 6: аудит серверов")
        seconds = progress.DEFAULT_STAGE_SECONDS
        later = sum(seconds[kind] for kind in deploy.CLEAN_INSTALL_STAGES[1:])
        self.assertEqual(float(env[progress.ENV_BEFORE]), 0.0)
        self.assertEqual(float(env[progress.ENV_BUDGET]), seconds["audit.yml"])
        self.assertEqual(float(env[progress.ENV_AFTER]), later + progress.TAIL_SECONDS)
        self.assertEqual(env[progress.ENV_GROUPS], "entry,exit")
        self.assertEqual(env[progress.ENV_PROFILE], str(self.path))
        tracker.end(50.0)
        env = tracker.begin("install:site.yml")
        self.assertEqual(env[progress.ENV_LABEL], "шаг 2 из 6: установка серверов")
        self.assertEqual(float(env[progress.ENV_BEFORE]), seconds["audit.yml"])
        self.assertEqual(float(env[progress.ENV_ELAPSED]), 50.0)
        # Доля первого этапа в ожидаемом времени всего deploy.
        whole = seconds["audit.yml"] + later + progress.TAIL_SECONDS
        self.assertEqual(env[progress.ENV_FLOOR], str(int(seconds["audit.yml"] * 100 / whole)))

    def test_two_verify_stages_are_taken_in_order(self) -> None:
        tracker = self.tracker(list(deploy.RESUME_STAGES))
        labels = []
        for kind in deploy.RESUME_STAGES:
            labels.append(tracker.begin(kind)[progress.ENV_LABEL])
            tracker.end(10.0)
        self.assertEqual(labels, [
            "шаг 1 из 4: настройка серверов", "шаг 2 из 4: проверка каскада",
            "шаг 3 из 4: запуск мониторинга", "шаг 4 из 4: проверка каскада",
        ])
        # Итог называет и время каждого этапа: по нему видно, на что ушёл deploy.
        self.assertEqual(
            tracker.summary(),
            "Deploy занял 40 с. Шаги: настройка серверов 10 с · проверка каскада 10 с · "
            "запуск мониторинга 10 с · проверка каскада 10 с.",
        )

    def test_failed_stage_is_repeated_in_the_same_place(self) -> None:
        tracker = self.tracker(list(deploy.RESUME_STAGES))
        first = tracker.begin("apply:site.yml")
        tracker.end(120.0, ok=False)
        again = tracker.begin("apply:site.yml")
        self.assertEqual(again[progress.ENV_LABEL], first[progress.ENV_LABEL])
        self.assertEqual(again[progress.ENV_FLOOR], "0")
        self.assertEqual(float(again[progress.ENV_ELAPSED]), 120.0)
        self.assertEqual(len(tracker.stages), 4)
        # Неудачная попытка входит в общее время, но не в список этапов.
        tracker.end(90.0)
        self.assertEqual(tracker.measured, [("apply:site.yml", 90.0)])
        self.assertEqual(tracker.summary(), "Deploy занял 4 мин.")

    def test_unplanned_run_joins_the_plan_and_the_percent_does_not_drop(self) -> None:
        # Откат после неудачного обновления: ещё один site.yml и verify.yml сверх плана.
        tracker = self.tracker(list(deploy.RESUME_STAGES))
        for kind in deploy.RESUME_STAGES:
            tracker.begin(kind)
            tracker.end(5.0)
        floor = tracker.floor
        env = tracker.begin("apply:site.yml")
        self.assertEqual(env[progress.ENV_LABEL], "шаг 5 из 5: настройка серверов")
        self.assertEqual(env[progress.ENV_FLOOR], str(floor))
        self.assertGreater(floor, 80)

    def test_expected_durations_come_from_the_journal_and_stay_for_the_whole_deploy(self) -> None:
        progress.save_stage(self.path, "apply:site.yml", 500.0, {})
        tracker = self.tracker(list(deploy.RESUME_STAGES))
        self.assertEqual(float(tracker.begin("apply:site.yml")[progress.ENV_BUDGET]), 500.0)
        # Плагин дописал журнал во время этапа: доли этапов от этого не меняются.
        progress.save_stage(self.path, "apply:site.yml", 20.0, {})
        tracker.end(20.0)
        self.assertEqual(float(tracker.begin("verify.yml")[progress.ENV_BEFORE]), 500.0)
        # Следующий deploy считает уже по новому времени.
        self.assertEqual(self.tracker(list(deploy.RESUME_STAGES)).seconds("apply:site.yml"), 20.0)

    def test_environment_enables_the_plugin_and_keeps_other_callbacks(self) -> None:
        tracker = self.tracker(["terminal.yml"])
        env = tracker.environment({"PATH": "/bin", "ANSIBLE_CALLBACKS_ENABLED": "profile_tasks"}, "terminal.yml")
        self.assertEqual(env["PATH"], "/bin")
        self.assertEqual(env["ANSIBLE_CALLBACKS_ENABLED"], "profile_tasks,kalimera_progress")
        self.assertEqual(env["ANSIBLE_CALLBACK_PLUGINS"], str(ROOT / "scripts" / "callback_plugins"))
        self.assertTrue((ROOT / "scripts" / "callback_plugins" / "kalimera_progress.py").is_file())

    def test_owner_can_switch_the_lines_off(self) -> None:
        for value in ("0", "no", "off", "false"):
            with self.subTest(value=value):
                tracker = progress.DeployProgress([], self.path, environment={progress.ENV_SWITCH: value})
                self.assertFalse(tracker.active)
        self.assertTrue(progress.DeployProgress([], self.path, environment={}).active)


class InstallerWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / "state"
        self.hosts = Path(self.tmp.name) / "hosts.yml"
        deploy.yaml_write(self.hosts, {"all": {"children": {
            "entry": {"hosts": {"entry-managed": {}}},
            "exit": {"hosts": {"exit-managed": {}}},
            "front": {"hosts": {}},
        }}})
        self.addCleanup(setattr, deploy, "DEPLOY_PROGRESS", None)

    def test_without_a_tracker_the_command_runs_exactly_as_before(self) -> None:
        deploy.DEPLOY_PROGRESS = None
        with mock.patch.object(deploy, "run") as run:
            deploy.run_playbook(["ansible-playbook", "x.yml"], "verify.yml")
        run.assert_called_once_with(["ansible-playbook", "x.yml"])

    def test_tracked_run_gets_the_stage_and_the_plugin(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(progress.ENV_SWITCH, None)
            deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        with mock.patch.object(deploy, "run") as run, \
                mock.patch.object(deploy, "require_command", side_effect=lambda name: name):
            deploy.ansible(Path("/repo"), self.hosts, Path("/vault"), "playbooks/site.yml", {"awg_enable_fail2ban": True})
        env = run.call_args.kwargs["env"]
        self.assertEqual(env[progress.ENV_STAGE], "apply:site.yml")
        self.assertEqual(env[progress.ENV_LABEL], "шаг 1 из 4: настройка серверов")
        # FRONT в inventory нет: его play в оценку не входит.
        self.assertEqual(env[progress.ENV_GROUPS], "entry,exit")
        self.assertEqual(env[progress.ENV_PROFILE], str(self.state / progress.PROFILE_NAME))
        self.assertIn("kalimera_progress", env["ANSIBLE_CALLBACKS_ENABLED"])
        self.assertEqual(deploy.DEPLOY_PROGRESS.cursor, 1)

    def test_failed_run_is_counted_and_the_error_goes_on(self) -> None:
        deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        with mock.patch.object(deploy, "run", side_effect=SystemExit("boom")), self.assertRaises(SystemExit):
            deploy.run_playbook(["ansible-playbook"], "apply:site.yml")
        self.assertEqual(deploy.DEPLOY_PROGRESS.cursor, 0)
        self.assertIsNone(deploy.DEPLOY_PROGRESS.current)

    def screen_run(self, kind: str, code: int | None) -> tuple[mock.Mock, mock.Mock]:
        """Шаг в терминале: экран хода возвращает code (None - экран не завёлся)."""
        tracker = deploy.DEPLOY_PROGRESS

        def stage_run(_argv, stage_kind, _env, _stream):
            # Настоящий run_stage начинает шаг сам, как только экран завёлся.
            if code is not None:
                tracker.begin(stage_kind)
            return code

        with mock.patch.object(progress, "live_view_supported", return_value=True), \
                mock.patch.object(tracker, "run_stage", side_effect=stage_run) as stage, \
                mock.patch.object(deploy, "run") as run:
            deploy.run_playbook(["ansible-playbook"], kind)
        return stage, run

    def test_step_in_a_terminal_goes_through_the_screen(self) -> None:
        deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        stage, run = self.screen_run("apply:site.yml", 0)
        run.assert_not_called()
        self.assertEqual(stage.call_args.args[:2], (["ansible-playbook"], "apply:site.yml"))
        self.assertEqual(deploy.DEPLOY_PROGRESS.cursor, 1)

    def test_failed_step_stops_the_deploy_and_names_the_log(self) -> None:
        deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        deploy.DEPLOY_PROGRESS.log_path = Path("/run/kalimera-deploy/deploy-x.log")
        with self.assertRaises(SystemExit) as raised:
            self.screen_run("apply:site.yml", 2)
        self.assertIn("deploy-x.log", str(raised.exception))
        self.assertIn("секретные данные не показаны", str(raised.exception))
        self.assertEqual(deploy.DEPLOY_PROGRESS.cursor, 0)

    def test_screen_that_cannot_start_falls_back_to_the_plain_run(self) -> None:
        deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        _stage, run = self.screen_run("apply:site.yml", None)
        self.assertEqual(run.call_args.kwargs["env"][progress.ENV_STAGE], "apply:site.yml")
        self.assertEqual(deploy.DEPLOY_PROGRESS.cursor, 1)

    def test_without_a_terminal_the_step_runs_as_before(self) -> None:
        deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        with mock.patch.object(deploy.DEPLOY_PROGRESS, "run_stage") as stage, mock.patch.object(deploy, "run") as run:
            deploy.run_playbook(["ansible-playbook"], "apply:site.yml")
        stage.assert_not_called()
        run.assert_called_once()

    def test_installer_gives_the_cursor_back_however_it_stops(self) -> None:
        deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        for release in (deploy.release_progress_footer, deploy.finish_deploy_progress):
            terminal = FakeTerminal()
            painter = progress.LivePainter(terminal)
            painter.paint(["идёт шаг"])
            tracker = deploy.DEPLOY_PROGRESS or progress.DeployProgress([], None, environment={})
            deploy.DEPLOY_PROGRESS = tracker
            tracker.painter = painter
            with self.subTest(release=release.__name__), mock.patch("builtins.print"):
                release()
            self.assertTrue(Screen().feed(terminal.data).cursor_visible)
            self.assertIsNone(tracker.painter)
        source = Path(deploy.__file__).read_text(encoding="utf-8")
        self.assertIn("atexit.register(release_progress_footer)", source)

    def test_cleanup_after_the_steps_is_one_line_and_its_output_goes_to_the_log(self) -> None:
        # Завершающая очистка печатала задачи Ansible прямо в терминал и уносила
        # экран deploy вверх.
        deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        log = Path(self.tmp.name) / "deploy.log"
        log.write_text("", encoding="utf-8")
        deploy.DEPLOY_PROGRESS.log_path = log
        for code, expected in ((0, r"^  ✓ завершение · \d+ с$"), (3, r"^  ! завершение: не выполнено$")):
            terminal = FakeTerminal()
            argv = [sys.executable, "-c", f"import sys, time; print('TASK [секрет экрана]'); time.sleep(0.4); sys.exit({code})"]
            with self.subTest(code=code), \
                    mock.patch.object(progress, "live_view_supported", return_value=True), \
                    mock.patch.object(deploy, "color_output_enabled", return_value=False), \
                    mock.patch.object(deploy.sys, "stdout", terminal):
                self.assertTrue(deploy.run_quiet_step(argv, "завершение"))
            screen = Screen().feed(terminal.data)
            self.assertRegex(screen.lines[0], expected)
            self.assertNotIn("TASK [", terminal.data)
            self.assertIn("▶ завершение", terminal.data)
            self.assertTrue(screen.cursor_visible)
            if code:
                self.assertIn(f"Журнал: {log}", screen.lines[1])
        text = log.read_text(encoding="utf-8")
        self.assertEqual(text.count("=== завершение ==="), 2)
        self.assertEqual(text.count("TASK [секрет экрана]"), 2)
        # Без терминала запуск остаётся прежним: его выполняет вызывающий.
        self.assertFalse(deploy.run_quiet_step(["true"], "завершение"))
        source = Path(deploy.__file__).read_text(encoding="utf-8")
        self.assertIn('if not run_quiet_step(argv, "завершение: таймеры обновлений Ubuntu и отметки deploy"):', source)

    def test_final_messages_are_one_box_at_the_bottom(self) -> None:
        terminal = FakeTerminal()
        report = deploy.FinalReport()
        with mock.patch.object(deploy, "color_output_enabled", return_value=True), \
                mock.patch.object(deploy.sys, "stdout", terminal):
            report.begin()
            print("Резервная копия контроллера сохранена: EXIT, FRONT.")
            print("Deploy занял 14 мин. Шаги: настройка серверов 13 мин · проверка каскада 6 с.")
            print()
            print("sing-box 1.14.7 установлен и проверен; клиентские конфиги и профили не изменились.")
            self.assertEqual(terminal.data, "")
            with mock.patch.object(deploy, "color_output_enabled", return_value=False):
                self.assertTrue(report.show("deploy завершён"))
        lines = terminal.data.strip("\n").splitlines()
        self.assertEqual((lines[0][0], lines[-1][0]), ("┌", "└"))
        self.assertIn("│ OK  deploy завершён", lines[1])
        text = "\n".join(lines)
        for fragment in ("Резервная копия контроллера сохранена: EXIT, FRONT.", "Deploy занял 14 мин.",
                         "sing-box 1.14.7 установлен и проверен"):
            self.assertIn(fragment, text)
        self.assertTrue(all(len(line) == len(lines[0]) for line in lines))
        # Сбой копии состояния делает рамку жёлтой.
        terminal = FakeTerminal()
        with mock.patch.object(deploy, "color_output_enabled", return_value=True), \
                mock.patch.object(deploy.sys, "stdout", terminal):
            report.begin()
            print("Резервная копия контроллера не обновлена: нет связи с EXIT")
            with mock.patch.object(deploy, "color_output_enabled", return_value=False):
                report.show("deploy завершён")
        self.assertIn("│ WARN  deploy завершён", terminal.data)

    def test_final_messages_are_printed_as_before_without_a_terminal(self) -> None:
        report = deploy.FinalReport()
        stream = FakeTerminal(tty=False)
        with mock.patch.object(deploy.sys, "stdout", stream):
            report.begin()
            print("Deploy занял 14 мин.")
            self.assertFalse(report.show("deploy завершён"))
        self.assertEqual(stream.data, "Deploy занял 14 мин.\n")

    def test_installer_that_stops_before_the_box_gives_the_output_back(self) -> None:
        terminal = FakeTerminal()
        report = deploy.FinalReport()
        with mock.patch.object(deploy, "color_output_enabled", return_value=True), \
                mock.patch.object(deploy.sys, "stdout", terminal):
            report.begin()
            print("Резервная копия контроллера сохранена: EXIT.")
            report.restore()
            self.assertIs(deploy.sys.stdout, terminal)
            print("после")
        self.assertEqual(terminal.data, "Резервная копия контроллера сохранена: EXIT.\nпосле\n")
        self.assertFalse(report.show("deploy завершён"))

    def test_box_is_the_last_thing_on_the_screen_after_the_summary(self) -> None:
        terminal = FakeTerminal()
        report = deploy.FinalReport()
        with mock.patch.object(deploy, "color_output_enabled", return_value=True), \
                mock.patch.object(deploy.sys, "stdout", terminal):
            report.begin()
            print("Deploy занял 14 мин.")
            self.assertTrue(report.stop())
            print("сводка конфигурации")
            with mock.patch.object(deploy, "color_output_enabled", return_value=False):
                self.assertTrue(report.emit("deploy завершён"))
        self.assertTrue(terminal.data.startswith("сводка конфигурации\n"))
        self.assertEqual(terminal.data.rstrip("\n").splitlines()[-1][0], "└")
        self.assertIn("Deploy занял 14 мин.", terminal.data.split("┌", 1)[1])
        source = Path(deploy.__file__).read_text(encoding="utf-8")
        resume = source[source.index("DEPLOY_FINAL.stop()\n        show_deployment_summary(production)"):]
        self.assertLess(resume.index("show_generated_account_passwords"), resume.index("DEPLOY_FINAL.emit("))

    def test_untracked_run_writes_nothing_to_the_terminal(self) -> None:
        deploy.DEPLOY_PROGRESS = None
        terminal = FakeTerminal()
        with mock.patch.dict(os.environ, {"TERM": "xterm"}), \
                mock.patch.object(deploy.sys, "stdout", terminal), \
                mock.patch.object(deploy, "run"):
            deploy.run_playbook(["ansible-playbook"], "verify.yml")
        self.assertEqual(terminal.data, "")

    def test_switched_off_lines_leave_the_command_untouched(self) -> None:
        with mock.patch.dict(os.environ, {progress.ENV_SWITCH: "0"}):
            deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        with mock.patch.object(deploy, "run") as run:
            deploy.run_playbook(["ansible-playbook"], "verify.yml")
        run.assert_called_once_with(["ansible-playbook"])
        with mock.patch("builtins.print") as printed:
            deploy.finish_deploy_progress()
        printed.assert_not_called()

    def test_unreadable_inventory_only_loses_the_lines(self) -> None:
        deploy.start_deploy_progress(["terminal.yml"], self.state, Path(self.tmp.name) / "absent.yml")
        self.assertIsNone(deploy.DEPLOY_PROGRESS)

    def test_finish_reports_the_total_once(self) -> None:
        deploy.start_deploy_progress(["terminal.yml"], self.state, self.hosts)
        with mock.patch.object(deploy, "run"):
            deploy.run_playbook(["ansible-playbook"], "terminal.yml")
        with mock.patch("builtins.print") as printed:
            deploy.finish_deploy_progress()
            deploy.finish_deploy_progress()
        self.assertEqual(printed.call_count, 1)
        self.assertRegex(printed.call_args.args[0], r"^Deploy занял \d+ с\.$")
        self.assertIsNone(deploy.DEPLOY_PROGRESS)

    def test_first_stage_is_planned_only_while_the_ssh_transition_is_pending(self) -> None:
        document = {"all": {"children": {"exit": {"hosts": {
            "exit-managed": {"security_allow_ssh_port_change": False},
            "exit-standby-managed": {"security_allow_ssh_port_change": True},
        }}}}}
        done = {"security_manage_admin_account": True, "security_finalize_admin_access": True}
        self.assertTrue(deploy.ssh_transition_pending(document, done))
        document["all"]["children"]["exit"]["hosts"]["exit-standby-managed"]["security_allow_ssh_port_change"] = False
        self.assertFalse(deploy.ssh_transition_pending(document, done))
        # Новый сервер на прежнем порту: переход на kalimera ещё впереди.
        self.assertTrue(deploy.ssh_transition_pending(document, {**done, "security_finalize_admin_access": False}))
        self.assertFalse(deploy.ssh_transition_pending({}, {}))


PLAYBOOK = """\
---
- name: Первый play
  hosts: all
  gather_facts: false
  tasks:
    - name: Быстрая задача
      ansible.builtin.debug:
        msg: one
    - name: Долгая задача
      ansible.builtin.command: sleep 2.6
      changed_when: false
    - name: Блок с запасной веткой
      block:
        - name: В блоке
          ansible.builtin.command: "true"
          changed_when: false
      rescue:
        - name: В rescue
          ansible.builtin.debug:
            msg: never
    - name: Включение
      ansible.builtin.include_tasks: included.yml

- name: Play без серверов
  hosts: front
  gather_facts: false
  tasks:
    - name: Не выполняется
      ansible.builtin.command: sleep 30

- name: Последний play
  hosts: all
  gather_facts: false
  tasks:
    - name: Финальная задача
      ansible.builtin.command: "{{ final_command | default('true') }}"
      changed_when: false
"""
INCLUDED = """\
---
- name: Включённая задача
  ansible.builtin.command: "true"
  changed_when: false
"""
INVENTORY = """\
all:
  children:
    entry:
      hosts:
        a: {ansible_connection: local, ansible_python_interpreter: "{{ ansible_playbook_python }}"}
    exit:
      hosts:
        b: {ansible_connection: local, ansible_python_interpreter: "{{ ansible_playbook_python }}"}
        c: {ansible_connection: local, ansible_python_interpreter: "{{ ansible_playbook_python }}"}
"""


class LabCase(unittest.TestCase):
    """Локальный плейбук с тремя «серверами» для настоящего ansible-playbook."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        (self.dir / "lab.yml").write_text(PLAYBOOK, encoding="utf-8")
        (self.dir / "included.yml").write_text(INCLUDED, encoding="utf-8")
        (self.dir / "hosts.yml").write_text(INVENTORY, encoding="utf-8")
        self.profile = self.dir / "state" / progress.PROFILE_NAME


@unittest.skipUnless(shutil.which("ansible-playbook"), "нужен ansible-playbook")
class LiveScreenTests(LabCase):
    """Экран хода в настоящем запуске: установщик пишет в псевдотерминал.

    Всё записанное в терминал проходит через эмулятор Screen: он ловит строки
    шире терминала и курсор, ушедший выше начала экрана, и показывает, что
    осталось на экране.
    """

    ROWS, COLUMNS = 30, 110

    def tracker(self, stages: list[str]) -> progress.DeployProgress:
        return progress.DeployProgress(
            stages, self.profile, groups=["entry", "exit"], baseline_path=None, environment={}
        )

    def step(self, tracker: progress.DeployProgress, kind: str, extra: list[str] | None = None,
             rows: int | None = None, columns: int | None = None) -> tuple[int, str]:
        """Один шаг через run_stage; возвращает код и всё, что ушло в терминал."""
        master, slave = pty.openpty()
        fcntl.ioctl(
            slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows or self.ROWS, columns or self.COLUMNS, 0, 0)
        )
        stream = os.fdopen(slave, "w", encoding="utf-8")
        chunks: list[bytes] = []

        def reader() -> None:
            while True:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    return
                if not data:
                    return
                chunks.append(data)

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        base = {
            **os.environ, "TERM": "xterm", "ANSIBLE_BECOME": "false", "ANSIBLE_LOCALHOST_WARNING": "False",
            "ANSIBLE_RETRY_FILES_ENABLED": "False", progress.ENV_LOG_DIR: str(self.dir / "logs"),
        }
        for name in (progress.ENV_SWITCH, progress.ENV_FOOTER, progress.ENV_VIEW, progress.ENV_INTERVAL):
            base.pop(name, None)
        started = time.monotonic()
        previous = os.getcwd()
        os.chdir(self.dir)
        try:
            code = tracker.run_stage(
                ["ansible-playbook", "-i", "hosts.yml", "lab.yml", *(extra or [])], kind, base, stream
            )
        finally:
            os.chdir(previous)
        tracker.end(time.monotonic() - started, ok=code == 0)
        stream.close()
        thread.join(timeout=5)
        os.close(master)
        return code, b"".join(chunks).decode("utf-8", "replace")

    def test_step_is_drawn_in_place_and_leaves_one_line(self) -> None:
        tracker = self.tracker(["apply:site.yml", "verify.yml"])
        code, raw = self.step(tracker, "apply:site.yml")
        self.assertEqual(code, 0, raw[-2000:])
        # Ни области прокрутки, ни сохранения курсора, ни абсолютных координат.
        self.assertNotRegex(raw, r"\x1b\[\d*;\d*r|\x1b7|\x1b8|\x1b\[\d+;\d+H")
        screen = Screen(self.COLUMNS).feed(plain(raw))
        self.assertRegex(screen.lines[0], r"^  ✓ шаг 1 из 2 · настройка серверов · \d+ с · без изменений$")
        self.assertEqual(screen.lines[1:], [""])
        self.assertTrue(screen.cursor_visible)
        # Во время шага экран показывал шаги, задачу, серверы и растущий процент.
        text = plain(raw)
        for fragment in ("KalimeraWG · deploy", "шаг 1 из 2", "▶ 1  настройка серверов", "· 2  проверка каскада",
                         "Первый play", "Долгая задача", "Сервер", "Полный журнал: "):
            self.assertIn(fragment, text)
        for host in ("a", "b", "c"):
            self.assertRegex(text, rf"\n\x1b\[2K  {host} +\d+ +0 +\d+ +0")
        percents = [int(value) for value in re.findall(r" +(\d+)% [█░]", text)]
        self.assertGreaterEqual(len(percents), 4)
        self.assertEqual(percents, sorted(percents))
        self.assertGreater(percents[-1], percents[0])
        # Долгая задача идёт 2,6 с: время на экране успевает смениться.
        self.assertGreaterEqual(len(set(re.findall(r"прошло (\d\d:\d\d)", text))), 3)

    def test_ansible_output_goes_to_the_log_not_to_the_terminal(self) -> None:
        tracker = self.tracker(["apply:site.yml"])
        code, raw = self.step(tracker, "apply:site.yml")
        self.assertEqual(code, 0, raw[-2000:])
        for fragment in ("TASK [", "PLAY RECAP", "ok: [a]", "Выполнено "):
            self.assertNotIn(fragment, raw)
        log = tracker.log_path.read_text(encoding="utf-8")
        for fragment in ("=== шаг 1 из 1: настройка серверов ===", "TASK [Долгая задача]", "PLAY RECAP", "Выполнено "):
            self.assertIn(fragment, log)
        self.assertNotIn("\x1b[", log)
        self.assertEqual(tracker.log_path.stat().st_mode & 0o777, 0o600)
        # Файл событий нужен только на время шага.
        self.assertEqual(list(tracker.log_path.parent.glob("*.events")), [])
        # Журнал времени пишется как раньше.
        self.assertIn("apply:site.yml", progress.load_profile(self.profile)["stages"])

    def test_next_step_starts_below_the_line_of_the_previous_one(self) -> None:
        tracker = self.tracker(["apply:site.yml", "verify.yml"])
        code, first = self.step(tracker, "apply:site.yml")
        self.assertEqual(code, 0, first[-2000:])
        code, second = self.step(tracker, "verify.yml")
        self.assertEqual(code, 0, second[-2000:])
        screen = Screen(self.COLUMNS).feed(plain(first + second))
        self.assertRegex(screen.lines[0], r"^  ✓ шаг 1 из 2 · настройка серверов")
        self.assertRegex(screen.lines[1], r"^  ✓ шаг 2 из 2 · проверка каскада")
        self.assertEqual(screen.lines[2:], [""])
        # Второй шаг показывал первый выполненным, с его временем, и общий процент не падал.
        self.assertRegex(plain(second), r"✓ 1  настройка серверов +\d+ с")
        first_percents = [int(value) for value in re.findall(r" +(\d+)% [█░]", plain(first))]
        second_percents = [int(value) for value in re.findall(r" +(\d+)% [█░]", plain(second))]
        self.assertGreaterEqual(second_percents[0], first_percents[-1])
        # Журнал один на весь deploy.
        self.assertEqual(len(list(tracker.log_path.parent.glob("deploy-*.log"))), 1)
        self.assertIn("=== шаг 2 из 2: проверка каскада ===", tracker.log_path.read_text(encoding="utf-8"))

    def test_failed_step_names_the_server_the_task_and_the_log(self) -> None:
        tracker = self.tracker(["apply:site.yml", "verify.yml"])
        code, raw = self.step(tracker, "apply:site.yml", ["-e", "final_command=false"])
        self.assertNotEqual(code, 0)
        screen = Screen(self.COLUMNS).feed(plain(raw))
        text = screen.text()
        self.assertRegex(screen.lines[0], r"^  ✗ шаг 1 из 2 · настройка серверов · \d+ с$")
        self.assertRegex(text, r"Сервер +[abc] · задача не выполнена")
        self.assertRegex(text, r"Задача +Финальная задача")
        # Отметка состояния: цветная точка в цветном терминале, знак - без цвета
        # (в CI переменная TERM не задана). Текст причины - самого Ansible: до
        # 2.19 «non-zero return code», с 2.19 - целое предложение.
        self.assertRegex(text, r"Ошибка +[●✗] (The command exited with a )?non-zero return code")
        self.assertIn(str(tracker.log_path), text)
        self.assertTrue(screen.cursor_visible)
        self.assertEqual(tracker.cursor, 0)

    def test_run_that_cannot_start_shows_the_end_of_the_log(self) -> None:
        tracker = self.tracker(["apply:site.yml"])
        (self.dir / "lab.yml").unlink()
        code, raw = self.step(tracker, "apply:site.yml")
        self.assertNotEqual(code, 0)
        text = Screen(self.COLUMNS).feed(plain(raw)).text()
        self.assertIn("✗ шаг 1 из 1 · настройка серверов", text)
        self.assertRegex(text, r"Вывод +[●✗] .*lab\.yml")
        self.assertNotIn("=== шаг", text)

    def test_screen_fits_a_small_terminal(self) -> None:
        tracker = self.tracker(["apply:site.yml", "verify.yml"])
        code, raw = self.step(tracker, "apply:site.yml", rows=12)
        self.assertEqual(code, 0, raw[-2000:])
        # Эмулятор упал бы, если бы экран оказался выше терминала или строка шире.
        screen = Screen(self.COLUMNS).feed(plain(raw))
        self.assertRegex(screen.lines[0], r"^  ✓ шаг 1 из 2")
        self.assertLess(max(int(count) for count in re.findall(r"\x1b\[(\d+)A", raw)), 12)

    def test_window_narrower_than_the_screen_is_not_flooded(self) -> None:
        # Экран не бывает уже 48 знаков. В окне в 40 столбцов терминал переносил
        # каждую его строку, перерисовка поднималась не на то число строк, и
        # экран уходил вверх копиями самого себя.
        tracker = self.tracker(["apply:site.yml", "verify.yml"])
        code, raw = self.step(tracker, "apply:site.yml", columns=40)
        self.assertEqual(code, 0, raw[-2000:])
        live, mark, _summary = plain(raw).rpartition("  ✓ шаг 1 из 2")
        self.assertTrue(mark)
        # Эмулятор упал бы на строке шире окна и на курсоре выше начала экрана.
        Screen(40).feed(live)
        frames = [part.split("\n", 1)[0].rstrip("\r") for part in live.split("\x1b[2K")[1:] if part]
        self.assertGreaterEqual(len(frames), 4)
        for frame in frames:
            self.assertRegex(frame, r"^ *\d+% · шаг 1 из 2 · \d\d:\d\d$")
        # Каждая перерисовка поднимается ровно на одну строку.
        self.assertEqual(set(re.findall(r"\x1b\[(\d+)A", live)), {"1"})


@unittest.skipUnless(shutil.which("ansible-playbook"), "нужен ansible-playbook")
class RealAnsibleTests(LabCase):
    """Плагин внутри настоящего ansible-playbook, вывод идёт не в терминал."""

    def play(self, stages: list[str], kind: str, extra: list[str] | None = None, switch: str | None = None):
        environment = {} if switch is None else {progress.ENV_SWITCH: switch}
        tracker = progress.DeployProgress(
            stages, self.profile, groups=["entry", "exit"], baseline_path=None, environment=environment
        )
        base = {
            **os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_BECOME": "false", "ANSIBLE_LOCALHOST_WARNING": "False",
            "ANSIBLE_RETRY_FILES_ENABLED": "False", progress.ENV_INTERVAL: "1", **environment,
        }
        result = subprocess.run(
            ["ansible-playbook", "-i", str(self.dir / "hosts.yml"), str(self.dir / "lab.yml"), *(extra or [])],
            env=tracker.environment(base, kind), cwd=str(self.dir), capture_output=True, text=True, timeout=120,
        )
        self.output = result.stdout + result.stderr
        self.lines = [line for line in result.stdout.splitlines() if line.startswith("Выполнено ")]
        self.percents = [int(re.match(r"Выполнено (\d+)%", line).group(1)) for line in self.lines]
        return result

    def test_lines_show_growing_percent_stage_and_time(self) -> None:
        result = self.play(["audit.yml", "apply:site.yml"], "apply:site.yml")
        self.assertEqual(result.returncode, 0, self.output[-2000:])
        self.assertGreaterEqual(len(self.lines), 4, self.output[-2000:])
        self.assertEqual(self.percents, sorted(self.percents))
        self.assertGreater(self.percents[-1], self.percents[0])
        self.assertLess(self.percents[-1], 100)
        for line in self.lines:
            self.assertRegex(line, r"^Выполнено \d+% · шаг 2 из 2: настройка серверов · прошло \d+ (с|мин) · осталось ")
        # Первая строка появляется до первого play, а не после первой задачи.
        self.assertLess(result.stdout.index("Выполнено "), result.stdout.index("PLAY [Первый play]"))

    def test_line_is_printed_while_one_long_task_is_running(self) -> None:
        self.play(["apply:site.yml"], "apply:site.yml")
        long_task = self.output.index("TASK [Долгая задача]")
        next_task = self.output.index("TASK [В блоке]")
        self.assertGreaterEqual(self.output[long_task:next_task].count("Выполнено "), 2, self.output[-2000:])

    def test_successful_stage_writes_its_journal(self) -> None:
        self.play(["apply:site.yml"], "apply:site.yml")
        record = progress.load_profile(self.profile)["stages"]["apply:site.yml"]
        self.assertGreater(record["seconds"], 2.5)
        tasks = record["tasks"]
        self.assertGreater(tasks["Первый play | Долгая задача #0"], 2.0)
        self.assertIn("Последний play | Финальная задача #0", tasks)
        # Включённая задача в план не входит: её время у задачи включения.
        self.assertIn("Первый play | Включение #0", tasks)
        self.assertFalse(any("Включённая задача" in key for key in tasks))
        # Ветка rescue и play без серверов не выполнялись.
        self.assertFalse(any("В rescue" in key or "Не выполняется" in key for key in tasks))

    def test_second_run_is_estimated_from_the_journal(self) -> None:
        self.play(["apply:site.yml"], "apply:site.yml")
        measured = progress.load_profile(self.profile)["stages"]["apply:site.yml"]["seconds"]
        result = self.play(["apply:site.yml"], "apply:site.yml")
        self.assertEqual(result.returncode, 0, self.output[-2000:])
        # Ожидаемое время - измеренное плюс завершение: первая строка обещает секунды, а не минуты.
        self.assertLess(measured, 30)
        self.assertRegex(self.lines[0], r"осталось (меньше минуты|около 1 мин)$")
        self.assertEqual(self.percents, sorted(self.percents))

    def test_failed_stage_does_not_touch_the_journal(self) -> None:
        self.play(["apply:site.yml"], "apply:site.yml")
        before = self.profile.read_text(encoding="utf-8")
        result = self.play(["apply:site.yml"], "apply:site.yml", ["-e", "final_command=false"])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.profile.read_text(encoding="utf-8"), before)
        self.assertTrue(self.lines)

    def test_switched_off_plugin_prints_nothing_and_writes_nothing(self) -> None:
        result = self.play(["apply:site.yml"], "apply:site.yml", switch="0")
        self.assertEqual(result.returncode, 0, self.output[-2000:])
        self.assertEqual(self.lines, [])
        self.assertFalse(self.profile.exists())

    def test_plugin_reports_events_for_the_screen(self) -> None:
        events_path = self.dir / "events"
        events_path.write_text("", encoding="utf-8")
        tracker = progress.DeployProgress(
            ["apply:site.yml"], self.profile, groups=["entry", "exit"], baseline_path=None, environment={}
        )
        base = {
            **os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_BECOME": "false", "ANSIBLE_LOCALHOST_WARNING": "False",
            "ANSIBLE_RETRY_FILES_ENABLED": "False", progress.ENV_EVENTS: str(events_path),
        }
        result = subprocess.run(
            ["ansible-playbook", "-i", str(self.dir / "hosts.yml"), str(self.dir / "lab.yml"),
             "-e", "final_command=false"],
            env=tracker.environment(base, "apply:site.yml"), cwd=str(self.dir), capture_output=True, text=True, timeout=120,
        )
        self.assertNotEqual(result.returncode, 0)
        events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines()]
        kinds = [event["e"] for event in events]
        self.assertEqual(kinds[0], "progress")
        self.assertEqual(kinds[-1], "end")
        self.assertTrue(events[-1]["failed"])
        self.assertIn({"e": "play", "name": "Первый play"}, events)
        self.assertIn({"e": "task", "name": "Долгая задача"}, events)
        results = [event for event in events if event["e"] == "result"]
        self.assertEqual({event["host"] for event in results}, {"a", "b", "c"})
        self.assertIn("ok", {event["status"] for event in results})
        failed = [event for event in results if event["status"] == "failed"]
        self.assertEqual({event["task"] for event in failed}, {"Финальная задача"})
        # Текст причины даёт Ansible: до 2.19 и с 2.19 он разный.
        self.assertTrue(all(
            event["message"] in ("non-zero return code", "The command exited with a non-zero return code.")
            for event in failed
        ))
        # Процент идёт каждую секунду и во время одной долгой задачи.
        long_task = kinds.index("task", kinds.index("task") + 1)
        self.assertGreaterEqual(kinds[long_task:].count("progress"), 3)
        percents = [event["percent"] for event in events if event["e"] == "progress"]
        self.assertEqual(percents, sorted(percents))

    def test_failure_text_never_shows_the_output_of_a_no_log_task(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "kalimera_progress_plugin_text", progress.PLUGIN_DIR / "kalimera_progress.py"
        )
        plugin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(plugin)
        text = plugin.CallbackModule._failure_text
        secret = mock.Mock(_result={"msg": "пароль hunter2"}, _task=mock.Mock(no_log=True))
        self.assertNotIn("hunter2", text(secret))
        censored = mock.Mock(_result={"censored": "hidden", "msg": "x"}, _task=mock.Mock(no_log=False))
        self.assertIn("no_log", text(censored))
        usual = mock.Mock(_result={"msg": "  первая\n  вторая  ", "stderr": "не это"}, _task=mock.Mock(no_log=False))
        self.assertEqual(text(usual), "первая вторая")
        listed = mock.Mock(_result={"msg": ["одно", "другое"]}, _task=mock.Mock(no_log=False))
        self.assertEqual(text(listed), "одно; другое")
        long = mock.Mock(_result={"stderr": "э" * 900}, _task=mock.Mock(no_log=False))
        self.assertEqual(len(text(long)), 400)

    def test_plugin_without_the_installer_variables_does_nothing(self) -> None:
        env = {
            **os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_BECOME": "false",
            "ANSIBLE_CALLBACK_PLUGINS": str(progress.PLUGIN_DIR), "ANSIBLE_CALLBACKS_ENABLED": progress.PLUGIN_NAME,
        }
        for name in list(env):
            if name.startswith("KALIMERA_PROGRESS"):
                del env[name]
        result = subprocess.run(
            ["ansible-playbook", "-i", str(self.dir / "hosts.yml"), str(self.dir / "lab.yml")],
            env=env, cwd=str(self.dir), capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-2000:])
        self.assertNotIn("Выполнено ", result.stdout)


class PlanRulesTests(unittest.TestCase):
    """Правила плана в самом плагине: что входит в оценку этапа."""

    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location(
            "kalimera_progress_plugin", progress.PLUGIN_DIR / "kalimera_progress.py"
        )
        cls.plugin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.plugin)

    def unused(self, hosts, groups: set[str]) -> bool:
        return self.plugin.play_has_no_servers(mock.Mock(hosts=hosts), groups)

    def test_play_of_an_absent_cascade_group_is_left_out(self) -> None:
        self.assertTrue(self.unused(["front"], {"entry", "exit"}))
        self.assertTrue(self.unused("front", {"entry", "exit"}))
        self.assertFalse(self.unused(["front"], {"entry", "exit", "front"}))
        self.assertFalse(self.unused(["entry", "front"], {"entry", "exit"}))

    def test_any_other_hosts_value_is_counted_as_running(self) -> None:
        # Найдено прогоном настоящего плейбука с hosts: localhost - его задачи
        # получали нулевой вес, и процент стоял на нуле до конца этапа.
        for hosts in (["all"], ["localhost"], ["exit-managed"], ["entry:exit"], ["{{ target }}"], [], None, [7]):
            with self.subTest(hosts=hosts):
                self.assertFalse(self.unused(hosts, {"entry", "exit"}))
        # Без сведений о группах ничего не исключается.
        self.assertFalse(self.unused(["front"], set()))

    def test_rescue_branch_is_planned_but_idle(self) -> None:
        from ansible.playbook.block import Block

        def block(tasks, rescue=(), always=()):
            item = mock.Mock(spec=Block)
            item.block, item.rescue, item.always = list(tasks), list(rescue), list(always)
            return item

        inner = block(["inner"], rescue=["inner-rescue"])
        outer = block(["first", inner], rescue=["rescue", block(["nested-in-rescue"])], always=["always"])
        self.assertEqual(
            list(self.plugin.flatten([outer])),
            [("first", False), ("inner", False), ("inner-rescue", True),
             ("rescue", True), ("nested-in-rescue", True), ("always", False)],
        )


class DocumentationTests(unittest.TestCase):
    def test_plugin_is_inside_the_tree_that_ci_compiles(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "validate.yml").read_text(encoding="utf-8")
        self.assertIn("python -m compileall -q scripts tests", workflow)
        self.assertEqual(progress.PLUGIN_DIR, ROOT / "scripts" / "callback_plugins")

    def test_docs_describe_the_lines_and_the_switch(self) -> None:
        text = (ROOT / "docs" / "interactive-deploy.md").read_text(encoding="utf-8")
        for fragment in ("Выполнено 41%", "KALIMERA_PROGRESS=0", "KALIMERA_DEPLOY_VIEW=plain",
                         "/run/kalimera-deploy", progress.PROFILE_NAME, "приблизительн"):
            self.assertIn(fragment, text)


if __name__ == "__main__":
    unittest.main()
