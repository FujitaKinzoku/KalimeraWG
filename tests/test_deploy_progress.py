"""Ход deploy: проценты выполнения и приблизительное время до конца.

Требование владельца: установка и --resume показывают, сколько сделано и сколько
осталось, хотя бы приблизительно, и показывают это постоянно: строку в потоке
вывода Ansible уносит вверх раньше, чем её удаётся прочитать. Поэтому в
терминале строка закреплена внизу экрана.

Расчёты (scripts/lib/deploy_progress.py) проверяются напрямую. Плагин Ansible
запускается настоящим ansible-playbook на локальном плейбуке: только так видно,
что план задач строится до начала этапа, ход показывается и во время одной
долгой задачи, а журнал времени записывается. Закреплённая строка проверяется
тем же запуском в псевдотерминале.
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


class FooterTextTests(unittest.TestCase):
    VALUE = progress.Estimate(41, 432, 540)
    LABEL = "шаг 2 из 6: установка серверов"

    def test_clock_ticks_by_the_second(self) -> None:
        self.assertEqual(progress.format_clock(0), "00:00")
        self.assertEqual(progress.format_clock(432.9), "07:12")
        self.assertEqual(progress.format_clock(4032), "1:07:12")

    def test_bar_is_filled_in_proportion(self) -> None:
        self.assertEqual(progress.progress_bar(0, 12), "░" * 12)
        self.assertEqual(progress.progress_bar(50, 12), "█" * 6 + "░" * 6)
        self.assertEqual(progress.progress_bar(100, 12), "█" * 12)
        self.assertEqual(len(progress.progress_bar(250, 12)), 12)

    def test_wide_terminal_gets_bar_step_and_both_times(self) -> None:
        text = progress.footer_text(self.LABEL, self.VALUE, 130)
        self.assertEqual(
            text,
            "  41% " + progress.progress_bar(41, 24)
            + " шаг 2 из 6: установка серверов · прошло 07:12 · осталось около 9 мин",
        )

    def test_narrower_terminal_drops_the_bar_then_the_step(self) -> None:
        self.assertEqual(
            progress.footer_text(self.LABEL, self.VALUE, 80),
            "  41% шаг 2 из 6: установка серверов · прошло 07:12 · осталось около 9 мин",
        )
        # Процент, «прошло» и «осталось» остаются при любой ширине.
        self.assertEqual(
            progress.footer_text(self.LABEL, self.VALUE, 45), "  41% прошло 07:12 · осталось около 9 мин"
        )

    def test_text_never_exceeds_the_terminal_width(self) -> None:
        for columns in (0, 5, 20, 39, 44, 79, 89, 90, 119, 120, 300):
            with self.subTest(columns=columns):
                self.assertLessEqual(len(progress.footer_text(self.LABEL, self.VALUE, columns)), columns)

    def test_line_without_a_step_label_has_no_stray_separator(self) -> None:
        self.assertEqual(progress.footer_text("", self.VALUE, 60), "  41% прошло 07:12 · осталось около 9 мин")


class FooterTests(unittest.TestCase):
    """Закреплённая строка: что именно уходит в терминал."""

    def footer(self, terminal: FakeTerminal, **kwargs) -> progress.Footer:
        return progress.Footer(terminal, size=terminal.size, **kwargs)

    def test_open_takes_the_last_row_out_of_the_scrolling_area(self) -> None:
        terminal = FakeTerminal(rows=24)
        footer = self.footer(terminal)
        self.assertTrue(footer.open())
        # Перевод строки освобождает последнюю строку; курсор сохраняется, потому
        # что установка области прокрутки уводит его в угол экрана.
        self.assertEqual(terminal.data, "\n\x1b7\x1b[1;23r\x1b8\x1b[1A")
        self.assertTrue(footer.active)

    def test_line_left_by_the_previous_step_is_taken_over_without_a_new_row(self) -> None:
        # Строку уже закрепил предыдущий шаг: курсор внутри области прокрутки,
        # перевод строки оставлял бы пустую строку на каждой смене шага.
        terminal = FakeTerminal(rows=24)
        footer = self.footer(terminal)
        self.assertTrue(footer.open(held=True))
        self.assertEqual(terminal.data, "\x1b7\x1b[1;23r\x1b8")
        self.assertTrue(footer.active)

    def test_detached_line_stays_on_the_screen(self) -> None:
        terminal = FakeTerminal(rows=24)
        footer = self.footer(terminal)
        footer.open()
        footer.draw(lambda _width: "шаг 1 из 4")
        written = terminal.data
        footer.detach()
        self.assertFalse(footer.active)
        # Ни сброса области прокрутки, ни стирания строки: её подхватит следующий шаг.
        footer.close()
        footer.draw(lambda _width: "поздно")
        self.assertEqual(terminal.data, written)
        self.assertNotIn(progress.FOOTER_RESET, terminal.data)

    def test_draw_writes_on_the_last_row_and_puts_the_cursor_back(self) -> None:
        terminal = FakeTerminal(rows=24, columns=100)
        footer = self.footer(terminal)
        footer.open()
        terminal.data = ""
        widths = []
        footer.draw(lambda width: widths.append(width) or "41% прошло 07:12")
        self.assertEqual(widths, [99])
        self.assertEqual(
            terminal.data,
            "\x1b7\x1b[24;1H\x1b[30;46m" + "41% прошло 07:12".ljust(99) + "\x1b[0m\x1b[K\x1b8",
        )

    def test_one_draw_is_one_write(self) -> None:
        # Одна запись не может перемешаться с текстом Ansible посередине.
        terminal = FakeTerminal()
        footer = self.footer(terminal)
        footer.open()
        with mock.patch.object(terminal, "write", wraps=terminal.write) as write:
            footer.draw(lambda _width: "text")
        self.assertEqual(write.call_count, 1)

    def test_text_longer_than_the_row_is_cut(self) -> None:
        terminal = FakeTerminal(columns=60)
        footer = self.footer(terminal, color=False)
        footer.open()
        terminal.data = ""
        footer.draw(lambda _width: "x" * 500)
        self.assertEqual(terminal.data, "\x1b7\x1b[24;1H" + "x" * 59 + "\x1b[K\x1b8")

    def test_writes_go_under_the_shared_output_lock(self) -> None:
        terminal = FakeTerminal()
        lock = mock.MagicMock()
        footer = self.footer(terminal, lock=lock)
        footer.open()
        footer.draw(lambda _width: "text")
        footer.close()
        self.assertEqual(lock.__enter__.call_count, 3)
        self.assertEqual(lock.__exit__.call_count, 3)

    def test_close_gives_the_whole_screen_back(self) -> None:
        terminal = FakeTerminal()
        footer = self.footer(terminal)
        footer.open()
        terminal.data = ""
        footer.close()
        self.assertEqual(terminal.data, "\x1b7\x1b[r\x1b8\x1b[J")
        self.assertEqual(terminal.data, progress.FOOTER_RESET)
        # Повторное закрытие и рисование после него ничего не пишут.
        footer.close()
        footer.draw(lambda _width: "late")
        self.assertEqual(terminal.data, progress.FOOTER_RESET)

    def test_small_terminal_is_left_alone(self) -> None:
        for rows, columns in ((progress.FOOTER_MIN_ROWS - 1, 100), (24, progress.FOOTER_MIN_COLUMNS - 1), (0, 0)):
            with self.subTest(rows=rows, columns=columns):
                terminal = FakeTerminal(rows=rows, columns=columns)
                footer = self.footer(terminal)
                self.assertFalse(footer.open())
                self.assertEqual(terminal.data, "")
                footer.draw(lambda _width: "text")
                self.assertEqual(terminal.data, "")

    def test_resized_window_gets_the_line_on_its_new_last_row(self) -> None:
        terminal = FakeTerminal(rows=24, columns=100)
        footer = self.footer(terminal, color=False)
        footer.open()
        terminal.data = ""
        terminal.rows, terminal.columns = 30, 120
        footer.draw(lambda _width: "text")
        self.assertEqual(
            terminal.data,
            progress.FOOTER_RESET + "\n\x1b7\x1b[1;29r\x1b8\x1b[1A"
            + "\x1b7\x1b[30;1H" + "text".ljust(119) + "\x1b[K\x1b8",
        )

    def test_window_that_became_too_small_drops_the_line(self) -> None:
        terminal = FakeTerminal(rows=24)
        footer = self.footer(terminal)
        footer.open()
        terminal.data = ""
        terminal.rows = 5
        footer.draw(lambda _width: "text")
        self.assertEqual(terminal.data, progress.FOOTER_RESET)
        self.assertFalse(footer.active)

    def test_terminal_that_went_away_does_not_raise(self) -> None:
        terminal = FakeTerminal()
        footer = self.footer(terminal)
        footer.open()
        terminal.broken = True
        footer.draw(lambda _width: "text")
        self.assertFalse(footer.active)
        footer.close()
        closed = FakeTerminal()
        closed.broken = True
        self.assertFalse(self.footer(closed).open())

    def test_line_is_pinned_only_in_a_real_terminal(self) -> None:
        terminal = FakeTerminal()
        self.assertTrue(progress.terminal_supports_footer(terminal, {"TERM": "xterm-256color"}))
        # Вывод в файл или через tee, терминал без управления курсором, отказ владельца.
        self.assertFalse(progress.terminal_supports_footer(FakeTerminal(tty=False), {"TERM": "xterm"}))
        self.assertFalse(progress.terminal_supports_footer(terminal, {"TERM": "dumb"}))
        self.assertFalse(progress.terminal_supports_footer(terminal, {}))
        self.assertFalse(progress.terminal_supports_footer(terminal, {"TERM": "xterm", progress.ENV_FOOTER: "0"}))
        self.assertFalse(progress.terminal_supports_footer(object(), {"TERM": "xterm"}))

    def test_installer_can_reset_a_terminal_left_by_an_interrupted_run(self) -> None:
        terminal = FakeTerminal()
        progress.reset_terminal(terminal, {"TERM": "xterm"})
        self.assertEqual(terminal.data, progress.FOOTER_RESET)
        self.assertEqual(terminal.flushes, 1)
        silent = FakeTerminal(tty=False)
        progress.reset_terminal(silent, {"TERM": "xterm"})
        self.assertEqual(silent.data, "")
        gone = FakeTerminal()
        gone.broken = True
        progress.reset_terminal(gone, {"TERM": "xterm"})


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

    def tracked_run(self, kind: str, outcome: BaseException | None = None) -> tuple[str, dict[str, str]]:
        """Что установщик записал в терминал за один шаг и с каким окружением его запустил."""
        terminal = FakeTerminal()
        with mock.patch.dict(os.environ, {"TERM": "xterm"}), \
                mock.patch.object(deploy.sys, "stdout", terminal), \
                mock.patch.object(deploy, "run", side_effect=outcome) as run:
            os.environ.pop(progress.ENV_FOOTER, None)
            if outcome is None:
                deploy.run_playbook(["ansible-playbook"], kind)
            else:
                with self.assertRaises(type(outcome)):
                    deploy.run_playbook(["ansible-playbook"], kind)
        return terminal.data, run.call_args.kwargs["env"]

    def test_line_stays_pinned_between_the_steps_and_is_released_after_the_last(self) -> None:
        # Раньше терминал сбрасывался после каждого шага, и на смене шага (1 -> 2,
        # 2 -> 3, 3 -> 4) строка пропадала, пока запускался следующий ansible-playbook.
        deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        kinds = list(deploy.RESUME_STAGES)
        for index, kind in enumerate(kinds):
            written, env = self.tracked_run(kind)
            last = index == len(kinds) - 1
            with self.subTest(step=index + 1):
                # Шаг оставляет строку следующему; последний снимает её сам.
                self.assertEqual(env[progress.ENV_HOLD], "0" if last else "1")
                # Каждый шаг после первого знает, что строка уже закреплена.
                self.assertEqual(env[progress.ENV_HELD], "1" if index else "0")
                self.assertEqual(written, progress.FOOTER_RESET if last else "")
                self.assertIs(deploy.DEPLOY_PROGRESS.footer_held, not last)

    def test_failed_or_interrupted_step_releases_the_line(self) -> None:
        for outcome in (SystemExit("boom"), KeyboardInterrupt()):
            deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
            self.assertEqual(self.tracked_run("apply:site.yml")[0], "")
            with self.subTest(outcome=type(outcome).__name__):
                written, _env = self.tracked_run("verify.yml", outcome)
                self.assertEqual(written, progress.FOOTER_RESET)
                self.assertIs(deploy.DEPLOY_PROGRESS.footer_held, False)
                # Повтор шага после сбоя начинает закрепление заново.
                self.assertEqual(self.tracked_run("verify.yml")[1][progress.ENV_HELD], "0")

    def test_installer_releases_the_line_when_it_stops_between_the_steps(self) -> None:
        deploy.start_deploy_progress(list(deploy.RESUME_STAGES), self.state, self.hosts)
        self.tracked_run("apply:site.yml")
        for release in (deploy.release_progress_footer, deploy.finish_deploy_progress):
            deploy.DEPLOY_PROGRESS.footer_held = True
            terminal = FakeTerminal()
            with self.subTest(release=release.__name__), \
                    mock.patch.dict(os.environ, {"TERM": "xterm"}), \
                    mock.patch.object(deploy.sys, "stdout", terminal), \
                    mock.patch("builtins.print"):
                os.environ.pop(progress.ENV_FOOTER, None)
                release()
            self.assertEqual(terminal.data, progress.FOOTER_RESET)
        source = Path(deploy.__file__).read_text(encoding="utf-8")
        self.assertIn("atexit.register(release_progress_footer)", source)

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
class PinnedLineTests(LabCase):
    """Закреплённая строка в настоящем запуске: ansible-playbook в псевдотерминале.

    Проверяется то, что уходит в терминал. Что из этого получается на экране,
    проверено отдельно эмулятором терминала: строка стоит в последней строке, а
    вывод прокручивается над ней.
    """

    ROWS, COLUMNS = 24, 110

    def play_in_terminal(self, extra: list[str] | None = None, interrupt: bool = False,
                         environment: dict[str, str] | None = None,
                         tracker: progress.DeployProgress | None = None,
                         kind: str = "apply:site.yml") -> tuple[int, str]:
        tracker = tracker or progress.DeployProgress(
            ["apply:site.yml"], self.profile, groups=["entry", "exit"], baseline_path=None, environment={}
        )
        base = {
            **os.environ, "TERM": "xterm", "ANSIBLE_NOCOLOR": "1", "ANSIBLE_BECOME": "false",
            "ANSIBLE_LOCALHOST_WARNING": "False", "ANSIBLE_RETRY_FILES_ENABLED": "False", **(environment or {}),
        }
        for name in (progress.ENV_SWITCH, progress.ENV_FOOTER, progress.ENV_INTERVAL, "NO_COLOR", "ANSIBLE_FORCE_COLOR"):
            if name not in (environment or {}):
                base.pop(name, None)
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", self.ROWS, self.COLUMNS, 0, 0))
        process = subprocess.Popen(
            ["ansible-playbook", "-i", str(self.dir / "hosts.yml"), str(self.dir / "lab.yml"), *(extra or [])],
            stdin=subprocess.DEVNULL, stdout=slave, stderr=slave,
            env=tracker.environment(base, kind), cwd=str(self.dir), close_fds=True,
        )
        os.close(slave)
        data = bytearray()
        deadline = time.monotonic() + 120
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.2)
                if ready:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    data.extend(chunk)
                    # Прерывание - когда строка уже закреплена и идёт долгая задача.
                    if interrupt and b"\x1b[24;1H" in data and "Долгая задача".encode() in data:
                        process.send_signal(signal.SIGINT)
                        interrupt = False
                elif process.poll() is not None:
                    break
            else:
                process.kill()
                self.fail("ansible-playbook не завершился за две минуты")
        finally:
            process.wait()
            os.close(master)
        return process.returncode, data.decode("utf-8", "replace")

    def draws(self, text: str) -> list[str]:
        return re.findall(r"\x1b7\x1b\[24;1H([^\x1b]*)\x1b\[K\x1b8", text)

    def test_line_is_pinned_to_the_last_row_and_redrawn_every_second(self) -> None:
        code, text = self.play_in_terminal()
        self.assertEqual(code, 0, text[-2000:])
        # Область прокрутки - все строки, кроме последней.
        self.assertEqual(re.findall(r"\x1b\[1;(\d+)r", text), ["23"])
        draws = self.draws(text)
        self.assertGreaterEqual(len(draws), 4, text[-2000:])
        for line in draws:
            self.assertEqual(len(line), self.COLUMNS - 1)
            self.assertRegex(line, r"^ +\d+% .*шаг 1 из 1: настройка серверов · прошло \d\d:\d\d · осталось ")
        percents = [int(re.match(r" +(\d+)%", line).group(1)) for line in draws]
        self.assertEqual(percents, sorted(percents))
        self.assertGreater(percents[-1], percents[0])
        # Долгая задача идёт 2,6 с: время в строке успевает смениться.
        self.assertGreaterEqual(len({re.search(r"прошло (\d\d:\d\d)", line).group(1) for line in draws}), 3)

    def test_stream_keeps_only_the_first_and_the_last_line(self) -> None:
        # Закреплённая строка заменяет строки в потоке: там остаются начало и итог этапа.
        code, text = self.play_in_terminal()
        self.assertEqual(code, 0, text[-2000:])
        self.assertEqual(len(re.findall(r"Выполнено \d+% · ", text)), 2)

    def test_terminal_gets_its_whole_screen_back_at_the_end(self) -> None:
        code, text = self.play_in_terminal()
        self.assertEqual(code, 0, text[-2000:])
        self.assertEqual(text.count(progress.FOOTER_RESET), 1)
        self.assertGreater(text.index(progress.FOOTER_RESET), text.rindex("\x1b[24;1H"))
        # Итоги Ansible печатаются ещё с закреплённой строкой, итог этапа - уже после неё.
        self.assertLess(text.index("PLAY RECAP"), text.index(progress.FOOTER_RESET))
        self.assertGreater(text.rindex("Выполнено "), text.index(progress.FOOTER_RESET))

    def test_line_survives_the_change_of_step(self) -> None:
        tracker = progress.DeployProgress(
            ["apply:site.yml", "verify.yml"], self.profile, groups=["entry", "exit"],
            baseline_path=None, environment={},
        )
        code, first = self.play_in_terminal(tracker=tracker, kind="apply:site.yml")
        self.assertEqual(code, 0, first[-2000:])
        # Первый шаг не возвращает терминалу последнюю строку: в ней остаётся итог шага.
        self.assertNotIn(progress.FOOTER_RESET, first)
        self.assertGreater(first.rindex("\x1b[24;1H"), first.index("PLAY RECAP"))
        self.assertRegex(self.draws(first)[-1], r"шаг 1 из 2: настройка серверов")
        tracker.end(1.0)
        self.assertTrue(tracker.footer_held)
        code, second = self.play_in_terminal(tracker=tracker, kind="verify.yml")
        self.assertEqual(code, 0, second[-2000:])
        # Второй шаг занимает уже закреплённую строку без перевода строки...
        region = second.index("\x1b[1;23r")
        self.assertEqual(second[region - 2:region + len("\x1b[1;23r") + 2], "\x1b7\x1b[1;23r\x1b8")
        self.assertNotIn("\x1b[1A", second)
        self.assertRegex(self.draws(second)[0], r"шаг 2 из 2: проверка каскада")
        # ...и, как последний, снимает её.
        self.assertEqual(second.count(progress.FOOTER_RESET), 1)

    def test_failed_step_releases_the_line_even_when_more_steps_were_planned(self) -> None:
        tracker = progress.DeployProgress(
            ["apply:site.yml", "verify.yml"], self.profile, groups=["entry", "exit"],
            baseline_path=None, environment={},
        )
        code, text = self.play_in_terminal(["-e", "final_command=false"], tracker=tracker)
        self.assertNotEqual(code, 0)
        self.assertEqual(text.count(progress.FOOTER_RESET), 1)

    def test_interrupted_run_does_not_leave_the_terminal_cut(self) -> None:
        code, text = self.play_in_terminal(interrupt=True)
        self.assertNotEqual(code, 0)
        self.assertIn("\x1b[1;23r", text)
        self.assertIn(progress.FOOTER_RESET, text)
        self.assertGreater(text.rindex(progress.FOOTER_RESET), text.rindex("\x1b[24;1H"))

    def test_failed_run_also_frees_the_last_row(self) -> None:
        code, text = self.play_in_terminal(["-e", "final_command=false"])
        self.assertNotEqual(code, 0)
        self.assertEqual(text.count(progress.FOOTER_RESET), 1)

    def test_owner_can_keep_plain_lines_in_a_terminal(self) -> None:
        code, text = self.play_in_terminal(environment={progress.ENV_FOOTER: "0", progress.ENV_INTERVAL: "1"})
        self.assertEqual(code, 0, text[-2000:])
        self.assertNotIn("\x1b[1;23r", text)
        self.assertNotIn(progress.FOOTER_RESET, text)
        self.assertGreaterEqual(len(re.findall(r"Выполнено \d+% · ", text)), 4)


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
        for fragment in ("Выполнено 41%", "KALIMERA_PROGRESS=0", progress.PROFILE_NAME, "приблизительн"):
            self.assertIn(fragment, text)


if __name__ == "__main__":
    unittest.main()
