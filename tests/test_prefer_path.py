"""Предпочитаемый путь до EXIT: команда exit-path prefer.

У переключателя путей две роли: обычный путь, по которому трафик идёт и на который
возвращается, и резерв. По умолчанию обычный путь - основной EXIT. Команда
exit-path prefer standby меняет роли местами: нужно это, когда серверы
неравноценны, например выход через WARP работает только на резервном. Автоматика
при этом не выключается, в отличие от exit-path use.

Здесь зеркальный набор проверок для предпочитаемого резервного EXIT: обычный
трафик, отказ и возврат, потери, транспорт, учение, холодный резерв, тексты
состояния и отчёта, сама команда. Что по умолчанию ничего не изменилось,
проверяют прежние тесты переключателя: они проходят без правок.
"""

from __future__ import annotations

import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from test_cold_standby import ColdCase
from test_loss_switch import LossCase
from test_path_diagnosis import PORT, PRIMARY_ADDRESS
from test_standby_exit import PRIMARY, STANDBY, SelectorCase, selector
from test_transport_selector import TransportCase

ROOT = Path(__file__).parents[1]
SELECTOR_ROLE = ROOT / "roles" / "entry_exit_path"
PREFER_ROW = ("INFO", "предпочитаемый путь: резервный EXIT (exit-path prefer standby)")
PREFER_REASON = "резервный EXIT назначен предпочитаемым путём командой exit-path prefer standby"


def prefer_command(case, path: str, now: int) -> tuple[int, str]:
    """Выполнить exit-path prefer в заданный момент; вернуть код и вывод."""
    output = io.StringIO()
    clock = iter(range(0, 100_000, 10))
    with mock.patch.object(selector.time, "time", return_value=now), \
            mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
            mock.patch.object(selector.time, "sleep"), redirect_stdout(output):
        code = selector.command_prefer(case.cfg, argparse.Namespace(path=path))
    return code, output.getvalue()


class PreferredCase(SelectorCase):
    """Переключатель, у которого предпочитаемым назначен резервный EXIT."""

    def setUp(self) -> None:
        super().setUp()
        self.notices: list[str] = []
        patcher = mock.patch.object(selector, "notify", lambda _cfg, message: self.notices.append(message))
        patcher.start()
        self.addCleanup(patcher.stop)
        selector.write_prefer(self.cfg, STANDBY)

    def rows(self, now: int) -> list[tuple[str, str]]:
        return selector.report_rows(
            self.cfg, selector.read_state(self.cfg), selector.read_mode(self.cfg), now
        )

    def status(self, now: int) -> str:
        return "\n".join(
            selector.status_lines(self.cfg, selector.read_state(self.cfg), selector.read_mode(self.cfg), now)
        )


class DefaultTests(SelectorCase):
    def test_without_the_command_the_primary_path_is_the_usual_one(self) -> None:
        self.assertEqual(selector.read_prefer(self.cfg), PRIMARY)
        self.assertEqual((self.cfg.preferred, self.cfg.reserve), (PRIMARY, STANDBY))
        self.assertFalse(self.cfg.prefer_file.exists())
        self.run_ticks(1000, 3)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["active"], PRIMARY)
        text = "\n".join(selector.status_lines(self.cfg, state, "auto", 1025))
        self.assertNotIn("редпочитаемый", text)
        rows = selector.report_rows(self.cfg, state, "auto", 1025)
        self.assertEqual([level for level, _text in rows], ["OK", "OK", "OK"])
        self.assertNotIn("редпочитаемый", " ".join(text for _level, text in rows))
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=99)
        self.assertNotIn("редпочитаемый", "\n".join(selector.status_screen(self.cfg, state, "auto", 1025, ui)))

    def test_reasons_for_the_primary_path_keep_their_wording(self) -> None:
        self.assertEqual(selector.failback_reason(PRIMARY), selector.REASON_FAILBACK)
        # Слова прежних двух путей не меняются; третий путь добавляет свои.
        self.assertEqual(
            selector.PATH_SUBJECT,
            {PRIMARY: "основной путь", STANDBY: "резервный путь", selector.THIRD: "третий путь"},
        )
        self.assertEqual(
            selector.SERVER_WORDS,
            {PRIMARY: "основной EXIT", STANDBY: "резервный EXIT", selector.THIRD: "третий EXIT"},
        )

    def test_json_names_the_preferred_path(self) -> None:
        self.run_ticks(1000, 1)
        output = io.StringIO()
        with redirect_stdout(output):
            selector.command_status(self.cfg, argparse.Namespace(json=True, report=False))
        document = json.loads(output.getvalue())
        self.assertEqual((document["mode"], document["prefer"]), ("auto", PRIMARY))
        self.assertEqual(document["state"]["active"], PRIMARY)


class PreferFileTests(SelectorCase):
    def test_choice_is_kept_next_to_the_pinned_mode(self) -> None:
        self.assertEqual(self.cfg.prefer_file, self.dir / "lib" / "prefer")
        selector.write_prefer(self.cfg, STANDBY)
        self.assertEqual(self.cfg.prefer_file.read_text(encoding="utf-8"), "standby\n")
        self.assertEqual(selector.read_prefer(self.cfg), STANDBY)
        # Значение по умолчанию файла не требует: он удаляется.
        selector.write_prefer(self.cfg, PRIMARY)
        self.assertFalse(self.cfg.prefer_file.exists())
        selector.write_prefer(self.cfg, PRIMARY)
        self.assertEqual(selector.read_prefer(self.cfg), PRIMARY)

    def test_unknown_value_means_the_primary_path(self) -> None:
        self.cfg.prefer_file.parent.mkdir(parents=True)
        self.cfg.prefer_file.write_text("sideways\n", encoding="utf-8")
        self.assertEqual(selector.read_prefer(self.cfg), PRIMARY)
        self.assertEqual(self.run_ticks(1000, 2)["active"], PRIMARY)

    def test_settings_are_loaded_with_the_choice(self) -> None:
        document = {
            "paths": [
                {"name": "primary", "label": "основной EXIT", "interface": "awg3"},
                {"name": "standby", "label": "резервный EXIT", "interface": "awg4"},
            ],
            "probe_targets": [["192.0.2.1", 443]],
            "probe_quorum": 1,
            "probe_timeout_seconds": 1,
            "fail_threshold": 3,
            "failback_seconds": 900,
            "table": 100,
            "state_dir": str(self.dir / "run2"),
            "mode_file": str(self.dir / "lib2" / "mode"),
        }
        config = self.dir / "config.json"
        config.write_text(json.dumps(document), encoding="utf-8")
        self.assertEqual(selector.load_config(config).preferred, PRIMARY)
        (self.dir / "lib2").mkdir()
        (self.dir / "lib2" / "prefer").write_text("standby\n", encoding="utf-8")
        cfg = selector.load_config(config)
        self.assertEqual((cfg.preferred, cfg.reserve), (STANDBY, PRIMARY))

    def test_every_check_reads_the_choice_again(self) -> None:
        self.run_ticks(1000, 2)
        selector.write_prefer(self.cfg, STANDBY)
        selector.tick(self.cfg, 1020)
        self.assertEqual(self.cfg.preferred, STANDBY)
        selector.write_prefer(self.cfg, PRIMARY)
        selector.tick(self.cfg, 1030)
        self.assertEqual(self.cfg.preferred, PRIMARY)

    def test_role_removes_the_choice_together_with_the_standby_exit(self) -> None:
        tasks = (SELECTOR_ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        removal = tasks[tasks.index("Удаление файлов отключённого переключателя путей EXIT"):]
        self.assertIn('- "{{ entry_exit_path_mode_file | dirname }}/prefer"', removal)


class PreferredDecisionTests(PreferredCase):
    def test_usual_traffic_goes_through_the_standby_exit(self) -> None:
        state = self.run_ticks(1000, 5)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.active_file(), "awg4")
        # Перезагрузка ENTRY: состояние начинается с предпочитаемого пути, это не
        # переключение, и сообщать о нём нечего.
        self.assertEqual(self.routes, ["awg4"])
        self.assertEqual(self.notices, [])
        self.assertIsNone(state["last_switch"])
        state = self.run_ticks(1050, 200)
        self.assertEqual(state["active"], STANDBY, "на основной EXIT трафик сам не уходит")
        self.assertEqual(self.routes, ["awg4"])

    def test_choice_survives_a_reboot_of_entry(self) -> None:
        self.run_ticks(1000, 3)
        # После перезагрузки /run пуст, а файл в /var/lib остался.
        for item in (self.dir / "run").iterdir():
            item.unlink()
        self.route = "awg3"
        self.routes.clear()
        cfg = selector.Config(
            {
                "paths": [dict(self.cfg.paths[PRIMARY]), dict(self.cfg.paths[STANDBY])],
                "probe_targets": [list(target) for target in self.cfg.targets],
                "probe_quorum": 2,
                "probe_timeout_seconds": 1,
                "fail_threshold": 3,
                "failback_seconds": 900,
                "table": 100,
                "state_dir": str(self.dir / "run"),
                "mode_file": str(self.dir / "lib" / "mode"),
            }
        )
        self.assertEqual(cfg.preferred, PRIMARY, "до чтения файла настройки ничего не знают")
        state = selector.tick(cfg, 5000)
        self.assertEqual((cfg.preferred, state["active"]), (STANDBY, STANDBY))
        self.assertEqual(self.routes, ["awg4"])
        self.assertEqual(self.notices, [])

    def test_failed_standby_exit_gives_the_traffic_to_the_primary(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[STANDBY] = 0
        state = self.run_ticks(1020, 2)
        self.assertEqual(state["active"], STANDBY, "две неудачи - ещё не отказ")
        state = selector.tick(self.cfg, 1040)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "резервный путь не отвечает")
        # Запись о переключении называет серверы их настоящими именами.
        self.assertEqual((state["last_switch"]["from"], state["last_switch"]["to"]), (STANDBY, PRIMARY))
        self.assertEqual(
            self.notices,
            ["Зарубежный трафик переведён: резервный EXIT → основной EXIT. Причина: резервный путь не отвечает."],
        )
        self.assertEqual(self.flushed, [STANDBY])

    def test_traffic_stays_when_the_reserve_does_not_answer_either(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[STANDBY] = self.reach[PRIMARY] = 0
        state = self.run_ticks(1020, 6)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.notices, [])

    def test_failed_reserve_does_not_move_the_traffic(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[PRIMARY] = 0
        state = self.run_ticks(1020, 30)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.notices, [])

    def test_traffic_returns_to_the_standby_exit_after_the_failback_time(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[STANDBY] = 0
        self.run_ticks(1020, 3)
        self.reach[STANDBY] = 3
        recovered = 1050
        state = self.run_ticks(recovered, 90)
        self.assertEqual(state["active"], PRIMARY, "раньше срока возврата трафик не возвращается")
        state = selector.tick(self.cfg, recovered + 900)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "резервный путь снова устойчиво отвечает")
        self.assertIn("основной EXIT → резервный EXIT", self.notices[-1])

    def test_drill_goes_to_the_primary_exit_and_returns(self) -> None:
        self.run_ticks(1000, 100)
        state = selector.read_state(self.cfg)
        state["drill_until"] = 2000 + 300
        selector.write_state(self.cfg, state)
        state = selector.tick(self.cfg, 2000)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "учебное переключение")
        self.assertIn(("WARN", "идёт учебное переключение на основной EXIT"), self.rows(2005))
        self.assertEqual(selector.tick(self.cfg, 2290)["active"], PRIMARY)
        state = selector.tick(self.cfg, 2300)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "учебное переключение завершено")
        self.assertFalse(state["drill_return"])

    def test_drill_ends_when_the_primary_exit_stops_answering(self) -> None:
        self.run_ticks(1000, 100)
        state = selector.read_state(self.cfg)
        state["drill_until"] = 2000 + 3000
        selector.write_state(self.cfg, state)
        selector.tick(self.cfg, 2000)
        self.reach[PRIMARY] = 0
        state = self.run_ticks(2010, 3)
        self.assertEqual((state["active"], state["drill_until"]), (STANDBY, 0))
        self.assertEqual(state["last_switch"]["reason"], "основной путь не отвечает")

    def test_drill_command_names_the_primary_exit(self) -> None:
        now = int(selector.time.time())
        self.run_ticks(now - 30, 3)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(selector.command_drill(self.cfg, argparse.Namespace(minutes=0)), 0)
        self.assertIn("Трафик переведён на основной EXIT на 5 мин.", output.getvalue())
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_drill_command_refuses_a_dead_primary_exit(self) -> None:
        now = int(selector.time.time())
        self.run_ticks(now - 30, 3)
        self.reach[PRIMARY] = 0
        errors = io.StringIO()
        with redirect_stderr(errors):
            self.assertEqual(selector.command_drill(self.cfg, argparse.Namespace(minutes=0)), 1)
        self.assertIn("Основной EXIT не отвечает: учебное переключение отменено", errors.getvalue())
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)

    def test_pinned_path_still_wins_over_the_choice(self) -> None:
        self.run_ticks(1000, 2)
        selector.write_mode(self.cfg, PRIMARY)
        state = selector.tick(self.cfg, 1020)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "закреплён командой exit-path use")
        self.assertEqual(self.run_ticks(1030, 100)["active"], PRIMARY)


class PreferredReportTests(PreferredCase):
    def test_work_on_the_preferred_standby_exit_is_not_a_warning(self) -> None:
        self.run_ticks(1000, 2)
        rows = self.rows(1015)
        self.assertEqual([level for level, _text in rows], ["OK", "OK", "INFO", "OK"])
        self.assertEqual(rows[-2], PREFER_ROW)
        # Итог - последней строкой: она же заголовок рамки exit-path status.
        self.assertEqual(rows[-1], ("OK", "зарубежный трафик идёт через резервный EXIT"))

    def test_work_on_the_primary_exit_becomes_the_warning(self) -> None:
        self.run_ticks(1000, 1)
        self.reach[STANDBY] = 0
        self.run_ticks(1010, 3)
        rows = self.rows(1035)
        self.assertEqual(rows[-1], ("WARN", "зарубежный трафик идёт через основной EXIT"))
        self.assertEqual(rows[-2], PREFER_ROW)
        self.assertIn(("WARN", "резервный EXIT: отвечает 0 из 3 проверочных адресов"), rows)

    def test_stale_selector_still_names_the_choice(self) -> None:
        # По этой строке cascade-check узнаёт, какой EXIT обычный.
        self.run_ticks(1000, 2)
        self.assertEqual(
            self.rows(1500),
            [PREFER_ROW, ("WARN", "переключатель путей EXIT не проверял туннели последние две минуты")],
        )

    def test_status_names_the_choice(self) -> None:
        self.run_ticks(1000, 2)
        lines = self.status(1015).splitlines()
        self.assertEqual(lines[0], "Зарубежный трафик идёт через: резервный EXIT (awg4)")
        self.assertIn("Предпочитаемый путь: резервный EXIT (exit-path prefer standby)", lines)
        self.assertLess(lines.index("Режим: автоматический"), lines.index(
            "Предпочитаемый путь: резервный EXIT (exit-path prefer standby)"))
        # Подписи серверов прежние: основной EXIT остаётся основным.
        self.assertTrue(any(line.startswith("основной EXIT (awg3): отвечает") for line in lines))

    def test_screen_marks_the_other_path_as_the_remark(self) -> None:
        self.run_ticks(1000, 2)
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=99)
        state = selector.read_state(self.cfg)
        text = "\n".join(selector.status_screen(self.cfg, state, "auto", 1015, ui))
        self.assertRegex(text, r"Трафик идёт через +✓ резервный EXIT \(awg4\)")
        self.assertRegex(text, r"Предпочитаемый путь +резервный EXIT \(exit-path prefer standby\)")
        self.assertIn("OK  exit-path: зарубежный трафик идёт через резервный EXIT", text)
        self.reach[STANDBY] = 0
        self.run_ticks(1020, 3)
        state = selector.read_state(self.cfg)
        text = "\n".join(selector.status_screen(self.cfg, state, "auto", 1045, ui))
        self.assertRegex(text, r"Трафик идёт через +! основной EXIT \(awg3\)")
        self.assertIn("WARN  exit-path: зарубежный трафик идёт через основной EXIT", text)

    def test_json_and_report_commands_show_the_choice(self) -> None:
        self.run_ticks(1000, 1)
        self.cfg.preferred = selector.read_prefer(self.cfg)
        output = io.StringIO()
        with redirect_stdout(output):
            selector.command_status(self.cfg, argparse.Namespace(json=True, report=False))
        self.assertEqual(json.loads(output.getvalue())["prefer"], STANDBY)
        output = io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=1005), redirect_stdout(output):
            selector.command_status(self.cfg, argparse.Namespace(json=False, report=True))
        self.assertIn("INFO\tпредпочитаемый путь: резервный EXIT (exit-path prefer standby)\n", output.getvalue())
        self.assertTrue(output.getvalue().endswith("OK\tзарубежный трафик идёт через резервный EXIT\n"))


class CommandTests(SelectorCase):
    def setUp(self) -> None:
        super().setUp()
        self.notices: list[str] = []
        patcher = mock.patch.object(selector, "notify", lambda _cfg, message: self.notices.append(message))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_command_saves_the_choice_and_moves_the_traffic_at_once(self) -> None:
        self.run_ticks(1000, 5)
        code, text = prefer_command(self, STANDBY, 1050)
        self.assertEqual(code, 0)
        self.assertEqual(self.cfg.prefer_file.read_text(encoding="utf-8"), "standby\n")
        state = selector.read_state(self.cfg)
        # Путь отвечает сейчас: срок возврата не нужен, он не отказывал.
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], PREFER_REASON)
        self.assertEqual(
            self.notices,
            [f"Зарубежный трафик переведён: основной EXIT → резервный EXIT. Причина: {PREFER_REASON}."],
        )
        self.assertIn(
            "предпочитаемый путь: основной EXIT → резервный EXIT (команда exit-path prefer standby)",
            self.messages,
        )
        self.assertIn("Предпочитаемый путь: резервный EXIT.", text)
        self.assertIn("основной EXIT теперь резерв", text)
        self.assertIn("Автоматика работает как прежде. Вернуть: exit-path prefer primary", text)
        self.assertIn("Трафик переведён на него.", text)
        self.assertFalse(self.cfg.prefer_now, "сразу трафик переводит только сама команда")
        # Автоматика не выключена: режим прежний, и трафик остаётся на новом пути.
        self.assertEqual(selector.read_mode(self.cfg), "auto")
        state = self.run_ticks(1060, 200)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(len(self.notices), 1)

    def test_failover_and_return_work_after_the_command(self) -> None:
        self.run_ticks(1000, 5)
        prefer_command(self, STANDBY, 1050)
        self.reach[STANDBY] = 0
        state = self.run_ticks(1060, 3)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "резервный путь не отвечает")
        self.reach[STANDBY] = 3
        state = self.run_ticks(1090, 91)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "резервный путь снова устойчиво отвечает")

    def test_silent_path_gets_the_traffic_by_the_usual_rule(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[STANDBY] = 0
        self.run_ticks(1020, 3)
        code, text = prefer_command(self, STANDBY, 1050)
        self.assertEqual(code, 0, "выбор сохранён, даже если путь сейчас не отвечает")
        self.assertEqual(selector.read_prefer(self.cfg), STANDBY)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        self.assertIn("Сейчас трафик остался на прежнем пути", text)
        self.assertIn("когда путь будет непрерывно отвечать 15 мин", text)
        self.assertEqual(self.notices, [])
        # Путь вернулся: он отказывал, поэтому действует обычный срок возврата.
        self.reach[STANDBY] = 3
        state = self.run_ticks(1060, 90)
        self.assertEqual(state["active"], PRIMARY)
        state = selector.tick(self.cfg, 1060 + 900)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "резервный путь снова устойчиво отвечает")

    def test_same_choice_changes_nothing(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[PRIMARY] = 0
        self.run_ticks(1020, 3)
        self.reach[PRIMARY] = 3
        self.run_ticks(1050, 2)
        before = (self.dir / "run" / "state.json").read_text(encoding="utf-8")
        code, text = prefer_command(self, PRIMARY, 1070)
        self.assertEqual(code, 0)
        self.assertIn("Предпочитаемый путь уже основной EXIT: ничего не изменено.", text)
        # Трафик ждёт срока возврата, как и без команды.
        self.assertEqual((self.dir / "run" / "state.json").read_text(encoding="utf-8"), before)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        self.assertEqual(len(self.notices), 1)

    def test_command_back_to_the_primary_returns_the_roles(self) -> None:
        self.run_ticks(1000, 5)
        prefer_command(self, STANDBY, 1050)
        self.run_ticks(1060, 5)
        code, text = prefer_command(self, PRIMARY, 1110)
        self.assertEqual(code, 0)
        self.assertFalse(self.cfg.prefer_file.exists())
        state = selector.read_state(self.cfg)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(
            state["last_switch"]["reason"],
            "основной EXIT назначен предпочитаемым путём командой exit-path prefer primary",
        )
        self.assertIn("Вернуть: exit-path prefer standby", text)
        rows = selector.report_rows(self.cfg, selector.read_state(self.cfg), "auto", 1115)
        self.assertEqual(rows[-1], ("OK", "зарубежный трафик идёт через основной EXIT"))
        self.assertEqual([level for level, _text in rows], ["OK", "OK", "OK"])

    def test_traffic_already_on_the_chosen_path_is_not_moved(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[PRIMARY] = 0
        self.run_ticks(1020, 3)
        self.reach[PRIMARY] = 3
        self.notices.clear()
        code, text = prefer_command(self, STANDBY, 1050)
        self.assertEqual(code, 0)
        self.assertIn("Трафик уже идёт через него.", text)
        self.assertEqual(self.notices, [])
        # Срок возврата прошёл бы, но возвращаться теперь некуда: этот путь обычный.
        self.assertEqual(self.run_ticks(1060, 200)["active"], STANDBY)

    def test_pinned_path_keeps_the_traffic_until_auto(self) -> None:
        self.run_ticks(1000, 100)
        selector.write_mode(self.cfg, PRIMARY)
        code, text = prefer_command(self, STANDBY, 2000)
        self.assertEqual(code, 0)
        self.assertEqual(selector.read_prefer(self.cfg), STANDBY)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        self.assertIn("Сейчас путь закреплён командой exit-path use (основной EXIT)", text)
        self.assertIn("после exit-path auto", text)
        with mock.patch.object(selector.time, "time", return_value=2010), redirect_stdout(io.StringIO()):
            selector.command_auto(self.cfg, argparse.Namespace())
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)

    def test_command_ends_a_drill(self) -> None:
        self.run_ticks(1000, 100)
        state = selector.read_state(self.cfg)
        state["drill_until"] = 2000 + 300
        selector.write_state(self.cfg, state)
        self.assertEqual(selector.tick(self.cfg, 2000)["active"], STANDBY)
        self.notices.clear()
        # Учение шло на резервный EXIT; с новыми ролями оно увело бы трафик обратно.
        code, text = prefer_command(self, STANDBY, 2010)
        self.assertEqual(code, 0)
        state = selector.read_state(self.cfg)
        self.assertEqual((state["active"], state["drill_until"], state["drill_return"]), (STANDBY, 0, False))
        self.assertIn("Трафик уже идёт через него.", text)
        self.assertEqual(self.run_ticks(2020, 60)["active"], STANDBY)
        self.assertEqual(self.notices, [])

    def test_deploy_holds_the_traffic_and_the_usual_rule_moves_it_later(self) -> None:
        self.run_ticks(1000, 100)
        marker = Path(self.cfg.hold_file)
        marker.write_text("", encoding="utf-8")
        stamp = marker.stat().st_mtime
        with mock.patch.object(selector, "deploy_in_progress", lambda _cfg, _now: True):
            code, text = prefer_command(self, STANDBY, int(stamp))
            self.assertEqual(code, 0)
            self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
            self.assertIn("Сейчас трафик остался на прежнем пути", text)
        marker.unlink()
        self.assertEqual(selector.tick(self.cfg, int(stamp) + 10)["active"], STANDBY)

    def test_command_line_takes_one_of_the_two_paths(self) -> None:
        config = self.dir / "config.json"
        config.write_text(
            json.dumps(
                {
                    "paths": [dict(self.cfg.paths[PRIMARY]), dict(self.cfg.paths[STANDBY])],
                    "probe_targets": [["192.0.2.1", 443], ["192.0.2.2", 443], ["192.0.2.3", 443]],
                    "probe_quorum": 2,
                    "probe_timeout_seconds": 1,
                    "fail_threshold": 3,
                    "failback_seconds": 900,
                    "table": 100,
                    "state_dir": str(self.dir / "run"),
                    "mode_file": str(self.dir / "lib" / "mode"),
                }
            ),
            encoding="utf-8",
        )
        output = io.StringIO()
        with mock.patch.object(selector.os, "geteuid", return_value=0), redirect_stdout(output):
            self.assertEqual(selector.main(["prefer", "standby"], config_path=config), 0)
        self.assertEqual((self.dir / "lib" / "prefer").read_text(encoding="utf-8"), "standby\n")
        self.assertIn("Предпочитаемый путь: резервный EXIT.", output.getvalue())
        # Обычному пользователю команда недоступна: она меняет маршрутизацию.
        errors = io.StringIO()
        with mock.patch.object(selector.os, "geteuid", return_value=1000), redirect_stderr(errors):
            self.assertEqual(selector.main(["prefer", "primary"], config_path=config), 2)
        self.assertEqual(selector.read_prefer(self.cfg), STANDBY)
        # prefer auto - выбор самого быстрого пути (tests/test_fastest_path.py);
        # третьего пути в этом каскаде нет.
        for arguments in (["prefer"], ["prefer", "third"], ["prefer", "awg4"]):
            with self.subTest(arguments=arguments), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                selector.main(arguments, config_path=config)


class PreferredLossTests(LossCase):
    def setUp(self) -> None:
        super().setUp()
        self.enable()
        selector.write_prefer(self.cfg, STANDBY)

    def test_lossy_standby_exit_gives_the_traffic_to_the_clean_primary(self) -> None:
        self.run_minutes(12)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        took = self.until_active(PRIMARY, 15, standby_every=5)
        self.assertGreaterEqual(took, 6)
        self.assertLessEqual(took, 10)
        state = selector.read_state(self.cfg)
        self.assertRegex(
            state["last_switch"]["reason"],
            r"^резервный путь теряет пакеты: за 10 мин \d,\d% проверок прошли со второй попытки "
            r"или без ответа$",
        )
        self.assertIn("резервный EXIT → основной EXIT", self.notices[0])

    def test_traffic_returns_only_to_a_clean_standby_exit(self) -> None:
        self.run_minutes(12)
        self.until_active(PRIMARY, 15, standby_every=5)
        # Резервный EXIT «устойчиво отвечает», но по-прежнему теряет пакеты.
        state = self.run_minutes(40, standby_every=5)
        self.assertEqual(state["active"], PRIMARY)
        self.assertIn("возврат на резервный EXIT: когда за 30 мин потерь на нём будет не больше 1,0%", self.status())
        # Потери прекратились: возврат после чистого окна.
        took = self.until_active(STANDBY, 45)
        self.assertGreaterEqual(took, 20)
        self.assertEqual(
            selector.read_state(self.cfg)["last_switch"]["reason"], "резервный путь снова устойчиво отвечает"
        )

    def test_traffic_returns_after_a_drill_without_the_loss_test(self) -> None:
        # Потери на резервном EXIT ниже порога ухода, но выше порога «чистого»:
        # трафик он несёт, а после учения должен принять его обратно сразу.
        self.run_minutes(35, standby_every=8)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        state = selector.read_state(self.cfg)
        state["drill_until"] = self.now + 300
        selector.write_state(self.cfg, state)
        state = self.run_minutes(4, standby_every=8)
        self.assertEqual(state["active"], PRIMARY)
        state = self.run_minutes(1.5, standby_every=8)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "учебное переключение завершено")

    def test_lossy_primary_in_reserve_does_not_matter(self) -> None:
        state = self.run_minutes(60, primary_every=5)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.notices, [])


class PreferredTransportTests(TransportCase):
    def setUp(self) -> None:
        super().setUp()
        selector.write_prefer(self.cfg, STANDBY)

    def test_standby_exit_on_tls_yields_to_a_primary_on_the_direct_transport(self) -> None:
        self.passes[(PRIMARY, "awg")] = self.passes[(PRIMARY, "tls")] = False
        self.steps(3)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        self.passes[(STANDBY, "awg")] = False
        self.until(lambda state: state["paths"][STANDBY]["transport"] == "tls" and
                   state["paths"][STANDBY]["fail"] == 0)
        # Основной сервер вернулся и отвечает по прямому транспорту: прямой быстрее.
        self.passes[(PRIMARY, "awg")] = True
        recovered = self.now
        self.until(lambda state: state["active"] == PRIMARY, limit=200)
        self.assertGreaterEqual(self.now - recovered, 900)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["last_switch"]["reason"], "резервный путь работает через запасной транспорт")

    def test_both_paths_on_tls_prefer_the_standby_exit(self) -> None:
        self.steps(3)
        self.passes[(PRIMARY, "awg")] = self.passes[(STANDBY, "awg")] = False
        self.until(lambda state: all(
            state["paths"][name]["transport"] == "tls" and state["paths"][name]["fail"] == 0
            for name in (PRIMARY, STANDBY)
        ))
        state = self.steps(100)
        self.assertEqual(state["active"], STANDBY)

    def test_transport_drill_without_a_name_takes_the_reserve(self) -> None:
        self.steps(3)
        output = io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), redirect_stdout(output):
            code = selector.command_transport_drill(self.cfg, argparse.Namespace(path=None, minutes=0, transport=""))
        self.assertEqual(code, 0)
        self.assertIn("основной EXIT: учебный переход на запасной транспорт", output.getvalue())
        state = selector.read_state(self.cfg)
        self.assertTrue(state["paths"][PRIMARY]["transport_drill_until"])
        self.assertFalse(state["paths"][STANDBY]["transport_drill_until"])


class DefaultTransportDrillTests(TransportCase):
    def test_transport_drill_without_a_name_still_takes_the_standby_exit(self) -> None:
        self.steps(3)
        with mock.patch.object(selector.time, "time", return_value=self.now), redirect_stdout(io.StringIO()):
            code = selector.command_transport_drill(self.cfg, argparse.Namespace(path=None, minutes=0, transport=""))
        self.assertEqual(code, 0)
        state = selector.read_state(self.cfg)
        self.assertTrue(state["paths"][STANDBY]["transport_drill_until"])
        self.assertFalse(state["paths"][PRIMARY]["transport_drill_until"])


class PreferredColdTests(ColdCase):
    """Холодный резерв при предпочитаемом резервном EXIT: отдыхает основной путь."""

    def setUp(self) -> None:
        super().setUp()
        selector.write_prefer(self.cfg, STANDBY)

    def rest(self) -> None:
        """Первые проверки: основной путь проверен один раз и закрыт."""
        self.steps(3)
        self.assertTrue(self.entry(PRIMARY)["cold"])
        self.probed.clear()
        self.probes.clear()
        self.keepalive.clear()

    def test_primary_path_rests_and_the_standby_carries_the_traffic(self) -> None:
        state = self.steps(3)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.probed.count(PRIMARY), 1)
        self.assertEqual(self.probed.count(STANDBY), 3)
        self.assertTrue(self.entry(PRIMARY)["cold"])
        self.assertFalse(self.entry(STANDBY)["cold"])
        self.probed.clear()
        self.steps(60)
        self.assertNotIn(PRIMARY, self.probed, "между проверками туннель резерва не трогается")
        self.assertEqual(self.probed.count(STANDBY), 60)
        self.assertEqual((self.dir / "run" / "resting").read_text(encoding="utf-8"), "awg3\n")

    def test_closed_tunnel_is_the_one_to_the_primary_exit(self) -> None:
        self.rest()
        self.step()
        self.assertEqual(
            self.closed[-1],
            [
                ["-s", PRIMARY_ADDRESS, "-p", "udp", "--sport", "443", "-j", "DROP"],
                ["-d", PRIMARY_ADDRESS, "-p", "udp", "--dport", "443", "-j", "DROP"],
            ],
        )
        self.assertIn((PRIMARY, True), self.keepalive)
        self.assertNotIn((STANDBY, True), self.keepalive)

    def test_heartbeat_goes_to_the_primary_exit(self) -> None:
        self.rest()
        self.steps(60)
        self.assertIn((None, PRIMARY_ADDRESS, PORT), self.probes)
        entry = self.entry(PRIMARY)
        self.assertIs(entry["beat_ok"], True)
        self.assertNotIn(PRIMARY, self.probed, "сердцебиение туннель не открывает")
        self.assertEqual(self.entry(STANDBY)["beat_at"], 0, "путь с трафиком в сердцебиении не нуждается")

    def test_failed_standby_exit_opens_the_primary_and_the_traffic_comes_back(self) -> None:
        self.rest()
        self.break_path(STANDBY)
        state = self.steps(3)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "резервный путь не отвечает")
        self.mend_path(STANDBY)
        self.until(lambda state: state["active"] == STANDBY, limit=4000)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["last_switch"]["reason"], "резервный путь снова устойчиво отвечает")
        self.steps(3)
        self.assertTrue(self.entry(PRIMARY)["cold"], "после возврата основной путь снова отдыхает")

    def test_report_and_status_show_the_resting_primary_without_a_warning(self) -> None:
        self.rest()
        self.steps(2)
        rows = self.rows()
        self.assertEqual([level for level, _text in rows], ["OK", "OK", "INFO", "OK"])
        self.assertTrue(rows[0][1].startswith("основной EXIT: холодный резерв, туннель закрыт;"), rows[0][1])
        self.assertEqual(rows[-1], ("OK", "зарубежный трафик идёт через резервный EXIT"))
        text = self.status()
        self.assertIn("основной EXIT (awg3): холодный резерв, туннель закрыт", text)
        self.assertIn("Предпочитаемый путь: резервный EXIT (exit-path prefer standby)", text)


class ColdCommandTests(ColdCase):
    def test_command_opens_the_resting_path_and_moves_the_traffic(self) -> None:
        self.settle()
        self.steps(6)
        self.assertTrue(self.entry(STANDBY)["cold"])
        code, text = prefer_command(self, STANDBY, self.now)
        self.assertEqual(code, 0)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["active"], STANDBY)
        self.assertIn("Трафик переведён на него.", text)
        self.assertIn(STANDBY, self.probed, "трафик переводится только на проверенный путь")
        self.assertIn(
            "Зарубежный трафик переведён: основной EXIT → резервный EXIT. Причина: " + PREFER_REASON + ".",
            self.notices,
        )
        # Теперь отдыхает основной путь, а трафик назад не возвращается.
        self.steps(3)
        self.assertTrue(self.entry(PRIMARY)["cold"])
        self.assertEqual(self.steps(200)["active"], STANDBY)

    def test_command_waits_for_a_silent_path_and_gives_up(self) -> None:
        self.settle()
        self.break_path(STANDBY)
        self.reach[STANDBY] = 0
        output = io.StringIO()
        clock = iter(range(0, 100_000, 10))
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep") as slept, redirect_stdout(output):
            code = selector.command_prefer(self.cfg, argparse.Namespace(path=STANDBY))
        self.assertEqual(code, 0)
        self.assertGreaterEqual(slept.call_count, 2, "команда ждала ответа открытого ею пути")
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        self.assertIn("Сейчас трафик остался на прежнем пути", output.getvalue())
        self.assertEqual(selector.read_prefer(self.cfg), STANDBY)
        self.assertFalse(self.cfg.prefer_now)


class PreferFileTests(SelectorCase):
    def test_file_that_is_not_text_means_the_primary_path_and_the_selector_keeps_working(self) -> None:
        self.cfg.prefer_file.parent.mkdir(parents=True, exist_ok=True)
        self.cfg.prefer_file.write_bytes(b"\xff\xfe\x00standby")
        self.assertEqual(selector.read_prefer(self.cfg), PRIMARY)


class PreferLossTests(LossCase):
    def test_command_does_not_move_the_traffic_onto_a_path_that_loses_packets(self) -> None:
        # Иначе правило потерь увело бы трафик обратно при следующей проверке:
        # два переключения и два обрыва соединений клиентов подряд.
        self.enable()
        self.run_minutes(40, standby_every=5)
        routes = list(self.routes)
        code, text = prefer_command(self, STANDBY, self.now)
        self.assertEqual(code, 0)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        self.assertEqual(self.routes, routes)
        self.assertIn("теряет пакеты", text)
        self.assertEqual(selector.read_prefer(self.cfg), STANDBY)


class BootRouteTests(unittest.TestCase):
    """После перезагрузки ENTRY маршрут сразу ставится в туннель предпочитаемого пути.

    Файла с действующим путём в /run ещё нет. Без этого трафик первые 45 секунд шёл
    через другой сервер, а первая проверка переключателя переводила его на ходу.
    """

    TEMPLATE = (ROOT / "roles" / "entry_routing" / "templates" / "awg-entry-routing.sh.j2").read_text(
        encoding="utf-8"
    )

    def choose(self, active: str | None, prefer: str | None, interfaces: str = "awg3 awg4") -> str:
        import subprocess
        import tempfile

        start = self.TEMPLATE.index("active_exit_if() {")
        function = self.TEMPLATE[start:self.TEMPLATE.index("\n}\n", start) + 3]
        self.assertNotIn("{{", function)
        with tempfile.TemporaryDirectory() as directory:
            for name, value in (("active", active), ("prefer", prefer)):
                if value is not None:
                    (Path(directory) / name).write_text(value + "\n", encoding="utf-8")
            script = (
                "set -Eeuo pipefail\n"
                "EXIT_IF=awg3\n"
                f"EXIT_IFS=({interfaces})\n"
                f"EXIT_PATH_ACTIVE_FILE={directory}/active\n"
                f"EXIT_PATH_PREFER_FILE={directory}/prefer\n"
                "ip() { return 0; }\n"
                f"{function}\n"
                "active_exit_if\n"
            )
            result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_preferred_standby_gets_the_route_when_the_selector_has_not_run_yet(self) -> None:
        self.assertEqual(self.choose(None, "standby"), "awg4")

    def test_without_a_choice_the_route_is_on_the_primary_path_as_before(self) -> None:
        self.assertEqual(self.choose(None, None), "awg3")
        self.assertEqual(self.choose(None, "primary"), "awg3")
        self.assertEqual(self.choose(None, "что-то ещё"), "awg3")

    def test_path_chosen_by_the_selector_wins_over_the_preference(self) -> None:
        self.assertEqual(self.choose("awg3", "standby"), "awg3")
        self.assertEqual(self.choose("awg4", None), "awg4")

    def test_cascade_with_one_exit_ignores_the_file(self) -> None:
        self.assertEqual(self.choose(None, "standby", interfaces="awg3"), "awg3")

    def test_templates_are_free_of_what_jinja_takes_for_a_comment(self) -> None:
        # «${#массив[@]}» в bash - число элементов, а «{#» в шаблоне Jinja - начало комментария.
        start = self.TEMPLATE.index("active_exit_if() {")
        self.assertNotIn("{#", self.TEMPLATE[start:self.TEMPLATE.index("\n}\n", start)])

    def test_prefer_file_of_the_templates_is_the_one_the_selector_writes(self) -> None:
        import yaml

        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(defaults["entry_exit_path_prefer_file"], "{{ entry_exit_path_mode_file | dirname }}/prefer")
        self.assertEqual(
            Path(defaults["entry_exit_path_mode_file"]).with_name("prefer"),
            Path("/var/lib/kalimera-exit-path/prefer"),
        )
        self.assertIn(
            "entry_exit_path_prefer_file | default('/var/lib/kalimera-exit-path/prefer')", self.TEMPLATE
        )

    def test_health_and_self_heal_expect_the_same_route(self) -> None:
        for name in ("awg-health.sh.j2", "awg-self-heal.sh.j2"):
            text = (ROOT / "roles" / "health" / "templates" / name).read_text(encoding="utf-8")
            with self.subTest(template=name):
                self.assertIn("entry_exit_path_prefer_file | default('/var/lib/kalimera-exit-path/prefer')", text)
                self.assertIn('if [[ "$prefer" == standby ]]; then', text)


if __name__ == "__main__":
    unittest.main()
