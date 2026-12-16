"""Плановые работы в режиме самого быстрого пути.

Найдено на рабочем каскаде: трафик шёл через третий EXIT (404 Мбит/с, 28 мс).
cascade-maintenance start exit3 увёл его на основной EXIT (110 Мбит/с, 56 мс) по
порядку путей, хотя резервный был быстрее (252 Мбит/с, 45 мс), а после конца
работ трафик на третий EXIT не вернулся: обычного пути, на который он
возвращается, в этом режиме нет, и путь заново не выбирался. Вернуть его могла
только плановая проверка третьего пути через 2-6 часов.

Теперь на время работ трафик уходит на самый быстрый из отвечающих путей, а после
работ пути измеряются заново, как при включении режима. Без замеров скорости
трафик возвращается на путь, который нёс его до работ.
"""

from __future__ import annotations

import argparse
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from test_fastest_path import FastColdCase
from test_fastest_speed import SpeedMocks
from test_standby_exit import PRIMARY, STANDBY, selector
from test_three_paths import THIRD


class WorksCommands:
    def command(self, handler, **arguments) -> tuple[int, str, str]:
        """Команда переключателя в текущий момент теста; код, вывод и ошибки."""
        clock = iter(range(0, 100_000, 10))
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"), \
                redirect_stdout(output), redirect_stderr(errors):
            code = handler(self.cfg, argparse.Namespace(**arguments))
        return code, output.getvalue(), errors.getvalue()

    def works(self, name: str) -> tuple[int, str, str]:
        return self.command(selector.command_works, path=name, minutes=30)

    def works_off(self) -> tuple[int, str, str]:
        return self.command(selector.command_works, path="off", minutes=0)

    def state(self) -> dict:
        return selector.read_state(self.cfg)


class SpeedWorksTests(WorksCommands, SpeedMocks, FastColdCase):
    """Со скоростью и холодным резервом, как на рабочем каскаде."""

    def setUp(self) -> None:
        super().setUp()
        self.install_speed()
        self.mbit.update({PRIMARY: 110.0, STANDBY: 250.0, THIRD: 400.0})
        self.until(lambda state: state["initial"] is None, limit=40)
        self.assertEqual(self.state()["active"], THIRD)
        # Отдыхающие пути закрываются.
        self.steps(6)
        self.assertTrue(self.entry(PRIMARY)["cold"])
        self.assertTrue(self.entry(STANDBY)["cold"])
        self.measured.clear()
        self.messages.clear()

    def test_works_move_the_traffic_to_the_fastest_answering_path(self) -> None:
        code, output, errors = self.works(THIRD)
        self.assertEqual(code, 0, errors)
        state = self.state()
        self.assertEqual(state["active"], STANDBY, "резервный быстрее основного")
        self.assertEqual(state["reason"], "плановые работы: третий EXIT")
        self.assertIn("резервный EXIT", output)
        # Команда сначала открыла самый быстрый путь, а не первый по порядку.
        self.assertEqual(self.messages[0], "резервный EXIT: туннель открыт, открыт командой")

    def test_after_works_paths_are_measured_again_and_the_fastest_gets_the_traffic(self) -> None:
        self.works(THIRD)
        self.steps(30)
        self.measured.clear()
        code, output, errors = self.works_off()
        self.assertEqual(code, 0, errors)
        self.assertIn("Все пути открываются и мерятся заново", output)
        state = self.state()
        self.assertEqual(state["initial"]["after"], selector.INITIAL_AFTER_WORKS)
        self.assertIn("выбор пути после плановых работ: все пути открываются и измеряются", self.messages)
        self.step()
        self.assertEqual(self.entry(PRIMARY)["warm_reason"], "выбор пути после плановых работ")
        self.assertIn("выбор пути после плановых работ: идёт", self.status_text())
        self.until(lambda state: state["active"] == THIRD, limit=40)
        state = self.state()
        self.assertEqual(
            state["reason"],
            "выбор пути после плановых работ: третий EXIT загружает 400,0 Мбит/с, "
            "резервный EXIT - 250,0 Мбит/с",
        )
        # Первый круг - все пути; второй - действующий и тот, кто его обогнал.
        self.assertEqual(self.measured, [STANDBY, PRIMARY, THIRD, STANDBY, THIRD])
        self.assertIsNone(state["initial"])

    def test_works_ending_by_their_term_start_the_choice_too(self) -> None:
        selector.write_works(self.cfg, THIRD, self.now + 300)
        self.until(lambda state: state["active"] == STANDBY, limit=5)
        self.until(lambda state: not state["works"], limit=40)
        self.assertIsNotNone(self.state()["initial"])
        self.until(lambda state: state["active"] == THIRD, limit=40)
        self.assertTrue(self.state()["reason"].startswith("выбор пути после плановых работ: "))

    def test_path_slower_after_the_works_does_not_get_the_traffic_back(self) -> None:
        self.works(THIRD)
        self.mbit[THIRD] = 240.0
        self.works_off()
        self.until(lambda state: state["initial"] is None, limit=70)
        self.assertEqual(self.state()["active"], STANDBY)
        self.assertIn("выбор пути после плановых работ: трафик остаётся на резервный EXIT", self.messages)

    def test_works_on_a_resting_path_do_not_measure_anything(self) -> None:
        self.works(PRIMARY)
        self.steps(3)
        code, output, _errors = self.works_off()
        self.assertEqual(code, 0)
        state = self.state()
        self.assertIsNone(state["initial"])
        self.assertEqual(state["active"], THIRD)
        self.assertNotIn("мерятся заново", output)

    def test_status_names_the_choice_after_works(self) -> None:
        self.works(THIRD)
        self.works_off()
        state = self.state()
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=160)
        screen = "\n".join(selector.status_screen(self.cfg, state, "auto", self.now, ui))
        self.assertIn("Выбор после работ", screen)
        self.assertNotIn("Начальный выбор", screen)
        rows = selector.report_rows(self.cfg, state, "auto", self.now)
        self.assertTrue(any(line.startswith("выбор пути после плановых работ: идёт") for _level, line in rows))

    def status_text(self) -> str:
        return "\n".join(selector.status_lines(self.cfg, self.state(), "auto", self.now))


class NoSpeedWorksTests(WorksCommands, FastColdCase):
    """Без замеров скорости: трафик возвращается на путь, который нёс его до работ."""

    def setUp(self) -> None:
        super().setUp()
        # Третий отвечает быстрее резервного, но медленнее основного: трафик на
        # основном, а при работах на нём уходит на третий, хотя он последний по порядку.
        self.latency[THIRD] = 0.065
        self.settle()
        self.assertEqual(self.state()["active"], PRIMARY)
        self.messages.clear()

    def test_works_move_to_the_quickest_path_and_back(self) -> None:
        code, _output, errors = self.works(PRIMARY)
        self.assertEqual(code, 0, errors)
        self.assertEqual(self.state()["active"], THIRD)
        self.assertEqual(self.messages[0], "третий EXIT: туннель открыт, открыт командой")
        self.steps(30)
        self.assertTrue(self.entry(PRIMARY)["cold"], "сервер под работами отдыхает")
        code, output, errors = self.works_off()
        self.assertEqual(code, 0, errors)
        state = self.state()
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "плановые работы закончены")
        self.assertIn("Трафик идёт через него", output)
        self.assertFalse(state["drill_return"])
        self.assertEqual(state["drill_from"], "")

    def test_works_ending_by_their_term_return_the_traffic(self) -> None:
        self.works(PRIMARY)
        selector.write_works(self.cfg, PRIMARY, self.now + 60)
        self.until(lambda state: state["active"] == PRIMARY, limit=20)
        self.assertFalse(self.state()["drill_return"])

    def test_path_failed_after_the_works_is_not_awaited(self) -> None:
        self.works(PRIMARY)
        self.passes[(PRIMARY, "awg")] = False
        self.passes[(PRIMARY, "tls")] = False
        selector.write_works(self.cfg, "", 0)
        self.until(lambda state: not state["drill_return"], limit=20)
        state = self.state()
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(state["drill_from"], "")
        self.assertIn("основной EXIT не отвечает: трафик на него не возвращается", self.messages)
        # Сравнения путей снова возможны.
        self.assertTrue(selector.comparison_allowed(self.cfg, state, "auto", False))


if __name__ == "__main__":
    unittest.main()
