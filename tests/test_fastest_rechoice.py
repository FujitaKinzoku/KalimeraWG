"""Повторный выбор пути после вынужденного ухода в режиме самого быстрого пути.

Найдено на рабочем каскаде: трафик шёл через третий EXIT (обычно 374 Мбит/с,
28 мс). За десять минут третий путь потерял 5,7% проверок, и трафик ушёл на
резервный EXIT (обычно 253 Мбит/с, 46 мс). Через несколько минут третий путь снова
отвечал без потерь и загружал больше резервного, но трафик на него не вернулся
бы до следующего ухода с резервного: правила сравнения возвращают трафик только
на заметно лучший путь, а скорость резервного выше потолка speed_enough_mbit и
задержка третьего меньше всего на 18 мс.

Теперь вынужденный уход - отказ или признаки деградации - назначает повторный
выбор пути: через fastest_embargo_seconds все пути измеряются заново, как при
включении режима, и трафик идёт по самому быстрому из устойчивых.
"""

from __future__ import annotations

import io
import unittest

from test_fastest_path import FastColdCase
from test_fastest_speed import SpeedMocks
from test_standby_exit import PRIMARY, STANDBY, selector
from test_three_paths import THIRD

# Отметка повторного выбора в состоянии (INITIAL_AFTER_LEAVE).
LEAVE = "leave"


class RechoiceCase(SpeedMocks, FastColdCase):
    """Со скоростью и холодным резервом, как на рабочем каскаде: трафик на третьем."""

    def setUp(self) -> None:
        super().setUp()
        self.install_speed()
        self.mbit.update({PRIMARY: 110.0, STANDBY: 250.0, THIRD: 400.0})
        self.until(lambda state: state["initial"] is None, limit=40)
        state = self.state()
        self.assertEqual(state["active"], THIRD)
        self.steps(6)
        self.messages.clear()

    def state(self) -> dict:
        return selector.read_state(self.cfg)

    def leave_third(self) -> dict:
        """Третий путь теряет проверки: трафик уходит на резервный."""
        self.slow[THIRD] = 1
        self.until(lambda state: state["active"] != THIRD, limit=200)
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        return state

    def started(self) -> int:
        """Шагать до начала повторного выбора; вернуть прошедшие секунды."""
        return self.until(
            lambda state: (state["initial"] or {}).get("after") == LEAVE, limit=1000
        )


class RechoiceTests(RechoiceCase):
    def test_choice_without_a_forced_departure_plans_nothing(self) -> None:
        state = self.state()
        self.assertTrue(state["reason"].startswith("начальный выбор пути: "))
        self.assertIsNone(state["rechoice"])
        self.assertEqual(state["departures"], [])

    def test_path_that_recovered_gets_the_traffic_back(self) -> None:
        state = self.leave_third()
        self.assertIn("третий путь: за 10 мин", state["reason"])
        self.assertIn("резервный EXIT отвечает без потерь", state["reason"])
        plan = state["rechoice"]
        self.assertEqual(
            (plan["from"], plan["why"], plan["step"], plan["due"]),
            (THIRD, "признаков деградации", 0, self.now + 1800),
        )
        self.slow[THIRD] = 0
        self.measured.clear()
        waited = self.started()
        self.assertGreaterEqual(waited, 1800)
        self.assertLessEqual(waited, 1810)
        self.assertIn(
            "повторный выбор пути: третий EXIT отдал трафик из-за признаков деградации; все пути "
            "открываются и измеряются",
            self.messages,
        )
        self.step()
        self.assertEqual(self.entry(PRIMARY)["warm_reason"], "повторный выбор пути")
        self.assertEqual(self.entry(THIRD)["warm_reason"], "повторный выбор пути")
        self.until(lambda state: state["active"] == THIRD, limit=40)
        state = self.state()
        self.assertEqual(
            state["reason"],
            "повторный выбор пути: третий EXIT загружает 400,0 Мбит/с, резервный EXIT - 250,0 Мбит/с",
        )
        self.assertEqual(sorted(self.measured), sorted([PRIMARY, STANDBY, THIRD] * 2))
        self.assertIsNone(state["rechoice"])
        self.assertIsNone(state["initial"])

    def test_path_still_unstable_is_tried_again_later(self) -> None:
        self.leave_third()
        self.started()
        self.until(lambda state: state["initial"] is None, limit=70)
        state = self.state()
        self.assertEqual(state["active"], STANDBY, "третий путь всё ещё теряет проверки")
        self.assertEqual((state["rechoice"]["step"], state["rechoice"]["due"]), (1, self.now + 3600))
        self.assertIn("третий EXIT ещё неустойчив: следующий повторный выбор пути через 60 мин", self.messages)
        self.slow[THIRD] = 0
        waited = self.started()
        self.assertGreaterEqual(waited, 3590)
        self.until(lambda state: state["active"] == THIRD, limit=40)
        self.assertTrue(self.state()["reason"].startswith("повторный выбор пути: "))

    def test_attempts_end_after_four_tries(self) -> None:
        # Срок короче, чтобы тест шёл быстрее: 10, 20, 40 и 80 минут.
        self.cfg.fast["embargo_seconds"] = selector.RECHOICE_MIN_SECONDS
        self.leave_third()
        waits = []
        for _attempt in range(selector.RECHOICE_STEPS):
            waits.append(self.started())
            self.until(lambda state: state["initial"] is None, limit=70)
        self.assertEqual([round(wait, -2) for wait in waits[1:]], [1200, 2400, 4800])
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        self.assertIsNone(state["rechoice"], "после четырёх попыток - только обычные правила")
        self.steps(600)
        self.assertIsNone(self.state()["initial"])

    def test_path_stable_but_slower_keeps_the_traffic_where_it_is(self) -> None:
        self.leave_third()
        self.slow[THIRD] = 0
        self.mbit[THIRD] = 240.0
        self.started()
        self.until(lambda state: state["initial"] is None, limit=70)
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        self.assertIsNone(state["rechoice"])
        self.assertIn("повторный выбор пути: трафик остаётся на резервный EXIT", self.messages)

    def test_failed_path_is_chosen_again_once_it_answers(self) -> None:
        self.passes[(THIRD, "awg")] = False
        self.passes[(THIRD, "tls")] = False
        self.until(lambda state: state["active"] != THIRD, limit=20)
        state = self.state()
        self.assertEqual(state["active"], STANDBY, "резервный быстрее основного")
        self.assertEqual((state["rechoice"]["from"], state["rechoice"]["why"]), (THIRD, "отказа"))
        self.passes[(THIRD, "awg")] = True
        self.passes[(THIRD, "tls")] = True
        self.until(lambda state: state["active"] == THIRD, limit=600)
        self.assertTrue(self.state()["reason"].startswith("повторный выбор пути: "))

    def test_repeated_departures_wait_longer(self) -> None:
        self.leave_third()
        self.slow[THIRD] = 0
        self.until(lambda state: state["active"] == THIRD, limit=250)
        self.assertIsNone(self.state()["rechoice"])
        # Третий путь снова теряет проверки: второй уход за шесть часов.
        state = self.leave_third()
        self.assertEqual(len(state["departures"]), 2)
        self.assertEqual((state["rechoice"]["step"], state["rechoice"]["due"]), (1, self.now + 3600))

    def test_pinned_path_postpones_the_choice(self) -> None:
        self.leave_third()
        self.slow[THIRD] = 0
        selector.write_mode(self.cfg, STANDBY)
        state = self.steps(200)
        self.assertIsNone(state["initial"])
        self.assertIsNotNone(state["rechoice"])
        self.assertIn("ждёт конца сравнения, учения или работ", self.status_text())
        selector.write_mode(self.cfg, "auto")
        self.step()
        self.assertEqual(self.state()["initial"]["after"], LEAVE)

    def test_status_shows_the_planned_and_the_running_choice(self) -> None:
        self.leave_third()
        text = self.status_text()
        self.assertIn(
            "  повторный выбор пути: через 30 мин; третий EXIT отдал трафик из-за признаков деградации, "
            "все пути измерятся заново, и трафик пойдёт по самому быстрому из устойчивых",
            text,
        )
        state = self.state()
        rows = selector.report_rows(self.cfg, state, "auto", self.now)
        self.assertTrue(any(level == "INFO" and line.startswith("повторный выбор пути: через") for level, line in rows))
        screen = self.screen(state)
        self.assertIn("Повторный выбор", screen)
        self.assertIn("через 30 мин; третий EXIT отдал трафик", screen)
        self.started()
        screen = self.screen(self.state())
        self.assertIn("Повторный выбор", screen)
        self.assertIn("идёт", screen)
        self.assertNotIn("Начальный выбор", screen)
        self.assertNotIn("через 30 мин", screen)

    def status_text(self) -> str:
        return "\n".join(selector.status_lines(self.cfg, self.state(), selector.read_mode(self.cfg), self.now))

    def screen(self, state: dict) -> str:
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=200)
        return "\n".join(selector.status_screen(self.cfg, state, "auto", self.now, ui))


class NoSpeedRechoiceTests(FastColdCase):
    """Без замеров скорости повторного выбора нет: выбирать не по чему."""

    def test_forced_departure_plans_nothing(self) -> None:
        self.settle()
        self.passes[(PRIMARY, "awg")] = False
        self.passes[(PRIMARY, "tls")] = False
        self.until(lambda state: state["active"] != PRIMARY, limit=20)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["active"], STANDBY)
        self.assertIsNone(state["rechoice"])
        self.assertEqual(state["departures"], [])


if __name__ == "__main__":
    unittest.main()
