"""Повторный и плановый выбор пути в режиме самого быстрого пути.

Найдено на рабочем каскаде: трафик шёл через третий EXIT (обычно 374 Мбит/с,
28 мс). За десять минут третий путь потерял 5,7% проверок, и трафик ушёл на
резервный EXIT (обычно 253 Мбит/с, 46 мс). Через несколько минут третий путь снова
отвечал без потерь и загружал больше резервного, но трафик на него не вернулся
бы до следующего ухода с резервного: правила сравнения возвращают трафик только
на заметно лучший путь.

Правила владельца: трафик всегда идёт по самому быстрому из устойчивых путей,
при любой скорости, с порогом 1,25; все пути мерятся заново через 30 минут после
вынужденного ухода и каждый час; если потери на всех путях - выбирается путь с
наименьшими потерями и самый устойчивый.
"""

from __future__ import annotations

import io
import unittest

from test_fastest_path import FastColdCase
from test_fastest_speed import SpeedMocks
from test_fastest_works import WorksCommands
from test_standby_exit import PRIMARY, STANDBY, selector
from test_three_paths import THIRD

# Отметки выбора в состоянии (INITIAL_AFTER_LEAVE и INITIAL_AFTER_PLAN).
LEAVE = "leave"
PLAN = "plan"


class RechoiceCase(WorksCommands, SpeedMocks, FastColdCase):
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

    def started(self, after: str, limit: int = 1000) -> int:
        """Шагать до начала выбора; вернуть прошедшие секунды."""
        return self.until(lambda state: (state["initial"] or {}).get("after") == after, limit=limit)

    def finished(self) -> dict:
        self.until(lambda state: state["initial"] is None, limit=70)
        return self.state()

    def status_text(self) -> str:
        return "\n".join(selector.status_lines(self.cfg, self.state(), selector.read_mode(self.cfg), self.now))

    def screen(self, state: dict) -> str:
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=200)
        return "\n".join(selector.status_screen(self.cfg, state, "auto", self.now, ui))


class RechoiceTests(RechoiceCase):
    def test_every_choice_plans_the_next_one_an_hour_later(self) -> None:
        state = self.state()
        self.assertTrue(state["reason"].startswith("начальный выбор пути: "))
        plan = state["rechoice"]
        self.assertEqual((plan["from"], plan["why"]), ("", ""))
        self.assertEqual(plan["due"] - state["last_switch"]["at"], 3600)

    def test_path_that_recovered_gets_the_traffic_back(self) -> None:
        state = self.leave_third()
        self.assertIn("третий путь: за 10 мин", state["reason"])
        self.assertIn("резервный EXIT отвечает без потерь", state["reason"])
        plan = state["rechoice"]
        self.assertEqual(
            (plan["from"], plan["why"], plan["due"]), (THIRD, "признаков деградации", self.now + 1800)
        )
        self.slow[THIRD] = 0
        self.measured.clear()
        waited = self.started(LEAVE)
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
        self.assertEqual((state["rechoice"]["from"], state["rechoice"]["due"]), ("", self.now + 3600))

    def test_path_still_unstable_is_tried_every_hour(self) -> None:
        self.leave_third()
        self.started(LEAVE)
        state = self.finished()
        self.assertEqual(state["active"], STANDBY, "третий путь всё ещё теряет проверки")
        self.assertEqual((state["rechoice"]["from"], state["rechoice"]["due"]), ("", self.now + 3600))
        self.assertIn("повторный выбор пути: трафик остаётся на резервный EXIT", self.messages)
        self.assertGreaterEqual(self.started(PLAN), 3600)
        self.assertEqual(self.finished()["active"], STANDBY)
        self.slow[THIRD] = 0
        waited = self.started(PLAN)
        self.assertGreaterEqual(waited, 3590)
        self.until(lambda state: state["active"] == THIRD, limit=40)
        self.assertTrue(self.state()["reason"].startswith("плановый выбор пути: третий EXIT загружает 400,0"))

    def test_hourly_choice_takes_a_path_a_quarter_faster_at_any_speed(self) -> None:
        self.mbit[STANDBY] = 500.0
        waited = self.started(PLAN)
        self.assertLessEqual(waited, 3600)
        self.measured.clear()
        self.assertIn("плановый выбор пути: все пути открываются и измеряются", self.messages)
        self.until(lambda state: state["active"] == STANDBY, limit=40)
        self.assertEqual(
            self.state()["reason"],
            "плановый выбор пути: резервный EXIT загружает 500,0 Мбит/с, третий EXIT - 400,0 Мбит/с",
        )
        self.assertEqual(sorted(self.measured), sorted([PRIMARY, STANDBY, THIRD] * 2))

    def test_smaller_gain_keeps_the_path(self) -> None:
        self.mbit[STANDBY] = 480.0
        self.started(PLAN)
        state = self.finished()
        self.assertEqual(state["active"], THIRD, "в 1,2 раза - меньше порога 1,25")
        self.assertIn("плановый выбор пути: трафик остаётся на третий EXIT", self.messages)
        self.assertEqual(state["rechoice"]["due"], self.now + 3600)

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

    def test_other_switch_postpones_the_hourly_choice(self) -> None:
        # Переход без выбора (здесь - команда) назначает следующий выбор через час.
        self.steps(100)
        code, _output, errors = self.command(selector.command_use, path=STANDBY)
        self.assertEqual(code, 0, errors)
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual((state["rechoice"]["from"], state["rechoice"]["due"]), ("", self.now + 3600))

    def test_pinned_path_postpones_the_choice(self) -> None:
        self.leave_third()
        self.slow[THIRD] = 0
        selector.write_mode(self.cfg, STANDBY)
        state = self.steps(200)
        self.assertIsNone(state["initial"])
        self.assertEqual(state["rechoice"]["from"], THIRD)
        self.assertIn("ждёт конца сравнения, учения или работ", self.status_text())
        selector.write_mode(self.cfg, "auto")
        self.step()
        self.assertEqual(self.state()["initial"]["after"], LEAVE)

    def test_selector_updated_from_a_version_without_the_plan_measures_at_once(self) -> None:
        state = self.state()
        state["rechoice"] = None
        selector.write_state(self.cfg, state)
        self.step()
        self.assertEqual(self.state()["initial"]["after"], PLAN)
        self.assertIn("плановый выбор пути: все пути открываются и измеряются", self.messages)

    def test_schedule_can_be_turned_off(self) -> None:
        self.cfg.speed["choice_minutes"] = 0
        state = self.leave_third()
        self.assertEqual(state["rechoice"]["from"], THIRD, "повторный выбор после ухода остаётся")
        self.started(LEAVE)
        state = self.finished()
        self.assertIsNone(state["rechoice"])
        self.steps(400)
        self.assertIsNone(self.state()["initial"])
        self.assertNotIn("все пути мерятся заново", selector.speed_rule_text(self.cfg))

    def test_status_shows_the_next_choice(self) -> None:
        text = self.status_text()
        self.assertIn("  следующий выбор пути: через ", text)
        self.assertIn("все пути измерятся заново, и трафик пойдёт по самому быстрому из устойчивых", text)
        self.assertIn("все пути мерятся заново раз в 60 мин", text)
        self.leave_third()
        text = self.status_text()
        self.assertIn(
            "  следующий выбор пути: через 30 мин; третий EXIT отдал трафик из-за признаков деградации, "
            "все пути измерятся заново, и трафик пойдёт по самому быстрому из устойчивых",
            text,
        )
        state = self.state()
        rows = selector.report_rows(self.cfg, state, "auto", self.now)
        self.assertTrue(any(level == "INFO" and line.startswith("следующий выбор пути: через") for level, line in rows))
        screen = self.screen(state)
        self.assertIn("Следующий выбор", screen)
        self.assertIn("через 30 мин; третий EXIT отдал трафик", screen)
        self.started(LEAVE)
        screen = self.screen(self.state())
        self.assertIn("Повторный выбор", screen)
        self.assertIn("идёт", screen)
        self.assertNotIn("Следующий выбор", screen)


class LossyChoiceTests(RechoiceCase):
    """Потери на всех путях: выбирается путь с наименьшими потерями и самый устойчивый."""

    def choice(self, lost: dict[str, int]) -> tuple[str, str]:
        initial = selector.new_initial(self.now, PLAN)
        # Замеры скорости - все с начала теста: 110, 250 и 400 Мбит/с.
        initial["since"] = 0
        initial["samples"] = {name: [10, 10, 10, 600, 100, count] for name, count in lost.items()}
        return selector.initial_choice(self.cfg, self.state(), initial)

    def test_least_lossy_path_wins(self) -> None:
        self.assertEqual(
            self.choice({PRIMARY: 9, STANDBY: 3, THIRD: 6}),
            (STANDBY, "плановый выбор пути: потери на всех путях; резервный EXIT теряет 3,0% проверок, "
                      "третий EXIT - 6,0%"),
        )

    def test_small_difference_keeps_the_path(self) -> None:
        self.assertEqual(self.choice({PRIMARY: 9, STANDBY: 3, THIRD: 4}), ("", ""))

    def test_one_slow_connection_is_not_instability(self) -> None:
        # Одно подключение со второй попытки за время выбора - путь устойчив, и
        # среди устойчивых решает скорость; без запаса скорости путь остаётся.
        self.assertEqual(self.choice({PRIMARY: 0, STANDBY: 0, THIRD: 1}), ("", ""))
        # Два - уже потери: трафик уходит на устойчивый путь.
        self.assertEqual(
            self.choice({PRIMARY: 9, STANDBY: 0, THIRD: 2}),
            (STANDBY, "плановый выбор пути: резервный EXIT загружает 250,0 Мбит/с, третий EXIT неустойчив"),
        )

    def test_whole_run_with_losses_everywhere(self) -> None:
        # Третий теряет два подключения из трёх на каждой проверке, остальные - одно.
        self.slow.update({THIRD: 2, STANDBY: 1, PRIMARY: 1})
        self.until(lambda state: state["active"] != THIRD, limit=900)
        state = self.state()
        self.assertEqual(state["active"], STANDBY, "потери как у основного, а скорость больше")
        self.assertEqual(
            state["reason"],
            "плановый выбор пути: потери на всех путях; резервный EXIT теряет 33,3% проверок, "
            "третий EXIT - 66,7%",
        )


class NoSpeedRechoiceTests(FastColdCase):
    """Без замеров скорости выбора нет: выбирать не по чему."""

    def test_nothing_is_planned(self) -> None:
        self.settle()
        self.assertIsNone(selector.read_state(self.cfg)["rechoice"])
        self.passes[(PRIMARY, "awg")] = False
        self.passes[(PRIMARY, "tls")] = False
        self.until(lambda state: state["active"] != PRIMARY, limit=20)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["active"], STANDBY)
        self.assertIsNone(state["rechoice"])


if __name__ == "__main__":
    unittest.main()
