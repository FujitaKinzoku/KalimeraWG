"""Самый быстрый путь вечером: потери, приступы потерь и падение скорости.

Вечером сети хостеров перегружены: пути замедляются, теряют пакеты, иногда все
сразу. Требование владельца: трафик идёт по пути с наибольшей скоростью и лучшим
качеством, без метаний. Здесь проверяется то, чего для вечера не хватало:

* потери на всех путях: трафик уходит на путь, который теряет заметно меньше, не
  дожидаясь планового выбора (lossy_verdict);
* путь с приступами потерь: после вынужденного ухода он получает трафик обратно
  только после испытательного срока чистых проверок, и срок удваивается
  (probation_minutes); иначе уход, полторы чистые минуты в выборе, возврат и снова
  уход повторялись бы каждые 40-60 минут;
* умеренное падение скорости: при первых признаках ухудшения действующий путь
  мерится вне очереди, а замер, по которому другой путь быстрее, сразу начинает
  выбор пути (soft_stress, hurry_choice);
* шум замера: замер сравнивается с недавними замерами пути, а не с лучшим часом
  суток, а решающие круги идут вдвое дольше (expected_speed, decisive).
"""

from __future__ import annotations

import json
import unittest

from test_fastest_rechoice import LEAVE, PLAN, RechoiceCase
from test_fastest_speed import SpeedCase
from test_standby_exit import PRIMARY, STANDBY, selector
from test_three_paths import THIRD


class ProbationTests(RechoiceCase):
    """Путь, с которого трафик ушёл вынужденно, возвращает его после чистых проверок."""

    def open_at(self, state: dict) -> int:
        """Когда перед выбором открывается туннель пути на десятиминутном сроке."""
        return state["rechoice"]["due"] - 600 - selector.PROBATION_LEAD_SECONDS

    def test_forced_departure_starts_a_probation(self) -> None:
        state = self.leave_third()
        self.assertEqual(state["probation"], {THIRD: [1, self.now]})
        self.assertIn(
            "третий EXIT: испытательный срок - трафик вернётся на путь после 10 мин чистых проверок "
            "перед выбором (вынужденных уходов за 6 ч: 1)",
            self.messages,
        )
        self.assertIn(
            "  испытательный срок: третий EXIT - 10 мин чистых проверок перед выбором (вынужденных "
            "уходов за 6 ч: 1)",
            self.status_text(),
        )
        self.assertIn("Испытательный срок", self.screen(state))

    def test_tunnel_opens_ahead_of_the_choice_and_clean_probes_bring_the_traffic_back(self) -> None:
        state = self.leave_third()
        self.slow[THIRD] = 0
        opens = self.open_at(state)
        self.until(lambda _state: self.now >= opens - 20, limit=200)
        self.assertTrue(self.entry(THIRD)["cold"], "до срока туннель закрыт")
        self.steps(4)
        self.assertEqual(self.entry(THIRD)["warm_reason"], selector.PROBATION_TEXT)
        self.assertIn("третий EXIT: туннель открыт, испытательный срок перед выбором пути", self.messages)
        self.started(LEAVE)
        self.until(lambda state: state["active"] == THIRD, limit=40)
        self.assertEqual(
            self.state()["reason"],
            "повторный выбор пути: третий EXIT загружает 400,0 Мбит/с, резервный EXIT - 250,0 Мбит/с",
        )

    def test_losses_during_the_probation_keep_the_traffic_away(self) -> None:
        state = self.leave_third()
        self.slow[THIRD] = 0
        due = state["rechoice"]["due"]
        # Приступ потерь посреди срока: три проверки с потерей из шестидесяти.
        self.until(lambda _state: self.now >= due - 300, limit=200)
        self.slow[THIRD] = 1
        self.steps(3)
        self.slow[THIRD] = 0
        self.started(LEAVE)
        self.measured.clear()
        self.messages.clear()
        state = self.finished()
        self.assertEqual(state["active"], STANDBY)
        self.assertNotIn(THIRD, self.measured, "путь, не выдержавший срок, и не мерится")
        self.assertIn(
            "повторный выбор пути: замеры: основной EXIT - 110,0 Мбит/с, 60 мс; резервный EXIT - 250,0 "
            "Мбит/с, 70 мс; третий EXIT - испытательный срок не выдержан",
            self.messages,
        )
        # Через час срок выдержан: перед плановым выбором туннель снова открыт заранее.
        self.started(PLAN)
        self.until(lambda state: state["active"] == THIRD, limit=40)
        self.assertTrue(self.state()["reason"].startswith("плановый выбор пути: третий EXIT загружает"))

    def test_each_forced_departure_doubles_the_probation(self) -> None:
        state = self.state()
        minutes = lambda: selector.probation_minutes(self.cfg, state, THIRD, self.now)  # noqa: E731
        self.assertEqual(minutes(), 0)
        for expected in (10, 20, 40, 40):
            selector.note_departure(self.cfg, state, THIRD, self.now)
            self.assertEqual(minutes(), expected)
        self.assertEqual(state["probation"][THIRD], [4, self.now])
        self.assertTrue(selector.probation_served(self.cfg, state, PRIMARY, self.now), "других путей не касается")
        # Через шесть часов без вынужденных уходов срок забыт, и счёт идёт заново.
        later = self.now + selector.PROBATION_FORGET_SECONDS
        self.assertEqual(selector.probation_minutes(self.cfg, state, THIRD, later), 0)
        selector.note_departure(self.cfg, state, THIRD, later)
        self.assertEqual(state["probation"][THIRD], [1, later])

    def test_comparison_does_not_bring_the_traffic_back_before_the_choice(self) -> None:
        self.leave_third()
        self.slow[THIRD] = 0
        # Резервный, который теперь несёт трафик, тоже начал терять пакеты: рядом
        # измеряется основной, хотя третий по последнему замеру быстрее.
        self.slow[STANDBY] = 1
        self.until(lambda state: state["candidate"] is not None, limit=150)
        self.assertEqual(self.state()["candidate"]["name"], PRIMARY)
        self.assertTrue(self.entry(THIRD)["cold"])

    def test_failure_of_the_active_path_overrides_the_probation(self) -> None:
        self.leave_third()
        self.slow[THIRD] = 0
        self.passes[(STANDBY, "awg")] = False
        self.passes[(STANDBY, "tls")] = False
        self.until(lambda state: state["active"] != STANDBY, limit=20)
        state = self.state()
        self.assertEqual(state["active"], THIRD, "отказ важнее срока: трафик идёт туда, где отвечают")
        self.assertEqual(state["reason"], "резервный путь не отвечает")

    def test_probation_can_be_turned_off(self) -> None:
        self.cfg.fast["probation_minutes"] = 0
        state = self.leave_third()
        self.assertEqual(selector.probation_minutes(self.cfg, state, THIRD, self.now), 0)
        self.assertNotIn("испытательный срок", self.status_text())
        self.slow[THIRD] = 0
        due = state["rechoice"]["due"]
        self.until(lambda _state: self.now >= due - 20, limit=200)
        self.assertTrue(self.entry(THIRD)["cold"], "заранее туннель не открывается")
        self.started(LEAVE)
        self.until(lambda state: state["active"] == THIRD, limit=40)

    def test_wrong_setting_falls_back_to_the_default(self) -> None:
        document = dict(self.document, fastest_probation_minutes=30)
        cfg = selector.Config(document)
        self.assertEqual(cfg.fast["probation_minutes"], 10)
        self.assertIn("пороги выбора самого быстрого пути заданы неверно", " ".join(cfg.problems))


class LossyCandidateTests(RechoiceCase):
    """Потери на всех путях: трафик уходит на путь, который теряет заметно меньше."""

    def verdict(self, mine_lost: int, its_lost: int, checks: int = 60, its_answered: int | None = None,
                its_ms: int = 70) -> str:
        """Итог сравнения: за checks совместных проверок действующий путь потерял
        mine_lost подключений из 3*checks, кандидат - its_lost."""
        answered = checks if its_answered is None else its_answered
        candidate = {
            "name": STANDBY, "kind": "degraded", "since": self.now - 600,
            "samples": {
                THIRD: [checks, checks, checks, checks * 80, checks * 3, mine_lost],
                STANDBY: [checks, answered, checks, checks * its_ms, checks * 3, its_lost],
            },
        }
        return selector.lossy_verdict(self.cfg, self.state(), candidate, 30)

    def test_candidate_must_lose_at_least_half_and_two_and_a_half_points_less(self) -> None:
        self.assertEqual(
            self.verdict(30, 6), "резервный EXIT теряет 3,3% проверок, а третий EXIT - 16,7%"
        )
        self.assertTrue(self.verdict(30, 15), "ровно вдвое меньше")
        self.assertEqual(self.verdict(30, 16), "", "меньше, но не вдвое")
        self.assertEqual(self.verdict(8, 4), "", "вдвое, но разница меньше 2,5 п. п.")
        self.assertEqual(self.verdict(4, 0), "", "действующий путь теряет меньше 2,5%")

    def test_short_comparison_silent_or_slow_candidate_does_not_count(self) -> None:
        self.assertEqual(self.verdict(15, 3, checks=29), "", "мало совместных проверок")
        self.assertEqual(self.verdict(30, 6, its_answered=59), "", "кандидат не ответил на проверке")
        self.assertEqual(self.verdict(30, 6, its_ms=101), "", "кандидат отвечает заметно медленнее")
        self.assertTrue(self.verdict(30, 6, its_ms=100))

    def test_traffic_leaves_the_worst_path_without_waiting_for_the_planned_choice(self) -> None:
        # Третий теряет два подключения из трёх на каждой проверке, остальные - одно.
        self.slow.update({THIRD: 2, STANDBY: 1, PRIMARY: 1})
        started = self.now
        self.until(lambda state: state["active"] != THIRD, limit=200)
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(
            state["reason"],
            "третий путь: за 10 мин 66,7% проверок прошли со второй попытки или без ответа; "
            "резервный EXIT теряет 33,3% проверок, а третий EXIT - 66,7%",
        )
        self.assertLess(self.now - started, 1500, "не час до планового выбора, а срок сравнения")
        # Уход вынужденный: повторный выбор через полчаса и испытательный срок.
        self.assertEqual((state["rechoice"]["from"], state["rechoice"]["why"]), (THIRD, "признаков деградации"))
        self.assertEqual(state["probation"][THIRD][0], 1)

    def test_equally_lossy_paths_do_not_trade_the_traffic(self) -> None:
        self.slow.update({THIRD: 1, STANDBY: 1, PRIMARY: 1})
        state = self.steps(250)
        self.assertEqual(state["active"], THIRD)
        self.assertTrue(any("за время измерения он не оказался лучше" in line for line in self.messages))


class SpeedReferenceTests(SpeedCase):
    """Свежий замер сравнивается с недавними замерами пути, а не с лучшим часом суток."""

    def history(self, recent: list[float], best: float) -> dict:
        """Состояние: недавние замеры основного пути (по одному в час) и лучший час суток."""
        state = self.state()
        entry = state["paths"][PRIMARY]
        entry["speed"] = [
            [self.now - 3600 * (len(recent) - index), int(value * 1000), 1]
            for index, value in enumerate(recent)
        ]
        entry["speed_hours"] = [[self.now // 3600 - 20, 2, int(best * 2000)]]
        return state

    def measurements(self, state: dict, speed: float) -> int:
        self.mbit[PRIMARY] = speed
        self.measured.clear()
        selector.start_speed(self.cfg, state, [PRIMARY], self.now, "проверка")
        return len(self.measured)

    def test_evening_level_is_not_a_failed_measurement(self) -> None:
        # Днём путь давал 400 Мбит/с, вечером - около 200: это его нынешний уровень.
        state = self.history([210.0, 200.0, 190.0, 205.0, 195.0], best=400.0)
        entry = state["paths"][PRIMARY]
        self.assertEqual(selector.usual_speed(entry, self.now), 400_000)
        self.assertEqual(selector.typical_speed(entry, self.now), 200_000)
        self.assertEqual(self.measurements(state, 190.0), 1, "повтора нет: путь загружает как обычно вечером")
        request = json.loads((self.dir / "run" / "speed-request.json").read_text(encoding="utf-8"))
        self.assertEqual(request["expected"], {PRIMARY: 200_000})
        self.assertEqual(self.measurements(state, 100.0), 2, "ниже 60% недавних - повтор")

    def test_few_recent_measurements_fall_back_to_the_best_hour(self) -> None:
        state = self.history([210.0, 200.0], best=400.0)
        self.assertIsNone(selector.typical_speed(state["paths"][PRIMARY], self.now))
        self.assertEqual(selector.expected_speed(state["paths"][PRIMARY], self.now), 400_000)
        self.assertEqual(self.measurements(state, 190.0), 2)

    def test_typical_speed_is_the_median_of_the_last_fresh_measurements(self) -> None:
        entry = {
            "speed": [
                [self.now - 9 * 3600, 900_000, 1],
                [self.now - 5000, 300_000, 1],
                [self.now - 4000, 0, 0],
                [self.now - 3000, 47_000, 1],
                [self.now - 2000, 320_000, 1],
            ]
        }
        # Старше восьми часов и не прошедшие замеры не в счёт; провал медиану не сдвигает.
        self.assertEqual(selector.typical_speed(entry, self.now), 300_000)
        entry["speed"] += [[self.now - 100 * index, 100_000, 1] for index in range(9, 2, -1)]
        self.assertEqual(selector.typical_speed(entry, self.now), 100_000, "только семь последних")


class DecisiveRoundTests(RechoiceCase):
    def test_confirmation_rounds_of_the_choice_are_twice_as_long(self) -> None:
        self.mbit[STANDBY] = 520.0
        self.started(PLAN)
        self.methods.clear()
        self.until(lambda state: state["active"] == STANDBY, limit=40)
        # Первый круг - все пути по две секунды; круг подтверждения - четыре секунды
        # и вдвое больший предел объёма.
        self.assertEqual(
            self.methods,
            [(THIRD, 100, 4, 2), (PRIMARY, 100, 4, 2), (STANDBY, 100, 4, 2), (THIRD, 200, 4, 4), (STANDBY, 200, 4, 4)],
        )

    def test_volume_limit_of_a_decisive_round_respects_the_check_address(self) -> None:
        # Адрес проверки отдаёт не больше 50 МБ на соединение.
        self.cfg.speed.update({"limit_megabytes": 150, "streams": 4})
        state = self.state()
        selector.start_speed(self.cfg, state, [THIRD], self.now, "проверка", decisive=True)
        self.assertEqual(self.methods[-1], (THIRD, 200, 4, 4))


class DecisiveComparisonTests(SpeedCase):
    def test_third_round_and_the_round_before_the_move_are_twice_as_long(self) -> None:
        self.settle_initial()
        self.cfg.fast["calm_seconds"] = 0
        self.mbit[THIRD] = [140.0, 60.0, 140.0]
        self.methods.clear()
        self.until(lambda state: state["active"] == THIRD, limit=120)
        seconds = [method[3] for method in self.methods if method[0] == THIRD]
        self.assertEqual(seconds, [2, 2, 4, 4], "два круга, третий и замер перед переходом")


class EarlyMeasureTests(RechoiceCase):
    """Первые признаки ухудшения: скорость мерится вне очереди, выбор - сразу."""

    def setUp(self) -> None:
        super().setUp()
        # Через час у путей есть обычная задержка, а прошлый выбор уже не свежий.
        self.started(PLAN)
        self.finished()
        self.steps(70)
        self.messages.clear()
        self.measured.clear()

    def extra(self) -> int:
        return sum("(внеочередной замер действующего пути)" in line for line in self.messages)

    def test_first_signs_of_trouble_measure_the_active_path_out_of_turn(self) -> None:
        # Задержка выросла с 80 до 95 мс: для признака деградации (30% и 20 мс)
        # мало, для первых признаков (15% и 10 мс) достаточно.
        self.latency[THIRD] = 0.095
        self.until(lambda _state: self.extra() == 1, limit=60)
        self.assertTrue(
            any(
                line.startswith("третий путь: задержка за 5 мин 9")
                and line.endswith("мс, обычно 80 мс: скорость действующего пути мерится вне очереди")
                for line in self.messages
            ),
            self.messages,
        )
        self.assertIsNone(self.state()["candidate"], "сравнения нет: скорость в порядке")
        # Не чаще раза в десять минут.
        self.steps(58)
        self.assertEqual(self.extra(), 1)
        self.steps(4)
        self.assertEqual(self.extra(), 2)

    def test_slight_losses_measure_the_active_path_out_of_turn_too(self) -> None:
        # Три проверки с потерей за десять минут: 1,7% - выше порога чистого пути
        # (1%), ниже признака деградации (2,5%).
        self.slow[THIRD] = 1
        self.steps(3)
        self.slow[THIRD] = 0
        self.until(lambda _state: self.extra() == 1, limit=10)
        self.assertTrue(any("проверок с потерей: скорость действующего пути мерится вне очереди" in line
                            for line in self.messages))
        self.assertIsNone(self.state()["candidate"])

    def test_calm_path_is_measured_on_schedule_only(self) -> None:
        self.steps(200)
        self.assertEqual(self.extra(), 0)

    def measure_now(self) -> None:
        """Плановый замер действующего пути при ближайшей проверке."""
        state = self.state()
        state["speed_due"] = self.now
        selector.write_state(self.cfg, state)
        self.steps(2)

    def test_measurement_showing_a_faster_path_starts_the_choice_at_once(self) -> None:
        # Третий просел до 180 Мбит/с; резервный по последнему замеру даёт 250.
        self.mbit[THIRD] = 180.0
        due = self.state()["rechoice"]["due"]
        self.assertGreater(due, self.now + 1200)
        self.measure_now()
        self.assertIn(
            "третий EXIT загружает 180,0 Мбит/с, а резервный EXIT по последнему замеру - 250,0 Мбит/с: "
            "выбор пути начинается сразу",
            self.messages,
        )
        self.started(PLAN, limit=3)
        # Сам замер трафик не переводит: решают круги выбора.
        self.assertEqual(self.state()["active"], THIRD)
        self.until(lambda state: state["active"] == STANDBY, limit=40)
        self.assertEqual(
            self.state()["reason"],
            "плановый выбор пути: резервный EXIT загружает 250,0 Мбит/с, третий EXIT - 180,0 Мбит/с",
        )

    def test_small_gap_or_a_fresh_choice_does_not_hurry(self) -> None:
        due = self.state()["rechoice"]["due"]
        # Резервный быстрее меньше чем в 1,25 раза.
        self.mbit[THIRD] = 210.0
        self.measure_now()
        self.assertEqual(self.state()["rechoice"]["due"], due)
        # Прошлый выбор кончился меньше десяти минут назад.
        self.mbit[THIRD] = 180.0
        state = self.state()
        state["last_choice"]["at"] = self.now - 300
        selector.write_state(self.cfg, state)
        self.measure_now()
        self.assertEqual(self.state()["rechoice"]["due"], due)
        self.assertIsNone(self.state()["initial"])

    def test_choice_after_a_forced_departure_is_not_hurried(self) -> None:
        state = self.leave_third()
        due = state["rechoice"]["due"]
        self.steps(70)
        # Резервный просел ниже основного; третий на испытательном сроке не в счёт.
        self.mbit[STANDBY] = 80.0
        self.measure_now()
        state = self.state()
        self.assertEqual((state["rechoice"]["from"], state["rechoice"]["due"]), (THIRD, due))
        self.assertFalse(any("выбор пути начинается сразу" in line for line in self.messages))


if __name__ == "__main__":
    unittest.main()
