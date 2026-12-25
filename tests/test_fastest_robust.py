"""Самый быстрый путь: выбор, устойчивый к случайным замерам и заминкам.

Найдено на рабочем каскаде 2026-12-15 (три EXIT: основной около 170 Мбит/с,
резервный около 220, третий около 330):

* плановый выбор начался сразу после deploy. Третий EXIT (298 и 337 Мбит/с) за
  полторы минуты потерял подключения на двух проверках и был признан
  неустойчивым; резервный не ответил на одной проверке, его туннель закрылся, и
  выбор прошёл без него. Трафик на час ушёл на самый медленный путь;
* замер скорости - 10 МБ по одному соединению - на быстром пути длился четверть
  секунды и приходился на разгон TCP. Третий EXIT за два замера подряд показал
  138 и 289 Мбит/с, потом 320 и 47. Выбор брал худший из двух замеров, и трафик
  ушёл с третьего пути на резервный (202 Мбит/с).

Требование владельца: в любой момент трафик идёт по пути с наибольшей скоростью
и лучшим качеством, без метаний. Отсюда: замер за лучшую секунду несколькими
соединениями (test_fastest_speed), переход только по двум выигранным кругам
замеров, устойчивость по последним проверкам с ожиданием чистых проверок, пауза
после deploy.
"""

from __future__ import annotations

import unittest
from unittest import mock

from test_fastest_rechoice import PLAN, RechoiceCase
from test_fastest_speed import SpeedCase
from test_standby_exit import PRIMARY, STANDBY, selector
from test_three_paths import THIRD


class RoundsTests(RechoiceCase):
    """Трафик на третьем EXIT (400 Мбит/с), резервный - 250, основной - 110."""

    def choose(self, speeds: dict[str, list[float]]) -> dict:
        """Плановый выбор, в котором замеры путей идут по очереди из списков."""
        self.started(PLAN)
        self.mbit.update({name: list(values) for name, values in speeds.items()})
        self.measured.clear()
        self.messages.clear()
        return self.finished()

    def test_one_bad_measurement_of_the_fastest_path_is_repeated_at_once(self) -> None:
        # Замеры рабочего каскада: третий (обычно 400) - 138, затем 289; резервный 222.
        state = self.choose({THIRD: [138.0, 289.0], STANDBY: [222.0], PRIMARY: [163.0]})
        self.assertEqual(state["active"], THIRD)
        # Замер намного ниже обычной скорости пути служба повторила сразу и взяла
        # больший: резервный третьего не обогнал, выбор кончился первым кругом.
        self.assertEqual(self.measured, [THIRD, THIRD, PRIMARY, STANDBY])
        self.assertIn(
            "третий EXIT: замер скорости 138,0 Мбит/с намного ниже недавних, повтор: 289,0 Мбит/с",
            self.messages,
        )
        self.assertIn("плановый выбор пути: трафик остаётся на третий EXIT", self.messages)
        # Рядом с замерами - задержка пути за время выбора (test_fastest_latency).
        self.assertIn(
            "плановый выбор пути: замеры: основной EXIT - 163,0 Мбит/с, 60 мс; резервный EXIT - 222,0 "
            "Мбит/с, 70 мс; третий EXIT - 289,0 Мбит/с, 80 мс",
            self.messages,
        )
        # Итог выбора виден и в exit-path status: трафик остался, и по каким замерам.
        # Основной отвечает заметно быстрее третьего (60 мс против 80), и сказано,
        # почему трафик он не получил.
        text = self.status_text()
        self.assertIn("  последний выбор пути: ", text)
        self.assertIn(
            "плановый выбор пути: трафик остался на третий EXIT; основной EXIT отвечает быстрее, но "
            "загружает меньше; замеры: основной EXIT - 163,0 Мбит/с, 60 мс; ",
            text,
        )
        self.assertIn("Последний выбор", self.screen(state))

    def test_two_bad_measurements_in_a_row_do_not_move_the_traffic_either(self) -> None:
        # И повтор оказался провалом: резервный выиграл первый круг. Он и действующий
        # путь мерятся ещё; два проигранных круга - превосходства нет.
        state = self.choose(
            {THIRD: [138.0, 150.0, 400.0], STANDBY: [222.0, 202.0, 210.0], PRIMARY: [163.0]}
        )
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(
            self.measured, [THIRD, THIRD, PRIMARY, STANDBY, THIRD, STANDBY, THIRD, STANDBY]
        )
        self.assertIn(
            "плановый выбор пути: замеры: основной EXIT - 163,0 Мбит/с, 60 мс; резервный EXIT - 222,0 и "
            "202,0 и 210,0 Мбит/с, 70 мс; третий EXIT - 150,0 и 400,0 и 400,0 Мбит/с, 80 мс",
            self.messages,
        )

    def test_one_lucky_measurement_does_not_move_the_traffic(self) -> None:
        state = self.choose({STANDBY: [520.0, 250.0, 250.0]})
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(self.measured, [THIRD, PRIMARY, STANDBY, THIRD, STANDBY, THIRD, STANDBY])

    def test_two_won_rounds_out_of_three_move_the_traffic(self) -> None:
        state = self.choose({STANDBY: [520.0, 250.0, 520.0]})
        self.assertEqual(state["active"], STANDBY)
        # Скорость пути по трём замерам - медиана.
        self.assertEqual(
            state["reason"],
            "плановый выбор пути: резервный EXIT загружает 520,0 Мбит/с, третий EXIT - 400,0 Мбит/с",
        )

    def test_no_winner_after_the_first_round_ends_the_choice_at_once(self) -> None:
        state = self.choose({})
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(self.measured, [THIRD, PRIMARY, STANDBY], "один круг: никто не обогнал")

    def test_single_low_measurement_of_a_usually_faster_path_is_repeated(self) -> None:
        # Трафик ушёл с третьего пути на резервный; обычная скорость третьего - 400.
        self.leave_third()
        self.started("leave")
        self.assertEqual(self.finished()["active"], STANDBY, "третий всё ещё теряет проверки")
        self.slow[THIRD] = 0
        # Через час третий устойчив, но его первый замер и повтор - случайные провалы.
        state = self.choose({THIRD: [47.0, 60.0, 400.0]})
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(
            self.measured, [STANDBY, PRIMARY, THIRD, THIRD, STANDBY, THIRD, STANDBY, THIRD]
        )
        self.assertEqual(
            state["reason"],
            "плановый выбор пути: третий EXIT загружает 400,0 Мбит/с, резервный EXIT - 250,0 Мбит/с",
        )

    def test_check_address_that_refuses_every_measurement_keeps_the_path(self) -> None:
        # Адрес проверки отказывает (429): замеры не в счёт, пути не «неустойчивы».
        # Без замеров устойчивый действующий путь остаётся, хотя у основного
        # задержка меньше; выбор не тянется до своего срока.
        self.started(PLAN)
        self.messages.clear()
        refused = {"bytes": 0, "seconds": 0.0, "code": "429", "kbit": 0, "rate": 0, "ok": False, "void": True}
        calls: list[str] = []

        def measure(_cfg, name: str, *_rest) -> dict:
            calls.append(name)
            return dict(refused)

        with mock.patch.object(selector, "measure_transfer", side_effect=measure):
            elapsed = self.until(lambda state: state["initial"] is None, limit=70)
        state = self.state()
        self.assertEqual(state["active"], THIRD)
        self.assertLess(elapsed, selector.INITIAL_WAIT_SECONDS)
        self.assertEqual(len(calls), 3 * selector.INITIAL_MAX_ROUNDS, "четыре круга, не больше")
        self.assertIn("третий EXIT: замер скорости не в счёт: адрес проверки ответил кодом 429", self.messages)
        self.assertIn("плановый выбор пути: трафик остаётся на третий EXIT", self.messages)
        self.assertEqual(state["paths"][THIRD]["speed"][-1][1], 400_000, "в историю отказ не попал")

    def test_low_measurement_of_a_path_that_is_not_usually_faster_is_not_repeated(self) -> None:
        # Обычная скорость основного (110) трафик ему не дала бы: мерить снова незачем.
        self.started(PLAN)
        self.finished()
        state = self.choose({PRIMARY: [20.0]})
        self.assertEqual(state["active"], THIRD)
        # Служба повторила низкий замер сразу; новых кругов выбор не просит.
        self.assertEqual(self.measured, [THIRD, PRIMARY, PRIMARY, STANDBY])


class HiccupTests(RechoiceCase):
    def test_hiccup_of_the_fastest_path_during_the_choice_keeps_the_traffic(self) -> None:
        self.started(PLAN)
        self.messages.clear()
        # Две проверки подряд третий путь теряет все подключения, дальше отвечает чисто.
        self.slow[THIRD] = 3
        self.steps(2)
        self.slow[THIRD] = 0
        self.until(lambda state: int((state["initial"] or {}).get("round") or 0) == 1, limit=10)
        self.step()
        self.assertIn(
            "третий EXIT недавно терял проверки: выбор ждёт его чистых проверок, не дольше 5 мин с начала",
            self.status_text(),
        )
        elapsed = self.until(lambda state: state["initial"] is None, limit=40)
        state = self.state()
        self.assertEqual(state["active"], THIRD)
        self.assertIn("плановый выбор пути: трафик остаётся на третий EXIT", self.messages)
        # Заминка ушла из девяти последних проверок задолго до предела ожидания.
        self.assertLess(elapsed, selector.INITIAL_WAIT_SECONDS - 150)

    def test_path_that_missed_one_check_at_the_start_still_takes_part(self) -> None:
        # Резервный стал быстрее третьего, но на первой проверке выбора не ответил.
        self.mbit[STANDBY] = 600.0
        self.started(PLAN)
        self.passes[(STANDBY, "awg")] = False
        self.step()
        self.assertEqual(self.entry(STANDBY)["fail"], 1)
        self.passes[(STANDBY, "awg")] = True
        self.step()
        self.assertFalse(self.entry(STANDBY)["cold"], "одна неудача туннель не закрывает")
        self.until(lambda state: state["active"] == STANDBY, limit=30)
        self.assertEqual(
            self.state()["reason"],
            "плановый выбор пути: резервный EXIT загружает 600,0 Мбит/с, третий EXIT - 400,0 Мбит/с",
        )

    def test_path_that_was_silent_at_the_first_round_is_measured_later(self) -> None:
        self.mbit[STANDBY] = 600.0
        self.started(PLAN)
        self.steps(4)
        # Две неудачи как раз к первому кругу: путь не отказал, но и не измерен.
        self.passes[(STANDBY, "awg")] = False
        self.steps(2)
        self.passes[(STANDBY, "awg")] = True
        self.measured.clear()
        self.until(lambda state: state["active"] == STANDBY, limit=30)
        # Его замеры - отдельными кругами, рядом с действующим путём.
        self.assertEqual(self.measured, [THIRD, STANDBY, THIRD, STANDBY])

    def test_path_that_failed_is_left_out_as_before(self) -> None:
        self.mbit[STANDBY] = 600.0
        self.started(PLAN)
        self.passes[(STANDBY, "awg")] = False
        self.passes[(STANDBY, "tls")] = False
        state = self.finished()
        self.assertEqual(state["active"], THIRD)
        self.assertGreaterEqual(self.entry(STANDBY)["fail"], self.cfg.fail_threshold)


class DeployTests(RechoiceCase):
    def test_choice_waits_until_the_cascade_settles_after_a_deploy(self) -> None:
        state = self.state()
        state["rechoice"]["due"] = self.now
        selector.write_state(self.cfg, state)
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            self.steps(3)
        self.assertIsNone(self.state()["initial"], "во время deploy выбора нет")
        # Сразу после deploy туннели перезапущены, и проверки ещё теряются.
        self.slow[THIRD] = 3
        self.steps(2)
        self.slow[THIRD] = 0
        self.assertIsNone(self.state()["initial"])
        self.assertIsNone(self.state()["candidate"], "и сравнений нет")
        waited = 20 + self.started(PLAN, limit=30)
        self.assertGreaterEqual(waited, selector.DEPLOY_SETTLE_SECONDS)
        self.assertLessEqual(waited, selector.DEPLOY_SETTLE_SECONDS + 10)
        self.assertEqual(self.finished()["active"], THIRD)

    def test_deploy_brings_the_planned_choice_forward(self) -> None:
        # После deploy пути мерятся заново, не дожидаясь срока: серверы и туннели
        # перезапущены, а обновление должно начать действовать сразу.
        self.assertGreater(self.state()["rechoice"]["due"], self.now + 600)
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            self.steps(3)
        waited = self.started(PLAN, limit=30)
        self.assertGreaterEqual(waited, selector.DEPLOY_SETTLE_SECONDS - 10)
        self.assertLessEqual(waited, selector.DEPLOY_SETTLE_SECONDS + 10)

    def test_deploy_does_not_hurry_the_choice_after_a_forced_departure(self) -> None:
        # Путь, с которого трафик ушёл из-за потерь, должен показать себя: срок прежний.
        due = self.leave_third()["rechoice"]["due"]
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            self.steps(3)
        self.assertEqual(self.state()["rechoice"]["due"], due)

    def test_initial_choice_starts_after_the_settling_too(self) -> None:
        state = self.state()
        state["initial"] = selector.new_initial(self.now)
        selector.write_state(self.cfg, state)
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            self.steps(2)
        held = self.now
        self.steps(5)
        since = self.state()["initial"]["since"]
        self.assertEqual(since, self.now, "выбор начинается заново, пока каскад не успокоился")
        self.until(lambda state: (state["initial"] or {}).get("since") != self.now, limit=20)
        self.assertGreaterEqual(self.state()["initial"]["since"] - held, selector.DEPLOY_SETTLE_SECONDS - 10)


class ManualSpeedTests(RechoiceCase):
    """exit-path speed мерит как служба; провал действующего пути служба перепроверяет сама."""

    def speed(self, euid: int) -> tuple[int, str]:
        with mock.patch.object(selector.os, "geteuid", return_value=euid):
            code, output, errors = self.command(selector.command_speed, path=None, mb=0)
        self.assertEqual(errors, "")
        return code, output

    def setUp(self) -> None:
        super().setUp()
        # Через час у третьего пути есть обычная скорость.
        self.started(PLAN)
        self.finished()
        self.steps(3)
        self.assertEqual(selector.usual_speed(self.state()["paths"][THIRD], self.now), 400_000)

    def test_low_speed_of_the_active_path_is_rechecked_by_the_service_at_once(self) -> None:
        self.mbit[THIRD] = 100.0
        due = self.state()["speed_due"]
        self.assertGreater(due, self.now + 600)
        code, output = self.speed(0)
        self.assertEqual(code, 0)
        self.assertIn("третий EXIT (awg5), транспорт прямой: 100,0 Мбит/с вместе с трафиком клиентов", output)
        self.assertIn(
            "Это меньше половины обычной скорости пути: переключатель перемерит его сам при ближайшей "
            "проверке",
            output,
        )
        self.assertEqual(self.state()["speed_due"], 0)
        self.messages.clear()
        self.step()
        self.assertIn("замер скорости (плановый замер действующего пути): третий EXIT", self.messages)
        self.until(lambda state: state["active"] != THIRD, limit=60)
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        self.assertIn("третий путь: скорость 100,0 Мбит/с, обычно 400,0 Мбит/с", state["reason"])

    def test_normal_speed_or_no_root_changes_nothing(self) -> None:
        due = self.state()["speed_due"]
        _code, output = self.speed(0)
        self.assertNotIn("переключатель перемерит", output)
        self.mbit[THIRD] = 100.0
        _code, output = self.speed(1000)
        self.assertNotIn("переключатель перемерит", output)
        self.assertEqual(self.state()["speed_due"], due)


class ComparisonRoundsTests(SpeedCase):
    """Сравнение рядом: круги замеров и согласие правил скорости и задержки."""

    def test_split_rounds_get_a_third_one(self) -> None:
        self.settle_initial()
        # Без паузы после прошлого перехода: первое же сравнение может кончиться переходом.
        self.cfg.fast["calm_seconds"] = 0
        # Первый круг третий выиграл, второй проиграл: решает третий.
        self.mbit[THIRD] = [140.0, 60.0, 140.0]
        self.until(lambda state: (state["candidate"] or {}).get("kind") == "faster", limit=400)
        self.assertIn("замер скорости (сравнение рядом, третий круг): основной EXIT, третий EXIT", self.messages)
        self.until(lambda state: state["active"] == THIRD, limit=80)
        self.assertEqual(
            self.state()["reason"],
            "третий EXIT загружает 140,0 Мбит/с, основной EXIT - 70,0 Мбит/с (сравнение рядом 10 мин)",
        )

    def test_two_lost_rounds_keep_the_path(self) -> None:
        self.settle_initial()
        self.cfg.fast["calm_seconds"] = 0
        self.mbit[THIRD] = [140.0, 60.0, 60.0]
        self.measured.clear()
        state = self.steps(300)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])
        self.assertEqual(self.measured[:6], [PRIMARY, THIRD] * 3, "третий круг был, перехода нет")

    def test_lost_last_round_keeps_the_path(self) -> None:
        self.settle_initial()
        self.cfg.fast["calm_seconds"] = 0
        # Два круга выиграны, а замер перед самым переходом - нет.
        self.mbit[THIRD] = [140.0, 140.0, 60.0]
        self.until(lambda state: (state["candidate"] or {}).get("kind") == "faster", limit=400)
        self.until(lambda state: state["candidate"] is None, limit=80)
        self.assertEqual(self.state()["active"], PRIMARY)
        self.assertTrue(any("превосходство не подтвердилось" in line for line in self.messages))

    def test_quicker_path_wins_only_if_the_speed_rule_would_not_take_the_traffic_back(self) -> None:
        self.mbit.update({PRIMARY: 100.0, STANDBY: 60.0, THIRD: 70.0})
        self.settle_initial()
        self.cfg.fast["calm_seconds"] = 0
        self.latency[THIRD] = 0.030
        # Основной загружает в 1,43 раза больше третьего: по скорости трафик
        # вернулся бы на него, поэтому по задержке на третий не уходит.
        state = self.steps(300)
        self.assertEqual(state["active"], PRIMARY)
        # Разница скоростей меньше порога: решает задержка.
        self.mbit[THIRD] = 85.0
        self.until(lambda state: state["active"] == THIRD, limit=400)
        self.assertIn("третий EXIT отвечает за 30 мс, основной EXIT - за 60 мс", self.state()["reason"])


class RuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = mock.Mock()
        self.cfg.speed = dict(selector.SPEED_DEFAULTS)

    def test_speed_of_several_measurements_is_the_median(self) -> None:
        self.assertEqual(selector.speed_estimate([]), 0)
        self.assertEqual(selector.speed_estimate([300]), 300)
        self.assertEqual(selector.speed_estimate([300, 100]), 200)
        self.assertEqual(selector.speed_estimate([320, 47, 300]), 300)
        self.assertEqual(selector.speed_estimate([320, 47, 300, 310]), 305)

    def test_rounds_pair_measurements_in_order_and_skip_failed_ones(self) -> None:
        mine = [(100, True), (0, False), (110, True)]
        its = [(200, True), (210, True), (0, False), (220, True)]
        self.assertEqual(selector.speed_pairs(mine, its), [(100, 200)])

    def test_two_wins_with_at_most_one_loss_and_a_won_last_round(self) -> None:
        won = lambda *rounds: selector.speed_won(self.cfg, [(100_000, its) for its in rounds])  # noqa: E731
        fast, slow = 200_000, 110_000
        self.assertFalse(won())
        self.assertFalse(won(fast))
        self.assertTrue(won(fast, fast))
        self.assertFalse(won(fast, slow))
        self.assertTrue(won(fast, slow, fast))
        self.assertTrue(won(slow, fast, fast))
        self.assertFalse(won(fast, fast, slow), "последний круг проигран")
        self.assertFalse(won(slow, slow, fast, fast), "два проигрыша")
        self.assertTrue(won(fast, slow, fast, fast))


if __name__ == "__main__":
    unittest.main()
