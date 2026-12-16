"""Самый быстрый путь: трафик несёт путь, который отвечает быстрее и без потерь.

Правило владельца: соединение не идёт через EXIT с задержками или признаками
деградации, а идёт через тот, который быстрее и стабильнее. Здесь проверяются:
признаки деградации (задержка выше обычной, потери, запасной транспорт), кандидат,
который открывается и измеряется рядом до того, как деградация станет отказом,
переход на заметно более быстрый путь без деградации, запас и сроки, которые
не дают трафику метаться, а также учение, команды и файлы для перезагрузки.

Проверки туннелей подменены: у каждого пути своя задержка подключения.
"""

from __future__ import annotations

import argparse
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from test_cold_standby import ColdMixin
from test_path_diagnosis import PORT, PRIMARY_ADDRESS, STANDBY_ADDRESS
from test_standby_exit import PRIMARY, STANDBY, SelectorCase, selector
from test_three_paths import THIRD, THIRD_ADDRESS, plain_document
from test_transport_selector import TransportCase, path_document

# Начало отсчёта: ровно начало часа, чтобы часы истории задержки были предсказуемы.
START = 3600 * 300


class LatencyProbes:
    """Подставная проверка пути: своя задержка подключения у каждого пути."""

    def install_latency(self) -> None:
        self.latency = {PRIMARY: 0.060, STANDBY: 0.070, THIRD: 0.080}
        for name in (PRIMARY, STANDBY, THIRD):
            self.reach.setdefault(name, 3)
            self.slow.setdefault(name, 0)

        def probe_path(_cfg, name: str) -> list[float | None]:
            reached = self.reach[name]
            slow = min(self.slow[name], reached)
            return [1.05] * slow + [self.latency[name]] * (reached - slow) + [None] * (3 - reached)

        patcher = mock.patch.object(selector, "probe_path", probe_path)
        patcher.start()
        self.addCleanup(patcher.stop)


class FastCase(LatencyProbes, SelectorCase):
    """Самый быстрый путь без холодного резерва: все туннели открыты."""

    NAMES: tuple[str, ...] = (PRIMARY, STANDBY, THIRD)

    def setUp(self) -> None:
        super().setUp()
        self.document = plain_document(self.dir, self.NAMES)
        self.document["fastest"] = True
        self.cfg = selector.Config(self.document)
        self.install_latency()
        self.now = START

    def step(self, seconds: int = 10) -> dict:
        self.now += seconds
        return selector.tick(self.cfg, self.now)

    def steps(self, count: int) -> dict:
        state: dict = {}
        for _ in range(count):
            state = self.step()
        return state

    def until(self, condition, limit: int = 720) -> int:
        """Шагать, пока условие не выполнится; вернуть прошедшие секунды."""
        started = self.now
        for _ in range(limit):
            if condition(self.step()):
                return self.now - started
        self.fail("условие не выполнилось за отведённое время")

    def state(self) -> dict:
        return selector.read_state(self.cfg)

    def status(self) -> str:
        state = self.state()
        return "\n".join(selector.status_lines(self.cfg, state, selector.read_mode(self.cfg), self.now))

    def command(self, handler, **arguments) -> tuple[int, str, str]:
        clock = iter(range(0, 100_000, 10))
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"), \
                redirect_stdout(output), redirect_stderr(errors):
            code = handler(self.cfg, argparse.Namespace(**arguments))
        return code, output.getvalue(), errors.getvalue()

    def baseline(self) -> None:
        """Десять минут обычной работы: у путей есть обычная задержка."""
        state = self.steps(60)
        self.assertEqual(state["active"], PRIMARY)
        self.assertIsNone(state["candidate"])


class LatencyHistoryTests(FastCase):
    def test_minutes_and_hours_are_counted(self) -> None:
        self.steps(30)
        entry = self.state()["paths"][PRIMARY]
        self.assertEqual(sum(item[1] for item in entry["latency"]), 30)
        self.assertEqual({item[2] // item[1] for item in entry["latency"]}, {60})
        self.assertEqual(entry["latency_hours"], [[START // 3600, 30, 1800]])
        self.assertEqual(selector.window_latency(entry, self.now, 5), 60)
        self.assertEqual(selector.usual_latency(entry, self.now), 60)

    def test_too_few_measurements_say_nothing(self) -> None:
        self.steps(5)
        entry = self.state()["paths"][PRIMARY]
        self.assertIsNone(selector.window_latency(entry, self.now, 5))
        self.assertIsNone(selector.usual_latency(entry, self.now))

    def test_slow_and_missing_answers_are_not_latency(self) -> None:
        # Подключение со второй попытки - потеря, а не задержка.
        self.slow[PRIMARY] = 1
        self.steps(30)
        entry = self.state()["paths"][PRIMARY]
        self.assertEqual(selector.window_latency(entry, self.now, 5), 60)
        self.reach[PRIMARY] = 1
        self.steps(3)
        entry = self.state()["paths"][PRIMARY]
        self.assertEqual(entry["sample"], [self.now, 0, -1, 3, 3])

    def test_usual_latency_is_the_best_hour_of_the_day(self) -> None:
        self.steps(30)
        self.latency[PRIMARY] = 0.110
        # Следующий час - медленнее; обычная задержка остаётся лучшей.
        self.now = START + 3600
        self.steps(40)
        entry = self.state()["paths"][PRIMARY]
        self.assertEqual(selector.usual_latency(entry, self.now), 60)
        self.assertEqual(selector.window_latency(entry, self.now, 5), 110)
        # Через сутки лучший час уходит из истории.
        self.now = START + 25 * 3600
        self.steps(40)
        entry = self.state()["paths"][PRIMARY]
        self.assertEqual(selector.usual_latency(entry, self.now), 110)

    def test_minutes_being_judged_do_not_raise_the_usual_latency(self) -> None:
        # Первый час после перезагрузки: лучший час - нынешний, и в нём же рост.
        self.steps(60)
        self.latency[PRIMARY] = 0.160
        self.steps(12)
        entry = self.state()["paths"][PRIMARY]
        self.assertGreater(selector.usual_latency(entry, self.now), 60)
        self.assertEqual(selector.usual_latency(entry, self.now, 5), 60)

    def test_history_is_shown_in_status(self) -> None:
        self.baseline()
        self.assertIn("  задержка за 5 мин: 60 мс в среднем, обычно 60 мс (лучший час за сутки)", self.status())

    def test_broken_history_is_ignored(self) -> None:
        self.steps(3)
        state = self.state()
        state["paths"][PRIMARY].update(latency="мусор", latency_hours=[[1, 2], ["x", 1, 2]])
        selector.write_state(self.cfg, state)
        self.steps(1)
        entry = self.state()["paths"][PRIMARY]
        self.assertEqual(len(entry["latency"]), 1)
        self.assertEqual(entry["latency_hours"], [[START // 3600, 1, 60]])


class DegradationTests(FastCase):
    def test_latency_rise_opens_a_candidate_and_moves_before_any_failure(self) -> None:
        self.baseline()
        self.latency[PRIMARY] = 0.150
        started = self.now
        opened = self.until(lambda state: state["candidate"] is not None)
        # Признаки - за минуту-полторы: средняя за 5 минут уже заметно выше обычной.
        self.assertLessEqual(opened, 120)
        candidate = self.state()["candidate"]
        self.assertEqual((candidate["name"], candidate["kind"]), (STANDBY, "degraded"))
        self.assertIn("основной путь: задержка за 5 мин", candidate["why"])
        self.assertIn("обычно 60 мс", candidate["why"])
        moved = self.until(lambda state: state["active"] != PRIMARY)
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        # Переход - после трёх минут измерения рядом, а не после окна потерь.
        self.assertGreaterEqual(moved, 180)
        self.assertLessEqual(self.now - started, 330)
        self.assertIn("резервный EXIT отвечает за 70 мс, основной EXIT - за 150 мс", state["reason"])
        self.assertEqual(state["paths"][PRIMARY]["fail"], 0, "основной путь ни разу не отказал")
        self.assertIn(f"Причина: {state['reason']}.", self.messages[-1])
        self.assertIsNone(state["candidate"])

    def test_fastest_candidate_is_measured_first(self) -> None:
        self.latency[THIRD] = 0.040
        self.baseline()
        self.latency[PRIMARY] = 0.150
        self.until(lambda state: state["candidate"] is not None)
        self.assertEqual(self.state()["candidate"]["name"], THIRD)
        self.until(lambda state: state["active"] != PRIMARY)
        self.assertEqual(self.state()["active"], THIRD)

    def test_slower_or_equal_candidate_does_not_get_the_traffic(self) -> None:
        self.baseline()
        # Вечер: медленнее все серверы, переходить некуда.
        for name in (PRIMARY, STANDBY, THIRD):
            self.latency[name] = 0.150
        self.steps(30)
        candidate = self.state()["candidate"]
        self.assertEqual(candidate["name"], STANDBY)
        # Резервный не лучше за десять минут: закрыт и пробуется не скоро, затем третий.
        self.until(lambda state: (state["candidate"] or {}).get("name") == THIRD, limit=80)
        state = self.state()
        self.assertEqual(state["candidate_retry"][STANDBY][1], 1)
        self.assertGreaterEqual(state["candidate_retry"][STANDBY][0] - self.now, 1700)
        self.until(lambda state: state["candidate"] is None, limit=80)
        state = self.steps(60)
        self.assertIsNone(state["candidate"], "оба не подошли: сравнивать пока не с кем")
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])

    def test_retry_delay_doubles(self) -> None:
        state = selector.read_state(self.cfg)
        state["candidate"] = selector.new_candidate(STANDBY, "degraded", self.now, "")
        selector.drop_candidate(self.cfg, state, self.now, True, "проверка")
        self.assertEqual(state["candidate_retry"][STANDBY], [self.now + 1800, 1])
        state["candidate"] = selector.new_candidate(STANDBY, "degraded", self.now, "")
        selector.drop_candidate(self.cfg, state, self.now, True, "проверка")
        self.assertEqual(state["candidate_retry"][STANDBY], [self.now + 3600, 2])

    def test_candidate_closes_when_the_signs_pass(self) -> None:
        self.baseline()
        self.latency[PRIMARY] = 0.300
        self.until(lambda state: state["candidate"] is not None)
        self.latency[PRIMARY] = 0.060
        self.until(lambda state: state["candidate"] is None)
        state = self.state()
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["candidate_retry"], {}, "кандидат не виноват: снова пробуется сразу")

    def test_loss_opens_a_candidate_and_moves_to_the_clean_path(self) -> None:
        self.baseline()
        # Каждая третья проверка основного пути - со второй попытки (11%).
        self.slow[PRIMARY] = 1
        moved = self.until(lambda state: state["active"] != PRIMARY)
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        self.assertIn("проверок прошли со второй попытки или без ответа", state["reason"])
        self.assertIn("резервный EXIT отвечает без потерь за 70 мс, а основной EXIT теряет", state["reason"])
        # Окно потерь - десять минут; переход - через три минуты измерения после него.
        self.assertLessEqual(moved, 600 + 240)

    def test_small_rise_on_a_fast_path_is_not_a_sign(self) -> None:
        self.latency[PRIMARY] = 0.030
        self.baseline()
        # На 40% выше обычной, но всего на 12 мс: не признак.
        self.latency[PRIMARY] = 0.042
        state = self.steps(60)
        self.assertIsNone(state["candidate"])
        # Эти десять минут вошли в обычную задержку часа (около 34 мс); рост до
        # 60 мс - признак и в процентах, и в миллисекундах.
        self.latency[PRIMARY] = 0.060
        self.until(lambda state: state["candidate"] is not None, limit=30)

    def test_rise_and_advantage_need_both_percent_and_milliseconds(self) -> None:
        # Рост: на 30% и на 20 мс.
        self.assertFalse(selector.latency_raised(self.cfg, 30, 42), "40%, но 12 мс")
        self.assertTrue(selector.latency_raised(self.cfg, 30, 52))
        self.assertFalse(selector.latency_raised(self.cfg, 100, 125), "25 мс, но 25%")
        self.assertTrue(selector.latency_raised(self.cfg, 100, 130))
        # Преимущество: на 20% и на 20 мс.
        self.assertFalse(selector.latency_better(self.cfg, 50, 35), "30%, но 15 мс")
        self.assertTrue(selector.latency_better(self.cfg, 50, 30))
        self.assertFalse(selector.latency_better(self.cfg, 200, 170), "30 мс, но 15%")
        self.assertTrue(selector.latency_better(self.cfg, 200, 160))

    def test_verdict_needs_an_answer_on_every_check(self) -> None:
        state = selector.read_state(self.cfg)
        candidate = selector.new_candidate(STANDBY, "degraded", self.now, "")
        # Совместных проверок 20; задержка кандидата намного меньше.
        candidate["samples"] = {PRIMARY: [20, 20, 20, 3000, 60, 0], STANDBY: [20, 20, 20, 800, 60, 0]}
        self.assertIn("резервный EXIT отвечает за 40 мс", selector.candidate_verdict(self.cfg, state, candidate, 6))
        candidate["samples"][STANDBY] = [20, 19, 19, 760, 60, 3]
        self.assertEqual(selector.candidate_verdict(self.cfg, state, candidate, 6), "")
        candidate["samples"][STANDBY] = [20, 19, 19, 760, 60, 0]
        self.assertEqual(selector.candidate_verdict(self.cfg, state, candidate, 6), "", "один пропущенный ответ")
        candidate["samples"][STANDBY] = [5, 5, 5, 200, 15, 0]
        self.assertEqual(selector.candidate_verdict(self.cfg, state, candidate, 6), "", "измерений мало")

    def test_unstable_candidate_is_dropped(self) -> None:
        self.baseline()
        self.latency[PRIMARY] = 0.150
        self.until(lambda state: state["candidate"] is not None)
        self.reach[STANDBY] = 1
        self.step()
        self.step()
        state = self.state()
        self.assertNotEqual((state["candidate"] or {}).get("name"), STANDBY)
        self.assertIn(STANDBY, state["candidate_retry"])
        self.reach[STANDBY] = 3
        self.until(lambda state: state["active"] != PRIMARY)
        self.assertEqual(self.state()["active"], THIRD)

    def test_candidate_with_a_lost_check_is_not_clean(self) -> None:
        self.baseline()
        self.latency[PRIMARY] = 0.150
        self.until(lambda state: state["candidate"] is not None)
        self.slow[STANDBY] = 1
        self.steps(25)
        self.assertEqual(self.state()["active"], PRIMARY, "кандидат теряет проверки: он не стабильнее")


class FailureTests(FastCase):
    def test_failure_moves_the_traffic_to_the_fastest_answering_path(self) -> None:
        self.latency[THIRD] = 0.040
        self.baseline()
        self.reach[PRIMARY] = 0
        state = self.steps(3)
        self.assertEqual((state["active"], state["reason"]), (THIRD, "основной путь не отвечает"))

    def test_no_return_to_a_usual_path(self) -> None:
        self.baseline()
        self.reach[PRIMARY] = 0
        self.assertEqual(self.steps(3)["active"], STANDBY)
        self.reach[PRIMARY] = 3
        # Основной снова отвечает, но не быстрее резервного: трафик остаётся.
        state = self.steps(200)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.routes, ["awg4"])


class FasterPathTests(FastCase):
    NAMES = (PRIMARY, STANDBY)

    def test_clearly_faster_path_takes_the_traffic_after_a_long_comparison(self) -> None:
        self.latency[PRIMARY] = 0.100
        self.latency[STANDBY] = 0.040
        started = self.now
        self.until(lambda state: (state["candidate"] or {}).get("kind") == "check", limit=300)
        compared = self.now - started
        # Без холодного резерва пути сравниваются раз в полчаса.
        self.assertGreaterEqual(compared, 1800)
        self.assertLessEqual(compared, 1830)
        check_started = self.now
        self.until(lambda state: (state["candidate"] or {}).get("kind") == "faster", limit=20)
        self.assertIn("Выбор пути: самый быстрый и устойчивый", self.status())
        self.assertIn("сравнение: резервный EXIT проверяется дольше", self.status())
        self.until(lambda state: state["active"] == STANDBY, limit=80)
        # Десять минут сравнения рядом, считая две минуты плановой проверки.
        self.assertGreaterEqual(self.now - check_started, 590)
        self.assertLessEqual(self.now - check_started, 620)
        state = self.state()
        self.assertEqual(
            state["reason"], "резервный EXIT отвечает за 40 мс, основной EXIT - за 100 мс (сравнение рядом 10 мин)"
        )

    def test_degradation_during_a_planned_comparison_uses_what_is_measured(self) -> None:
        self.latency[STANDBY] = 0.040
        self.latency[PRIMARY] = 0.060
        self.until(lambda state: (state["candidate"] or {}).get("kind") == "check", limit=300)
        started = self.now
        # Сравнение идёт, а основной путь начинает деградировать.
        self.latency[PRIMARY] = 0.200
        self.until(lambda state: state["active"] == STANDBY, limit=60)
        # Не ждать ни конца десяти минут, ни нового трёхминутного измерения.
        self.assertLessEqual(self.now - started, 240)
        self.assertIn("основной путь: задержка за 5 мин", self.state()["reason"])

    def test_small_advantage_is_not_worth_a_move(self) -> None:
        self.latency[PRIMARY] = 0.060
        self.latency[STANDBY] = 0.045
        state = self.steps(400)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])

    def test_path_left_for_degradation_waits_before_a_faster_move(self) -> None:
        self.baseline()
        self.latency[PRIMARY] = 0.150
        self.until(lambda state: state["active"] == STANDBY)
        left_at = self.now
        # Основной путь снова быстр - быстрее резервного.
        self.latency[PRIMARY] = 0.030
        moved = self.until(lambda state: state["active"] == PRIMARY, limit=720)
        self.assertGreaterEqual(self.now - left_at, 1800, "полчаса путь, с которого ушли, не выбирается ради скорости")
        self.assertIn("основной EXIT отвечает за 30 мс", self.state()["reason"])
        self.assertGreater(moved, 0)

    def test_faster_move_waits_after_a_recent_switch(self) -> None:
        cfg = self.cfg
        state = selector.read_state(cfg)
        state["since"] = self.now - 300
        self.assertFalse(selector.faster_allowed(cfg, state, STANDBY, self.now))
        state["since"] = self.now - 600
        self.assertTrue(selector.faster_allowed(cfg, state, STANDBY, self.now))
        state["left"] = {STANDBY: self.now - 100}
        self.assertFalse(selector.faster_allowed(cfg, state, STANDBY, self.now))


class ModeTests(FastCase):
    def test_pinned_path_is_not_compared(self) -> None:
        self.baseline()
        selector.write_mode(self.cfg, PRIMARY)
        self.latency[PRIMARY] = 0.300
        state = self.steps(60)
        self.assertEqual(state["active"], PRIMARY)
        self.assertIsNone(state["candidate"])

    def test_works_stop_the_comparison(self) -> None:
        self.baseline()
        self.latency[PRIMARY] = 0.300
        self.until(lambda state: state["candidate"] is not None)
        selector.write_works(self.cfg, THIRD, self.now + 3600)
        state = self.step()
        self.assertIsNone(state["candidate"])

    def test_deploy_holds_the_path(self) -> None:
        self.baseline()
        (self.dir / "deploy.active").touch()
        self.latency[PRIMARY] = 0.300
        with mock.patch.object(selector.time, "time", return_value=self.now):
            state = self.steps(60)
        self.assertEqual(state["active"], PRIMARY)
        self.assertIsNone(state["candidate"])

    def test_drill_returns_to_the_path_that_carried_the_traffic(self) -> None:
        self.baseline()
        self.reach[PRIMARY] = 0
        self.steps(3)
        self.reach[PRIMARY] = 3
        self.steps(100)
        self.assertEqual(self.state()["active"], STANDBY)
        code, _output, _errors = self.command(selector.command_drill, minutes=0, path=THIRD)
        self.assertEqual(code, 0)
        state = self.state()
        self.assertEqual((state["active"], state["drill_from"]), (THIRD, STANDBY))
        self.assertEqual(self.cfg.preferred, STANDBY)
        moved = self.until(lambda state: state["active"] != THIRD, limit=40)
        state = self.state()
        self.assertEqual((state["active"], state["reason"]), (STANDBY, selector.REASON_DRILL_END))
        self.assertGreaterEqual(moved, 290)
        self.assertEqual(state["drill_from"], "")

    def test_drill_without_a_name_goes_to_the_fastest_other_path_by_order(self) -> None:
        self.baseline()
        code, output, _errors = self.command(selector.command_drill, minutes=0)
        self.assertEqual(code, 0)
        self.assertIn("резервный EXIT", output)

    def test_preferred_cascades_do_not_compare_paths(self) -> None:
        del self.document["fastest"]
        self.cfg = selector.Config(self.document)
        self.baseline()
        self.latency[PRIMARY] = 0.300
        state = self.steps(120)
        self.assertEqual(state["active"], PRIMARY)
        self.assertIsNone(state["candidate"])
        self.assertNotIn("Выбор пути", self.status())
        self.assertEqual(self.routes, [])


class SelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def config(self, fastest: bool, names=(PRIMARY, STANDBY)) -> selector.Config:
        document = plain_document(self.dir, names)
        if fastest:
            document["fastest"] = True
        return selector.Config(document)

    def test_default_selection_follows_the_settings(self) -> None:
        self.assertEqual(selector.read_selection(self.config(False)), (False, ""))
        self.assertEqual(selector.read_selection(self.config(True)), (True, ""))

    def test_prefer_file_overrides_the_default(self) -> None:
        cfg = self.config(False)
        selector.write_prefer(cfg, "auto")
        self.assertEqual(cfg.prefer_file.read_text(encoding="utf-8"), "auto\n")
        self.assertEqual(selector.read_selection(cfg), (True, ""))
        self.assertEqual(selector.read_prefer(cfg), PRIMARY)
        selector.write_prefer(cfg, PRIMARY)
        self.assertFalse(cfg.prefer_file.exists())
        fast = self.config(True)
        selector.write_prefer(fast, PRIMARY)
        self.assertEqual(fast.prefer_file.read_text(encoding="utf-8"), "primary\n")
        self.assertEqual(selector.read_selection(fast), (False, PRIMARY))
        selector.write_prefer(fast, "auto")
        self.assertFalse(fast.prefer_file.exists())

    def test_fastest_mode_starts_from_the_last_path(self) -> None:
        cfg = self.config(True)
        selector.write_last(cfg, STANDBY)
        selector.apply_selection(cfg)
        self.assertEqual(cfg.preferred, STANDBY)
        self.assertEqual(selector.read_state(cfg)["active"], STANDBY)
        plain = self.config(False)
        selector.apply_selection(plain)
        self.assertEqual(plain.preferred, PRIMARY, "без режима последний путь не важен")

    def test_last_path_outside_the_cascade_is_ignored(self) -> None:
        cfg = self.config(True)
        selector.write_last(cfg, THIRD)
        self.assertEqual(selector.read_last(cfg), "")

    def test_wrong_thresholds_fall_back_to_defaults(self) -> None:
        document = plain_document(self.dir)
        document.update(fastest=True, fastest_confirm_seconds=900, fastest_measure_seconds=600)
        cfg = selector.Config(document)
        self.assertEqual(cfg.fast, selector.FASTEST_DEFAULTS)
        self.assertIn("пороги выбора самого быстрого пути заданы неверно", " ".join(cfg.problems))
        document.update(fastest_confirm_seconds=120, fastest_better_ms=30, fastest_early_loss_percent="3")
        cfg = selector.Config(document)
        self.assertEqual((cfg.fast["confirm_seconds"], cfg.fast["better_ms"]), (120, 30))
        self.assertEqual(cfg.fast["early_loss_percent"], 3.0)
        self.assertEqual(cfg.problems, [])
        document["fastest_better_ms"] = True
        self.assertIn("заданы неверно", " ".join(selector.Config(document).problems))


class FilesTests(FastCase):
    NAMES = (PRIMARY, STANDBY)

    def test_boot_file_names_the_tunnel_for_the_next_boot(self) -> None:
        self.baseline()
        self.assertEqual(self.cfg.boot_file.read_text(encoding="utf-8"), "awg3\n")
        self.reach[PRIMARY] = 0
        self.steps(3)
        self.assertEqual(self.cfg.boot_file.read_text(encoding="utf-8"), "awg4\n")
        self.assertEqual(self.cfg.last_file.read_text(encoding="utf-8"), "standby\n")

    def test_boot_file_of_a_preferred_cascade_names_the_preferred_path(self) -> None:
        del self.document["fastest"]
        self.cfg = selector.Config(self.document)
        self.steps(3)
        self.assertEqual(self.cfg.boot_file.read_text(encoding="utf-8"), "awg3\n")
        self.reach[PRIMARY] = 0
        self.steps(3)
        self.assertEqual(self.state()["active"], STANDBY)
        self.assertEqual(self.cfg.boot_file.read_text(encoding="utf-8"), "awg3\n", "после перезагрузки - обычный путь")
        selector.write_prefer(self.cfg, STANDBY)
        self.steps(1)
        self.assertEqual(self.cfg.boot_file.read_text(encoding="utf-8"), "awg4\n")

    def test_state_lost_on_reboot_starts_on_the_last_path(self) -> None:
        self.baseline()
        self.reach[PRIMARY] = 0
        self.steps(3)
        (self.dir / "run" / "state.json").unlink()
        self.reach[PRIMARY] = 3
        state = self.step()
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.routes, ["awg4"])


class PreferAutoTests(FastCase):
    NAMES = (PRIMARY, STANDBY)

    def setUp(self) -> None:
        super().setUp()
        del self.document["fastest"]
        self.cfg = selector.Config(self.document)

    def test_command_turns_the_mode_on_and_off(self) -> None:
        self.baseline()
        code, output, _errors = self.command(selector.command_prefer, path="auto")
        self.assertEqual(code, 0)
        self.assertIn("Выбор пути: самый быстрый и устойчивый", output)
        self.assertIn("трафик остаётся на основной EXIT", output)
        self.assertIn("Вернуть постоянный путь: exit-path prefer primary", output)
        self.assertEqual(self.cfg.prefer_file.read_text(encoding="utf-8"), "auto\n")
        self.assertIn("Выбор пути: самый быстрый и устойчивый (exit-path prefer auto)", self.status())
        self.assertEqual(self.routes, [], "команда сама трафик не переводит")
        code, output, _errors = self.command(selector.command_prefer, path="auto")
        self.assertIn("уже выбирается как самый быстрый", output)
        code, output, _errors = self.command(selector.command_prefer, path=STANDBY)
        self.assertEqual(code, 0)
        self.assertIn("Вернуть: exit-path prefer auto", output)
        self.assertEqual(self.cfg.prefer_file.read_text(encoding="utf-8"), "standby\n")
        self.assertEqual(self.state()["active"], STANDBY)

    def test_report_names_the_mode(self) -> None:
        self.baseline()
        self.command(selector.command_prefer, path="auto")
        rows = selector.report_rows(self.cfg, self.state(), "auto", self.now)
        self.assertIn(("INFO", "выбор пути: самый быстрый и устойчивый (exit-path prefer auto)"), rows)
        self.assertNotIn("предпочитаемый путь", " ".join(text for _level, text in rows))
        self.assertEqual(rows[-1], ("OK", "зарубежный трафик идёт через основной EXIT"))

    def test_command_line_accepts_auto(self) -> None:
        config = self.dir / "config.json"
        config.write_text(json.dumps(self.document), encoding="utf-8")
        output = io.StringIO()
        with mock.patch.object(selector.os, "geteuid", return_value=0), redirect_stdout(output):
            self.assertEqual(selector.main(["prefer", "auto"], config_path=config), 0)
        self.assertEqual(self.cfg.prefer_file.read_text(encoding="utf-8"), "auto\n")


class FastColdCase(ColdMixin, LatencyProbes, TransportCase):
    """Самый быстрый путь с холодным резервом и тремя путями."""

    def setUp(self) -> None:
        super().setUp()
        self.document["paths"].append(path_document("third", "третий EXIT", "awg5", 79, THIRD_ADDRESS))
        for item, address in zip(self.document["paths"], (PRIMARY_ADDRESS, STANDBY_ADDRESS, THIRD_ADDRESS)):
            item.update(server_address=address, keepalive=25)
        self.document.update(
            liveness_port=PORT,
            episodes_file=str(self.dir / "lib" / "episodes.json"),
            cold_standby=True,
            cold_heartbeat_seconds=[180, 540],
            cold_check_seconds=[7200, 21600],
            fastest=True,
        )
        self.cfg = selector.Config(self.document)
        self.passes[(THIRD, "awg")] = True
        self.passes[(THIRD, "tls")] = True
        self.install_latency()
        self.install_cold()
        self.handshake[THIRD] = None
        self.now = START

    def step(self, seconds: int = 10) -> dict:
        self.now += seconds
        for name in self.cfg.names:
            self.reach[name] = 3 if self.passes[(name, self.transport(name))] else 0
        return selector.tick(self.cfg, self.now)

    def entry(self, name: str) -> dict:
        return selector.read_state(self.cfg)["paths"][name]

    def settle(self) -> None:
        """Первые проверки: оба резерва проверены, сравнение закончено, туннели закрыты."""
        self.steps(60)
        self.assertTrue(self.entry(STANDBY)["cold"])
        self.assertTrue(self.entry(THIRD)["cold"])
        self.assertIsNone(selector.read_state(self.cfg)["candidate"])
        self.probed.clear()


class ColdComparisonTests(FastColdCase):
    def test_first_checks_compare_but_only_one_path_at_a_time(self) -> None:
        self.steps(3)
        state = selector.read_state(self.cfg)
        self.assertEqual((state["candidate"]["name"], state["candidate"]["kind"]), (STANDBY, "check"))
        self.assertTrue(self.entry(THIRD)["cold"], "третий проверен и закрыт сразу")
        self.assertEqual(self.entry(STANDBY)["warm_reason"], "плановое сравнение с действующим путём")

    def test_planned_check_lasts_two_minutes_and_closes(self) -> None:
        self.settle()
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY]["check_due"] = self.now
        selector.write_state(self.cfg, state)
        self.steps(20)
        # Плановая проверка в этом режиме - две минуты рядом с действующим путём.
        self.assertGreaterEqual(self.probed.count(STANDBY), 12)
        self.assertLessEqual(self.probed.count(STANDBY), 14)
        self.assertNotIn(THIRD, self.probed)
        self.assertTrue(self.entry(STANDBY)["cold"])
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_planned_check_finds_a_faster_path(self) -> None:
        self.settle()
        self.latency[STANDBY] = 0.030
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY]["check_due"] = self.now
        selector.write_state(self.cfg, state)
        moved = self.until(lambda state: state["active"] == STANDBY, limit=120)
        # Десять минут сравнения рядом, считая две минуты плановой проверки.
        self.assertGreaterEqual(moved, 600)
        self.assertLessEqual(moved, 600 + 40)
        self.assertNotIn(THIRD, self.probed, "третий всё это время отдыхал")
        self.assertIn("резервный EXIT отвечает за 30 мс, основной EXIT - за 60 мс", selector.read_state(self.cfg)["reason"])
        # Теперь отдыхает основной.
        self.steps(2)
        self.assertTrue(self.entry(PRIMARY)["cold"])

    def test_degradation_opens_only_the_candidate(self) -> None:
        self.latency[THIRD] = 0.050
        self.settle()
        self.latency[PRIMARY] = 0.150
        opened = self.until(lambda state: state["candidate"] is not None)
        self.assertLessEqual(opened, 120)
        self.probed.clear()
        self.step()
        self.assertEqual(self.entry(THIRD)["warm_reason"], "измеряется рядом: у действующего пути признаки деградации")
        self.assertNotIn(STANDBY, self.probed)
        self.until(lambda state: state["active"] != PRIMARY)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["active"], THIRD)
        self.assertNotIn(STANDBY, self.probed, "резервный в сравнении не участвовал")
        text = "\n".join(selector.status_lines(self.cfg, state, "auto", self.now))
        self.assertIn("Последнее переключение", text)

    def test_status_shows_the_comparison(self) -> None:
        self.settle()
        self.latency[PRIMARY] = 0.150
        self.until(lambda state: state["candidate"] is not None)
        self.steps(5)
        state = selector.read_state(self.cfg)
        text = "\n".join(selector.status_lines(self.cfg, state, "auto", self.now))
        self.assertIn("  сравнение: резервный EXIT измеряется рядом", text)
        self.assertIn("задержка 70 мс против 150 мс", text)
        self.assertIn("резервный EXIT (awg4): отвечает", text)
        self.assertIn("  туннель открыт: измеряется рядом: у действующего пути признаки деградации", text)
        rows = selector.report_rows(self.cfg, state, "auto", self.now)
        self.assertTrue(any(level == "INFO" and text.startswith("сравнение: резервный EXIT") for level, text in rows))
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=120)
        screen = "\n".join(selector.status_screen(self.cfg, state, "auto", self.now, ui))
        self.assertIn("Выбор пути", screen)
        self.assertIn("Сравнение", screen)

    def test_failure_opens_every_reserve_and_picks_the_fastest(self) -> None:
        self.latency[THIRD] = 0.040
        self.settle()
        self.break_path(PRIMARY)
        self.step()
        self.assertCountEqual(self.probed, [PRIMARY, STANDBY, THIRD])
        state = self.steps(2)
        self.assertEqual(state["active"], THIRD)

    def test_path_on_the_fallback_transport_gives_way_to_a_direct_one(self) -> None:
        self.settle()
        # У резервного закрыт прямой транспорт; трафик закреплён на нём, и он
        # уходит внутрь TLS.
        self.passes[(STANDBY, "awg")] = False
        selector.write_mode(self.cfg, STANDBY)
        self.until(
            lambda state: state["active"] == STANDBY and state["paths"][STANDBY]["transport"] == "tls"
            and state["paths"][STANDBY]["fail"] == 0,
            limit=40,
        )
        self.assertEqual(self.entry(PRIMARY)["transport"], "awg")
        # Автоматика снова выбирает: резервный на запасном транспорте уступает
        # основному, который отвечает напрямую.
        selector.write_mode(self.cfg, "auto")
        self.until(lambda state: state["active"] == PRIMARY, limit=60)
        reason = selector.read_state(self.cfg)["reason"]
        self.assertIn("резервный путь идёт запасным транспортом", reason)
        self.assertIn("основной EXIT отвечает напрямую", reason)

    def break_path(self, name: str) -> None:
        self.passes[(name, "awg")] = False
        self.passes[(name, "tls")] = False


if __name__ == "__main__":
    unittest.main()
