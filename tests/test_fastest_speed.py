"""Скорость загрузки в выборе самого быстрого пути и начальный выбор.

Правило владельца: устойчивость важнее скорости. Путь с потерями, признаками
деградации или не прошедшей загрузкой трафик не получает; среди устойчивых путей
трафик идёт по самому быстрому. При включении режима и после перезагрузки ENTRY
все пути сразу измеряются, и трафик идёт по самому быстрому из устойчивых.

Замеры подменены: служба замера выполняется сразу, у каждого пути своя скорость.
"""

from __future__ import annotations

import io
import json
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import yaml

from test_cold_standby import RoleTests
from test_fastest_path import FastCase, FastColdCase
from test_standby_exit import PRIMARY, STANDBY, selector
from test_three_paths import THIRD

ROOT = Path(__file__).parents[1]
SELECTOR_ROLE = ROOT / "roles" / "entry_exit_path"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
# Настоящий запуск службы замера: в SpeedCase он подменён.
REAL_LAUNCH = selector.launch_speed_run


class SpeedMocks:
    """Подставная служба замера: выполняется сразу, у каждого пути своя скорость."""

    def install_speed(self) -> None:
        self.document["fastest_speed"] = True
        self.cfg = selector.Config(self.document)
        self.mbit = {PRIMARY: 70.0, STANDBY: 60.0, THIRD: 75.0}
        self.passed = {PRIMARY: True, STANDBY: True, THIRD: True}
        self.measured: list[str] = []
        self.launches = 0

        def measure(_cfg, name: str, megabytes: int, _warmup: int) -> dict:
            self.measured.append(name)
            ok = self.passed[name]
            return {
                "bytes": megabytes * 1_000_000 if ok else 18_000,
                "seconds": 1.0,
                "code": "200",
                "extra": 0,
                "kbit": int(self.mbit[name] * 1000) if ok else 0,
                "ok": ok,
            }

        def launch(cfg, _seconds: int) -> bool:
            self.launches += 1
            return selector.run_speed_request(cfg, clock=lambda: self.now) == 0

        for name, replacement in {"measure_transfer": measure, "launch_speed_run": launch}.items():
            patcher = mock.patch.object(selector, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)


class SpeedCase(SpeedMocks, FastCase):
    """Самый быстрый путь со скоростью: три пути, все туннели открыты."""

    def setUp(self) -> None:
        super().setUp()
        self.install_speed()

    def settle_initial(self) -> dict:
        """Начальный выбор: минута ответов, замеры, решение."""
        elapsed = self.until(lambda state: state["initial"] is None, limit=30)
        self.assertLessEqual(elapsed, 120)
        return self.state()


class InitialChoiceTests(SpeedCase):
    def test_traffic_goes_to_the_fastest_path_at_once(self) -> None:
        self.mbit[THIRD] = 140.0
        state = self.settle_initial()
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(
            state["reason"], "начальный выбор пути: третий EXIT загружает 140,0 Мбит/с, основной EXIT - 70,0 Мбит/с"
        )
        # Все пути - по два раза, по очереди, начиная с того, что несёт трафик.
        self.assertEqual(self.measured, [PRIMARY, STANDBY, THIRD] * 2)
        self.assertIn("Причина: начальный выбор пути", self.messages[-1])
        # Новый путь только что измерен: следующий замер - через полчаса.
        self.assertGreaterEqual(state["speed_due"] - self.now, 1790)

    def test_all_paths_are_open_during_the_choice(self) -> None:
        state = self.step()
        self.assertIsNotNone(state["initial"])
        self.assertIn("начальный выбор пути: идёт", self.status())
        self.assertIsNone(state["candidate"], "пока идёт начальный выбор, сравнений нет")

    def test_small_difference_keeps_the_path(self) -> None:
        self.mbit[THIRD] = 80.0
        state = self.settle_initial()
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])
        self.assertIn("начальный выбор пути: трафик остаётся на основной EXIT", self.messages)

    def test_failed_transfer_rules_a_path_out(self) -> None:
        self.mbit.update({THIRD: 200.0, STANDBY: 100.0})
        self.passed[THIRD] = False
        state = self.settle_initial()
        self.assertEqual(state["active"], STANDBY)
        self.assertIn("резервный EXIT загружает 100,0 Мбит/с", state["reason"])

    def test_lossy_path_is_not_chosen_however_fast(self) -> None:
        self.mbit[THIRD] = 200.0
        # Каждая проверка третьего пути проходит со второй попытки на одном адресе.
        self.slow[THIRD] = 1
        state = self.settle_initial()
        self.assertEqual(state["active"], PRIMARY)

    def test_unstable_active_path_gives_way_to_the_fastest_stable(self) -> None:
        self.passed[PRIMARY] = False
        self.mbit[THIRD] = 90.0
        state = self.settle_initial()
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(state["reason"], "начальный выбор пути: третий EXIT загружает 90,0 Мбит/с, основной EXIT неустойчив")

    def test_pinned_path_cancels_the_choice(self) -> None:
        selector.write_mode(self.cfg, PRIMARY)
        state = self.steps(20)
        self.assertIsNone(state["initial"])
        self.assertEqual(self.launches, 0)
        self.assertEqual(state["active"], PRIMARY)

    def test_lost_state_after_a_reboot_starts_a_new_choice(self) -> None:
        self.settle_initial()
        (self.dir / "run" / "state.json").unlink()
        state = self.step()
        self.assertIsNotNone(state["initial"])


class SpeedComparisonTests(SpeedCase):
    def test_clearly_faster_path_takes_the_traffic(self) -> None:
        self.settle_initial()
        self.mbit[THIRD] = 140.0
        # Без холодного резерва пути сравниваются по очереди раз в полчаса; первым
        # - путь с наибольшей последней скоростью.
        self.until(lambda state: (state["candidate"] or {}).get("kind") == "faster", limit=400)
        self.assertEqual(self.state()["candidate"]["name"], THIRD)
        self.assertIn("скорость 140,0 и 140,0 Мбит/с против 70,0 и 70,0 Мбит/с", self.status())
        self.until(lambda state: state["active"] == THIRD, limit=80)
        self.assertEqual(
            self.state()["reason"],
            "третий EXIT загружает 140,0 Мбит/с, основной EXIT - 70,0 Мбит/с (сравнение рядом 10 мин)",
        )
        # Перед переходом - ещё одна пара замеров в конце сравнения.
        self.assertEqual(self.measured[-6:], [PRIMARY, THIRD, PRIMARY, THIRD, PRIMARY, THIRD])

    def test_faster_path_wins_at_any_speed(self) -> None:
        # Владелец: трафик идёт по самому быстрому, хоть 200, хоть 300 Мбит/с.
        self.mbit.update({PRIMARY: 120.0, THIRD: 125.0})
        self.settle_initial()
        self.assertEqual(self.state()["active"], PRIMARY)
        self.mbit[THIRD] = 250.0
        self.until(lambda state: state["active"] == THIRD, limit=400)
        self.assertIn("третий EXIT загружает 250,0 Мбит/с, основной EXIT - 120,0 Мбит/с", self.state()["reason"])

    def test_ceiling_setting_keeps_a_fast_enough_path(self) -> None:
        self.cfg.speed["enough_mbit"] = 100.0
        self.mbit.update({PRIMARY: 120.0, THIRD: 125.0})
        self.settle_initial()
        self.mbit[THIRD] = 250.0
        state = self.steps(300)
        self.assertEqual(state["active"], PRIMARY, "быстрее потолка путь ради скорости не меняется")
        self.assertEqual(self.routes, [])
        self.assertIn("пока действующий медленнее 100 Мбит/с", self.status())

    def test_quicker_answer_with_a_slow_download_does_not_win(self) -> None:
        self.settle_initial()
        # Без паузы после прошлого перехода: решает само правило скорости.
        self.cfg.fast["calm_seconds"] = 0
        self.latency[THIRD] = 0.030
        self.mbit[THIRD] = 20.0
        state = self.steps(300)
        self.assertEqual(state["active"], PRIMARY)

    def test_candidate_whose_download_fails_is_dropped(self) -> None:
        self.settle_initial()
        self.passed[THIRD] = False
        self.until(lambda state: THIRD in (state.get("candidate_retry") or {}), limit=300)
        self.assertEqual(self.state()["active"], PRIMARY)
        self.assertTrue(any("загрузка через путь не прошла" in line for line in self.messages))

    def test_speed_drop_is_a_sign_of_degradation(self) -> None:
        self.settle_initial()
        # Плановых сравнений больше нет: сравнение начинает только признак.
        self.cfg.fast["review_seconds"] = 10**6
        # Через час с лишним у основного пути есть обычная скорость.
        self.steps(400)
        self.assertEqual(selector.usual_speed(self.state()["paths"][PRIMARY], self.now), 70000)
        self.mbit[PRIMARY] = 20.0
        self.until(lambda state: state["active"] != PRIMARY, limit=300)
        state = self.state()
        self.assertEqual(state["active"], THIRD)
        self.assertIn("основной путь: скорость 20,0 Мбит/с, обычно 70,0 Мбит/с", state["reason"])
        self.assertIn("третий EXIT загружает 75,0 Мбит/с, основной EXIT - 20,0 Мбит/с", state["reason"])

    def test_one_low_measurement_is_repeated_before_acting(self) -> None:
        self.settle_initial()
        self.cfg.fast["review_seconds"] = 10**6
        self.steps(400)
        self.mbit[PRIMARY] = 20.0
        self.until(lambda state: int(state["speed_low"]) == 1, limit=200)
        state = self.state()
        self.assertLessEqual(state["speed_due"] - self.now, selector.SPEED_RECHECK_SECONDS)
        self.assertIsNone(state["candidate"])
        self.mbit[PRIMARY] = 70.0
        self.until(lambda state: int(state["speed_low"]) == 0, limit=30)
        self.assertEqual(self.state()["active"], PRIMARY)


class ColdSpeedTests(SpeedMocks, FastColdCase):
    """Холодный резерв: начальный выбор открывает отдыхающие пути и закрывает их после."""

    def setUp(self) -> None:
        super().setUp()
        self.install_speed()

    def test_initial_choice_opens_every_path_then_lets_them_rest(self) -> None:
        self.mbit[THIRD] = 140.0
        self.step()
        self.assertEqual(self.entry(STANDBY)["warm_reason"], "начальный выбор пути")
        self.assertEqual(self.entry(THIRD)["warm_reason"], "начальный выбор пути")
        self.until(lambda state: state["initial"] is None, limit=40)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(self.measured, [PRIMARY, STANDBY, THIRD] * 2)
        self.steps(3)
        self.assertTrue(self.entry(PRIMARY)["cold"])
        self.assertTrue(self.entry(STANDBY)["cold"])
        self.assertFalse(self.entry(THIRD)["cold"])

    def test_planned_check_compares_speed_too(self) -> None:
        self.until(lambda state: state["initial"] is None, limit=40)
        self.steps(60)
        self.mbit[STANDBY] = 150.0
        self.measured.clear()
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY]["check_due"] = self.now
        selector.write_state(self.cfg, state)
        moved = self.until(lambda state: state["active"] == STANDBY, limit=120)
        self.assertLessEqual(moved, 600 + 60)
        self.assertIn("резервный EXIT загружает 150,0 Мбит/с, основной EXIT - 70,0 Мбит/с", selector.read_state(self.cfg)["reason"])
        self.assertNotIn(THIRD, self.measured, "третий всё это время отдыхал")


class SpeedOffTests(FastCase):
    def test_without_the_setting_nothing_is_measured(self) -> None:
        with mock.patch.object(selector, "launch_speed_run") as launch:
            state = self.steps(200)
        launch.assert_not_called()
        self.assertIsNone(state["initial"])
        self.assertNotIn("по скорости", self.status())

    def test_setting_without_the_mode_measures_nothing(self) -> None:
        del self.document["fastest"]
        self.document["fastest_speed"] = True
        self.cfg = selector.Config(self.document)
        with mock.patch.object(selector, "launch_speed_run") as launch:
            state = self.steps(200)
        launch.assert_not_called()
        self.assertIsNone(state["initial"])


class StatusTests(SpeedCase):
    def test_status_report_and_screen_show_the_speed(self) -> None:
        self.mbit[THIRD] = 140.0
        state = self.settle_initial()
        text = self.status()
        self.assertIn(
            "  по скорости: переход, если другой путь на каждом замере загружал в 1,25 раза больше и на "
            "15 Мбит/с больше; действующий путь мерится раз в 30 мин, замер 2+10 МБ; все пути мерятся "
            "заново раз в 60 мин",
            text,
        )
        self.assertIn("  скорость: 140,0 Мбит/с, ", text)
        rows = selector.report_rows(self.cfg, state, "auto", self.now)
        self.assertTrue(any(level == "INFO" and line.startswith("третий EXIT: скорость: 140,0 Мбит/с") for level, line in rows))
        self.assertEqual(rows[-1][1], "зарубежный трафик идёт через третий EXIT")
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=160)
        screen = "\n".join(selector.status_screen(self.cfg, state, "auto", self.now, ui))
        self.assertIn("По скорости", screen)
        self.assertIn("Скорость", screen)


class MeasureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = selector.Config(
            {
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
                "state_dir": "/nonexistent/run",
                "mode_file": "/nonexistent/lib/mode",
            }
        )

    def measure(self, output: str, counters: list[int | None], times: list[float]) -> tuple[dict, list[str]]:
        calls: list[list[str]] = []

        def run(argv, **_kwargs):
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, output, "")

        with mock.patch.object(selector.subprocess, "run", side_effect=run), \
                mock.patch.object(selector, "interface_rx_bytes", side_effect=counters), \
                mock.patch.object(selector.time, "monotonic", side_effect=times):
            result = selector.measure_transfer(self.cfg, PRIMARY, 10, 2)
        return result, calls[0]

    def test_second_part_is_measured_and_client_traffic_is_added(self) -> None:
        downloaded = 12_000_000
        clients = 4_000_000
        result, argv = self.measure(
            "2000000 0.400 200\n10000000 0.800 200\n",
            [1000, 1000 + int(downloaded * selector.SPEED_HEADER_FACTOR) + clients],
            [0.0, 1.6],
        )
        self.assertTrue(result["ok"])
        # Трафик клиентов - за время второй части: половина от всего.
        self.assertEqual(result["extra"], clients // 2)
        self.assertEqual(result["kbit"], int((10_000_000 + clients // 2) * 8 / 0.8 / 1000))
        self.assertEqual(argv[argv.index("--interface") + 1], "awg3")
        self.assertEqual(argv[argv.index("--max-time") + 1], "66")
        self.assertEqual(argv.count("-o"), 2)
        self.assertEqual(argv[-4], "https://speed.cloudflare.com/__down?bytes=2000000")
        self.assertEqual(argv[-1], "https://speed.cloudflare.com/__down?bytes=10000000")

    def test_stopped_or_broken_download_is_not_a_measurement(self) -> None:
        for output in ("2000000 0.400 200\n18000 60.000 200\n", "2000000 0.400 200\n", "мусор", "",
                       "2000000 0.400 200\n10000000 0.800 403\n"):
            with self.subTest(output=output):
                result, _argv = self.measure(output, [0, 0], [0.0, 1.0])
                self.assertFalse(result["ok"])
                self.assertEqual(result["kbit"], 0)

    def test_missing_counters_measure_the_download_alone(self) -> None:
        result, _argv = self.measure("2000000 0.400 200\n10000000 1.000 200\n", [None, None], [0.0, 1.4])
        self.assertEqual((result["extra"], result["kbit"]), (0, 80000))


class RequestTests(SpeedCase):
    def test_runner_writes_results_that_the_next_check_takes(self) -> None:
        state = self.state()
        with mock.patch.object(selector, "launch_speed_run", return_value=True):
            selector.start_speed(self.cfg, state, [PRIMARY, THIRD], self.now, "проверка")
        request = json.loads((self.dir / "run" / "speed-request.json").read_text(encoding="utf-8"))
        self.assertEqual((request["names"], request["megabytes"], request["warmup"]), ([PRIMARY, THIRD], 10, 2))
        self.assertEqual(selector.run_speed_request(self.cfg, clock=lambda: self.now), 0)
        selector.merge_speed(self.cfg, state, self.now + 10)
        self.assertIsNone(state["speed_request"])
        self.assertEqual(state["paths"][THIRD]["speed"], [[self.now, 75000, 1]])
        self.assertEqual(state["paths"][PRIMARY]["speed_hours"], [[self.now // 3600, 1, 70000]])

    def test_runner_that_never_answers_is_forgotten(self) -> None:
        state = self.state()
        with mock.patch.object(selector, "launch_speed_run", return_value=True):
            selector.start_speed(self.cfg, state, [PRIMARY], self.now, "проверка")
        limit = int(state["speed_request"]["limit"])
        selector.merge_speed(self.cfg, state, self.now + limit)
        self.assertIsNotNone(state["speed_request"])
        selector.merge_speed(self.cfg, state, self.now + limit + 1)
        self.assertIsNone(state["speed_request"])
        self.assertIn("замер скорости не закончился в срок", self.messages)

    def test_service_that_did_not_start_leaves_no_request(self) -> None:
        state = self.state()
        with mock.patch.object(selector, "launch_speed_run", return_value=False):
            selector.start_speed(self.cfg, state, [PRIMARY], self.now, "проверка")
        self.assertIsNone(state["speed_request"])
        self.assertIn("служба замера скорости не запустилась", self.messages)

    def test_launch_runs_a_separate_unit_without_the_selector_lock(self) -> None:
        calls: list[list[str]] = []
        with mock.patch.object(selector, "run_quiet", side_effect=lambda argv, **_: calls.append(argv) or 0):
            self.assertTrue(REAL_LAUNCH(self.cfg, 300))
        argv = calls[0]
        self.assertEqual(argv[:3], ["systemd-run", "--unit", selector.SPEED_UNIT])
        self.assertIn("RuntimeMaxSec=300", argv)
        self.assertEqual(argv[-1], "speed-run")


class SettingsTests(RoleTests):
    def test_speed_keys_are_always_passed_and_match_the_program(self) -> None:
        document = self.render()
        self.assertIs(document["fastest_speed"], True)
        cfg = selector.Config(document)
        self.assertEqual(cfg.speed, selector.SPEED_DEFAULTS)
        self.assertFalse(selector.speed_enabled(cfg), "без режима скорость не мерится")
        cfg.fastest = True
        self.assertTrue(selector.speed_enabled(cfg))
        self.assertIs(self.render(entry_exit_path_fastest_speed=False)["fastest_speed"], False)

    def test_role_defaults_are_the_program_defaults(self) -> None:
        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertIs(defaults["entry_exit_path_fastest_speed"], True)
        for key, value in selector.SPEED_DEFAULTS.items():
            with self.subTest(key=key):
                self.assertEqual(defaults[f"entry_exit_path_fastest_speed_{key}"], value)

    def test_wrong_values_fall_back_to_defaults(self) -> None:
        document = self.render(entry_exit_path_fastest_speed_megabytes=60)
        cfg = selector.Config(document)
        self.assertEqual(cfg.speed, selector.SPEED_DEFAULTS)
        self.assertIn("пороги скорости в выборе самого быстрого пути заданы неверно", " ".join(cfg.problems))
        cfg = selector.Config(self.render(entry_exit_path_fastest_speed_better_mbit=20))
        self.assertEqual(cfg.speed["better_mbit"], 20.0)
        self.assertEqual(cfg.problems, [])

    def test_gateway_does_not_run_the_measuring_service(self) -> None:
        self.assertIn("tick|speed-run|--config|--config=*)", GATEWAY.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
