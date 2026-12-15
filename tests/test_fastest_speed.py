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
        self.methods: list[tuple] = []
        self.launches = 0

        def measure(_cfg, name: str, megabytes: int, *method) -> dict:
            self.measured.append(name)
            self.methods.append((name, megabytes, *method))
            ok = self.passed[name]
            # Скорость пути: число либо очередь чисел - по одному на замер, последнее
            # остаётся.
            speed = self.mbit[name]
            if isinstance(speed, list):
                speed = speed.pop(0) if len(speed) > 1 else speed[0]
            kbit = int(speed * 1000) if ok else 0
            return {
                "bytes": megabytes * 1_000_000 if ok else 18_000,
                "seconds": 1.0,
                "code": "200",
                "kbit": kbit,
                "rate": kbit,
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
        # Первый круг - все пути, начиная с того, что несёт трафик; второй - он
        # и путь, который его обогнал: один замер трафик не переводит.
        self.assertEqual(self.measured, [PRIMARY, STANDBY, THIRD, PRIMARY, THIRD])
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
        # По скорости третий получил бы трафик: выбор ждёт его чистых проверок,
        # не дождался - трафик остаётся.
        elapsed = self.until(lambda state: state["initial"] is None, limit=60)
        self.assertGreaterEqual(elapsed, selector.INITIAL_WAIT_SECONDS)
        self.assertLessEqual(elapsed, selector.INITIAL_WAIT_SECONDS + 30)
        state = self.state()
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])
        self.assertEqual(self.measured, [PRIMARY, STANDBY, THIRD], "ждут проверок, а не замеров")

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
        # Без планового выбора: иначе просадку раньше признака ловит ранний выбор
        # пути (test_fastest_evening).
        self.cfg.speed["choice_minutes"] = 0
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
        self.assertEqual(self.measured, [PRIMARY, STANDBY, THIRD, PRIMARY, THIRD])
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
            "  по скорости: переход, если другой путь в двух кругах замеров загружал в 1,25 раза больше "
            "и на 15 Мбит/с больше; действующий путь мерится раз в 30 мин; замер - 4 соед., 2 с, лучшая "
            "секунда, не больше 100 МБ; все пути мерятся заново раз в 60 мин",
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


class FakeTransfer:
    """Подставная загрузка curl: идёт столько опросов, затем отдаёт вывод."""

    def __init__(self, output: str, polls: int = 0) -> None:
        self.output = output
        self.polls = polls
        self.killed = False

    def poll(self) -> int | None:
        if self.polls > 0:
            self.polls -= 1
            return None
        return 0

    def kill(self) -> None:
        self.killed = True
        self.polls = 0

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        return self.output, ""


class MeasureTests(unittest.TestCase):
    """Замер: несколько загрузок сразу, скорость - по счётчику туннеля за лучшую секунду.

    Найдено на рабочем каскаде: прежний замер, 10 МБ по одному соединению, на
    пути в 300 Мбит/с длился четверть секунды и приходился на разгон TCP. Один и
    тот же путь давал 320 и 47 Мбит/с с разницей в секунды.
    """

    # Шаг отсчётов - восьмая доля секунды: в двоичных дробях точно.
    STEP = 0.125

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

    # Имя адреса проверки разрешается один раз, до загрузок.
    RESOLVED = [(2, 1, 6, "", ("198.51.100.7", 443))]

    def measure(
        self, outputs: list[str], counters: list[int | None], launch_error: bool = False,
        resolved: object = None, megabytes: int = 100, seconds: int = 2,
    ) -> tuple[dict, list[list[str]]]:
        """Замер, в котором счётчик интерфейса читается раз в STEP секунд."""
        calls: list[list[str]] = []
        # Первая загрузка идёт, пока не кончатся отсчёты; остальные уже вышли.
        transfers = [FakeTransfer(outputs[0], polls=len(counters) - 1)]
        transfers += [FakeTransfer(output) for output in outputs[1:]]
        queue = list(transfers)

        def popen(argv, **_kwargs):
            calls.append(list(argv))
            if launch_error:
                raise OSError("нет curl")
            return queue.pop(0)

        clock = iter([0.0] + [index * self.STEP for index in range(len(counters) + 1)])
        with mock.patch.object(selector.subprocess, "Popen", side_effect=popen), \
                mock.patch.object(selector.socket, "getaddrinfo", side_effect=resolved or [self.RESOLVED]), \
                mock.patch.object(selector, "interface_rx_bytes", side_effect=list(counters)), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"):
            result = selector.measure_transfer(self.cfg, PRIMARY, megabytes, 4, seconds)
        return result, calls

    def test_best_second_is_measured_without_the_ramp_up(self) -> None:
        # Полсекунды разгона по 1 МБ за отсчёт, дальше 6,25 МБ за отсчёт: 50 МБ/с
        # по счётчику, вместе с трафиком клиентов через тот же туннель.
        counters = [1000]
        for index in range(16):
            counters.append(counters[-1] + (1_000_000 if index < 4 else 6_250_000))
        result, calls = self.measure(["15000000 2.000 200"] * 4, counters)
        self.assertEqual((result["ok"], result["void"]), (True, False))
        self.assertEqual(result["kbit"], int(50_000_000 * 8 / 1000 / selector.SPEED_HEADER_FACTOR))
        self.assertEqual(result["rate"], result["kbit"])
        self.assertEqual((result["bytes"], result["seconds"], result["code"]), (60_000_000, 1.0, "200"))
        self.assertEqual(len(calls), 4, "четыре загрузки сразу")
        argv = calls[0]
        self.assertEqual(argv[argv.index("--interface") + 1], "awg3")
        self.assertEqual(argv[argv.index("--max-time") + 1], "2")
        self.assertEqual(argv[argv.index("--resolve") + 1], "speed.cloudflare.com:443:198.51.100.7")
        self.assertEqual(argv[-1], "https://speed.cloudflare.com/__down?bytes=25000000")

    def test_decisive_measurement_counts_the_best_half_of_a_longer_run(self) -> None:
        # Решающий круг: четыре секунды, скорость - за лучшие две. Полсекунды разгона,
        # секунда на полной скорости, полсекунды простоя и ещё две секунды на полной.
        counters = [0]
        for index in range(32):
            step = 1_000_000 if index < 4 else (0 if 12 <= index < 16 else 6_250_000)
            counters.append(counters[-1] + step)
        result, calls = self.measure(["45000000 4.000 200"] * 4, counters, megabytes=200, seconds=4)
        self.assertTrue(result["ok"])
        self.assertEqual(result["kbit"], int(50_000_000 * 8 / 1000 / selector.SPEED_HEADER_FACTOR))
        self.assertEqual(result["seconds"], 2.0)
        argv = calls[0]
        self.assertEqual(argv[argv.index("--max-time") + 1], "4")
        self.assertEqual(argv[-1], "https://speed.cloudflare.com/__down?bytes=50000000")

    def test_one_stalled_stretch_does_not_spoil_the_measurement(self) -> None:
        # Секунда на полной скорости, затем поток замер: прежний замер показал бы
        # среднее, этот - скорость пути.
        counters = [0]
        for index in range(16):
            counters.append(counters[-1] + (6_250_000 if index < 9 else 0))
        result, _calls = self.measure(["14000000 2.000 200"] * 4, counters)
        self.assertEqual(result["kbit"], int(50_000_000 * 8 / 1000 / selector.SPEED_HEADER_FACTOR))

    def test_stopped_refused_or_broken_download_is_not_a_measurement(self) -> None:
        still = [5000] * 17
        # Итог: код, байты и «не в счёт» - замер ничего не говорит о пути.
        cases = {
            "заморозка после первых килобайт": (["4500 2.001 200"] * 4, "200", 18_000, False),
            "соединение не открылось": (["0 0.000 000"] * 4, "000", 0, False),
            "адрес проверки отказал": (["1500 0.200 403"] * 4, "403", 6000, True),
            "отказала одна загрузка": (["9000000 2.000 200"] * 3 + ["1500 0.200 429"], "429", 27_001_500, True),
            "одно соединение не открылось": (["9000000 2.000 200"] * 3 + ["0 0.000 000"], "000", 27_000_000, True),
            "curl не ответил": (["мусор", "", "", ""], "", 0, True),
        }
        for title, (outputs, code, size, void) in cases.items():
            with self.subTest(title):
                result, _calls = self.measure(outputs, still)
                self.assertFalse(result["ok"])
                self.assertEqual(
                    (result["kbit"], result["code"], result["bytes"], result["void"]), (0, code, size, void)
                )
        result, _calls = self.measure([""] * 4, still, launch_error=True)
        self.assertEqual((result["ok"], result["code"], result["void"]), (False, "", True))

    def test_unresolved_name_of_the_check_address_says_nothing_about_the_path(self) -> None:
        # Сбой DNS на ENTRY: ни одна загрузка не запускается, замер не в счёт.
        result, calls = self.measure([""] * 4, [0] * 17, resolved=OSError("нет ответа DNS"))
        self.assertEqual(calls, [])
        self.assertEqual((result["ok"], result["void"], result["code"]), (False, True, ""))

    def test_too_slow_download_does_not_pass(self) -> None:
        # 100 КБ в секунду - 0,8 Мбит/с: меньше 1,5 Мбит/с загрузка не проходит.
        counters = [index * 12_500 for index in range(17)]
        result, _calls = self.measure(["50000 2.000 200"] * 4, counters)
        self.assertEqual((result["ok"], result["void"]), (False, False))
        self.assertEqual(result["kbit"], 0)
        self.assertEqual(result["rate"], int(100_000 * 8 / 1000 / selector.SPEED_HEADER_FACTOR))

    def test_missing_counters_measure_the_downloads_themselves(self) -> None:
        result, _calls = self.measure(["10000000 2.000 200"] * 4, [None] * 17)
        self.assertTrue(result["ok"])
        self.assertAlmostEqual(result["kbit"], 160_000, delta=1)

    def test_window_rate(self) -> None:
        rate = selector.window_rate
        # Окно - от отсчёта до первого отсчёта не раньше чем через секунду.
        self.assertEqual(rate([(0.0, 0), (0.5, 100), (1.0, 900), (1.5, 1900), (2.0, 2000)], 1.0), (1800.0, 1.0))
        # Загрузки кончились раньше окна: считается весь замер.
        self.assertEqual(rate([(0.0, 0), (0.25, 400), (0.5, 1000)], 1.0), (2000.0, 0.5))
        # Слишком короткий замер, один отсчёт, пустой счётчик - не замер.
        self.assertEqual(rate([(0.0, 0), (0.125, 400)], 1.0), (0.0, 0.0))
        self.assertEqual(rate([(0.0, 5)], 1.0), (0.0, 0.0))
        self.assertEqual(rate([], 1.0), (0.0, 0.0))
        self.assertEqual(rate([(0.0, 7), (1.0, 7), (2.0, 7)], 1.0), (0.0, 0.0))
        # Счётчик начался заново (интерфейс пересоздан): такое окно не считается.
        self.assertEqual(rate([(0.0, 5000), (1.0, 100), (2.0, 600)], 1.0), (500.0, 1.0))

    def test_killed_download_that_never_exits_is_reaped(self) -> None:
        # Загрузка не вышла в срок: её останавливают, замер идёт по остальным.
        transfers = [FakeTransfer("", polls=10**6)] + [FakeTransfer("9000000 2.000 200") for _ in range(3)]
        queue = list(transfers)
        clock = iter([0.0] + [index * 0.5 for index in range(100)])
        with mock.patch.object(selector.subprocess, "Popen", side_effect=lambda *_a, **_k: queue.pop(0)), \
                mock.patch.object(selector.socket, "getaddrinfo", return_value=self.RESOLVED), \
                mock.patch.object(selector, "interface_rx_bytes", return_value=0), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"):
            result = selector.measure_transfer(self.cfg, PRIMARY, 100, 4, 2)
        self.assertTrue(transfers[0].killed)
        self.assertEqual((result["ok"], result["void"]), (False, True))


class RequestTests(SpeedCase):
    def test_runner_writes_results_that_the_next_check_takes(self) -> None:
        state = self.state()
        with mock.patch.object(selector, "launch_speed_run", return_value=True):
            selector.start_speed(self.cfg, state, [PRIMARY, THIRD], self.now, "проверка")
        request = json.loads((self.dir / "run" / "speed-request.json").read_text(encoding="utf-8"))
        self.assertEqual(
            (request["names"], request["megabytes"], request["streams"], request["seconds"]),
            ([PRIMARY, THIRD], 100, 4, 2),
        )
        self.assertNotIn("choice", request, "замер вне выбора пути в счёт выбора не идёт")
        self.assertEqual(selector.run_speed_request(self.cfg, clock=lambda: self.now), 0)
        selector.merge_speed(self.cfg, state, self.now + 10)
        self.assertIsNone(state["speed_request"])
        self.assertEqual(state["paths"][THIRD]["speed"], [[self.now, 75000, 1]])
        self.assertEqual(state["paths"][PRIMARY]["speed_hours"], [[self.now // 3600, 1, 70000]])

    def test_measurement_far_below_the_usual_speed_is_repeated_at_once(self) -> None:
        # Провалы замера бывают только вниз: повтор сразу, в счёт идёт больший.
        state = self.state()
        state["paths"][PRIMARY]["speed_hours"] = [[self.now // 3600 - 1, 2, 600_000]]
        cases = {
            "провал, затем обычная скорость": ([100.0, 290.0], 290_000, 100_000, 2),
            "повтор не лучше": ([100.0, 90.0], 100_000, 100_000, 2),
            "замер не ниже 60% обычного": ([190.0, 290.0], 190_000, None, 1),
        }
        for title, (speeds, kbit, first, count) in cases.items():
            with self.subTest(title):
                self.mbit[PRIMARY] = list(speeds) + [speeds[-1]]
                self.measured.clear()
                self.messages.clear()
                selector.start_speed(self.cfg, state, [PRIMARY], self.now, "проверка")
                results = json.loads((self.dir / "run" / "speed-results.json").read_text(encoding="utf-8"))
                item = results["items"][0]
                self.assertEqual((item["kbit"], item.get("first"), len(self.measured)), (kbit, first, count))
                selector.merge_speed(self.cfg, state, self.now + 10)
                self.assertEqual(state["paths"][PRIMARY]["speed"][-1], [self.now, kbit, 1])
                repeated = any("намного ниже недавних, повтор" in line for line in self.messages)
                self.assertEqual(repeated, first is not None)
        # Загрузка не прошла: это не провал замера, повтора нет.
        self.passed[PRIMARY] = False
        self.measured.clear()
        selector.start_speed(self.cfg, state, [PRIMARY], self.now, "проверка")
        self.assertEqual(len(self.measured), 1)
        # Обычной скорости ещё нет (первый час): сравнить не с чем.
        self.passed[PRIMARY] = True
        self.mbit[PRIMARY] = 5.0
        self.measured.clear()
        selector.start_speed(self.cfg, state, [THIRD], self.now, "проверка")
        self.assertEqual(self.measured, [THIRD])

    def test_measurement_that_says_nothing_about_the_path_is_not_recorded(self) -> None:
        # Адрес проверки отказал (например, 429): путь не становится «неустойчивым».
        state = self.state()
        state["initial"] = selector.new_initial(self.now)
        refused = {"bytes": 6000, "seconds": 0.0, "code": "429", "kbit": 0, "rate": 0, "ok": False, "void": True}
        with mock.patch.object(selector, "measure_transfer", return_value=dict(refused)):
            selector.start_speed(self.cfg, state, [PRIMARY], self.now, "проверка", [self.now, 1])
        selector.merge_speed(self.cfg, state, self.now + 10)
        self.assertEqual(state["paths"][PRIMARY]["speed"], [])
        self.assertEqual(state["initial"]["speeds"], {})
        self.assertEqual(int(state["speed_low"]), 0)
        self.assertIn("основной EXIT: замер скорости не в счёт: адрес проверки ответил кодом 429", self.messages)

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
        # Больше 50 МБ на соединение адрес проверки не отдаёт.
        document = self.render(entry_exit_path_fastest_speed_limit_megabytes=500)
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
