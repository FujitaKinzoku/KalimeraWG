"""Холодный резерв: туннель пути, который не несёт трафик, закрыт.

Обычно оба туннеля до EXIT работают постоянно, и с адреса ENTRY на адрес
резервного сервера круглые сутки идёт тот же поток пакетов, что и на основной.
При холодном резерве туннель отдыхающего пути закрыт: о сервере сообщает
сердцебиение - TCP-соединение мимо туннеля в случайные моменты, - а сам туннель
открывается для проверки раз в несколько часов. После перехода на резервный
сервер так же отдыхает и проверяется основной.
"""

from __future__ import annotations

import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import yaml

from test_path_diagnosis import PORT, PRIMARY_ADDRESS, STANDBY_ADDRESS, Probes
from test_standby_exit import PRIMARY, STANDBY, InstallerCase, SelectorCase, deploy, selector
from test_transport_selector import TransportCase

ROOT = Path(__file__).parents[1]
SELECTOR_ROLE = ROOT / "roles" / "entry_exit_path"
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
REPORT = ROOT / "roles" / "cascade_check" / "templates" / "kalimera-report.sh.j2"
BEAT = (None, STANDBY_ADDRESS, PORT)
REAL_SPREAD = selector.spread


class ColdMixin(Probes):
    """Подставные сроки, keepalive и запись того, какие пути проверялись."""

    def install_cold(self) -> None:
        self.install_probes()
        # Сроки по умолчанию - нижняя граница диапазона; очередь задаёт свои.
        self.fixed: dict[tuple[int, int], list[int]] = {}
        self.spread_calls: list[tuple[int, int]] = []
        self.keepalive: list[tuple[str, bool]] = []
        self.probed: list[str] = []
        inner = selector.probe_path

        def spread(low: int, high: int) -> int:
            self.spread_calls.append((low, high))
            queue = self.fixed.get((low, high))
            return queue.pop(0) if queue else low

        def probe_path(cfg, name: str):
            self.probed.append(name)
            return inner(cfg, name)

        for name, replacement in {
            "spread": spread,
            "probe_path": probe_path,
            "ensure_keepalive": lambda _cfg, name, cold: self.keepalive.append((name, cold)),
        }.items():
            patcher = mock.patch.object(selector, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)


class ColdCase(ColdMixin, TransportCase):
    """Два пути с запасным транспортом, включён холодный резерв."""

    def setUp(self) -> None:
        super().setUp()
        self.document["paths"][0].update(server_address=PRIMARY_ADDRESS, keepalive=25)
        self.document["paths"][1].update(server_address=STANDBY_ADDRESS, keepalive=25)
        self.document.update(
            liveness_port=PORT,
            source_port_range=[21000, 32000],
            episodes_file=str(self.dir / "lib" / "episodes.json"),
            cold_standby=True,
            cold_heartbeat_seconds=[180, 540],
            cold_check_seconds=[7200, 21600],
        )
        self.cfg = selector.Config(self.document)
        self.install_cold()

    def entry(self, name: str = STANDBY) -> dict:
        return selector.read_state(self.cfg)["paths"][name]

    def settle(self) -> None:
        """Первые проверки: резервный путь проверен один раз и закрыт."""
        self.steps(3)
        self.assertTrue(self.entry()["cold"])
        self.probed.clear()
        self.probes.clear()
        self.keepalive.clear()

    def break_path(self, name: str) -> None:
        self.passes[(name, "awg")] = False
        self.passes[(name, "tls")] = False

    def mend_path(self, name: str) -> None:
        self.passes[(name, "awg")] = True
        self.passes[(name, "tls")] = True

    def fail_over(self) -> None:
        self.break_path(PRIMARY)
        state = self.steps(3)
        self.assertEqual(state["active"], STANDBY)

    def bursts(self, name: str, steps: int) -> list[int]:
        """Через сколько секунд начиналась каждая серия проверок туннеля пути."""
        started = self.now
        times: list[int] = []
        previous = False
        for _ in range(steps):
            self.probed.clear()
            self.step()
            now = name in self.probed
            if now and not previous:
                times.append(self.now - started)
            previous = now
        return times

    def status(self) -> str:
        state = selector.read_state(self.cfg)
        return "\n".join(selector.status_lines(self.cfg, state, "auto", self.now))

    def rows(self) -> list[tuple[str, str]]:
        return selector.report_rows(self.cfg, selector.read_state(self.cfg), "auto", self.now)


class RestTests(ColdCase):
    def test_resting_path_is_checked_once_and_then_closed(self) -> None:
        self.steps(3)
        # Одна проверка туннеля: о пути после запуска ничего не известно.
        self.assertEqual(self.probed.count(STANDBY), 1)
        self.assertEqual(self.probed.count(PRIMARY), 3)
        entry = self.entry()
        self.assertTrue(entry["cold"])
        self.assertEqual(entry["fail"], 0)
        self.assertIs(entry["check_ok"], True)
        self.probed.clear()
        self.steps(60)
        self.assertNotIn(STANDBY, self.probed, "между проверками туннель не трогается")
        self.assertEqual(self.probed.count(PRIMARY), 60)

    def test_closed_tunnel_cannot_send_a_packet(self) -> None:
        self.settle()
        self.step()
        # Правила на ENTRY закрывают туннель в обе стороны, keepalive выключен,
        # служба запасного транспорта остановлена.
        self.assertEqual(
            self.closed[-1],
            [
                ["-s", STANDBY_ADDRESS, "-p", "udp", "--sport", "443", "-j", "DROP"],
                ["-d", STANDBY_ADDRESS, "-p", "udp", "--dport", "443", "-j", "DROP"],
            ],
        )
        self.assertIn((STANDBY, True), self.keepalive)
        self.assertNotIn((PRIMARY, True), self.keepalive)
        self.assertEqual(self.applied[-2:], [(PRIMARY, "awg"), (STANDBY, "")])
        self.assertTrue(selector.read_state(self.cfg)["closed"])

    def test_tunnel_is_opened_before_it_is_probed(self) -> None:
        self.steps(1)
        self.sequence.clear()
        self.keepalive.clear()
        self.step()
        # Вторая проверка открывает туннель: сначала правила, потом служба и keepalive.
        self.assertEqual(self.sequence[:2], ["firewall", (STANDBY, "awg")])
        self.assertEqual(self.keepalive[0], (STANDBY, False))
        self.assertEqual(self.closed[-1], [])

    def test_foreign_names_go_only_to_the_resolver_of_the_working_path(self) -> None:
        # Туннель до резолвера отдыхающего пути закрыт.
        self.document["dns_via_exit"] = True
        self.document["dns_both_exits"] = True
        self.assertFalse(selector.Config(self.document).dns_both_exits)
        del self.document["cold_standby"]
        self.assertTrue(selector.Config(self.document).dns_both_exits)

    def test_health_check_learns_which_tunnel_rests(self) -> None:
        self.settle()
        resting = self.dir / "run" / "resting"
        self.assertEqual(resting.read_text(encoding="utf-8"), "awg4\n")
        # Путь, который не отвечает, в список не попадает: рукопожатия от него ждут.
        self.fail_over()
        self.step()
        self.assertEqual(resting.read_text(encoding="utf-8"), "")

    def test_status_and_cascade_check_describe_the_resting_path(self) -> None:
        self.settle()
        self.steps(20)
        text = self.status()
        self.assertIn("Холодный резерв: туннель пути, который не несёт трафик, закрыт", text)
        self.assertIn("резервный EXIT (awg4): холодный резерв, туннель закрыт", text)
        self.assertIn("последняя проверка туннеля: 3 мин назад, отвечает (3 из 3)", text)
        self.assertIn("следующая проверка туннеля: через 1 ч; сейчас: exit-path check", text)
        self.assertIn("сердцебиение: адрес сервера отвечает, проверено 20 с назад", text)
        rows = self.rows()
        self.assertIn(
            ("OK", "резервный EXIT: холодный резерв, туннель закрыт; последняя проверка туннеля "
                   "3 мин назад: отвечает 3 из 3 проверочных адресов"),
            rows,
        )
        self.assertEqual([level for level, _text in rows], ["OK", "OK", "OK"])

    def test_report_is_fresh_while_the_switch_itself_runs(self) -> None:
        # Отдыхающий путь не проверялся часами - это не признак остановки переключателя.
        self.settle()
        self.steps(120)
        self.assertNotIn("не проверял туннели", " ".join(text for _level, text in self.rows()))
        self.now += 200
        self.assertEqual(
            self.rows(), [("WARN", "переключатель путей EXIT не проверял туннели последние две минуты")]
        )


class HeartbeatTests(ColdCase):
    def beats(self, steps: int) -> list[int]:
        started = self.now
        times: list[int] = []
        for _ in range(steps):
            before = self.probes.count(BEAT)
            self.step()
            if self.probes.count(BEAT) > before:
                times.append(self.now - started)
        return times

    def test_heartbeat_goes_past_the_tunnel_and_never_at_the_same_pace(self) -> None:
        self.fixed[(180, 540)] = [200, 330, 510, 240]
        self.settle()
        times = self.beats(140)
        # Срок до каждого следующего выбирается заново из диапазона.
        self.assertEqual(times, [330, 840, 1080, 1260])
        self.assertNotIn(STANDBY, self.probed, "сердцебиение туннель не открывает")
        # Соединение идёт мимо туннеля, на порт проверки адреса сервера.
        self.assertEqual({probe for probe in self.probes if probe[1] == STANDBY_ADDRESS}, {BEAT})
        entry = self.entry()
        self.assertIs(entry["beat_ok"], True)
        self.assertEqual(entry["direct_ok_at"], entry["beat_at"])

    def test_real_delays_come_from_the_whole_range(self) -> None:
        # Настоящий выбор срока: остальные тесты подменяют его очередью.
        drawn = {REAL_SPREAD(180, 540) for _ in range(300)}
        self.assertGreater(len(drawn), 50)
        self.assertTrue(all(180 <= value <= 540 for value in drawn))

    def test_one_lost_heartbeat_is_repeated_soon(self) -> None:
        self.settle()
        self.steps(18)
        self.answers[(None, STANDBY_ADDRESS)] = "silent"
        self.probes.clear()
        self.steps(18)
        self.assertEqual(self.entry()["beat_misses"], 1)
        self.answers.pop((None, STANDBY_ADDRESS))
        self.steps(3)
        entry = self.entry()
        self.assertEqual(entry["beat_misses"], 0)
        self.assertIs(entry["beat_ok"], True)
        self.assertNotIn(STANDBY, self.probed, "одно молчание туннель не открывает")

    def test_silent_heartbeat_starts_a_tunnel_check_at_once(self) -> None:
        self.settle()
        self.steps(72)
        self.assertIs(self.entry()["beat_ok"], True)
        self.answers[(None, STANDBY_ADDRESS)] = "silent"
        self.probed.clear()
        # Два молчания подряд, затем проверка туннеля - не дожидаясь расписания.
        self.steps(22)
        self.assertIn(STANDBY, self.probed)
        entry = self.entry()
        self.assertIs(entry["beat_ok"], False)
        self.assertEqual(entry["fail"], 0)
        # Туннель работает, молчит сама проверка адреса: прежний её ответ забыт.
        self.assertEqual(entry["direct_ok_at"], 0)
        self.steps(2)
        self.assertIn("сердцебиение: адрес сервера НЕ ОТВЕЧАЕТ", self.status())
        warned = [text for level, text in self.rows() if level == "WARN"]
        self.assertEqual(len(warned), 1)
        self.assertIn("сердцебиение не отвечает, хотя туннель на последней проверке работал", warned[0])

    def test_blocked_address_of_the_resting_server_is_named(self) -> None:
        self.settle()
        self.steps(72)
        # Адрес резервного сервера перестал быть доступен из России; из-за рубежа,
        # через туннель основного пути, сервер отвечает.
        self.answers[(None, STANDBY_ADDRESS)] = "silent"
        self.break_path(STANDBY)
        self.steps(90)
        entry = self.entry()
        self.assertGreater(entry["fail"], 0)
        self.assertEqual(entry["confirmed"]["code"], "address")
        self.assertTrue(any("похоже на блокировку по адресу" in text for text in self.notices))
        self.assertIn(("awg3", STANDBY_ADDRESS, PORT), self.probes)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_returned_heartbeat_checks_the_tunnel_soon(self) -> None:
        self.settle()
        self.steps(72)
        self.answers[(None, STANDBY_ADDRESS)] = "silent"
        self.break_path(STANDBY)
        self.steps(90)
        self.assertIs(self.entry()["check_ok"], False)
        # Внеочередная проверка туннеля - не чаще раза в десять минут.
        self.steps(60)
        self.assertGreater(self.entry()["fail"], 0)
        # Сервер вернулся: сердцебиение отвечает, туннель проверяется вскоре, не
        # дожидаясь своего срока.
        self.answers.pop((None, STANDBY_ADDRESS))
        self.mend_path(STANDBY)
        self.steps(40)
        entry = self.entry()
        self.assertIs(entry["beat_ok"], True)
        self.assertEqual(entry["fail"], 0)
        self.assertIs(entry["check_ok"], True)


class TunnelCheckTests(ColdCase):
    def test_tunnel_is_checked_at_its_time_and_closed_with_the_first_answer(self) -> None:
        self.fixed[(7200, 21600)] = [9000, 14000]
        self.settle()
        times = self.bursts(STANDBY, 2400)
        # Срок до следующей проверки отсчитывается от закрытия туннеля.
        self.assertEqual(times, [9000, 9000 + 10 + 14000])
        self.assertEqual(self.probed.count(STANDBY), 0)
        entry = self.entry()
        self.assertTrue(entry["cold"])
        self.assertEqual(entry["check_failures"], 0)

    def test_check_refreshes_what_is_known_about_both_addresses(self) -> None:
        self.settle()
        before = selector.read_state(self.cfg)["paths"][PRIMARY]["outside_ok_at"]
        self.steps(721)
        # Туннель резервного пути открыт: через него адрес основного проверяется
        # из-за рубежа, а адрес резервного - через туннель основного.
        self.assertIn(("awg4", PRIMARY_ADDRESS, PORT), self.probes)
        self.assertIn(("awg3", STANDBY_ADDRESS, PORT), self.probes)
        state = selector.read_state(self.cfg)
        self.assertGreater(state["paths"][PRIMARY]["outside_ok_at"], before)
        self.assertEqual(state["paths"][PRIMARY]["address_answers"], ["reached", "reached"])
        self.assertIn("проверка адреса сервера: из России отвечает, из-за рубежа отвечает", self.status())

    def test_address_checks_do_not_wake_the_resting_path(self) -> None:
        self.settle()
        self.steps(700)
        # Раз в час проверяется адрес основного сервера из России; из-за рубежа -
        # только когда туннель резервного пути открыт.
        self.assertGreaterEqual(self.probes.count((None, PRIMARY_ADDRESS, PORT)), 1)
        self.assertNotIn(("awg4", PRIMARY_ADDRESS, PORT), self.probes)
        self.assertLessEqual(self.probes.count((None, PRIMARY_ADDRESS, PORT)), 3)

    def test_answers_stay_valid_until_the_next_tunnel_check(self) -> None:
        self.assertEqual(self.cfg.liveness_valid_seconds, 21600 + 3600)

    def test_resting_path_that_stopped_answering_is_reported(self) -> None:
        self.settle()
        self.break_path(STANDBY)
        self.steps(721 + 36)
        entry = self.entry()
        self.assertIs(entry["check_ok"], False)
        self.assertEqual(entry["check_failures"], 1)
        self.steps(2)
        self.assertTrue(self.entry()["cold"])
        rows = self.rows()
        self.assertTrue(any(
            level == "WARN" and "холодный резерв; на последней проверке туннеля" in text and "не отвечает" in text
            for level, text in rows
        ))
        self.assertIn("НЕ ОТВЕЧАЕТ", self.status())
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_check_tries_both_transports_within_its_window(self) -> None:
        self.settle()
        # Прямой транспорт до резервного сервера не проходит, внутри TLS проходит.
        self.passes[(STANDBY, "awg")] = False
        self.steps(721 + 30)
        entry = self.entry()
        self.assertEqual(entry["transport"], "tls")
        self.assertEqual(entry["fail"], 0)
        self.assertIs(entry["check_ok"], True)
        self.steps(2)
        self.assertTrue(self.entry()["cold"])
        # Пока путь отдыхает, служба запасного транспорта остановлена.
        self.assertEqual(self.applied[-1], (STANDBY, ""))

    def test_command_checks_the_tunnel_now(self) -> None:
        self.settle()
        clock = iter(range(0, 10_000, 10))
        output = io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep") as slept, redirect_stdout(output):
            code = selector.command_check(self.cfg, argparse.Namespace(path=None, hold=0))
        self.assertEqual(code, 0)
        self.assertIn("резервный EXIT: туннель отвечает (3 из 3 проверочных адресов)", output.getvalue())
        self.assertIn(STANDBY, self.probed)
        slept.assert_not_called()
        self.probed.clear()
        self.steps(3)
        self.assertEqual(self.probed.count(STANDBY), 0, "после ответа туннель снова закрыт")

    def test_command_can_hold_the_tunnel_open(self) -> None:
        self.settle()
        clock = iter(range(0, 10_000, 10))
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"), redirect_stdout(io.StringIO()) as output:
            code = selector.command_check(self.cfg, argparse.Namespace(path=STANDBY, hold=120))
        self.assertEqual(code, 0)
        self.assertIn("Туннель открыт ещё 2 мин", output.getvalue())
        self.probed.clear()
        self.steps(11)
        self.assertEqual(self.probed.count(STANDBY), 11)
        self.assertEqual(self.entry()["warm_reason"], "открыт командой")
        self.probed.clear()
        self.steps(3)
        self.assertLessEqual(self.probed.count(STANDBY), 1)
        self.assertTrue(self.entry()["cold"])

    def test_command_reports_a_tunnel_that_does_not_answer(self) -> None:
        self.settle()
        self.break_path(STANDBY)
        self.reach[STANDBY] = 0
        clock = iter(range(0, 10_000, 10))
        errors = io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep") as slept, redirect_stderr(errors):
            code = selector.command_check(self.cfg, argparse.Namespace(path=None, hold=0))
        self.assertEqual(code, 1)
        self.assertIn("туннель пока не отвечает, проверка продолжается", errors.getvalue())
        self.assertGreaterEqual(slept.call_count, 2)

    def test_command_explains_itself_without_the_mode(self) -> None:
        del self.document["cold_standby"]
        output = io.StringIO()
        with redirect_stdout(output):
            code = selector.command_check(selector.Config(self.document), argparse.Namespace(path=None, hold=0))
        self.assertEqual(code, 0)
        self.assertIn("Холодный резерв выключен", output.getvalue())


class FailoverTests(ColdCase):
    def test_failover_takes_as_long_as_with_a_tunnel_that_is_always_open(self) -> None:
        self.settle()
        self.break_path(PRIMARY)
        state = self.step()
        # Первая же неудача основного пути открывает и проверяет резервный.
        self.assertIn(STANDBY, self.probed)
        self.assertEqual(self.entry()["warm_reason"], "действующий путь не отвечает")
        self.assertEqual(state["active"], PRIMARY)
        self.step()
        state = self.step()
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.route, "awg4")

    def test_names_are_asked_from_the_reserve_while_the_working_path_is_silent(self) -> None:
        self.document["dns_via_exit"] = True
        self.document["dns_both_exits"] = True
        self.cfg = selector.Config(self.document)
        self.settle()
        # Обычно резолвер один - действующего пути: туннель до второго закрыт.
        self.assertFalse(self.cfg.dns_both_exits)
        self.break_path(PRIMARY)
        self.step()
        # Резервный путь открыт и отвечает: до перевода трафика Unbound получает и
        # его резолвер и сам обходит тот, что молчит.
        self.assertTrue(self.cfg.dns_both_exits)
        state = self.steps(2)
        self.assertEqual(state["active"], STANDBY)
        self.step()
        self.assertFalse(self.cfg.dns_both_exits, "после перевода резолвер снова один")
        # Без настройки «оба резолвера» второй не добавляется и на время отказа.
        self.document["dns_both_exits"] = False
        self.cfg = selector.Config(self.document)
        self.break_path(STANDBY)
        self.mend_path(PRIMARY)
        self.steps(2)
        self.assertFalse(self.cfg.dns_both_exits)

    def test_one_lost_probe_closes_the_standby_again(self) -> None:
        self.settle()
        self.break_path(PRIMARY)
        self.step()
        self.mend_path(PRIMARY)
        self.probed.clear()
        self.steps(4)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        self.assertLessEqual(self.probed.count(STANDBY), 1)
        self.assertTrue(self.entry()["cold"])

    def test_standby_that_does_not_answer_gets_no_traffic(self) -> None:
        self.settle()
        self.break_path(PRIMARY)
        self.break_path(STANDBY)
        state = self.steps(12)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])

    def test_traffic_never_moves_to_a_path_that_was_not_probed(self) -> None:
        self.settle()
        with mock.patch.object(selector, "decide", return_value=(STANDBY, "проверка правила")):
            state = self.step()
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])
        # Вместо перевода трафика назначена проверка туннеля.
        self.assertTrue(self.entry()["check_now"])
        self.probed.clear()
        self.step()
        self.assertIn(STANDBY, self.probed)

    def test_primary_rests_after_the_failover_and_is_tried_less_and_less_often(self) -> None:
        self.settle()
        self.fail_over()
        self.step()
        primary = self.entry(PRIMARY)
        self.assertTrue(primary["cold"])
        self.assertGreater(primary["fail"], 0)
        # Первая проверка через две минуты, окно - шесть минут, дальше паузы растут:
        # 15 минут, 30, час.
        times = self.bursts(PRIMARY, 900)
        self.assertEqual(times[:4], [120, 120 + 360 + 900, 120 + 2 * 360 + 900 + 1800,
                                     120 + 3 * 360 + 900 + 1800 + 3600])
        self.assertEqual(self.entry(PRIMARY)["check_failures"], 4)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)

    def test_resting_primary_is_not_touched_between_the_checks(self) -> None:
        self.settle()
        self.fail_over()
        self.steps(13 + 37)
        self.assertTrue(self.entry(PRIMARY)["cold"])
        ports = len(self.ports)
        self.assertGreaterEqual(ports, 1, "в окне проверки исходный порт сменён")
        self.applied.clear()
        self.probed.clear()
        self.steps(80)
        self.assertNotIn(PRIMARY, self.probed)
        self.assertEqual(len(self.ports), ports, "порт закрытого туннеля не меняется")
        # Транспорт закрытого туннеля тоже не перебирается.
        self.assertEqual({item for item in self.applied if item[0] == PRIMARY}, {(PRIMARY, "")})

    def test_primary_that_answers_again_is_verified_and_gets_the_traffic_back(self) -> None:
        self.settle()
        self.fail_over()
        self.mend_path(PRIMARY)
        # Проверка туннеля через две минуты; дальше основной путь проверяется
        # непрерывно и получает трафик по прежнему правилу - через 15 минут.
        self.steps(20)
        self.assertEqual(self.entry(PRIMARY)["warm_reason"], "проверяется перед возвратом трафика")
        self.assertIn("туннель открыт: проверяется перед возвратом трафика", self.status())
        elapsed = self.until(lambda state: state["active"] == PRIMARY, limit=200)
        self.assertEqual(elapsed + 200, 120 + 10 + 900)
        self.probed.clear()
        self.steps(5)
        # Резервный путь снова отдыхает.
        self.assertLessEqual(self.probed.count(STANDBY), 1)
        self.assertTrue(self.entry()["cold"])

    def test_primary_left_on_the_fallback_transport_retests_the_direct_one_in_half_an_hour(self) -> None:
        # Как на рабочем каскаде: прямой транспорт основного пути пропал на минуту,
        # трафик ушёл на резервный сервер, основной ответил внутри TLS.
        self.settle()
        self.passes[(PRIMARY, "awg")] = False
        self.assertEqual(self.steps(3)["active"], STANDBY)
        self.until(
            lambda state: state["paths"][PRIMARY]["cold"]
            and state["paths"][PRIMARY]["transport"] == "tls"
            and state["paths"][PRIMARY]["fail"] == 0,
            limit=100,
        )
        # Основной отвечает запасным транспортом, а резервный идёт прямым: трафик
        # не возвращается, туннель основного закрыт.
        self.passes[(PRIMARY, "awg")] = True
        self.probed.clear()
        elapsed = self.until(
            lambda state: state["paths"][PRIMARY]["transport"] == "awg"
            and state["paths"][PRIMARY]["fail"] == 0,
            limit=400,
        )
        # Прямой проверяется через полчаса после ухода на запасной, а не через
        # несколько часов, когда подошла бы обычная проверка туннеля.
        self.assertLessEqual(elapsed, 1800)
        self.assertGreater(elapsed, 1500)
        self.assertLess(self.probed.count(PRIMARY), 10, "до проверки туннель закрыт")
        # Дальше прежнее правило: 15 минут устойчивых ответов - и трафик возвращается.
        self.assertIn(self.until(lambda state: state["active"] == PRIMARY, limit=200), (900, 910))

    def test_direct_transport_that_still_fails_is_retested_every_half_an_hour(self) -> None:
        self.settle()
        self.passes[(PRIMARY, "awg")] = False
        self.steps(3)
        self.until(
            lambda state: state["paths"][PRIMARY]["cold"]
            and state["paths"][PRIMARY]["transport"] == "tls"
            and state["paths"][PRIMARY]["fail"] == 0,
            limit=100,
        )
        self.notices.clear()
        times = self.bursts(PRIMARY, 600)
        self.assertGreaterEqual(len(times), 3)
        gaps = [later - earlier for earlier, later in zip(times, times[1:])]
        # Попытка на прямом, возврат на запасной, полчаса отдыха.
        self.assertTrue(all(1800 <= gap <= 1800 + 200 for gap in gaps), gaps)
        self.assertEqual(self.entry(PRIMARY)["transport"], "tls")
        self.assertEqual(self.entry(PRIMARY)["fail"], 0)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        self.assertEqual(self.notices, [], "неудачная плановая проверка в Telegram не идёт")

    def test_verified_primary_that_fails_again_goes_back_to_rest(self) -> None:
        self.settle()
        self.fail_over()
        self.mend_path(PRIMARY)
        self.steps(30)
        self.assertEqual(self.entry(PRIMARY)["warm_reason"], "проверяется перед возвратом трафика")
        self.break_path(PRIMARY)
        self.steps(3)
        self.assertTrue(self.entry(PRIMARY)["cold"])
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)


class ReasonTests(ColdCase):
    def test_deploy_keeps_both_tunnels_open(self) -> None:
        self.settle()
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            self.steps(5)
            self.assertEqual(self.probed.count(STANDBY), 5)
            self.assertEqual(self.entry()["warm_reason"], "идёт deploy")
            self.assertFalse(self.entry()["cold"])
        self.probed.clear()
        self.steps(3)
        self.assertLessEqual(self.probed.count(STANDBY), 0)
        self.assertTrue(self.entry()["cold"])

    def test_pinned_path_gets_the_traffic_and_the_other_one_rests(self) -> None:
        self.settle()
        selector.write_mode(self.cfg, STANDBY)
        state = self.step()
        self.assertEqual(state["active"], STANDBY)
        self.probed.clear()
        self.steps(30)
        # Основной путь исправен, но трафик закреплён: готовить его незачем.
        self.assertNotIn(PRIMARY, self.probed)
        self.assertTrue(self.entry(PRIMARY)["cold"])
        self.assertEqual((self.dir / "run" / "resting").read_text(encoding="utf-8"), "awg3\n")
        selector.write_mode(self.cfg, "auto")
        elapsed = self.until(lambda state: state["active"] == PRIMARY, limit=200)
        self.assertEqual(elapsed, 900 + 10)

    def test_drill_checks_the_standby_first_and_keeps_both_open(self) -> None:
        self.settle()
        # Основной путь к учению отвечает давно, как на работающем каскаде.
        self.steps(60)
        self.probed.clear()
        clock = iter(range(0, 10_000, 10))
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"), redirect_stdout(io.StringIO()):
            code = selector.command_drill(self.cfg, argparse.Namespace(minutes=0))
        self.assertEqual(code, 0)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        self.probed.clear()
        self.steps(5)
        self.assertEqual(self.probed.count(PRIMARY), 5, "во время учения основной путь открыт")
        state = self.steps(30)
        self.assertEqual(state["active"], PRIMARY, "учение закончилось возвратом")

    def test_drill_is_refused_when_the_standby_does_not_answer(self) -> None:
        self.settle()
        self.break_path(STANDBY)
        self.reach[STANDBY] = 0
        clock = iter(range(0, 10_000, 10))
        errors = io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"), redirect_stderr(errors):
            code = selector.command_drill(self.cfg, argparse.Namespace(minutes=0))
        self.assertEqual(code, 1)
        self.assertIn("Резервный EXIT не отвечает", errors.getvalue())
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_switching_the_mode_off_opens_the_tunnel_again(self) -> None:
        self.settle()
        del self.document["cold_standby"]
        self.cfg = selector.Config(self.document)
        self.step()
        self.assertIn(STANDBY, self.probed)
        # Keepalive возвращён: настройки пути несут его и без режима.
        self.assertIn((STANDBY, False), self.keepalive)
        self.assertEqual(self.cfg.keepalive(STANDBY), 25)
        self.assertFalse(self.entry()["cold"])
        self.assertEqual(self.closed[-1], [])
        self.assertFalse(selector.read_state(self.cfg)["closed"])
        self.assertEqual((self.dir / "run" / "resting").read_text(encoding="utf-8"), "")
        self.probed.clear()
        self.steps(4)
        self.assertEqual(self.probed.count(STANDBY), 4)


class PlainColdTests(ColdMixin, SelectorCase):
    """Без запасного транспорта: закрываемый адрес берётся из настроек пути."""

    def setUp(self) -> None:
        super().setUp()
        self.document = {
            "paths": [
                {"name": "primary", "label": "основной EXIT", "interface": "awg3",
                 "tunnel_address": "10.77.0.2", "peer_tunnel_address": "10.77.0.1",
                 "server_address": PRIMARY_ADDRESS, "endpoint": f"{PRIMARY_ADDRESS}:51820",
                 "keepalive": 25},
                {"name": "standby", "label": "резервный EXIT", "interface": "awg4",
                 "tunnel_address": "10.78.0.2", "peer_tunnel_address": "10.78.0.1",
                 "server_address": STANDBY_ADDRESS, "endpoint": f"{STANDBY_ADDRESS}:51821",
                 "keepalive": 25},
            ],
            "probe_targets": [["192.0.2.1", 443], ["192.0.2.2", 443], ["192.0.2.3", 443]],
            "probe_quorum": 2,
            "probe_timeout_seconds": 1,
            "fail_threshold": 3,
            "failback_seconds": 900,
            "table": 100,
            "state_dir": str(self.dir / "run"),
            "mode_file": str(self.dir / "lib" / "mode"),
            "hold_file": str(self.dir / "deploy.active"),
            "liveness_port": PORT,
            "cold_standby": True,
        }
        self.cfg = selector.Config(self.document)
        self.install_cold()
        self.closed: list[list[list[str]]] = []
        self.now = 200_000

        def sync(cfg, state: dict) -> bool:
            self.closed.append(selector.closed_transport_rules(cfg, state))
            return True

        patcher = mock.patch.object(selector, "sync_transport_firewall", sync)
        patcher.start()
        self.addCleanup(patcher.stop)

    def steps(self, count: int) -> dict:
        state: dict = {}
        for _ in range(count):
            self.now += 10
            state = selector.tick(self.cfg, self.now)
        return state

    def test_tunnel_is_closed_by_its_own_address_and_port(self) -> None:
        self.assertEqual(self.cfg.problems, [])
        self.steps(4)
        self.assertEqual(
            self.closed[-1],
            [
                ["-s", STANDBY_ADDRESS, "-p", "udp", "--sport", "51821", "-j", "DROP"],
                ["-d", STANDBY_ADDRESS, "-p", "udp", "--dport", "51821", "-j", "DROP"],
            ],
        )
        self.assertEqual(self.probed.count(STANDBY), 1)

    def test_window_without_the_fallback_transport_is_a_minute(self) -> None:
        self.assertEqual(selector.cold_window(self.cfg, STANDBY), 60)
        self.steps(4)
        self.reach[STANDBY] = 0
        self.probed.clear()
        self.steps(722 + 6)
        self.assertEqual(self.probed.count(STANDBY), 6)

    def test_failover_and_return_work_without_the_fallback_transport(self) -> None:
        self.steps(4)
        self.reach[PRIMARY] = 0
        state = self.steps(3)
        self.assertEqual(state["active"], STANDBY)
        self.reach[PRIMARY] = 3
        for _ in range(200):
            state = self.steps(1)
            if state["active"] == PRIMARY:
                break
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, ["awg4", "awg3"])


class ConfigTests(unittest.TestCase):
    def document(self, **extra: object) -> dict:
        document = {
            "paths": [
                {"name": "primary", "interface": "awg3", "server_address": PRIMARY_ADDRESS,
                 "endpoint": f"{PRIMARY_ADDRESS}:443"},
                {"name": "standby", "interface": "awg4", "server_address": STANDBY_ADDRESS,
                 "endpoint": f"{STANDBY_ADDRESS}:443"},
            ],
            "probe_targets": [["192.0.2.1", 443]],
            "probe_quorum": 1,
            "probe_timeout_seconds": 1,
            "fail_threshold": 3,
            "failback_seconds": 900,
            "table": 100,
            "state_dir": "/run/x",
            "mode_file": "/var/lib/x/mode",
            "liveness_port": PORT,
            "cold_standby": True,
        }
        document.update(extra)
        return document

    def test_mode_is_off_unless_the_settings_ask_for_it(self) -> None:
        document = self.document()
        del document["cold_standby"]
        cfg = selector.Config(document)
        self.assertFalse(cfg.cold_standby)
        self.assertEqual(cfg.problems, [])
        self.assertTrue(selector.Config(self.document()).cold_standby)

    def test_wrong_delays_switch_only_this_mode_off(self) -> None:
        for wrong in ([540, 180], [10, 20], "180", [180], None):
            cfg = selector.Config(self.document(cold_heartbeat_seconds=wrong)
                                  if wrong is not None else self.document(cold_check_seconds=[60, 90]))
            self.assertFalse(cfg.cold_standby, wrong)
            self.assertEqual(
                cfg.problems, ["сроки холодного резерва заданы неверно: холодный резерв выключен"]
            )

    def test_mode_needs_the_address_check_and_the_tunnel_address(self) -> None:
        without_port = self.document()
        del without_port["liveness_port"]
        without_endpoint = self.document()
        del without_endpoint["paths"][1]["endpoint"]
        for document in (without_port, without_endpoint):
            cfg = selector.Config(document)
            self.assertFalse(cfg.cold_standby)
            self.assertEqual(len(cfg.problems), 1)
            self.assertIn("холодный резерв выключен", cfg.problems[0])

    def test_keepalive_of_the_tunnel_follows_its_state(self) -> None:
        document = self.document()
        document["paths"][1]["keepalive"] = 25
        cfg = selector.Config(document)
        commands: list[list[str]] = []
        current = {"value": "25"}
        with mock.patch.object(selector, "interface_exists", return_value=True), \
                mock.patch.object(selector, "tunnel_keepalive", side_effect=lambda *_a: ("KEY=", current["value"])), \
                mock.patch.object(selector, "run_quiet", side_effect=lambda argv, **_k: commands.append(argv) or 0):
            selector.ensure_keepalive(cfg, STANDBY, True)
            current["value"] = "off"
            selector.ensure_keepalive(cfg, STANDBY, True)
            selector.ensure_keepalive(cfg, STANDBY, False)
            # У пути без keepalive в настройках переключатель его не трогает.
            selector.ensure_keepalive(cfg, PRIMARY, True)
        self.assertEqual(
            commands,
            [
                ["awg", "set", "awg4", "peer", "KEY=", "persistent-keepalive", "0"],
                ["awg", "set", "awg4", "peer", "KEY=", "persistent-keepalive", "25"],
            ],
        )

    def test_keepalive_is_read_from_the_interface(self) -> None:
        cfg = selector.Config(self.document())
        answer = mock.Mock(stdout="KEY=\toff\n")
        with mock.patch.object(selector.subprocess, "run", return_value=answer) as run:
            self.assertEqual(selector.tunnel_keepalive(cfg, STANDBY), ("KEY=", "off"))
        self.assertEqual(run.call_args.args[0], ["awg", "show", "awg4", "persistent-keepalive"])

    def test_delay_grows_while_the_path_does_not_answer(self) -> None:
        cfg = selector.Config(self.document())
        with mock.patch.object(selector, "spread", side_effect=lambda low, _high: low):
            state = selector.empty_state()
            entry = state["paths"][STANDBY]
            self.assertEqual(selector.next_check_delay(cfg, state, STANDBY, 1000), 0, "путь ещё не проверялся")
            entry.update(reached=3, fail=0)
            self.assertEqual(selector.next_check_delay(cfg, state, STANDBY, 1000), 7200)
            entry.update(reached=0, fail=5)
            delays = []
            for failures in range(7):
                entry["check_failures"] = failures
                delays.append(selector.next_check_delay(cfg, state, STANDBY, 1000))
        self.assertEqual(delays, [120, 900, 1800, 3600, 7200, 7200, 7200])


class RoleTests(unittest.TestCase):
    ADDRESSES = {
        "security_interserver_peer_ipv4": "192.0.2.20",
        "entry_exit_endpoint": "192.0.2.20:39745",
        "entry_standby_exit_public_ipv4": "198.51.100.7",
        "entry_standby_exit_endpoint": "198.51.100.7:39745",
        "entry_exit_persistent_keepalive": 25,
        "entry_standby_exit_persistent_keepalive": 25,
    }

    def variables(self, **extra: object) -> dict:
        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        return dict(
            {key: value for key, value in defaults.items() if "{{" not in str(value)},
            entry_exit_interface="awg3",
            entry_exit_tunnel_address="10.77.0.2/32",
            awg3_peer_tunnel_address="10.77.0.1",
            entry_standby_exit_interface="awg4",
            entry_standby_exit_tunnel_address="10.78.0.2/32",
            entry_standby_exit_peer_tunnel_address="10.78.0.1",
            entry_exit_table=100,
            entry_exit_path_state_dir="/run/kalimera-exit-path",
            **dict(self.ADDRESSES, **extra),
        )

    def render(self, **extra: object) -> dict:
        from test_fallback_transport import render

        return json.loads(render(SELECTOR_ROLE / "templates" / "config.json.j2", **self.variables(**extra)))

    def test_mode_is_on_until_it_is_switched_off(self) -> None:
        # Режим действует сам на каждом каскаде с резервным EXIT.
        self.assertIs(self.variables()["entry_exit_path_cold_standby"], True)
        self.assertIs(self.render()["cold_standby"], True)
        document = self.render(entry_exit_path_cold_standby=False)
        self.assertNotIn("cold_standby", document)
        for path in document["paths"]:
            self.assertNotIn("endpoint", path)
            # Keepalive передаётся всегда: после выключения режима переключатель
            # возвращает его туннелю, который был закрыт.
            self.assertEqual(path["keepalive"], 25)
        self.assertFalse(selector.Config(document).cold_standby)
        self.assertNotIn("keepalive", self.render(awg3_transit_enabled=True)["paths"][0])

    def test_role_passes_what_the_program_needs(self) -> None:
        document = self.render()
        self.assertIs(document["cold_standby"], True)
        self.assertEqual(document["cold_heartbeat_seconds"], [180, 540])
        self.assertEqual(document["cold_check_seconds"], [7200, 21600])
        self.assertEqual(
            [(path["endpoint"], path["keepalive"]) for path in document["paths"]],
            [("192.0.2.20:39745", 25), ("198.51.100.7:39745", 25)],
        )
        cfg = selector.Config(document)
        self.assertEqual(cfg.problems, [])
        self.assertTrue(cfg.cold_standby)
        self.assertFalse(cfg.dns_both_exits)
        with_transport = selector.Config(self.render(transit_tls_enabled=True))
        self.assertTrue(with_transport.cold_standby)
        self.assertEqual(with_transport.direct_endpoint(STANDBY), "198.51.100.7:39745")

    def test_without_the_address_check_or_the_kernel_engine_both_tunnels_stay_open(self) -> None:
        # Режим действует сам, поэтому там, где он невозможен, deploy не
        # останавливается: туннели работают постоянно, как раньше.
        for extra in (
            {"security_liveness_enabled": False},
            {"entry_exit_path_diagnosis_enabled": False},
            {"awg3_transit_enabled": True},
            {"entry_standby_exit_endpoint": ""},
            {"security_interserver_peer_ipv4": ""},
        ):
            document = self.render(**extra)
            self.assertNotIn("cold_standby", document, extra)
            self.assertFalse(selector.Config(document).cold_standby)
            self.assertEqual(selector.Config(document).problems, [])
        tasks = yaml.safe_load((SELECTOR_ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        check = next(item for item in tasks if item["name"] == "Проверка параметров холодного резерва")
        conditions = check["ansible.builtin.assert"]["that"]
        for expected in (
            "entry_exit_path_cold_heartbeat_seconds | length == 2",
            "entry_exit_path_cold_heartbeat_seconds[0] | int >= 30",
            "entry_exit_path_cold_check_seconds[0] | int >= 600",
            "entry_exit_path_cold_check_seconds[0] | int <= entry_exit_path_cold_check_seconds[1] | int",
        ):
            self.assertIn(expected, conditions)
        # Сроки проверяются только там, где режим действует.
        for expected in (
            "entry_exit_path_cold_standby | default(true) | bool",
            "security_liveness_enabled | default(true) | bool",
            "not (awg3_transit_enabled | default(false) | bool)",
        ):
            self.assertIn(expected, check["when"])

    def test_disconnecting_the_standby_removes_the_rules_that_closed_a_tunnel(self) -> None:
        # Отдыхать мог и основной путь: с правилами его туннель остался бы закрыт.
        tasks = yaml.safe_load((SELECTOR_ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        names = [item["name"] for item in tasks]
        removal = "Удаление цепочки, которой переключатель закрывал туннель на ENTRY"
        self.assertLess(names.index("Остановка таймера отключённого переключателя путей EXIT"),
                        names.index(removal))
        task = tasks[names.index(removal)]
        self.assertIn('iptables -w 10 -X "$chain"', task["ansible.builtin.shell"])
        self.assertIn("not (entry_standby_exit_enabled | default(false) | bool)", task["when"])

    def test_resolver_of_the_resting_path_is_not_a_forwarder(self) -> None:
        template = (ROOT / "roles" / "entry_dns" / "templates" / "90-awg-dot.conf.j2").read_text(encoding="utf-8")
        self.assertIn("and not ((entry_exit_path_cold_standby | default(true) | bool)", template)

    def test_health_checks_do_not_wait_for_a_handshake_of_a_closed_tunnel(self) -> None:
        text = HEALTH.read_text(encoding="utf-8")
        # ENTRY: путь, который отдыхает и на последней проверке отвечал.
        self.assertIn("handshake_recent_or_resting() {", text)
        # Карантин адреса действует и без холодного резерва: список отдыхающих читается
        # всегда, когда есть второй EXIT.
        self.assertIn(
            "check 'свежий handshake ENTRY–EXIT' handshake_recent_or_resting {{ entry_exit_interface | quote }} 180",
            text,
        )
        self.assertIn(
            "{% set health_entry_rest = awg_node_role == 'entry' and (entry_standby_exit_enabled | default(false) | bool) %}",
            text,
        )
        # EXIT: самый долгий перерыв между проверками туннеля и ещё час.
        self.assertIn(
            "handshake_recent_or_awaited {{ exit_awg_interface | quote }} "
            "{{ (entry_exit_path_cold_check_seconds | default([7200, 21600]))[1] | int + 3600 }}",
            text,
        )
        # На EXIT переменных ENTRY нет: о резервном сервере он узнаёт по числу
        # серверов EXIT в inventory. Единственный EXIT ждёт свежего рукопожатия.
        self.assertIn("(groups | default({})).get('exit', []) | length", text)
        self.assertIn("and ((health_exit_count > 1) if awg_node_role == 'exit'", text)
        self.assertIn("(entry_exit_path_cold_standby | default(true) | bool)", text)

    def test_cascade_check_opens_the_resting_tunnel_for_its_probes(self) -> None:
        text = REPORT.read_text(encoding="utf-8")
        self.assertIn("readonly cold_path_opener=", text)
        opener = text.index('"$cold_path_opener" check --hold 180')
        self.assertLess(opener, text.index("            check_tunnel\n"))


class HealthFunctionTests(unittest.TestCase):
    """Функции awg-health для холодного резерва выполняются настоящим bash."""

    def run_bash(self, script: str) -> int:
        import shutil
        import subprocess

        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("нужен bash")
        return subprocess.run([bash, "-c", script], check=False, capture_output=True).returncode

    def function(self, name: str) -> str:
        text = HEALTH.read_text(encoding="utf-8")
        start = text.index(f"{name}() {{")
        return text[start:text.index("\n}\n", start) + 3]

    def test_entry_accepts_a_resting_tunnel_and_only_it(self) -> None:
        import tempfile

        body = self.function("handshake_recent_or_resting")
        with tempfile.TemporaryDirectory() as folder:
            resting = Path(folder) / "resting"
            resting.write_text("awg4\n", encoding="utf-8")
            body = body.replace(
                "{{ ((entry_exit_path_state_dir | default('/run/kalimera-exit-path')) ~ '/resting') | quote }}",
                f"'{resting.as_posix()}'",
            )
            self.assertNotIn("{{", body)
            prelude = "handshake_recent() { return 1; }\n" + body
            self.assertEqual(self.run_bash(prelude + "handshake_recent_or_resting awg4 180"), 0)
            self.assertEqual(self.run_bash(prelude + "handshake_recent_or_resting awg3 180"), 1)
            self.assertEqual(self.run_bash(prelude + "handshake_recent_or_resting awg 180"), 1)
            fresh = "handshake_recent() { return 0; }\n" + body
            self.assertEqual(self.run_bash(fresh + "handshake_recent_or_resting awg3 180"), 0)

    def test_exit_waits_for_the_first_check_after_the_interface_started(self) -> None:
        body = self.function("handshake_recent_or_awaited")
        self.assertNotIn("{{", body)

        def run(handshake: int, started_seconds: int | str, uptime: int) -> int:
            started = started_seconds if isinstance(started_seconds, str) else started_seconds * 1_000_000
            prelude = (
                f"handshake_recent() {{ return {handshake}; }}\n"
                f"systemctl() {{ printf '%s\\n' '{started}'; }}\n"
                f"awk() {{ printf '%s\\n' '{uptime}'; }}\n"
            )
            return self.run_bash(prelude + body + "handshake_recent_or_awaited awg0 25200 awg-quick@awg0.service")

        self.assertEqual(run(0, 100, 900_000), 0, "рукопожатие свежее")
        self.assertEqual(run(1, 100, 20_000), 0, "интерфейс запущен недавно, проверки ещё не было")
        self.assertEqual(run(1, 100, 100 + 25_201), 1, "проверка туннеля просрочена")
        self.assertEqual(run(1, "", 500), 1, "служба не запущена")
        self.assertEqual(run(1, 0, 500), 1)


class InstallerColdTests(InstallerCase):
    def switch(self, enabled: bool) -> bool:
        with mock.patch("builtins.print"):
            return deploy.set_cold_standby(self.production, enabled)

    def test_mode_needs_a_standby_exit(self) -> None:
        before = self.all_path.read_text(encoding="utf-8")
        with self.assertRaises(SystemExit) as stopped:
            self.switch(True)
        self.assertIn("--enable-standby-exit", str(stopped.exception))
        self.assertEqual(self.all_path.read_text(encoding="utf-8"), before)

    def test_mode_is_on_by_itself_and_switching_it_off_is_one_variable(self) -> None:
        self.enable()
        before = deploy.load_yaml(self.all_path)
        entry = deploy.load_yaml(self.entry_path)
        # Резервный EXIT подключён: режим уже действует, записывать нечего.
        self.assertNotIn("entry_exit_path_cold_standby", before)
        self.assertTrue(deploy.cold_standby_wanted(before))
        self.assertFalse(self.switch(True), "включать нечего")
        self.assertEqual(deploy.load_yaml(self.all_path), before)
        self.assertTrue(self.switch(False))
        # Переменная общая: по ней awg-health на EXIT судит о рукопожатии.
        self.assertIs(deploy.load_yaml(self.all_path)["entry_exit_path_cold_standby"], False)
        self.assertEqual(deploy.load_yaml(self.entry_path), entry)
        self.assertFalse(self.switch(False), "повторное выключение ничего не меняет")
        self.assertTrue(self.switch(True))
        self.assertEqual(deploy.load_yaml(self.all_path), before)

    def test_mode_needs_the_kernel_engine_and_the_address_check(self) -> None:
        self.enable()
        entry = deploy.load_yaml(self.entry_path)
        deploy.yaml_write(self.entry_path, dict(entry, awg3_transit_enabled=True))
        with self.assertRaises(SystemExit) as stopped:
            self.switch(True)
        self.assertIn("kernel-движком", str(stopped.exception))
        deploy.yaml_write(self.entry_path, entry)
        all_vars = deploy.load_yaml(self.all_path)
        deploy.yaml_write(self.all_path, dict(all_vars, security_liveness_enabled=False))
        with self.assertRaises(SystemExit) as stopped:
            self.switch(True)
        self.assertIn("security_liveness_enabled", str(stopped.exception))
        self.assertNotIn("entry_exit_path_cold_standby", deploy.load_yaml(self.all_path))

    def test_refusal_goes_away_with_the_standby_exit(self) -> None:
        # Новый резервный сервер подключается снова с холодным резервом.
        self.enable()
        self.switch(False)
        self.assertTrue(self.disable())
        self.assertNotIn("entry_exit_path_cold_standby", deploy.load_yaml(self.all_path))

    def test_admin_gateway_allows_both_commands_and_the_check(self) -> None:
        gateway = (
            ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
        ).read_text(encoding="utf-8")
        self.assertIn("'--resume --enable-cold-standby'|'--resume --disable-cold-standby'|", gateway)
        self.assertIn("--enable-cold-standby, --disable-cold-standby,", gateway)
        self.assertIn("transport-drill, speed, check, warp [off|advise|act], quarantine [ПУТЬ|off]; ПУТЬ - primary, "
                      "standby или third'", gateway)

    def test_flags_work_only_with_resume_and_one_at_a_time(self) -> None:
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn('("--enable-cold-standby", args.enable_cold_standby),', source)
        self.assertIn('("--disable-cold-standby", args.disable_cold_standby),', source)
        self.assertIn(
            'parser.error("--enable-cold-standby и --disable-cold-standby нельзя указывать вместе")', source
        )
        self.assertIn("выключен · --enable-cold-standby", source)
        self.assertIn("нет · действует вместе с резервным EXIT", source)

    def test_clean_install_has_the_mode_without_a_question(self) -> None:
        with mock.patch.object(deploy, "prompt_bool", side_effect=[True, False, False, True, False, False]) as asked, \
                mock.patch.object(deploy, "ask_install_standby_exit", return_value=object()), \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            result = deploy.ask_install_resilience("exit.invalid", {22}, set(), True)
        self.assertTrue(result.cold_standby)
        # Последние вопросы мастера - обратная проверка и выход через WARP, перед
        # ними - общий о функциях.
        self.assertIn("холодный резерв", asked.call_args_list[-3].args[0])

    def test_clean_install_writes_only_a_refusal(self) -> None:
        # Отказаться можно в подробных вопросах мастера.
        # После холодного резерва - выбор самого быстрого пути.
        # После запасного транспорта - третий EXIT (нет).
        answers = [True, False, False, False, True, True, True, False, True, False, False]
        with mock.patch.object(deploy, "prompt_bool", side_effect=answers) as asked, \
                mock.patch.object(deploy, "ask_install_standby_exit", return_value=object()), \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            result = deploy.ask_install_resilience("exit.invalid", {22}, set(), True)
        self.assertFalse(result.cold_standby)
        self.assertTrue(result.fastest_path)
        self.assertTrue(asked.call_args_list[-4].args[0].startswith("Холодный резерв"))
        self.assertEqual(asked.call_args_list[-3].args[0], deploy.FASTEST_PATH_QUESTION)
        self.enable()
        calls: list[bool] = []
        with mock.patch.object(deploy, "enable_standby_exit"), \
                mock.patch.object(deploy, "ensure_runtime_secret_material"), \
                mock.patch.object(deploy, "ensure_admin_account_material"), \
                mock.patch.object(deploy, "set_loss_switch"), \
                mock.patch.object(deploy, "set_dns_via_exit"), \
                mock.patch.object(deploy, "set_fastest_path") as fastest, \
                mock.patch.object(deploy, "set_cold_standby",
                                  side_effect=lambda _inventory, enabled: calls.append(enabled)):
            deploy.apply_install_resilience(self.production, self.vault_password, self.root, result)
            self.assertEqual(calls, [False])
            fastest.assert_called_once_with(self.production, True)
            deploy.apply_install_resilience(
                self.production, self.vault_password, self.root, result._replace(cold_standby=True)
            )
        self.assertEqual(calls, [False], "согласие не записывается: режим действует сам")


if __name__ == "__main__":
    unittest.main()
