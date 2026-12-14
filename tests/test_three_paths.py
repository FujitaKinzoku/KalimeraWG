"""Три пути до EXIT: основной и два резерва.

Переключатель путей хранит пути списком. Каскад с двумя путями ведёт себя как
раньше: это проверяют прежние наборы. Здесь - то, что появляется с третьим
путём: порядок резервов, отказ первого резерва, холодный резерв для двух
отдыхающих путей сразу, учение и плановые работы, когда уйти можно в две
стороны, и имена путей в командах.
"""

from __future__ import annotations

import argparse
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from test_cold_standby import ColdMixin
from test_path_diagnosis import PORT, PRIMARY_ADDRESS, STANDBY_ADDRESS
from test_standby_exit import PRIMARY, STANDBY, SelectorCase, selector
from test_transport_selector import TransportCase, path_document

THIRD = selector.THIRD
THIRD_ADDRESS = "198.51.100.3"


def plain_paths(names: tuple[str, ...] = (PRIMARY, STANDBY, THIRD)) -> list[dict]:
    known = {
        PRIMARY: {"name": "primary", "label": "основной EXIT", "interface": "awg3",
                  "tunnel_address": "10.77.0.2", "peer_tunnel_address": "10.77.0.1"},
        STANDBY: {"name": "standby", "label": "резервный EXIT", "interface": "awg4",
                  "tunnel_address": "10.78.0.2", "peer_tunnel_address": "10.78.0.1"},
        THIRD: {"name": "third", "label": "третий EXIT", "interface": "awg5",
                "tunnel_address": "10.79.0.2", "peer_tunnel_address": "10.79.0.1"},
    }
    return [dict(known[name]) for name in names]


def plain_document(directory: Path, names: tuple[str, ...] = (PRIMARY, STANDBY, THIRD)) -> dict:
    return {
        "paths": plain_paths(names),
        "probe_targets": [["192.0.2.1", 443], ["192.0.2.2", 443], ["192.0.2.3", 443]],
        "probe_quorum": 2,
        "probe_timeout_seconds": 1,
        "fail_threshold": 3,
        "failback_seconds": 900,
        "drill_seconds": 300,
        "table": 100,
        "state_dir": str(directory / "run"),
        "mode_file": str(directory / "lib" / "mode"),
        "hold_file": str(directory / "deploy.active"),
        "dns_via_exit": True,
    }


class ThreeCase(SelectorCase):
    """Три пути без холодного резерва и запасного транспорта."""

    def setUp(self) -> None:
        super().setUp()
        self.document = plain_document(self.dir)
        self.cfg = selector.Config(self.document)
        self.reach[THIRD] = 3
        self.slow[THIRD] = 0

    def state(self) -> dict:
        return selector.read_state(self.cfg)

    def rows(self, now: int) -> list[tuple[str, str]]:
        return selector.report_rows(self.cfg, self.state(), selector.read_mode(self.cfg), now)

    def command(self, handler, now: int, **arguments) -> tuple[int, str, str]:
        """Выполнить команду переключателя в заданный момент; код, вывод и ошибки."""
        clock = iter(range(0, 100_000, 10))
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"), \
                redirect_stdout(output), redirect_stderr(errors):
            code = handler(self.cfg, argparse.Namespace(**arguments))
        return code, output.getvalue(), errors.getvalue()


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_three_paths_keep_their_order(self) -> None:
        document = plain_document(self.dir)
        # Порядок путей задаёт программа, а не порядок строк в настройках.
        document["paths"].reverse()
        cfg = selector.Config(document)
        self.assertEqual(cfg.names, (PRIMARY, STANDBY, THIRD))
        self.assertEqual((cfg.preferred, cfg.reserve, cfg.reserves), (PRIMARY, STANDBY, [STANDBY, THIRD]))
        self.assertEqual(cfg.others(STANDBY), [PRIMARY, THIRD])
        self.assertEqual(cfg.label(THIRD), "третий EXIT")
        self.assertEqual(cfg.interface(THIRD), "awg5")

    def test_reserve_roles_follow_the_preferred_path(self) -> None:
        cfg = selector.Config(plain_document(self.dir))
        cfg.preferred = THIRD
        self.assertEqual((cfg.reserve, cfg.reserves), (PRIMARY, [PRIMARY, STANDBY]))

    def test_cascade_with_the_primary_and_the_third_exit_only(self) -> None:
        # Резервный EXIT отключён, третий остался: путей два, и они называются
        # своими именами.
        cfg = selector.Config(plain_document(self.dir, (PRIMARY, THIRD)))
        self.assertEqual(cfg.names, (PRIMARY, THIRD))
        self.assertEqual(cfg.reserve, THIRD)
        self.assertEqual(sorted(selector.read_state(cfg)["paths"]), [PRIMARY, THIRD])

    def test_wrong_sets_of_paths_are_refused(self) -> None:
        for names, expected in (
            ((STANDBY, THIRD), "нужны основной путь primary"),
            ((PRIMARY,), "нужны основной путь primary"),
        ):
            with self.subTest(names=names), self.assertRaisesRegex(ValueError, expected):
                selector.Config(plain_document(self.dir, names))
        twice = plain_document(self.dir)
        twice["paths"].append(dict(twice["paths"][1]))
        with self.assertRaisesRegex(ValueError, "путь задан дважды: standby"):
            selector.Config(twice)
        unknown = plain_document(self.dir)
        unknown["paths"][2]["name"] = "fourth"
        with self.assertRaisesRegex(ValueError, "неизвестный путь: fourth"):
            selector.Config(unknown)

    def test_state_of_a_removed_path_starts_anew(self) -> None:
        three = selector.Config(plain_document(self.dir))
        state = selector.read_state(three)
        state.update({"active": THIRD, "since": 500, "reason": "учение"})
        selector.write_state(three, state)
        self.assertEqual(selector.read_state(three)["active"], THIRD)
        # Третий сервер отключён: трафик не может «идти» через путь, которого нет.
        two = selector.Config(plain_document(self.dir, (PRIMARY, STANDBY)))
        fresh = selector.read_state(two)
        self.assertEqual(fresh["active"], PRIMARY)
        self.assertEqual(sorted(fresh["paths"]), [PRIMARY, STANDBY])
        self.assertEqual(fresh["since"], 0)

    def test_removed_path_keeps_its_name_in_old_records(self) -> None:
        two = selector.Config(plain_document(self.dir, (PRIMARY, STANDBY)))
        self.assertEqual(two.label(THIRD), "третий EXIT")
        episode = {"path": THIRD, "started": 1000, "ended": 1600, "codes": ["server"]}
        self.assertIn("третий EXIT: не отвечал 10 мин", selector.episode_text(two, episode, 2000))

    def test_marks_naming_a_path_outside_the_cascade_do_not_act(self) -> None:
        two = selector.Config(plain_document(self.dir, (PRIMARY, STANDBY)))
        two.mode_file.parent.mkdir(parents=True)
        two.mode_file.write_text("third\n", encoding="utf-8")
        two.prefer_file.write_text("third\n", encoding="utf-8")
        two.works_file.write_text("third 2000\n", encoding="utf-8")
        self.assertEqual(selector.read_mode(two), "auto")
        self.assertEqual(selector.read_prefer(two), PRIMARY)
        self.assertEqual(selector.read_works(two, 1000), ("", 0))
        three = selector.Config(plain_document(self.dir))
        self.assertEqual(selector.read_mode(three), THIRD)
        self.assertEqual(selector.read_prefer(three), THIRD)
        self.assertEqual(selector.read_works(three, 1000), (THIRD, 2000))


class DecisionTests(ThreeCase):
    def test_healthy_cascade_stays_on_the_primary(self) -> None:
        state = self.run_ticks(1000, 5)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])
        self.assertEqual(sorted(state["paths"]), [PRIMARY, STANDBY, THIRD])
        text = "\n".join(selector.status_lines(self.cfg, state, "auto", 1045))
        for line in ("основной EXIT (awg3): отвечает", "резервный EXIT (awg4): отвечает",
                     "третий EXIT (awg5): отвечает"):
            self.assertIn(line, text)
        self.assertEqual(
            self.rows(1045),
            [
                ("OK", "основной EXIT: отвечает 3 из 3 проверочных адресов"),
                ("OK", "резервный EXIT: отвечает 3 из 3 проверочных адресов"),
                ("OK", "третий EXIT: отвечает 3 из 3 проверочных адресов"),
                ("OK", "зарубежный трафик идёт через основной EXIT"),
            ],
        )
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=99)
        screen = "\n".join(selector.status_screen(self.cfg, state, "auto", 1045, ui))
        self.assertIn("ТРЕТИЙ EXIT · awg5", screen)

    def test_failure_moves_the_traffic_to_the_first_reserve(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[PRIMARY] = 0
        state = self.run_ticks(1020, 3)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["reason"], "основной путь не отвечает")
        self.assertEqual(self.routes, ["awg4"])
        self.assertEqual(self.flushed, [PRIMARY])

    def test_dead_first_reserve_is_skipped(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[STANDBY] = 0
        self.reach[PRIMARY] = 0
        state = self.run_ticks(1020, 3)
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(state["reason"], "основной путь не отвечает")
        self.assertEqual(self.routes, ["awg5"])

    def test_failed_reserve_hands_the_traffic_to_the_other_reserve(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[PRIMARY] = 0
        self.assertEqual(self.run_ticks(1020, 3)["active"], STANDBY)
        # Основной всё ещё не отвечает, теперь отказал и резервный.
        self.reach[STANDBY] = 0
        state = self.run_ticks(1050, 3)
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(state["reason"], "резервный путь не отвечает")
        self.assertEqual(self.routes, ["awg4", "awg5"])

    def test_failed_reserve_returns_the_traffic_to_a_healthy_usual_path_first(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[PRIMARY] = 0
        self.run_ticks(1020, 3)
        self.reach[PRIMARY] = 3
        self.run_ticks(1050, 2)
        self.reach[STANDBY] = 0
        state = self.run_ticks(1070, 3)
        self.assertEqual(state["active"], PRIMARY, "обычный путь отвечает: трафик идёт на него, а не на третий")

    def test_traffic_returns_only_to_the_usual_path(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[PRIMARY] = 0
        self.reach[STANDBY] = 0
        self.assertEqual(self.run_ticks(1020, 3)["active"], THIRD)
        # Первый резерв вернулся: на него трафик не переходит, возвращаются только
        # на обычный путь.
        self.reach[STANDBY] = 3
        state = self.run_ticks(1050, 120)
        self.assertEqual(state["active"], THIRD)
        self.reach[PRIMARY] = 3
        state = self.run_ticks(2250, 90)
        self.assertEqual(state["active"], THIRD, "пятнадцать минут ещё не прошли")
        state = self.run_ticks(3150, 2)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["reason"], selector.REASON_FAILBACK)

    def test_route_stays_when_no_other_path_answers(self) -> None:
        self.run_ticks(1000, 2)
        for name in (PRIMARY, STANDBY, THIRD):
            self.reach[name] = 0
        state = self.run_ticks(1020, 6)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])

    def test_third_path_can_be_pinned(self) -> None:
        self.run_ticks(1000, 2)
        selector.write_mode(self.cfg, THIRD)
        state = selector.tick(self.cfg, 1020)
        self.assertEqual((state["active"], state["reason"]), (THIRD, "закреплён командой exit-path use"))
        self.reach[THIRD] = 0
        self.assertEqual(self.run_ticks(1030, 5)["active"], THIRD, "закреплённый путь не меняется")
        self.assertIn(("WARN", "путь закреплён вручную: третий EXIT; автоматика: exit-path auto"), self.rows(1075))

    def test_preferring_the_third_path_turns_the_others_into_reserves(self) -> None:
        self.run_ticks(1000, 3)
        code, output, _errors = self.command(selector.command_prefer, 1030, path=THIRD)
        self.assertEqual(code, 0)
        self.assertIn("остальные серверы теперь резерв", output)
        self.assertIn("Вернуть: exit-path prefer primary", output)
        self.assertIn("Трафик переведён на него", output)
        state = self.state()
        self.assertEqual(state["active"], THIRD)
        self.assertEqual((self.cfg.preferred, self.cfg.reserves), (THIRD, [PRIMARY, STANDBY]))
        # Предпочитаемый путь отказал: трафик уходит на первый резерв - основной.
        self.reach[THIRD] = 0
        state = self.run_ticks(1040, 3)
        self.assertEqual((state["active"], state["reason"]), (PRIMARY, "третий путь не отвечает"))
        self.assertIn(("INFO", "предпочитаемый путь: третий EXIT (exit-path prefer third)"), self.rows(1065))

    def test_prefer_offers_to_return_to_the_previous_choice(self) -> None:
        self.run_ticks(1000, 3)
        self.command(selector.command_prefer, 1030, path=STANDBY)
        # Первым резервом после этой команды станет основной, а вернуть нужно
        # прежний выбор - резервный.
        code, output, _errors = self.command(selector.command_prefer, 1040, path=THIRD)
        self.assertEqual(code, 0)
        self.assertIn("Вернуть: exit-path prefer standby", output)
        self.assertEqual(self.cfg.reserves, [PRIMARY, STANDBY])

    def test_lossy_usual_path_gives_way_to_the_clean_reserve(self) -> None:
        self.document.update(
            loss_switch_percent=5, loss_switch_minutes=10, loss_clean_percent=1, loss_return_minutes=30
        )
        self.cfg = selector.Config(self.document)
        # Основной и резервный теряют пакеты, третий чист: уходить есть куда.
        self.slow[PRIMARY] = 1
        self.slow[STANDBY] = 1
        state = self.run_ticks(1200, 70)
        self.assertEqual(state["active"], THIRD)
        self.assertIn("основной путь теряет пакеты", state["reason"])


class WorksTests(ThreeCase):
    def test_works_send_the_traffic_to_the_first_free_path(self) -> None:
        self.run_ticks(1000, 3)
        selector.write_works(self.cfg, PRIMARY, 1030 + 3600)
        state = selector.tick(self.cfg, 1030)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["reason"], "плановые работы: основной EXIT")

    def test_failure_during_works_prefers_the_other_free_path(self) -> None:
        self.run_ticks(1000, 3)
        selector.write_works(self.cfg, PRIMARY, 1030 + 3600)
        selector.tick(self.cfg, 1030)
        # Основной под работами отвечает, но трафик на него - только когда больше
        # некуда: сначала третий.
        self.reach[STANDBY] = 0
        state = self.run_ticks(1040, 3)
        self.assertEqual((state["active"], state["reason"]), (THIRD, "резервный путь не отвечает"))

    def test_server_under_works_is_the_last_resort(self) -> None:
        self.run_ticks(1000, 3)
        selector.write_works(self.cfg, PRIMARY, 1030 + 3600)
        selector.tick(self.cfg, 1030)
        self.reach[STANDBY] = 0
        self.reach[THIRD] = 0
        state = self.run_ticks(1040, 3)
        self.assertEqual((state["active"], state["reason"]), (PRIMARY, "резервный путь не отвечает"))

    def test_works_on_a_reserve_keep_the_traffic_away_from_it(self) -> None:
        self.run_ticks(1000, 3)
        selector.write_works(self.cfg, STANDBY, 1030 + 3600)
        selector.tick(self.cfg, 1030)
        self.reach[PRIMARY] = 0
        state = self.run_ticks(1040, 3)
        self.assertEqual(state["active"], THIRD, "резервный под работами пропускается")

    def test_command_takes_the_traffic_to_a_path_that_answers(self) -> None:
        self.run_ticks(1000, 3)
        self.reach[STANDBY] = 0
        self.run_ticks(1030, 1)
        code, output, _errors = self.command(selector.command_works, 1040, path=PRIMARY, minutes=30)
        self.assertEqual(code, 0)
        self.assertEqual(self.state()["active"], THIRD)
        self.assertIn("Трафик переведён на третий EXIT", output)

    def test_command_refuses_when_no_other_path_answers(self) -> None:
        self.run_ticks(1000, 3)
        self.reach[STANDBY] = 0
        self.reach[THIRD] = 0
        self.run_ticks(1030, 1)
        code, _output, errors = self.command(selector.command_works, 1040, path=PRIMARY, minutes=30)
        self.assertEqual(code, 1)
        self.assertIn("другие пути сейчас не отвечают: увести трафик некуда", errors)
        self.assertEqual(selector.read_works(self.cfg, 1040), ("", 0))
        self.assertEqual(self.state()["active"], PRIMARY)

    def test_second_mark_is_refused_in_words_for_three_servers(self) -> None:
        self.run_ticks(1000, 3)
        selector.write_works(self.cfg, STANDBY, 1030 + 3600)
        code, _output, errors = self.command(selector.command_works, 1030, path=THIRD, minutes=30)
        self.assertEqual(code, 1)
        self.assertIn("Работы отмечаются на одном сервере за раз", errors)


class DrillTests(ThreeCase):
    def test_drill_goes_to_the_first_reserve_by_default(self) -> None:
        self.run_ticks(1000, 3)
        code, output, _errors = self.command(selector.command_drill, 1030, minutes=0)
        self.assertEqual(code, 0)
        self.assertIn("Трафик переведён на резервный EXIT", output)
        self.assertEqual(self.state()["active"], STANDBY)
        self.assertIn(("WARN", "идёт учебное переключение на резервный EXIT"), self.rows(1035))

    def test_drill_can_name_the_third_path(self) -> None:
        # Основной путь к учению отвечает давно, как на работающем каскаде.
        self.run_ticks(1000, 100)
        code, output, _errors = self.command(selector.command_drill, 2000, minutes=0, path=THIRD)
        self.assertEqual(code, 0)
        self.assertIn("Трафик переведён на третий EXIT", output)
        state = self.state()
        self.assertEqual((state["active"], state["reason"], state["drill_to"]), (THIRD, "учебное переключение", THIRD))
        self.assertIn(("WARN", "идёт учебное переключение на третий EXIT"), self.rows(2005))
        self.assertEqual(selector.tick(self.cfg, 2290)["active"], THIRD)
        # Учение кончилось: трафик возвращается на обычный путь, а не на первый резерв.
        state = selector.tick(self.cfg, 2300)
        self.assertEqual((state["active"], state["reason"]), (PRIMARY, selector.REASON_DRILL_END))
        self.assertEqual(self.routes, ["awg5", "awg3"])

    def test_drill_ends_when_its_path_stops_answering(self) -> None:
        self.run_ticks(1000, 3)
        self.command(selector.command_drill, 1030, minutes=0, path=THIRD)
        self.reach[THIRD] = 0
        state = self.run_ticks(1040, 3)
        self.assertEqual(state["active"], PRIMARY)

    def test_drill_to_the_usual_path_is_refused(self) -> None:
        self.run_ticks(1000, 3)
        code, _output, errors = self.command(selector.command_drill, 1030, minutes=0, path=PRIMARY)
        self.assertEqual(code, 1)
        self.assertIn("основной EXIT - обычный путь", errors)
        self.assertIn("exit-path drill standby", errors)
        self.assertEqual(self.state()["drill_until"], 0)

    def test_next_drill_without_a_name_forgets_the_previous_target(self) -> None:
        self.run_ticks(1000, 100)
        self.command(selector.command_drill, 2000, minutes=0, path=THIRD)
        self.run_ticks(2010, 30)
        self.assertEqual(self.state()["active"], PRIMARY)
        code, _output, _errors = self.command(selector.command_drill, 2400, minutes=0)
        self.assertEqual(code, 0)
        state = self.state()
        self.assertEqual((state["active"], state["drill_to"]), (STANDBY, STANDBY))


class ThreeColdCase(ColdMixin, TransportCase):
    """Три пути с запасным транспортом, включён холодный резерв."""

    def setUp(self) -> None:
        super().setUp()
        self.document["paths"].append(path_document("third", "третий EXIT", "awg5", 79, THIRD_ADDRESS))
        for item, address in zip(self.document["paths"], (PRIMARY_ADDRESS, STANDBY_ADDRESS, THIRD_ADDRESS)):
            item.update(server_address=address, keepalive=25)
        self.document.update(
            liveness_port=PORT,
            source_port_range=[21000, 32000],
            episodes_file=str(self.dir / "lib" / "episodes.json"),
            cold_standby=True,
            cold_heartbeat_seconds=[180, 540],
            cold_check_seconds=[7200, 21600],
        )
        self.cfg = selector.Config(self.document)
        self.passes[(THIRD, "awg")] = True
        self.passes[(THIRD, "tls")] = True
        self.reach[THIRD] = 3
        self.slow[THIRD] = 0
        self.install_cold()
        self.handshake[THIRD] = None

    def step(self, seconds: int = 10) -> dict:
        self.now += seconds
        for name in self.cfg.names:
            self.reach[name] = 3 if self.passes[(name, self.transport(name))] else 0
        return selector.tick(self.cfg, self.now)

    def entry(self, name: str) -> dict:
        return selector.read_state(self.cfg)["paths"][name]

    def settle(self) -> None:
        """Первые проверки: оба резерва проверены по разу и закрыты."""
        self.steps(3)
        self.assertTrue(self.entry(STANDBY)["cold"])
        self.assertTrue(self.entry(THIRD)["cold"])
        self.probed.clear()
        self.probes.clear()
        self.keepalive.clear()

    def break_path(self, name: str) -> None:
        self.passes[(name, "awg")] = False
        self.passes[(name, "tls")] = False

    def command(self, handler, **arguments) -> tuple[int, str, str]:
        clock = iter(range(0, 100_000, 10))
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"), \
                redirect_stdout(output), redirect_stderr(errors):
            code = handler(self.cfg, argparse.Namespace(**arguments))
        return code, output.getvalue(), errors.getvalue()


class ColdRestTests(ThreeColdCase):
    def test_both_reserves_are_checked_once_and_closed(self) -> None:
        self.steps(3)
        self.assertEqual(self.probed.count(PRIMARY), 3)
        self.assertEqual((self.probed.count(STANDBY), self.probed.count(THIRD)), (1, 1))
        for name in (STANDBY, THIRD):
            entry = self.entry(name)
            self.assertTrue(entry["cold"])
            self.assertIs(entry["check_ok"], True)
        self.probed.clear()
        self.steps(60)
        self.assertEqual(set(self.probed), {PRIMARY}, "между проверками туннели резервов не трогаются")
        self.assertEqual((self.dir / "run" / "resting").read_text(encoding="utf-8"), "awg4\nawg5\n")

    def test_closed_tunnels_cannot_send_a_packet(self) -> None:
        self.settle()
        self.step()
        self.assertEqual(
            self.closed[-1],
            [
                ["-s", STANDBY_ADDRESS, "-p", "udp", "--sport", "443", "-j", "DROP"],
                ["-d", STANDBY_ADDRESS, "-p", "udp", "--dport", "443", "-j", "DROP"],
                ["-s", THIRD_ADDRESS, "-p", "udp", "--sport", "443", "-j", "DROP"],
                ["-d", THIRD_ADDRESS, "-p", "udp", "--dport", "443", "-j", "DROP"],
            ],
        )
        self.assertIn((STANDBY, True), self.keepalive)
        self.assertIn((THIRD, True), self.keepalive)
        self.assertNotIn((PRIMARY, True), self.keepalive)

    def test_each_resting_path_has_its_own_heartbeat(self) -> None:
        self.settle()
        self.steps(60)
        beats = {host for interface, host, _port in self.probes if interface is None}
        self.assertEqual(beats, {STANDBY_ADDRESS, THIRD_ADDRESS})

    def test_status_shows_three_paths(self) -> None:
        self.settle()
        state = selector.read_state(self.cfg)
        text = "\n".join(selector.status_lines(self.cfg, state, "auto", self.now))
        self.assertIn("резервный EXIT (awg4): холодный резерв, туннель закрыт", text)
        self.assertIn("третий EXIT (awg5): холодный резерв, туннель закрыт", text)
        rows = selector.report_rows(self.cfg, state, "auto", self.now)
        self.assertEqual([level for level, _text in rows], ["OK", "OK", "OK", "OK"])
        self.assertIn("третий EXIT: холодный резерв, туннель закрыт", rows[2][1])


class ColdFailoverTests(ThreeColdCase):
    def test_first_failed_probe_opens_both_reserves(self) -> None:
        self.settle()
        self.break_path(PRIMARY)
        self.step()
        # Действующий путь не ответил один раз: оба резерва открыты и проверены в
        # эту же проверку.
        self.assertEqual(self.probed, [PRIMARY, STANDBY, THIRD])
        for name in (STANDBY, THIRD):
            self.assertEqual(self.entry(name)["warm_reason"], "действующий путь не отвечает")
        state = self.steps(2)
        self.assertEqual(state["active"], STANDBY)
        # После перехода третий снова отдыхает.
        self.steps(2)
        self.assertTrue(self.entry(THIRD)["cold"])

    def test_dead_first_reserve_costs_no_extra_time(self) -> None:
        self.settle()
        # Резервный отказал, пока отдыхал: переключатель об этом ещё не знает.
        self.break_path(STANDBY)
        self.break_path(PRIMARY)
        elapsed = self.until(lambda state: state["active"] != PRIMARY)
        self.assertEqual(elapsed, 30, "третий путь уже проверен к третьей неудаче основного")
        self.assertEqual(selector.read_state(self.cfg)["active"], THIRD)

    def test_reserves_are_probed_at_the_same_time(self) -> None:
        self.settle()
        self.break_path(PRIMARY)
        # Обе проверки должны идти одновременно: вторая входит, пока первая ждёт.
        together = threading.Barrier(2, timeout=5)
        inner = selector.probe_path

        def probe_path(cfg, name: str):
            if name != PRIMARY:
                together.wait()
            return inner(cfg, name)

        with mock.patch.object(selector, "probe_path", probe_path):
            self.step()
        self.assertFalse(together.broken)
        self.assertCountEqual(self.probed, [PRIMARY, STANDBY, THIRD])

    def test_resolvers_of_open_paths_only_help_the_failing_one(self) -> None:
        self.document.update(dns_via_exit=True, dns_both_exits=True)
        self.cfg = selector.Config(self.document)
        self.settle()
        self.assertFalse(self.cfg.dns_both_exits)
        self.break_path(STANDBY)
        self.break_path(PRIMARY)
        self.step()
        # Резервный открыт, но не отвечает: его резолвер спрашивать незачем.
        self.assertEqual(self.cfg.dns_names, [THIRD])
        self.assertTrue(self.cfg.dns_both_exits)
        self.steps(3)
        self.assertEqual(selector.read_state(self.cfg)["active"], THIRD)
        self.assertEqual(self.cfg.dns_names, [])
        self.assertFalse(self.cfg.dns_both_exits, "после перевода резолвер снова один")

    def test_address_is_checked_from_abroad_through_an_open_path(self) -> None:
        self.settle()
        state = selector.read_state(self.cfg)
        self.assertEqual(selector.open_witness(self.cfg, state, PRIMARY), "", "оба резерва отдыхают")
        # Третий путь открыт и отвечает: адрес основного сервера проверяется через него.
        state["paths"][THIRD].update({"cold": False, "healthy_since": self.now, "fail": 0})
        self.assertEqual(selector.open_witness(self.cfg, state, PRIMARY), THIRD)
        self.probes.clear()
        answers = selector.check_address(self.cfg, state, PRIMARY, self.now, healthy=True)
        self.assertEqual(answers, ("reached", "reached"))
        self.assertCountEqual(
            self.probes, [(None, PRIMARY_ADDRESS, PORT), ("awg5", PRIMARY_ADDRESS, PORT)]
        )


class ColdCommandTests(ThreeColdCase):
    def test_check_without_a_name_checks_every_resting_path(self) -> None:
        self.settle()
        code, output, _errors = self.command(selector.command_check, path=None, hold=0)
        self.assertEqual(code, 0)
        self.assertIn("резервный EXIT: туннель отвечает", output)
        self.assertIn("третий EXIT: туннель отвечает", output)
        self.assertCountEqual([name for name in self.probed if name != PRIMARY], [STANDBY, THIRD])

    def test_check_reports_the_path_that_does_not_answer(self) -> None:
        self.settle()
        self.break_path(THIRD)
        self.reach[THIRD] = 0
        code, output, errors = self.command(selector.command_check, path=None, hold=0)
        self.assertEqual(code, 1)
        self.assertIn("резервный EXIT: туннель отвечает", output)
        self.assertIn("третий EXIT: туннель пока не отвечает", errors)

    def test_check_of_one_named_path_leaves_the_other_closed(self) -> None:
        self.settle()
        code, output, _errors = self.command(selector.command_check, path=THIRD, hold=0)
        self.assertEqual(code, 0)
        self.assertIn("третий EXIT: туннель отвечает", output)
        self.assertNotIn(STANDBY, self.probed)

    def test_drill_leaves_the_uninvolved_path_closed(self) -> None:
        self.settle()
        self.steps(60)
        self.probed.clear()
        code, _output, _errors = self.command(selector.command_drill, minutes=0)
        self.assertEqual(code, 0)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        self.probed.clear()
        self.steps(5)
        self.assertEqual(self.probed.count(PRIMARY), 5, "обычный путь открыт: на него трафик вернётся")
        self.assertNotIn(THIRD, self.probed, "третий путь в учении не участвует")
        self.assertTrue(self.entry(THIRD)["cold"])

    def test_works_take_the_traffic_to_the_reserve_that_answers(self) -> None:
        self.settle()
        self.break_path(STANDBY)
        self.reach[STANDBY] = 0
        code, output, _errors = self.command(selector.command_works, path=PRIMARY, minutes=30)
        self.assertEqual(code, 0)
        self.assertEqual(selector.read_state(self.cfg)["active"], THIRD)
        self.assertIn("Трафик переведён на третий EXIT", output)


class ReverseAndDnsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.document = plain_document(Path(self.tmp.name))
        for item, address in zip(self.document["paths"], (PRIMARY_ADDRESS, STANDBY_ADDRESS, THIRD_ADDRESS)):
            item["server_address"] = address

    def sync(self, cfg, listing: str, name: str) -> list[list[str]]:
        calls: list[list[str]] = []
        with mock.patch.object(selector.shutil, "which", return_value="/usr/sbin/unbound-control"), \
                mock.patch.object(selector.subprocess, "run", return_value=mock.Mock(stdout=listing)), \
                mock.patch.object(selector, "run_quiet", side_effect=lambda argv, **_: calls.append(argv) or 0):
            selector.sync_dns(cfg, name)
        return [call[1:] for call in calls]

    def test_reverse_probe_rules_cover_three_servers(self) -> None:
        self.document["reverse_probe"] = {"port": 4436, "confirm_port": 4437}
        cfg = selector.Config(self.document)
        rules = selector.reverse_rules(cfg)
        self.assertEqual(len(rules), 12)
        self.assertEqual(
            {marker.split(":")[1] for marker, _rule in rules}, {PRIMARY, STANDBY, THIRD}
        )
        self.assertEqual({rule[1] for _marker, rule in rules}, {PRIMARY_ADDRESS, STANDBY_ADDRESS, THIRD_ADDRESS})

    def test_all_resolvers_are_used_without_the_cold_standby(self) -> None:
        self.document["dns_both_exits"] = True
        cfg = selector.Config(self.document)
        listing = ". IN forward 10.77.0.1@53\n"
        self.assertEqual(
            self.sync(cfg, listing, PRIMARY),
            [["forward", "10.77.0.1@53", "10.78.0.1@53", "10.79.0.1@53"], ["flush_infra", "all"]],
        )
        full = ". IN forward 10.77.0.1@53 10.78.0.1@53 10.79.0.1@53\n"
        self.assertEqual(self.sync(cfg, full, PRIMARY), [])

    def test_only_the_named_resolvers_join_the_active_one(self) -> None:
        cfg = selector.Config(self.document)
        cfg.dns_both_exits = True
        cfg.dns_names = [THIRD]
        listing = ". IN forward 10.77.0.1@53\nexample.ru. IN forward 10.78.0.1@53\n"
        self.assertEqual(
            self.sync(cfg, listing, PRIMARY),
            [
                ["forward", "10.77.0.1@53", "10.79.0.1@53"],
                # Зона смотрела в резолвер пути, который сейчас закрыт: она тоже
                # переводится.
                ["forward_remove", "example.ru."],
                ["forward_add", "example.ru.", "10.77.0.1@53", "10.79.0.1@53"],
                ["flush_infra", "all"],
            ],
        )


class CommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def config(self, names: tuple[str, ...]) -> Path:
        path = self.dir / f"config-{len(names)}.json"
        path.write_text(json.dumps(plain_document(self.dir, names)), encoding="utf-8")
        return path

    def run_main(self, arguments: list[str], names: tuple[str, ...]) -> tuple[int, str, str]:
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(selector.os, "geteuid", return_value=1000), \
                redirect_stdout(output), redirect_stderr(errors):
            try:
                code = selector.main(arguments, self.config(names))
            except SystemExit as stop:
                code = int(stop.code or 0)
        return code, output.getvalue(), errors.getvalue()

    def test_third_is_a_path_name_only_where_the_cascade_has_it(self) -> None:
        code, _output, errors = self.run_main(["use", "third"], (PRIMARY, STANDBY))
        self.assertEqual(code, 2)
        self.assertIn("invalid choice: 'third'", errors)
        # В каскаде с третьим путём команда разобрана и остановилась уже на правах.
        code, _output, errors = self.run_main(["use", "third"], (PRIMARY, STANDBY, THIRD))
        self.assertEqual(code, 2)
        self.assertIn("требует прав root", errors)
        self.assertNotIn("invalid choice", errors)

    def test_drill_takes_a_path_name_only_with_two_reserves(self) -> None:
        code, _output, errors = self.run_main(["drill", "standby"], (PRIMARY, STANDBY))
        self.assertEqual(code, 2)
        self.assertIn("unrecognized arguments: standby", errors)
        code, _output, errors = self.run_main(["drill", "third"], (PRIMARY, STANDBY, THIRD))
        self.assertIn("требует прав root", errors)

    def test_help_names_the_paths_of_this_cascade(self) -> None:
        _code, output, _errors = self.run_main(["--help"], (PRIMARY, STANDBY))
        self.assertIn("закрепить путь: primary или standby", output)
        self.assertIn("основной или резервный сервер", output)
        _code, output, _errors = self.run_main(["--help"], (PRIMARY, STANDBY, THIRD))
        self.assertIn("закрепить путь: primary, standby или third", output)
        self.assertIn("основной, резервный или третий сервер", output)

    def test_status_reads_a_cascade_of_three(self) -> None:
        code, output, _errors = self.run_main(["status", "--json"], (PRIMARY, STANDBY, THIRD))
        self.assertEqual(code, 0)
        document = json.loads(output)
        self.assertEqual(sorted(document["state"]["paths"]), [PRIMARY, STANDBY, THIRD])
        self.assertEqual(document["prefer"], PRIMARY)

    def test_unreadable_settings_are_reported_after_the_command_is_parsed(self) -> None:
        missing = self.dir / "absent.json"
        errors = io.StringIO()
        with redirect_stderr(errors):
            code = selector.main(["status"], missing)
        self.assertEqual(code, 2)
        self.assertIn("Настройки переключателя путей не читаются", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
