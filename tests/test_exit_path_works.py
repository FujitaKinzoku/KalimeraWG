"""Плановые работы на EXIT: трафик заранее уходит с пути сервера на второй путь.

Отметка работ называет путь и срок (команда exit-path works). Пока срок не
вышел, трафик с этого пути уведён и на него не возвращается, простой пути не
считается отказом. Отметка - не закрепление пути: трафик уходит только на путь,
который отвечает, и возвращается, если второй путь отказал. Срок обязателен:
забытая отметка перестаёт действовать сама.
"""

from __future__ import annotations

import argparse
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from test_cold_standby import ColdCase
from test_standby_exit import PRIMARY, STANDBY, SelectorCase, selector
from test_transport_selector import TransportCase


class WorksCase(SelectorCase):
    """Оба пути давно отвечают, трафик на основном."""

    START = 100_000

    def setUp(self) -> None:
        super().setUp()
        self.now = self.START
        self.steps(100)

    def step(self, seconds: int = 10) -> dict:
        self.now += seconds
        return selector.tick(self.cfg, self.now)

    def steps(self, count: int) -> dict:
        state: dict = {}
        for _ in range(count):
            state = self.step()
        return state

    def works(self, name: str, seconds: int = 3600) -> None:
        selector.write_works(self.cfg, name, self.now + seconds)

    def command(self, function, **arguments) -> tuple[int, str, str]:
        """Команда в «нынешнее» время теста; код возврата, вывод и ошибки."""
        out, err = io.StringIO(), io.StringIO()
        clock = iter(range(0, 100_000, 10))
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"), redirect_stdout(out), redirect_stderr(err):
            code = function(self.cfg, argparse.Namespace(**arguments))
        return code, out.getvalue(), err.getvalue()


class WorksDecisionTests(WorksCase):
    def test_traffic_leaves_the_server_under_works(self) -> None:
        self.works(PRIMARY)
        state = self.step()
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "плановые работы: основной EXIT")
        self.assertIn("Причина: плановые работы: основной EXIT.", self.messages[-1])
        self.assertEqual(self.flushed, [PRIMARY], "соединения прежнего пути сброшены, как при любом переходе")

    def test_traffic_does_not_return_while_the_works_last(self) -> None:
        self.works(PRIMARY, 7200)
        self.step()
        # Основной путь отвечает всё это время дольше срока возврата (900 с).
        state = self.steps(200)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(len(self.routes), 1, "переход был один")

    def test_forgotten_marker_expires_and_traffic_returns(self) -> None:
        self.works(PRIMARY, 600)
        self.step()
        state = self.steps(58)
        self.assertEqual(state["active"], STANDBY, "срок ещё не вышел")
        state = self.steps(2)
        # Основной путь отвечал всё время работ: ждать срока возврата незачем.
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "плановые работы закончены")
        self.assertFalse(self.cfg.works_file.exists(), "истёкшая отметка убрана")
        self.assertEqual(state["works"], "")

    def test_return_after_works_waits_for_stable_answers(self) -> None:
        self.works(PRIMARY, 600)
        self.step()
        # Сервер под работами перезагружался и не отвечал до конца срока.
        self.reach[PRIMARY] = 0
        self.steps(59)
        self.reach[PRIMARY] = 3
        state = self.steps(80)
        self.assertEqual(state["active"], STANDBY, "путь ответил, но ещё не 900 с подряд")
        state = self.steps(15)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "основной путь снова устойчиво отвечает")

    def test_traffic_is_not_moved_to_a_path_that_does_not_answer(self) -> None:
        self.reach[STANDBY] = 0
        self.steps(4)
        self.works(PRIMARY)
        state = self.steps(10)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])
        # Резервный путь ответил - трафик уходит, как и было задумано.
        self.reach[STANDBY] = 3
        state = self.steps(2)
        self.assertEqual(state["active"], STANDBY)

    def test_marker_is_not_a_pin_when_the_other_path_fails(self) -> None:
        self.works(PRIMARY)
        self.step()
        self.reach[STANDBY] = 0
        state = self.steps(2)
        self.assertEqual(state["active"], STANDBY, "две неудачи - ещё не отказ")
        state = self.step()
        # Сервер под работами отвечает: каскад без выхода не остаётся.
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "резервный путь не отвечает")
        # Резервный путь снова отвечает. Трафик уходит с сервера под работами не
        # сразу, а по обычному правилу возврата: когда тот путь отвечает 900 с подряд.
        self.reach[STANDBY] = 3
        state = self.steps(85)
        self.assertEqual(state["active"], PRIMARY)
        state = self.steps(8)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "плановые работы: основной EXIT")

    def test_unsteady_other_path_does_not_make_the_traffic_bounce(self) -> None:
        self.works(PRIMARY, 7200)
        self.step()
        self.assertEqual(len(self.routes), 1)
        # Резервный путь то отвечает, то нет: каждые две минуты три неудачи подряд.
        for _ in range(6):
            self.reach[STANDBY] = 0
            self.steps(3)
            self.reach[STANDBY] = 3
            self.steps(9)
        # Один вынужденный возврат на сервер под работами - и всё: без правила
        # возврата трафик переходил бы туда и обратно при каждом сбое.
        self.assertEqual(self.routes, ["awg4", "awg3"])
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_server_under_works_that_stops_answering_is_left_at_once(self) -> None:
        self.works(PRIMARY, 7200)
        self.step()
        self.reach[STANDBY] = 0
        self.steps(3)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY, "вынужденный возврат")
        # Резервный путь ответил, но ещё не устойчиво; сервер под работами при этом
        # перестал отвечать (его как раз перезагружают): ждать срока возврата нельзя.
        self.reach[STANDBY] = 3
        self.steps(2)
        self.reach[PRIMARY] = 0
        state = self.steps(3)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "основной путь не отвечает")

    def test_both_paths_silent_keep_the_traffic_where_it_is(self) -> None:
        self.works(PRIMARY)
        self.step()
        self.reach[PRIMARY] = 0
        self.reach[STANDBY] = 0
        state = self.steps(10)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(len(self.routes), 1)

    def test_works_on_the_reserve_keep_the_usual_rules(self) -> None:
        self.works(STANDBY)
        state = self.steps(5)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])
        # Основной путь отказал, резервный под работами отвечает: обычный переход.
        self.reach[PRIMARY] = 0
        state = self.steps(3)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "основной путь не отвечает")
        # Обратно на основной - когда тот устойчиво отвечает, как при обычном
        # возврате: на сервере под работами трафик остаётся только вынужденно.
        self.reach[PRIMARY] = 3
        state = self.steps(85)
        self.assertEqual(state["active"], STANDBY)
        state = self.steps(8)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "плановые работы: резервный EXIT")

    def test_explicit_pin_is_stronger_than_the_marker(self) -> None:
        selector.write_mode(self.cfg, PRIMARY)
        self.works(PRIMARY)
        state = self.steps(5)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.routes, [])

    def test_deploy_holds_the_move(self) -> None:
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            self.works(PRIMARY)
            state = self.steps(3)
        self.assertEqual(state["active"], PRIMARY, "во время deploy путь не меняется")
        state = self.step()
        self.assertEqual(state["active"], STANDBY)

    def test_running_drill_stops_when_works_begin(self) -> None:
        state = selector.read_state(self.cfg)
        state["drill_until"] = self.now + 3000
        selector.write_state(self.cfg, state)
        self.assertEqual(self.step()["active"], STANDBY)
        # Работы на резервном: учение на него прекращается, трафик возвращается.
        self.works(STANDBY)
        state = self.step()
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["drill_until"], 0)

    def test_wrong_marker_is_ignored_and_removed(self) -> None:
        self.cfg.works_file.parent.mkdir(parents=True, exist_ok=True)
        for text in ("", "primary\n", "sideways 9999999999\n", "primary soon\n", "primary 1 2\n",
                     f"primary {self.now - 5}\n", "primary ²²²\n"):
            with self.subTest(text=text):
                self.cfg.works_file.write_text(text, encoding="utf-8")
                self.assertEqual(selector.read_works(self.cfg, self.now), ("", 0))
                state = self.step()
                self.assertEqual(state["active"], PRIMARY)
                self.assertFalse(self.cfg.works_file.exists())
        self.cfg.works_file.write_bytes(b"\xff\xfe primary")
        self.assertEqual(selector.read_works(self.cfg, self.now), ("", 0))

    def test_marker_beyond_the_longest_term_is_ignored(self) -> None:
        # Так выглядит отметка, записанная при убежавших вперёд часах ENTRY: без
        # границы она держала бы трафик на одном EXIT сутками.
        limit = selector.WORKS_MAX_MINUTES * 60 + selector.WORKS_CLOCK_SLACK_SECONDS
        selector.write_works(self.cfg, PRIMARY, self.now + limit)
        self.assertEqual(selector.read_works(self.cfg, self.now), (PRIMARY, self.now + limit))
        selector.write_works(self.cfg, PRIMARY, self.now + limit + 1)
        self.assertEqual(selector.read_works(self.cfg, self.now), ("", 0))
        selector.write_works(self.cfg, PRIMARY, self.now + limit + 1000)
        state = self.step()
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["works"], "")
        self.assertFalse(self.cfg.works_file.exists())

    def test_traffic_that_left_before_the_works_returns_by_the_usual_rules(self) -> None:
        # Основной EXIT отказал, и трафик ушёл на резервный сам. Потом на основном
        # начали работы: после них трафик возвращается не «как после учения», а по
        # обычному правилу - когда путь отвечает устойчиво.
        self.reach[PRIMARY] = 0
        state = self.steps(4)
        self.assertEqual(state["active"], STANDBY)
        self.works(PRIMARY, 600)
        self.steps(30)
        self.reach[PRIMARY] = 3
        state = self.steps(31)
        self.assertEqual(state["works"], "", "срок работ вышел")
        self.assertEqual(state["active"], STANDBY, "путь отвечает только пять минут")
        self.assertFalse(state["drill_return"])
        state = self.steps(62)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(state["last_switch"]["reason"], "основной путь снова устойчиво отвечает")

    def test_marker_survives_a_restart_of_entry(self) -> None:
        self.works(PRIMARY)
        self.step()
        # Состояние в /run после перезагрузки пропадает, отметка в /var/lib остаётся:
        # трафик начинает с обычного пути и уходит с него, как только второй ответил.
        (self.dir / "run" / "state.json").unlink()
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY, "состояние начинается заново")
        state = self.steps(2)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "плановые работы: основной EXIT")
        self.assertEqual(self.routes, ["awg4", "awg4"])


class WorksFailureRecordTests(WorksCase):
    """Простой пути под работами - не отказ: ни записи, ни причины, ни смены порта."""

    def setUp(self) -> None:
        super().setUp()
        self.renewed: list[str] = []
        self.cfg.source_port_range = (21000, 32000)
        patcher = mock.patch.object(
            selector, "renew_source_port",
            lambda _cfg, _state, name, _now: self.renewed.append(name) or True,
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_planned_outage_opens_no_failure_episode(self) -> None:
        self.works(PRIMARY)
        self.step()
        self.reach[PRIMARY] = 0
        state = self.steps(60)
        self.assertIsNone(state["paths"][PRIMARY].get("episode"))
        self.assertEqual(self.renewed, [])
        self.assertEqual(selector.read_episodes(self.cfg), [])

    def test_the_same_outage_without_works_is_a_failure(self) -> None:
        self.reach[PRIMARY] = 0
        state = self.steps(60)
        self.assertIsInstance(state["paths"][PRIMARY].get("episode"), dict)
        self.assertEqual(self.renewed[:1], [PRIMARY])

    def test_outage_that_outlives_the_works_becomes_a_failure(self) -> None:
        self.works(PRIMARY, 300)
        self.step()
        self.reach[PRIMARY] = 0
        state = self.steps(20)
        self.assertIsNone(state["paths"][PRIMARY].get("episode"))
        state = self.steps(20)
        self.assertIsInstance(state["paths"][PRIMARY].get("episode"), dict,
                              "срок работ вышел, а сервер так и не отвечает")

    def test_failure_while_carrying_traffic_is_a_real_failure(self) -> None:
        # Второй путь отказал, и трафик вернулся на сервер под работами. Если теперь
        # не отвечает и он, это отказ пути с трафиком, а не плановое молчание:
        # запись об отказе открывается, исходный порт меняется.
        self.works(PRIMARY)
        self.step()
        self.reach[STANDBY] = 0
        state = self.steps(4)
        self.assertEqual(state["active"], PRIMARY)
        self.renewed.clear()
        self.reach[PRIMARY] = 0
        state = self.steps(60)
        self.assertEqual(state["active"], PRIMARY, "уходить некуда")
        self.assertIsInstance(state["paths"][PRIMARY].get("episode"), dict)
        self.assertIn(PRIMARY, self.renewed)

    def test_failure_of_the_other_path_is_still_recorded(self) -> None:
        self.works(PRIMARY)
        self.step()
        self.reach[STANDBY] = 0
        self.reach[PRIMARY] = 0
        state = self.steps(10)
        self.assertIsInstance(state["paths"][STANDBY].get("episode"), dict)
        self.assertIsNone(state["paths"][PRIMARY].get("episode"))


class WorksCommandTests(WorksCase):
    def start(self, name: str = PRIMARY, minutes: int = 0) -> tuple[int, str, str]:
        return self.command(selector.command_works, path=name, minutes=minutes)

    def stop(self) -> tuple[int, str, str]:
        return self.command(selector.command_works, path="off", minutes=0)

    def test_start_moves_the_traffic_and_says_what_happened(self) -> None:
        code, out, err = self.start()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        self.assertEqual(selector.read_works(self.cfg, self.now), (PRIMARY, self.now + 3600))
        self.assertIn("Плановые работы: основной EXIT, срок 60 мин.", out)
        self.assertIn("Трафик переведён на резервный EXIT", out)
        self.assertIn("внешний адрес сменился", out)
        self.assertIn("exit-path works off", out)

    def test_start_takes_the_term_in_minutes(self) -> None:
        code, out, _err = self.start(minutes=20)
        self.assertEqual(code, 0)
        self.assertEqual(selector.read_works(self.cfg, self.now)[1], self.now + 1200)
        self.assertIn("срок 20 мин", out)

    def test_start_is_refused_when_there_is_nowhere_to_move(self) -> None:
        self.reach[STANDBY] = 0
        self.steps(4)
        code, out, err = self.start()
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("увести трафик некуда", err)
        self.assertIn("Отметка не поставлена", err)
        self.assertFalse(self.cfg.works_file.exists())
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_start_is_refused_for_a_pinned_path(self) -> None:
        selector.write_mode(self.cfg, PRIMARY)
        code, _out, err = self.start()
        self.assertEqual(code, 1)
        self.assertIn("закреплён командой exit-path use", err)
        self.assertFalse(self.cfg.works_file.exists())

    def test_both_servers_cannot_be_under_works(self) -> None:
        self.assertEqual(self.start()[0], 0)
        code, _out, err = self.start(STANDBY)
        self.assertEqual(code, 1)
        self.assertIn("Оба EXIT сразу выводить из работы нельзя", err)
        self.assertEqual(selector.read_works(self.cfg, self.now)[0], PRIMARY)

    def test_repeated_start_extends_the_term(self) -> None:
        self.start(minutes=10)
        self.steps(30)
        code, out, _err = self.start(minutes=30)
        self.assertEqual(code, 0)
        self.assertIn("(срок продлён)", out)
        self.assertEqual(selector.read_works(self.cfg, self.now)[1], self.now + 1800)
        self.assertEqual(len(self.routes), 1, "повторная команда трафик не трогает")

    def test_term_is_extended_even_when_the_traffic_was_forced_back(self) -> None:
        # Резервный EXIT отказал, и трафик вынужденно вернулся на сервер под работами.
        # Продлению срока это не мешает: «увести некуда» относится к началу работ.
        self.start(minutes=30)
        self.reach[STANDBY] = 0
        self.steps(4)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        code, out, err = self.start(minutes=60)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("(срок продлён)", out)
        self.assertIn("Трафик сейчас идёт через этот сервер: второй путь не отвечал", out)
        self.assertEqual(selector.read_works(self.cfg, self.now), (PRIMARY, self.now + 3600))

    def test_works_on_the_server_without_traffic(self) -> None:
        code, out, _err = self.start(STANDBY)
        self.assertEqual(code, 0)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        self.assertIn("на этот сервер не перейдёт, пока тот отвечает", out)
        self.assertEqual(self.routes, [])

    def test_start_during_a_deploy_is_refused(self) -> None:
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            code, _out, err = self.start()
        self.assertEqual(code, 1)
        self.assertIn("Идёт deploy", err)
        self.assertFalse(self.cfg.works_file.exists())

    def test_failed_route_change_removes_the_marker(self) -> None:
        self.route_ok = False
        code, _out, err = self.start()
        self.assertEqual(code, 1)
        self.assertIn("не удалось", err)
        self.assertFalse(self.cfg.works_file.exists())
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_stop_returns_the_usual_rules(self) -> None:
        self.start()
        self.steps(5)
        code, out, _err = self.stop()
        self.assertEqual(code, 0)
        self.assertFalse(self.cfg.works_file.exists())
        # Основной путь отвечал всё время работ: трафик вернулся этой же командой.
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        self.assertIn("Плановые работы закончены: основной EXIT. Трафик идёт через него.", out)
        self.assertEqual(selector.read_state(self.cfg)["last_switch"]["reason"], "плановые работы закончены")

    def test_stop_says_when_the_traffic_will_return(self) -> None:
        self.start()
        self.reach[PRIMARY] = 0
        self.steps(10)
        self.reach[PRIMARY] = 3
        self.steps(3)
        code, out, _err = self.stop()
        self.assertEqual(code, 0)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        self.assertIn("Трафик вернётся на него сам, когда путь будет непрерывно отвечать 15 мин", out)

    def test_stop_says_when_the_server_does_not_answer(self) -> None:
        self.start()
        self.reach[PRIMARY] = 0
        self.steps(10)
        code, out, _err = self.stop()
        self.assertEqual(code, 0)
        self.assertIn("пока НЕ ОТВЕЧАЕТ", out)
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)

    def test_stop_without_works_changes_nothing(self) -> None:
        code, out, _err = self.stop()
        self.assertEqual(code, 0)
        self.assertIn("не отмечены", out)
        self.assertEqual(self.routes, [])

    def test_auto_removes_the_marker_too(self) -> None:
        self.start()
        code, out, _err = self.command(selector.command_auto)
        self.assertEqual(code, 0)
        self.assertIn("Отметка плановых работ снята: основной EXIT.", out)
        self.assertFalse(self.cfg.works_file.exists())
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_drill_is_refused_during_works(self) -> None:
        self.start(STANDBY)
        code, _out, err = self.command(selector.command_drill, minutes=0)
        self.assertEqual(code, 1)
        self.assertIn("Идут плановые работы: резервный EXIT", err)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)

    def test_status_names_the_works(self) -> None:
        self.start(minutes=30)
        state = selector.read_state(self.cfg)
        lines = selector.status_lines(self.cfg, state, "auto", self.now)
        self.assertIn(
            "Плановые работы: основной EXIT, ещё 30 мин; трафик на него не переводится, пока второй "
            "путь отвечает. Закончить: exit-path works off",
            lines,
        )
        rows = selector.report_rows(self.cfg, state, "auto", self.now)
        self.assertEqual(
            rows[-1],
            ("WARN", "плановые работы: основной EXIT, ещё 30 мин; зарубежный трафик идёт через резервный EXIT"),
        )
        screen = "\n".join(selector.status_screen(
            self.cfg, state, "auto", self.now, selector.KalimeraUi(stream=io.StringIO(), fancy=True, width=120)
        ))
        self.assertIn("Плановые работы", screen)

    def test_status_json_carries_the_marker(self) -> None:
        self.start(minutes=30)
        code, out, _err = self.command(selector.command_status, json=True, report=False)
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertEqual(document["works"], {"path": PRIMARY, "until": self.now + 1800})
        self.assertEqual(document["mode"], "auto")
        self.stop()
        _code, out, _err = self.command(selector.command_status, json=True, report=False)
        self.assertIsNone(json.loads(out)["works"])


class WorksArgumentTests(WorksCase):
    def parse(self, *arguments: str) -> tuple[int, str]:
        errors = io.StringIO()
        with redirect_stderr(errors), redirect_stdout(io.StringIO()):
            try:
                code = selector.main(list(arguments), config_path=self.dir / "missing.json")
            except SystemExit as stop:
                code = int(stop.code or 0)
        return code, errors.getvalue()

    def test_term_is_limited(self) -> None:
        code, errors = self.parse("works", "primary", "--minutes", "721")
        self.assertEqual(code, 2)
        self.assertIn("срок плановых работ: от 1 до 720 минут", errors)
        code, errors = self.parse("works", "primary", "--minutes", "-5")
        self.assertEqual(code, 2)

    def test_off_takes_no_term(self) -> None:
        code, errors = self.parse("works", "off", "--minutes", "5")
        self.assertEqual(code, 2)
        self.assertIn("срок задаётся вместе с путём", errors)

    def test_unknown_path_is_refused(self) -> None:
        code, _errors = self.parse("works", "front")
        self.assertEqual(code, 2)

    def test_drill_keeps_its_own_limit(self) -> None:
        code, errors = self.parse("drill", "--minutes", "241")
        self.assertEqual(code, 2)
        self.assertIn("длительность учебного переключения", errors)
        # Настройки не читаются - значит, разбор аргументов пройден.
        code, errors = self.parse("works", "standby", "--minutes", "720")
        self.assertEqual(code, 2)
        self.assertIn("Настройки переключателя путей не читаются", errors)


class ColdWorksTests(ColdCase):
    """Холодный резерв: туннель пути, с которого увели трафик, закрывается."""

    def command(self, function, **arguments) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        clock = iter(range(0, 100_000, 10))
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(selector.time, "sleep"), redirect_stdout(out), redirect_stderr(err):
            code = function(self.cfg, argparse.Namespace(**arguments))
        return code, out.getvalue(), err.getvalue()

    def test_start_checks_the_resting_path_before_the_move(self) -> None:
        self.settle()
        self.steps(60)
        self.probed.clear()
        code, out, err = self.command(selector.command_works, path=PRIMARY, minutes=0)
        self.assertEqual((code, err), (0, ""))
        self.assertIn(STANDBY, self.probed, "туннель резервного пути открыт и проверен до перехода")
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)
        self.assertIn("Трафик переведён на резервный EXIT", out)

    def test_start_is_refused_when_the_resting_path_is_dead(self) -> None:
        self.settle()
        self.break_path(STANDBY)
        self.reach[STANDBY] = 0
        code, _out, err = self.command(selector.command_works, path=PRIMARY, minutes=0)
        self.assertEqual(code, 1)
        self.assertIn("увести трафик некуда", err)
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        self.assertFalse(self.cfg.works_file.exists())

    def test_server_under_works_rests_and_is_not_kept_open(self) -> None:
        self.settle()
        self.steps(60)
        self.command(selector.command_works, path=PRIMARY, minutes=0)
        # Туннель резервного держала открытым команда (60 с); затем отдыхает основной.
        self.steps(12)
        self.probed.clear()
        self.steps(30)
        self.assertEqual(self.probed.count(PRIMARY), 0, "туннель сервера под работами закрыт")
        self.assertTrue(self.entry(PRIMARY)["cold"])
        self.assertEqual(selector.read_state(self.cfg)["active"], STANDBY)

    def test_stop_checks_the_server_again_and_the_traffic_returns(self) -> None:
        self.settle()
        self.steps(60)
        self.command(selector.command_works, path=PRIMARY, minutes=0)
        self.steps(40)
        self.probed.clear()
        code, out, _err = self.command(selector.command_works, path="off", minutes=0)
        self.assertEqual(code, 0)
        self.assertIn(PRIMARY, self.probed, "после работ туннель сервера проверен заново")
        self.assertIn("отвечает. Трафик вернётся на него сам", out)
        state = self.steps(95)
        self.assertEqual(state["active"], PRIMARY)

    def test_failure_of_the_carrying_path_opens_the_server_under_works(self) -> None:
        self.settle()
        self.steps(60)
        self.command(selector.command_works, path=PRIMARY, minutes=0)
        self.steps(12)
        self.break_path(STANDBY)
        self.reach[STANDBY] = 0
        state = self.steps(6)
        self.assertEqual(state["active"], PRIMARY, "второй путь отказал: трафик идёт на сервер под работами")

    def test_traffic_forced_back_leaves_the_server_when_the_other_path_recovers(self) -> None:
        # Трафик вынужденно вернулся на сервер под работами. Второй путь при этом
        # проверяется каждый раз, а не раз в несколько часов, как отдыхающий: иначе
        # срок его устойчивых ответов не набирался бы, и трафик оставался бы на
        # сервере, который оператор собирается выключить.
        self.settle()
        self.steps(60)
        self.command(selector.command_works, path=PRIMARY, minutes=240)
        self.steps(12)
        self.break_path(STANDBY)
        self.assertEqual(self.steps(6)["active"], PRIMARY)
        self.steps(30)
        self.assertFalse(self.entry(STANDBY)["cold"], "второй путь не отдыхает, пока трафик ждёт увода")
        self.assertEqual(self.entry(STANDBY)["warm_reason"], "трафик ждёт увода с сервера под работами")
        self.mend_path(STANDBY)
        took = self.until(lambda state: state["active"] == STANDBY, limit=150)
        # Срок возврата (900 с) и не больше минуты на то, чтобы заметить ответ пути.
        self.assertGreaterEqual(took, 900)
        self.assertLessEqual(took, 960)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["last_switch"]["reason"], "плановые работы: основной EXIT")
        # Трафик ушёл: сервер под работами снова отдыхает.
        self.steps(12)
        self.assertTrue(self.entry(PRIMARY)["cold"])


class WorksTransportTests(TransportCase):
    """Сервер под работами молчит намеренно: транспорт его туннеля не перебирается."""

    def silence(self) -> None:
        self.passes[(PRIMARY, "awg")] = self.passes[(PRIMARY, "tls")] = False

    def test_silent_server_under_works_keeps_its_transport(self) -> None:
        self.steps(3)
        selector.write_works(self.cfg, PRIMARY, self.now + 3600)
        self.until(lambda state: state["active"] == STANDBY)
        self.silence()
        # Десять минут молчания: без работ путь ушёл бы на запасной транспорт через минуту.
        state = self.steps(60)
        self.assertEqual(state["paths"][PRIMARY]["transport"], "awg")
        self.assertEqual([notice for notice in self.notices if "транспорт" in notice], [])
        self.assertNotIn((PRIMARY, "tls"), self.applied)

    def test_the_same_silence_without_works_changes_the_transport(self) -> None:
        self.steps(3)
        self.silence()
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        self.assertIn("основной EXIT: транспорт туннеля прямой → внутри TLS", self.notices[-1])

    def test_transport_is_managed_again_after_the_works(self) -> None:
        self.steps(3)
        selector.write_works(self.cfg, PRIMARY, self.now + 300)
        self.until(lambda state: state["active"] == STANDBY)
        self.silence()
        self.steps(30)
        # Срок работ вышел, а прямой транспорт так и не проходит: теперь это отказ,
        # и путь пробует запасной.
        self.passes[(PRIMARY, "tls")] = True
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        self.assertEqual(selector.read_state(self.cfg)["works"], "")

    def test_server_under_works_that_carries_traffic_is_managed_as_usual(self) -> None:
        # Второй EXIT отказал, и трафик идёт через сервер под работами. Его молчание
        # теперь не плановое: если прямой транспорт перестал проходить, путь
        # пробует запасной, как любой путь с трафиком.
        self.steps(3)
        selector.write_works(self.cfg, PRIMARY, self.now + 3600)
        self.until(lambda state: state["active"] == STANDBY)
        self.passes[(STANDBY, "awg")] = self.passes[(STANDBY, "tls")] = False
        self.until(lambda state: state["active"] == PRIMARY)
        self.passes[(PRIMARY, "awg")] = False
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls", limit=30)
        self.assertTrue(any("основной EXIT: транспорт туннеля прямой → внутри TLS" in notice for notice in self.notices))

    def test_other_path_is_managed_as_usual_during_the_works(self) -> None:
        self.steps(3)
        selector.write_works(self.cfg, PRIMARY, self.now + 3600)
        self.until(lambda state: state["active"] == STANDBY)
        self.passes[(STANDBY, "awg")] = False
        self.until(lambda state: state["paths"][STANDBY]["transport"] == "tls")
