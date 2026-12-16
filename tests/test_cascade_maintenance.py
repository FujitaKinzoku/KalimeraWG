"""Плановые работы на сервере каскада: команда cascade-maintenance и отметка работ.

Требование владельца к этапу: вывод сервера на обслуживание, предварительное
переключение трафика, проверки до и после работ. Программа отрендерена из шаблона
и получает подставные ответы остальных программ (awg-health, exit-path, канал
команд ENTRY, Telegram); отметку работ читают настоящие программы на bash -
самовосстановление, оповещения и предохранители перезагрузки.

Главные свойства: у работ всегда есть срок, и забытые кончаются сами; работы не
начинаются, если увести трафик некуда; работы не заканчиваются, пока после них
есть ошибки, которых не было до них; «проверку получить не удалось» - не «ошибок
нет».
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import jinja2

import test_cascade_map as cascade_map
import test_cascade_reboot as reboot
import test_kalimera_menu as menus
from test_exit_warp import warp
from test_reboot_guard import GuardCase
from test_self_heal import SelfHealCase
from test_standby_exit import selector

ROOT = Path(__file__).parents[1]
TEMPLATE = ROOT / "roles" / "operations" / "templates" / "cascade-maintenance.py.j2"
MONITOR = ROOT / "roles" / "operations" / "templates" / "telegram-monitor.sh.j2"
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
REPORT = ROOT / "roles" / "cascade_check" / "templates" / "kalimera-report.sh.j2"
HEALTH_OK = "OK   запуск от root\nOK   туннель ENTRY-EXIT отвечает\n"
HEALTH_WARN = "OK   запуск от root\nWARN резервный EXIT не отвечает\n"
HEALTH_FAIL = "OK   запуск от root\nFAIL служба awg-quick@awg0 активна\nWARN мало памяти\n"
NOW = 1_800_000_000
REAL_GETEUID = os.geteuid


def tearDownModule() -> None:
    """Тесты модуля подменяют os.geteuid: после них он должен быть настоящим."""
    assert os.geteuid is REAL_GETEUID, "тест оставил подменённый os.geteuid: остальные тесты набора сочтут себя root"


def render(role: str, standby: bool = True, front: bool = True, position: str = "primary") -> str:
    environment = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    environment.filters["to_json"] = lambda value: json.dumps(value, ensure_ascii=False)
    environment.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
    exits = ["exit-a", "exit-b"] if standby else ["exit-a"]
    return environment.from_string(TEMPLATE.read_text(encoding="utf-8")).render(
        awg_node_role=role,
        groups={"entry": ["entry-a"], "exit": exits, **({"front": ["front-a"]} if front else {})},
        inventory_hostname={"entry": "entry-a", "front": "front-a"}.get(
            role, "exit-b" if position == "standby" else "exit-a"
        ),
        **({"entry_standby_exit_enabled": standby} if role == "entry" else {}),
    )


class ProgramCase(unittest.TestCase):
    """Программа на сервере заданной роли с подставными ответами других программ."""

    ROLE = "entry"
    STANDBY = True
    FRONT = True
    POSITION = "primary"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.ns: dict = {"__name__": "cascade_maintenance"}
        exec(compile(render(self.ROLE, self.STANDBY, self.FRONT, self.POSITION), "cascade-maintenance", "exec"),
             self.ns)
        self.config = self.ns["CONFIG"]
        self.config["state_dir"] = str(self.dir / "state")
        self.config["deploy_marker"] = str(self.dir / "deploy.active")
        self.config["notifier"] = str(self.dir / "notifier")
        (self.dir / "notifier").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.dir / "notifier").chmod(0o755)
        self.now = NOW
        self.ns["clock"] = lambda: self.now
        self.calls: list[tuple[list[str], dict]] = []
        # Что отвечают другие программы: по умолчанию всё исправно.
        self.health = {"entry": (0, HEALTH_OK, ""), "exit": (0, HEALTH_OK, ""), "exit2": (0, HEALTH_OK, ""),
                       "front": (0, HEALTH_OK, "")}
        self.mark_answer = (0, "Отметка плановых работ поставлена.\n", "")
        self.works_answer = (0, "Плановые работы: основной EXIT, срок 60 мин. Трафик переведён.\n", "")
        self.works_off_answer = (0, "Плановые работы закончены: основной EXIT отвечает.\n", "")
        self.path = {"mode": "auto", "prefer": "primary", "works": None, "state": {"active": "primary"}}
        self.ns["run"] = self.fake_run
        self.root = True
        # os - общий модуль всего процесса: подмена снимается после теста. Иначе
        # остальные тесты набора считали бы себя запущенными от root и не
        # признавали бы свои каталоги.
        patcher = mock.patch.object(os, "geteuid", lambda: 0 if self.root else 1000)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake_run(self, argv: list[str], timeout: float, environment: dict | None = None) -> tuple[int, str, str]:
        self.calls.append((list(argv), dict(environment or {})))
        config = self.config
        if argv[0] == config["health"]:
            return self.health[self.ns["this_server"]()]
        if argv[0] == config["remote"]:
            server, command = argv[5], argv[6:]
            if command[:2] == ["awg-health", "--strict"]:
                return self.health[server]
            if command[:2] == ["cascade-maintenance", "mark"]:
                return self.mark_answer
            return 2, "", "форма не разрешена"
        if argv[0] == config["exit_path"]:
            if argv[1:3] == ["status", "--json"]:
                return 0, json.dumps(self.path), ""
            if argv[1:3] == ["works", "off"]:
                if self.works_off_answer[0] == 0:
                    self.path["works"] = None
                return self.works_off_answer
            if argv[1] == "works":
                if self.works_answer[0] == 0:
                    self.path["works"] = {"path": argv[2], "until": self.now + 3600}
                    other = "standby" if argv[2] == "primary" else "primary"
                    if self.path["state"]["active"] == argv[2]:
                        self.path["state"]["active"] = other
                return self.works_answer
        if argv[0] == config["notifier"]:
            return 0, "", ""
        return 127, "", "нет такой программы"

    def cli(self, *arguments: str, tier: str = "password") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        previous = os.environ.get("KALIMERA_GATEWAY_TIER")
        os.environ["KALIMERA_GATEWAY_TIER"] = tier
        os.environ["KALIMERA_REPORT_STYLE"] = "plain"
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = self.ns["main"](list(arguments))
                except SystemExit as stop:
                    code = int(stop.code or 0)
        finally:
            if previous is None:
                os.environ.pop("KALIMERA_GATEWAY_TIER", None)
            else:
                os.environ["KALIMERA_GATEWAY_TIER"] = previous
            os.environ.pop("KALIMERA_REPORT_STYLE", None)
        return code, out.getvalue(), err.getvalue()

    def sent(self, *prefix: str) -> list[list[str]]:
        """Вызовы, начинающиеся с заданных слов (после имени программы)."""
        return [argv for argv, _env in self.calls if argv[1:1 + len(prefix)] == list(prefix)]

    def remote_calls(self, tier: str | None = None) -> list[list[str]]:
        return [argv[5:] for argv, _env in self.calls
                if argv[0] == self.config["remote"] and (tier is None or argv[3] == tier)]

    def notices(self) -> list[str]:
        return [argv[2] for argv, env in self.calls
                if argv[0] == self.config["notifier"] and env.get("KALIMERA_NOTIFY_ALWAYS") == "1"]

    def record(self) -> dict | None:
        return self.ns["read_record"]()

    def mark(self) -> dict | None:
        return self.ns["read_mark"]()


class StartOnEntryTests(ProgramCase):
    def test_works_on_the_carrying_exit(self) -> None:
        code, out, err = self.cli("start", "exit")
        self.assertEqual((code, err), (0, ""))
        # Сначала проверка до работ (просмотр), затем увод трафика, затем отметка.
        order = [argv for argv, _env in self.calls
                 if argv[0] != self.config["notifier"] and argv[1:3] != ["status", "--json"]]
        self.assertEqual(order[0][3:], ["open", "--", "exit", "awg-health", "--strict"])
        self.assertEqual(order[1][1:], ["works", "primary", "--minutes", "60"])
        self.assertEqual(order[-1][3:], ["password", "--", "exit", "cascade-maintenance", "mark", "begin", "60"])
        record = self.record()
        self.assertEqual(record["server"], "exit")
        self.assertEqual((record["started"], record["until"]), (NOW, NOW + 3600))
        self.assertIs(record["moved"], True)
        self.assertEqual(record["mark"], "set")
        self.assertEqual(record["before"]["state"], "ok")
        self.assertIn("Работы начаты: EXIT основной", out)
        self.assertIn("Зарубежный трафик: переведён на EXIT резервный; на этот сервер не перейдёт", out)
        self.assertIn("Проверка до работ: awg-health: все проверки пройдены", out)
        self.assertIn("cascade-maintenance finish", out)
        self.assertEqual(len(self.notices()), 1)
        self.assertIn("плановые работы: EXIT основной, срок 1 ч", self.notices()[0])
        self.assertIsNone(self.mark(), "отметка ENTRY не ставится: работы на другом сервере")

    def test_term_and_reason_are_recorded(self) -> None:
        code, _out, _err = self.cli("start", "exit2", "--minutes", "20", "--reason", "замена диска")
        self.assertEqual(code, 0)
        self.assertEqual(self.sent("works")[0][2:], ["standby", "--minutes", "20"])
        self.assertEqual(self.remote_calls("password")[0][-1], "20")
        record = self.record()
        self.assertEqual(record["until"], NOW + 1200)
        self.assertEqual(record["reason"], "замена диска")
        self.assertIn("Причина: замена диска", self.notices()[0])

    def test_reason_is_cleaned(self) -> None:
        self.cli("start", "exit", "--reason", "строка\x1b[31m\nвторая" + "я" * 300)
        reason = self.record()["reason"]
        self.assertNotIn("\x1b", reason)
        self.assertNotIn("\n", reason)
        self.assertLessEqual(len(reason), 120)

    def test_other_server_needs_the_password_tier(self) -> None:
        code, out, err = self.cli("start", "exit", "--minutes", "30", tier="open")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("с паролем sudo", err)
        self.assertIn("kalimera-admin-password cascade-maintenance start exit --minutes 30", err)
        self.assertEqual(self.calls, [], "до пароля ничего не запускается и не меняется")
        self.assertIsNone(self.record())

    def test_nothing_starts_when_the_traffic_cannot_be_moved(self) -> None:
        self.works_answer = (1, "", "основной EXIT несёт трафик, а резервный EXIT сейчас не отвечает: увести "
                                    "трафик некуда. Отметка не поставлена.\n")
        code, _out, err = self.cli("start", "exit")
        self.assertEqual(code, 1)
        self.assertIn("увести трафик некуда", err)
        self.assertIn("Работы не начаты", err)
        self.assertIn("cascade-maintenance start exit --keep-traffic", err)
        self.assertIsNone(self.record())
        self.assertEqual(self.remote_calls("password"), [], "отметка на сервере не ставилась")
        self.assertEqual(self.notices(), [])

    def test_keep_traffic_skips_the_move(self) -> None:
        code, out, _err = self.cli("start", "exit", "--keep-traffic")
        self.assertEqual(code, 0)
        self.assertEqual(self.sent("works"), [])
        self.assertIs(self.record()["moved"], False)
        self.assertIn("не уводился (--keep-traffic)", out)

    def test_traffic_that_stayed_is_not_called_moved(self) -> None:
        # Работы на резервном: он трафик не нёс, уводить было нечего.
        _code, out, _err = self.cli("start", "exit2")
        record = self.record()
        self.assertIs(record["moved"], False)
        self.assertEqual(self.path["state"]["active"], "primary")
        self.assertIn("Зарубежный трафик: идёт через EXIT основной, как и до работ", out)
        self.assertEqual(self.notices(), ["AWG ENTRY: плановые работы: EXIT резервный, срок 1 ч"])

    def test_front_has_nowhere_to_move_traffic(self) -> None:
        code, out, _err = self.cli("start", "front")
        self.assertEqual(code, 0)
        self.assertEqual(self.sent("works"), [])
        self.assertIn("FRONT принимает клиентов VLESS", out)
        self.assertEqual(self.remote_calls("password"), [["front", "cascade-maintenance", "mark", "begin", "60"]])
        self.assertIsNone(self.record()["moved"])

    def test_every_start_needs_the_password_tier(self) -> None:
        # Начало работ приостанавливает сообщения и самовосстановление сервера:
        # без пароля sudo оно не выполняется и на самом ENTRY.
        code, out, err = self.cli("start", "entry", "--reason", "замена диска", "--keep-traffic", tier="open")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("kalimera-admin-password cascade-maintenance start entry --reason 'замена диска' "
                      "--keep-traffic", err)
        self.assertEqual(self.calls, [])
        self.assertIsNone(self.mark())
        self.assertIsNone(self.record())

    def test_entry_itself_needs_no_channel(self) -> None:
        code, out, _err = self.cli("start", "entry")
        self.assertEqual(code, 0)
        self.assertEqual(self.remote_calls(), [])
        self.assertEqual(self.calls[0][0], [self.config["health"], "--strict"])
        self.assertEqual(self.calls[0][1].get("KALIMERA_REPORT_STYLE"), "plain")
        mark = self.mark()
        self.assertTrue(mark["active"])
        self.assertEqual((mark["until"], mark["origin"]), (NOW + 3600, "local"))
        self.assertIn("ENTRY несёт весь трафик каскада", out)
        self.assertEqual(self.record()["server"], "entry")
        self.assertEqual(self.notices(), ["AWG ENTRY: плановые работы: ENTRY, срок 1 ч"])

    def test_kept_traffic_on_the_carrying_exit_marks_entry_too(self) -> None:
        # Трафик остаётся на сервере под работами: пока тот не работает, проверки
        # самого ENTRY не проходят, и без отметки он перезапускал бы туннель и
        # слал сообщения об отказе.
        code, out, _err = self.cli("start", "exit", "--keep-traffic", "--minutes", "30")
        self.assertEqual(code, 0)
        mark = self.mark()
        self.assertEqual((mark["until"], mark["active"]), (NOW + 1800, True))
        self.assertIs(self.record()["entry_mark"], True)
        self.assertIn("Отметка на ENTRY: поставлена", out)

    def test_entry_is_not_marked_when_the_traffic_is_elsewhere(self) -> None:
        self.assertEqual(self.cli("start", "exit2", "--keep-traffic")[0], 0)
        self.assertIsNone(self.mark())
        self.assertIs(self.record()["entry_mark"], False)

    def test_forced_stay_marks_entry_and_the_later_move_unmarks_it(self) -> None:
        # Отметка увода поставлена, но трафик остался на сервере (второй EXIT не
        # отвечал устойчиво): ENTRY под отметкой. Повтор команды после перехода
        # трафика отметку ENTRY снимает.
        real = self.fake_run

        def stay(argv, timeout, environment=None):
            if argv[0] == self.config["exit_path"] and argv[1] == "works" and argv[2] != "off":
                self.calls.append((list(argv), dict(environment or {})))
                self.path["works"] = {"path": argv[2], "until": self.now + 3600}
                return 0, "Плановые работы: основной EXIT. Трафик пока идёт через него.\n", ""
            return real(argv, timeout, environment)

        self.ns["run"] = stay
        code, out, _err = self.cli("start", "exit")
        self.assertEqual(code, 0)
        self.assertIn("Зарубежный трафик: остался на этом сервере", out)
        self.assertTrue(self.mark()["active"])
        self.assertIs(self.record()["moved"], False)
        self.ns["run"] = real
        self.assertEqual(self.cli("start", "exit")[0], 0)
        self.assertIsNone(self.mark(), "трафик ушёл: ENTRY снова следит за собой")
        self.assertIs(self.record()["entry_mark"], False)

    def test_interrupted_start_leaves_a_record(self) -> None:
        # Переключатель путей не ответил: увёл ли он трафик, неизвестно.
        self.works_answer = (124, "", "нет ответа за 60 с")
        code, _out, err = self.cli("start", "exit")
        self.assertEqual(code, 1)
        self.assertIn("увёл ли он трафик, неизвестно", err)
        record = self.record()
        self.assertEqual((record["server"], record["stage"]), ("exit", "starting"))
        self.assertEqual(self.remote_calls("password"), [], "отметка на сервере не ставилась")
        _code, out, _err = self.cli("status")
        self.assertIn("Начало работ: не завершено", out)
        # Повтор команды доводит начатое до конца.
        self.works_answer = (0, "Плановые работы: основной EXIT.\n", "")
        self.assertEqual(self.cli("start", "exit")[0], 0)
        self.assertEqual(self.record()["stage"], "started")
        self.assertNotIn("Начало работ", self.cli("status")[1])

    def test_record_exists_before_the_first_change(self) -> None:
        seen: list = []
        real = self.fake_run

        def run(argv, timeout, environment=None):
            if argv[0] == self.config["exit_path"] and argv[1] == "works":
                seen.append(self.record())
            return real(argv, timeout, environment)

        self.ns["run"] = run
        self.assertEqual(self.cli("start", "exit")[0], 0)
        self.assertEqual([(record["server"], record["stage"]) for record in seen], [("exit", "starting")])

    def test_refused_extension_keeps_the_old_term(self) -> None:
        self.cli("start", "exit")
        before = self.record()
        self.works_answer = (1, "", "идёт deploy\n")
        code, _out, err = self.cli("start", "exit", "--minutes", "90")
        self.assertEqual(code, 1)
        self.assertIn("Срок работ не продлён: прежний срок действует", err)
        self.assertEqual(self.record(), before)

    def test_deploy_in_progress_refuses(self) -> None:
        (self.dir / "deploy.active").write_text("", encoding="utf-8")
        os.utime(self.dir / "deploy.active", (NOW - 60, NOW - 60))
        code, _out, err = self.cli("start", "exit")
        self.assertEqual(code, 1)
        self.assertIn("Идёт deploy", err)
        self.assertEqual(self.calls, [])
        # Забытая отметка deploy старше трёх часов не мешает.
        os.utime(self.dir / "deploy.active", (NOW - 4 * 3600, NOW - 4 * 3600))
        self.assertEqual(self.cli("start", "exit")[0], 0)

    def test_servers_go_one_at_a_time(self) -> None:
        self.assertEqual(self.cli("start", "front")[0], 0)
        self.calls.clear()
        code, _out, err = self.cli("start", "exit")
        self.assertEqual(code, 1)
        self.assertIn("Работы уже идут на сервере FRONT", err)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.record()["server"], "front")
        # Срок прежних работ вышел: новые начинаются.
        self.now += 3700
        self.assertEqual(self.cli("start", "exit")[0], 0)
        self.assertEqual(self.record()["server"], "exit")

    def test_repeated_start_extends_the_term(self) -> None:
        self.health["exit"] = (3, HEALTH_WARN, "")
        self.cli("start", "exit", "--reason", "ядро")
        self.now += 1800
        self.calls.clear()
        self.health["exit"] = (1, HEALTH_FAIL, "")
        code, out, _err = self.cli("start", "exit", "--minutes", "90")
        self.assertEqual(code, 0)
        record = self.record()
        self.assertEqual((record["started"], record["until"]), (NOW, NOW + 1800 + 5400))
        self.assertEqual(record["before"]["state"], "warn", "сравнивать нужно с тем, что было до работ")
        self.assertEqual(record["reason"], "ядро")
        self.assertIs(record["moved"], True)
        self.assertIn("(срок продлён)", out)
        self.assertEqual([argv for argv in self.remote_calls() if argv[1] == "awg-health"], [])
        self.assertEqual(self.notices(), [
            "AWG ENTRY: плановые работы: EXIT основной, срок продлён до " + self.ns["clock_text"](NOW + 1800 + 5400)
        ], "продление продлевает и молчание сервера: о нём приходит сообщение")

    def test_mark_failure_is_reported_not_hidden(self) -> None:
        self.mark_answer = (1, "", "EXIT не отвечает по SSH: сервер недоступен или закрыт для ENTRY.\n")
        code, out, _err = self.cli("start", "exit")
        self.assertEqual(code, 0, "трафик уведён и работы начаты: сервер может быть уже выключен")
        self.assertIn("Отметка на сервере: НЕ поставлена (EXIT не отвечает по SSH", out)
        self.assertIn("работают как обычно", out)
        record = self.record()
        self.assertEqual(record["mark"], "failed")
        self.assertIn("не отвечает по SSH", record["mark_detail"])

    def test_unreadable_check_is_unknown_not_ok(self) -> None:
        self.health["exit"] = (1, "", "EXIT не отвечает по SSH: сервер недоступен.\n")
        code, out, _err = self.cli("start", "exit")
        self.assertEqual(code, 0)
        self.assertEqual(self.record()["before"]["state"], "unknown")
        self.assertIn("Проверка до работ: проверку получить не удалось: EXIT не отвечает по SSH", out)
        self.assertNotIn("все проверки пройдены", out)

    def test_problems_before_works_are_remembered(self) -> None:
        self.health["exit"] = (1, HEALTH_FAIL, "")
        _code, out, _err = self.cli("start", "exit")
        before = self.record()["before"]
        self.assertEqual(before["state"], "fail")
        self.assertEqual(before["problems"], ["FAIL служба awg-quick@awg0 активна", "WARN мало памяти"])
        self.assertIn("до работ: FAIL служба awg-quick@awg0 активна", out)

    def test_unknown_and_absent_servers(self) -> None:
        code, _out, err = self.cli("start", "moon")
        self.assertEqual(code, 2)
        self.assertIn("сервер: entry, exit, exit2", err)
        code, _out, err = self.cli("start", "standby")
        self.assertEqual(code, 0, "standby - другое имя резервного EXIT")
        self.assertEqual(self.record()["server"], "exit2")


class SingleExitTests(ProgramCase):
    STANDBY = False
    FRONT = False

    def test_no_second_exit_is_said_plainly(self) -> None:
        code, out, _err = self.cli("start", "exit")
        self.assertEqual(code, 0)
        self.assertEqual(self.sent("works"), [])
        self.assertIn("второго EXIT нет: пока сервер не работает, зарубежный трафик каскада стоит", out)
        self.assertIn("Работы начаты: EXIT,", out)

    def test_entry_is_marked_too_and_unmarked_at_the_end(self) -> None:
        code, out, _err = self.cli("start", "exit", "--minutes", "30")
        self.assertEqual(code, 0)
        mark = self.mark()
        self.assertEqual((mark["until"], mark["active"]), (NOW + 1800, True))
        self.assertIs(self.record()["entry_mark"], True)
        self.assertIn("Отметка на ENTRY: поставлена", out)
        self.assertEqual(self.sent("status"), [], "переключателя путей в каскаде с одним EXIT нет")
        code, out, _err = self.cli("finish")
        self.assertEqual(code, 0)
        self.assertIsNone(self.mark())
        self.assertIn("Отметка на ENTRY: снята", out)

    def test_absent_servers_are_refused(self) -> None:
        for server, text in (("exit2", "В каскаде нет резервного EXIT."), ("front", "В каскаде нет FRONT.")):
            code, _out, err = self.cli("start", server)
            self.assertEqual(code, 2)
            self.assertIn(text, err)
        self.assertEqual(self.calls, [])


class FinishOnEntryTests(ProgramCase):
    def begin(self, server: str = "exit") -> None:
        self.assertEqual(self.cli("start", server)[0], 0)
        self.calls.clear()
        self.now += 1500

    def test_clean_server_ends_the_works(self) -> None:
        self.begin()
        code, out, err = self.cli("finish")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Работы закончены: EXIT основной, шли 25 мин.", out)
        self.assertIn("Проверка после работ: awg-health: все проверки пройдены", out)
        self.assertIn("Отметка на сервере: снята", out)
        self.assertIn("Выбор пути: Плановые работы закончены: основной EXIT отвечает.", out)
        self.assertIn("новых ошибок после работ нет", out)
        self.assertIsNone(self.record())
        self.assertEqual(self.remote_calls("password"), [["exit", "cascade-maintenance", "mark", "end"]])
        self.assertEqual(len(self.sent("works", "off")), 1)
        self.assertIn("плановые работы закончены: EXIT основной, шли 25 мин", self.notices()[0])

    def test_new_failure_keeps_the_works_open(self) -> None:
        self.begin()
        self.health["exit"] = (1, HEALTH_FAIL, "")
        code, out, err = self.cli("finish")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("Работы на сервере EXIT основной не закончены", err)
        self.assertIn("новая ошибка: служба awg-quick@awg0 активна", err)
        self.assertIn("Отметка и увод трафика действуют ещё 35 мин", err)
        self.assertIn("cascade-maintenance finish --force", err)
        self.assertIsNotNone(self.record())
        self.assertEqual(self.remote_calls("password"), [])
        self.assertEqual(self.sent("works", "off"), [])
        self.assertEqual(self.notices(), [])

    def test_failure_that_was_there_before_does_not_block(self) -> None:
        self.health["exit"] = (1, HEALTH_FAIL, "")
        self.begin()
        code, out, _err = self.cli("finish")
        self.assertEqual(code, 0)
        self.assertIn("новых ошибок после работ нет", out)
        self.assertIsNone(self.record())

    def test_warning_alone_does_not_block(self) -> None:
        self.begin()
        self.health["exit"] = (3, HEALTH_WARN, "")
        code, out, _err = self.cli("finish")
        self.assertEqual(code, 0)
        self.assertIn("awg-health: работает, замечаний: 1", out)

    def test_silent_server_keeps_the_works_open(self) -> None:
        self.begin()
        self.health["exit"] = (1, "", "EXIT не отвечает по SSH: сервер недоступен.\n")
        code, _out, err = self.cli("finish")
        self.assertEqual(code, 1)
        self.assertIn("сервер не ответил на проверку", err)
        self.assertIsNotNone(self.record())

    def test_force_ends_the_works_and_says_so(self) -> None:
        self.begin()
        self.health["exit"] = (1, HEALTH_FAIL, "")
        code, out, _err = self.cli("finish", "--force")
        self.assertEqual(code, 3, "код отличает принудительное завершение от чистого")
        self.assertIn("новая ошибка: служба awg-quick@awg0 активна", out)
        self.assertIn("закончено с --force", out)
        self.assertIsNone(self.record())
        self.assertEqual(len(self.sent("works", "off")), 1)
        self.assertIn("(закончены с --force)", self.notices()[0])

    def test_unknown_before_makes_every_failure_new(self) -> None:
        self.health["exit"] = (1, "", "канал не установлен\n")
        self.begin()
        self.health["exit"] = (1, HEALTH_FAIL, "")
        code, _out, err = self.cli("finish")
        self.assertEqual(code, 1)
        self.assertIn("новая ошибка: служба awg-quick@awg0 активна", err)

    def test_other_server_needs_the_password_tier(self) -> None:
        self.begin()
        code, _out, err = self.cli("finish", "--force", tier="open")
        self.assertEqual(code, 2)
        self.assertIn("kalimera-admin-password cascade-maintenance finish --force", err)
        self.assertEqual(self.calls, [])
        self.assertIsNotNone(self.record())

    def test_expired_works_are_checked_and_closed(self) -> None:
        self.begin()
        self.now += 3600
        # Срок вышел: выбор пути уже сам вернулся к обычным правилам.
        self.path["works"] = None
        code, out, _err = self.cli("finish")
        self.assertEqual(code, 0)
        self.assertEqual(self.sent("works", "off"), [])
        self.assertIn("Выбор пути: работает по обычным правилам", out)
        self.assertEqual(self.remote_calls("password"), [["exit", "cascade-maintenance", "mark", "end"]])
        self.assertIsNone(self.record())

    def test_mark_that_cannot_be_removed_is_said(self) -> None:
        self.begin()
        self.mark_answer = (1, "", "EXIT не отвечает по SSH.\n")
        # Проверка сервера при этом прошла раньше, чем пропала связь.
        code, out, _err = self.cli("finish")
        self.assertEqual(code, 0)
        self.assertIn("Отметка на сервере: снять не удалось (EXIT не отвечает по SSH.)", out)
        self.assertIn("перестанет действовать сама", out)

    def test_works_on_entry_end_locally(self) -> None:
        self.assertEqual(self.cli("start", "entry")[0], 0)
        self.calls.clear()
        code, out, _err = self.cli("finish")
        self.assertEqual(code, 0)
        self.assertIsNone(self.mark())
        self.assertIsNone(self.record())
        self.assertEqual(self.remote_calls(), [])
        self.assertIn("Работы закончены: ENTRY", out)

    def test_nothing_to_finish(self) -> None:
        code, out, _err = self.cli("finish")
        self.assertEqual(code, 0)
        self.assertIn("не отмечены", out)
        self.assertNotIn("exit-path works off", out)
        # Изменений нет: прочитано только состояние переключателя путей.
        self.assertEqual([argv[1:] for argv, _env in self.calls], [["status", "--json"]])

    def test_drain_left_by_another_command_is_named(self) -> None:
        # Увод трафика без записи о работах: exit-path works вручную или cascade-reboot.
        self.path["works"] = {"path": "standby", "until": NOW + 600}
        code, out, _err = self.cli("finish")
        self.assertEqual(code, 0)
        self.assertIn("Отметка увода трафика с EXIT при этом стоит", out)
        self.assertIn("exit-path works off", out)
        self.assertEqual(self.sent("works"), [], "чужую отметку команда не снимает")


class StatusTests(ProgramCase):
    def test_no_works(self) -> None:
        code, out, _err = self.cli("status")
        self.assertEqual(code, 0)
        self.assertIn("Плановые работы не идут.", out)
        self.assertIn("cascade-maintenance start СЕРВЕР", out)
        document = json.loads(self.cli("status", "--json")[1])
        self.assertEqual(document, {"schema": 1, "role": "entry", "server": "entry", "local": None, "works": None})

    def test_running_works(self) -> None:
        self.cli("start", "exit", "--minutes", "40", "--reason", "ядро")
        self.now += 600
        _code, out, _err = self.cli("status")
        self.assertIn("Идут работы: EXIT основной, до", out)
        self.assertIn("(ещё 30 мин)", out)
        self.assertIn("Причина: ядро", out)
        self.assertIn("Зарубежный трафик: уведён с этого сервера", out)
        document = json.loads(self.cli("status", "--json")[1])
        works = document["works"]
        self.assertEqual((works["server"], works["title"], works["expired"]), ("exit", "EXIT основной", False))
        self.assertEqual(works["until"], NOW + 2400)

    def test_traffic_is_read_from_the_selector_not_from_the_record(self) -> None:
        self.cli("start", "exit")

        def works() -> dict:
            return json.loads(self.cli("status", "--json")[1])["works"]

        self.assertEqual(works()["traffic"], "away")
        # Увод сняли мимо команды (exit-path auto): запись о работах осталась прежней.
        self.path["works"] = None
        found = works()
        self.assertEqual(found["traffic"], "released")
        self.assertIs(found["moved"], True, "запись не менялась")
        out = self.cli("status")[1]
        self.assertIn("Зарубежный трафик: идёт через EXIT резервный, но увод снят", out)
        self.assertNotIn("уведён с этого сервера", out)
        # Второй EXIT отказал, и трафик вынужденно вернулся на сервер под работами.
        self.path["works"] = {"path": "primary", "until": NOW + 3600}
        self.path["state"]["active"] = "primary"
        self.assertEqual(works()["traffic"], "here")
        self.assertIn("идёт через этот сервер: второй путь не отвечает", self.cli("status")[1])
        # Переключатель не ответил: о трафике ничего не утверждается.
        self.path = {"broken": True}
        self.assertEqual(works()["traffic"], "unknown")
        self.assertIn("Зарубежный трафик: состояние пути не прочитано", self.cli("status")[1])

    def test_works_without_a_path_say_nothing_about_traffic(self) -> None:
        self.cli("start", "front")
        self.calls.clear()
        works = json.loads(self.cli("status", "--json")[1])["works"]
        self.assertEqual((works["traffic"], works["traffic_text"]), ("none", ""))
        self.assertNotIn("Зарубежный трафик", self.cli("status")[1])
        self.assertEqual(self.sent("status"), [], "переключатель путей не спрашивается")

    def test_map_reads_the_real_answer_of_the_program(self) -> None:
        # Стык двух программ: экран состояния разбирает настоящий ответ status --json.
        self.now = int(time.time())
        self.cli("start", "exit", "--reason", "ядро")
        ns = cascade_map.status.Server("entry").namespace
        answer: dict = {}
        ns["run"] = lambda argv, timeout=5, env=None: subprocess.CompletedProcess(argv, 0, answer["out"], "")
        answer["out"] = self.cli("status", "--json")[1]
        found = ns["maintenance_state"]()
        self.assertEqual((found["node"], found["expired"], found["moved"], found["traffic"], found["reason"]),
                         ("exit", False, True, "", "ядро"))
        self.assertAlmostEqual(found["left"], 3600, delta=30)
        # Увод сняли мимо команды: карта больше не говорит «уведён».
        self.path["works"] = None
        answer["out"] = self.cli("status", "--json")[1]
        found = ns["maintenance_state"]()
        self.assertIs(found["moved"], False)
        self.assertTrue(found["traffic"].startswith("идёт через EXIT резервный, но увод снят"), found["traffic"])

    def test_reboot_reads_the_real_answer_of_the_program(self) -> None:
        # Стык с cascade-reboot: по тому же ответу он решает, идут ли работы.
        bash = shutil.which("bash")
        if bash is None or os.name == "nt":
            self.skipTest("нужен bash на Linux")
        self.now = int(time.time())
        fake = self.dir / "cascade-maintenance"

        def works() -> str:
            answer = self.cli("status", "--json")[1].strip()
            fake.write_text(f"#!{bash}\nprintf '%s\\n' {shlex.quote(answer)}\n", encoding="utf-8")
            fake.chmod(0o755)
            with mock.patch.object(reboot.MODULE, "MAINTENANCE_COMMAND", fake), \
                    mock.patch.object(reboot.MODULE, "EXIT_PATH_COMMAND", self.dir / "absent"):
                return reboot.MODULE.works_in_progress()

        self.assertEqual(works(), "")
        self.cli("start", "front")
        self.assertEqual(works(), "FRONT")
        self.now += 4000
        self.assertEqual(works(), "", "работы с вышедшим сроком перезагрузке не мешают")
        self.cli("finish", "--force")
        self.cli("start", "entry")
        self.assertEqual(works(), "ENTRY")

    def test_expired_works_are_a_warning_not_silence(self) -> None:
        self.cli("start", "exit")
        self.now += 4000
        _code, out, _err = self.cli("status")
        self.assertIn("Срок работ на сервере EXIT основной вышел", out)
        self.assertIn("проверка после работ не проводилась", out)
        self.assertIn("cascade-maintenance finish", out)
        self.assertTrue(json.loads(self.cli("status", "--json")[1])["works"]["expired"])

    def test_status_needs_no_root(self) -> None:
        self.cli("start", "exit")
        self.root = False
        self.assertEqual(self.cli("status")[0], 0)
        self.assertEqual(self.cli("status", "--json")[0], 0)
        code, _out, err = self.cli("finish")
        self.assertEqual(code, 2)
        self.assertIn("через управление KalimeraWG", err)

    def test_broken_record_is_no_record(self) -> None:
        path = self.ns["record_path"]()
        path.parent.mkdir(parents=True, exist_ok=True)
        for text in ("", "[]", "{\"server\": \"moon\", \"started\": 1, \"until\": 2}",
                     "{\"server\": \"exit\", \"started\": true, \"until\": 2}",
                     "{\"server\": \"exit\", \"started\": 1, \"until\": 1e400}", "\xff"):
            with self.subTest(text=text):
                path.write_text(text, encoding="utf-8", errors="surrogateescape")
                self.assertIsNone(self.record())
                self.assertEqual(self.cli("status")[0], 0)

    def test_hand_edited_record_cannot_crash_the_program(self) -> None:
        # Файл записи могли править руками: непонятные поля проверки до работ не
        # мешают ни показать состояние, ни продлить срок, ни закончить работы.
        self.cli("start", "exit")
        path = self.ns["record_path"]()
        document = json.loads(path.read_text(encoding="utf-8"))
        for before in ({"state": "fail", "problems": [1, None, "FAIL служба dnsmasq", ["x"]], "more": "много"},
                       {"state": 7, "problems": "FAIL x", "more": -5, "checked": "вчера", "detail": 5},
                       {"problems": {"FAIL": 1}, "more": True}, "строка", ["список"], 5):
            with self.subTest(before=before):
                path.write_text(json.dumps({**document, "before": before}, ensure_ascii=False), encoding="utf-8")
                record = self.record()
                self.assertIsInstance(record["before"], dict)
                for arguments in (("status",), ("status", "--json"), ("start", "exit", "--minutes", "30")):
                    code, _out, err = self.cli(*arguments)
                    self.assertEqual((code, err), (0, ""), arguments)
        path.write_text(json.dumps({**document, "before": {"state": "fail", "problems": [1, "FAIL служба dnsmasq"],
                                                             "more": "много"}}, ensure_ascii=False), encoding="utf-8")
        self.assertEqual(self.record()["before"], {"state": "fail", "problems": ["FAIL служба dnsmasq"], "more": 0,
                                                   "checked": 0})
        # Известная до работ ошибка остаётся известной; работы заканчиваются.
        self.health["exit"] = (1, "FAIL служба dnsmasq\n", "")
        code, out, err = self.cli("finish")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("новых ошибок после работ нет", out)


class MarkTests(ProgramCase):
    ROLE = "exit"

    def test_local_start_sets_only_the_mark(self) -> None:
        code, out, _err = self.cli("start", "--minutes", "30")
        self.assertEqual(code, 0)
        self.assertEqual([argv[0] for argv, _env in self.calls], [self.config["notifier"]],
                         "с EXIT уходит только сообщение о работах: трафик выбирает ENTRY")
        self.assertEqual(self.notices(), ["AWG EXIT основной: плановые работы на этом сервере, до "
                                          + self.ns["clock_text"](NOW + 1800)])
        mark = self.mark()
        self.assertEqual((mark["until"], mark["origin"], mark["active"]), (NOW + 1800, "local", True))
        self.assertIn("Трафик с этого сервера уводит ENTRY", out)
        self.assertIn("cascade-maintenance start exit", out)

    def test_local_start_and_finish_need_the_password_tier(self) -> None:
        # Без пароля sudo оператор не может приостановить сообщения сервера.
        code, out, err = self.cli("start", "--minutes", "30", tier="open")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("kalimera-admin-password cascade-maintenance start --minutes 30", err)
        self.assertIsNone(self.mark())
        self.assertEqual(self.calls, [])
        self.cli("start")
        code, _out, err = self.cli("finish", tier="open")
        self.assertEqual(code, 2)
        self.assertIn("kalimera-admin-password cascade-maintenance finish", err)
        self.assertTrue(self.mark()["active"])

    def test_extension_is_announced(self) -> None:
        self.cli("start", "--minutes", "30")
        self.now += 600
        self.calls.clear()
        self.cli("start", "--minutes", "60", "--reason", "диск")
        self.assertEqual(self.notices(), ["AWG EXIT основной: плановые работы на этом сервере, срок продлён до "
                                          + self.ns["clock_text"](NOW + 600 + 3600) + ". Причина: диск"])

    def test_mark_is_set_only_through_the_admin_channel(self) -> None:
        # Отметку по команде ENTRY принимает канал, открытый ключом изменений.
        code, out, err = self.cli("mark", "begin", "45", tier="open")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("ставит и снимает ENTRY", err)
        self.assertIsNone(self.mark())
        self.cli("mark", "begin", "45")
        self.assertEqual(self.cli("mark", "end", tier="open")[0], 2)
        self.assertTrue(self.mark()["active"])

    def test_mark_beyond_the_longest_term_is_not_active(self) -> None:
        # Такую отметку не могла поставить команда: убежавшие часы или ручная запись.
        path = self.ns["mark_path"]()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{NOW + 720 * 60 + 300}\n", encoding="utf-8")
        self.assertTrue(self.mark()["active"])
        path.write_text(f"{NOW + 720 * 60 + 301}\n", encoding="utf-8")
        self.assertFalse(self.mark()["active"])
        self.assertEqual(self.cli("active")[0], 1)

    def test_other_server_is_refused_here(self) -> None:
        code, _out, err = self.cli("start", "front")
        self.assertEqual(code, 2)
        self.assertIn("начинают на ENTRY", err)
        self.assertIsNone(self.mark())

    def test_mark_from_entry(self) -> None:
        code, out, _err = self.cli("mark", "begin", "45")
        self.assertEqual(code, 0)
        self.assertIn("поставлена", out)
        mark = self.mark()
        self.assertEqual((mark["until"], mark["origin"]), (NOW + 2700, "entry"))
        self.assertEqual(self.cli("active")[0], 0)
        code, out, _err = self.cli("mark", "end")
        self.assertEqual(code, 0)
        self.assertIsNone(self.mark())
        self.assertEqual(self.cli("active")[0], 1)
        self.assertIn("не было", self.cli("mark", "end")[1])

    def test_mark_expires_by_itself(self) -> None:
        self.cli("mark", "begin", "10")
        self.now += 599
        self.assertEqual(self.cli("active")[0], 0)
        self.now += 2
        self.assertEqual(self.cli("active")[0], 1)
        self.assertFalse(self.mark()["active"])
        _code, out, _err = self.cli("status")
        self.assertIn("Плановые работы не идут.", out)
        self.assertIn("срок вышел", out)

    def test_extension_keeps_the_start(self) -> None:
        self.cli("mark", "begin", "10")
        self.now += 300
        self.cli("mark", "begin", "30")
        mark = self.mark()
        self.assertEqual((mark["started"], mark["until"]), (NOW, NOW + 300 + 1800))

    def test_mark_file_is_one_number_first(self) -> None:
        # Первую строку читают программы на bash.
        self.cli("mark", "begin", "10")
        lines = self.ns["mark_path"]().read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], str(NOW + 600))
        self.assertEqual(lines[2], "entry")

    def test_wrong_mark_is_no_mark(self) -> None:
        path = self.ns["mark_path"]()
        path.parent.mkdir(parents=True, exist_ok=True)
        for text in ("", "скоро\n", "-5\n", "1e9\n", "9" * 13 + "\n"):
            with self.subTest(text=text):
                path.write_text(text, encoding="utf-8")
                self.assertIsNone(self.mark())
                self.assertEqual(self.cli("active")[0], 1)
        path.write_bytes(b"\xff\xfe")
        self.assertIsNone(self.mark())

    def test_local_finish_checks_the_server(self) -> None:
        self.cli("start")
        self.health["exit"] = (1, HEALTH_FAIL, "")
        code, _out, err = self.cli("finish")
        self.assertEqual(code, 1)
        self.assertIn("Работы не закончены: отметка оставлена", err)
        self.assertTrue(self.mark()["active"])
        code, out, _err = self.cli("finish", "--force")
        self.assertEqual(code, 1, "ошибки остались: код говорит об этом")
        self.assertIsNone(self.mark())
        self.assertIn("закончены", out)

    def test_finish_of_works_begun_on_entry_points_there(self) -> None:
        self.cli("mark", "begin", "30")
        code, out, _err = self.cli("finish")
        self.assertEqual(code, 0)
        self.assertIn("Эти работы начаты с ENTRY", out)
        self.assertIsNone(self.mark())


class StandbyExitNameTests(ProgramCase):
    ROLE = "exit"
    POSITION = "standby"

    def test_standby_calls_itself_exit2(self) -> None:
        self.assertEqual(self.ns["this_server"](), "exit2")
        _code, out, _err = self.cli("start")
        self.assertIn("(EXIT резервный)", out)
        self.assertIn("cascade-maintenance start exit2", out)


class ArgumentTests(ProgramCase):
    def test_term_is_limited(self) -> None:
        for arguments in (("start", "exit", "--minutes", "721"), ("start", "exit", "--minutes", "-1"),
                          ("mark", "begin", "9999")):
            code, _out, err = self.cli(*arguments)
            self.assertEqual(code, 2, arguments)
            self.assertIn("срок плановых работ: от 1 до 720 минут", err)
        self.assertEqual(self.calls, [])

    def test_mark_end_takes_no_term(self) -> None:
        code, _out, err = self.cli("mark", "end", "5")
        self.assertEqual(code, 2)
        self.assertIn("только при начале работ", err)

    def test_rendered_program_is_valid_for_every_role(self) -> None:
        for role, standby, front, position in (("entry", True, True, "primary"), ("entry", False, False, "primary"),
                                               ("exit", True, True, "standby"), ("exit", False, False, "primary"),
                                               ("front", True, True, "primary")):
            with self.subTest(role=role, standby=standby):
                namespace: dict = {"__name__": "check"}
                exec(compile(render(role, standby, front, position), "cascade-maintenance", "exec"), namespace)
                self.assertEqual(namespace["CONFIG"]["role"], role)
                self.assertEqual(namespace["CONFIG"]["standby_exit"], standby)

    def test_fancy_screen_has_the_same_facts(self) -> None:
        os.environ["KALIMERA_REPORT_STYLE"] = "fancy"
        self.addCleanup(os.environ.pop, "KALIMERA_REPORT_STYLE", None)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            os.environ["KALIMERA_GATEWAY_TIER"] = "password"
            self.addCleanup(os.environ.pop, "KALIMERA_GATEWAY_TIER", None)
            code = self.ns["command_start"](
                self.ns["argparse"].Namespace(server="exit", minutes=0, reason="", keep_traffic=False), "password"
            )
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("работы начаты: EXIT основной", text)
        self.assertIn("Зарубежный трафик", text)


class SelfHealPauseTests(SelfHealCase):
    """Во время работ служба самовосстановления по таймеру ничего не исправляет."""

    def mark(self, seconds: int) -> dict:
        path = self.dir / "works-mark"
        path.write_text(f"{int(time.time()) + seconds}\n{int(time.time())}\nlocal\n\n", encoding="utf-8")
        return {"kalimera_maintenance_mark_path": str(path)}

    def test_scheduled_run_is_skipped_during_works(self) -> None:
        variables = self.mark(1800)
        self.health("last", "служба dnsmasq")
        result = self.run_heal("--scheduled", **variables)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.dir / "health-count").exists(), "проверка даже не запускалась")
        self.assertEqual(self.changes(), [])
        self.assertEqual(self.state()[0], "SKIPPED")
        self.assertRegex(self.state()[3], r"^идут плановые работы до \d\d:\d\d$")

    def test_expired_mark_does_not_pause(self) -> None:
        variables = self.mark(-5)
        self.run_heal("--scheduled", **variables)
        self.assertEqual(self.state()[0], "OK")
        self.assertTrue((self.dir / "health-count").exists())

    def test_wrong_mark_does_not_pause(self) -> None:
        path = self.dir / "works-mark"
        # Последняя - срок дальше наибольшего: такую отметку команда поставить не могла.
        for text in ("", "скоро\n", "99999999999999999999\n", f"{int(time.time()) + 43600}\n"):
            with self.subTest(text=text):
                path.write_text(text, encoding="utf-8")
                self.run_heal("--scheduled", kalimera_maintenance_mark_path=str(path))
                self.assertEqual(self.state()[0], "OK")

    def test_operator_can_still_run_it(self) -> None:
        variables = self.mark(1800)
        result = self.run_heal("run", **variables)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.dir / "health-count").exists())

    def test_status_says_why_it_is_paused(self) -> None:
        text = self.run_heal("status", **self.mark(1800)).stdout
        self.assertIn("приостановлено до", text)
        self.assertIn("идут плановые работы", text)
        self.assertNotIn("приостановлено", self.run_heal("status", **self.mark(-5)).stdout)


class RebootHoldTests(GuardCase):
    """Автоматическая перезагрузка ждёт конца работ; человеку отметка не мешает."""

    def mark(self, seconds: int) -> dict:
        path = self.dir / "works-mark"
        path.write_text(f"{int(time.time()) + seconds}\n", encoding="utf-8")
        return {"kalimera_maintenance_mark_path": str(path)}

    def test_works_hold_the_automatic_reboot(self) -> None:
        code, rows = self.guard(**self.mark(1800))
        self.assertEqual(code, 3, rows)
        self.assertEqual(self.by_status(rows, "HOLD"), ["идут плановые работы"])
        self.assertEqual(self.by_status(rows, "FAIL"), [])
        self.assertEqual(self.by_status(rows, "WAIT"), [])
        detail = next(row[2] for row in rows if row[0] == "HOLD")
        self.assertRegex(detail, r"^до \d\d:\d\d; закончить: cascade-maintenance finish$")

    def test_expired_or_wrong_mark_holds_nothing(self) -> None:
        code, rows = self.guard(**self.mark(-5))
        self.assertEqual(code, 0, rows)
        path = self.dir / "works-mark"
        for text in ("скоро\n", f"{int(time.time()) + 43600}\n"):
            path.write_text(text, encoding="utf-8")
            code, rows = self.guard(kalimera_maintenance_mark_path=str(path))
            self.assertEqual(code, 0, rows)
        path.write_text(f"{int(time.time()) + 43200}\n", encoding="utf-8")
        self.assertEqual(self.guard(kalimera_maintenance_mark_path=str(path))[0], 3, "наибольший срок - 720 минут")


class RealSelectorTests(ProgramCase):
    """Стык двух настоящих программ: cascade-maintenance вызывает настоящий переключатель путей.

    Команды exit-path и его ответ status --json здесь не подставные: их разбирает
    и выполняет сама программа переключателя (в этом же процессе), подменены только
    проверки туннелей и изменение маршрута, как в тестах переключателя.
    """

    def setUp(self) -> None:
        super().setUp()
        self.reach = {"primary": 3, "standby": 3}
        self.routes: list[str] = []
        document = {
            "paths": [
                {"name": "primary", "label": "основной EXIT", "interface": "awg3",
                 "tunnel_address": "10.77.0.2", "peer_tunnel_address": "10.77.0.1"},
                {"name": "standby", "label": "резервный EXIT", "interface": "awg4",
                 "tunnel_address": "10.78.0.2", "peer_tunnel_address": "10.78.0.1"},
            ],
            "probe_targets": [["192.0.2.1", 443], ["192.0.2.2", 443], ["192.0.2.3", 443]],
            "probe_quorum": 2, "probe_timeout_seconds": 1, "fail_threshold": 3, "failback_seconds": 900,
            "drill_seconds": 300, "table": 100, "state_dir": str(self.dir / "run"),
            "mode_file": str(self.dir / "lib" / "mode"), "hold_file": str(self.dir / "no-deploy"),
        }
        self.selector_config = self.dir / "exit-path.json"
        self.selector_config.write_text(json.dumps(document), encoding="utf-8")
        self.cfg = selector.Config(document)
        self.route = "awg3"

        def set_route(_cfg, name: str) -> bool:
            self.route = self.cfg.interface(name)
            self.routes.append(self.route)
            return True

        for name, replacement in {
            "probe_path": lambda _cfg, name: [0.05] * self.reach[name] + [None] * (3 - self.reach[name]),
            "set_route": set_route,
            "current_route_interface": lambda _cfg: self.route,
            "flush_connections": lambda _cfg, previous: None,
            "sync_dns": lambda _cfg, name: None,
            "flush_dns_infra": lambda _cfg: None,
            "log": lambda message: None,
        }.items():
            patcher = mock.patch.object(selector, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(selector.os, "geteuid", lambda: 0)
        patcher.start()
        self.addCleanup(patcher.stop)
        # Оба пути давно отвечают, трафик на основном. Время переключателя настоящее.
        self.ns["clock"] = time.time
        start = int(time.time()) - 1200
        for index in range(100):
            selector.tick(self.cfg, start + index * 10)
        fake = self.fake_run

        def run(argv: list[str], timeout: float, environment: dict | None = None) -> tuple[int, str, str]:
            if argv[0] != self.config["exit_path"]:
                return fake(argv, timeout, environment)
            self.calls.append((list(argv), dict(environment or {})))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = selector.main(argv[1:], config_path=self.selector_config)
                except SystemExit as stop:
                    code = int(stop.code or 0)
            return code, out.getvalue(), err.getvalue()

        self.ns["run"] = run

    def active(self) -> str:
        return selector.read_state(self.cfg)["active"]

    def test_works_move_the_traffic_and_finish_returns_it(self) -> None:
        code, out, err = self.cli("start", "exit", "--minutes", "30")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self.active(), "standby")
        self.assertEqual(self.routes, ["awg4"])
        path, until = selector.read_works(self.cfg, int(time.time()))
        self.assertEqual(path, "primary")
        self.assertAlmostEqual(until, time.time() + 1800, delta=10)
        self.assertIn("Зарубежный трафик: переведён на EXIT резервный", out)
        self.assertIs(self.record()["moved"], True)
        _code, out, _err = self.cli("status")
        self.assertIn("Зарубежный трафик: уведён с этого сервера", out)
        code, out, err = self.cli("finish")
        self.assertEqual((code, err), (0, ""))
        # Основной EXIT отвечал всё время работ: трафик вернулся той же командой.
        self.assertEqual(self.active(), "primary")
        self.assertEqual(self.routes, ["awg4", "awg3"])
        self.assertFalse(self.cfg.works_file.exists())
        self.assertIn("Выбор пути: Плановые работы закончены: основной EXIT. Трафик идёт через него.", out)
        self.assertIsNone(self.record())

    def test_real_refusal_stops_the_start(self) -> None:
        self.reach["standby"] = 0
        now = int(time.time())
        for index in range(4):
            selector.tick(self.cfg, now - 40 + index * 10)
        code, _out, err = self.cli("start", "exit")
        self.assertEqual(code, 1)
        self.assertIn("основной EXIT несёт трафик, а резервный EXIT сейчас не отвечает: увести трафик некуда", err)
        self.assertIn("Работы не начаты", err)
        self.assertEqual(self.active(), "primary")
        self.assertFalse(self.cfg.works_file.exists())
        self.assertIsNone(self.record())
        self.assertEqual(self.remote_calls("password"), [], "отметка на сервере не ставилась")

    def test_works_on_the_standby_leave_the_traffic_alone(self) -> None:
        code, out, _err = self.cli("start", "exit2")
        self.assertEqual(code, 0)
        self.assertEqual(self.active(), "primary")
        self.assertEqual(self.routes, [])
        self.assertEqual(selector.read_works(self.cfg, int(time.time()))[0], "standby")
        self.assertIn("Зарубежный трафик: идёт через EXIT основной, как и до работ", out)
        self.assertIs(self.record()["moved"], False)

    def test_term_runs_out_by_itself_in_both_programs(self) -> None:
        self.cli("start", "exit", "--minutes", "1")
        self.assertEqual(self.active(), "standby")
        later = int(time.time()) + 120
        state = selector.tick(self.cfg, later)
        self.assertEqual(state["active"], "primary", "срок вышел: выбор пути по обычным правилам")
        self.ns["clock"] = lambda: later
        _code, out, _err = self.cli("status")
        self.assertIn("Срок работ на сервере EXIT основной вышел", out)

    def test_map_reads_the_real_selector_answer(self) -> None:
        self.cli("start", "exit")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            selector.main(["status", "--json"], config_path=self.selector_config)
        document = json.loads(out.getvalue())
        self.assertEqual(document["works"]["path"], "primary")
        self.assertEqual(document["mode"], "auto", "работы - не закрепление пути")
        self.assertEqual(document["state"]["active"], "standby")


class ReportRowTests(unittest.TestCase):
    """Отчёт сервера для cascade-check: строка о работах и строка о локальных настройках."""

    def setUp(self) -> None:
        self.bash = shutil.which("bash")
        if self.bash is None or os.name == "nt":
            self.skipTest("нужен bash на Linux")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.mark = self.dir / "mark"
        self.settings = self.dir / "kalimera-settings"
        environment = jinja2.Environment(trim_blocks=True, keep_trailing_newline=True)
        environment.filters["quote"] = lambda value: shlex.quote(str(value))
        environment.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
        self.report = self.dir / "kalimera-report"
        self.report.write_text(environment.from_string(REPORT.read_text(encoding="utf-8")).render(
            awg_node_role="exit", kalimera_maintenance_mark_path=str(self.mark),
            kalimera_settings_command_path=str(self.settings)), encoding="utf-8")

    def rows(self, function: str) -> list[list[str]]:
        result = subprocess.run([self.bash, "-c", f"source {shlex.quote(str(self.report))}\n{function}\n"],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        rows = [line.split("\t") for line in result.stdout.splitlines()]
        for row in rows:
            self.assertEqual(len(row), 6, row)
        return rows

    def test_works_are_a_remark_with_the_server_name(self) -> None:
        self.assertEqual(self.rows("check_works"), [], "отметки нет - строки нет")
        self.mark.write_text(f"{int(time.time()) + 1800}\n{int(time.time())}\nentry\n\n", encoding="utf-8")
        (row,) = self.rows("check_works")
        self.assertEqual(row[:3], ["EXIT", "WARN", "идут плановые работы"])
        self.assertRegex(row[3], r"^до \d\d:\d\d: сообщения сервера в Telegram и самовосстановление приостановлены$")
        self.assertEqual(row[4], "закончить и проверить сервер: на ENTRY cascade-maintenance finish")

    def test_expired_or_wrong_mark_gives_no_row(self) -> None:
        for text in (f"{int(time.time()) - 5}\n", "скоро\n", "", "99999999999999\n", f"{int(time.time()) + 43600}\n"):
            with self.subTest(text=text):
                self.mark.write_text(text, encoding="utf-8")
                self.assertEqual(self.rows("check_works"), [])

    def program(self, line: str, code: int = 0) -> None:
        self.settings.write_text("#!/usr/bin/env bash\n[[ \"$*\" == --report ]] || exit 2\n"
                                 f"printf '%s\\n' {shlex.quote(line)}\nexit {code}\n", encoding="utf-8")
        self.settings.chmod(0o755)

    def test_local_settings_row_comes_from_the_program(self) -> None:
        self.assertEqual(self.rows("check_settings"), [], "программы нет - строки нет")
        self.program("OK\x1fнастройки сервера\x1fсовпадают с конфигурацией каскада\x1f")
        self.assertEqual(self.rows("check_settings"),
                         [["EXIT", "OK", "настройки сервера", "совпадают с конфигурацией каскада", "", ""]])
        self.program("WARN\x1fнастройки сервера\x1fследующий deploy вернёт: самовосстановление\x1fkalimera-settings")
        self.assertEqual(self.rows("check_settings"), [[
            "EXIT", "WARN", "настройки сервера", "следующий deploy вернёт: самовосстановление", "kalimera-settings", ""]])

    def test_unexpected_answer_gives_no_row(self) -> None:
        for line in ("", "FAIL\x1fнастройки сервера\x1fx\x1f", "что-то не то"):
            with self.subTest(line=line):
                self.program(line)
                self.assertEqual(self.rows("check_settings"), [])
        # Программа завершилась с ошибкой, но строку напечатала: строка отчёта остаётся.
        self.program("OK\x1fнастройки сервера\x1fсовпадают с конфигурацией каскада\x1f", code=1)
        self.assertEqual(len(self.rows("check_settings")), 1)

    def test_both_rows_are_part_of_the_report(self) -> None:
        text = REPORT.read_text(encoding="utf-8")
        main = text[text.index("main() {"):]
        self.assertLess(main.index("check_revision"), main.index("check_works"))
        self.assertLess(main.index("check_works"), main.index("check_settings"))


FAKE_CURL = """#!/usr/bin/env bash
# Подставной curl: записывает текст сообщения; настройки с токеном читает из stdin.
cat >/dev/null
for argument in "$@"; do
    # Сообщение из нескольких строк записывается одной строкой журнала.
    case "$argument" in text=*) text="${argument#text=}"; printf '%s\\n' "${text//$'\\n'/ | }" >>"$FAKE_DIR/sent.log" ;; esac
done
"""
FAKE_AUDIT = """#!/usr/bin/env bash
cat "$FAKE_DIR/audit.txt" 2>/dev/null
exit "$(cat "$FAKE_DIR/audit.code" 2>/dev/null || echo 0)"
"""


class TelegramMuteTests(unittest.TestCase):
    """Во время работ сервер не шлёт свои сообщения; после них - как обычно."""

    def setUp(self) -> None:
        self.bash = shutil.which("bash")
        if self.bash is None or os.name == "nt":
            self.skipTest("нужен bash на Linux")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        for name, body in (("curl", FAKE_CURL), ("server-audit", FAKE_AUDIT)):
            (self.bin / name).write_text(body, encoding="utf-8")
            (self.bin / name).chmod(0o755)
        (self.dir / "telegram.env").write_text("TELEGRAM_BOT_TOKEN=1:x\nTELEGRAM_CHAT_ID=1\n", encoding="utf-8")
        self.state = self.dir / "state"
        self.mark_file = self.dir / "works-mark"
        environment = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined,
                                         keep_trailing_newline=True)
        environment.filters["quote"] = lambda value: shlex.quote(str(value))
        environment.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
        text = environment.from_string(MONITOR.read_text(encoding="utf-8")).render(
            awg_telegram_monitor_env_path=str(self.dir / "telegram.env"),
            awg_telegram_monitor_state_dir=str(self.state),
            awg_node_role="exit",
            awg_telegram_label="main",
            awg_server_audit_path=str(self.bin / "server-audit"),
            kalimera_maintenance_mark_path=str(self.mark_file),
            # Ошибка проверки подтверждается сразу: срок ожидания тут не проверяется.
            awg_telegram_monitor_fail_delay=0,
        )
        self.script = self.dir / "awg-telegram-monitor"
        self.script.write_text(text, encoding="utf-8")

    def works(self, seconds: int) -> None:
        self.mark_file.write_text(f"{int(time.time()) + seconds}\n", encoding="utf-8")

    def audit(self, code: int, text: str = "") -> None:
        (self.dir / "audit.code").write_text(str(code), encoding="utf-8")
        (self.dir / "audit.txt").write_text(text, encoding="utf-8")

    def monitor(self, *arguments: str, always: bool = False) -> int:
        env = {**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "FAKE_DIR": str(self.dir)}
        env.pop("CREDENTIALS_DIRECTORY", None)
        env.pop("KALIMERA_NOTIFY_ALWAYS", None)
        if always:
            env["KALIMERA_NOTIFY_ALWAYS"] = "1"
        result = subprocess.run([self.bash, str(self.script), *arguments], capture_output=True, text=True,
                                env=env, timeout=60)
        self.assertEqual(result.stderr, "")
        return result.returncode

    def sent(self) -> list[str]:
        path = self.dir / "sent.log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def test_ready_message_is_held_back_during_works(self) -> None:
        self.works(1800)
        # Код 75 - «задержано»: для отправителя это неудачная доставка. Код 3 значит
        # «Telegram не настроен», и после него отправители сообщение забывают.
        self.assertEqual(self.monitor("--notify", "WARP не отвечает"), 75)
        self.assertEqual(self.sent(), [])

    def test_real_sender_keeps_the_held_message_until_the_works_end(self) -> None:
        # Настоящая очередь сторожа WARP: во время работ сообщение остаётся в ней и
        # уходит первой же отправкой после них.
        now = int(time.time())
        cfg = types.SimpleNamespace(notify_command=[self.bash, str(self.script), "--notify"], notice_timeout=30)
        state = {"notices": [{"text": "AWG EXIT: WARP не отвечает", "at": now}]}
        environment = {"PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "FAKE_DIR": str(self.dir)}
        with mock.patch.dict(os.environ, environment), mock.patch.object(warp, "log", lambda message: None):
            os.environ.pop("KALIMERA_NOTIFY_ALWAYS", None)
            os.environ.pop("CREDENTIALS_DIRECTORY", None)
            self.works(1800)
            self.assertFalse(warp.send_notices(cfg, state, now), "очередь не изменилась")
            self.assertEqual(len(state["notices"]), 1)
            self.assertEqual(self.sent(), [])
            self.works(-5)
            self.assertTrue(warp.send_notices(cfg, state, now))
        self.assertEqual(state["notices"], [])
        self.assertEqual(self.sent(), ["[main] AWG EXIT: WARP не отвечает"])

    def test_message_about_the_works_themselves_passes(self) -> None:
        self.works(1800)
        self.assertEqual(self.monitor("--notify", "плановые работы начаты", always=True), 0)
        self.assertEqual(self.sent(), ["[main] плановые работы начаты"])

    def test_ready_message_goes_as_before_without_works(self) -> None:
        self.assertEqual(self.monitor("--notify", "WARP не отвечает"), 0)
        self.works(-5)
        self.assertEqual(self.monitor("--notify", "срок вышел"), 0)
        self.mark_file.write_text("скоро\n", encoding="utf-8")
        self.assertEqual(self.monitor("--notify", "отметка неверна"), 0)
        self.works(43600)
        self.assertEqual(self.monitor("--notify", "срок дальше наибольшего"), 0)
        self.assertEqual(len(self.sent()), 4)

    def test_failed_check_is_silent_during_works_and_loud_after(self) -> None:
        self.audit(0)
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(self.sent(), [], "первый запуск: состояние исправно, сообщать не о чем")
        self.works(1800)
        self.audit(1, "FAIL служба awg-quick@awg0 активна\n")
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(self.sent(), [])
        self.assertEqual((self.state / "status").read_text(encoding="utf-8").strip(), "healthy",
                         "прежнее состояние не тронуто")
        # Работы кончились, а сервер так и неисправен: сообщение приходит.
        self.works(-5)
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(len(self.sent()), 1)
        self.assertIn("проверка состояния не пройдена", self.sent()[0])

    def test_planned_reboot_is_not_announced(self) -> None:
        self.audit(0)
        self.monitor()
        (self.state / "boot-id").write_text("00000000-0000-0000-0000-000000000000\n", encoding="utf-8")
        self.works(1800)
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(self.sent(), [])
        # Загрузка запомнена: после работ «сервер перезапущен» уже не придёт.
        self.works(-5)
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(self.sent(), [])

    def test_reboot_without_works_is_announced_as_before(self) -> None:
        self.audit(0)
        self.monitor()
        (self.state / "boot-id").write_text("00000000-0000-0000-0000-000000000000\n", encoding="utf-8")
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(self.sent(), ["[main] AWG EXIT: сервер перезапущен; состояние исправно"])

    def test_foreign_root_key_is_reported_even_during_works(self) -> None:
        self.audit(0)
        self.monitor()
        self.works(1800)
        self.audit(0, "WARN root authorized_keys содержит посторонний ключ\n")
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(len(self.sent()), 1)
        self.assertIn("посторонний root SSH-ключ", self.sent()[0])

    def test_foreign_root_key_is_reported_when_the_check_fails_too(self) -> None:
        # Сервер под работами проверку обычно не проходит: сообщение о постороннем
        # ключе от этого не зависит и срока подтверждения ошибки не ждёт.
        self.audit(0)
        self.monitor()
        self.works(1800)
        self.audit(1, "FAIL служба awg-quick@awg0 активна\nWARN root authorized_keys содержит посторонний ключ\n")
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(len(self.sent()), 1)
        self.assertIn("посторонний root SSH-ключ", self.sent()[0])
        self.assertNotIn("проверка состояния не пройдена", self.sent()[0])
        # То же сообщение не повторяется при каждой проверке.
        self.assertEqual(self.monitor(), 0)
        self.assertEqual(len(self.sent()), 1)


class MapWorksTests(cascade_map.MapCase):
    """Карта и меню: сервер под работами назван, его молчание - замечание, а не отказ каскада."""

    def menu(self, answers: list, document: object, role: str = "entry", **changes: object) -> menus.Screen:
        screen = menus.Screen(role, answers, **changes)
        screen.runner.cascade = document
        return screen

    def tree(self, document: dict, role: str = "entry", **changes: object) -> object:
        return self.menu([], document, role, **changes).menu.tree()

    def works(self, node: str = "exit", left: int = 1500, moved: bool = True, expired: bool = False,
              traffic: str = "") -> None:
        self.ns["maintenance_state"] = lambda: {"node": node, "expired": expired, "left": 0 if expired else left,
                                                "moved": moved, "traffic": traffic, "reason": "ядро"}

    def away(self) -> None:
        """Основной EXIT под работами не отвечает; трафик несёт резервный."""
        self.down = {cascade_map.HOSTS["exit"]}
        self.server.paths = cascade_map.paths(active="standby", primary={"fail": 5, "reached": 0},
                                              standby={"cold": False})

    def test_silent_server_under_works_is_a_remark_not_a_failure(self) -> None:
        self.cache(self.healthy_reports())
        self.away()
        document = self.document()
        failures = [problem for problem in document["problems"] if problem["level"] == "FAIL"]
        self.assertEqual([(problem["server"], problem["what"]) for problem in failures],
                         [("EXIT основной", "не отвечает по SSH")], "без работ это отказ")
        self.works()
        document = self.document()
        self.assertEqual([problem for problem in document["problems"] if problem["level"] == "FAIL"], [])
        whats = [problem["what"] for problem in document["problems"] if problem["node"] == "exit"]
        self.assertIn("не отвечает по SSH (идут плановые работы)", whats)
        self.assertIn("идут плановые работы", whats)
        works = next(problem for problem in document["problems"] if problem["kind"] == "maintenance")
        self.assertEqual(works["detail"], "ещё 25 мин; зарубежный трафик с сервера уведён; причина: ядро")
        self.assertEqual(works["advice"], "закончить и проверить сервер: cascade-maintenance finish")
        self.assertEqual(document["verdict"]["level"], "WARN")
        self.assertIn("трафик через EXIT идёт", document["verdict"]["text"])
        self.assertIn("плановые работы: EXIT основной", document["verdict"]["text"])
        self.assertEqual(document["maintenance"]["node"], "exit")

    def test_other_servers_keep_their_failures(self) -> None:
        self.cache(self.healthy_reports())
        self.works()
        self.down = {cascade_map.HOSTS["front"]}
        document = self.document()
        self.assertEqual([(problem["server"], problem["level"]) for problem in document["problems"]
                          if problem["kind"] == "management"], [("FRONT", "FAIL")])
        self.assertEqual(document["verdict"]["level"], "FAIL")

    def test_expired_works_soften_nothing_and_ask_for_a_check(self) -> None:
        self.cache(self.healthy_reports())
        self.away()
        self.works(expired=True)
        document = self.document()
        self.assertEqual([problem["what"] for problem in document["problems"] if problem["level"] == "FAIL"],
                         ["не отвечает по SSH"])
        expired = next(problem for problem in document["problems"] if problem["kind"] == "maintenance")
        self.assertEqual(expired["what"], "срок плановых работ вышел")
        self.assertIn("проверка сервера после работ не проводилась", expired["detail"])
        self.assertIn("плановые работы: EXIT основной - срок вышел", document["verdict"]["text"])

    def test_report_row_of_the_same_works_is_not_repeated(self) -> None:
        rows = self.healthy_reports()
        rows.append(["EXIT", "WARN", "идут плановые работы", "до 14:30: сообщения сервера приостановлены", "", ""])
        rows.append(["EXIT", "FAIL", "служба awg-quick@awg0 активна", "", "awg-health --strict", ""])
        rows.append(["FRONT", "WARN", "идут плановые работы", "до 15:00: сообщения сервера приостановлены", "", ""])
        self.cache(rows)
        self.works()
        problems = self.document()["problems"]
        self.assertEqual([problem["kind"] for problem in problems if problem["node"] == "exit"
                          and problem["what"].startswith("идут плановые работы")], ["maintenance"])
        # Ошибка из отчёта сервера под работами - замечание.
        self.assertEqual([problem["level"] for problem in problems
                          if problem["what"] == "служба awg-quick@awg0 активна"], ["WARN"])
        # Работы, начатые на самом FRONT (ENTRY о них не знает), видны по его отчёту.
        self.assertEqual([(problem["server"], problem["kind"]) for problem in problems
                          if problem["node"] == "front"], [("FRONT", "report")])

    def test_screen_names_the_works(self) -> None:
        self.cache(self.healthy_reports())
        self.works(left=600, moved=False)
        text = " ".join(self.screen(self.document()).split())
        self.assertIn("Плановые работы ! EXIT основной · ещё 10 мин · закончить: cascade-maintenance finish", text)
        self.assertIn("EXIT основной: идут плановые работы - ещё 10 мин; причина: ядро", text)

    def test_traffic_that_is_not_away_is_said_in_the_selector_words(self) -> None:
        self.cache(self.healthy_reports())
        self.works(left=600, moved=False, traffic="идёт через EXIT резервный, но увод снят")
        document = self.document()
        works = next(problem for problem in document["problems"] if problem["kind"] == "maintenance")
        self.assertEqual(works["detail"], "ещё 10 мин; зарубежный трафик идёт через EXIT резервный, но увод снят; "
                                          "причина: ядро")
        text = " ".join(self.screen(document).split())
        self.assertIn("EXIT основной · ещё 10 мин · зарубежный трафик идёт через EXIT резервный, но увод снят", text)
        self.assertNotIn("трафик уведён", text)

    def test_local_settings_of_a_server_are_shown_without_being_a_problem(self) -> None:
        rows = self.healthy_reports()
        text = "локально изменено: DoT-серверы, российский прокси выключен — действуют вместо конфигурации"
        rows.append(["ENTRY", "OK", "настройки сервера", text, "kalimera-settings", ""])
        rows.append(["EXIT", "OK", "настройки сервера", "совпадают с конфигурацией каскада", "", ""])
        rows.append(["FRONT", "WARN", "настройки сервера", "следующий deploy вернёт: самовосстановление",
                     "kalimera-settings", ""])
        self.cache(rows)
        document = self.document()
        overrides = {node["id"]: node["overrides"] for node in document["nodes"]}
        self.assertEqual(overrides, {"front": "", "entry": text, "exit": "", "exit2": ""})
        # Местное изменение, которое deploy оставит, - сведение: в проблемы не попадает.
        self.assertEqual([(problem["server"], problem["what"]) for problem in document["problems"]],
                         [("FRONT", "настройки сервера")])
        screen = " ".join(self.screen(document).split())
        self.assertRegex(screen, r"Настройки · ENTRY · локально изменено: DoT-серверы, российский прокси выключен — "
                                 r"действуют вместо конфигурации \(замечено [0-9: -]+\) · подробно: kalimera-settings")
        actions = self.server_actions("ENTRY", document=document)
        self.assertEqual(actions["Настройки сервера: что действует и откуда"].note, text)
        self.assertIn("значения конфигурации каскада",
                      self.server_actions("EXIT основной", document=document)[
                          "Настройки сервера: что действует и откуда"].note)

    def test_login_screen_names_the_works(self) -> None:
        text = self.server.screen(login=True)
        self.assertNotIn("Плановые работы", text)
        self.works(node="front", left=900, moved=False)
        for login in (True, False):
            flat = " ".join(self.server.screen(login=login).split())
            self.assertIn("Плановые работы ! FRONT: ещё 15 мин · закончить: cascade-maintenance finish", flat)
        self.works(expired=True)
        flat = " ".join(self.server.screen(login=True).split())
        self.assertIn("Плановые работы ! EXIT основной: срок вышел, сервер после работ не проверен", flat)
        # На самом сервере работы заканчивают там же; начатые с ENTRY - на ENTRY.
        exit_server = cascade_map.status.Server("exit")
        exit_server.namespace["maintenance_state"] = lambda: {"node": "exit", "expired": False, "left": 600,
                                                             "moved": False, "reason": ""}
        flat = " ".join(exit_server.screen(login=True).split())
        self.assertIn("Плановые работы ! EXIT основной: ещё 10 мин · закончить: cascade-maintenance finish ┌", flat)
        self.assertNotIn("cascade-maintenance finish на ENTRY", flat)
        # FRONT видит только свою отметку; работы на другом сервере заканчивает ENTRY.
        self.works(node="exit2", left=600)
        self.assertIn("cascade-maintenance finish", " ".join(self.server.screen(login=True).split()))

    def test_reboot_notice_waits_for_the_end_of_the_works(self) -> None:
        # Отметку этого сервера экран состояния читает так же, как программы на bash.
        mark = self.root / "works-mark"
        self.ns["WORKS_MARK"] = mark
        active = self.ns["works_mark_active"]
        self.assertFalse(active())
        now = int(time.time())
        for text, expected in ((f"{now + 600}\n{now}\nlocal\n\n", True), (f"{now + 43200}\n", True),
                               (f"{now - 5}\n", False), (f"{now + 43600}\n", False), ("скоро\n", False), ("", False)):
            with self.subTest(text=text):
                mark.write_text(text, encoding="utf-8")
                self.assertIs(active(), expected)
        # Сообщение не отправляется и отметка «сообщено» не ставится: оно уйдёт после работ.
        source = (ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2").read_text(encoding="utf-8")
        notice = source[source.index("def send_telegram_reboot_notification() -> None:"):]
        notice = notice[:notice.index("\n\n\n")]
        self.assertLess(notice.index("    if works_mark_active():\n        return\n"), notice.index("subprocess.Popen("))
        self.assertLess(notice.index("    if works_mark_active():\n        return\n"),
                        notice.index("REBOOT_NOTICE_MARK.write_text("))

    def test_state_is_read_from_the_program(self) -> None:
        answers: dict = {}
        real = self.ns["run"]

        def run(argv, timeout=5, env=None):
            if argv[:1] == [self.ns["MAINTENANCE_COMMAND"]]:
                self.assertEqual(argv[1:], ["status", "--json"])
                answer = answers.get("out")
                return None if answer is None else subprocess.CompletedProcess(argv, answers.get("code", 0), answer, "")
            return real(argv, timeout, env)

        self.ns["run"] = run
        state = self.ns["maintenance_state"]
        self.assertIsNone(state(), "программа не ответила: карта о работах ничего не утверждает")
        now = time.time()
        answers["out"] = json.dumps({"schema": 1, "role": "entry", "server": "entry", "local": None, "works": {
            "server": "exit2", "started": now - 600, "until": now + 1200, "moved": True, "traffic": "elsewhere",
            "traffic_text": "идёт через EXIT основной; отметки увода нет", "reason": "диск\x1b[31m"}})
        found = state()
        # «Уведён» говорит только ответ переключателя путей, а не запись о начале работ.
        self.assertEqual((found["node"], found["expired"], found["moved"], found["traffic"]),
                         ("exit2", False, False, ""))
        answers["out"] = json.dumps({"schema": 1, "works": {
            "server": "exit", "started": now - 600, "until": now + 1200, "moved": False, "traffic": "away",
            "traffic_text": "уведён с этого сервера, идёт через EXIT резервный"}})
        self.assertEqual((state()["moved"], state()["traffic"]), (True, ""))
        answers["out"] = json.dumps({"schema": 1, "works": {
            "server": "exit", "started": now - 600, "until": now + 1200, "moved": True, "traffic": "released",
            "traffic_text": "идёт через EXIT резервный, но увод снят\x1b[31m"}})
        found = state()
        self.assertIs(found["moved"], False)
        self.assertTrue(found["traffic"].startswith("идёт через EXIT резервный, но увод снят"), found["traffic"])
        self.assertNotIn("\x1b", found["traffic"])
        answers["out"] = json.dumps({"schema": 1, "role": "entry", "server": "entry", "local": None, "works": {
            "server": "exit2", "started": now - 600, "until": now + 1200, "moved": False, "reason": "диск\x1b[31m"}})
        found = state()
        self.assertEqual((found["node"], found["expired"], found["moved"]), ("exit2", False, False))
        self.assertAlmostEqual(found["left"], 1200, delta=5)
        self.assertNotIn("\x1b", found["reason"])
        answers["out"] = json.dumps({"schema": 1, "works": {"server": "exit", "started": 1, "until": now - 5}})
        self.assertTrue(state()["expired"])
        # Отметка этого сервера (EXIT и FRONT): работы на нём самом.
        answers["out"] = json.dumps({"schema": 1, "server": "front", "works": None,
                                     "local": {"until": now + 300, "active": True, "reason": ""}})
        self.assertEqual(state()["node"], "front")
        answers["out"] = json.dumps({"schema": 1, "server": "front", "works": None,
                                     "local": {"until": now - 300, "active": False}})
        self.assertIsNone(state(), "истёкшая отметка - не работы")
        for broken in ("", "[]", "{\"works\": {\"server\": \"moon\", \"until\": 5}}",
                       "{\"works\": {\"server\": \"exit\", \"until\": \"скоро\"}}", "{\"works\": {\"server\": \"exit\"}}"):
            answers["out"] = broken
            self.assertIsNone(state(), broken)
        answers.update(out="{}", code=1)
        self.assertIsNone(state())

    def server_actions(self, title: str, role: str = "entry", document: dict | None = None) -> dict:
        section = self.tree(document or self.document(), role).children[0]
        server = next(child for child in section.children if child.title == title)
        return {child.title: child for child in server.children}

    def test_menu_offers_works_on_every_server(self) -> None:
        self.cache(self.healthy_reports())
        commands = {title: self.server_actions(title)["Начать плановые работы на этом сервере"].command
                    for title in ("FRONT", "ENTRY", "EXIT основной", "EXIT резервный")}
        self.assertEqual(commands, {
            "FRONT": "cascade-maintenance start front {minutes:--minutes}",
            "ENTRY": "cascade-maintenance start entry {minutes:--minutes}",
            "EXIT основной": "cascade-maintenance start exit {minutes:--minutes}",
            "EXIT резервный": "cascade-maintenance start exit2 {minutes:--minutes}",
        })
        start = self.server_actions("EXIT основной")["Начать плановые работы на этом сервере"]
        self.assertIn("Зарубежный трафик заранее перейдёт на другой EXIT, если тот отвечает", start.confirm)
        self.assertIn("По истечении срока работы кончаются сами", start.confirm)
        self.assertIn("клиенты VLESS этого каскада без связи",
                      self.server_actions("FRONT")["Начать плановые работы на этом сервере"].confirm)
        self.assertNotIn("Закончить плановые работы и проверить сервер", self.server_actions("EXIT основной"))
        settings = self.server_actions("EXIT резервный")["Настройки сервера: что действует и откуда"]
        self.assertEqual((settings.command, settings.at), ("kalimera-settings", "exit2"))

    def test_menu_offers_to_finish_the_works_that_go_on(self) -> None:
        self.cache(self.healthy_reports())
        self.works(node="exit2")
        actions = self.server_actions("EXIT резервный")
        self.assertEqual(actions["Продлить срок плановых работ"].confirm, "", "продление трафик не трогает")
        self.assertEqual(actions["Закончить плановые работы и проверить сервер"].command, "cascade-maintenance finish")
        self.assertEqual(actions["Закончить работы несмотря на ошибки"].command, "cascade-maintenance finish --force")
        self.assertNotIn("Закончить плановые работы и проверить сервер", self.server_actions("FRONT"))

    def test_start_runs_on_entry_with_the_sudo_password(self) -> None:
        self.cache(self.healthy_reports())
        actions = self.server_actions("EXIT основной")
        position = list(actions).index("Начать плановые работы на этом сервере") + 1
        screen = self.menu(["1", "5", str(position), "45", "y", "q"], self.document()).run()
        self.assertEqual(screen.commands, [["cascade-maintenance", "start", "exit", "--minutes", "45"]])
        # Команда меняет другой сервер: шлюз с паролем sudo, как в оболочке.
        self.assertEqual(screen.runner.lines[-1][:2], ["sudo", menus.menu_module.PASSWORD_GATEWAY])
        self.assertTrue(menus.menu_module.needs_password(["cascade-maintenance", "finish", "--force"]))
        self.assertFalse(menus.menu_module.needs_password(["cascade-maintenance"]))
        self.assertTrue(menus.menu_module.needs_password(["cascade-maintenance", "start"], False),
                        "начало работ приостанавливает сообщения сервера: с паролем sudo на любом сервере")
        self.assertTrue(menus.menu_module.needs_password(["cascade-maintenance", "finish"], False))
        self.assertFalse(menus.menu_module.needs_password(["cascade-maintenance", "status"], False))

    def test_other_server_offers_works_only_on_itself(self) -> None:
        ns = cascade_map.status.Server("exit").namespace
        ns["tcp_probe"] = lambda host, port, timeout=2.5: {"state": "up", "ms": 1, "checked": ns["utc_clock"]()}
        document = json.loads(json.dumps(ns["cascade_document"]()))
        actions = self.server_actions("EXIT основной", "exit", document)
        start = actions["Начать плановые работы на этом сервере"]
        self.assertEqual((start.command, start.at), ("cascade-maintenance start {minutes:--minutes}", "local"))
        self.assertIn("Второго EXIT нет", start.confirm)


FAKE_EXIT_PATH = """#!/usr/bin/env bash
# Подставной exit-path: записывает вызов; код и ответ задаются файлами теста.
# Чтение состояния в журнал не попадает: оно ничего не меняет.
if [[ "$1" == status ]]; then
    works=null
    [[ ! -e "{directory}/works-mark" ]] || works="{{\\"path\\": \\"$(cat "{directory}/works-mark")\\", \\"until\\": 1}}"
    printf '{{"mode": "auto", "state": {{"active": "primary"}}, "works": %s}}\\n' "$works"
    exit 0
fi
printf '%s\\n' "$*" >>"{log}"
if [[ "$1" == works && "$2" != off && -e "{directory}/works-refused" ]]; then
    echo 'основной EXIT несёт трафик, а резервный EXIT сейчас не отвечает: увести трафик некуда.' >&2
    exit 1
fi
[[ "$2" == off ]] && echo 'Плановые работы закончены: основной EXIT отвечает.' || echo "Плановые работы: $2, срок 30 мин."
"""


class RebootDrainTests(unittest.TestCase):
    """cascade-reboot уводит трафик с EXIT перед его перезагрузкой и возвращает выбор пути после."""

    def setUp(self) -> None:
        if shutil.which("bash") is None or os.name == "nt":
            self.skipTest("нужен bash на Linux")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.log = self.root / "exit-path.log"
        self.events: list[str] = []
        fake = self.root / "exit-path"
        fake.write_text(FAKE_EXIT_PATH.format(log=self.log, directory=self.root), encoding="utf-8")
        fake.chmod(0o755)
        patcher = mock.patch.object(reboot.MODULE, "EXIT_PATH_COMMAND", fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.production = self.root / "production"
        (self.production / "group_vars" / "all").mkdir(parents=True)
        (self.production / "group_vars" / "all" / "vault.yml").write_text("x", encoding="utf-8")
        (self.root / "vault.pass").write_text("pass\n", encoding="utf-8")

    def hosts(self, standby: bool = True) -> dict:
        exits = {"exit-main": {"ansible_host": "198.51.100.20"}}
        if standby:
            exits["exit-spare"] = {"ansible_host": "198.51.100.40", "exit_standby": True}
        document = {"all": {"children": {
            "entry": {"hosts": {"entry-a": {"ansible_host": "192.0.2.10"}}},
            "exit": {"hosts": exits},
            "front": {"hosts": {"front-a": {"ansible_host": "203.0.113.30"}}},
        }}}
        reboot.MODULE.yaml_write(self.production / "hosts.yml", document)
        return document

    def settings(self, **values: object) -> None:
        reboot.MODULE.yaml_write(self.production / "group_vars" / "all" / "main.yml", values)

    def calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def reboot(self, *, refuses: str = "", returns: bool = True, cascade: bool = True,
               force: bool = False) -> str | None:
        """Запуск cascade-reboot --yes; события: перезагрузки серверов и вызовы exit-path по порядку."""
        real_run = subprocess.run

        def run(argv, **options):
            if argv[0] == "systemctl":
                return reboot.completed(3)
            result = real_run(argv, **options)
            if argv[1:3] != ["status", "--json"]:
                self.events.append("exit-path " + " ".join(argv[1:]))
            return result

        def schedule(*arguments):
            # refuses - сервер, перезагрузку которого запланировать не удалось.
            if arguments[-1] == refuses:
                return False
            self.events.append(f"reboot {arguments[-1]}")
            return True

        error = None
        with mock.patch.object(reboot.MODULE, "run_reboot_guard", side_effect=reboot.guards()), \
                mock.patch.object(reboot.MODULE.subprocess, "run", side_effect=run), \
                mock.patch.object(reboot.MODULE, "read_boot_id", return_value=reboot.BOOT_A), \
                mock.patch.object(reboot.MODULE, "schedule_host_reboot", side_effect=schedule), \
                mock.patch.object(reboot.MODULE, "wait_for_host_reboot", return_value=returns), \
                mock.patch.object(reboot.MODULE, "wait_for_cascade", return_value=cascade), \
                mock.patch.object(reboot.MODULE, "schedule_entry_reboot"), \
                mock.patch("builtins.print") as printed:
            try:
                reboot.MODULE.run_cascade_reboot(self.root, self.production, self.root / "vault.pass",
                                                 confirmed=True, force=force)
            except SystemExit as stop:
                error = str(stop)
        self.printed = [str(call.args[0]) for call in printed.call_args_list if call.args]
        return error

    def test_path_of_a_server_in_the_plan(self) -> None:
        document = self.hosts()
        path = reboot.MODULE.reboot_exit_path
        self.assertEqual(path(document, "exit-main"), "primary")
        self.assertEqual(path(document, "exit-spare"), "standby")
        self.assertEqual(path(document, "front"), "")
        self.assertEqual(path(document, "entry"), "")
        # Один EXIT: уводить трафик некуда.
        self.assertEqual(path(self.hosts(standby=False), "exit"), "")
        self.assertEqual(path({}, "exit"), "")

    def test_switch_is_read_from_the_inventory(self) -> None:
        enabled = reboot.MODULE.reboot_drain_enabled
        self.assertTrue(enabled(self.production), "без настройки увод включён")
        for value, expected in ((True, True), (False, False), ("false", False), ("no", False), ("yes", True)):
            with self.subTest(value=value):
                self.settings(cascade_reboot_drain_enabled=value)
                self.assertIs(enabled(self.production), expected)
        (self.production / "group_vars" / "all" / "main.yml").write_text(": : :", encoding="utf-8")
        self.assertTrue(enabled(self.production))

    def test_each_exit_is_drained_before_its_reboot_and_released_after(self) -> None:
        self.hosts()
        self.assertIsNone(self.reboot())
        self.assertEqual(self.events, [
            "reboot front",
            "exit-path works standby --minutes 30", "reboot exit-spare", "exit-path works off",
            "exit-path works primary --minutes 30", "reboot exit-main", "exit-path works off",
        ])
        self.assertIn("  выбор пути: Плановые работы: primary, срок 30 мин.", self.printed)

    def test_single_exit_is_rebooted_as_before(self) -> None:
        self.hosts(standby=False)
        self.assertIsNone(self.reboot())
        self.assertEqual(self.events, ["reboot front", "reboot exit"])
        self.assertEqual(self.calls(), [])

    def test_switch_off_keeps_the_old_behaviour(self) -> None:
        self.hosts()
        self.settings(cascade_reboot_drain_enabled=False)
        self.assertIsNone(self.reboot())
        self.assertEqual(self.events, ["reboot front", "reboot exit-spare", "reboot exit-main"])

    def test_refused_drain_does_not_stop_the_reboot(self) -> None:
        self.hosts()
        (self.root / "works-refused").write_text("", encoding="utf-8")
        self.assertIsNone(self.reboot())
        self.assertEqual([event for event in self.events if event.startswith("reboot")],
                         ["reboot front", "reboot exit-spare", "reboot exit-main"])
        self.assertNotIn("exit-path works off", self.events, "отметки нет - снимать нечего")
        self.assertTrue(any("трафик заранее не уведён" in line and "перейдёт на второй EXIT сам" in line
                            for line in self.printed))

    def test_server_that_did_not_reboot_gets_the_path_back_at_once(self) -> None:
        self.hosts()
        error = self.reboot(refuses="exit-main")
        self.assertIn("Не удалось запланировать перезагрузку exit-main", error)
        # Сервер не перезагружался: трафик уводили зря, отметка снимается сразу.
        self.assertEqual(self.events[-2:], ["exit-path works primary --minutes 30", "exit-path works off"])

    def test_broken_cascade_keeps_the_traffic_away(self) -> None:
        self.hosts()
        error = self.reboot(cascade=False)
        self.assertIn("После перезагрузки front каскад не прошёл проверку", error)
        # С --force перезагрузка идёт дальше; отметка работ на EXIT после неудачной
        # проверки не снимается: она кончится сама.
        self.events.clear()
        self.assertIsNone(self.reboot(cascade=False, force=True))
        self.assertEqual(self.events, [
            "reboot front",
            "exit-path works standby --minutes 30", "reboot exit-spare",
            "exit-path works primary --minutes 30", "reboot exit-main",
        ])

    def test_reboot_is_refused_while_the_works_go_on(self) -> None:
        # Работы на одном EXIT: весь зарубежный трафик идёт через второй, и его
        # перезагрузка остановила бы трафик.
        self.hosts()
        (self.root / "works-mark").write_text("standby", encoding="utf-8")
        error = self.reboot()
        self.assertIn("во время плановых работ каскад не перезагружается", error)
        self.assertEqual(self.events, [])
        self.assertTrue(any("идут плановые работы: резервный EXIT" in line for line in self.printed))
        # С --force перезагрузка идёт, но отметку оператора не меняет и не снимает.
        self.assertIsNone(self.reboot(force=True))
        self.assertEqual(self.events, ["reboot front", "reboot exit-spare", "reboot exit-main"])
        self.assertEqual(self.calls(), [])
        self.assertTrue(any("отметка плановых работ уже стоит (резервный EXIT): перезагрузка её не меняет" in line
                            for line in self.printed))

    def test_works_mark_on_the_third_path_is_seen_too(self) -> None:
        # Отметка exit-path works third без записи cascade-maintenance: раньше её не
        # видели ни отказ перезагрузки, ни увод трафика, и перезагрузка ставила свою
        # отметку поверх.
        self.hosts()
        (self.root / "works-mark").write_text("third", encoding="utf-8")
        self.assertEqual(reboot.MODULE.exit_path_works(), "третий EXIT")
        self.assertEqual(reboot.MODULE.works_in_progress(), "третий EXIT")
        self.assertIn("во время плановых работ каскад не перезагружается", self.reboot())
        self.assertEqual(self.events, [])

    def maintenance(self, document: dict) -> mock._patch:
        fake = self.root / "cascade-maintenance"
        fake.write_text("#!/usr/bin/env bash\n[[ \"$*\" == 'status --json' ]] || exit 2\n"
                        f"printf '%s\\n' {shlex.quote(json.dumps(document, ensure_ascii=False))}\n", encoding="utf-8")
        fake.chmod(0o755)
        return mock.patch.object(reboot.MODULE, "MAINTENANCE_COMMAND", fake)

    def test_works_on_any_server_are_read_from_the_program(self) -> None:
        self.hosts()
        works = {"server": "front", "title": "FRONT", "expired": False}
        with self.maintenance({"schema": 1, "works": works, "local": None}):
            self.assertEqual(reboot.MODULE.works_in_progress(), "FRONT")
            self.assertIn("во время плановых работ каскад не перезагружается", self.reboot())
        self.assertEqual(self.events, [])
        # Работы с вышедшим сроком перезагрузке не мешают; отметка самого ENTRY мешает.
        with self.maintenance({"schema": 1, "works": {**works, "expired": True}, "local": None}):
            self.assertEqual(reboot.MODULE.works_in_progress(), "")
        with self.maintenance({"schema": 1, "works": None, "local": {"active": True, "until": 5}}):
            self.assertEqual(reboot.MODULE.works_in_progress(), "ENTRY")
        with self.maintenance({"schema": 1, "works": None, "local": {"active": False, "until": 5}}):
            self.assertEqual(reboot.MODULE.works_in_progress(), "")

    def test_automatic_reboot_waits_for_the_end_of_the_works(self) -> None:
        self.hosts()
        (self.root / "works-mark").write_text("primary", encoding="utf-8")
        state = self.root / "auto"
        state.mkdir()
        with mock.patch.multiple(reboot.MODULE, AUTO_OFF_FILE=state / "auto-off",
                                 AUTO_BLOCK_FILE=state / "auto-blocked"), \
                mock.patch.object(reboot.MODULE, "run_reboot_guard",
                                  side_effect=AssertionError("во время работ предохранители не запускаются")) as guard:
            decision = reboot.MODULE.decide_auto_reboot(
                self.root, self.production / "hosts.yml", self.root / "vault.pass", ["exit", "entry"],
                reboot.MODULE.AutoRebootSettings(), [("ENTRY", "OK", "служба dnsmasq", "", "", "")])
        self.assertEqual((decision.action, decision.reason), ("deferred", "идут плановые работы: основной EXIT"))
        guard.assert_not_called()

    def test_missing_program_is_not_an_error(self) -> None:
        self.hosts()
        with mock.patch.object(reboot.MODULE, "EXIT_PATH_COMMAND", self.root / "absent"):
            self.assertIsNone(self.reboot())
        self.assertEqual(self.events, ["reboot front", "reboot exit-spare", "reboot exit-main"])

    def automatic(self, refuses: str = "") -> None:
        self.hosts()
        real_run = subprocess.run

        def run(argv, **options):
            if argv[1:3] != ["status", "--json"]:
                self.events.append("exit-path " + " ".join(argv[1:]))
            return real_run(argv, **options)

        def schedule(*arguments):
            # refuses - сервер, перезагрузку которого запланировать не удалось.
            if arguments[-1] == refuses:
                return False
            self.events.append(f"reboot {arguments[-1]}")
            return True

        state = self.root / "auto"
        state.mkdir(exist_ok=True)
        with mock.patch.multiple(
                reboot.MODULE, AUTO_LAST_FILE=state / "auto-last", AUTO_STATUS_FILE=state / "auto-status",
                AUTO_BLOCK_FILE=state / "auto-blocked", AUTO_PENDING_FILE=state / "auto-pending"), \
                mock.patch.object(reboot.MODULE, "run_reboot_guard", side_effect=reboot.guards()), \
                mock.patch.object(reboot.MODULE.subprocess, "run", side_effect=run), \
                mock.patch.object(reboot.MODULE, "read_boot_id", return_value=reboot.BOOT_A), \
                mock.patch.object(reboot.MODULE, "schedule_host_reboot", side_effect=schedule), \
                mock.patch.object(reboot.MODULE, "wait_for_host_reboot", return_value=True), \
                mock.patch.object(reboot.MODULE, "wait_for_cascade", return_value=True), \
                mock.patch.object(reboot.MODULE, "telegram_notify", return_value=True), \
                mock.patch("builtins.print"):
            reboot.MODULE.execute_auto_reboot(self.root, self.production / "hosts.yml", self.root / "vault.pass",
                                              ("exit-spare", "exit-main"))

    def test_automatic_reboot_drains_too(self) -> None:
        self.automatic()
        self.assertEqual(self.events, [
            "exit-path works standby --minutes 30", "reboot exit-spare", "exit-path works off",
            "exit-path works primary --minutes 30", "reboot exit-main", "exit-path works off",
        ])

    def test_automatic_reboot_that_was_not_scheduled_gives_the_path_back(self) -> None:
        # Сервер не перезагружался: трафик уводили зря, отметка снимается сразу.
        self.automatic(refuses="exit-main")
        self.assertEqual(self.events[-2:], ["exit-path works primary --minutes 30", "exit-path works off"])
        self.assertNotIn("reboot exit-main", self.events)


class EntryHealthDuringWorksTests(unittest.TestCase):
    """ENTRY не считает ошибкой молчание основного EXIT, с которого трафик уведён на время работ.

    Функция awg-health выполняется настоящим bash и читает отметку, которую записал
    настоящий переключатель путей.
    """

    def setUp(self) -> None:
        self.bash = shutil.which("bash")
        if self.bash is None or os.name == "nt":
            self.skipTest("нужен bash на Linux")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.cfg = selector.Config({
            "paths": [
                {"name": "primary", "label": "основной EXIT", "interface": "awg3",
                 "tunnel_address": "10.77.0.2", "peer_tunnel_address": "10.77.0.1"},
                {"name": "standby", "label": "резервный EXIT", "interface": "awg4",
                 "tunnel_address": "10.78.0.2", "peer_tunnel_address": "10.78.0.1"},
            ],
            "probe_targets": [["192.0.2.1", 443]], "probe_quorum": 1, "probe_timeout_seconds": 1,
            "fail_threshold": 3, "failback_seconds": 900, "drill_seconds": 300, "table": 100,
            "state_dir": str(self.dir / "run"), "mode_file": str(self.dir / "lib" / "mode"),
        })
        text = HEALTH.read_text(encoding="utf-8")
        start = text.index("primary_exit_works_away() {")
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["quote"] = lambda value: shlex.quote(str(value))
        environment.filters["dirname"] = os.path.dirname
        self.function = environment.from_string(text[start:text.index("\n}\n", start) + 3]).render(
            entry_exit_path_mode_file=str(self.dir / "lib" / "mode"), entry_exit_interface="awg3")

    def away(self, active: str = "awg4") -> bool:
        script = f"active_exit_if() {{ printf '%s' {shlex.quote(active)}; }}\n{self.function}\nprimary_exit_works_away\n"
        result = subprocess.run([self.bash, "-c", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.stderr, "")
        self.assertIn(result.returncode, (0, 1))
        return result.returncode == 0

    def test_planned_silence_of_the_primary_exit_is_not_checked(self) -> None:
        self.assertFalse(self.away(), "отметки нет: проверка рукопожатия проводится")
        now = int(time.time())
        selector.write_works(self.cfg, "primary", now + 1800)
        self.assertTrue(self.away())
        # Трафик вынужденно вернулся на основной EXIT: его туннель проверяется как обычно.
        self.assertFalse(self.away(active="awg3"))
        # Работы на резервном EXIT основного пути не касаются.
        selector.write_works(self.cfg, "standby", now + 1800)
        self.assertFalse(self.away())

    def test_expired_far_or_wrong_marker_changes_nothing(self) -> None:
        now = int(time.time())
        self.cfg.works_file.parent.mkdir(parents=True, exist_ok=True)
        for text in (f"primary {now - 5}\n", f"primary {now + 43600}\n", "primary скоро\n", "primary\n", "",
                     f"sideways {now + 600}\n", f"{now + 600}\n"):
            with self.subTest(text=text):
                self.cfg.works_file.write_text(text, encoding="utf-8")
                self.assertFalse(self.away())
        self.cfg.works_file.write_text(f"primary {now + 43200}\n", encoding="utf-8")
        self.assertTrue(self.away(), "наибольший срок работ - 720 минут")

    def test_both_handshake_checks_give_way_to_the_works(self) -> None:
        text = HEALTH.read_text(encoding="utf-8")
        passed = ("if primary_exit_works_away; then\n    check_passed 'handshake ENTRY–EXIT не проверяется: на основном "
                  "EXIT идут плановые работы, трафик идёт через резервный'\nelse\n    check 'свежий handshake ENTRY–EXIT' ")
        self.assertEqual(text.count(passed), 2, "ядро и AWG 3+")
        # Без резервного EXIT уводить трафик некуда: проверка остаётся как была.
        for part in text.split(passed)[:2]:
            self.assertTrue(part.rstrip().endswith("{% if entry_standby_exit_enabled | default(false) | bool %}"),
                            part[-200:])
        # Файл отметки - тот же, что пишет переключатель путей при настройках по умолчанию.
        self.assertIn("entry_exit_path_mode_file | default('/var/lib/kalimera-exit-path/mode')", text)
        self.assertEqual(self.cfg.works_file, self.dir / "lib" / "works")


if __name__ == "__main__":
    unittest.main()
