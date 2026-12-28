"""Регрессионные тесты второго прохода аудита 2026-12-22: экраны и канал команд.

Продолжение tests/test_audit_20261222.py; остальные области второго прохода -
в файлах tests/test_audit_medium_*.py. Каждый тест воспроизводит найденную
ошибку: на коде до исправления он не проходит. Номера в названиях классов -
номера находок из AUDIT_REPORT.md.
"""

from __future__ import annotations

import io
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import test_cascade_check as check_base
import test_kalimera_remote as remote_base
import test_kalimera_settings as settings_base
import test_status_screen as status_base
import test_tunnel_management as tunnel_base
from test_standby_exit import selector

row = check_base.row
THIRD_HOST = "198.51.100.60"
# Адреса EXIT внутри туннелей: основного, резервного и третьего.
TUNNELS = {"exit": "10.9.0.2", "exit2": "10.9.1.2", "exit3": "10.9.2.2"}
PUBLIC = {"exit": remote_base.EXIT_HOST, "exit2": remote_base.STANDBY_HOST, "exit3": THIRD_HOST}


class Channel:
    """Канал команд ENTRY с подставным ssh: каскад с тремя EXIT и адресами внутри туннелей.

    Стенд тот же, что у tests/test_kalimera_remote.py (ChannelTests): программа
    сервера выполняется подставным ssh. Какой порт «отвечает», решает набор
    answering; вызовы переключателя путей записывает подставная программа.
    """

    def __init__(self, case: unittest.TestCase, tunnels: bool = True) -> None:
        self.stand = remote_base.ChannelTests("call")
        self.stand.setUp()
        case.addCleanup(self.stand.doCleanups)
        self.root = self.stand.root
        self.ready = self.stand.ready
        options = {"cascade_check_third_present": True, "cascade_check_third_host": THIRD_HOST,
                   "cascade_check_third_port": remote_base.PORT}
        if tunnels:
            options.update(cascade_check_exit_tunnel_host=TUNNELS["exit"],
                           cascade_check_standby_tunnel_host=TUNNELS["exit2"],
                           cascade_check_third_tunnel_host=TUNNELS["exit3"])
        self.ns = self.stand.ns = remote_base.program("entry", **options)
        for target, host in PUBLIC.items():
            self.stand.mark(target, host)
        self.opener = self.root / "exit-path"
        self.opener.write_text(f'#!/bin/sh\necho "$*" >>"{self.root}/opener.log"\n', encoding="utf-8")
        self.opener.chmod(0o755)
        # Какие адреса открывают порт SSH и какие проверялись.
        self.answering: set = set(PUBLIC.values()) | {remote_base.FRONT_HOST}
        self.probed: list = []
        self.ns.update(VIEW_KEY=self.stand.view_key, ADMIN_KEY=self.stand.admin_key, READY_DIR=self.ready,
                       SSH=str(self.root / "bin" / "ssh"), ROUTE_DIR=self.root / "route",
                       PATH_OPENER=str(self.opener), tcp_open=self.tcp_open)

    def tcp_open(self, host: str, port: int, seconds: float = 5) -> bool:
        self.probed.append(host)
        return host in self.answering

    def call(self, target: str, *argv: str, tier: str = "open") -> tuple:
        return self.stand.call(tier, target, *(argv or ("exit-warp", "status")))

    def fail_once(self, flag: str, target: str) -> tuple:
        (self.root / flag).write_text("", encoding="utf-8")
        result = self.call(target)
        (self.root / flag).unlink()
        return result

    def opened(self) -> list:
        return self.stand.log("opener.log")

    def ssh_calls(self) -> list:
        return self.stand.log("ssh-calls.log")

    def mark(self, target: str) -> dict | None:
        path = self.ready / f"{target}.blocked"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def pause_is_over(self, target: str) -> dict:
        """Пауза после обрыва до входа прошла: отметка сдвинута в прошлое на её срок."""
        return pause_is_over(self.ready / f"{target}.blocked", self.ns)

    def shown_before_the_switch(self) -> list:
        """Что оператор видел в stderr к каждому вызову переключателя путей."""
        shown: list = []
        real = self.ns["open_resting_path"]

        def spy(target: str = "") -> None:
            # Во время команды sys.stderr - поток стенда (remote_base.Stream).
            shown.append(sys.stderr.text())
            real(target)

        self.ns["open_resting_path"] = spy
        return shown


def pause_is_over(path: Path, ns: dict) -> dict:
    mark = json.loads(path.read_text(encoding="utf-8"))
    shift = ns["HANDSHAKE_PAUSE_SECONDS"] + 1
    mark.update(since=mark["since"] - shift, until=mark["until"] - shift)
    path.write_text(json.dumps(mark), encoding="utf-8")
    return mark


class Ui02SettingsKnowTheThirdExit(settings_base.SettingsCase):
    """UI-02. kalimera-settings не знал третьего EXIT.

    exit-path use third и exit-path prefer third пишут в файлы слово third, а в
    списке настроек такого состояния не было. Экран, --json и строка для
    cascade-check показывали значение конфигурации («автоматический», «EXIT
    основной») и «совпадают с конфигурацией каскада» при закреплённом пути.
    """

    def switch(self, server: settings_base.Server, fastest: bool = False) -> types.SimpleNamespace:
        """Те поля настроек переключателя путей, по которым он пишет свои файлы."""
        return types.SimpleNamespace(
            mode_file=Path(server.paths["exit_path_mode"]),
            prefer_file=Path(server.paths["exit_path_prefer"]),
            fastest_default=fastest,
        )

    def test_path_pinned_to_the_third_exit_is_a_local_change(self) -> None:
        server = self.server("entry", third_exit=True)
        # Файл пишет сам переключатель: то же слово, что на сервере.
        selector.write_mode(self.switch(server), selector.THIRD)
        row = server.row("exit_path_mode")
        self.assertEqual((row["effective"], row["source"]), ("закреплён: EXIT третий", "local"))
        self.assertEqual((row["config"], row["differs"]), ("автоматический", True))
        self.assertEqual((row["command"], row["back"]), ("exit-path use third", "exit-path auto"))
        self.assertEqual((row["after_deploy"], row["level"]), (settings_base.KEEP, "INFO"))
        self.assertEqual(server.document()["changed"], 1)
        self.assertEqual(server.report(), [
            "OK", "настройки сервера",
            "локально изменено: путь до EXIT закреплён: третий — действуют вместо конфигурации",
            "kalimera-settings"])
        self.assertIn("вернуть: exit-path auto", settings_base.flat(server.screen()))

    def test_third_exit_as_the_usual_path_is_a_local_change_in_both_modes(self) -> None:
        plain = self.server("entry", third_exit=True)
        selector.write_prefer(self.switch(plain), selector.THIRD)
        row = plain.row("exit_path_prefer")
        self.assertEqual((row["effective"], row["source"], row["config"]), ("EXIT третий", "local", "EXIT основной"))
        self.assertEqual((row["command"], row["back"]), ("exit-path prefer third", "exit-path prefer primary"))
        self.assertEqual(plain.report()[2], "локально изменено: обычный путь: EXIT третий — действуют вместо конфигурации")
        # Самый быстрый путь в настройках deploy: названный путь - изменение, возврат - prefer auto.
        fast = self.server("entry", third_exit=True, fastest_path=True)
        selector.write_prefer(self.switch(fast, fastest=True), selector.THIRD)
        row = fast.row("exit_path_prefer_fastest")
        self.assertEqual((row["effective"], row["source"], row["config"]),
                         ("EXIT третий", "local", "самый быстрый путь"))
        self.assertEqual((row["command"], row["back"]), ("exit-path prefer third", "exit-path prefer auto"))

    def test_every_path_the_switch_can_write_is_a_state_of_the_list(self) -> None:
        items = {item["key"]: item for item in settings_base.REGISTRY}
        self.assertEqual(sorted(items["exit_path_mode"]["states"]), sorted(selector.PATH_NAMES))
        # Выбор по умолчанию переключатель хранит отсутствием файла: его слова в списке нет.
        self.assertEqual(sorted(items["exit_path_prefer"]["states"]),
                         sorted({*selector.PATH_NAMES, selector.SELECTION_AUTO} - {selector.PRIMARY}))
        self.assertEqual(sorted(items["exit_path_prefer_fastest"]["states"]), sorted(selector.PATH_NAMES))
        features = settings_base.DEFAULTS["settings_features"]
        for key in ("exit_path_mode", "exit_path_prefer", "exit_path_prefer_fastest"):
            self.assertEqual(items[key]["states"][selector.THIRD]["needs"], ["third_exit"], key)
            for name, state in items[key]["states"].items():
                self.assertLessEqual(set(state.get("needs", [])), set(features), f"{key}.{name}")

    def test_word_third_without_the_third_exit_is_ignored_like_the_switch_does(self) -> None:
        # Третий EXIT отключён, а файл остался: его удаляет только отключение резервного.
        # Переключатель читает такое слово как автоматический выбор и основной путь.
        server = self.server("entry", third_exit=False)
        server.write("exit_path_mode", "third\n")
        server.write("exit_path_prefer", "third\n")
        cfg = types.SimpleNamespace(names=(selector.PRIMARY, selector.STANDBY), fastest_default=False,
                                    mode_file=Path(server.paths["exit_path_mode"]),
                                    prefer_file=Path(server.paths["exit_path_prefer"]))
        self.assertEqual((selector.read_mode(cfg), selector.read_selection(cfg)), ("auto", (False, "")))
        rows = server.rows()
        self.assertEqual((rows["exit_path_mode"]["effective"], rows["exit_path_mode"]["source"]),
                         ("автоматический", "default"))
        self.assertEqual((rows["exit_path_prefer"]["effective"], rows["exit_path_prefer"]["source"]),
                         ("EXIT основной", "default"))
        self.assertEqual(server.document()["changed"], 0)

    def test_function_of_the_third_exit_follows_the_inventory(self) -> None:
        expression = settings_base.DEFAULTS["settings_features"]["third_exit"]
        engine = settings_base.environment()
        for standby, third, wanted in ((True, True, True), (True, False, False), (False, True, False)):
            with self.subTest(standby=standby, third=third):
                text = engine.from_string(expression).render(
                    entry_standby_exit_enabled=standby, entry_third_exit_enabled=third)
                self.assertIs(settings_base.boolean(text), wanted)
        # Без переменных (EXIT и FRONT) функции нет.
        self.assertIs(settings_base.boolean(engine.from_string(expression).render()), False)


class Ui04StoppedAutomationDoesNotPromiseAReboot(unittest.TestCase):
    """UI-04. Отчёт обещал автоматическую перезагрузку при остановленной автоматике.

    kalimera-report не читал отметку команды cascade-reboot auto off, а при
    остановке после неудачи ставил рядом с замечанием строку «OK перезагрузка
    выполнится автоматически». EXIT и FRONT отметок ENTRY не видят: их строка шла в
    отчёт каскада как есть, и сервер до трёх недель ждал перезагрузки при итоге OK.
    """

    REQUIRED = "требуется перезагрузка после обновления системы"
    PROMISE = "перезагрузка после обновления выполнится автоматически"
    BY_HAND = ("на ENTRY: cascade-reboot --yes перезагрузит серверы каскада по одному с проверкой; "
               "включить автоматику: cascade-reboot auto on")
    OFF = "выключена командой cascade-reboot auto off"
    BLOCKED = "остановлена после неудачи"

    def report_stand(self) -> check_base.KalimeraReportTests:
        """kalimera-report с отметками автоматики и требованием перезагрузки во временном каталоге."""
        stand = check_base.KalimeraReportTests("run_report")
        stand.setUp()
        self.addCleanup(stand.tearDown)
        (stand.dir / "reboot").mkdir()
        return stand

    def cascade_stand(self) -> check_base.CascadeCheckTests:
        """cascade-check, который ищет отметки автоматики во временном каталоге."""
        stand = check_base.CascadeCheckTests("run_body")
        stand.setUp()
        self.addCleanup(stand.tearDown)
        (stand.dir / "reboot").mkdir()
        stand.script.write_text(
            check_base.render(check_base.CASCADE, **check_base.cascade_values(stand.dir, stand.key),
                              awg_auto_reboot_state_dir=str(stand.dir / "reboot")),
            encoding="utf-8")
        return stand

    def test_entry_report_with_automation_switched_off_by_command(self) -> None:
        stand = self.report_stand()
        (stand.dir / "reboot" / "auto-off").write_text("2026-12-20 08:00:00 UTC\n", encoding="utf-8")
        # Перезагрузка не требуется: выключенная автоматика - выбор оператора, а не замечание.
        self.assertEqual(stand.run_report("check_reboot\n"), row("ENTRY", "OK", "перезагрузка не требуется"))
        (stand.dir / "reboot-required").write_text("", encoding="utf-8")
        self.assertEqual(
            stand.run_report("check_reboot\n"),
            row("ENTRY", "WARN", self.REQUIRED, f"автоматическая перезагрузка {self.OFF}", self.BY_HAND))

    def test_entry_report_with_automation_stopped_after_a_failure(self) -> None:
        stand = self.report_stand()
        (stand.dir / "reboot" / "auto-blocked").write_text("2026-12-20 03:50 UTC: exit не вернулся\n", encoding="utf-8")
        (stand.dir / "reboot-required").write_text("", encoding="utf-8")
        output = stand.run_report("check_reboot\n")
        self.assertEqual(output.splitlines(keepends=True)[1:], [
            row("ENTRY", "WARN", self.REQUIRED, f"автоматическая перезагрузка {self.BLOCKED}", self.BY_HAND)])
        self.assertTrue(output.startswith("ENTRY\tWARN\tавтоматическая перезагрузка каскада остановлена\t"), output)
        self.assertNotIn(self.PROMISE, output)
        # Обе отметки: главнее команда, как у самой автоматики.
        (stand.dir / "reboot" / "auto-off").write_text("", encoding="utf-8")
        self.assertIn(f"\t{self.REQUIRED}\tавтоматическая перезагрузка {self.OFF}\t", stand.run_report("check_reboot\n"))

    def remote_report(self, stand: check_base.CascadeCheckTests, segment: str) -> str:
        """Строки, которые cascade-check записал по отчёту сервера, полученному по SSH."""
        answer = row(segment.rstrip("23"), "OK", self.PROMISE, "ожидает еженедельного окна") + row(
            segment.rstrip("23"), "OK", "неисправные модули systemd отсутствуют")
        stand.rows.write_text("", encoding="utf-8")
        result = stand.run_body(f'collect_remote {segment} 192.0.2.30 56777\ncat "$rows_file"\n',
                                fake_ssh=f"cat <<'EOF'\n{answer}EOF\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_cascade_report_does_not_repeat_the_promise_of_exit_and_front(self) -> None:
        stand = self.cascade_stand()
        rest = "неисправные модули systemd отсутствуют"
        # Автоматика работает: строка сервера идёт как есть.
        self.assertEqual(self.remote_report(stand, "FRONT"), row(
            "FRONT", "OK", self.PROMISE, "ожидает еженедельного окна") + row("FRONT", "OK", rest))
        (stand.dir / "reboot" / "auto-blocked").write_text("2026-12-20 03:50 UTC: exit не вернулся\n", encoding="utf-8")
        self.assertEqual(self.remote_report(stand, "EXIT2"), row(
            "EXIT2", "WARN", self.REQUIRED, f"автоматическая перезагрузка каскада {self.BLOCKED}", self.BY_HAND
        ) + row("EXIT2", "OK", rest))
        (stand.dir / "reboot" / "auto-off").write_text("2026-12-20 08:00:00 UTC\n", encoding="utf-8")
        self.assertEqual(self.remote_report(stand, "FRONT"), row(
            "FRONT", "WARN", self.REQUIRED, f"автоматическая перезагрузка каскада {self.OFF}", self.BY_HAND
        ) + row("FRONT", "OK", rest))

    def test_own_report_of_entry_is_taken_as_it_is(self) -> None:
        # Свою строку ENTRY пишет kalimera-report, который отметки читает сам.
        stand = self.cascade_stand()
        (stand.dir / "reboot" / "auto-off").write_text("", encoding="utf-8")
        raw = stand.dir / "raw.tsv"
        raw.write_text(row("ENTRY", "OK", "перезагрузка не требуется"), encoding="utf-8")
        result = stand.run_body(f'import_rows local "{raw}"\ncat "$rows_file"\n')
        self.assertEqual((result.returncode, result.stdout), (0, row("ENTRY", "OK", "перезагрузка не требуется")),
                         result.stderr)

    def test_screen_of_exit_and_front_does_not_promise_what_it_cannot_see(self) -> None:
        for role in ("exit", "front"):
            with self.subTest(role=role):
                server = status_base.Server(role)
                server.reboot = True
                level, text = server.namespace["reboot_row"]()
                self.assertEqual(level, "INFO")
                self.assertNotIn("выполнится автоматически", text)
                self.assertIn("если она не выключена и не остановлена (на ENTRY: cascade-reboot status", text)
        # На ENTRY отметки видны: там экран по-прежнему говорит прямо.
        entry = status_base.Server("entry")
        entry.reboot = True
        self.assertIn("выполнится автоматически в еженедельное окно", entry.namespace["reboot_row"]()[1])


@unittest.skipIf(os.name == "nt" or remote_base.BASH is None, "нужны bash и python3")
class Ui07TunnelPathIsNamedAndSilenceIsRemembered(unittest.TestCase):
    """UI-07. Запасной путь через туннель открывал все отдыхающие туннели и каждый раз ждал заново.

    Переключатель путей вызывался без имени пути: открывались туннели всех путей,
    не несущих трафик, а не путь нужного сервера. Команда при этом молчала до
    минуты, и если сервер не отвечал совсем, каждая следующая ждала столько же:
    памяти об отказе не было.
    """

    PATHS = {"exit": "primary", "exit2": "standby", "exit3": "third"}

    def test_switch_is_asked_for_the_path_of_the_server(self) -> None:
        channel = Channel(self)
        for target, name in self.PATHS.items():
            with self.subTest(target=target):
                channel.answering = {TUNNELS[target]}
                (channel.root / "opener.log").unlink(missing_ok=True)
                code, out, err = channel.call(target)
                self.assertEqual((code, out), (0, "WARP\n"), err)
                self.assertEqual(set(channel.opened()), {f"check {name} --hold 180"})
                # Вход идёт по адресу внутри туннеля этого же сервера.
                self.assertTrue(channel.ssh_calls()[-1].endswith(f"kalimera-report@{TUNNELS[target]}"))

    def test_tunnel_is_kept_open_for_the_same_path_while_the_command_runs(self) -> None:
        channel = Channel(self)
        channel.ns["ROUTE_HOLD_REFRESH_SECONDS"] = 0.2
        done = threading.Event()
        thread = threading.Thread(target=channel.ns["hold_tunnel_open"], args=(done, "exit3"), daemon=True)
        thread.start()
        deadline = time.time() + 10
        while len(channel.opened()) < 2 and time.time() < deadline:
            time.sleep(0.05)
        done.set()
        thread.join(timeout=10)
        self.assertGreaterEqual(len(channel.opened()), 2)
        self.assertEqual(set(channel.opened()), {"check third --hold 180"})

    def test_operator_is_told_before_the_wait_for_the_tunnel(self) -> None:
        channel = Channel(self)
        channel.answering = {TUNNELS["exit2"]}
        shown = channel.shown_before_the_switch()
        code, _out, err = channel.call("exit2")
        self.assertEqual(code, 0, err)
        probing = "резервный EXIT: публичный адрес по SSH не отвечает, проверяется путь через туннель (до минуты)."
        self.assertEqual(err.splitlines(), [
            probing, "резервный EXIT: публичный адрес по SSH не отвечает, команда идёт через туннель."])
        # Строка напечатана до вызова переключателя, а не после ожидания.
        self.assertEqual(shown, [probing + "\n"])

    def test_operator_is_told_before_the_wait_when_the_public_address_is_not_probed_too(self) -> None:
        # Туннель холодного резерва открыт три минуты. Команда, которая идёт через
        # туннель по памяти о сбое или потому что публичный путь закрыт, ждёт его
        # открытия ту же минуту - и молчала всё это время.
        channel = Channel(self)
        channel.answering = {TUNNELS["exit2"], TUNNELS["exit3"]}
        shown = channel.shown_before_the_switch()
        opening = "{}: публичный адрес по SSH недавно не отвечал, открывается путь через туннель (до минуты)."
        going = "{}: публичный адрес по SSH недавно не отвечал, команда идёт через туннель."
        # Память о недавнем сбое публичного пути.
        channel.ns["prefer_tunnel"]("exit2", True)
        code, _out, err = channel.call("exit2")
        self.assertEqual((code, err.splitlines()),
                         (0, [opening.format("резервный EXIT"), going.format("резервный EXIT")]))
        # Публичный путь закрыт после обрывов до входа.
        now = int(time.time())
        (channel.ready / "exit3.blocked").write_text(
            json.dumps({"reason": "handshake", "since": now - 3600, "until": now + 80000}), encoding="utf-8")
        code, _out, err = channel.call("exit3")
        self.assertEqual((code, err.splitlines()), (0, [opening.format("третий EXIT"), going.format("третий EXIT")]))
        self.assertEqual(shown, [opening.format("резервный EXIT") + "\n", opening.format("третий EXIT") + "\n"])
        self.assertEqual(channel.opened(), ["check standby --hold 180", "check third --hold 180"])
        # Переключателя нет (каскад без резервного EXIT): ждать нечего, строки нет.
        channel.ns["PATH_OPENER"] = ""
        code, _out, err = channel.call("exit2")
        self.assertEqual((code, err.splitlines()), (0, [going.format("резервный EXIT")]))

    def test_tunnel_is_kept_open_for_the_path_of_the_server_by_the_command_itself(self) -> None:
        # Команда длится дольше срока обновления: туннель открывается заново, и
        # каждый раз называется путь этого сервера, а не все отдыхающие пути.
        channel = Channel(self)
        channel.ns["ROUTE_HOLD_REFRESH_SECONDS"] = 0.3
        channel.answering = {TUNNELS["exit3"]}
        code, out, err = channel.call("exit3", "update-all", tier="password")
        self.assertEqual((code, out), (0, "начало\n"), err)
        self.assertGreaterEqual(len(channel.opened()), 3, "перед командой и не меньше двух раз, пока она идёт")
        self.assertEqual(set(channel.opened()), {"check third --hold 180"})

    def test_server_silent_on_both_paths_is_refused_at_once_for_a_while(self) -> None:
        channel = Channel(self)
        channel.answering = set()
        code, _out, err = channel.fail_once("ssh-down", "exit3")
        self.assertEqual(code, 1)
        self.assertIn("третий EXIT не отвечает по SSH", err)
        self.assertEqual((channel.opened(), len(channel.ssh_calls())), (["check third --hold 180"], 1))
        probes = len(channel.probed)
        # Следующая команда не ждёт заново порт, туннель и ssh.
        code, out, err = channel.fail_once("ssh-down", "exit3")
        self.assertEqual((code, out), (1, ""))
        self.assertRegex(err, r"^третий EXIT только что не ответил по SSH ни по публичному адресу, ни через "
                              r"туннель\. Повторная попытка возможна через \d+ с\. Проверка: cascade-check\.\n$")
        self.assertEqual((len(channel.opened()), len(channel.ssh_calls()), len(channel.probed)), (1, 1, probes))
        # Память короткая и относится к одному серверу.
        self.assertLessEqual(channel.ns["ROUTE_SILENT_SECONDS"], 180)
        channel.answering = {PUBLIC["exit"]}
        self.assertEqual(channel.call("exit")[0], 0)
        mark = channel.ns["silence_mark"]("exit3")
        mark.write_text(f"{int(time.time()) - 1}\n", encoding="ascii")
        channel.answering = {TUNNELS["exit3"]}
        self.assertEqual(channel.call("exit3")[:2], (0, "WARP\n"))
        # Срок дальше положенного не действует.
        mark.write_text(f"{int(time.time()) + 100000}\n", encoding="ascii")
        self.assertEqual(channel.ns["silent_for"]("exit3"), 0)

    def test_answer_of_the_server_clears_the_memory_of_silence(self) -> None:
        # Порт не открылся за время пробы, а ssh дошёл: сервер жив, память не нужна.
        channel = Channel(self)
        channel.answering = set()
        self.assertEqual(channel.call("exit2")[:2], (0, "WARP\n"))
        self.assertEqual(channel.ns["silent_for"]("exit2"), 0)
        self.assertEqual(channel.call("exit2")[0], 0)

    def test_command_that_reached_the_server_and_was_stopped_leaves_no_memory_of_silence(self) -> None:
        # Порты за время пробы не открылись, а ssh до сервера дошёл. Команда не
        # закончилась: вышел срок, оператор нажал Ctrl+C, связь оборвалась после
        # ответа. Следующая команда не получает отказ «сервер не ответил».
        channel = Channel(self)
        channel.answering = set()
        channel.ns.update(TIMEOUTS={"server-audit": 1}, CONNECT_TIMEOUT=1)
        code, _out, err = channel.call("exit2", "server-audit")
        self.assertEqual(code, 124, err)
        self.assertIn("резервный EXIT не закончил команду за 2 с", err)
        self.assertEqual(channel.ns["silent_for"]("exit2"), 0)
        with mock.patch.dict(channel.ns, {"pump": mock.Mock(side_effect=KeyboardInterrupt)}):
            code, _out, err = channel.call("exit2")
        self.assertEqual(code, 130, err)
        self.assertEqual(channel.ns["silent_for"]("exit2"), 0)
        code, _out, err = channel.fail_once("ssh-session", "exit2")
        self.assertEqual(code, 1)
        self.assertIn("прервалась во время команды", err)
        self.assertEqual(channel.ns["silent_for"]("exit2"), 0)
        self.assertEqual(channel.call("exit2")[:2], (0, "WARP\n"))

    def test_refusal_at_once_does_not_name_a_public_address_that_was_not_tried(self) -> None:
        # Публичный путь закрыт после обрывов до входа, туннель молчит.
        channel = Channel(self)
        now = int(time.time())
        path = channel.ready / "exit2.blocked"
        path.write_text(json.dumps({"reason": "handshake", "since": now - 3600, "until": now + 80000}),
                        encoding="utf-8")
        channel.answering = {PUBLIC["exit2"]}
        code, _out, err = channel.call("exit2")
        self.assertEqual(code, 1)
        self.assertIn("недавно оборвалось до входа", err)
        # Следующая команда туннель заново не ждёт, а о публичном адресе говорит то, что было.
        code, out, err = channel.call("exit2")
        self.assertEqual((code, out), (1, ""))
        self.assertRegex(err, r"^резервный EXIT только что не ответил по SSH через туннель, а канал по публичному "
                              r"адресу закрыт после обрывов до входа\. Повторная попытка возможна через \d+ с\. "
                              r"Проверка: cascade-check\.\n$")
        self.assertEqual((channel.probed, channel.ssh_calls(), channel.opened()),
                         ([TUNNELS["exit2"]], [], ["check standby --hold 180"]))
        # Память не переживает закрытие публичного пути: иначе после его срока
        # тот же отказ назвал бы публичный адрес, по которому команда не ходила.
        channel.ns["remember_silence"]("exit2", False)
        path.write_text(json.dumps({"reason": "handshake", "since": now - 3600, "until": now + 60}), encoding="utf-8")
        self.assertEqual(channel.call("exit2")[0], 1)
        self.assertEqual(channel.ns["silent_for"]("exit2"), 0)

    def test_without_a_tunnel_address_nothing_is_remembered(self) -> None:
        channel = Channel(self, tunnels=False)
        for _ in range(2):
            code, _out, err = channel.fail_once("ssh-down", "exit2")
            self.assertEqual(code, 1)
            self.assertIn("резервный EXIT не отвечает по SSH", err)
        self.assertEqual((len(channel.ssh_calls()), channel.opened(), channel.probed), (2, [], []))

    def test_cascade_check_asks_for_the_path_of_the_server_too(self) -> None:
        stand = check_base.CascadeCheckTests("run_body")
        stand.setUp()
        self.addCleanup(stand.tearDown)
        opener = stand.dir / "exit-path"
        opener.write_text(f'#!/bin/sh\necho "$*" >>"{stand.dir}/opener.log"\n', encoding="utf-8")
        opener.chmod(0o755)
        stand.script.write_text(
            check_base.render(check_base.CASCADE, **check_base.cascade_values(stand.dir, stand.key),
                              cascade_check_standby_present=True, cascade_check_standby_host=PUBLIC["exit2"],
                              cascade_check_third_present=True, cascade_check_third_host=PUBLIC["exit3"],
                              entry_exit_path_command_path=str(opener)),
            encoding="utf-8")
        # Публичный адрес молчит, по адресу внутри туннеля отчёт приходит.
        answer = row("EXIT", "OK", "служба")
        fake_ssh = ('case "$*" in\n  *@10.9.*) cat <<\'EOF\'\n' + answer + "EOF\n    ;;\n"
                    "  *) echo 'ssh: connect to host: Connection timed out' >&2; exit 255 ;;\nesac\n")
        body = "".join(f"collect_remote {segment} {PUBLIC[target]} 56777 {TUNNELS[target]}\n"
                       for segment, target in (("EXIT3", "exit3"), ("EXIT", "exit"), ("EXIT2", "exit2")))
        result = stand.run_body(body + 'cat "$rows_file"\n', fake_ssh=fake_ssh)
        self.assertEqual(result.returncode, 0, result.stderr)
        # Один вопрос о карантине на всю проверку, затем пути открываются по одному.
        self.assertEqual((stand.dir / "opener.log").read_text(encoding="utf-8").splitlines(), [
            "quarantine", "check third --hold 180", "check primary --hold 180", "check standby --hold 180"])
        self.assertEqual(result.stdout.count("\tуправление через туннель\t"), 3)


@unittest.skipIf(os.name == "nt" or remote_base.BASH is None, "нужны bash и python3")
class Ui06OneBreakBeforeLoginDoesNotCloseTheChannelForHours(unittest.TestCase):
    """UI-06. Любой нераспознанный сбой ssh закрывал канал до сервера на 12 часов.

    Один сброс соединения до входа оставлял сервер без команд с ENTRY до нового
    deploy; на сервере с адресом внутри туннеля такой сбой не переводил команды на
    туннель. Нечитаемая отметка закрывала канал без срока, а временный файл
    отметки при ошибке записи оставался в каталоге.
    """

    def test_breaks_are_counted_and_never_more_than_two_a_day_reach_the_server(self) -> None:
        # Сутки и предел - как у Fail2Ban сервера: три неудачных входа за 24 часа.
        channel = Channel(self, tunnels=False)
        ns = channel.ns
        pause = ns["HANDSHAKE_PAUSE_SECONDS"]
        clock = [1_800_000_000]
        ns["time"] = types.SimpleNamespace(time=lambda: clock[0])
        breaks: list = []
        # Линия рвёт каждую попытку; оператор повторяет команду каждую минуту трое суток.
        for _ in range(3 * 1440):
            if ns["blocked"]("front") is None:
                ns["note_break"]("front")
                breaks.append(clock[0])
                if len(breaks) == 1:
                    # Первый обрыв закрывает канал только на короткую паузу.
                    self.assertEqual(channel.mark("front")["until"], clock[0] + pause)
                    self.assertIn("канал закрыт ещё на 15 мин.", ns["blocked"]("front"))
            clock[0] += 60
        self.assertTrue(600 <= pause <= 900, "паузы хватает на перезагрузку сервера")
        self.assertGreaterEqual(len(breaks), 4)
        self.assertGreaterEqual(breaks[1] - breaks[0], pause)
        for moment in breaks:
            day = [other for other in breaks if moment - 86400 < other <= moment]
            self.assertLessEqual(len(day), 2, (moment, day))
        # Второй обрыв в последнюю минуту суток от первого: закрытие не короче
        # паузы, иначе третья попытка шла бы следом за второй.
        (channel.ready / "front.blocked").unlink(missing_ok=True)
        ns["note_break"]("front")
        clock[0] += 86400 - 60
        self.assertIsNone(ns["blocked"]("front"))
        ns["note_break"]("front")
        self.assertEqual(channel.mark("front")["until"], clock[0] + pause)
        # Отказ в ключе обрывом не заменяется: такая отметка снимается только новой установкой канала.
        ns["block"]("front", "denied")
        ns["note_break"]("front")
        self.assertEqual(channel.mark("front")["reason"], "denied")

    def test_one_command_of_the_operator_cannot_spend_both_breaks_of_the_day(self) -> None:
        # cascade-maintenance finish обращается к серверу дважды подряд: проверка
        # awg-health и снятие отметки работ. Сервер ещё перезагружается и рвёт вход.
        channel = Channel(self, tunnels=False)
        (channel.root / "ssh-reset").write_text("", encoding="utf-8")
        code, _out, err = channel.call("front", "awg-health", "--strict")
        self.assertEqual(code, 1)
        self.assertTrue(err.endswith(
            "Такие обрывы считает Fail2Ban сервера, поэтому канал закрыт на 15 мин. Повторите команду после "
            "этого срока. Второй такой обрыв за сутки закроет его до конца суток от первого. "
            "Проверка: cascade-check.\n"), err)
        code, _out, err = channel.call("front", "cascade-maintenance", "mark", "end", tier="password")
        self.assertEqual(code, 1)
        self.assertEqual(err, "Соединение с сервером FRONT недавно оборвалось до входа. Такие обрывы считает "
                              "Fail2Ban, поэтому канал закрыт ещё на 15 мин. Состояние сервера: cascade-check. "
                              "Открыть канал раньше: kalimera-deploy --resume.\n")
        # Второе обращение до сервера не дошло: обрыв за эти сутки пока один.
        self.assertEqual(len(channel.ssh_calls()), 1)
        mark = channel.mark("front")
        self.assertEqual((mark["reason"], mark["until"] - mark["since"]),
                         ("handshake", channel.ns["HANDSHAKE_PAUSE_SECONDS"]))
        # Сервер вернулся, пауза прошла: команды выполняются.
        (channel.root / "ssh-reset").unlink()
        channel.pause_is_over("front")
        self.assertEqual(channel.call("front", "awg-health", "--strict")[0], 3)
        self.assertEqual(channel.call("front", "cascade-maintenance", "mark", "end", tier="password")[0], 0)

    def test_break_on_a_server_with_a_tunnel_address_moves_the_commands_into_the_tunnel(self) -> None:
        channel = Channel(self)
        channel.answering = {PUBLIC["exit2"], TUNNELS["exit2"]}
        # Порт открыт, а обмен ключами не проходит: так выглядит заморозка TCP до входа.
        code, _out, err = channel.fail_once("ssh-reset", "exit2")
        self.assertEqual(code, 1)
        self.assertIn("оборвалось до входа", err)
        # Ждать паузу незачем: следующая команда идёт через туннель.
        self.assertIn("поэтому канал по публичному адресу закрыт на 15 мин. Второй такой обрыв", err)
        self.assertNotIn("Повторите команду", err)
        self.assertTrue(err.rstrip().endswith("Следующая команда пойдёт через туннель."), err)
        self.assertTrue(channel.ns["tunnel_preferred"]("exit2"))
        code, out, err = channel.call("exit2")
        self.assertEqual((code, out), (0, "WARP\n"), err)
        self.assertTrue(channel.ssh_calls()[-1].endswith(f"kalimera-report@{TUNNELS['exit2']}"))
        # Пауза и память о сбое вышли, публичный адрес проверен снова, и обрыв повторился:
        # закрыт только публичный путь, команды дальше идут через туннель.
        channel.ns["prefer_tunnel"]("exit2", False)
        first = channel.pause_is_over("exit2")
        code, _out, err = channel.fail_once("ssh-reset", "exit2")
        self.assertEqual(code, 1)
        self.assertIn("канал по публичному адресу закрыт на 24 ч.", err)
        mark = channel.mark("exit2")
        self.assertEqual((mark["reason"], mark["until"]), ("handshake", first["since"] + 86400))
        channel.ns["prefer_tunnel"]("exit2", False)
        before = len(channel.ssh_calls())
        code, out, err = channel.call("exit2")
        self.assertEqual((code, out), (0, "WARP\n"), err)
        self.assertEqual(err.splitlines()[-1],
                         "резервный EXIT: публичный адрес по SSH недавно не отвечал, команда идёт через туннель.")
        self.assertEqual(len(channel.ssh_calls()), before + 1)
        self.assertTrue(channel.ssh_calls()[-1].endswith(f"kalimera-report@{TUNNELS['exit2']}"))
        # Туннель не отвечает: по закрытому публичному адресу команда не идёт.
        channel.answering = {PUBLIC["exit2"]}
        code, out, err = channel.call("exit2")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("канал закрыт ещё на 24 ч.", err)
        self.assertEqual(len(channel.ssh_calls()), before + 1)
        # Отказ в ключе закрывает оба пути, как и раньше.
        channel.answering = {PUBLIC["exit3"], TUNNELS["exit3"]}
        self.assertEqual(channel.fail_once("ssh-denied", "exit3")[0], 1)
        code, _out, err = channel.call("exit3")
        self.assertEqual(code, 1)
        self.assertIn("отказал ключу ENTRY", err)

    def test_lines_of_the_server_command_are_not_taken_for_a_refused_key(self) -> None:
        # Сервер прислал вывод команды: вход состоялся. Строка его команды, похожая
        # на отказ ssh в ключе, канал не закрывает.
        channel = Channel(self, tunnels=False)
        ssh = channel.root / "bin" / "ssh"
        ssh.write_text("#!/bin/sh\ncat >/dev/null\necho 'начало отчёта'\n"
                       "echo 'kalimera-report@203.0.113.30: Permission denied (publickey).' >&2\nexit 255\n",
                       encoding="utf-8")
        code, out, err = channel.call("front", "kalimera-status")
        self.assertEqual((code, out), (1, "начало отчёта\n"))
        self.assertIn("Связь с сервером FRONT прервалась во время команды", err)
        self.assertIsNone(channel.mark("front"))

    def test_mark_that_cannot_be_read_closes_the_channel_for_hours_and_not_for_ever(self) -> None:
        channel = Channel(self, tunnels=False)
        path = channel.ready / "front.blocked"
        # После сбоя питания файл отметки бывает пустым.
        path.write_text("", encoding="utf-8")
        code, _out, err = channel.call("front", "vless-user", "list")
        self.assertEqual(code, 1)
        self.assertEqual(err, "Отметка о закрытии канала до сервера FRONT на ENTRY не читается: чем она вызвана, "
                              "неизвестно, поэтому канал закрыт ещё на 12 ч. Состояние сервера: cascade-check. "
                              "Открыть канал раньше: kalimera-deploy --resume.\n")
        self.assertEqual(channel.ssh_calls(), [])
        old = time.time() - channel.ns["HANDSHAKE_BLOCK_SECONDS"] - 60
        os.utime(path, (old, old))
        self.assertEqual(channel.call("front", "vless-user", "list")[0], 0)
        self.assertFalse(path.exists())

    def test_mark_that_cannot_be_read_closes_the_path_through_the_tunnel_too(self) -> None:
        # Нечитаемой могла стать и отметка об отказе в ключе. Раньше она закрывала
        # оба пути до нового deploy; путь через туннель она закрывает и теперь.
        channel = Channel(self)
        channel.answering = {PUBLIC["exit2"], TUNNELS["exit2"]}
        path = channel.ready / "exit2.blocked"
        # Сервер ключу отказывает: каждая попытка входа была бы неудачным входом.
        (channel.root / "ssh-denied").write_text("", encoding="utf-8")
        for content in ("", '{"reason": "denied", "sin'):
            path.write_text(content, encoding="utf-8")
            for tier, argv in (("open", ("exit-warp", "status")), ("password", ("exit-warp", "on"))):
                with self.subTest(content=content, tier=tier):
                    code, out, err = channel.call("exit2", *argv, tier=tier)
                    self.assertEqual((code, out), (1, ""))
                    self.assertIn("Отметка о закрытии канала до сервера резервный EXIT на ENTRY не читается", err)
                    self.assertIn("канал закрыт ещё на 12 ч.", err)
                    # Об обрыве до входа и о молчании публичного адреса ничего не известно.
                    self.assertNotIn("оборвалось до входа", err)
                    self.assertNotIn("туннель", err)
        self.assertEqual((channel.ssh_calls(), channel.opened(), channel.probed), ([], [], []))
        self.assertEqual(path.read_text(encoding="utf-8"), '{"reason": "denied", "sin')
        # Срок тот же - 12 часов от записи файла; затем отметка снимается.
        (channel.root / "ssh-denied").unlink()
        old = time.time() - channel.ns["HANDSHAKE_BLOCK_SECONDS"] - 60
        os.utime(path, (old, old))
        self.assertEqual(channel.call("exit2")[:2], (0, "WARP\n"))
        self.assertFalse(path.exists())
        self.assertTrue(channel.ssh_calls()[-1].endswith(f"kalimera-report@{PUBLIC['exit2']}"))

    def test_mark_written_by_the_previous_release_is_still_honoured(self) -> None:
        channel = Channel(self, tunnels=False)
        now = int(time.time())
        path = channel.ready / "front.blocked"
        # Прежний выпуск закрывал канал на 12 часов после первого же обрыва.
        path.write_text(json.dumps({"reason": "handshake", "since": now - 3600, "until": now + 39600}),
                        encoding="utf-8")
        code, _out, err = channel.call("front", "vless-user", "list")
        self.assertEqual(code, 1)
        self.assertIn("недавно оборвалось до входа", err)
        self.assertIn("канал закрыт ещё на 11 ч.", err)
        self.assertEqual(channel.ssh_calls(), [])
        # Его срок вышел: канал открыт, а обрыв ещё помнится - второй за сутки закрывает канал.
        path.write_text(json.dumps({"reason": "handshake", "since": now - 50000, "until": now - 6800}),
                        encoding="utf-8")
        self.assertEqual(channel.call("front", "vless-user", "list")[0], 0)
        self.assertEqual(channel.fail_once("ssh-reset", "front")[0], 1)
        self.assertEqual(channel.mark("front")["until"], now - 50000 + 86400)
        # Отметки без срока (отказ в ключе, смена ключа сервера) читаются как раньше.
        path.write_text(json.dumps({"reason": "host-key", "since": now - 500000, "until": 0}), encoding="utf-8")
        code, _out, err = channel.call("front", "vless-user", "list")
        self.assertEqual(code, 1)
        self.assertIn("сервер заменён или переустановлен", err)

    def test_failed_write_of_the_mark_leaves_no_temporary_file(self) -> None:
        channel = Channel(self, tunnels=False)
        with mock.patch.object(os, "replace", side_effect=OSError(28, "No space left on device")):
            channel.ns["block"]("front", "denied")
        self.assertEqual(sorted(path.name for path in channel.ready.iterdir()), ["exit", "exit2", "exit3", "front"])


class Ui06RealSshSaysNothingAboutABrokenSession(tunnel_base.SshdCase):
    """UI-06. Настоящий ssh с LogLevel=ERROR об обрыве не печатает ничего.

    Строка «Timeout, server ... not responding» выводится уровнем ниже: заморозка
    TCP посреди команды давала код 255 без единой строки ssh, принималась за обрыв
    до входа и закрывала канал на 12 часов - вместо перехода на туннель. Проверено
    на OpenSSH 9.6: сброс и закрытие соединения до входа тоже не дают ни строки.
    """

    def setUp(self) -> None:
        super().setUp()
        self.ready = self.dir / "ready"
        self.ready.mkdir()
        public = " ".join(Path(f"{self.key}.pub").read_text(encoding="ascii").split()[:2])
        (self.ready / "exit").write_text(f"{tunnel_base.PUBLIC} {self.port}\nview {public}\nadmin {public}\n",
                                         encoding="utf-8")

    def program(self, tunnel: str) -> dict:
        ns = remote_base.program("entry", cascade_check_exit_host=tunnel_base.PUBLIC,
                                 cascade_check_exit_port=self.port, cascade_check_exit_tunnel_host=tunnel,
                                 cascade_check_standby_present=False, cascade_check_front_present=False)
        ns.update(VIEW_KEY=self.key, ADMIN_KEY=self.key, READY_DIR=self.ready, KNOWN_HOSTS=str(self.known_hosts),
                  REPORT_USER=self.user, ROUTE_DIR=self.dir / "route", ROUTE_PROBE_SECONDS=2, CONNECT_TIMEOUT=5)
        return ns

    def call(self, ns: dict) -> tuple:
        out, err = remote_base.Stream(), remote_base.Stream()
        stdin = mock.Mock(buffer=io.BytesIO(b""), isatty=lambda: False)
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(sys, "stdout", out), \
                mock.patch.object(sys, "stderr", err), mock.patch.object(sys, "stdin", stdin):
            try:
                code = ns["call"]("open", "exit", ["kalimera-status"])
            except SystemExit as stop:
                code = stop.code
        return code, out.text(), err.text()

    def mark(self) -> dict | None:
        path = self.ready / "exit.blocked"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def children(self, pid: int) -> list:
        found = []
        listed = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True, check=False).stdout.split()
        for child in map(int, listed):
            found += [child, *self.children(child)]
        return found

    def impatient(self, ns: dict) -> None:
        """Та же команда ssh, но молчание сервера замечается за две секунды, а не за минуту."""
        real_command = ns["ssh_command"]

        def quick(target: str, key: Path, route: str = "direct") -> list:
            return [{"ServerAliveInterval=15": "ServerAliveInterval=1",
                     "ServerAliveCountMax=4": "ServerAliveCountMax=2"}.get(word, word)
                    for word in real_command(target, key, route)]

        ns["ssh_command"] = quick

    def listener(self, behave) -> list:
        """«Сервер» на публичном адресе: что делать с каждым соединением, решает behave."""
        accepted: list = []
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((tunnel_base.PUBLIC, self.port))
        server.listen(8)
        self.addCleanup(server.close)

        def serve() -> None:
            while True:
                try:
                    connection, _address = server.accept()
                except OSError:
                    return
                accepted.append(connection)
                behave(connection)

        threading.Thread(target=serve, daemon=True).start()
        return accepted

    def test_freeze_during_the_key_exchange_moves_the_next_command_into_the_tunnel(self) -> None:
        # Порт открыт, сервер назвал себя и замолчал: так выглядит заморозка TCP до входа.
        accepted = self.listener(lambda connection: connection.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"))
        ns = self.program(tunnel_base.TUNNEL)
        self.impatient(ns)
        code, out, err = self.call(ns)
        self.assertEqual((code, out), (1, ""))
        # Два соединения: проба порта перед командой и сам вход.
        self.assertEqual(len(accepted), 2)
        # И здесь ssh не напечатал ни строки.
        self.assertEqual(err, "Соединение с сервером EXIT оборвалось до входа. Такие обрывы считает Fail2Ban "
                              "сервера, поэтому канал по публичному адресу закрыт на 15 мин. Второй такой обрыв "
                              "за сутки закроет его до конца суток от первого. Проверка: cascade-check. "
                              "Следующая команда пойдёт через туннель.\n")
        self.assertEqual(self.mark()["until"], self.mark()["since"] + ns["HANDSHAKE_PAUSE_SECONDS"])
        self.assertTrue(ns["tunnel_preferred"]("exit"))

    def test_freeze_in_the_middle_of_a_command_is_not_a_break_before_login(self) -> None:
        started = self.dir / "started"
        self.start(listen=(tunnel_base.PUBLIC, tunnel_base.TUNNEL))
        self.allow(command=f"cat >/dev/null; echo начало; : >{started}; sleep 60")
        ns = self.program(tunnel_base.TUNNEL)
        self.impatient(ns)
        sshd = self.process.pid
        frozen: list = []

        def freeze() -> None:
            deadline = time.time() + 20
            while not started.exists() and time.time() < deadline:
                time.sleep(0.05)
            time.sleep(0.7)
            for pid in self.children(sshd):
                try:
                    os.kill(pid, signal.SIGSTOP)
                    frozen.append(pid)
                except OSError:
                    pass

        def release() -> None:
            for pid in frozen:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

        self.addCleanup(release)
        thread = threading.Thread(target=freeze, daemon=True)
        thread.start()
        code, out, err = self.call(ns)
        thread.join(timeout=30)
        self.assertTrue(frozen, "сеанс сервера не найден")
        self.assertEqual((code, out), (1, "начало\n"), err)
        # ssh не напечатал ничего: по его строкам этот обрыв не узнать.
        self.assertEqual(err, "Связь с сервером EXIT прервалась во время команды. Проверьте её итог на сервере. "
                              "Следующая команда пойдёт через туннель.\n")
        self.assertIsNone(self.mark())
        self.assertTrue(ns["tunnel_preferred"]("exit"))

    def test_reset_before_login_is_remembered_and_the_second_one_closes_the_channel(self) -> None:
        # «Сервер», который сбрасывает каждое соединение до обмена ключами.
        def reset(connection: socket.socket) -> None:
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            connection.close()

        accepted = self.listener(reset)
        ns = self.program("")
        code, out, err = self.call(ns)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Соединение с сервером EXIT оборвалось до входа", err)
        self.assertIn("канал закрыт на 15 мин. Повторите команду после этого срока.", err)
        first = self.mark()
        self.assertEqual((first["reason"], first["until"]),
                         ("handshake", first["since"] + ns["HANDSHAKE_PAUSE_SECONDS"]))
        # Повтор сразу до сервера не доходит и второй обрыв за сутки не тратит.
        code, _out, err = self.call(ns)
        self.assertEqual(code, 1)
        self.assertIn("канал закрыт ещё на 15 мин.", err)
        self.assertEqual(len(accepted), 1)
        # Пауза прошла, сервер рвёт вход снова: канал закрыт до конца суток от первого обрыва.
        first = pause_is_over(self.ready / "exit.blocked", ns)
        code, _out, err = self.call(ns)
        self.assertEqual(code, 1)
        self.assertIn("канал закрыт на 24 ч.", err)
        self.assertEqual(self.mark()["until"], first["since"] + 86400)
        # Канал закрыт: третьего соединения сервер не видит.
        code, _out, err = self.call(ns)
        self.assertEqual(code, 1)
        self.assertIn("недавно оборвалось до входа", err)
        self.assertIn("канал закрыт ещё на 24 ч.", err)
        self.assertEqual(len(accepted), 2)


if __name__ == "__main__":
    unittest.main()
