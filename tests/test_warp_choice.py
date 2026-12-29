"""Выход через WARP в выборе пути: exit-path warp.

Требование владельца: ENTRY сам узнаёт, на каком EXIT работает WARP, и ведёт трафик
туда. Порядок: путь отвечает, затем выход через WARP, затем скорость. Уход - когда
WARP не работает дольше 10 минут. По умолчанию переключатель только советует.

Проверки туннелей и ответ проверочной страницы подставные; чтение самой страницы
проверено на настоящем TLS-сервере.
"""

from __future__ import annotations

import argparse
import contextlib
import http.server
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from test_cold_standby import ColdCase  # noqa: E402
from test_fastest_path import FastCase, FastColdCase  # noqa: E402
from test_standby_exit import PRIMARY, STANDBY, SelectorCase, selector  # noqa: E402

ROOT = Path(__file__).parents[1]
THIRD = selector.THIRD
MINUTE = 6  # проверок в минуте


class WarpMixin:
    """Подставная проверочная страница: что она отвечает через каждый туннель."""

    MODE = "act"

    def install_warp(self) -> None:
        self.cfg.warp = {"after_seconds": 600, "return_seconds": 1800}
        self.page = {name: "on" for name in self.cfg.names}
        self.asked: list[str] = []
        self.notices: list[str] = []
        names = {self.cfg.interface(name): name for name in self.cfg.names}

        def ask(interface: str) -> str:
            self.asked.append(names[interface])
            return self.page[names[interface]]

        for name, replacement in (("ask_warp", ask), ("notify", lambda _cfg, text: self.notices.append(text))):
            patcher = mock.patch.object(selector, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        selector.write_warp_mode(self.cfg, self.MODE)

    def journal(self) -> list[tuple]:
        return [(item["from"], item["to"], item["mode"], bool(item["ended"])) for item in selector.read_warp_log(self.cfg)]

    def active(self) -> str:
        return selector.read_state(self.cfg)["active"]


class UsualPathCase(WarpMixin, SelectorCase):
    """Обычный путь - основной, туннели обоих открыты."""

    def setUp(self) -> None:
        super().setUp()
        self.install_warp()
        self.now = 100_000

    def minutes(self, count: float) -> str:
        for _ in range(round(count * MINUTE)):
            self.now += 10
            selector.tick(self.cfg, self.now)
        return self.active()


class ActTests(UsualPathCase):
    def test_traffic_leaves_an_exit_without_warp_after_ten_minutes(self) -> None:
        self.assertEqual(self.minutes(3), PRIMARY)
        self.page[PRIMARY] = "off"
        self.assertEqual(self.minutes(10), PRIMARY)
        self.assertEqual(self.minutes(2), STANDBY)
        self.assertEqual(len(self.notices), 1)
        self.assertRegex(self.notices[0], r"основной EXIT → резервный EXIT\. Причина: выход через WARP: основной EXIT "
                                          r"выходит напрямую уже 1\d мин, резервный EXIT - через WARP")
        self.assertEqual(self.journal(), [(PRIMARY, STANDBY, "act", False)])

    def test_page_is_asked_once_a_minute(self) -> None:
        self.minutes(10)
        self.assertEqual({name: self.asked.count(name) for name in self.cfg.names}, {PRIMARY: 10, STANDBY: 10})

    def test_short_breaks_do_not_move_the_traffic(self) -> None:
        for _ in range(6):
            self.page[PRIMARY] = "off"
            self.minutes(9)
            self.page[PRIMARY] = "on"
            self.assertEqual(self.minutes(2), PRIMARY)
        self.assertEqual(self.notices, [])

    def test_traffic_returns_after_warp_works_for_half_an_hour(self) -> None:
        self.page[PRIMARY] = "off"
        self.assertEqual(self.minutes(12), STANDBY)
        # Обычный срок возврата (15 минут) давно вышел: путь отвечал всё время.
        self.assertEqual(self.minutes(40), STANDBY)
        self.page[PRIMARY] = "on"
        self.assertEqual(self.minutes(28), STANDBY)
        self.assertEqual(self.minutes(3), PRIMARY)
        self.assertIn("Причина: выход через WARP: на пути основной EXIT он снова работает", self.notices[-1])
        self.assertEqual(self.journal(), [(PRIMARY, STANDBY, "act", True)])

    def test_direct_exit_everywhere_changes_nothing(self) -> None:
        self.page = dict.fromkeys(self.page, "off")
        self.assertEqual(self.minutes(60), PRIMARY)
        self.assertEqual((self.notices, self.journal()), ([], []))

    def test_usual_path_takes_the_traffic_back_when_warp_is_lost_everywhere(self) -> None:
        self.page[PRIMARY] = "off"
        self.minutes(12)
        self.page[STANDBY] = "off"
        # Беречь больше нечего: действует обычное правило возврата (15 минут связи).
        self.assertEqual(self.minutes(20), PRIMARY)
        self.assertEqual(self.minutes(30), PRIMARY)
        self.assertEqual(len(self.notices), 2)
        # WARP на обычном пути так и не заработал: сообщение этого не утверждает.
        self.assertIn("на действующем пути он больше не подтверждается, это возврат на обычный", self.notices[-1])
        self.assertNotIn("снова работает", self.notices[-1])

    def hold(self, minutes: float) -> None:
        """Deploy: отметка обновляется, пока он идёт."""
        flag = Path(self.cfg.hold_file)
        for _ in range(round(minutes * MINUTE)):
            flag.touch()
            self.now += 10
            os.utime(flag, (self.now, self.now))
            selector.tick(self.cfg, self.now)
        flag.unlink()

    def test_deploy_does_not_return_the_traffic_to_an_exit_without_warp(self) -> None:
        self.page[PRIMARY] = "off"
        self.assertEqual(self.minutes(30), STANDBY)
        self.hold(20)
        self.assertEqual(self.active(), STANDBY)
        for _ in range(6 * 60):
            self.assertEqual(self.minutes(1 / 6), STANDBY)
        self.assertEqual(len(self.notices), 1)
        # WARP заработал: трафик возвращается, как и без deploy.
        self.page[PRIMARY] = "on"
        self.assertEqual(self.minutes(32), PRIMARY)

    def test_deploy_restarts_the_term_of_the_return(self) -> None:
        self.page[PRIMARY] = "off"
        self.minutes(30)
        self.page[PRIMARY] = "on"
        self.hold(40)
        self.assertEqual(self.minutes(25), STANDBY)
        self.assertEqual(self.minutes(8), PRIMARY)

    def test_silent_page_on_the_active_path_keeps_the_traffic(self) -> None:
        self.page[PRIMARY] = "off"
        self.assertEqual(self.minutes(30), STANDBY)
        self.page[STANDBY] = ""
        self.assertEqual(self.minutes(60), STANDBY)
        # Отказ действующего пути важнее ожидания.
        self.reach[STANDBY] = 0
        self.assertEqual(self.minutes(1), PRIMARY)

    def test_silence_everywhere_does_not_keep_the_traffic_forever(self) -> None:
        self.page[PRIMARY] = "off"
        self.minutes(30)
        self.page = dict.fromkeys(self.page, "")
        self.assertEqual(self.minutes(25), STANDBY)
        self.assertEqual(self.minutes(10), PRIMARY)

    def test_silent_page_is_not_a_verdict(self) -> None:
        self.page[PRIMARY] = ""
        self.assertEqual(self.minutes(30), PRIMARY)
        # Страница замолчала посреди перебоя: старый ответ больше ни о чём не говорит.
        self.page[PRIMARY] = "off"
        self.minutes(5)
        self.page[PRIMARY] = ""
        self.assertEqual(self.minutes(20), PRIMARY)
        # Перебой после молчания считается с начала.
        self.page[PRIMARY] = "off"
        self.assertEqual(self.minutes(9), PRIMARY)
        self.assertEqual(self.minutes(3), STANDBY)

    def test_failure_is_stronger_than_warp(self) -> None:
        self.page[STANDBY] = "off"
        self.minutes(5)
        self.reach[PRIMARY] = 0
        self.assertEqual(self.minutes(1), STANDBY)
        self.reach[PRIMARY] = 3
        self.assertEqual(self.minutes(16), PRIMARY)

    def test_traffic_does_not_go_to_a_lossy_path(self) -> None:
        self.slow[STANDBY] = 1
        self.page[PRIMARY] = "off"
        self.assertEqual(self.minutes(30), PRIMARY)

    def test_no_decisions_during_deploy_works_drill_and_pinned_path(self) -> None:
        self.page[PRIMARY] = "off"
        selector.write_mode(self.cfg, PRIMARY)
        self.assertEqual(self.minutes(20), PRIMARY)
        selector.write_mode(self.cfg, "auto")
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            self.assertEqual(self.minutes(20), PRIMARY)
        # Deploy мог сам перезапустить WARP: срок считается после него.
        self.assertEqual(self.minutes(9), PRIMARY)
        self.assertEqual(self.minutes(8), STANDBY)

    def test_mode_is_read_before_every_check(self) -> None:
        selector.write_warp_mode(self.cfg, "off")
        self.page[PRIMARY] = "off"
        self.assertEqual(self.minutes(20), PRIMARY)
        self.assertEqual(self.asked, [])
        selector.write_warp_mode(self.cfg, "act")
        self.assertEqual(self.minutes(12), STANDBY)

    def test_prefer_command_does_not_bounce_the_traffic(self) -> None:
        self.page[STANDBY] = "off"
        self.minutes(12)
        output = io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), contextlib.redirect_stdout(output):
            selector.command_prefer(self.cfg, argparse.Namespace(path=STANDBY))
        self.assertIn("выходит без WARP", output.getvalue())
        self.assertEqual(self.active(), PRIMARY)


class AdviseTests(UsualPathCase):
    MODE = "advise"

    def test_default_mode_only_tells_what_it_would_do(self) -> None:
        self.assertFalse(self.cfg.warp_file.exists())
        self.page[PRIMARY] = "off"
        self.assertEqual(self.minutes(60), PRIMARY)
        self.assertEqual(self.routes, [])
        self.assertEqual(len(self.notices), 1)
        self.assertIn("пока только советует", self.notices[0])
        self.assertIn("exit-path prefer standby", self.notices[0])
        self.assertIn("exit-path warp act", self.notices[0])
        self.assertEqual(self.journal(), [(PRIMARY, STANDBY, "advise", False)])
        self.page[PRIMARY] = "on"
        self.minutes(2)
        self.assertEqual(self.journal(), [(PRIMARY, STANDBY, "advise", True)])
        # Следующий перебой - новый совет.
        self.page[PRIMARY] = "off"
        self.minutes(12)
        self.assertEqual(len(self.notices), 2)

    def test_usual_return_is_not_changed_by_advice(self) -> None:
        self.reach[PRIMARY] = 0
        self.assertEqual(self.minutes(1), STANDBY)
        self.reach[PRIMARY] = 3
        self.page[PRIMARY] = "off"
        self.assertEqual(self.minutes(16), PRIMARY)

    def test_journal_is_bounded_and_a_damaged_one_is_empty(self) -> None:
        for index in range(40):
            selector.log_warp(self.cfg, {"at": index, "from": PRIMARY, "to": STANDBY, "mode": "advise", "ended": 0})
        self.assertEqual(len(selector.read_warp_log(self.cfg)), selector.WARP_LOG_KEEP)
        for text in ("{", '{"a": 1}', '[1, {"at": "x"}, {"at": 1, "from": "nowhere", "to": "primary"}]'):
            self.cfg.warp_log.write_text(text, encoding="utf-8")
            self.assertEqual(selector.read_warp_log(self.cfg), [])


class ColdTests(WarpMixin, ColdCase):
    """Холодный резерв: о WARP на отдыхающем пути узнают, открыв его туннель."""

    def setUp(self) -> None:
        super().setUp()
        self.install_warp()
        self.settle()
        self.asked.clear()

    def test_reserve_is_opened_only_when_warp_is_lost(self) -> None:
        self.steps(20 * MINUTE)
        self.assertNotIn(STANDBY, self.asked)
        self.page[PRIMARY] = "off"
        state = self.steps(12 * MINUTE)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.asked.count(STANDBY), 1 + self.asked[self.asked.index(STANDBY) + 1:].count(STANDBY))

    def test_reserve_without_warp_is_asked_once_an_hour(self) -> None:
        self.page = dict.fromkeys(self.page, "off")
        state = self.steps(115 * MINUTE)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.asked.count(STANDBY), 2)
        self.assertTrue(self.entry()["cold"])


class ColdAdviseTests(WarpMixin, ColdCase):
    MODE = "advise"

    def test_advice_names_the_reserve_and_leaves_its_tunnel_closed(self) -> None:
        self.install_warp()
        self.settle()
        self.page[PRIMARY] = "off"
        state = self.steps(30 * MINUTE)
        self.assertEqual((state["active"], len(self.notices)), (PRIMARY, 1))
        self.assertTrue(self.entry()["cold"])


class FastestTests(WarpMixin, FastCase):
    """Самый быстрый путь: WARP важнее скорости."""

    def setUp(self) -> None:
        super().setUp()
        self.install_warp()

    def test_faster_path_without_warp_does_not_get_the_traffic(self) -> None:
        self.baseline()
        self.page[STANDBY] = "off"
        self.steps(12 * MINUTE)
        self.latency[STANDBY] = 0.010
        self.assertEqual(self.steps(120 * MINUTE)["active"], PRIMARY)
        self.page[STANDBY] = "on"
        self.until(lambda state: state["active"] == STANDBY, limit=180 * MINUTE)

    def test_traffic_goes_to_the_fastest_path_with_warp(self) -> None:
        self.baseline()
        self.page.update({PRIMARY: "off", STANDBY: "off"})
        self.assertEqual(self.steps(12 * MINUTE)["active"], THIRD)
        self.assertEqual(self.steps(60 * MINUTE)["active"], THIRD)

    def test_failure_prefers_a_path_with_warp(self) -> None:
        self.baseline()
        self.page[STANDBY] = "off"
        self.steps(2 * MINUTE)
        self.reach[PRIMARY] = 0
        self.assertEqual(self.steps(MINUTE)["active"], THIRD)


class FastestSpeedTests(WarpMixin, FastColdCase):
    """Выбор пути по замерам скорости: быстрый путь без WARP не выбирается."""

    def test_choice_skips_a_path_without_warp(self) -> None:
        self.install_warp()
        self.settle()
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY].update(warp="off", warp_at=self.now, warp_off_since=self.now, warp_off_at=self.now)
        state["paths"][PRIMARY].update(warp="on", warp_at=self.now, healthy_since=1, fail=0)
        for name in (STANDBY, THIRD):
            state["paths"][name].update(healthy_since=1, fail=0, cold=False)
        self.cfg.warp_mode = "act"
        initial = {"since": self.now, "samples": {name: [9, 9, 9, 540, 27, 0] for name in self.cfg.names},
                   "checks": {name: [[1, 0]] * 9 for name in self.cfg.names}}
        self.assertEqual(selector.initial_stable(self.cfg, state, initial, self.now), [PRIMARY, THIRD])
        self.assertEqual(selector.initial_step(self.cfg, state, initial, self.now), ("measure", [PRIMARY, THIRD]))
        self.cfg.warp_mode = "advise"
        self.assertEqual(selector.initial_stable(self.cfg, state, initial, self.now), [PRIMARY, STANDBY, THIRD])


class ScreenTests(UsualPathCase):
    def command(self, *argv: str) -> tuple[int, str]:
        output = io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector, "load_config", return_value=self.cfg), \
                mock.patch.object(selector.os, "geteuid", return_value=0), \
                mock.patch.dict(selector.os.environ, {"KALIMERA_REPORT_STYLE": "plain"}), contextlib.redirect_stdout(output):
            code = selector.main(list(argv))
        return code, output.getvalue()

    def test_command_shows_the_state_and_changes_the_mode(self) -> None:
        self.page[PRIMARY] = "off"
        self.minutes(15)
        code, text = self.command("warp")
        self.assertEqual(code, 0)
        self.assertIn("Режим: действует", text)
        self.assertRegex(text, r"основной EXIT: напрямую, WARP не работает 1\d мин\n")
        self.assertIn("резервный EXIT: через WARP, несёт трафик\n", text)
        self.assertRegex(text, r"назад: перевёл трафик, основной EXIT → резервный EXIT\n")
        self.assertEqual(self.command("warp", "act")[1], f"Режим уже такой: {selector.WARP_MODE_TEXT['act']}. Ничего не изменено.\n")
        self.assertEqual(self.command("warp", "off")[0], 0)
        self.assertEqual(self.cfg.warp_file.read_text(encoding="utf-8"), "off\n")
        self.command("warp", "advise")
        self.assertFalse(self.cfg.warp_file.exists())
        stream = io.StringIO()
        ui = selector.KalimeraUi(stream, fancy=True, width=99)
        with mock.patch.object(selector, "KalimeraUi", lambda: ui):
            self.command("warp")
        screen = re.sub(r"\x1b\[[0-9;]*m", "", stream.getvalue())
        for text in ("Выход через WARP", "напрямую, WARP не работает", "перевёл трафик", "exit-path warp off, advise или act"):
            self.assertIn(text, screen)

    def test_status_and_report(self) -> None:
        self.page[PRIMARY] = "off"
        self.minutes(5)
        text = self.command("status")[1]
        self.assertIn("Выбор пути по WARP: действует", text)
        self.assertIn("  выход в интернет: напрямую, WARP не работает 4 мин", text)
        self.assertIn("  выход в интернет: через WARP\n", text)
        self.assertIn("INFO\tвыбор пути по WARP: переключатель переводит трафик сам", self.command("status", "--report")[1])
        selector.write_warp_mode(self.cfg, "advise")
        self.assertNotIn("по WARP", self.command("status", "--report")[1])
        state = selector.read_state(self.cfg)
        screen = "\n".join(selector.status_screen(
            self.cfg, state, "auto", self.now, selector.KalimeraUi(io.StringIO(), fancy=False, width=99)))
        self.assertIn("По WARP", screen)
        self.assertIn("Выход в интернет", screen)

    def test_cascade_without_warp_has_no_rule(self) -> None:
        self.cfg.warp = None
        self.minutes(3)
        self.assertEqual(self.asked, [])
        self.assertNotIn("WARP", self.command("status")[1])
        self.assertEqual(self.command("warp")[0], 0)
        self.assertEqual(self.command("warp", "act")[0], 2)
        self.assertEqual(self.cfg.warp_file.read_text(encoding="utf-8"), "act\n")


class SettingsTests(unittest.TestCase):
    def config(self, **values: object) -> object:
        from test_three_paths import plain_document
        with tempfile.TemporaryDirectory() as folder:
            return selector.Config({**plain_document(Path(folder)), **values})

    def test_settings_of_the_rule(self) -> None:
        self.assertIsNone(self.config().warp)
        self.assertEqual(self.config(warp={"after_seconds": 600, "return_seconds": 1800}).warp,
                         {"after_seconds": 600, "return_seconds": 1800})
        for wrong in ({}, [], {"after_seconds": 10, "return_seconds": 1800}, {"after_seconds": 900, "return_seconds": 600},
                      {"after_seconds": "x", "return_seconds": 600}):
            with self.subTest(wrong=wrong):
                cfg = self.config(warp=wrong)
                self.assertIsNone(cfg.warp)
                self.assertIn("выбор пути по WARP задан неверно: он выключен", cfg.problems)

    def test_role_writes_the_rule_only_with_warp_on_exit(self) -> None:
        from test_cold_standby import RoleTests

        role = RoleTests()
        for values, expected in (({}, False), ({"exit_warp_enabled": True}, True),
                                 ({"exit_warp_enabled": True, "entry_exit_path_warp_enabled": False}, False)):
            with self.subTest(values=values):
                self.assertEqual("warp" in role.render(**values), expected)

    def test_role_removes_the_choice_with_the_standby_exit(self) -> None:
        tasks = (ROOT / "roles/entry_exit_path/tasks/main.yml").read_text(encoding="utf-8")
        for name in ("warp", "warp-log.json"):
            self.assertIn(f'- "{{{{ entry_exit_path_mode_file | dirname }}}}/{name}"\n', tasks)

    def test_local_choice_is_listed_in_the_settings(self) -> None:
        defaults = yaml.safe_load((ROOT / "roles/settings/defaults/main.yml").read_text(encoding="utf-8"))
        items = next(value for value in defaults.values() if isinstance(value, list) and value and "key" in value[0])
        item = next(entry for entry in items if entry["key"] == "exit_path_warp")
        self.assertEqual(sorted(item["states"]), ["act", "off"])
        for mode, state in item["states"].items():
            self.assertEqual((state["command"], state["back"]), (f"exit-path warp {mode}", "exit-path warp advise"))


@unittest.skipIf(shutil.which("openssl") is None, "нужен openssl")
class PageTests(unittest.TestCase):
    """Ответ проверочной страницы читается с настоящего TLS-сервера."""

    def test_page_counts_only_with_a_valid_certificate(self) -> None:
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        cert, key = folder / "one.crt", folder / "one.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=trace",
                        "-addext", "subjectAltName=IP:1.1.1.1,IP:1.0.0.1", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True)
        body = {"text": "fl=1\nwarp=on\ngateway=off\n"}
        hosts: list[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                hosts.append(f"{self.headers['Host']}{self.path}")
                data = body["text"].encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_arguments: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        server.socket = context.wrap_socket(server.socket, server_side=True)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        bound: list = []

        class Local(socket.socket):
            """Соединение уходит на стенд; привязка к туннелю только записывается."""

            def setsockopt(self, *arguments: object) -> None:
                if len(arguments) == 3 and arguments[1] == selector.SO_BINDTODEVICE:
                    bound.append(arguments[2])
                    return
                super().setsockopt(*arguments)

            def connect(self, _address: object) -> None:
                super().connect(("127.0.0.1", server.server_port))

        trusted = ssl.create_default_context
        with mock.patch.object(selector.socket, "socket", Local):
            self.assertEqual(selector.ask_warp("awg3"), "")
            self.assertEqual(hosts, [])
            with mock.patch.object(selector.ssl, "create_default_context", lambda: trusted(cafile=str(cert))):
                self.assertEqual(selector.ask_warp("awg3"), "on")
                for text, expected in (("warp=plus\n", "on"), ("warp=off\n", "off"), ("fl=1\n", "")):
                    body["text"] = text
                    self.assertEqual(selector.ask_warp("awg3"), expected, text)
        self.assertEqual(hosts[0], "1.1.1.1/cdn-cgi/trace")
        self.assertEqual(hosts[-2:], ["1.1.1.1/cdn-cgi/trace", "1.0.0.1/cdn-cgi/trace"])
        self.assertEqual(set(bound), {b"awg3\0"})


if __name__ == "__main__":
    unittest.main()
