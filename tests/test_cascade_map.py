"""Карта каскада: одно меню о всей цепочке и переход к серверу.

Требование владельца к этапу: открыть одно меню, понять состояние всей цепочки
(состав и связи, путь трафика сейчас, доступность каждого сервера и время
проверки, ожидаемая и применённая ревизии, проблема с названием сервера),
перейти к нужному серверу и выполнить поддерживаемое действие с понятным итогом.
Отдельно проверяются два случая: недоступен один сервер и недоступно
управление - у диагностики и у передачи трафика разные зависимости.

Сведения собирает kalimera-status --cascade (экран и JSON), показывает меню
kalimera. Здесь программа отрендерена из шаблона и получает подставные ответы
системы; связь проверяется и настоящими сокетами.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import test_kalimera_menu as menus  # noqa: E402
import test_status_screen as status  # noqa: E402

ROOT = Path(__file__).parents[1]
R1 = "0123456789ab"
R2 = "ba9876543210"
HOSTS = {"front": "203.0.113.30", "exit": "198.51.100.20", "exit2": "198.51.100.40", "entry": "192.0.2.10"}


def report(revision: str) -> str:
    return f"{revision} · версия 3.12.1 · применена 2027-01-15T08:00:00Z"


class MapCase(unittest.TestCase):
    """ENTRY с резервным EXIT и FRONT; всё исправно, пока тест не скажет иначе."""

    ROLE = "entry"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.server = status.Server(self.ROLE, terminal_summary_standby_exit_ssh_port=56777)
        self.ns = self.server.namespace
        self.project = self.root / "KalimeraWG"
        (self.project / "inventory" / "production").mkdir(parents=True)
        (self.project / "deploy").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.project / "inventory" / "production" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")
        (self.root / "vault.pass").write_text("x", encoding="utf-8")
        self.state = self.root / "state"
        self.state.mkdir()
        (self.state / "revision.json").write_text(json.dumps({"id": R2}), encoding="utf-8")
        self.marks = self.root / "marks"
        self.marks.mkdir()
        (self.marks / "revision.json").write_text(
            json.dumps({"id": R2, "version": "3.12.1", "time": "2027-01-15T08:00:00Z"}), encoding="utf-8")
        self.ns["CONFIG"]["deploy_directory"] = str(self.project)
        self.ns.update(CONTROLLER_STATE=self.state, CONTROLLER_VAULT_PASSWORD=self.root / "vault.pass",
                       REVISION_FILE=self.marks / "revision.json", REVISION_ATTEMPT_FILE=self.marks / "attempt.json",
                       CASCADE_CACHE=self.root / "cache" / "last.json", DEPLOY_MARKER=str(self.root / "deploy.active"))
        self.down: set = set()
        self.probed: list = []

        def probe(host: str, port: int, timeout: float = 2.5) -> dict:
            self.probed.append((host, port))
            if host in self.down:
                return {"state": "down", "reason": "нет ответа за 2.5 с", "checked": self.ns["utc_clock"]()}
            return {"state": "up", "ms": 43, "checked": self.ns["utc_clock"]()}

        self.ns["tcp_probe"] = probe
        patcher = mock.patch.object(os, "geteuid", lambda: 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def cache(self, rows: list, age: int = 240) -> None:
        path = self.ns["CASCADE_CACHE"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"schema": 1, "time": time.time() - age, "code": 0, "rows": rows},
                                   ensure_ascii=False), encoding="utf-8")

    def healthy_reports(self, **revisions: str) -> list:
        rows = []
        for segment in ("ENTRY", "EXIT", "EXIT2", "FRONT"):
            rows.append([segment, "OK", "ревизия конфигурации", report(revisions.get(segment, R2)), "", ""])
            rows.append([segment, "OK", "службы", "", "", ""])
        return rows

    def document(self, refresh: bool = False) -> dict:
        document = self.ns["cascade_document"](refresh=refresh)
        # Документ уходит программам: он обязан быть JSON.
        return json.loads(json.dumps(document, ensure_ascii=False))

    def screen(self, document: dict | None = None, width: int = 100) -> str:
        return "\n".join(self.ns["cascade_screen"](self.server.ui(width), document or self.document()))

    def node(self, document: dict, identity: str) -> dict:
        return next(node for node in document["nodes"] if node["id"] == identity)


class WholeChainTests(MapCase):
    def test_document_holds_composition_links_path_revisions_and_times(self) -> None:
        self.cache(self.healthy_reports())
        document = self.document()
        self.assertEqual(document["schema"], 1)
        self.assertEqual(document["role"], "entry")
        # Состав каскада в порядке прохождения трафика и связи между серверами.
        self.assertEqual([(node["id"], node["title"], node["host"]) for node in document["nodes"]], [
            ("front", "FRONT", HOSTS["front"]), ("entry", "ENTRY", HOSTS["entry"]),
            ("exit", "EXIT основной", HOSTS["exit"]), ("exit2", "EXIT резервный", HOSTS["exit2"])])
        self.assertEqual([(link["from"], link["to"]) for link in document["links"]], [
            ("clients", "entry"), ("cdn", "front"), ("front", "entry"), ("entry", "exit"), ("entry", "exit2"),
            ("exit", "internet")])
        self.assertEqual(document["links"][2]["kind"], "VLESS REALITY")
        # Путь трафика сейчас: через тот EXIT, который несёт трафик.
        self.assertEqual(document["path"]["foreign"], ["клиент AmneziaWG", "ENTRY", "EXIT основной", "WARP", "интернет"])
        self.assertEqual(document["path"]["vless"][:4], ["клиент VLESS", "CDN cdn.example.invalid", "FRONT", "ENTRY"])
        self.assertEqual(document["path"]["active_exit"], "exit")
        self.assertIn("ENTRY", document["path"]["ru"])
        # Доступность каждого сервера и время проверки.
        stamp = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$")
        for node in document["nodes"]:
            self.assertRegex(node["management"]["checked"], stamp)
            if node["id"] == "entry":
                self.assertEqual(node["management"]["state"], "local")
                self.assertIs(node["local"], True)
            else:
                self.assertEqual((node["management"]["state"], node["management"]["ms"]), ("up", 43))
        self.assertEqual(sorted(self.probed), sorted([(HOSTS["front"], 56777), (HOSTS["exit"], 56777),
                                                      (HOSTS["exit2"], 56777)]))
        # Ожидаемая и применённая ревизии.
        self.assertEqual(document["revision"], {"id": R2, "source": "контроллер"})
        for node in document["nodes"]:
            self.assertEqual((node["revision"]["applied"], node["revision"]["aligned"]), (R2, True))
        self.assertRegex(document["full_check"]["time"], stamp)
        self.assertIs(document["full_check"]["stale"], False)
        self.assertEqual(document["problems"], [])
        self.assertEqual(document["controller"]["available"], True)

    def test_screen_shows_the_chain_in_four_sections_and_a_verdict(self) -> None:
        self.cache(self.healthy_reports())
        text = self.screen()
        lines = text.splitlines()
        self.assertEqual([line.split()[1] for line in lines if line.startswith("▌ ")],
                         ["ПУТЬ", "СЕРВЕРЫ", "УПРАВЛЕНИЕ", "ПРОБЛЕМЫ"])
        self.assertIn("AmneziaWG  клиент AmneziaWG → ENTRY → EXIT основной → WARP → интернет", text)
        self.assertRegex(text, r"Сервер +Управление \(SSH\) +Трафик +Ревизия")
        self.assertRegex(text, r"EXIT основной +отвечает · 43 мс +несёт трафик · задержка 168 мс +ba9876543210")
        self.assertRegex(text, r"EXIT резервный +отвечает · 43 мс +холодный резерв, туннель закрыт +ba9876543210")
        self.assertRegex(text, r"Контроллер +✓ доступен")
        self.assertRegex(text, r"Ожидаемая ревизия +ba9876543210 · контроллер")
        self.assertIn("✓ замечаний нет", text)
        self.assertIn("OK  каскад: серверы отвечают, замечаний нет", text)
        self.assertTrue(lines[-2].startswith("└"))
        for width in (60, 80, 100):
            for line in self.screen(width=width).splitlines():
                self.assertLessEqual(len(line), width, line)

    def test_problem_is_named_with_its_server_and_the_time_it_was_seen(self) -> None:
        rows = self.healthy_reports(EXIT2=R1)
        rows.append(["EXIT", "WARN", "обновление ядра ждёт перезагрузки", "6.8.0-60", "на ENTRY: cascade-reboot --yes", ""])
        rows.append(["LINK", "WARN", "ревизия конфигурации каскада", "ENTRY на ревизии, отстают: EXIT резервный", "", ""])
        rows.append(["CDN", "FAIL", "CDN: ответ", "HTTP 502", "проверьте origin", ""])
        self.cache(rows)
        document = self.document()
        problems = {(problem["server"], problem["what"]): problem for problem in document["problems"]}
        self.assertEqual(set(problems), {("EXIT резервный", "ревизия отстаёт"),
                                         ("EXIT основной", "обновление ядра ждёт перезагрузки"),
                                         ("CDN", "CDN: ответ")})
        lagging = problems[("EXIT резервный", "ревизия отстаёт")]
        self.assertEqual((lagging["node"], lagging["level"], lagging["detail"]), ("exit2", "WARN", f"{R1} вместо {R2}"))
        self.assertEqual(lagging["seen"], document["full_check"]["time"])
        self.assertEqual(problems[("EXIT основной", "обновление ядра ждёт перезагрузки")]["advice"],
                         "на ENTRY: cascade-reboot --yes")
        self.assertEqual(self.node(document, "exit2")["revision"]["aligned"], False)
        self.assertEqual([node["problems"] for node in document["nodes"]], [0, 0, 1, 1])
        text = self.screen(document)
        self.assertIn(f"! EXIT резервный: ревизия отстаёт - {R1} вместо {R2}", text)
        self.assertIn("✗ CDN: CDN: ответ - HTTP 502", text)
        self.assertIn("FAIL  каскад: замечаний: 3 · трафик идёт", text)

    def test_reports_of_servers_come_from_the_last_full_check_and_show_their_age(self) -> None:
        document = self.document()
        self.assertEqual(document["full_check"]["time"], "")
        self.assertIs(document["full_check"]["stale"], True)
        self.assertEqual(self.node(document, "exit")["revision"]["applied"], "")
        self.assertIn("полной проверки ещё не было", self.screen(document))
        # Своя ревизия ENTRY известна без проверки, связь и путь трафика - тоже.
        self.assertEqual(self.node(document, "entry")["revision"]["applied"], R2)
        self.assertEqual(self.node(document, "exit")["management"]["state"], "up")
        self.cache(self.healthy_reports(), age=4000)
        stale = self.document()
        self.assertIs(stale["full_check"]["stale"], True)
        self.assertIn("устарела: cascade-check", " ".join(self.screen(stale).split()))
        for broken in ("", "не JSON", "[]", '{"time": "x", "rows": []}', '{"time": 5, "rows": [[1, 2]]}'):
            self.ns["CASCADE_CACHE"].write_text(broken, encoding="utf-8")
            self.assertIsInstance(self.document()["full_check"], dict)

    def test_full_check_is_run_on_request_and_remembered(self) -> None:
        tsv = "\n".join("\t".join(row) for row in self.healthy_reports(FRONT=R1)) + "\nмусор\nEXIT\tINFO\tx\t\t\t\n"
        calls = []
        real_run = self.ns["run"]

        def run(argv: list, timeout: float = 5, env: dict | None = None):
            if Path(argv[0]).name == "cascade-check":
                calls.append((argv, timeout))
                return status.subprocess.CompletedProcess(argv, 3, tsv, "")
            return real_run(argv, timeout, env)

        self.ns["run"] = run
        document = self.document(refresh=True)
        self.assertEqual(calls, [(["/usr/local/sbin/cascade-check", "--tsv"], 420)])
        self.assertEqual(self.node(document, "front")["revision"]["applied"], R1)
        self.assertEqual(document["full_check"]["note"], "")
        self.assertLess(document["full_check"]["age_seconds"], 5)
        saved = json.loads(self.ns["CASCADE_CACHE"].read_text(encoding="utf-8"))
        self.assertEqual(len(saved["rows"]), 8)
        self.assertEqual(os.stat(self.ns["CASCADE_CACHE"]).st_mode & 0o777, 0o600)
        # Следующий показ берёт те же отчёты без новой проверки.
        self.assertEqual(self.node(self.document(), "front")["revision"]["applied"], R1)
        self.assertEqual(len(calls), 1)

    def test_command_line_gives_the_screen_or_json(self) -> None:
        self.cache(self.healthy_reports())

        def call(*arguments: str) -> tuple[int, str]:
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["kalimera-status", *arguments]), contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(io.StringIO()), mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "plain"}):
                return self.ns["main"](), out.getvalue()

        code, out = call("--cascade", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["schema"], 1)
        code, out = call("--cascade")
        self.assertEqual(code, 0)
        self.assertIn("карта каскада", out.splitlines()[0])
        for bad in (("--cascade", "--login"), ("--cascade", "--json", "--json"), ("--json",), ("--refresh",)):
            self.assertEqual(call(*bad)[0], 2, bad)
        names = self.server.names()
        self.assertIn("kalimera-status --cascade", names)


class OneServerDownTests(MapCase):
    """Случай 1: недоступен один сервер. Остальные сведения целы, проблема названа."""

    def test_silent_front_is_named_and_its_traffic_state_is_reported_separately(self) -> None:
        rows = self.healthy_reports()
        rows = [row for row in rows if row[0] != "FRONT"]
        rows.append(["FRONT", "FAIL", "удалённый отчёт по SSH", "Connection timed out", "на ENTRY: kalimera-deploy --resume", ""])
        self.cache(rows)
        self.down = {HOSTS["front"]}
        document = self.document()
        front = self.node(document, "front")
        self.assertEqual((front["management"]["state"], front["management"]["reason"]), ("down", "нет ответа за 2.5 с"))
        self.assertRegex(front["management"]["checked"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$")
        # Управление и трафик - разные вещи: по SSH FRONT молчит, а приём от него на ENTRY активен.
        self.assertEqual((front["traffic"]["level"], front["traffic"]["text"]), ("OK", "приём от FRONT на ENTRY активен"))
        self.assertEqual(front["revision"]["applied"], "")
        # Остальные серверы видны как прежде.
        for identity in ("exit", "exit2"):
            other = self.node(document, identity)
            self.assertEqual((other["management"]["state"], other["revision"]["applied"]), ("up", R2))
        self.assertEqual(document["path"]["foreign"][2], "EXIT основной")
        # Проблема одна, с названием сервера; строка прошлой проверки о том же не дублируется.
        self.assertEqual([(problem["server"], problem["what"], problem["level"], problem["kind"])
                          for problem in document["problems"]], [("FRONT", "не отвечает по SSH", "FAIL", "management")])
        self.assertEqual(document["problems"][0]["seen"], front["management"]["checked"])
        text = self.screen(document)
        self.assertRegex(text, r"FRONT +НЕ ОТВЕЧАЕТ +приём от FRONT на ENTRY активен +неизвестна")
        self.assertIn("✗ FRONT: не отвечает по SSH - нет ответа за 2.5 с", text)
        self.assertIn("FAIL  каскад: не отвечают по SSH: FRONT · замечаний: 1 · трафик идёт", text)

    def test_silent_standby_exit_does_not_change_the_active_path(self) -> None:
        self.cache(self.healthy_reports())
        self.down = {HOSTS["exit2"]}
        self.server.paths = json.loads(json.dumps(status.PATHS))
        self.server.paths["state"]["paths"]["standby"].update(fail=3, cold=False)
        document = self.document()
        standby = self.node(document, "exit2")
        self.assertEqual(standby["management"]["state"], "down")
        self.assertEqual(standby["traffic"]["level"], "WARN")
        self.assertEqual(document["path"]["active_exit"], "exit")
        self.assertEqual({(problem["server"], problem["kind"]) for problem in document["problems"]},
                         {("EXIT резервный", "management"), ("EXIT резервный", "traffic")})
        self.assertIn("трафик идёт", self.screen(document))

    def test_report_channel_can_fail_while_the_server_carries_traffic(self) -> None:
        # Основной EXIT не отвечает по SSH, но туннель до него отвечает: это отказ
        # управления, а не трафика.
        self.cache(self.healthy_reports())
        self.down = {HOSTS["exit"]}
        document = self.document()
        primary = self.node(document, "exit")
        self.assertEqual(primary["management"]["state"], "down")
        self.assertEqual((primary["traffic"]["level"], primary["traffic"]["active"]), ("OK", True))
        self.assertIn("не отвечают по SSH: EXIT основной · замечаний: 1 · трафик идёт", self.screen(document))

    def test_dead_active_path_is_a_traffic_problem_even_when_ssh_answers(self) -> None:
        self.cache(self.healthy_reports())
        self.server.paths = json.loads(json.dumps(status.PATHS))
        self.server.paths["state"]["paths"]["primary"].update(fail=4)
        document = self.document()
        primary = self.node(document, "exit")
        self.assertEqual((primary["management"]["state"], primary["traffic"]["level"]), ("up", "FAIL"))
        problem = next(item for item in document["problems"] if item["kind"] == "traffic")
        self.assertEqual((problem["server"], problem["advice"]), ("EXIT основной", "exit-path status"))
        self.assertIs(document["path"]["carrying"], False)
        self.assertIn("ТРАФИК НЕ ИДЁТ", self.screen(document))
        self.assertNotIn("трафик идёт", self.screen(document))

    def test_all_probes_run_at_once_and_a_stuck_one_does_not_hang_the_map(self) -> None:
        started = time.monotonic()

        def slow(host: str, port: int, timeout: float = 2.5) -> dict:
            time.sleep(0.4)
            return {"state": "up", "ms": 400, "checked": self.ns["utc_clock"]()}

        self.ns["tcp_probe"] = slow
        self.document()
        self.assertLess(time.monotonic() - started, 1.0, "три проверки по 0,4 с идут одновременно")

    def test_real_sockets_tell_an_open_port_from_a_closed_one(self) -> None:
        probe = status.Server("entry").namespace["tcp_probe"]
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            answer = probe("127.0.0.1", port, 2.0)
            self.assertEqual(answer["state"], "up")
            self.assertLess(answer["ms"], 2000)
        finally:
            listener.close()
        closed = probe("127.0.0.1", port, 2.0)
        self.assertEqual(closed["state"], "down")
        self.assertTrue(closed["reason"])
        self.assertEqual(probe("203.0.113.1", "не порт", 0.2)["state"], "down")


class ControlUnavailableTests(MapCase):
    """Случай 2: недоступно управление. Карта и трафик от него не зависят."""

    def test_missing_controller_is_named_and_the_map_still_shows_the_chain(self) -> None:
        self.cache(self.healthy_reports())
        (self.project / "deploy").unlink()
        (self.root / "vault.pass").unlink()
        (self.state / "revision.json").unlink()
        document = self.document()
        controller = document["controller"]
        self.assertIs(controller["available"], False)
        self.assertEqual(controller["missing"], ["программы установщика", "пароля Vault"])
        # Ожидаемая ревизия берётся из отметки ENTRY: контроллер её назвать не может.
        self.assertEqual(document["revision"], {"id": R2, "source": "отметка ENTRY"})
        # Цепочка, путь трафика и серверы видны как при исправном контроллере.
        self.assertEqual(document["path"]["foreign"][2], "EXIT основной")
        self.assertEqual([node["management"]["state"] for node in document["nodes"]], ["up", "local", "up", "up"])
        self.assertEqual(self.node(document, "exit")["traffic"]["active"], True)
        text = self.screen(document)
        self.assertRegex(text, r"Контроллер +✗ НЕДОСТУПЕН: нет программы установщика, пароля Vault")
        self.assertIn("Трафик от него не зависит; изменения применить нельзя", " ".join(text.split()))

    def test_without_rights_the_controller_state_is_unknown_not_missing(self) -> None:
        with mock.patch.object(os, "geteuid", lambda: 1000):
            controller = self.ns["controller_state"]()
        self.assertIsNone(controller["available"])
        self.assertIn("без прав", controller["detail"])

    def test_last_operation_and_running_deploy_are_shown(self) -> None:
        journal = self.state / "journal.jsonl"
        journal.write_text(
            json.dumps({"run": "a", "event": "start", "time": "2027-01-15 07:00:00 UTC", "arguments": ["--resume"]}) + "\n"
            + json.dumps({"run": "a", "event": "finish", "outcome": "ok"}) + "\n"
            + json.dumps({"run": "b", "event": "start", "time": "2027-01-15 08:00:00 UTC",
                          "arguments": ["--resume", "--update-xray"]}) + "\n"
            + json.dumps({"run": "b", "event": "finish", "outcome": "failed"}) + "\n" + '{"оборванная запись', encoding="utf-8")
        Path(self.ns["DEPLOY_MARKER"]).touch()
        document = self.document()
        self.assertEqual(document["controller"]["last"], {"time": "2027-01-15 08:00:00 UTC",
                                                         "arguments": ["--resume", "--update-xray"], "outcome": "failed"})
        self.assertIs(document["controller"]["deploying"], True)
        text = self.screen(document)
        self.assertRegex(text, r"Последняя операция +! 2027-01-15 08:00:00 UTC · ОТКАЗ · --resume --update-xray")
        self.assertIn("идёт deploy", text)

    def test_failed_full_check_leaves_the_quick_map_working(self) -> None:
        # cascade-check не отвечает (нет ключа отчёта, программа не установлена):
        # связь, путь трафика и своя ревизия видны, о причине сказано.
        document = self.document(refresh=True)
        self.assertIn("cascade-check не ответил", document["full_check"]["note"])
        self.assertEqual(self.node(document, "exit")["management"]["state"], "up")
        self.assertEqual(document["path"]["active_exit"], "exit")
        self.assertIn("Проверка сейчас", self.screen(document))

    def test_traffic_programs_do_not_depend_on_the_controller_or_the_map(self) -> None:
        # Передача трафика и диагностика зависят от разного. Программы и настройки,
        # которые несут трафик и переключают пути, не читают каталог проекта,
        # состояние контроллера, Vault, карту каскада и отметки ревизии: без
        # управления каскад работает как работал.
        control = re.compile(r"security_controller_repo_path|/root/KalimeraWG|awg-iac|production-vault|"
                             r"kalimera-cascade|/etc/kalimera/revision|cascade_state|journal\.jsonl")
        carriers = [
            *(ROOT / "roles/entry_routing/templates").glob("*"), *(ROOT / "roles/entry/templates").glob("*"),
            *(ROOT / "roles/exit/templates").glob("*"), *(ROOT / "roles/front_backend/templates").glob("*"),
            *(ROOT / "roles/entry_watchdog/templates").glob("*"), *(ROOT / "roles/transit_tls/templates").glob("*"),
            ROOT / "roles/entry_exit_path/files/kalimera-exit-path.py", ROOT / "roles/exit_warp/files/kalimera-exit-warp.py",
            ROOT / "roles/front/templates/nginx-front.conf.j2", ROOT / "roles/front/templates/xray-config.json.j2",
            ROOT / "roles/sing_box/templates/config.json.j2", ROOT / "roles/health/templates/awg-self-heal.sh.j2",
        ]
        self.assertGreater(len(carriers), 20)
        for path in carriers:
            self.assertTrue(path.is_file(), path)
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(control.search(text), f"{path.relative_to(ROOT)}: {control.search(text)}")
        # А карта, наоборот, не нужна ничему, что несёт трафик: её читают только экран и меню.
        users = [path.relative_to(ROOT).as_posix() for path in (ROOT / "roles").rglob("*")
                 if path.is_file() and path.suffix in (".j2", ".py", ".yml", ".sh")
                 and re.search(r"--cascade(?![-\w])", path.read_text(encoding="utf-8", errors="replace"))]
        self.assertEqual(sorted(users), ["roles/terminal/files/kalimera-menu.py",
                                         "roles/terminal/templates/kalimera-status.py.j2"])


class OtherServerViewTests(unittest.TestCase):
    """С EXIT и FRONT видна своя часть цепочки: ENTRY может быть недоступен."""

    def build(self, role: str, **overrides: object) -> tuple:
        server = status.Server(role, **overrides)
        ns = server.namespace
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        ns.update(CONTROLLER_STATE=root / "state", REVISION_FILE=root / "revision.json",
                  REVISION_ATTEMPT_FILE=root / "attempt.json", CASCADE_CACHE=root / "last.json",
                  DEPLOY_MARKER=str(root / "deploy.active"))
        (root / "revision.json").write_text(json.dumps({"id": R1, "version": "3.12.1", "time": "t"}), encoding="utf-8")
        probed: list = []
        ns["tcp_probe"] = lambda host, port, timeout=2.5: (probed.append((host, port)) or
                                                          {"state": "up", "ms": 12, "checked": ns["utc_clock"]()})
        return server, ns, probed

    def test_exit_reports_itself_and_whether_entry_is_heard_through_the_tunnel(self) -> None:
        server, ns, probed = self.build("exit")
        document = json.loads(json.dumps(ns["cascade_document"]()))
        local = next(node for node in document["nodes"] if node["local"])
        self.assertEqual((local["id"], local["revision"]["applied"]), ("exit", R1))
        entry = next(node for node in document["nodes"] if node["id"] == "entry")
        self.assertEqual(entry["traffic"]["level"], "OK")
        self.assertIn("туннель ENTRY-EXIT", entry["traffic"]["text"])
        # С EXIT по SSH никого не опрашивают: лишние соединения считал бы Fail2Ban.
        self.assertEqual(probed, [])
        self.assertEqual(entry["management"]["state"], "unknown")
        self.assertIsNone(document["controller"]["available"])
        self.assertEqual(document["controller"]["detail"], "управление каскадом - на ENTRY")
        # ENTRY замолчал: это видно с EXIT без ENTRY и без контроллера.
        ns["transit_state"] = lambda grace: ("FAIL", "интерфейс активен; свежий handshake не подтверждён")
        silent = ns["cascade_document"]()
        entry = next(node for node in silent["nodes"] if node["id"] == "entry")
        self.assertEqual(entry["traffic"]["level"], "FAIL")
        self.assertEqual([(problem["server"], problem["kind"]) for problem in silent["problems"]], [("ENTRY", "traffic")])
        text = "\n".join(ns["cascade_screen"](server.ui(100), silent))
        self.assertIn("✗ ENTRY: трафик - туннель ENTRY-EXIT", text)
        self.assertIn("управление каскадом - на ENTRY", text)
        self.assertIs(silent["path"]["carrying"], False)
        self.assertIn("ТРАФИК НЕ ИДЁТ", text)

    def test_front_checks_the_port_it_sends_traffic_to(self) -> None:
        _server, ns, probed = self.build("front")
        document = ns["cascade_document"]()
        entry = next(node for node in document["nodes"] if node["id"] == "entry")
        self.assertEqual(entry["traffic"]["text"], "ENTRY принимает от FRONT · 12 мс")
        self.assertEqual(probed, [("192.0.2.10", 8444)])
        ns["tcp_probe"] = lambda host, port, timeout=2.5: {"state": "down", "reason": "Connection refused",
                                                          "checked": ns["utc_clock"]()}
        entry = next(node for node in ns["cascade_document"]()["nodes"] if node["id"] == "entry")
        self.assertEqual((entry["traffic"]["level"], entry["traffic"]["text"]),
                         ("FAIL", "ENTRY не принимает от FRONT: Connection refused"))

    def test_cascade_without_optional_servers(self) -> None:
        _server, ns, _probed = self.build(
            "entry", entry_standby_exit_enabled=False, terminal_summary_front_present=False,
            groups={"entry": ["entry-managed"], "exit": ["exit-managed"]})
        ns["tcp_probe"] = lambda host, port, timeout=2.5: {"state": "up", "ms": 5, "checked": ns["utc_clock"]()}
        with mock.patch.object(os, "geteuid", lambda: 0):
            document = ns["cascade_document"]()
        self.assertEqual([(node["id"], node["title"]) for node in document["nodes"]], [("entry", "ENTRY"), ("exit", "EXIT")])
        self.assertNotIn("vless", document["path"])
        self.assertEqual([(link["from"], link["to"]) for link in document["links"]],
                         [("clients", "entry"), ("entry", "exit"), ("exit", "internet")])


class MenuTests(MapCase):
    """Меню: карта на первом экране, раздел серверов, действие с понятным итогом."""

    def menu(self, answers: list, document: dict | None, role: str = "entry", **changes: object) -> menus.Screen:
        screen = menus.Screen(role, answers, **changes)
        screen.runner.cascade = document
        return screen

    def tree(self, document: dict, role: str = "entry", **changes: object) -> object:
        screen = self.menu([], document, role, **changes)
        return screen.menu.tree()

    def test_first_screen_shows_the_whole_chain(self) -> None:
        self.cache(self.healthy_reports(EXIT2=R1))
        self.down = {HOSTS["front"]}
        screen = self.menu([], self.document()).run()
        text = screen.text
        self.assertIn("▌ КАСКАД", text)
        self.assertRegex(text, r"Путь трафика +клиент AmneziaWG → ENTRY → EXIT основной → WARP → интернет")
        self.assertRegex(text, r"FRONT +✗ НЕ ОТВЕЧАЕТ по SSH · трафик: приём от FRONT на ENTRY активен · ревизия\s+"
                               r"ba9876543210 · замечаний: 1")
        self.assertRegex(text, r"ENTRY +✓ этот сервер · ревизия ba9876543210")
        self.assertRegex(text, r"EXIT основной +✓ отвечает 43 мс · трафик: несёт трафик · задержка 168 мс · ревизия\s+ba9876543210")
        self.assertRegex(text, r"EXIT резервный +! отвечает 43 мс .* ревизия 0123456789ab\s+\(отстаёт\) · замечаний: 1")
        self.assertRegex(text, r"Итог +! проблем: 2 · отчёты серверов: 4 мин назад")
        # Карта стоит перед пунктами меню, первый пункт ведёт к серверам.
        self.assertLess(text.index("▌ КАСКАД"), text.index("Серверы каскада ›"))
        self.assertRegex(text, r"\n +1\s+Серверы каскада ›")
        for line in text.splitlines():
            self.assertLessEqual(len(line), 99, line)

    def test_server_section_leads_to_each_server_and_its_actions(self) -> None:
        self.cache(self.healthy_reports())
        tree = self.tree(self.document())
        section = tree.children[0]
        self.assertEqual(section.title, "Серверы каскада")
        self.assertEqual(menus.titles(section), ["Карта каскада подробно", "Полная проверка каскада и обновление карты",
                                                 "FRONT", "ENTRY", "EXIT основной", "EXIT резервный"])
        places = {}
        for server in section.children[2:]:
            actions = [child for child in server.children if child.command]
            self.assertGreater(len(actions), 6, server.title)
            places[server.title] = {child.at for child in actions if child.at}
        self.assertEqual(places, {"FRONT": {"front"}, "ENTRY": {"local"}, "EXIT основной": {"exit"},
                                  "EXIT резервный": {"exit2"}})
        front = menus.titles(section.children[2])
        self.assertIn("Пользователи VLESS", front)
        self.assertNotIn("Выход через WARP: состояние", front)
        primary = {child.title: child for child in section.children[4].children}
        self.assertIn("Выход через WARP: состояние", primary)
        self.assertEqual(primary["Увести трафик с этого EXIT перед работами"].command, "exit-path use standby")
        self.assertTrue(primary["Увести трафик с этого EXIT перед работами"].confirm)
        standby = {child.title: child for child in section.children[5].children}
        self.assertEqual(standby["Увести трафик с этого EXIT перед работами"].command, "exit-path use primary")
        # Действия раздела - те, что сервер принимает по каналу с ENTRY.
        for server in section.children[2:]:
            for child in server.children:
                if child.command and child.at not in ("", "local"):
                    self.assertNotEqual(menus.FakeRunner().classify(child.command.split()), "refused", child.command)

    def test_action_on_a_server_runs_there_and_reports_a_clear_result(self) -> None:
        self.cache(self.healthy_reports())
        document = self.document()
        screen = self.menu(["1", "6", "3", "", "", "", ""], document).run()
        self.assertEqual(screen.commands, [["kalimera-on", "exit2", "awg-health", "--strict"]])
        self.assertIn("Команда: awg-health --strict", screen.text)
        self.assertIn("на сервере резервный EXIT", screen.text)
        self.assertIn("✓ готово", screen.text)
        self.assertIn("меню › Серверы каскада › EXIT резервный", screen.text)
        # После действия карта запрашивается заново: состояние могло измениться.
        self.assertGreaterEqual(screen.runner.cascade_requests, 2)

    def test_action_on_a_silent_server_ends_with_a_named_failure(self) -> None:
        self.cache(self.healthy_reports())
        self.down = {HOSTS["front"]}
        screen = self.menu(["1", "3", "2", "", "", "", ""], self.document())
        screen.runner.outputs[("kalimera-on", "front", "kalimera-status")] = (
            1, "", "FRONT не отвечает по SSH (203.0.113.30:56777). Повторять команду не нужно: проверьте сервер.")
        screen.run()
        self.assertEqual(screen.commands, [["kalimera-on", "front", "kalimera-status"]])
        self.assertIn("FRONT не отвечает по SSH", screen.text)
        self.assertIn("✗ команда завершилась с кодом 1", screen.text)
        # Замечания сервера читаются без обращения к нему.
        told = self.menu(["1", "3", "1", "", "", "", ""], self.document()).run()
        self.assertEqual(told.commands, [])
        self.assertIn("FAIL: не отвечает по SSH - нет ответа за 2.5 с", told.text)

    def test_unavailable_controller_is_shown_and_the_rest_of_the_menu_works(self) -> None:
        self.cache(self.healthy_reports())
        (self.project / "deploy").unlink()
        screen = self.menu(["1", "5", "2", "", "", "", ""], self.document()).run()
        self.assertRegex(screen.text.replace("\n", " "), r"Управление +✗ контроллер НЕДОСТУПЕН: нет программы установщика")
        self.assertIn("Трафик от него не зависит", " ".join(screen.text.split()))
        self.assertEqual(screen.commands, [["kalimera-on", "exit", "kalimera-status"]])
        self.assertIn("✓ готово", screen.text)

    def test_other_servers_show_their_own_part_and_point_to_entry(self) -> None:
        server = status.Server("exit")
        ns = server.namespace
        ns["tcp_probe"] = lambda host, port, timeout=2.5: {"state": "up", "ms": 1, "checked": ns["utc_clock"]()}
        document = json.loads(json.dumps(ns["cascade_document"]()))
        screen = self.menu([], document, role="exit").run()
        self.assertIn("полная карта и управление каскадом - на ENTRY", screen.text)
        section = self.tree(document, role="exit").children[0]
        self.assertEqual(menus.titles(section), ["Карта каскада подробно", "EXIT основной"])
        self.assertEqual({child.at for child in section.children[1].children if child.command}, {"local"})

    def test_server_without_the_map_keeps_the_old_menu(self) -> None:
        screen = self.menu([], None).run()
        self.assertNotIn("▌ КАСКАД", screen.text)
        self.assertNotIn("Серверы каскада", screen.text)
        self.assertEqual(screen.runner.cascade_requests, 1, "неудачный запрос не повторяется при перерисовке")
        for broken in ({"schema": 2, "nodes": []}, {"schema": 1}, ["не документ"]):
            other = self.menu([], broken).run()
            self.assertNotIn("Серверы каскада", other.text)


if __name__ == "__main__":
    unittest.main()
