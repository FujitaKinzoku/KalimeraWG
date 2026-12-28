"""Карта каскада: одно меню о всей цепочке и переход к серверу.

Требование владельца к этапу: открыть одно меню, понять состояние всей цепочки
(состав и связи, путь трафика сейчас, доступность каждого сервера и время
проверки, ожидаемая и применённая ревизии, проблема с названием сервера),
перейти к нужному серверу и выполнить поддерживаемое действие с понятным итогом.
Отдельно проверяются два случая: недоступен один сервер и недоступно
управление - у диагностики и у передачи трафика разные зависимости.

Сведения собирает kalimera-status --cascade (экран и JSON), показывает меню
kalimera. Здесь программа отрендерена из шаблона и получает подставные ответы
системы; связь, запуск программ и чтение файлов проверяются и настоящими.

Главное правило карты: она не утверждает того, чего с этого сервера узнать
нельзя. Поэтому у многих проверок здесь есть пара «известно» и «неизвестно».
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import signal
import socket
import stat
import sys
import tempfile
import threading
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
STAMP = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$")


def report(revision: str) -> str:
    return f"{revision} · версия 3.12.1 · применена 2027-01-15T08:00:00Z"


def paths(**changes: object) -> dict:
    """Ответ exit-path status --json: копия, которую тест может менять."""
    document = json.loads(json.dumps(status.PATHS))
    for key, value in changes.items():
        if key in ("primary", "standby"):
            document["state"]["paths"][key].update(value)
        elif key == "mode":
            document["mode"] = value
        else:
            document["state"][key] = value
    return document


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
        self.mark = self.marks / "revision.json"
        self.mark.write_text(json.dumps({"id": R2, "version": "3.12.1", "time": "2027-01-15T08:00:00Z"}), encoding="utf-8")
        # Конфигурацию применили час назад: отчёты серверов собраны уже после этого.
        self.applied(3600)
        self.ns["CONFIG"]["deploy_directory"] = str(self.project)
        self.ns.update(CONTROLLER_LOCAL=True, CONTROLLER_STATE=self.state, CONTROLLER_VAULT_PASSWORD=self.root / "vault.pass",
                       REVISION_FILE=self.mark, REVISION_ATTEMPT_FILE=self.marks / "attempt.json",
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

    def applied(self, seconds_ago: float) -> None:
        moment = time.time() - seconds_ago
        os.utime(self.mark, (moment, moment))

    def cache(self, rows: list, age: float = 240, hosts: dict | None = None, **extra: object) -> None:
        path = self.ns["CASCADE_CACHE"]
        path.parent.mkdir(parents=True, exist_ok=True)
        document = {"schema": 1, "time": time.time() - age, "code": 0, "rows": rows,
                    "hosts": dict(HOSTS) if hosts is None else hosts, **extra}
        path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")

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

    def problems(self, document: dict) -> set:
        return {(problem["server"], problem["kind"], problem["level"]) for problem in document["problems"]}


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
        self.assertEqual([(link["from"], link["to"], link["active"]) for link in document["links"]], [
            ("clients", "entry", None), ("cdn", "front", None), ("front", "entry", None), ("entry", "exit", True),
            ("entry", "exit2", False), ("exit", "internet", None), ("exit2", "internet", None)])
        self.assertEqual((document["links"][2]["kind"], document["links"][2]["title"]), ("VLESS REALITY", "FRONT → ENTRY"))
        # О выходе EXIT в интернет без отчёта его сторожа известна только настройка.
        self.assertEqual((document["links"][5]["kind"], document["links"][5]["note"]), ("WARP", "по настройке"))
        # Путь трафика сейчас: через тот EXIT, который несёт трафик.
        self.assertEqual(document["path"]["foreign"], ["клиент AmneziaWG", "ENTRY", "EXIT основной", "WARP", "интернет"])
        self.assertEqual(document["path"]["vless"][:4], ["клиент VLESS", "CDN cdn.example.invalid", "FRONT", "ENTRY"])
        self.assertEqual((document["path"]["active_exit"], document["path"]["carrying"], document["path"]["mode"]),
                         ("exit", True, "auto"))
        self.assertIn("ENTRY", document["path"]["ru"])
        # Доступность каждого сервера и время проверки.
        for node in document["nodes"]:
            self.assertRegex(node["management"]["checked"], STAMP)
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
        self.assertRegex(document["full_check"]["time"], STAMP)
        self.assertEqual((document["full_check"]["stale"], document["full_check"]["before_apply"]), (False, False))
        self.assertEqual(document["problems"], [])
        self.assertEqual(document["controller"]["available"], True)
        self.assertEqual(document["verdict"], {"level": "OK",
                                               "text": "каскад: серверы отвечают · трафик через EXIT идёт · замечаний нет"})

    def test_screen_shows_the_chain_in_five_sections_and_a_verdict(self) -> None:
        self.cache(self.healthy_reports())
        text = self.screen()
        lines = text.splitlines()
        self.assertEqual([line.split()[1] for line in lines if line.startswith("▌ ")],
                         ["ПУТЬ", "СВЯЗИ", "СЕРВЕРЫ", "УПРАВЛЕНИЕ", "ПРОБЛЕМЫ"])
        self.assertIn("AmneziaWG  клиент AmneziaWG → ENTRY → EXIT основной → WARP → интернет", text)
        # Связи: кто к кому обращается, чем, и какая из двух связей до EXIT несёт трафик.
        self.assertRegex(text, r"Связь +Чем +Состояние")
        self.assertRegex(text, r"CDN → FRONT +VLESS XHTTP через CDN *\n")
        self.assertRegex(text, r"FRONT → ENTRY +VLESS REALITY *\n")
        self.assertRegex(text, r"ENTRY → EXIT основной +\S.*\S +несёт трафик *\n")
        self.assertRegex(text, r"ENTRY → EXIT резервный +\S.*\S +в резерве *\n")
        self.assertRegex(text, r"EXIT основной → интернет +WARP +по настройке *\n")
        self.assertRegex(text, r"\n  ENTRY +этот сервер +этот сервер · работает ")
        self.assertRegex(text, r"Сервер +Управление \(SSH\) +Трафик +Ревизия")
        self.assertRegex(text, r"EXIT основной +порт отвечает · 43 мс +несёт трафик · задержка 168 мс +ba9876543210")
        self.assertRegex(text, r"EXIT резервный +порт отвечает · 43 мс +холодный резерв, туннель закрыт +ba9876543210")
        self.assertRegex(text, r"FRONT +порт отвечает · 43 мс +приём на ENTRY активен +ba9876543210")
        self.assertRegex(text, r"Контроллер +✓ доступен")
        self.assertRegex(text, r"Ожидаемая ревизия +ba9876543210 · контроллер")
        self.assertIn("✓ замечаний нет", text)
        self.assertIn("OK  каскад: серверы отвечают · трафик через EXIT идёт · замечаний нет", text)
        self.assertTrue(lines[-2].startswith("└"))
        for width in (60, 80, 100):
            for line in self.screen(width=width).splitlines():
                self.assertLessEqual(len(line), width, line)

    def test_problem_is_named_with_its_server_and_the_time_it_was_seen(self) -> None:
        rows = self.healthy_reports(EXIT2=R1)
        rows.append(["EXIT", "WARN", "обновление ядра ждёт перезагрузки", "6.8.0-60", "на ENTRY: cascade-reboot --yes", ""])
        rows.append(["LINK", "WARN", "ревизия конфигурации каскада", "ENTRY на ревизии, отстают: EXIT резервный", "", ""])
        rows.append(["CDN", "FAIL", "CDN: TLS и HTTPS", "нет ответа за 10 с", "проверьте домен CDN", ""])
        # Резолвер каскада работает на ENTRY: его замечание относится к ENTRY.
        rows.append(["DNS", "WARN", "DNS: резолвер", "ответ за 900 мс", "dns-status", ""])
        self.cache(rows)
        document = self.document()
        problems = {(problem["server"], problem["what"]): problem for problem in document["problems"]}
        self.assertEqual(set(problems), {("EXIT резервный", "ревизия отстаёт"),
                                         ("EXIT основной", "обновление ядра ждёт перезагрузки"),
                                         ("CDN", "CDN: TLS и HTTPS"), ("ENTRY", "DNS: резолвер")})
        lagging = problems[("EXIT резервный", "ревизия отстаёт")]
        self.assertEqual((lagging["node"], lagging["level"], lagging["detail"]), ("exit2", "WARN", f"{R1} вместо {R2}"))
        self.assertEqual(lagging["seen"], document["full_check"]["time"])
        self.assertEqual(problems[("EXIT основной", "обновление ядра ждёт перезагрузки")]["advice"],
                         "на ENTRY: cascade-reboot --yes")
        self.assertEqual(problems[("ENTRY", "DNS: резолвер")]["node"], "entry")
        self.assertEqual(problems[("CDN", "CDN: TLS и HTTPS")]["node"], "")
        self.assertTrue(all(problem["stale"] is False for problem in document["problems"]))
        self.assertEqual(self.node(document, "exit2")["revision"]["aligned"], False)
        self.assertEqual([node["problems"] for node in document["nodes"]], [0, 1, 1, 1])
        text = self.screen(document)
        self.assertIn(f"! EXIT резервный: ревизия отстаёт - {R1} вместо {R2}", text)
        self.assertIn("✗ CDN: CDN: TLS и HTTPS - нет ответа за 10 с", text)
        self.assertRegex(text, r"\(замечено \d\d:\d\d:\d\d\)")
        self.assertIn("FAIL  каскад: серверы отвечают · трафик через EXIT идёт · замечаний: 4", text)

    def test_command_line_gives_the_screen_or_json(self) -> None:
        self.cache(self.healthy_reports())
        code, out, _err = self.call("--cascade", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["schema"], 1)
        code, out, _err = self.call("--cascade")
        self.assertEqual(code, 0)
        self.assertIn("карта каскада", out.splitlines()[0])
        for bad in (("--cascade", "--login"), ("--cascade", "--json", "--json"), ("--json",), ("--refresh",)):
            self.assertEqual(self.call(*bad)[0], 2, bad)
        self.assertIn("kalimera-status --cascade", self.server.names())

    def call(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", ["kalimera-status", *arguments]), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err), mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "plain"}):
            return self.ns["main"](), out.getvalue(), err.getvalue()

    def test_broken_map_ends_with_a_code_and_one_line_not_a_traceback(self) -> None:
        def broken(refresh: bool = False) -> dict:
            raise KeyError("paths")

        self.ns["cascade_document"] = broken
        code, out, err = self.call("--cascade", "--json")
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(err.strip(), "Карта каскада не собрана (KeyError). Сводный экран: kalimera-status.")

        def interrupted(refresh: bool = False) -> dict:
            raise KeyboardInterrupt

        self.ns["cascade_document"] = interrupted
        code, _out, err = self.call("--cascade", "--refresh")
        self.assertEqual((code, err.strip()), (130, "Проверка прервана."))


class ServerReportsTests(MapCase):
    """Отчёты серверов берутся из последней полной проверки и не выдаются за свежие."""

    def test_without_a_full_check_the_quick_part_still_works(self) -> None:
        document = self.document()
        self.assertEqual(document["full_check"]["time"], "")
        self.assertIs(document["full_check"]["stale"], True)
        self.assertEqual(self.node(document, "exit")["revision"]["applied"], "")
        # Своя ревизия ENTRY известна без проверки, связь и путь трафика - тоже.
        self.assertEqual(self.node(document, "entry")["revision"]["applied"], R2)
        self.assertEqual(self.node(document, "exit")["management"]["state"], "up")
        self.assertEqual(document["path"]["carrying"], True)
        text = self.screen(document)
        self.assertIn("полной проверки ещё не было", text)
        self.assertRegex(text, r"EXIT основной +порт отвечает · 43 мс +несёт трафик · задержка 168 мс +не сверена")
        # «Замечаний нет» без отчётов относится только к связи и путям: итог говорит об этом.
        self.assertEqual(document["verdict"], {
            "level": "OK", "text": "каскад: серверы отвечают · трафик через EXIT идёт · замечаний нет · отчётов серверов ещё нет"})

    def test_old_reports_are_marked_and_cannot_fail_the_cascade(self) -> None:
        rows = self.healthy_reports()
        rows.append(["FRONT", "FAIL", "nginx", "не запущен", "kalimera-on front self-heal run", ""])
        # Конфигурацию применили месяц назад, полную проверку делали три дня назад.
        self.applied(30 * 86400)
        self.cache(rows, age=3 * 86400)
        document = self.document()
        self.assertIs(document["full_check"]["stale"], True)
        problem = document["problems"][0]
        # Давнее замечание остаётся замечанием, но отказом каскада не считается.
        self.assertEqual((problem["server"], problem["level"], problem["stale"]), ("FRONT", "WARN", True))
        text = " ".join(self.screen(document).split())
        self.assertIn("давно: замечания серверов могли измениться", text)
        # Замечено не сегодня: стоит дата, а не одно время.
        self.assertRegex(text, r"\(замечено \d{4}-\d{2}-\d{2} \d\d:\d\d, с тех пор не проверялось\)")
        self.assertEqual(document["verdict"]["level"], "WARN")
        self.assertIn("замечаний: 1 · отчёты серверов: 3 дн назад", document["verdict"]["text"])
        # Та же строка из свежей проверки - отказ.
        self.cache(rows, age=60)
        fresh = self.document()
        self.assertEqual((fresh["problems"][0]["level"], fresh["verdict"]["level"]), ("FAIL", "FAIL"))

    def test_reports_older_than_the_last_apply_do_not_make_servers_look_behind(self) -> None:
        # Конфигурацию применили после полной проверки: в отчётах прежняя ревизия.
        # Без поправки все серверы казались бы отставшими до следующей проверки.
        self.cache(self.healthy_reports(EXIT=R1, EXIT2=R1, FRONT=R1), age=900)
        self.applied(60)
        document = self.document()
        self.assertIs(document["full_check"]["before_apply"], True)
        for identity in ("front", "exit", "exit2"):
            self.assertEqual(self.node(document, identity)["revision"], {"applied": "", "checked": "", "aligned": None})
        self.assertEqual(self.node(document, "entry")["revision"]["applied"], R2)
        self.assertEqual(document["problems"], [])
        text = " ".join(self.screen(document).split())
        self.assertIn("до последнего применения: ревизии серверов не сверены", text)
        self.assertNotIn("отстаёт", text)
        self.assertEqual(document["verdict"], {
            "level": "OK",
            "text": "каскад: серверы отвечают · трафик через EXIT идёт · замечаний нет · ревизии серверов после применения не сверены"})
        # Проверка после применения: отставший сервер назван.
        self.cache(self.healthy_reports(EXIT2=R1), age=30)
        after = self.document()
        self.assertEqual(self.problems(after), {("EXIT резервный", "revision", "WARN")})

    def test_reports_of_a_replaced_or_removed_server_are_not_shown_as_its_own(self) -> None:
        rows = self.healthy_reports(EXIT=R1)
        rows.append(["EXIT", "FAIL", "службы", "awg-quick не запущен", "", ""])
        # Основной EXIT заменён: в проверке записан прежний адрес.
        self.cache(rows, hosts={**HOSTS, "exit": "198.51.100.99"})
        document = self.document()
        self.assertEqual(self.node(document, "exit")["revision"]["applied"], "")
        self.assertEqual(document["problems"], [])
        self.assertEqual(self.node(document, "exit2")["revision"]["applied"], R2)
        # Резервного EXIT в каскаде больше нет: его строки никому не приписываются.
        single = status.Server("entry", entry_standby_exit_enabled=False)
        ns = single.namespace
        ns.update(CASCADE_CACHE=self.ns["CASCADE_CACHE"], REVISION_FILE=self.mark, CONTROLLER_STATE=self.state)
        ns["tcp_probe"] = self.ns["tcp_probe"]
        rows = self.healthy_reports()
        rows.append(["EXIT2", "FAIL", "службы", "awg-quick не запущен", "", ""])
        self.cache(rows)
        self.assertEqual(ns["cascade_document"]()["problems"], [])

    def test_ssh_rows_of_the_last_check_do_not_repeat_or_contradict_the_fresh_probe(self) -> None:
        rows = self.healthy_reports()
        rows.append(["LINK", "FAIL", "ENTRY → EXIT: SSH", "порт не отвечает за 5 с", "проверьте UFW", ""])
        rows.append(["LINK", "WARN", "ENTRY → FRONT: SSH", "TCP 420 мс: высокая задержка", "", ""])
        rows.append(["LINK", "WARN", "туннель ENTRY → EXIT", "потери 3%", "exit-path status", ""])
        self.cache(rows)
        document = self.document()
        self.assertEqual([(problem["server"], problem["what"]) for problem in document["problems"]],
                         [("связи", "туннель ENTRY → EXIT")])

    def test_report_that_failed_on_an_answering_server_stays_a_problem(self) -> None:
        # Сервер отвечает по SSH, но отчёт в прошлую проверку не отдал (например, не принял
        # ключ отчёта): это не «сервер молчит», и строка проверки остаётся.
        rows = [row for row in self.healthy_reports() if row[0] != "EXIT"]
        rows.append(["EXIT", "FAIL", "удалённый отчёт по SSH", "Permission denied (publickey)", "kalimera-deploy --resume", ""])
        self.cache(rows)
        document = self.document()
        self.assertEqual(self.node(document, "exit")["management"]["state"], "up")
        self.assertEqual([(problem["server"], problem["what"], problem["kind"]) for problem in document["problems"]],
                         [("EXIT основной", "удалённый отчёт по SSH", "report")])

    def test_exit_to_internet_state_comes_from_a_fresh_report_of_its_watchdog(self) -> None:
        rows = self.healthy_reports()
        rows.append(["EXIT", "OK", "выход в интернет: напрямую, WARP выключен командой exit-warp off", "с 12:00", "", ""])
        rows.append(["EXIT2", "OK", "выход в интернет: через WARP (MASQUE)", "без перерыва 3 ч", "", ""])
        self.cache(rows)
        document = self.document()
        # В настройке WARP включён, но сторож основного EXIT сообщил о выходе напрямую.
        self.assertEqual(document["path"]["foreign"], ["клиент AmneziaWG", "ENTRY", "EXIT основной", "напрямую", "интернет"])
        self.assertEqual(document["path"]["egress"]["source"], "отчёт сервера")
        links = {link["from"]: link for link in document["links"] if link["to"] == "internet"}
        self.assertEqual((links["exit"]["kind"], links["exit"]["note"]),
                         ("напрямую, WARP выключен командой exit-warp off", "по отчёту сервера"))
        self.assertEqual(links["exit2"]["kind"], "через WARP (MASQUE)")
        # Давний отчёт о нынешнем выходе не говорит: остаётся настройка.
        self.cache(rows, age=7200)
        old = self.document()
        self.assertEqual(old["path"]["foreign"][3], "WARP")
        self.assertEqual(old["path"]["egress"], {"text": "", "source": "настройка"})

    def test_damaged_cache_file_is_ignored(self) -> None:
        cache = self.ns["CASCADE_CACHE"]
        cache.parent.mkdir(parents=True)
        row = '["EXIT", "FAIL", "службы", "x", "", ""]'
        for broken in ("", "не JSON", "[]", '{"time": "x", "rows": []}', '{"time": true, "rows": []}',
                       '{"time": NaN, "rows": [' + row + "]}", '{"time": Infinity, "rows": [' + row + "]}",
                       '{"time": 1e999, "rows": [' + row + "]}", '{"time": -5, "rows": [' + row + "]}",
                       '{"time": %d, "rows": [%s]}' % (time.time() + 86400, row), '{"time": 5}'):
            cache.write_text(broken, encoding="utf-8")
            document = self.document()
            self.assertEqual((document["full_check"]["time"], document["problems"]), ("", []), broken)
        cache.write_bytes(b'{"time": 5, "rows": [["\xff"]]}')
        self.assertEqual(self.document()["full_check"]["time"], "")
        # Строки не того вида отбрасываются, остальные читаются.
        cache.write_text(json.dumps({"time": time.time() - 5, "rows": [
            [1, 2], ["EXIT", "FAIL"], ["EXIT", "БЕДА", "x", "", "", ""], ["EXIT", "FAIL", "службы", 7, "", ""],
            ["EXIT", "FAIL", "службы", "awg-quick не запущен", "", ""]], "hosts": "не словарь"}), encoding="utf-8")
        self.assertEqual([(problem["server"], problem["detail"]) for problem in self.document()["problems"]],
                         [("EXIT основной", "awg-quick не запущен")])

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
        # Адреса серверов запоминаются: по ним отчёт заменённого сервера не станет чужим.
        self.assertEqual(saved["hosts"], {key: HOSTS[key] for key in ("front", "entry", "exit", "exit2")})
        self.assertEqual(stat.S_IMODE(os.stat(self.ns["CASCADE_CACHE"]).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.ns["CASCADE_CACHE"].parent).st_mode), 0o700)
        # Следующий показ берёт те же отчёты без новой проверки.
        self.assertEqual(self.node(self.document(), "front")["revision"]["applied"], R1)
        self.assertEqual(len(calls), 1)

    def test_failed_full_check_leaves_the_quick_map_working(self) -> None:
        # cascade-check не отвечает (нет ключа отчёта, программа не установлена):
        # связь, путь трафика и своя ревизия видны, о причине сказано.
        document = self.document(refresh=True)
        self.assertIn("cascade-check не ответил", document["full_check"]["note"])
        self.assertEqual(self.node(document, "exit")["management"]["state"], "up")
        self.assertEqual(document["path"]["active_exit"], "exit")
        self.assertEqual(document["verdict"]["level"], "WARN")
        self.assertIn("Проверка сейчас", self.screen(document))

    def test_text_from_other_servers_is_cleaned_by_the_real_run(self) -> None:
        # Отчёты приходят с других серверов. Настоящий запуск программы: байты вне
        # UTF-8, управляющие символы, смена направления письма и чужие разделители
        # строк не роняют карту, не попадают на экран и не рвут строку отчёта.
        script = self.root / "cascade-check"
        hostile = (b"EXIT\tWARN\t\xd0\xbc\xd0\xb5\xd1\x82\xd0\xba\xd0\xb0 \xff\x1b[31m\xc2\x9b\xe2\x80\xa8\xe2\x80\xae"
                   b"\xd0\xba\xd0\xbe\xd0\xbd\xd0\xb5\xd1\x86\t" + b"z" * 900 + b"\t\t\n")
        payload = self.root / "payload.tsv"
        payload.write_bytes(hostile + b"".join(b"FRONT\tOK\trow %d\t\t\t\n" % index for index in range(700)))
        script.write_text(f"#!/bin/sh\ncat {payload}\nexit 3\n", encoding="utf-8")
        script.chmod(0o755)
        real = status.render_namespace("entry")["run"]
        fake = self.ns["run"]
        self.ns["run"] = lambda argv, timeout=5, env=None: (
            real(argv, timeout, env) if argv[0] == str(script) else fake(argv, timeout, env))
        self.ns["CASCADE_CHECK"] = str(script)
        document = self.document(refresh=True)
        self.assertEqual(document["full_check"]["note"], "")
        problem = next(item for item in document["problems"] if item["kind"] == "report")
        self.assertEqual(problem["what"], "метка \ufffd[31mконец")
        self.assertEqual(len(problem["detail"]), 400)
        saved = json.loads(self.ns["CASCADE_CACHE"].read_text(encoding="utf-8"))
        self.assertEqual(len(saved["rows"]), 500)
        text = self.screen(document)
        for unsafe in ("\x1b", "\x9b", "\u2028", "\u202e"):
            self.assertNotIn(unsafe, text)

    def test_ctrl_c_stops_the_program_that_run_started(self) -> None:
        # Программа запущена в своём сеансе, и Ctrl+C терминала до неё не доходит:
        # прерванная полная проверка не должна продолжаться за спиной.
        real = status.render_namespace("entry")
        killed = []

        class Process:
            pid = 4242

            def __init__(self, *args: object, **kwargs: object) -> None:
                self.options = kwargs

            def communicate(self, timeout: float | None = None) -> tuple:
                raise KeyboardInterrupt

        with mock.patch.object(real["subprocess"], "Popen", Process), \
                mock.patch.object(real["os"], "killpg", lambda pid, sig: killed.append((pid, sig))):
            with self.assertRaises(KeyboardInterrupt):
                real["run"](["cascade-check", "--tsv"], timeout=5)
        self.assertEqual(killed, [(4242, signal.SIGTERM)])


class OneServerDownTests(MapCase):
    """Случай 1: недоступен один сервер. Остальные сведения целы, проблема названа."""

    def test_silent_front_is_named_and_what_entry_knows_about_its_traffic_is_separate(self) -> None:
        rows = [row for row in self.healthy_reports() if row[0] != "FRONT"]
        rows.append(["FRONT", "FAIL", "удалённый отчёт по SSH", "Connection timed out", "на ENTRY: kalimera-deploy --resume", ""])
        rows.append(["LINK", "FAIL", "ENTRY → FRONT: SSH", "порт не отвечает за 5 с", "проверьте UFW", ""])
        self.cache(rows)
        self.down = {HOSTS["front"]}
        document = self.document()
        front = self.node(document, "front")
        self.assertEqual((front["management"]["state"], front["management"]["reason"]), ("down", "нет ответа за 2.5 с"))
        self.assertRegex(front["management"]["checked"], STAMP)
        # Управление и трафик - разные вещи. С ENTRY о трафике FRONT известно одно:
        # готов ли ENTRY принимать его соединения; сам FRONT отсюда не виден.
        self.assertEqual((front["traffic"]["level"], front["traffic"]["text"], front["traffic"]["active"]),
                         ("OK", "приём на ENTRY активен", None))
        self.assertEqual(front["revision"]["applied"], "")
        # Остальные серверы видны как прежде.
        for identity in ("exit", "exit2"):
            other = self.node(document, identity)
            self.assertEqual((other["management"]["state"], other["revision"]["applied"]), ("up", R2))
        self.assertEqual(document["path"]["foreign"][2], "EXIT основной")
        # Проблема одна, с названием сервера: строки прошлой проверки о том же не дублируются.
        self.assertEqual([(problem["server"], problem["what"], problem["level"], problem["kind"])
                          for problem in document["problems"]], [("FRONT", "не отвечает по SSH", "FAIL", "management")])
        self.assertEqual(document["problems"][0]["seen"], front["management"]["checked"])
        self.assertIn("Идёт ли VLESS через FRONT, с ENTRY не видно", document["problems"][0]["advice"])
        text = self.screen(document)
        self.assertRegex(text, r"FRONT +НЕ ОТВЕЧАЕТ +приём на ENTRY активен +не сверена")
        self.assertIn("✗ FRONT: не отвечает по SSH - нет ответа за 2.5 с", text)
        self.assertIn("FAIL  каскад: не отвечают по SSH: FRONT · трафик через EXIT идёт · замечаний: 1", text)

    def test_silent_standby_exit_does_not_change_the_active_path(self) -> None:
        self.cache(self.healthy_reports())
        self.down = {HOSTS["exit2"]}
        self.server.paths = paths(standby={"fail": 3, "cold": False})
        document = self.document()
        standby = self.node(document, "exit2")
        self.assertEqual(standby["management"]["state"], "down")
        self.assertEqual(standby["traffic"]["level"], "WARN")
        self.assertEqual((document["path"]["active_exit"], document["path"]["carrying"]), ("exit", True))
        self.assertEqual(self.problems(document), {("EXIT резервный", "management", "FAIL"),
                                                   ("EXIT резервный", "traffic", "WARN")})
        self.assertIn("трафик через EXIT идёт", document["verdict"]["text"])

    def test_switch_to_the_standby_exit_is_seen_in_the_path_and_the_links(self) -> None:
        self.cache(self.healthy_reports())
        self.server.paths = paths(active="standby", primary={"fail": 5}, standby={"cold": False})
        document = self.document()
        self.assertEqual(document["path"]["foreign"][2], "EXIT резервный")
        self.assertEqual((document["path"]["active_exit"], document["path"]["carrying"]), ("exit2", True))
        self.assertEqual({link["to"]: link["active"] for link in document["links"] if link["from"] == "entry"},
                         {"exit": False, "exit2": True})
        text = self.screen(document)
        self.assertRegex(text, r"ENTRY → EXIT резервный +\S.*\S +несёт трафик *\n")
        self.assertIn("трафик через EXIT идёт", text)
        self.assertIn(("EXIT основной", "traffic", "WARN"), self.problems(document))

    def test_report_channel_can_fail_while_the_server_carries_traffic(self) -> None:
        # Основной EXIT не отвечает по SSH, но туннель до него отвечает: это отказ
        # управления, а не трафика.
        self.cache(self.healthy_reports())
        self.down = {HOSTS["exit"]}
        document = self.document()
        primary = self.node(document, "exit")
        self.assertEqual(primary["management"]["state"], "down")
        self.assertEqual((primary["traffic"]["level"], primary["traffic"]["active"]), ("OK", True))
        self.assertEqual(document["verdict"], {
            "level": "FAIL", "text": "каскад: не отвечают по SSH: EXIT основной · трафик через EXIT идёт · замечаний: 1"})

    def test_dead_active_path_is_a_traffic_problem_even_when_ssh_answers(self) -> None:
        self.cache(self.healthy_reports())
        self.server.paths = paths(primary={"fail": 4})
        document = self.document()
        primary = self.node(document, "exit")
        self.assertEqual((primary["management"]["state"], primary["traffic"]["level"]), ("up", "FAIL"))
        problem = next(item for item in document["problems"] if item["kind"] == "traffic")
        self.assertEqual((problem["server"], problem["advice"]), ("EXIT основной", "exit-path status"))
        self.assertIs(document["path"]["carrying"], False)
        text = self.screen(document)
        self.assertIn("FAIL  каскад: серверы отвечают · ТРАФИК ЧЕРЕЗ EXIT НЕ ИДЁТ · замечаний: 1", text)
        self.assertRegex(text, r"EXIT основной +порт отвечает · 43 мс +НЕ ОТВЕЧАЕТ")

    def test_closed_front_intake_is_a_failure_of_the_vless_path(self) -> None:
        self.cache(self.healthy_reports())
        self.server.active_units.discard("kalimera-front-backend.service")
        document = self.document()
        self.assertEqual(self.node(document, "front")["traffic"], {"level": "FAIL", "text": "приём на ENTRY НЕ АКТИВЕН",
                                                                 "active": None})
        self.assertEqual(self.problems(document), {("FRONT", "traffic", "FAIL")})
        self.assertEqual(document["verdict"]["level"], "FAIL")

    def test_all_probes_run_at_once(self) -> None:
        started = time.monotonic()

        def slow(host: str, port: int, timeout: float = 2.5) -> dict:
            time.sleep(0.4)
            return {"state": "up", "ms": 400, "checked": self.ns["utc_clock"]()}

        self.ns["tcp_probe"] = slow
        self.document()
        self.assertLess(time.monotonic() - started, 1.0, "три проверки по 0,4 с идут одновременно")

    def test_stuck_probes_do_not_hold_the_map_longer_than_the_common_limit(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        def stuck(host: str, port: int, timeout: float = 2.5) -> dict:
            release.wait(30)
            return {"state": "up", "ms": 1, "checked": self.ns["utc_clock"]()}

        self.ns["tcp_probe"] = stuck
        self.ns["CASCADE_PROBE_SECONDS"] = 0.2
        started = time.monotonic()
        document = self.document()
        # Срок общий на все три проверки, а не на каждую.
        self.assertLess(time.monotonic() - started, 3.5)
        for identity in ("front", "exit", "exit2"):
            self.assertEqual((self.node(document, identity)["management"]["state"],
                              self.node(document, identity)["management"]["reason"]), ("down", "проверка не завершилась"))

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


class PathKnowledgeTests(MapCase):
    """Карта говорит «трафик идёт», только когда это известно."""

    def test_pinned_path_is_shown_because_automation_no_longer_switches(self) -> None:
        self.cache(self.healthy_reports())
        self.server.paths = paths(mode="standby", active="standby", standby={"cold": False})
        document = self.document()
        self.assertEqual(document["path"]["mode"], "standby")
        problem = next(item for item in document["problems"] if item["kind"] == "path")
        self.assertEqual((problem["server"], problem["node"], problem["level"], problem["what"]),
                         ("ENTRY", "entry", "WARN", "путь до EXIT закреплён вручную"))
        self.assertIn("«EXIT резервный», автопереключение выключено", problem["detail"])
        self.assertEqual(problem["advice"], "вернуть автоматический выбор: exit-path auto")
        text = self.screen(document)
        self.assertRegex(text, r"Путь до EXIT +! закреплён вручную, автопереключение выключено")
        self.assertEqual(document["verdict"]["level"], "WARN")
        # Третий путь закрепляется так же: раньше карта его не замечала и писала
        # «замечаний нет», хотя автоматика была выключена.
        self.server.paths = paths(mode="third", active="standby", standby={"cold": False})
        document = self.document()
        self.assertEqual(document["path"]["mode"], "third")
        self.assertTrue(any(item["kind"] == "path" and item["level"] == "WARN" for item in document["problems"]))
        self.assertEqual(document["verdict"]["level"], "WARN")
        # Без закрепления строки и замечания нет.
        self.server.paths = paths()
        calm = self.document()
        self.assertEqual((calm["path"]["mode"], calm["problems"]), ("auto", []))
        self.assertNotIn("Путь до EXIT", self.screen(calm))

    def test_unknown_path_state_is_called_unknown(self) -> None:
        self.cache(self.healthy_reports())
        # Переключатель путей не ответил: какой EXIT несёт трафик, неизвестно.
        self.server.paths = None
        document = self.document()
        for identity in ("exit", "exit2"):
            self.assertEqual(self.node(document, identity)["traffic"], {
                "level": "WARN", "text": "состояние путей неизвестно: exit-path status не ответил", "active": None})
        self.assertEqual((document["path"]["active_exit"], document["path"]["carrying"]), ("", None))
        self.assertEqual(document["path"]["foreign"][2], "EXIT (состояние путей неизвестно)")
        self.assertEqual({link["to"]: link["active"] for link in document["links"] if link["from"] == "entry"},
                         {"exit": None, "exit2": None})
        self.assertEqual(document["verdict"], {
            "level": "WARN", "text": "каскад: серверы отвечают · путь трафика неизвестен · замечаний: 2"})
        # Экран и документ говорят одно и то же.
        self.assertIn("WARN  каскад: серверы отвечают · путь трафика неизвестен · замечаний: 2", self.screen(document))

    def test_stopped_path_switcher_is_not_trusted(self) -> None:
        self.cache(self.healthy_reports())
        self.server.paths = paths(tick_at=int(time.time()) - 900)
        document = self.document()
        primary = self.node(document, "exit")
        self.assertEqual((primary["traffic"]["level"], primary["traffic"]["active"]), ("WARN", None))
        self.assertIn("сведения о путях устарели на 15 мин: переключатель путей не работает", primary["traffic"]["text"])
        self.assertIs(document["path"]["carrying"], None)
        # Свежая отметка проверки путей - обычное состояние.
        self.server.paths = paths(tick_at=int(time.time()) - 8)
        self.assertIs(self.document()["path"]["carrying"], True)

    def test_quarantined_exit_is_a_warning_with_its_reason(self) -> None:
        self.cache(self.healthy_reports())
        document = paths()
        document["quarantine"] = {"standby": {"address": HOSTS["exit2"], "since": 1, "due": 2}}
        document["state"]["paths"]["standby"].update(fail=3, cold=True)
        self.server.paths = document
        self.down = {HOSTS["exit2"]}
        document = self.document()
        self.assertEqual(self.node(document, "exit2")["traffic"]["text"], "адрес в карантине, ENTRY к нему не обращается")
        self.assertEqual({item for item in self.problems(document) if item[2] == "FAIL"}, set())
        self.assertIn("не отвечает по SSH (адрес в карантине)", [item["what"] for item in document["problems"]])

    def test_unexpected_path_state_does_not_break_the_map(self) -> None:
        self.cache(self.healthy_reports())
        for broken in ({"primary": "строка"}, {"primary": {"rtt_ms": "быстро", "reached": 3, "fail": 0}},
                       {"primary": {"fail": "много", "reached": 1}}):
            document = paths()
            document["state"]["paths"].update(broken)
            self.server.paths = document
            primary = self.node(self.document(), "exit")
            self.assertEqual((primary["traffic"]["level"], primary["traffic"]["active"]), ("WARN", None), broken)
        self.server.paths = {"mode": "auto", "state": {"paths": "не словарь"}}
        self.assertIs(self.document()["path"]["carrying"], None)

    def test_single_exit_is_judged_by_its_tunnel(self) -> None:
        single = status.Server("entry", entry_standby_exit_enabled=False, terminal_summary_front_present=False,
                               groups={"entry": ["entry-managed"], "exit": ["exit-managed"]})
        ns = single.namespace
        ns.update(CASCADE_CACHE=self.root / "none.json", REVISION_FILE=self.mark, CONTROLLER_STATE=self.state)
        ns["tcp_probe"] = self.ns["tcp_probe"]
        document = ns["cascade_document"]()
        self.assertEqual([(node["id"], node["title"]) for node in document["nodes"]], [("entry", "ENTRY"), ("exit", "EXIT")])
        self.assertNotIn("vless", document["path"])
        self.assertEqual([(link["from"], link["to"], link["active"]) for link in document["links"]],
                         [("clients", "entry", None), ("entry", "exit", None), ("exit", "internet", None)])
        self.assertEqual((document["path"]["active_exit"], document["path"]["carrying"]), ("exit", True))
        ns["transit_handshake_fresh"] = lambda interface: False
        dead = ns["cascade_document"]()
        self.assertEqual((dead["path"]["carrying"], dead["verdict"]["level"]), (False, "FAIL"))
        self.assertIn("ТРАФИК ЧЕРЕЗ EXIT НЕ ИДЁТ", dead["verdict"]["text"])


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
        # Итог не говорит «всё в порядке», когда управление недоступно, и не путает его с трафиком.
        self.assertEqual(document["verdict"], {
            "level": "WARN", "text": "каскад: серверы отвечают · трафик через EXIT идёт · замечаний нет · контроллер недоступен"})

    def test_controller_paths_come_from_what_the_installer_recorded(self) -> None:
        # Установщик записывает ENTRY пути своих файлов; карта проверяет их, а не догадку.
        recorded = status.Server(
            "entry", runtime_secrets_controller_vault_password_path="/home/ops/.config/awg-iac/production-vault.pass",
            runtime_secrets_controller_client_state_path="/home/ops/.local/share/awg-iac/production/clients").namespace
        self.assertIs(recorded["CONTROLLER_LOCAL"], True)
        self.assertEqual(str(recorded["CONTROLLER_VAULT_PASSWORD"]), "/home/ops/.config/awg-iac/production-vault.pass")
        self.assertEqual(str(recorded["CONTROLLER_STATE"]), "/home/ops/.local/share/awg-iac/production")
        for empty in ({}, {"runtime_secrets_controller_vault_password_path": ""},
                      {"runtime_secrets_controller_vault_password_path": None}):
            plain = status.Server("entry", **empty).namespace
            self.assertIs(plain["CONTROLLER_LOCAL"], False)
            self.assertEqual(str(plain["CONTROLLER_VAULT_PASSWORD"]), "/root/.config/awg-iac/production-vault.pass")
            self.assertEqual(str(plain["CONTROLLER_STATE"]), "/root/.local/share/awg-iac/production")

    def test_controller_kept_on_another_machine_is_not_a_failure(self) -> None:
        # Проект лежит не на ENTRY (установщик путей не записал, каталога нет): это
        # не отказ управления, и карта так и говорит.
        self.cache(self.healthy_reports())
        self.ns["CONTROLLER_LOCAL"] = False
        (self.project / "deploy").unlink()
        document = self.document()
        self.assertIsNone(document["controller"]["available"])
        self.assertEqual(document["controller"]["missing"], [])
        text = self.screen(document)
        self.assertRegex(text, r"Контроллер +· не на этом сервере: изменения применяются с машины, где лежит проект")
        self.assertNotIn("НЕДОСТУПЕН", text)
        self.assertEqual(document["verdict"]["level"], "OK")
        brief = "\n".join(menus.menu_module.cascade_brief(self.server.ui(100), document))
        self.assertNotIn("Управление", brief)
        # Каталог проекта на месте, хотя пути не записаны: контроллер проверяется как обычно.
        (self.project / "deploy").write_text("#!/bin/sh\n", encoding="utf-8")
        self.assertIs(self.document()["controller"]["available"], True)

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
        self.assertIn("идёт deploy", document["verdict"]["text"])

    def test_damaged_journal_does_not_break_the_map(self) -> None:
        journal = self.state / "journal.jsonl"
        for record in ({"arguments": None}, {"arguments": 7}, {"arguments": "--resume"}, {"arguments": [1, None, ["x"]]},
                       {"arguments": ["--resume\x1b[31m"], "time": ["не строка"]}, {"time": None}):
            journal.write_text(json.dumps({"run": "a", "event": "start", **record}) + "\n"
                               + json.dumps({"run": "a", "event": "finish", "outcome": 5}) + "\n", encoding="utf-8")
            last = self.document()["controller"]["last"]
            self.assertIsInstance(last["arguments"], list, record)
            self.assertTrue(all(isinstance(item, str) and "\x1b" not in item for item in last["arguments"]), record)
            self.assertEqual(last["outcome"], "")
            self.screen()
        journal.write_bytes(b"\xff\xfe\n[1, 2]\n" + '"строка"\n'.encode("utf-8"))
        self.assertIsNone(self.document()["controller"]["last"])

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
    """С EXIT и FRONT видна своя часть цепочки: ENTRY может быть недоступен.

    Эти серверы знают только о себе и о своей связи с ENTRY. О пути каскада, о
    других серверах и о ревизии каскада их карта ничего не утверждает.
    """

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

    def entry(self, document: dict) -> dict:
        return next(node for node in document["nodes"] if node["id"] == "entry")

    def test_exit_shows_itself_and_claims_nothing_about_the_rest(self) -> None:
        server, ns, probed = self.build("exit")
        document = json.loads(json.dumps(ns["cascade_document"]()))
        local = next(node for node in document["nodes"] if node["local"])
        self.assertEqual((local["id"], local["revision"]["applied"]), ("exit", R1))
        # С EXIT по SSH никого не опрашивают: лишние соединения считал бы Fail2Ban.
        self.assertEqual(probed, [])
        self.assertEqual({node["id"]: node["management"]["state"] for node in document["nodes"]},
                         {"front": "unknown", "entry": "unknown", "exit": "local", "exit2": "unknown"})
        # Какой EXIT несёт трафик, отсюда не видно: путь назван без выбора, связи - без отметок.
        self.assertEqual(document["path"]["foreign"], ["клиент AmneziaWG", "ENTRY", "EXIT", "WARP", "интернет"])
        self.assertEqual((document["path"]["active_exit"], document["path"]["carrying"]), ("", None))
        self.assertEqual({link["active"] for link in document["links"]}, {None})
        self.assertNotIn("ru", document["path"])
        self.assertEqual(document["revision"], {"id": "", "source": ""})
        self.assertIsNone(document["controller"]["available"])
        self.assertEqual(self.entry(document)["traffic"], {"level": "OK", "active": None, "link": "up",
                                                          "text": "туннель с ENTRY: активен; handshake подтверждён"})
        self.assertEqual(document["verdict"], {
            "level": "OK", "text": "этот сервер: связь с ENTRY есть · своих замечаний нет · полная карта и управление - на ENTRY"})
        text = "\n".join(ns["cascade_screen"](server.ui(100), document))
        self.assertIn("по настройке; что сейчас - на ENTRY", text)
        self.assertIn("связь по SSH проверяет ENTRY", text)
        self.assertRegex(text, r"FRONT +проверяет ENTRY +отсюда не видно: карта - на ENTRY +не сверена")
        self.assertRegex(text, r"Контроллер +· управление каскадом - на ENTRY")
        self.assertRegex(text, r"Ожидаемая ревизия +известна на ENTRY")
        self.assertNotIn("серверы отвечают", text)
        self.assertNotIn("связь проверена", text)
        self.assertNotIn("kalimera-deploy --resume", text)
        self.assertIn("полная карта и действия: kalimera на ENTRY", text)

    def test_silent_entry_is_seen_from_an_exit_with_cold_standby_through_the_reverse_probe(self) -> None:
        # Холодный резерв: без свежего рукопожатия туннель и отдыхает, и молчит
        # одинаково. Отличает обратная проверка EXIT.
        server, ns, _probed = self.build("exit")
        ns["transit_handshake_fresh"] = lambda interface: False
        heard = ns["cascade_document"]()
        self.assertEqual(self.entry(heard)["traffic"], {
            "level": "OK", "active": None, "link": "up",
            "text": "ENTRY слышен (обратная проверка); туннель отдыхает: холодный резерв"})
        self.assertEqual(heard["verdict"]["level"], "OK")
        server.entry_silent = True
        silent = ns["cascade_document"]()
        traffic = self.entry(silent)["traffic"]
        self.assertEqual((traffic["level"], traffic["link"]), ("WARN", "silent"))
        self.assertIn("ENTRY не слышен 25 мин", traffic["text"])
        self.assertEqual([(problem["server"], problem["kind"]) for problem in silent["problems"]], [("ENTRY", "traffic")])
        self.assertEqual(silent["verdict"], {
            "level": "WARN", "text": "этот сервер: ENTRY не слышен · замечаний: 1 · полная карта и управление - на ENTRY"})
        text = "\n".join(ns["cascade_screen"](server.ui(100), silent))
        self.assertIn("! ENTRY: трафик - ENTRY не слышен 25 мин", text)
        self.assertNotIn("OK  ", text)

    def test_without_the_reverse_probe_a_cold_exit_says_it_cannot_tell(self) -> None:
        server, ns, _probed = self.build("exit", exit_reverse_probe_enabled=False)
        ns["transit_handshake_fresh"] = lambda interface: False
        document = ns["cascade_document"]()
        traffic = self.entry(document)["traffic"]
        self.assertEqual((traffic["level"], traffic["link"]), ("INFO", "unknown"))
        self.assertIn("так выглядит и отдых пути, и молчащий ENTRY", traffic["text"])
        self.assertEqual(document["problems"], [])
        # Итог не «всё в порядке»: связь с ENTRY отсюда определить нельзя.
        self.assertEqual(document["verdict"], {
            "level": "INFO",
            "text": "этот сервер: связь с ENTRY отсюда не определить · своих замечаний нет · полная карта и управление - на ENTRY"})
        text = "\n".join(ns["cascade_screen"](server.ui(100), document))
        self.assertNotIn("OK  ", text)

    def test_exit_without_cold_standby_knows_that_the_tunnel_is_dead(self) -> None:
        _server, ns, _probed = self.build("exit", entry_exit_path_cold_standby=False)
        ns["transit_handshake_fresh"] = lambda interface: False
        document = ns["cascade_document"]()
        self.assertEqual((self.entry(document)["traffic"]["level"], self.entry(document)["traffic"]["link"]), ("FAIL", "down"))
        self.assertIs(document["path"]["carrying"], False)
        self.assertEqual(document["verdict"]["level"], "FAIL")
        self.assertIn("СВЯЗИ С ENTRY НЕТ", document["verdict"]["text"])

    def test_standby_exit_does_not_call_itself_the_carrying_one(self) -> None:
        _server, ns, _probed = self.build("exit", inventory_hostname="exit-standby-managed")
        document = ns["cascade_document"]()
        local = next(node for node in document["nodes"] if node["local"])
        self.assertEqual((local["id"], local["title"], local["traffic"]["active"]), ("exit2", "EXIT резервный", None))
        self.assertEqual(document["path"]["foreign"][2], "EXIT")
        self.assertEqual(document["path"]["active_exit"], "")

    def test_front_checks_the_port_it_sends_traffic_to(self) -> None:
        _server, ns, probed = self.build("front")
        document = ns["cascade_document"]()
        self.assertEqual(self.entry(document)["traffic"], {"level": "OK", "active": None, "link": "up",
                                                          "text": "ENTRY принимает от FRONT · 12 мс"})
        self.assertEqual(probed, [("192.0.2.10", 8444)])
        self.assertIn("связь с ENTRY есть", document["verdict"]["text"])
        ns["tcp_probe"] = lambda host, port, timeout=2.5: {"state": "down", "reason": "Connection refused",
                                                          "checked": ns["utc_clock"]()}
        refused = ns["cascade_document"]()
        self.assertEqual((self.entry(refused)["traffic"]["level"], self.entry(refused)["traffic"]["text"]),
                         ("FAIL", "ENTRY не принимает от FRONT: Connection refused"))
        self.assertEqual(refused["verdict"], {
            "level": "FAIL", "text": "этот сервер: СВЯЗИ С ENTRY НЕТ · замечаний: 1 · полная карта и управление - на ENTRY"})


class MenuTests(MapCase):
    """Меню: карта на первом экране, раздел серверов, действие с понятным итогом."""

    def menu(self, answers: list, document: object, role: str = "entry", **changes: object) -> menus.Screen:
        screen = menus.Screen(role, answers, **changes)
        screen.runner.cascade = document
        return screen

    def tree(self, document: dict, role: str = "entry", **changes: object) -> object:
        return self.menu([], document, role, **changes).menu.tree()

    def test_first_screen_shows_the_whole_chain(self) -> None:
        self.cache(self.healthy_reports(EXIT2=R1))
        self.down = {HOSTS["front"]}
        screen = self.menu([], self.document()).run()
        text = screen.text
        self.assertIn("▌ КАСКАД", text)
        self.assertRegex(text, r"Путь трафика +клиент AmneziaWG → ENTRY → EXIT основной → WARP → интернет")
        self.assertRegex(text, r"FRONT +✗ НЕ ОТВЕЧАЕТ по SSH · трафик: приём на ENTRY активен · ревизия ba9876543210 ·\s+"
                               r"замечаний: 1")
        self.assertRegex(text, r"ENTRY +✓ этот сервер · ревизия ba9876543210")
        self.assertRegex(text, r"EXIT основной +✓ SSH отвечает 43 мс · трафик: несёт трафик · задержка 168 мс · ревизия\s+"
                               r"ba9876543210")
        self.assertRegex(text, r"EXIT резервный +! SSH отвечает 43 мс .* ревизия\s+0123456789ab\s+\(отстаёт\) · замечаний: 1")
        # Итог - тот же, что на подробной карте: трафик идёт, хотя один сервер по SSH молчит.
        self.assertRegex(" ".join(text.split()), r"Итог ✗ каскад: не отвечают по SSH: FRONT · трафик через EXIT идёт · "
                                                 r"замечаний: 2")
        # Карта стоит перед пунктами меню, первый пункт ведёт к серверам.
        self.assertLess(text.index("▌ КАСКАД"), text.index("Серверы каскада ›"))
        self.assertRegex(text, r"\n +1\s+Серверы каскада ›")
        for line in text.splitlines():
            self.assertLessEqual(len(line), 99, line)

    def test_menu_and_detailed_map_give_the_same_verdict(self) -> None:
        self.cache(self.healthy_reports())
        calm = self.document()
        self.assertIn("Итог ✓ " + calm["verdict"]["text"], " ".join(self.menu([], calm).run().text.split()))
        self.server.paths = paths(primary={"fail": 4})
        dead = self.document()
        text = " ".join(self.menu([], dead).run().text.split())
        self.assertIn("Итог ✗ каскад: серверы отвечают · ТРАФИК ЧЕРЕЗ EXIT НЕ ИДЁТ · замечаний: 1", text)
        self.assertRegex(text, r"EXIT основной ✗ SSH отвечает 43 мс · трафик: НЕ ОТВЕЧАЕТ")
        self.server.paths = None
        unknown = self.document()
        self.assertIn("Итог ! каскад: серверы отвечают · путь трафика неизвестен",
                      " ".join(self.menu([], unknown).run().text.split()))

    def test_low_terminal_gets_the_verdict_alone(self) -> None:
        self.cache(self.healthy_reports())
        screen = self.menu([], self.document())
        screen.menu.height = 24
        text = screen.run().text
        brief = text[text.index("▌ КАСКАД"):text.index("Серверы каскада ›")]
        self.assertIn("каскад: серверы отвечают · трафик через EXIT идёт · замечаний нет. Подробно: «Серверы каскада»",
                      " ".join(brief.split()))
        self.assertNotIn("Путь трафика", brief)
        self.assertNotIn("EXIT основной", brief)

    def test_server_section_leads_to_each_server_and_its_actions(self) -> None:
        self.cache(self.healthy_reports())
        tree = self.tree(self.document())
        section = tree.children[0]
        self.assertEqual(section.title, "Серверы каскада")
        self.assertEqual(menus.titles(section), ["Карта каскада подробно", "Полная проверка каскада и обновление карты",
                                                 "FRONT", "ENTRY", "EXIT основной", "EXIT резервный",
                                                 "Плановые работы: состояние", "Настройки каскада по слоям",
                                                 "Одна настройка подробно"])
        places = {}
        for server in section.children[2:6]:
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
        self.assertEqual(primary["Закрепить трафик на другом EXIT без срока"].command, "exit-path use standby")
        self.assertIn("автопереключение выключается", primary["Закрепить трафик на другом EXIT без срока"].confirm)
        self.assertEqual(primary["Вернуть автоматический выбор пути"].note, "путь выбирает переключатель путей")
        standby = {child.title: child for child in section.children[5].children}
        self.assertEqual(standby["Закрепить трафик на другом EXIT без срока"].command, "exit-path use primary")
        # Действия раздела - те, что сервер принимает по каналу с ENTRY.
        for server in section.children[2:]:
            for child in server.children:
                if child.command and child.at not in ("", "local"):
                    self.assertNotEqual(menus.FakeRunner().classify(child.command.split()), "refused", child.command)

    def test_traffic_is_not_offered_to_a_path_that_does_not_answer(self) -> None:
        self.cache(self.healthy_reports())
        # Резервный EXIT на последней проверке не ответил: закрепление пути на нём
        # остановило бы зарубежный трафик, а автоматика его не вернула бы.
        self.server.paths = paths(standby={"fail": 2})
        section = self.tree(self.document()).children[0]
        primary = {child.title: child for child in section.children[4].children}
        self.assertNotIn("Закрепить трафик на другом EXIT без срока", primary)
        refusal = primary["Увести трафик с этого EXIT нельзя"]
        self.assertFalse(refusal.command)
        self.assertIn("холодный резерв, туннель закрыт · на последней проверке не отвечал", refusal.text)
        # С резервного на исправный основной трафик увести можно.
        standby = {child.title: child for child in section.children[5].children}
        self.assertIn("Закрепить трафик на другом EXIT без срока", standby)
        # Закреплённый путь назван там, где его снимают.
        self.server.paths = paths(mode="standby", active="standby", standby={"cold": False})
        pinned = self.tree(self.document()).children[0]
        back = {child.title: child for child in pinned.children[5].children}["Вернуть автоматический выбор пути"]
        self.assertEqual((back.command, back.note), ("exit-path auto", "сейчас путь закреплён вручную"))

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
        # Отказ канала - слова настоящей программы канала на отказ ssh. В меню
        # команда пишет их в терминал сама; здесь их возвращает двойник запуска.
        # Настоящий путь (меню, шлюз, терминал) проверяет стенд с псевдотерминалом.
        refusal = screen.runner.remote["explain_ssh_failure"](
            "front", "ssh: connect to host 203.0.113.30 port 56777: Connection timed out\n")
        self.assertEqual(refusal, "FRONT не отвечает по SSH: сервер недоступен или закрыт для ENTRY. Проверка: cascade-check.")
        screen.runner.outputs[("kalimera-on", "front", "kalimera-status")] = (1, "", refusal)
        screen.run()
        self.assertEqual(screen.commands, [["kalimera-on", "front", "kalimera-status"]])
        self.assertIn("✗ команда завершилась с кодом 1", screen.text)
        # Замечания сервера читаются без обращения к нему.
        told = self.menu(["1", "3", "1", "", "", "", ""], self.document()).run()
        self.assertEqual(told.commands, [])
        self.assertIn("FAIL: не отвечает по SSH - нет ответа за 2.5 с", told.text)

    def test_unavailable_controller_is_shown_and_the_rest_of_the_menu_works(self) -> None:
        self.cache(self.healthy_reports())
        (self.project / "deploy").unlink()
        screen = self.menu(["1", "5", "2", "", "", "", ""], self.document()).run()
        flat = " ".join(screen.text.split())
        self.assertIn("Управление ✗ контроллер НЕДОСТУПЕН: нет программы установщика", flat)
        self.assertIn("Трафик от него не зависит", flat)
        self.assertIn("Итог ! каскад: серверы отвечают · трафик через EXIT идёт · замечаний нет · контроллер недоступен", flat)
        self.assertEqual(screen.commands, [["kalimera-on", "exit", "kalimera-status"]])
        self.assertIn("✓ готово", screen.text)

    def test_other_servers_show_their_own_part_and_point_to_entry(self) -> None:
        server = status.Server("exit")
        ns = server.namespace
        ns["tcp_probe"] = lambda host, port, timeout=2.5: {"state": "up", "ms": 1, "checked": ns["utc_clock"]()}
        document = json.loads(json.dumps(ns["cascade_document"]()))
        screen = self.menu([], document, role="exit").run()
        flat = " ".join(screen.text.split())
        self.assertIn("Итог ✓ этот сервер: связь с ENTRY есть · своих замечаний нет · полная карта и управление - на ENTRY", flat)
        # О серверах, которые отсюда не видны, нет ни отметки «в порядке», ни ревизии.
        self.assertRegex(screen.text, r"\n  FRONT +отсюда не видно: карта - на ENTRY\n")
        self.assertRegex(screen.text, r"\n  ENTRY +✓ туннель с ENTRY: активен; handshake подтверждён\n")
        self.assertNotIn("связь проверена", screen.text)
        self.assertNotIn("не сверена", screen.text)
        section = self.tree(document, role="exit").children[0]
        self.assertEqual(menus.titles(section), ["Карта каскада подробно", "EXIT основной",
                                                 "Плановые работы: состояние"])
        self.assertEqual({child.at for child in section.children[1].children if child.command}, {"local"})

    def test_map_is_requested_only_where_it_is_shown(self) -> None:
        self.cache(self.healthy_reports())
        screen = self.menu([], self.document())
        menu = screen.menu
        tree = menu.tree()
        self.assertEqual(screen.runner.cascade_requests, 1)
        menu.execute(["kalimera-status"], pause=False)
        # В другом разделе карта не нужна: её запрос проверяет связь с серверами
        # и при молчащем сервере занимает секунды.
        other = tree.children[1].title
        self.assertIsNotNone(menu.find((other,)))
        menu.search("подписка")
        self.assertEqual(screen.runner.cascade_requests, 1)
        # На первом экране и в разделе серверов после действия она запрашивается заново.
        self.assertIsNotNone(menu.find(("Серверы каскада",)))
        self.assertEqual(screen.runner.cascade_requests, 2)
        menu.find(())
        self.assertEqual(screen.runner.cascade_requests, 2, "свежая карта не запрашивается повторно")

    def test_request_that_takes_too_long_is_cut_by_the_real_runner(self) -> None:
        runner = menus.menu_module.Runner()
        started = time.monotonic()
        code, out, error = runner.run(["sleep", "5"], capture=True, timeout=0.3)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual((code, out, error), (124, "", "нет ответа за 0.3 с"))
        self.assertEqual(runner.run(["sh", "-c", "printf ok; exit 3"], capture=True, timeout=5), (3, "ok", ""))

    def test_search_lists_the_usual_actions_before_their_per_server_copies(self) -> None:
        self.cache(self.healthy_reports())
        screen = self.menu(["/server-audit"], self.document()).run()
        found = screen.text[screen.text.index("НАЙДЕНО"):screen.text.index("В СПРАВОЧНИКЕ КОМАНД")]
        # Под каждым найденным действием - его раздел и команда.
        places = [line for line in found.splitlines() if "  ·  server-audit" in line]
        self.assertEqual(len(places), 5, found)
        own = [index for index, line in enumerate(places) if "Серверы каскада" in line]
        usual = [index for index, line in enumerate(places) if "Серверы каскада" not in line]
        self.assertTrue(own and usual, found)
        self.assertLess(max(usual), min(own), found)

    def test_server_without_the_map_keeps_the_old_menu(self) -> None:
        screen = self.menu([], None).run()
        self.assertNotIn("▌ КАСКАД", screen.text)
        self.assertNotIn("Серверы каскада", screen.text)
        self.assertNotIn("Карта каскада не получена", screen.text)
        self.assertEqual(screen.runner.cascade_requests, 1, "неудачный запрос не повторяется при перерисовке")

    def test_failed_map_request_is_named_and_the_menu_stays(self) -> None:
        failed = self.menu([], (1, "", "Карта каскада не собрана (KeyError). Сводный экран: kalimera-status.\n")).run()
        self.assertIn("Карта каскада не получена: Карта каскада не собрана (KeyError)", " ".join(failed.text.split()))
        self.assertNotIn("Серверы каскада", failed.text)
        self.assertIn("Состояние и проверка", failed.text)
        self.assertIn("нет ответа за 30 с", " ".join(self.menu([], (124, "", "нет ответа за 30 с")).run().text.split()))
        self.cache(self.healthy_reports())
        good = self.document()
        for broken in ({**good, "schema": 2}, {"schema": 1}, ["не документ"], {**good, "nodes": []},
                       {**good, "nodes": ["сервер"]}, {**good, "nodes": [{"id": "exit", "title": "EXIT"}]},
                       {**good, "problems": "нет"}, {**good, "problems": ["строка"]}, {**good, "verdict": "OK"},
                       {**good, "path": None}, {key: value for key, value in good.items() if key != "verdict"}):
            other = self.menu([], broken).run()
            self.assertNotIn("Серверы каскада", other.text)
            self.assertIn("Карта каскада не получена: ответ не того вида", " ".join(other.text.split()))
        self.assertIn("Серверы каскада", self.menu([], good).run().text)


if __name__ == "__main__":
    unittest.main()
