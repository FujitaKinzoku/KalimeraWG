"""Аудит 2026-12-22, второй проход: сценарии и роли интерфейсов AmneziaWG.

Каждый класс - одно замечание аудита (номер в имени). Задачи и обработчики
берутся из ролей и сценариев как есть и выполняются настоящим Ansible на этом
компьютере. Подставное только то, чему нужен root или сервер: владелец файлов,
шаблон конфигурации (содержимое задаёт тест), awg-quick, перезапуск службы
(вместо systemd - строка в журнале теста), awg-health и kalimera-secretctl.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

import test_install_reliability as reliability_base
import test_restart_scope as restart_base

ROOT = Path(__file__).parents[1]
PLAYBOOK = restart_base.ANSIBLE_PLAYBOOK
FILE_MODULES = ("ansible.builtin.file", "ansible.builtin.copy", "ansible.builtin.template")
INVENTORY = {"all": {
    "vars": {"ansible_connection": "local", "ansible_python_interpreter": sys.executable},
    "children": {"entry": {"hosts": {"entry-main": None}},
                 "exit": {"hosts": {"exit-main": None, "exit-standby": None}}},
}}
STOP = {"name": "Ошибка следующей роли (подставная)", "ansible.builtin.fail": {"msg": "стенд: запуск остановлен"},
        "when": "stand_fail | default(false) | bool"}


def document(relative: str) -> list:
    return yaml.safe_load((ROOT / relative).read_text(encoding="utf-8"))


def top_tasks(relative: str, *names: str) -> list[dict]:
    """Задачи верхнего уровня файла роли по именам, в порядке файла."""
    found = [item for item in document(relative) if item.get("name") in names]
    if [item["name"] for item in found] != list(names):
        raise AssertionError(f"{relative}: найдены не все задачи: {[item['name'] for item in found]}")
    return found


def stand(tasks: list, content: str = "") -> list:
    """Задачи для стенда без root: владелец не задаётся, шаблон и awg-quick подставные."""
    result = copy.deepcopy(tasks)
    for item in reliability_base.tasks_of(result):
        item.pop("no_log", None)
        for module in FILE_MODULES:
            if isinstance(item.get(module), dict):
                item[module].pop("owner", None)
                item[module].pop("group", None)
        if "ansible.builtin.template" in item:
            body = item.pop("ansible.builtin.template")
            item["ansible.builtin.copy"] = {"dest": body["dest"], "content": content, "mode": body["mode"]}
        command = item.get("ansible.builtin.command")
        if isinstance(command, dict) and command.get("argv", [""])[0] == "/usr/bin/awg-quick":
            command["argv"] = ["true"]
    return result


def stand_handlers(relative: str) -> list:
    """Обработчики роли: вместо перезапуска службы - строка в журнале, остальное настоящее."""
    handlers = document(relative)
    for item in handlers:
        service = item.get("ansible.builtin.systemd_service")
        if isinstance(service, dict) and service.get("state") == "restarted":
            del item["ansible.builtin.systemd_service"]
            item["ansible.builtin.shell"] = "echo restart " + service["name"] + " >> {{ stand_log }}"
        command = item.get("ansible.builtin.command")
        if isinstance(command, dict) and "try-restart" in command.get("argv", []):
            del item["ansible.builtin.command"]
            item["ansible.builtin.shell"] = "echo try-restart " + command["argv"][-1] + " >> {{ stand_log }}"
    return handlers


class StandCase(unittest.TestCase):
    """Настоящий ansible-playbook с задачами ролей на этом компьютере."""

    def setUp(self) -> None:
        if not PLAYBOOK or os.name == "nt":
            self.skipTest("нужен ansible-playbook на Linux")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.log = self.work / "journal.log"
        self.marker = self.work / "restart-pending"
        self.output = ""
        (self.work / "inventory.yml").write_text(yaml.safe_dump(INVENTORY), encoding="utf-8")

    def write_yaml(self, name: str, content: object) -> Path:
        path = self.work / name
        path.write_text(yaml.safe_dump(content, allow_unicode=True, sort_keys=False), encoding="utf-8")
        return path

    def play(self, hosts: str, tasks: list, handlers: list | None = None, **values: object) -> int:
        book = self.write_yaml("play.yml", [{"name": "Стенд", "hosts": hosts, "gather_facts": False,
                                             "tasks": tasks, "handlers": handlers or []}])
        return self.run_book(book, ansible_facts={"date_time": {"iso8601_basic_short": "20261222T120000"}}, **values)

    def run_book(self, book: Path, *arguments: str, **values: object) -> int:
        variables = {"stand_log": str(self.log), "awg_restart_pending_marker": str(self.marker), **values}
        # Как в ansible.cfg проекта: сценарии отката проверяют это первым делом.
        environment = dict(os.environ, ANSIBLE_INJECT_FACT_VARS="False",
                           ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False",
                           ANSIBLE_RETRY_FILES_ENABLED="False", ANSIBLE_HOME=str(self.work / "home"),
                           ANSIBLE_LOCAL_TEMP=str(self.work / "tmp"), ANSIBLE_REMOTE_TEMP=str(self.work / "tmp"))
        environment.pop("ANSIBLE_CONFIG", None)
        result = subprocess.run(
            [PLAYBOOK, "-i", str(self.work / "inventory.yml"), str(book), "-e", json.dumps(variables), *arguments],
            capture_output=True, text=True, cwd=self.work, env=environment, timeout=600, check=False)
        self.output = (result.stdout + result.stderr)[-6000:]
        return result.returncode

    def tool(self, name: str, body: str) -> str:
        """Подставная программа сервера; $STAND - каталог стенда."""
        path = self.work / name
        path.write_text(f"#!/bin/sh\nSTAND={self.work}\n{body}", encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    def journal(self) -> list[str]:
        lines = self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []
        self.log.unlink(missing_ok=True)
        return lines

    def marks(self) -> list[str]:
        prefix = self.marker.name + "."
        return sorted(path.name.removeprefix(prefix) for path in self.work.glob(prefix + "*"))


class Net04RestartMissedByAStoppedRunIsDoneByTheNextOne(StandCase):
    """NET-04: запуск остановился между установкой файла интерфейса и обработчиком.

    Перезапуск был отложен до обработчика, а признак «нужен перезапуск» жил только
    в памяти запуска. Ошибка следующей роли (или обрыв SSH) завершала play без
    обработчиков, следующий запуск находил файлы одинаковыми, и интерфейс работал
    на прежних параметрах до перезагрузки сервера: туннель до EXIT не поднимался,
    клиенты с новыми профилями не подключались.
    """

    def entry_play(self, configs: dict, fail: bool = False, **values: object) -> int:
        live = self.work / "live"
        (self.work / "candidate").mkdir(exist_ok=True)
        include = copy.deepcopy(next(item for item in document("roles/entry/tasks/main.yml")
                                     if item.get("ansible.builtin.include_tasks") == "manage_config.yml"))
        include["ansible.builtin.include_tasks"] = str(self.write_yaml("manage_config.yml", stand(
            document("roles/entry/tasks/manage_config.yml"), "{{ stand_configs[entry_awg_config_item.interface] }}")))
        result = {"name": "Итог", "ansible.builtin.copy": {
            "dest": str(self.work / "deferred.json"),
            "content": "{{ entry_awg_deferred_interfaces | default([]) | to_json }}"}}
        return self.play(
            "entry-main", [include, result, STOP], stand_handlers("roles/entry/handlers/main.yml"),
            stand_configs=configs, stand_fail=fail, entry_manage_awg_configs=True,
            entry_client_interface="awg0", entry_legacy_client_interface="awg-old", entry_exit_interface="awg1",
            entry_standby_exit_interface="awg4", entry_third_exit_interface="awg5",
            entry_legacy_client_available=False, entry_legacy_client_enabled=False,
            entry_standby_exit_enabled=True, entry_third_exit_enabled=False, awg3_transit_enabled=False,
            entry_awg_config_dir=str(live), entry_awg_candidate_root=str(self.work / "candidate"),
            entry_awg_backup_root=str(self.work / "backup"), **values)

    def entry_stand(self) -> dict:
        live = self.work / "live"
        live.mkdir()
        configs = {name: f"# {name}: прежние параметры\n" for name in ("awg0", "awg1", "awg4")}
        for name, text in configs.items():
            (live / f"{name}.conf").write_text(text, encoding="utf-8")
        return configs

    def test_entry_interface_is_restarted_by_the_run_after_the_stopped_one(self) -> None:
        configs = self.entry_stand()
        configs["awg0"] = "# awg0: новые параметры\n"
        # Первый запуск: файл установлен, следующая роль упала, обработчики не выполнялись.
        self.assertNotEqual(self.entry_play(configs, fail=True), 0)
        self.assertEqual((self.work / "live" / "awg0.conf").read_text(encoding="utf-8"), configs["awg0"])
        self.assertEqual(self.journal(), [], self.output)
        # Второй запуск: файлы уже одинаковы, но интерфейс всё ещё на прежних параметрах.
        self.assertEqual(self.entry_play(configs), 0, self.output)
        self.assertEqual(self.journal(), ["restart awg-quick@awg0.service"], self.output)
        self.assertEqual(self.marks(), [])
        # Перезапуск выполнен один раз: резервная копия не повторяется, третий запуск ничего не трогает.
        self.assertEqual(len(list((self.work / "backup" / "awg0").iterdir())), 1)
        self.assertEqual(self.entry_play(configs), 0, self.output)
        self.assertEqual(self.journal(), [])

    def test_usual_run_restarts_once_and_leaves_no_mark(self) -> None:
        configs = self.entry_stand()
        configs["awg4"] = "# awg4: новые параметры\n"
        self.assertEqual(self.entry_play(configs), 0, self.output)
        self.assertEqual(self.journal(), ["restart awg-quick@awg4.service"])
        self.assertEqual(self.marks(), [])
        self.assertEqual(self.entry_play(configs), 0, self.output)
        self.assertEqual(self.journal(), [])

    def test_tunnel_of_an_exit_managed_through_it_waits_for_a_usual_run(self) -> None:
        # Запуск через туннель (--via-tunnel) конфигурацию этого туннеля не трогает:
        # перезапуск одной стороны оборвал бы единственный путь к EXIT. Невыполненный
        # перезапуск ждёт так же, как изменённая конфигурация, и о нём так же сообщается.
        configs = self.entry_stand()
        configs["awg1"] = "# awg1: новые параметры\n"
        self.assertNotEqual(self.entry_play(configs, fail=True), 0)
        self.assertEqual(self.journal(), [])
        self.assertEqual(self.entry_play(configs, kalimera_tunnel_managed_hosts=["exit-main"]), 0, self.output)
        self.assertEqual(self.journal(), [], self.output)
        self.assertEqual(json.loads((self.work / "deferred.json").read_text(encoding="utf-8")), ["awg1"])
        self.assertEqual(self.marks(), ["awg1"])
        self.assertEqual(len(list((self.work / "backup" / "awg1").iterdir())), 1, "файл повторно не устанавливался")
        # Обычный запуск по публичному адресу перезапуск выполняет.
        self.assertEqual(self.entry_play(configs), 0, self.output)
        self.assertEqual(self.journal(), ["restart awg-quick@awg1.service"], self.output)
        self.assertEqual(self.marks(), [])
        self.assertEqual(json.loads((self.work / "deferred.json").read_text(encoding="utf-8")), [])

    def role_play(self, case: dict, content: str, fail: bool = False, **values: object) -> int:
        tasks = stand(top_tasks(case["tasks"], *case["names"]), "{{ stand_config }}")
        return self.play("exit-main", [*tasks, STOP], stand_handlers(case["handlers"]),
                         stand_config=content, stand_fail=fail, **case["values"], **values)

    def role_cases(self) -> dict:
        live = self.work / "role-live.conf"
        candidate = str(self.work / "role-candidate.conf")
        backup = str(self.work / "role-backup")
        restart = self.work / "awg3-transit-restart"
        restart.write_text(f"#!/bin/sh\necho restart awg3-transit >> {self.log}\n", encoding="utf-8")
        restart.chmod(0o755)
        return {
            "exit": {
                "tasks": "roles/exit/tasks/main.yml", "handlers": "roles/exit/handlers/main.yml",
                "names": ("Проверка: EXIT сервер - этап 6", "Безопасное применение: EXIT сервер - этап 7"),
                "values": {"exit_manage_awg_config": True, "exit_awg_interface": "awg0",
                           "exit_awg_config_path": str(live), "exit_awg_candidate_path": candidate,
                           "exit_awg_backup_dir": backup,
                           "exit_awg_deferred_marker": str(self.work / "tunnel-config-deferred")},
                "restart": "restart awg-quick@awg0.service", "mark": "awg0"},
            "transit": {
                "tasks": "roles/awg3_transit/tasks/main.yml", "handlers": "roles/awg3_transit/handlers/main.yml",
                "names": ("Проверка действующей конфигурации межсерверного AWG 3+",
                          "Безопасное применение конфигурации межсерверного AWG 3+"),
                "values": {"awg3_transit_enabled": True, "awg3_transit_interface": "awg3",
                           "awg3_transit_config_path": str(live), "awg3_transit_candidate_path": candidate,
                           "awg3_transit_backup_dir": backup, "awg3_transit_validate_path": "/usr/bin/true",
                           "awg3_transit_restart_path": str(restart)},
                "restart": "restart awg3-transit", "mark": "awg3"},
            "mobile": {
                "tasks": "roles/awg3_mobile/tasks/main.yml", "handlers": "roles/awg3_mobile/handlers/main.yml",
                "names": ("Проверка действующей конфигурации mobile AWG 3.1",
                          "Безопасное применение конфигурации mobile AWG 3.1"),
                "values": {"awg3_mobile_enabled": True, "entry_mobile_client_interface": "awg-mobile",
                           "awg3_mobile_service_name": "awg-quick@awg-mobile.service",
                           "awg3_mobile_config_path": str(live), "awg3_mobile_candidate_path": candidate,
                           "awg3_mobile_backup_dir": backup},
                "restart": "try-restart awg-quick@awg-mobile.service", "mark": "awg-mobile"},
        }

    def test_exit_transit_and_mobile_are_restarted_by_the_next_run_too(self) -> None:
        for name, case in self.role_cases().items():
            with self.subTest(role=name):
                live = self.work / "role-live.conf"
                live.write_text("# прежние параметры\n", encoding="utf-8")
                new = f"# {name}: новые параметры\n"
                self.assertNotEqual(self.role_play(case, new, fail=True), 0)
                self.assertEqual(live.read_text(encoding="utf-8"), new, self.output)
                self.assertEqual(self.journal(), [], self.output)
                self.assertEqual(self.role_play(case, new), 0, self.output)
                self.assertEqual(self.journal(), [case["restart"]], self.output)
                self.assertEqual(self.marks(), [])

    def test_exit_managed_through_its_own_tunnel_waits_for_a_usual_run(self) -> None:
        case = self.role_cases()["exit"]
        live = self.work / "role-live.conf"
        live.write_text("# прежние параметры\n", encoding="utf-8")
        new = "# exit: новые параметры\n"
        self.assertNotEqual(self.role_play(case, new, fail=True), 0)
        self.assertEqual(self.role_play(case, new, kalimera_tunnel_managed_hosts=["exit-main"]), 0, self.output)
        self.assertEqual(self.journal(), [], self.output)
        self.assertEqual(self.marks(), ["awg0"])
        # Отметка для установщика на ENTRY: он скажет, что туннель ждёт обычного запуска.
        self.assertEqual((self.work / "tunnel-config-deferred").read_text(encoding="utf-8"), "exit:exit-main\n")
        self.assertEqual(self.role_play(case, new), 0, self.output)
        self.assertEqual(self.journal(), ["restart awg-quick@awg0.service"], self.output)
        self.assertEqual(self.marks(), [])

    def test_mark_is_written_before_the_file_and_cleared_only_by_the_handler(self) -> None:
        # Запуск может оборваться и между установкой файла и следующей задачей: отметка
        # ставится раньше установки. Снимает её только обработчик, стоящий после перезапуска.
        cases = (
            ("roles/entry/tasks/manage_config.yml", "roles/entry/handlers/main.yml",
             "Перезапустить интерфейсы AWG ENTRY сервера"),
            ("roles/exit/tasks/main.yml", "roles/exit/handlers/main.yml", "Перезапустить AWG EXIT сервера"),
            ("roles/awg3_transit/tasks/main.yml", "roles/awg3_transit/handlers/main.yml",
             "Перезапуск межсерверного AWG 3+"),
            ("roles/awg3_mobile/tasks/main.yml", "roles/awg3_mobile/handlers/main.yml",
             "Перезапустить мобильный AWG 3.1"),
        )
        for tasks_path, handlers_path, topic in cases:
            with self.subTest(role=tasks_path):
                tasks = list(reliability_base.tasks_of(document(tasks_path)))
                install = next(index for index, item in enumerate(tasks)
                               if item.get("notify") == topic and "requires_install" in str(item.get("when")))
                touch = tasks[install - 1]
                self.assertIn("ansible.builtin.file", touch, "перед установкой файла ставится отметка")
                self.assertEqual(touch["ansible.builtin.file"]["state"], "touch")
                self.assertIn("awg_restart_pending_marker", touch["ansible.builtin.file"]["path"])
                self.assertEqual(touch["when"], tasks[install]["when"])
                handlers = document(handlers_path)
                clear = next(index for index, item in enumerate(handlers)
                             if "awg_restart_pending_marker" in str(item.get("ansible.builtin.file", {}).get("path")))
                self.assertEqual(handlers[clear]["ansible.builtin.file"]["state"], "absent")
                self.assertEqual(handlers[clear]["listen"], topic)
                restarts = [index for index, item in enumerate(handlers)
                            if topic in (item.get("listen"), item.get("name"))
                            and "awg_restart_pending_marker" not in str(item)]
                self.assertTrue(restarts)
                self.assertGreater(clear, max(restarts))


class DeploySupport04FailedRollbackReturnsThePreviousConfig(StandCase):
    """DEPLOY-SUPPORT-04: rollback-entry.yml и rollback-exit.yml оставляли откат наполовину.

    Файл заменён, служба перезапущена, затем строгая проверка. При её критичной
    ошибке сценарий падал: откатанная конфигурация действовала до перезагрузки, в
    зашифрованном пакете оставалась прежняя, копия pre-rollback не возвращалась, а
    любой чужой seal молча закреплял откат, названный неуспешным. После удачного
    отката не обновлялся манифест управляемых файлов. rollback-exit.yml шёл по всей
    группе exit.
    """

    CURRENT = "config=current\n"
    BACKUP = "config=backup\n"
    PREFIXES = {("entry", "awg0"): "awg/awg0", ("entry", "awg1"): "awg/awg1", ("exit", "awg0"): "awg0",
                ("entry", "dnsmasq"): "dns/dnsmasq"}

    def attempts(self, name: str) -> int:
        """Сколько раз сценарий выполняет строгую проверку, прежде чем решить судьбу отката."""
        check = next(item for item in reliability_base.tasks_of(document(f"playbooks/{name}"))
                     if "--strict" in str(item.get("ansible.builtin.command")))
        return int(check.get("retries", 0)) + 1

    def book(self, name: str, role: str, component: str = "awg0", target: str = "awg0.conf") -> tuple[Path, dict]:
        """Сценарий отката как есть; пути сервера ведут в каталог стенда, программы подставные."""
        live = self.work / "etc" / target
        prefix = self.work / "backups" / role / self.PREFIXES[role, component]
        live.parent.mkdir(exist_ok=True)
        prefix.mkdir(parents=True, exist_ok=True)
        live.write_text(self.CURRENT, encoding="utf-8")
        (prefix / f"{target}.20261201T000000").write_text(self.BACKUP, encoding="utf-8")
        for leftover in ("health.rc", "health.count", "seal.rc", "restart.fail", "sealed.conf"):
            (self.work / leftover).unlink(missing_ok=True)
        for saved in prefix.glob("pre-rollback-*"):
            saved.unlink()
        self.journal()
        restart = self.tool("restart", (
            f'content="$(cat {live} 2>/dev/null || echo absent)"\n'
            f'echo "restart $1: $content" >> {self.log}\n'
            '[ ! -f "$STAND/restart.fail" ] || [ "$content" != "$(cat "$STAND/restart.fail")" ]\n'))
        # health.rc - коды по порядку вызовов через пробел, последний повторяется.
        health = self.tool("awg-health", (
            f"echo health >> {self.log}\necho 'FAIL подставная проверка'\n"
            'count=$(( $(cat "$STAND/health.count" 2>/dev/null || echo 0) + 1 ))\n'
            'echo "$count" > "$STAND/health.count"\n'
            'set -- $(cat "$STAND/health.rc" 2>/dev/null || echo 0)\n'
            '[ "$count" -le "$#" ] || count=$#\n'
            'shift $((count - 1))\nexit "$1"\n'))
        integrity = self.tool("awg-managed-integrity", f'echo "integrity $1" >> {self.log}\n')
        secretctl = self.tool("kalimera-secretctl", (
            f'echo "$1: $(cat {live})" >> {self.log}\n'
            'code="$(cat "$STAND/seal.rc" 2>/dev/null || echo 0)"\n'
            f'[ "$code" != 0 ] || cp {live} "$STAND/sealed.conf"\n'
            'exit "$code"\n'))
        text = (ROOT / "playbooks" / name).read_text(encoding="utf-8")
        owner = Path(self.work).owner()
        for source, replacement in (
            ("/root/config-backups/", f"{self.work}/backups/"),
            ("/etc/amnezia/amneziawg/", f"{self.work}/etc/"),
            ("/etc/dnsmasq.d/", f"{self.work}/etc/"),
            ("/usr/local/sbin/awg-health", health),
            ("/usr/local/sbin/awg-managed-integrity", integrity),
            ("/usr/bin/awg-quick", "/usr/bin/true"),
            ("/usr/sbin/dnsmasq", "/usr/bin/true"),
            ("pw_name == 'root'", f"pw_name == '{owner}'"),
        ):
            text = text.replace(source, replacement)
        plays = stand(yaml.safe_load(text))
        for item in reliability_base.tasks_of(plays):
            service = item.get("ansible.builtin.systemd_service")
            if isinstance(service, dict) and service.get("state") == "restarted":
                del item["ansible.builtin.systemd_service"]
                item["ansible.builtin.command"] = {"argv": [restart, service["name"]]}
            if "retries" in item:
                item["delay"] = 0
        values = {"rollback_component": component, "rollback_file": str(prefix / f"{target}.20261201T000000"),
                  "runtime_secrets_enabled": True, "runtime_secrets_ctl_path": secretctl}
        if component == "dnsmasq":
            values["rollback_dnsmasq_target"] = target
        (self.work / "tasks").mkdir(exist_ok=True)
        shutil.copy(ROOT / "playbooks/tasks/fact-boundary.yml", self.work / "tasks")
        return self.write_yaml(name, plays), values

    def state(self, role: str, component: str = "awg0", target: str = "awg0.conf") -> dict:
        prefix = self.work / "backups" / role / self.PREFIXES[role, component]
        sealed = self.work / "sealed.conf"
        return {"live": (self.work / "etc" / target).read_text(encoding="utf-8"),
                "sealed": sealed.read_text(encoding="utf-8") if sealed.exists() else None,
                "saved": [path.read_text(encoding="utf-8") for path in prefix.glob("pre-rollback-*")],
                "journal": self.journal()}

    def test_failed_check_returns_the_previous_config_and_seals_nothing(self) -> None:
        book, values = self.book("rollback-entry.yml", "entry")
        (self.work / "health.rc").write_text("1", encoding="utf-8")
        self.assertNotEqual(self.run_book(book, **values), 0)
        self.assertIn("Rollback компонента awg0 не выполнен", self.output)
        self.assertIn("строгая проверка awg-health нашла критичную ошибку", self.output)
        self.assertEqual(self.state("entry"), {
            "live": self.CURRENT, "sealed": None, "saved": [self.CURRENT],
            "journal": ["restart awg-quick@awg0.service: config=backup",
                        "restart awg-entry-routing.service: config=backup",
                        *["health"] * self.attempts("rollback-entry.yml"),
                        "restart awg-quick@awg0.service: config=current",
                        "restart awg-entry-routing.service: config=current"]}, self.output)

    def test_file_that_was_not_there_before_is_removed_again(self) -> None:
        book, values = self.book("rollback-entry.yml", "entry")
        (self.work / "etc" / "awg0.conf").unlink()
        (self.work / "health.rc").write_text("1", encoding="utf-8")
        self.assertNotEqual(self.run_book(book, **values), 0)
        self.assertIn("Файл, которого до rollback не было, удалён", self.output)
        self.assertFalse((self.work / "etc" / "awg0.conf").exists(), self.output)
        self.assertEqual(self.journal(), [
            "restart awg-quick@awg0.service: config=backup", "restart awg-entry-routing.service: config=backup",
            *["health"] * self.attempts("rollback-entry.yml"),
            "restart awg-quick@awg0.service: absent", "restart awg-entry-routing.service: absent"])
        self.assertFalse((self.work / "sealed.conf").exists())

    def test_passed_check_and_remarks_keep_the_rollback_and_seal_it(self) -> None:
        # Код 3 - только замечания: откат остаётся и сохраняется, как и при коде 0, но
        # замечание ждёт все попытки. Файл awg0.conf в манифест управляемых файлов не
        # входит: после его отката манифест не пересчитывается.
        for code, checks in (("0", 1), ("3", self.attempts("rollback-entry.yml"))):
            with self.subTest(health=code):
                book, values = self.book("rollback-entry.yml", "entry")
                (self.work / "health.rc").write_text(code, encoding="utf-8")
                self.assertEqual(self.run_book(book, **values), 0, self.output)
                self.assertEqual(self.state("entry"), {
                    "live": self.BACKUP, "sealed": self.BACKUP, "saved": [self.CURRENT],
                    "journal": ["restart awg-quick@awg0.service: config=backup",
                                "restart awg-entry-routing.service: config=backup", *["health"] * checks,
                                "seal: config=backup"]}, self.output)

    def test_check_is_repeated_until_the_tunnel_is_up_again(self) -> None:
        # После перезапуска туннеля рукопожатия ещё нет: EXIT его не начинает, а ENTRY
        # шлёт keepalive раз в 25 секунд и начинает новое рукопожатие через 15-23 секунды
        # без ответа. Одна проверка сразу после перезапуска находила критичную ошибку
        # «нет свежего handshake», и исправный откат возвращался назад.
        for name, role in (("rollback-exit.yml", "exit"), ("rollback-entry.yml", "entry")):
            with self.subTest(playbook=name):
                book, values = self.book(name, role)
                (self.work / "health.rc").write_text("1 1 1 0", encoding="utf-8")
                self.assertEqual(self.run_book(book, "--limit", f"{role}-main", **values), 0, self.output)
                state = self.state(role)
                self.assertEqual(state["journal"].count("health"), 4, self.output)
                self.assertEqual((state["live"], state["sealed"]), (self.BACKUP, self.BACKUP), self.output)
                self.assertEqual(state["journal"][-1], "seal: config=backup", self.output)
                check = next(item for item in reliability_base.tasks_of(document(f"playbooks/{name}"))
                             if "--strict" in str(item.get("ansible.builtin.command")))
                self.assertGreaterEqual(int(check["retries"]) * int(check["delay"]), 50, "ожидание не короче 25 + 23 с")

    def test_one_side_of_a_paired_tunnel_is_kept_on_request(self) -> None:
        # Ключи, порт и обфускация туннеля парные с другим сервером: после отката одной
        # стороны рукопожатия нет, пока не откатана вторая. Возврат без выбора делал такой
        # откат невозможным: EXIT возвращался, затем по той же причине возвращался ENTRY.
        for name, role, component in (("rollback-exit.yml", "exit", "awg0"), ("rollback-entry.yml", "entry", "awg1")):
            with self.subTest(playbook=name):
                target, limit = f"{component}.conf", ("--limit", f"{role}-main")
                restart = f"restart awg-quick@{component}.service: "
                # Без ключа прежняя конфигурация возвращается, а сообщение называет ключ.
                book, values = self.book(name, role, component, target)
                (self.work / "health.rc").write_text("1", encoding="utf-8")
                self.assertNotEqual(self.run_book(book, *limit, **values), 0)
                self.assertIn("-e rollback_keep_on_failed_check=true", self.output)
                self.assertEqual(self.state(role, component, target)["live"], self.CURRENT, self.output)
                # С ключом откат остаётся, но проверенным не считается: ошибка, seal не было.
                book, values = self.book(name, role, component, target)
                (self.work / "health.rc").write_text("1", encoding="utf-8")
                self.assertNotEqual(self.run_book(book, *limit, rollback_keep_on_failed_check=True, **values), 0)
                self.assertIn(f"Rollback компонента {component} применён, но не проверен", self.output)
                state = self.state(role, component, target)
                self.assertEqual((state["live"], state["sealed"], state["saved"]),
                                 (self.BACKUP, None, [self.CURRENT]), self.output)
                self.assertEqual([line for line in state["journal"] if line.startswith(restart)],
                                 [restart + "config=backup"], self.output)
                self.assertEqual(state["journal"].count("health"), self.attempts(name), self.output)
                # Вторая сторона откатана: повтор без ключа проходит проверку и сохраняет откат.
                book, values = self.book(name, role, component, target)
                (self.work / "etc" / target).write_text(self.BACKUP, encoding="utf-8")
                self.assertEqual(self.run_book(book, *limit, **values), 0, self.output)
                state = self.state(role, component, target)
                self.assertEqual((state["live"], state["sealed"]), (self.BACKUP, self.BACKUP), self.output)
        # Службу, которая с копией не запустилась, ключ не оставляет.
        book, values = self.book("rollback-exit.yml", "exit")
        (self.work / "restart.fail").write_text("config=backup", encoding="utf-8")
        values["rollback_keep_on_failed_check"] = True
        self.assertNotEqual(self.run_book(book, "--limit", "exit-main", **values), 0)
        self.assertIn("Rollback компонента awg0 не выполнен", self.output)
        self.assertEqual(self.state("exit")["live"], self.CURRENT, self.output)

    def test_manifest_is_sealed_again_only_after_a_file_it_lists(self) -> None:
        # Seal манифеста заново считает все управляемые файлы. После отката файла, которого
        # в манифесте нет, он молча принял бы чужие изменения sshd, Fail2Ban или awg-health,
        # о которых server-audit должен сообщить.
        for target, sealed in (("50-awg-base.conf", ["integrity seal"]), ("60-domain-policy.conf", [])):
            with self.subTest(dnsmasq=target):
                book, values = self.book("rollback-entry.yml", "entry", "dnsmasq", target)
                self.assertEqual(self.run_book(book, **values), 0, self.output)
                self.assertEqual(self.state("entry", "dnsmasq", target), {
                    "live": self.BACKUP, "sealed": self.BACKUP, "saved": [self.CURRENT],
                    "journal": ["restart dnsmasq.service: config=backup", "health", "seal: config=backup", *sealed]},
                    self.output)

    def test_files_sealed_after_rollback_are_the_ones_in_the_manifest(self) -> None:
        # Список в сценарии повторяет манифест: файл, добавленный в манифест, но не сюда,
        # после отката снова давал бы ошибку целостности в server-audit.
        play = document("playbooks/rollback-entry.yml")[0]
        names = next(item["vars"]["entry_dnsmasq_managed_names"] for item in play["pre_tasks"]
                     if "entry_dnsmasq_managed_names" in item.get("vars", {}))
        destinations = {body["destination"] for body in play["vars"]["entry_rollback_components"].values()
                        if "{{" not in body["destination"]} | {f"/etc/dnsmasq.d/{name}" for name in names}
        manifest = (ROOT / "roles/operations/templates/awg-managed-integrity.sh.j2").read_text(encoding="utf-8")
        listed = destinations & set(manifest.splitlines())
        self.assertIn("/etc/unbound/unbound.conf.d/90-awg-dot.conf", listed)
        seal = play["post_tasks"][0]
        self.assertEqual(seal["ansible.builtin.command"]["argv"][-1], "seal")
        self.assertEqual(seal["when"], "entry_rollback.destination in entry_rollback_files_in_manifest")
        self.assertEqual(set(seal["vars"]["entry_rollback_files_in_manifest"]), listed)

    def test_service_that_does_not_start_returns_the_previous_config_too(self) -> None:
        book, values = self.book("rollback-entry.yml", "entry")
        (self.work / "restart.fail").write_text("config=backup", encoding="utf-8")
        self.assertNotEqual(self.run_book(book, **values), 0)
        self.assertIn("не прошла задача «Перезапуск восстановленного компонента ENTRY»", self.output)
        self.assertIn("Прежняя конфигурация возвращена, служба awg-quick@awg0.service после этого перезапущена",
                      self.output)
        self.assertEqual(self.state("entry"), {
            "live": self.CURRENT, "sealed": None, "saved": [self.CURRENT],
            "journal": ["restart awg-quick@awg0.service: config=backup",
                        "restart awg-quick@awg0.service: config=current",
                        "restart awg-entry-routing.service: config=current"]}, self.output)

    def test_exit_rollback_takes_one_server_and_returns_the_previous_config(self) -> None:
        book, values = self.book("rollback-exit.yml", "exit")
        # Группа exit целиком: у второго сервера такой копии нет, а одинаковые имена
        # перезапустили бы туннели на всех серверах сразу.
        self.assertNotEqual(self.run_book(book, **values), 0)
        self.assertIn("--limit ИМЯ_СЕРВЕРА", self.output)
        self.assertEqual(self.state("exit"), {"live": self.CURRENT, "sealed": None, "saved": [], "journal": []},
                         self.output)
        (self.work / "health.rc").write_text("1", encoding="utf-8")
        self.assertNotEqual(self.run_book(book, "--limit", "exit-main", **values), 0)
        self.assertIn("Rollback компонента awg0 не выполнен", self.output)
        self.assertEqual(self.state("exit"), {
            "live": self.CURRENT, "sealed": None, "saved": [self.CURRENT],
            "journal": ["restart awg-quick@awg0.service: config=backup",
                        *["health"] * self.attempts("rollback-exit.yml"),
                        "restart awg-quick@awg0.service: config=current"]}, self.output)
        book, values = self.book("rollback-exit.yml", "exit")
        self.assertEqual(self.run_book(book, "--limit", "exit-main", **values), 0, self.output)
        self.assertEqual(self.state("exit"), {
            "live": self.BACKUP, "sealed": self.BACKUP, "saved": [self.CURRENT],
            "journal": ["restart awg-quick@awg0.service: config=backup", "health", "seal: config=backup"]},
            self.output)


def play_roles(play: dict) -> list[str]:
    return [item if isinstance(item, str) else item["role"] for item in play.get("roles") or []]


class DeploySupport05StandaloneRolesAreTheSameAsInSiteYml(unittest.TestCase):
    """DEPLOY-SUPPORT-05: списки ролей entry.yml, exit.yml и front.yml ведутся отдельно от site.yml.

    В exit.yml не было роли exit_dns: отдельный запуск сценария резолвер EXIT не
    обновлял, хотя полный deploy его обновляет.
    """

    def test_roles_are_the_same_and_in_the_same_order(self) -> None:
        site = document("playbooks/site.yml")
        # preflight - проверка перед отдельным запуском.
        own = {"preflight"}
        for name, group in (("entry.yml", "entry"), ("exit.yml", "exit"), ("front.yml", "front")):
            with self.subTest(playbook=name):
                expected = play_roles(next(play for play in site[1:]
                                           if play.get("hosts") == group and play.get("roles")))
                standalone = play_roles(next(play for play in document(f"playbooks/{name}")
                                             if play.get("hosts") == group))
                self.assertEqual([role for role in standalone if role not in own], expected)
                self.assertGreater(len(expected), 5)


class DeploySupport05StandalonePlaybooksSealUnderTheDeployMark(StandCase):
    """DEPLOY-SUPPORT-05: entry.yml и exit.yml заканчивались только манифестом целостности.

    Изменения ролей в зашифрованный пакет не сохранялись: всё, что роли записали в
    tmpfs, пропадало при перезагрузке. Отметку идущего deploy ставил только
    site.yml: во время entry.yml (его запускает подтверждение замены FRONT)
    самовосстановление и переключатель путей работали и принимали перезапуски
    служб ролями за отказ.
    """

    def standalone(self, name: str, **values: object) -> int:
        play = document(f"playbooks/{name}")[0]
        # До отметки - только проверка границы сведений: сервера она не касается, и
        # запуск, который она остановила, отметки за собой не оставляет.
        self.assertEqual(play["pre_tasks"][0].get("ansible.builtin.include_tasks"), "tasks/fact-boundary.yml")
        mark = play["pre_tasks"][1]
        self.assertIn("kalimera_deploy_marker_path", str(mark), "отметка deploy - первая задача на сервере")
        self.assertEqual(mark["ansible.builtin.file"]["state"], "touch")
        integrity = self.tool("awg-managed-integrity", f'echo "integrity $1" >> {self.log}\n')
        secretctl = self.tool("kalimera-secretctl", f'echo "$1" >> {self.log}\necho changed\n')
        post = json.loads(json.dumps(play["post_tasks"]).replace("/usr/local/sbin/awg-managed-integrity", integrity))
        roles = {"name": "Роли (подставные)", "ansible.builtin.shell":
                 "test -e {{ kalimera_deploy_marker_path }} && echo roles-under-the-mark >> {{ stand_log }}"}
        book = self.write_yaml(name, [{"name": play["name"], "hosts": play["hosts"], "gather_facts": False,
                                       "any_errors_fatal": play["any_errors_fatal"],
                                       "pre_tasks": stand([mark]), "tasks": [roles, STOP],
                                       "post_tasks": stand(post)}])
        variables = {"awg_adoption_mode": "apply", "runtime_secrets_enabled": True,
                     "runtime_secrets_ctl_path": secretctl,
                     "kalimera_deploy_marker_path": str(self.work / "deploy.active"), **values}
        return self.run_book(book, "--limit", "entry-main:exit-main", **variables)

    def test_entry_and_exit_seal_the_store_under_the_deploy_mark(self) -> None:
        for name in ("entry.yml", "exit.yml"):
            with self.subTest(playbook=name):
                self.assertEqual(self.standalone(name), 0, self.output)
                self.assertEqual(self.journal(), ["roles-under-the-mark", "seal", "integrity seal"], self.output)
                self.assertFalse((self.work / "deploy.active").exists(), "отметка снята последней задачей")

    def test_server_without_the_store_is_not_an_error(self) -> None:
        # Отдельный запуск exit.yml на чистом сервере (docs/exit-deployment.md): хранилище
        # включено в inventory, но программу ещё не ставил ни один полный deploy.
        absent = str(self.work / "not-installed")
        self.assertEqual(self.standalone("exit.yml", runtime_secrets_ctl_path=absent), 0, self.output)
        self.assertEqual(self.journal(), ["roles-under-the-mark", "integrity seal"], self.output)
        self.assertEqual(self.standalone("exit.yml", runtime_secrets_enabled=False), 0, self.output)
        self.assertEqual(self.journal(), ["roles-under-the-mark", "integrity seal"], self.output)

    def test_mark_left_by_a_stopped_run_is_cleared_by_cleanup(self) -> None:
        # Ошибка роли останавливает сценарий до последней задачи, и отметка остаётся:
        # до трёх часов переключатель путей не уходит с отказавшего EXIT, а
        # самовосстановление ничего не меняет. Установщик после любого исхода выполняет
        # cleanup.yml; после запуска вручную его выполняет оператор, и сценарий это называет.
        mark = self.work / "deploy.active"
        clear = stand([item for item in document("playbooks/cleanup.yml")[0]["tasks"]
                       if item["name"] == "Снятие отметки идущего deploy"])
        self.assertEqual(len(clear), 1)
        for name in ("entry.yml", "exit.yml"):
            with self.subTest(playbook=name):
                self.assertNotEqual(self.standalone(name, stand_fail=True), 0)
                self.assertEqual(self.journal(), ["roles-under-the-mark"], self.output)
                self.assertTrue(mark.exists(), "отметка осталась после остановленного запуска")
                self.assertEqual(self.play("entry-main", clear, kalimera_deploy_marker_path=str(mark)), 0, self.output)
                self.assertFalse(mark.exists(), self.output)
                self.assertIn("playbooks/cleanup.yml", (ROOT / "playbooks" / name).read_text(encoding="utf-8"),
                              "сценарий называет, чем снять отметку после ошибки")


class DeploySupport03StoppedDeploySealsTheOpenStore(StandCase):
    """DEPLOY-SUPPORT-03: сбой deploy до play шифрования оставлял изменения ролей только в tmpfs.

    Пакет runtime-секретов обновляется одним play после всех серверов. Запуск,
    остановленный раньше, уже записал новые программы и юниты на диск, а новые
    конфигурации AWG и sing-box - в tmpfs. После перезагрузки сервер собирал их из
    прежнего пакета. cleanup.yml, который установщик выполняет после любого
    исхода, пакет не обновлял.
    """

    ATTEMPT = "/etc/kalimera/revision-attempt.json"
    SEAL = "Сохранение runtime-секретов после незавершённого deploy"

    def cleanup(self, attempt: bool = True, unlocked: bool = True, **values: object) -> list[str]:
        """Задачи cleanup.yml от проверки отметки ревизии до конца; дальше - подставная задача."""
        text = (ROOT / "playbooks" / "cleanup.yml").read_text(encoding="utf-8")
        tasks = yaml.safe_load(text.replace(self.ATTEMPT, str(self.work / "revision-attempt.json")))[0]["tasks"]
        first = next((index for index, item in enumerate(tasks) if "revision-attempt.json" in str(item)), None)
        self.assertIsNotNone(first, "cleanup.yml смотрит на отметку незавершённого применения")
        last = next(index for index, item in enumerate(tasks) if item.get("name") == self.SEAL)
        after = {"name": "Очистка идёт дальше (подставная)",
                 "ansible.builtin.shell": "echo cleanup-goes-on >> {{ stand_log }}"}
        runtime = self.work / "kalimera-secrets"
        runtime.mkdir(exist_ok=True)
        for path, wanted in ((self.work / "revision-attempt.json", attempt), (runtime / ".unlocked", unlocked)):
            path.unlink(missing_ok=True)
            if wanted:
                path.write_text("{}\n", encoding="utf-8")
        secretctl = self.tool("kalimera-secretctl", (
            f'echo "$1" >> {self.log}\nexit "$(cat "$STAND/seal.rc" 2>/dev/null || echo 0)"\n'))
        variables = {"runtime_secrets_enabled": True, "runtime_secrets_ctl_path": secretctl,
                     "runtime_secrets_runtime_root": str(runtime), **values}
        self.assertEqual(self.play("entry-main", [*stand(tasks[first:last + 1]), after], **variables), 0, self.output)
        return self.journal()

    def test_stopped_deploy_seals_the_open_store(self) -> None:
        # Отметка «начато» осталась: site.yml до последнего play не дошёл.
        self.assertEqual(self.cleanup(), ["seal", "cleanup-goes-on"], self.output)

    def test_finished_deploy_and_closed_store_are_left_alone(self) -> None:
        # После успешного deploy отметки нет: пакет уже обновил сам site.yml.
        self.assertEqual(self.cleanup(attempt=False), ["cleanup-goes-on"], self.output)
        # Закрытое хранилище (после перезагрузки без кворума) пусто: его сохранение
        # заменило бы пакет пустым.
        self.assertEqual(self.cleanup(unlocked=False), ["cleanup-goes-on"], self.output)
        self.assertEqual(self.cleanup(runtime_secrets_enabled=False), ["cleanup-goes-on"], self.output)

    def test_failed_seal_and_missing_tool_do_not_stop_the_cleanup(self) -> None:
        (self.work / "seal.rc").write_text("1", encoding="utf-8")
        self.assertEqual(self.cleanup(), ["seal", "cleanup-goes-on"], self.output)
        # Первая установка упала до роли хранилища: программы ещё нет.
        self.assertEqual(self.cleanup(runtime_secrets_ctl_path=str(self.work / "not-installed")),
                         ["cleanup-goes-on"], self.output)

    def test_interface_config_that_never_ran_is_not_sealed(self) -> None:
        # Отметка NET-04: файл интерфейса установлен, а интерфейс с ним не запускался.
        # Seal закреплял и его: после перезагрузки ENTRY поднимал туннель на параметрах,
        # которых EXIT ещё не получил, и связи не было до следующего успешного deploy.
        mark = self.work / (self.marker.name + ".awg1")
        mark.write_text("", encoding="utf-8")
        self.assertEqual(self.cleanup(), ["cleanup-goes-on"], self.output)
        mark.unlink()
        self.assertEqual(self.cleanup(), ["seal", "cleanup-goes-on"], self.output)
        # Отметку ищут там же, где её ставят роли.
        default = "awg_restart_pending_marker | default('/run/awg-restart-pending')"
        for relative in ("playbooks/cleanup.yml", "roles/entry/tasks/manage_config.yml", "roles/exit/tasks/main.yml",
                         "roles/awg3_transit/tasks/main.yml", "roles/awg3_mobile/tasks/main.yml"):
            self.assertIn(default, (ROOT / relative).read_text(encoding="utf-8"), relative)

    def test_seal_goes_after_the_firewall_is_back(self) -> None:
        # Доли ключа серверы получают друг у друга по SSH: сначала возвращается UFW.
        tasks = document("playbooks/cleanup.yml")[0]["tasks"]
        names = [item.get("name") for item in tasks]
        self.assertIn(self.SEAL, names)
        self.assertGreater(names.index(self.SEAL), names.index("Возврат UFW после прерванной пересборки"))
        seal = tasks[names.index(self.SEAL)]
        self.assertIs(seal["failed_when"], False)
        self.assertEqual(seal["ansible.builtin.command"]["argv"][1:], ["seal"])


if __name__ == "__main__":
    unittest.main()
