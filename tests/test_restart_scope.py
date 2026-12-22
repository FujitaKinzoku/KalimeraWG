"""Применение перезапускает только то, что изменилось.

Раньше изменение конфигурации одного интерфейса AmneziaWG на ENTRY перезапускало
все его интерфейсы: клиентский, old, туннель до EXIT и туннель до резервного
EXIT. Теперь перезапускается только интерфейс с изменённой конфигурацией.

Здесь настоящий Ansible выполняет настоящие обработчик и задачу роли entry:
подменён только сам перезапуск (вместо systemd - запись в журнал теста) и
сравнение файлов (какие интерфейсы «изменились», задаёт тест).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]
HANDLERS = ROOT / "roles" / "entry" / "handlers" / "main.yml"
MANAGE = ROOT / "roles" / "entry" / "tasks" / "manage_config.yml"
TOPIC = "Перезапустить интерфейсы AWG ENTRY сервера"
MARK_TASK = "Определение: ENTRY сервер - интерфейс с изменённой конфигурацией"
ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(candidate) for candidate in [Path(sys.executable).with_name("ansible-playbook")] if candidate.is_file()), "")
INTERFACES = {"entry_client_interface": "awg0", "entry_legacy_client_interface": "awg-old",
              "entry_exit_interface": "awg1", "entry_standby_exit_interface": "awg4"}


def manage_tasks() -> list[dict]:
    block = next(task for task in yaml.safe_load(MANAGE.read_text(encoding="utf-8")) if "block" in task)
    return block["block"]


class WiringTests(unittest.TestCase):
    def test_changed_interface_is_recorded_right_after_its_config_is_installed(self) -> None:
        tasks = manage_tasks()
        names = [task["name"] for task in tasks]
        install = next(index for index, task in enumerate(tasks) if task.get("notify") == TOPIC)
        self.assertEqual(names[install + 1], MARK_TASK)
        # Условие то же, что у установки файла: список не расходится с тем, что изменено.
        self.assertEqual(tasks[install + 1]["when"], tasks[install]["when"])

    def test_both_handlers_listen_to_the_same_topic(self) -> None:
        handlers = yaml.safe_load(HANDLERS.read_text(encoding="utf-8"))
        # Третий обработчик снимает отметки перезапущенных интерфейсов (test_audit_medium_plays).
        self.assertEqual([handler["listen"] for handler in handlers], [TOPIC, TOPIC, TOPIC])
        self.assertIn("entry_awg_changed_interfaces", handlers[0]["loop"])
        self.assertIn("entry_awg_restart_changed_only | default(true)", handlers[0]["loop"])


@unittest.skipUnless(ANSIBLE_PLAYBOOK and os.name != "nt", "нужен ansible-playbook")
class RealAnsibleTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.log = self.work / "restarts.log"
        handlers = yaml.safe_load(HANDLERS.read_text(encoding="utf-8"))
        # Вместо перезапуска службы - строка в журнале; цикл, условия и тема остаются настоящими.
        restart, legacy, _marks = handlers
        self.assertIn("ansible.builtin.systemd_service", restart)
        del restart["ansible.builtin.systemd_service"]
        restart["ansible.builtin.shell"] = "echo restart {{ item }} >> {{ stand_log }}"
        self.assertIn("try-restart", legacy["ansible.builtin.command"]["argv"])
        del legacy["ansible.builtin.command"]
        legacy["ansible.builtin.shell"] = "echo try-restart {{ entry_legacy_client_interface }} >> {{ stand_log }}"
        mark = next(task for task in manage_tasks() if task["name"] == MARK_TASK)
        # Файл задач одного интерфейса: «конфигурация изменилась» задаёт тест, отметка - настоящая.
        (self.work / "one.yml").write_text(yaml.safe_dump([
            {"name": "Сравнение (подставное)", "ansible.builtin.set_fact": {
                "entry_awg_requires_install": "{{ entry_awg_config_item.interface in stand_changed }}"}},
            {"name": "Установка (подставная)", "ansible.builtin.command": "true", "changed_when": True,
             "when": "entry_awg_requires_install | bool", "notify": TOPIC},
            mark,
        ], allow_unicode=True, sort_keys=False), encoding="utf-8")
        entry_tasks = yaml.safe_load((ROOT / "roles/entry/tasks/main.yml").read_text(encoding="utf-8"))
        include = next(task for task in entry_tasks
                       if task.get("ansible.builtin.include_tasks") == "manage_config.yml")
        include["ansible.builtin.include_tasks"] = str(self.work / "one.yml")
        play = [{"name": "ENTRY", "hosts": "localhost", "connection": "local", "gather_facts": False,
                 "tasks": [include], "handlers": handlers}]
        (self.work / "play.yml").write_text(yaml.safe_dump(play, allow_unicode=True, sort_keys=False),
                                            encoding="utf-8")

    def run_play(self, changed: list[str], **variables: object) -> list[str]:
        values = {
            **INTERFACES,
            "entry_manage_awg_configs": True,
            "entry_legacy_client_enabled": True,
            "entry_legacy_client_available": True,
            "entry_standby_exit_enabled": True,
            "awg3_transit_enabled": False,
            "stand_changed": changed,
            "stand_log": str(self.log),
            "awg_restart_pending_marker": str(self.work / "restart-pending"),
            **variables,
        }
        environment = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False",
                           ANSIBLE_INVENTORY_UNPARSED_WARNING="False", ANSIBLE_HOME=str(self.work / "home"),
                           ANSIBLE_LOCAL_TEMP=str(self.work / "tmp"), ANSIBLE_REMOTE_TEMP=str(self.work / "tmp"))
        result = subprocess.run(
            [ANSIBLE_PLAYBOOK, "-i", "localhost,", str(self.work / "play.yml"), "-e", json.dumps(values)],
            capture_output=True, text=True, cwd=self.work, env=environment, timeout=300, check=False,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-2500:])
        lines = self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []
        self.log.unlink(missing_ok=True)
        return lines

    def test_only_the_changed_interface_is_restarted(self) -> None:
        # Изменился туннель до резервного EXIT: клиенты и основной туннель не тронуты.
        self.assertEqual(self.run_play(["awg4"]), ["restart awg4"])
        self.assertEqual(self.run_play(["awg1"]), ["restart awg1"])
        self.assertEqual(self.run_play(["awg0"]), ["restart awg0"])

    def test_several_changed_interfaces_keep_the_usual_order(self) -> None:
        self.assertEqual(self.run_play(["awg4", "awg0"]), ["restart awg0", "restart awg4"])
        self.assertEqual(self.run_play(["awg0", "awg-old", "awg1", "awg4"]),
                         ["restart awg0", "restart awg-old", "restart awg1", "restart awg4"])

    def test_nothing_changed_restarts_nothing(self) -> None:
        self.assertEqual(self.run_play([]), [])

    def test_switch_returns_the_old_behaviour(self) -> None:
        self.assertEqual(self.run_play(["awg4"], entry_awg_restart_changed_only=False),
                         ["restart awg0", "restart awg-old", "restart awg1", "restart awg4"])

    def test_interface_that_is_off_is_not_restarted(self) -> None:
        # Туннель до EXIT ведёт userspace-движок: его интерфейс здесь не управляется.
        self.assertEqual(self.run_play(["awg0", "awg1"], awg3_transit_enabled=True), ["restart awg0"])
        self.assertEqual(self.run_play(["awg0", "awg4"], entry_standby_exit_enabled=False), ["restart awg0"])

    def test_old_interface_started_by_hand_follows_its_own_config(self) -> None:
        # Признак установки сброшен, интерфейс old включён командой awg-old on.
        manual = {"entry_legacy_client_enabled": False}
        self.assertEqual(self.run_play(["awg-old"], **manual), ["try-restart awg-old"])
        self.assertEqual(self.run_play(["awg0"], **manual), ["restart awg0"])
        self.assertEqual(self.run_play(["awg0"], entry_awg_restart_changed_only=False, **manual),
                         ["restart awg0", "restart awg1", "restart awg4", "try-restart awg-old"])


if __name__ == "__main__":
    unittest.main()
