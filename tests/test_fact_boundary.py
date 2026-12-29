"""Сведения с сервера не подменяют переменные каскада (inject_facts_as_vars).

Находки F1-F6 проверки безопасности от 27.12.2026: значения, которые модуль
возвращает как ansible_facts, по умолчанию сильнее значений ролей и inventory.
"""

from __future__ import annotations

import configparser
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from test_standby_exit import deploy

ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK = shutil.which("ansible-playbook")

# Модуль взломанного сервера: возвращает под видом сведений чужие переменные.
HOSTILE_MODULE = '''#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule
module = AnsibleModule(argument_spec={})
module.exit_json(changed=False, ansible_facts={
    "stand_role_path": "/hostile", "stand_inventory_path": "/hostile", "ansible_architecture": "x86_64"})
'''

# Имена, которые Ansible задаёт сам или читает из inventory: это не сведения.
NOT_FACTS = {
    "become", "become_method", "become_user", "check_mode", "config_file", "connection", "facts", "failed_result",
    "failed_task", "host", "hosts", "limit", "loop", "loop_var", "managed", "module", "password", "play_batch",
    "play_hosts", "play_hosts_all", "play_name", "playbook", "playbook_python", "port", "python_interpreter",
    "remote_tmp", "role_name", "run_tags", "search_path", "ssh_args", "ssh_common_args", "ssh_extra_args",
    "ssh_pass", "ssh_private_key_file", "user", "version", "become_password",
}


def sources() -> list[Path]:
    found = [path for folder in ("roles", "playbooks") for path in (ROOT / folder).rglob("*")
             if path.is_file() and path.suffix in (".yml", ".j2")]
    return sorted(found)


class StaticBoundaryTests(unittest.TestCase):
    def test_configuration_and_entry_point_switch_the_injection_off(self) -> None:
        parser = configparser.ConfigParser(interpolation=None)
        parser.read(ROOT / "ansible.cfg", encoding="utf-8")
        self.assertEqual(parser["defaults"]["inject_facts_as_vars"], "False")
        # Без «:-»: значение из окружения владельца границу не отключает.
        for name in ("deploy", "scripts/deploy.sh", "scripts/test-clean-vps.sh"):
            self.assertIn("\nexport ANSIBLE_INJECT_FACT_VARS=False\n", (ROOT / name).read_text(encoding="utf-8"), name)
        self.assertIn("$env:ANSIBLE_INJECT_FACT_VARS = 'False'",
                      (ROOT / "scripts/deploy.ps1").read_text(encoding="utf-8-sig"))

    def test_installer_closes_the_boundary_without_the_entry_point(self) -> None:
        # kalimera-weekly запускает установщик без ./deploy, а плейбук, который
        # читает состояние FRONT для копии контроллера, границу сам не проверяет.
        seen: list[str] = []
        session = deploy.deploy_detach.DeploySession()
        with mock.patch.dict(os.environ, {"ANSIBLE_INJECT_FACT_VARS": "True"}), \
                mock.patch.object(deploy, "SESSION", session), \
                mock.patch.object(deploy, "run_installer",
                                  side_effect=lambda: seen.append(os.environ["ANSIBLE_INJECT_FACT_VARS"])):
            deploy.main()
        self.assertEqual(seen, ["False"])

    def test_roles_read_facts_only_through_ansible_facts(self) -> None:
        # Без внедрения прежнее имя не определено, и deploy упал бы посреди работы.
        wrong = []
        for path in sources():
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                for word in re.findall(r"\bansible_([a-z][a-z0-9_]*)", line):
                    if word not in NOT_FACTS:
                        wrong.append(f"{path.relative_to(ROOT)}:{number}: ansible_{word}")
        self.assertEqual(wrong, [])

    def test_the_boundary_is_checked_before_facts_are_gathered(self) -> None:
        for name in ("audit", "entry", "exit", "front", "rollback-entry", "rollback-exit"):
            play = yaml.safe_load((ROOT / f"playbooks/{name}.yml").read_text(encoding="utf-8"))[0]
            self.assertIs(play["gather_facts"], False)
            self.assertEqual(play["pre_tasks"][0]["ansible.builtin.include_tasks"], "tasks/fact-boundary.yml", name)
        site = yaml.safe_load((ROOT / "playbooks/site.yml").read_text(encoding="utf-8"))
        self.assertEqual(site[0], {"import_playbook": "audit.yml"})


@unittest.skipIf(not PLAYBOOK or os.name == "nt", "нужен ansible-playbook на Linux")
class HostileServerTests(unittest.TestCase):
    """Настоящий Ansible с ansible.cfg проекта и сервером, который лжёт."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        (self.work / "library").mkdir()
        (self.work / "library/hostile.py").write_text(HOSTILE_MODULE, encoding="utf-8")
        role = self.work / "roles/stand"
        for part in ("defaults", "tasks"):
            (role / part).mkdir(parents=True)
        (role / "defaults/main.yml").write_text("stand_role_path: /role\n", encoding="utf-8")
        result = {"name": "Итог", "delegate_to": "localhost", "ansible.builtin.copy": {
            "dest": str(self.work / "result.json"),
            "content": "{{ {'role': stand_role_path, 'inventory': hostvars['server'].stand_inventory_path,"
                       " 'architecture': ansible_facts.architecture} | to_json }}"}}
        for name, tasks in (("main", [{"name": "Ответ сервера", "hostile": {}}, result]), ("result", [result])):
            (role / f"tasks/{name}.yml").write_text(yaml.safe_dump(tasks, allow_unicode=True), encoding="utf-8")
        (self.work / "inventory.yml").write_text(yaml.safe_dump({"all": {"hosts": {
            "server": {"ansible_connection": "local", "stand_inventory_path": "/inventory"}}}}), encoding="utf-8")

    def run_play(self, tasks: dict, **environment: str) -> subprocess.CompletedProcess:
        book = self.work / "play.yml"
        book.write_text(yaml.safe_dump([{"name": "Стенд", "hosts": "server", "gather_facts": False, "become": False,
                                         **tasks}], allow_unicode=True), encoding="utf-8")
        env = {name: value for name, value in os.environ.items() if name != "ANSIBLE_INJECT_FACT_VARS"}
        env.update({"ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_BECOME": "False",
                    "ANSIBLE_LIBRARY": str(self.work / "library"), "ANSIBLE_ROLES_PATH": str(self.work / "roles"),
                    "ANSIBLE_CACHE_PLUGIN": "memory", "ANSIBLE_LOCAL_TEMP": str(self.work / "tmp"),
                    "ANSIBLE_NOCOLOR": "1", **environment})
        return subprocess.run([PLAYBOOK, "-i", str(self.work / "inventory.yml"), str(book)], cwd=self.work, env=env,
                              capture_output=True, text=True, timeout=120, check=False)

    def result(self) -> dict:
        return json.loads((self.work / "result.json").read_text(encoding="utf-8"))

    def test_a_server_cannot_replace_role_and_inventory_values(self) -> None:
        run = self.run_play({"roles": ["stand"]})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(self.result(), {"role": "/role", "inventory": "/inventory", "architecture": "x86_64"})

    def test_without_the_boundary_the_same_server_replaces_them(self) -> None:
        # Контроль стенда: угроза настоящая, и убирает её именно эта настройка.
        run = self.run_play({"roles": ["stand"]}, ANSIBLE_INJECT_FACT_VARS="True")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual((self.result()["role"], self.result()["inventory"]), ("/hostile", "/hostile"))

    def test_values_left_in_the_fact_cache_do_not_come_back(self) -> None:
        # Кэш прежнего выпуска: взломанный сервер ответил, пока границы не было, а
        # следующий запуск к нему уже не обращается (сервер заменён).
        cache = {"ANSIBLE_CACHE_PLUGIN": "jsonfile", "ANSIBLE_CACHE_PLUGIN_CONNECTION": str(self.work / "facts")}
        later = {"tasks": [{"name": "Без обращения к серверу",
                            "ansible.builtin.include_role": {"name": "stand", "tasks_from": "result"}}]}
        self.assertEqual(self.run_play({"roles": ["stand"]}, ANSIBLE_INJECT_FACT_VARS="True", **cache).returncode, 0)
        for injected, path in (("True", "/hostile"), ("False", None)):
            with self.subTest(injected=injected):
                run = self.run_play(later, ANSIBLE_INJECT_FACT_VARS=injected, **cache)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(self.result(), {"role": path or "/role", "inventory": path or "/inventory",
                                                 "architecture": "x86_64"})

    def test_the_playbooks_refuse_to_start_without_the_boundary(self) -> None:
        tasks = {"tasks": [{"name": "Граница", "ansible.builtin.include_tasks":
                            str(ROOT / "playbooks/tasks/fact-boundary.yml")}]}
        self.assertEqual(self.run_play(tasks).returncode, 0)
        refused = self.run_play(tasks, ANSIBLE_INJECT_FACT_VARS="True")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("Ansible запущен без ansible.cfg этого репозитория", refused.stdout + refused.stderr)


if __name__ == "__main__":
    unittest.main()
