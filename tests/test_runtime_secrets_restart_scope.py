"""Роль runtime_secrets перезапускает только службу с изменённым drop-in.

Роль ставит каждой защищённой службе файл зависимости от открытия секретов
(drop-in). Раньше изменение любого такого файла перезапускало все перечисленные
службы сервера. Новый drop-in для службы канала через бакет - которой на ENTRY и
EXIT нет вовсе, а на FRONT нет, пока канал не подключён, - при первом обновлении
перезапустил бы sing-box и backend на ENTRY, Xray и Nginx на FRONT: VLESS и
RU-прокси оборвались бы, хотя ни одна новая функция не включена.

Здесь настоящий Ansible выполняет настоящую задачу роли: подменён только сам
перезапуск (вместо systemctl - запись в журнал теста); какие drop-in
«изменились» и какие службы работают, задаёт тест.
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
TASKS = ROOT / "roles" / "runtime_secrets" / "tasks" / "main.yml"
DROPINS = "Связывание служб с открытием секретов и systemd credentials"
RESTART = "Проверка credential-пути перезапуском только уже работающих служб"
ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(candidate) for candidate in [Path(sys.executable).with_name("ansible-playbook")] if candidate.is_file()), "")
RUNNING = ("sing-box.service", "kalimera-front-backend.service", "xray.service", "nginx.service",
           "awg3-transit.service", "awg-quick@awg0.service", "awg-quick@awg-mobile.service")


def role_tasks() -> dict:
    return {task["name"]: task for task in yaml.safe_load(TASKS.read_text(encoding="utf-8")) if "name" in task}


class WiringTests(unittest.TestCase):
    def test_every_restarted_service_has_a_drop_in_of_its_own(self) -> None:
        tasks = role_tasks()
        units = [item["unit"] for item in tasks[DROPINS]["loop"]]
        self.assertEqual(len(units), len(set(units)))
        for item in tasks[RESTART]["loop"]:
            with self.subTest(service=item):
                # Интерфейсы awg-quick@ИМЯ получают credentials от шаблонного drop-in.
                self.assertTrue(item in units or (item.startswith(("awg-quick@", "{{ awg3_mobile_service_name"))
                                                  and "awg-quick@.service" in units), item)
        self.assertEqual(tasks[RESTART]["ansible.builtin.command"]["argv"][:2], ["/usr/bin/systemctl", "try-restart"])
        self.assertIn("runtime_credential_dropins is changed", tasks[RESTART]["when"])


@unittest.skipUnless(ANSIBLE_PLAYBOOK and os.name != "nt", "нужен ansible-playbook")
class RealAnsibleTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.log = self.work / "restarts.log"
        tasks = role_tasks()
        restart = tasks[RESTART]
        # Вместо перезапуска службы - строка в журнале; список, условия и переменные задачи настоящие.
        del restart["ansible.builtin.command"]
        restart["ansible.builtin.shell"] = "echo {{ item }} >> {{ stand_log }}"
        self.units = [item["unit"] for item in tasks[DROPINS]["loop"]]
        play = [{"name": "Сервер", "hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": [
            # Состояние служб, каким его отдаёт service_facts (ansible_facts.services).
            {"name": "Службы сервера (подставные)", "ansible.builtin.set_fact": {
                "services": "{{ stand_services }}", "cacheable": True}},
            restart,
        ]}]
        (self.work / "play.yml").write_text(yaml.safe_dump(play, allow_unicode=True, sort_keys=False),
                                            encoding="utf-8")

    def restarted(self, changed: list, running: tuple = RUNNING) -> list:
        # Имена служб в списках роли заданы переменными с умолчаниями: стенд их не задаёт.
        units = [self.plain(unit) for unit in self.units]
        values = {
            "runtime_secrets_enabled": True,
            # Итог установки drop-in, каким его записывает задача роли: какие файлы
            # изменились, задаёт тест.
            "runtime_credential_dropins": {
                "changed": bool(changed),
                "results": [{"changed": unit in changed, "item": {"unit": unit, "template": "x.conf.j2"}}
                            for unit in units],
            },
            "stand_services": {**{name: {"state": "running"} for name in running},
                               "certbot.service": {"state": "stopped"}},
            "stand_log": str(self.log),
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

    @staticmethod
    def plain(unit: str) -> str:
        """Имя службы, каким его даёт умолчание в выражении задачи."""
        if "default('" in unit:
            name = unit.split("default('", 1)[1].split("'", 1)[0]
            return name + ".service" if "~ '.service'" in unit else name
        return unit

    def test_drop_in_of_an_absent_service_restarts_nothing(self) -> None:
        # Первое обновление с каналом через бакет: два новых файла на каждом сервере.
        self.assertEqual(self.restarted(["kalimera-bucket.service", "kalimera-bucket-watch.service"]), [])
        # Служба канала запущена (канал включён): перезапускается только она.
        self.assertEqual(self.restarted(["kalimera-bucket.service"], (*RUNNING, "kalimera-bucket.service")),
                         ["kalimera-bucket.service"])

    def test_only_the_service_whose_drop_in_changed_is_restarted(self) -> None:
        self.assertEqual(self.restarted(["xray.service"]), ["xray.service"])
        self.assertEqual(self.restarted(["sing-box.service", "nginx.service"]), ["sing-box.service", "nginx.service"])
        # Служба с изменённым файлом, но остановленная, не запускается.
        self.assertEqual(self.restarted(["xray.service"], ("nginx.service",)), [])

    def test_template_drop_in_restarts_the_running_interfaces(self) -> None:
        self.assertEqual(self.restarted(["awg-quick@.service"]),
                         ["awg-quick@awg-mobile.service", "awg-quick@awg0.service"])

    def test_new_server_and_unchanged_server(self) -> None:
        # Новый сервер: все файлы новые - работающие службы перезапускаются, как раньше.
        everything = [self.plain(unit) for unit in self.units]
        self.assertEqual(self.restarted(everything),
                         ["awg3-transit.service", "awg-quick@awg-mobile.service", "awg-quick@awg0.service",
                          "sing-box.service", "kalimera-front-backend.service", "xray.service", "nginx.service"])
        self.assertEqual(self.restarted([]), [])


if __name__ == "__main__":
    unittest.main()
