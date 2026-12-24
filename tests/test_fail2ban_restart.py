"""Роль fail2ban ждёт службу после её перезапуска.

На рабочем каскаде deploy остановился на FRONT: роль записала новые настройки
Fail2Ban, обработчик перезапустил службу, а задача «Проверка активной защиты SSH
через Fail2Ban» спросила её в ту же секунду и получила «Failed to access socket
path ... Is fail2ban running?». Служба в это время поднималась и через секунду
отвечала. Задача роли выполняется здесь настоящим Ansible как записана; вместо
fail2ban-client стоит программа, которая первые вызовы отвечает так же, как
служба, ещё не создавшая сокет.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]
TASKS = ROOT / "roles" / "fail2ban" / "tasks" / "main.yml"
CHECK = "Проверка активной защиты SSH через Fail2Ban"
PLAYBOOK = shutil.which("ansible-playbook")
BASH = shutil.which("bash")
NOT_READY = (
    "ERROR   Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?"
)


def role_tasks() -> list[dict]:
    return yaml.safe_load(TASKS.read_text(encoding="utf-8"))


def check_task() -> dict:
    return next(task for task in role_tasks() if task.get("name") == CHECK)


class CheckWaitsForTheService(unittest.TestCase):
    def test_check_follows_the_restart_and_has_time_to_wait(self) -> None:
        tasks = role_tasks()
        names = [task.get("name", "") for task in tasks]
        flush = next(
            index for index, task in enumerate(tasks)
            if "flush_handlers" in str(task.get("ansible.builtin.meta", ""))
        )
        # Проверка идёт сразу за перезапуском службы: ждать должна она сама.
        self.assertEqual(names[flush + 1], CHECK)
        task = tasks[flush + 1]
        self.assertEqual(task["ansible.builtin.command"]["argv"], ["/usr/bin/fail2ban-client", "status", "sshd"])
        self.assertEqual(task["until"], f"{task['register']}.rc == 0")
        # Не меньше полминуты: на нагруженном сервере служба поднимается не за секунду.
        self.assertGreaterEqual(int(task["retries"]) * int(task["delay"]), 30)

    def run_check(self, failures: int, retries: int | None = None, delay: int | None = None) -> tuple[int, str, int]:
        """Выполнить задачу роли; клиент первые failures вызовов отвечает, что службы нет."""
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            calls = directory / "calls"
            client = directory / "fail2ban-client"
            client.write_text(
                f"#!{BASH}\n"
                f"printf 'x' >>{calls}\n"
                f"if (( $(wc -c <{calls}) <= {failures} )); then\n"
                f"    printf '%s\\n' '{NOT_READY}' >&2\n"
                "    exit 255\n"
                "fi\n"
                "printf 'Status for the jail: sshd\\n'\n",
                encoding="utf-8",
            )
            client.chmod(0o755)
            task = check_task()
            command = dict(task["ansible.builtin.command"])
            self.assertEqual(command["argv"][0], "/usr/bin/fail2ban-client")
            command["argv"] = [str(client), *command["argv"][1:]]
            task["ansible.builtin.command"] = command
            if retries is not None:
                task["retries"] = retries
            if delay is not None:
                task["delay"] = delay
            play = [{
                "hosts": "localhost", "connection": "local", "gather_facts": False, "become": False,
                "vars": {"awg_enable_fail2ban": True, "ansible_become": False},
                "tasks": [task],
            }]
            (directory / "play.yml").write_text(yaml.safe_dump(play, allow_unicode=True), encoding="utf-8")
            env = {key: value for key, value in os.environ.items() if key != "ANSIBLE_CONFIG"}
            env.update(ANSIBLE_NOCOLOR="1", ANSIBLE_LOCAL_TEMP=str(directory / "tmp"),
                       ANSIBLE_REMOTE_TEMP=str(directory / "tmp"), ANSIBLE_HOME=str(directory / "home"))
            result = subprocess.run(  # noqa: S603
                [PLAYBOOK, "-i", "localhost,", str(directory / "play.yml")],
                capture_output=True, text=True, env=env, cwd=directory, timeout=300, check=False,
            )
            return result.returncode, result.stdout + result.stderr, len(calls.read_text(encoding="utf-8"))

    @unittest.skipUnless(PLAYBOOK and BASH and os.name != "nt", "нужны ansible-playbook и bash")
    def test_service_that_is_still_starting_does_not_stop_the_deploy(self) -> None:
        # Сокета ещё нет два вызова подряд, на третий служба отвечает: задача
        # проходит. Прежняя задача останавливалась на первом же вызове.
        code, output, calls = self.run_check(failures=2)
        self.assertEqual(code, 0, output[-1500:])
        self.assertEqual(calls, 3)
        self.assertIn("failed=0", output)

    @unittest.skipUnless(PLAYBOOK and BASH and os.name != "nt", "нужны ansible-playbook и bash")
    def test_service_that_never_answers_still_fails_with_its_own_message(self) -> None:
        # Срок ожидания здесь сокращён, условие и команда - как в роли: служба,
        # которая не поднялась, по-прежнему останавливает deploy и называет причину.
        code, output, calls = self.run_check(failures=1000, retries=2, delay=0)
        self.assertNotEqual(code, 0)
        self.assertGreaterEqual(calls, 2)
        self.assertIn("Is fail2ban running?", output)
        self.assertIn("failed=1", output)


if __name__ == "__main__":
    unittest.main()
