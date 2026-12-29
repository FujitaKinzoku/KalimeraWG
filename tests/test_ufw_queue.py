"""Очередь запусков UFW: deploy и Fail2Ban не стирают правила друг друга.

ufw читает набор правил до своей блокировки, а потом записывает его целиком.
На стенде с настоящими UFW и Fail2Ban бан посреди deploy оставлял сервер без части
правил, а отпечаток политики принимал такой набор за верный. Обёртка
/usr/local/sbin/ufw выполняется здесь как записана, меняются только пути; вместо
ufw стоит программа с тем же порядком действий: прочитать, взять блокировку,
записать. Нужен настоящий flock, root не нужен.
"""

from __future__ import annotations

import fcntl
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]
ROLE = ROOT / "roles" / "security"
WRAPPER = ROLE / "files" / "ufw.sh"
INTEGRITY = ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2"
INSTALL = "Установка очереди запусков UFW"
INSTALLED = "/usr/local/sbin/ufw"
PACKAGED = "/usr/sbin/ufw"

# Порядок действий ufw 0.36.2: UFWFrontend читает правила, затем create_lock берёт
# fcntl.lockf на /run/ufw.lock, затем набор записывается целиком.
FAKE_UFW = """#!{python}
import fcntl, sys, time
from pathlib import Path

base = Path({base!r})
if sys.argv[1] == "fail":
    print("ERROR: Bad port", file=sys.stderr)
    sys.exit(7)
if sys.argv[1] == "echo":
    print("|".join(sys.argv[2:]), sys.stdin.read(), sep="/")
    sys.exit(0)
rules = (base / "rules").read_text()
time.sleep(0.1)
with open(base / "ufw.lock", "w") as lock:
    fcntl.lockf(lock, fcntl.LOCK_EX)
    (base / "rules").write_text(rules + sys.argv[1] + "\\n")
"""


class WrapperTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.lock = self.base / "ufw.lock"
        self.packaged = self.program("packaged-ufw", FAKE_UFW.format(python=sys.executable, base=str(self.base)))
        text = WRAPPER.read_text(encoding="utf-8")
        for path in (PACKAGED, "/run/ufw.lock"):
            self.assertIn(path, text)
        self.wrapper = self.program(
            "ufw", text.replace(PACKAGED, str(self.packaged)).replace("/run/ufw.lock", str(self.lock)))
        self.as_user(0)
        (self.base / "rules").write_text("")

    def program(self, name: str, text: str) -> Path:
        path = self.base / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
        return path

    def as_user(self, uid: int) -> None:
        self.program("id", f"#!/bin/sh\necho {uid}\n")

    def start(self, program: Path, *arguments: str) -> subprocess.Popen:
        environment = {**os.environ, "PATH": f"{self.base}:{os.environ['PATH']}"}
        return subprocess.Popen([str(program), *arguments], env=environment, text=True,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def rules_after_parallel_runs(self, program: Path) -> list[str]:
        wanted = [f"rule{number}" for number in range(8)]
        for process in [self.start(program, rule) for rule in wanted]:
            _, errors = process.communicate(timeout=60)
            self.assertEqual(process.returncode, 0, errors)
        return sorted((self.base / "rules").read_text().split())

    def test_parallel_runs_keep_every_rule(self) -> None:
        self.assertEqual(self.rules_after_parallel_runs(self.wrapper), [f"rule{number}" for number in range(8)])

    def test_ufw_alone_loses_rules(self) -> None:
        # Без этого предыдущий тест проходил бы и с обёрткой, которая ничего не ждёт.
        self.assertLess(len(self.rules_after_parallel_runs(self.packaged)), 8)

    def test_arguments_input_and_exit_code_pass_through(self) -> None:
        output, _ = self.start(self.wrapper, "echo", "comment", "by Fail2Ban after 3 attempts", "").communicate("y\n", 30)
        self.assertEqual(output, "comment|by Fail2Ban after 3 attempts|/y\n\n")
        failed = self.start(self.wrapper, "fail")
        self.assertEqual(failed.communicate(timeout=30)[1], "ERROR: Bad port\n")
        self.assertEqual(failed.returncode, 7)

    def test_only_root_waits(self) -> None:
        # Без root ufw сам объясняет, что нужны права; файла блокировки ему не открыть.
        with open(self.lock, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            waiting = self.start(self.wrapper, "echo", "root")
            self.as_user_after_start(waiting)
            output, _ = self.start(self.wrapper, "echo", "user").communicate("", 30)
            self.assertEqual(output, "user/\n")
            self.assertIsNone(waiting.poll(), "запуск от root не ждал своей очереди")
        self.assertEqual(waiting.communicate("", 30)[0], "root/\n")

    def as_user_after_start(self, waiting: subprocess.Popen) -> None:
        """Сменить пользователя, когда первый запуск уже прошёл проверку и ждёт в flock."""
        deadline = time.monotonic() + 30
        while Path(f"/proc/{waiting.pid}/comm").read_text().strip() != "flock":
            self.assertLess(time.monotonic(), deadline, "обёртка не дошла до flock")
            time.sleep(0.02)
        self.as_user(1000)


class RoleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        self.names = [task.get("name") for task in self.tasks]

    def test_wrapper_is_installed_before_ufw_is_used(self) -> None:
        def uses_ufw(task: dict) -> bool:
            if "block" in task:
                return any(uses_ufw(inner) for part in ("block", "rescue", "always") for inner in task.get(part, []))
            called = str(task.get("ansible.builtin.shell", "")) + str(task.get("ansible.builtin.command", ""))
            return "community.general.ufw" in task or "sbin/ufw" in called

        install = self.names.index(INSTALL)
        first = next(index for index, task in enumerate(self.tasks) if uses_ufw(task))
        self.assertLess(install, first)
        self.assertNotIn("when", self.tasks[install])
        self.assertEqual(self.tasks[install]["ansible.builtin.copy"], {
            "src": WRAPPER.name, "dest": INSTALLED, "owner": "root", "group": "root", "mode": "0755"})

    def test_role_does_not_bypass_the_wrapper(self) -> None:
        self.assertNotIn(PACKAGED, (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))

    def test_nothing_on_the_servers_bypasses_the_wrapper(self) -> None:
        # Запуск по полному пути не ждёт очереди и снова теряет чужие изменения.
        # entry-address написана раньше обёртки и вызывала ufw именно так.
        bypass = []
        for path in sorted(item for folder in ("roles", "playbooks", "scripts") for item in (ROOT / folder).rglob("*")):
            if not path.is_file() or path == WRAPPER or "__pycache__" in path.parts:
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if PACKAGED in line and not line.lstrip().startswith("#"):
                    bypass.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()}")
        self.assertEqual(bypass, [])

    def test_wrapper_is_under_integrity_control(self) -> None:
        self.assertIn(INSTALLED, INTEGRITY.read_text(encoding="utf-8").splitlines())


if __name__ == "__main__":
    unittest.main()
