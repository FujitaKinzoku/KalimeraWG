"""Стандартное приветствие Ubuntu при входе по SSH не выводится.

После обновления пакетов на рабочем каскаде при входе снова появились
«Welcome to Ubuntu», реклама, ESM и новости Canonical. Их выводит pam_motd,
поэтому роль security комментирует его строки в PAM при каждом deploy, а
загрузку новостей с серверов Canonical выключает.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml


REPO = Path(__file__).parents[1]
TASKS = REPO / "roles" / "security" / "tasks" / "main.yml"
DEFAULTS = REPO / "roles" / "security" / "defaults" / "main.yml"

# Строки Ubuntu 24.04 из /etc/pam.d/sshd и /etc/pam.d/login.
UBUNTU_SSHD = (
    "# Print the message of the day upon successful login.\n"
    "session    optional     pam_motd.so  motd=/run/motd.dynamic\n"
    "session    optional     pam_motd.so noupdate\n"
    "session    optional     pam_mail.so standard noenv # [1]\n"
)


def task(name: str) -> dict:
    tasks = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
    found = [item for item in tasks if item.get("name") == name]
    if len(found) != 1:
        raise AssertionError(f"задача «{name}» найдена {len(found)} раз")
    return found[0]


def conditions(item: dict) -> list[str]:
    when = item.get("when", [])
    return [when] if isinstance(when, str) else list(when)


class LoginMotdTests(unittest.TestCase):
    def test_greeting_is_hidden_by_default_on_every_server(self) -> None:
        defaults = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
        self.assertIs(defaults["security_hide_login_motd"], True)
        self.assertEqual(defaults["security_login_motd_pam_files"], ["/etc/pam.d/sshd", "/etc/pam.d/login"])
        for name in (
            "Проверка файлов PAM со стандартным приветствием",
            "Отключение стандартного приветствия Ubuntu при входе",
            "Отключение загрузки новостей Canonical",
            "Остановка таймера новостей Canonical",
        ):
            with self.subTest(name=name):
                when = conditions(task(name))
                self.assertIn("security_hide_login_motd | bool", when)
                # Роль сервера не ограничивает: приветствие скрыто на ENTRY, EXIT и FRONT.
                self.assertFalse([item for item in when if "awg_node_role" in item])

    def test_pam_motd_lines_are_commented_and_stay_commented(self) -> None:
        replace = task("Отключение стандартного приветствия Ubuntu при входе")["ansible.builtin.replace"]
        pattern = re.compile(replace["regexp"], re.MULTILINE)
        once = pattern.sub(replace["replace"].replace("\\1", r"\1"), UBUNTU_SSHD)
        self.assertNotRegex(once, r"(?m)^\s*session\s+optional\s+pam_motd\.so")
        self.assertIn("# KalimeraWG: приветствие Ubuntu отключено: session    optional     pam_motd.so noupdate", once)
        # Остальные модули сессии не тронуты, повторный deploy ничего не меняет.
        self.assertIn("\nsession    optional     pam_mail.so standard noenv # [1]\n", once)
        self.assertEqual(pattern.sub(replace["replace"].replace("\\1", r"\1"), once), once)

    def test_missing_pam_file_is_skipped_not_created(self) -> None:
        when = conditions(task("Отключение стандартного приветствия Ubuntu при входе"))
        self.assertIn("item.stat.exists", when)

    def test_canonical_news_are_not_fetched(self) -> None:
        line = task("Отключение загрузки новостей Canonical")["ansible.builtin.lineinfile"]
        self.assertEqual((line["path"], line["line"]), ("/etc/default/motd-news", "ENABLED=0"))
        timer = task("Остановка таймера новостей Canonical")["ansible.builtin.systemd_service"]
        self.assertEqual((timer["name"], timer["enabled"], timer["state"]), ("motd-news.timer", False, "stopped"))

    def test_scripts_of_update_motd_are_not_touched(self) -> None:
        # Права сценариев вернуло бы первое же обновление пакетов.
        self.assertNotIn("/etc/update-motd.d", TASKS.read_text(encoding="utf-8").replace(
            "Исполняемость сценариев /etc/update-motd.d не трогается", ""))


if __name__ == "__main__":
    unittest.main()
