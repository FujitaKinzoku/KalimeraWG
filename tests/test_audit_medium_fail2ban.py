"""Аудит 2026-12-22, HEALTH-07: серверы каскада не банят друг друга через Fail2Ban.

Серверы ходят друг к другу по SSH за долями ключа хранилища секретов. В ignoreip
jail sshd стоял только адрес ENTRY. Сервер, который отвечает, но обрывает вход
(нагрузка, смена ключа хоста, закрытое хранилище), за три таких запроса получал
от соседа бан на все порты: FRONT терял REALITY до ENTRY, EXIT - туннель.

Здесь проверяется строка ignoreip так, как её пишет шаблон jail и как её ждут
awg-health и server-audit, и сама переменная с адресами соседей - настоящим
Ansible на inventory из ENTRY, трёх EXIT и FRONT.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
DEFAULTS = ROOT / "roles" / "security" / "defaults" / "main.yml"
JAILS = (ROOT / "roles" / "security" / "templates" / "fail2ban-sshd.local.j2",
         ROOT / "roles" / "fail2ban" / "templates" / "fail2ban-sshd.local.j2")
CHECKS = ("roles/health/templates/awg-health.sh.j2", "roles/operations/templates/server-audit.sh.j2")
ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(candidate) for candidate in [Path(sys.executable).with_name("ansible-playbook")] if candidate.is_file()), "")

PEERS = ("{{ ((groups['entry'] | default([])) + (groups['exit'] | default([])) + (groups['front'] | default([])))"
         " | reject('equalto', inventory_hostname) | list }}")
INVENTORY = {"all": {
    "vars": {"ansible_connection": "local", "runtime_secrets_enabled": True,
             "runtime_secrets_peer_inventory_hosts": PEERS},
    "children": {
        "entry": {
            "hosts": {"entry-a": {"ansible_host": "127.0.0.1", "entry_public_endpoint": "198.51.100.10"}},
            "vars": {"awg_node_role": "entry",
                     "runtime_secrets_advertise_ipv4": "{{ entry_public_endpoint | default(ansible_host) }}"},
        },
        "exit": {
            "hosts": {"exit-a": {"ansible_host": "203.0.113.21"},
                      "exit-b": {"ansible_host": "203.0.113.22"},
                      "exit-plain": {"ansible_host": "203.0.113.23", "runtime_secrets_enabled": False}},
            "vars": {"awg_node_role": "exit", "security_interserver_peer_ipv4": "198.51.100.10",
                     "awg3_peer_tunnel_address": "10.77.0.2",
                     "runtime_secrets_advertise_ipv4": "{{ ansible_host }}"},
        },
        "front": {
            # У FRONT в inventory имя, а не адрес: в строку идёт объявленный IPv4.
            "hosts": {"front-a": {"ansible_host": "front.example.org",
                                  "runtime_secrets_advertise_ipv4": "192.0.2.44",
                                  "security_automation_source_ipv4": "198.51.100.10"}},
            "vars": {"awg_node_role": "front"},
        },
    },
}}


def jail_line(path: Path) -> str:
    return next(line for line in path.read_text(encoding="utf-8").splitlines() if line.startswith("ignoreip"))


class Health07PeersAreNotBannedByFail2Ban(unittest.TestCase):
    """Адреса держателей долей стоят в ignoreip, и проверки ждут ту же строку."""

    def test_both_jail_templates_write_the_same_line_with_the_peers(self) -> None:
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        self.assertEqual(jail_line(JAILS[0]), jail_line(JAILS[1]))
        render = environment.from_string(jail_line(JAILS[0])).render
        self.assertEqual(
            render(security_automation_source_ipv4="198.51.100.10", security_tunnel_management_source_ipv4="10.77.0.2",
                   security_fail2ban_peer_ignoreip="203.0.113.22 192.0.2.44"),
            "ignoreip = 127.0.0.1/8 ::1 198.51.100.10 10.77.0.2 203.0.113.22 192.0.2.44")
        self.assertEqual(
            render(security_automation_source_ipv4="127.0.0.1", security_fail2ban_peer_ignoreip="203.0.113.21"),
            "ignoreip = 127.0.0.1/8 ::1 127.0.0.1 203.0.113.21")
        # Без соседей (хранилище секретов выключено) строка прежняя.
        self.assertEqual(
            render(security_automation_source_ipv4="198.51.100.10", security_fail2ban_peer_ignoreip=""),
            "ignoreip = 127.0.0.1/8 ::1 198.51.100.10")

    def test_health_and_audit_expect_the_line_with_the_peers(self) -> None:
        # Иначе после deploy проверка «строгая политика Fail2Ban» не проходила бы ни на одном сервере.
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["quote"] = lambda value: shlex.quote(str(value))
        written = jail_line(JAILS[1])
        for relative in CHECKS:
            source = (ROOT / relative).read_text(encoding="utf-8")
            start = source.index("grep -Fqx {{ ('ignoreip = ")
            expected = source[start:source.index(' "$jail"', start)]
            for values in ({"security_automation_source_ipv4": "198.51.100.10",
                            "security_tunnel_management_source_ipv4": "10.77.0.2",
                            "security_fail2ban_peer_ignoreip": "203.0.113.22 192.0.2.44"},
                           {"security_automation_source_ipv4": "127.0.0.1",
                            "security_fail2ban_peer_ignoreip": "203.0.113.21 192.0.2.44"},
                           {"security_automation_source_ipv4": "198.51.100.10",
                            "security_tunnel_management_source_ipv4": "",
                            "security_fail2ban_peer_ignoreip": ""}):
                with self.subTest(relative=relative, values=values):
                    line = environment.from_string(written).render(**values)
                    command = environment.from_string(expected).render(**values)
                    self.assertEqual(shlex.split(command), ["grep", "-Fqx", line])
                    if values["security_fail2ban_peer_ignoreip"]:
                        self.assertTrue(line.endswith(" " + values["security_fail2ban_peer_ignoreip"]))

    @unittest.skipUnless(ANSIBLE_PLAYBOOK and os.name != "nt", "нужен ansible-playbook")
    def test_every_server_ignores_the_addresses_of_the_other_share_holders(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        work = Path(directory.name)
        role = work / "roles" / "probe"
        (role / "defaults").mkdir(parents=True)
        (role / "tasks").mkdir()
        # Значения по умолчанию роли security - настоящие, строка - из шаблона jail.
        shutil.copy(DEFAULTS, role / "defaults" / "main.yml")
        (role / "tasks" / "main.yml").write_text(yaml.safe_dump([
            {"name": "Строка jail", "ansible.builtin.copy": {
                "content": jail_line(JAILS[1]) + "\n", "dest": str(work) + "/{{ inventory_hostname }}.line",
                "mode": "0600"}},
        ], allow_unicode=True, sort_keys=False), encoding="utf-8")
        (work / "hosts.yml").write_text(yaml.safe_dump(INVENTORY, allow_unicode=True, sort_keys=False),
                                        encoding="utf-8")
        (work / "play.yml").write_text(yaml.safe_dump([
            {"name": "Строка ignoreip", "hosts": "all", "gather_facts": False, "roles": [{"role": "probe"}]},
        ], allow_unicode=True, sort_keys=False), encoding="utf-8")
        environment = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False",
                           ANSIBLE_ROLES_PATH=str(work / "roles"), ANSIBLE_HOME=str(work / "home"),
                           ANSIBLE_LOCAL_TEMP=str(work / "tmp"), ANSIBLE_REMOTE_TEMP=str(work / "tmp"))
        environment.pop("ANSIBLE_CONFIG", None)
        result = subprocess.run(
            [ANSIBLE_PLAYBOOK, "-i", str(work / "hosts.yml"), str(work / "play.yml"),
             "-e", json.dumps({"ansible_become": False})],
            capture_output=True, text=True, cwd=work, env=environment, timeout=300, check=False,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-2500:])
        lines = {path.stem: path.read_text(encoding="utf-8").strip() for path in work.glob("*.line")}
        self.assertEqual(lines, {
            # ENTRY: оба EXIT с хранилищем, EXIT без него (адрес соседа берётся из inventory) и FRONT.
            "entry-a": "ignoreip = 127.0.0.1/8 ::1 127.0.0.1 203.0.113.21 203.0.113.22 203.0.113.23 192.0.2.44",
            # EXIT: адрес ENTRY уже стоит в строке и не повторяется; свой адрес не попадает.
            "exit-a": "ignoreip = 127.0.0.1/8 ::1 198.51.100.10 10.77.0.2 203.0.113.22 203.0.113.23 192.0.2.44",
            "exit-b": "ignoreip = 127.0.0.1/8 ::1 198.51.100.10 10.77.0.2 203.0.113.21 203.0.113.23 192.0.2.44",
            # Сервер без хранилища секретов долей не раздаёт: строка прежняя.
            "exit-plain": "ignoreip = 127.0.0.1/8 ::1 198.51.100.10 10.77.0.2",
            "front-a": "ignoreip = 127.0.0.1/8 ::1 198.51.100.10 203.0.113.21 203.0.113.22 203.0.113.23",
        })


if __name__ == "__main__":
    unittest.main()
