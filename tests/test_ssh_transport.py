"""Третий транспорт туннеля ENTRY - EXIT: пакеты AmneziaWG внутри SSH.

Последний в очереди: до него доходит, только если не проходят ни UDP, ни TLS.
Проверяются решения переключателя и сторожа с тремя транспортами, установщик,
шаблоны роли transit_ssh и цепочка на настоящих sshd, ssh и sing-box
(переменная KALIMERA_TEST_SING_BOX - пути к бинарникам sing-box через двоеточие).
Стенд проверяет путь пакетов, но не блокировку и не скорость между серверами.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml
from cryptography.hazmat.primitives import serialization

import test_audit_owner_path as world_base
import test_transport_guard as guard_base
import test_transport_selector as selector_base
from test_fallback_transport import (
    ROOT, STANDBY, TransportInstallerCase, deploy, environment, read_vault, render, role_defaults,
)
from test_standby_exit import PRIMARY
from test_standby_exit import STANDBY as STANDBY_PATH
from test_standby_exit import selector

guard = guard_base.guard
ROLE = ROOT / "roles" / "transit_ssh"
TEMPLATES = ROLE / "templates"
SOCKET = "kalimera-transit-ssh.socket"


def ssh_defaults(**changes: object) -> dict:
    """Настройки обеих ролей; значения, собранные из других, вычисляются."""
    values = role_defaults()
    raw = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
    for key, value in raw.items():
        values[key] = environment().from_string(value).render(**values) if "{{" in str(value) else value
    values.update(changes)
    return values


# --- Переключатель на ENTRY ---


class ThreeTransportsCase(selector_base.TransportCase):
    def setUp(self) -> None:
        super().setUp()
        for number, path in enumerate(self.document["paths"]):
            path["transports"].append({
                "name": "ssh", "label": "внутри SSH", "endpoint": f"127.0.0.1:{20446 + number}",
                "service": f"kalimera-transit-ssh@{path['name']}.service"})
        self.cfg = selector.Config(self.document)
        self.passes.update({(PRIMARY, "ssh"): True, (STANDBY_PATH, "ssh"): True})

    def moves(self, name: str) -> list[str]:
        """Транспорты пути по порядку, без повторов."""
        found: list[str] = []
        for path, transport in self.applied:
            if path == name and (not found or found[-1] != transport):
                found.append(transport)
        return found

    def on_ssh(self) -> None:
        self.steps(3)
        self.passes[(PRIMARY, "awg")] = self.passes[(PRIMARY, "tls")] = False
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "ssh" and state["paths"][PRIMARY]["fail"] == 0)


class OrderTests(ThreeTransportsCase):
    def test_ssh_is_tried_only_after_udp_and_tls(self) -> None:
        self.steps(3)
        self.passes[(PRIMARY, "awg")] = False
        self.steps(40)
        self.assertEqual(self.moves(PRIMARY), ["awg", "tls"], "TLS проходит: SSH не нужен")
        self.passes[(PRIMARY, "tls")] = False
        took = self.until(lambda state: state["paths"][PRIMARY]["transport"] == "ssh")
        self.assertLessEqual(took, 90)
        state = self.steps(2)
        self.assertEqual(state["paths"][PRIMARY]["fail"], 0)
        self.assertIn("внутри TLS → внутри SSH", "\n".join(self.notices))
        # Прямой транспорт этого сервера на ENTRY закрыт, как и при TLS.
        self.assertIn(["-d", "198.51.100.1", "-p", "udp", "--dport", "443", "-j", "DROP"], self.closed[-1])
        text = "\n".join(selector.status_lines(self.cfg, state, "auto", self.now))
        self.assertIn("транспорт: внутри SSH (запасной)", text)

    def test_failed_retest_tries_tls_before_ssh(self) -> None:
        self.on_ssh()
        self.applied.clear()
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "awg")
        took = self.until(lambda state: state["paths"][PRIMARY]["transport"] != "awg")
        self.assertEqual(took, 150)
        self.assertEqual(self.until(lambda state: state["paths"][PRIMARY]["transport"] == "ssh"), 150)
        state = self.steps(2)
        self.assertEqual(self.moves(PRIMARY), ["ssh", "awg", "tls", "ssh"])
        self.assertEqual(state["paths"][PRIMARY]["fail"], 0)

    def test_retest_takes_the_path_back_to_tls_when_it_passes_again(self) -> None:
        self.on_ssh()
        self.passes[(PRIMARY, "tls")] = True
        self.applied.clear()
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls" and state["paths"][PRIMARY]["fail"] == 0)
        self.assertEqual(self.moves(PRIMARY), ["ssh", "awg", "tls"])

    def test_planned_break_covers_every_attempt(self) -> None:
        # Пока идёт плановая проверка, молчание не считается отказом: трафик с пути
        # не уходит, сколько бы транспортов ни пришлось пробовать.
        self.on_ssh()
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "awg")
        started = self.now
        state = self.until_state(lambda state: state["paths"][PRIMARY]["transport"] == "ssh")
        self.assertGreater(state["paths"][PRIMARY]["trial_until"], self.now)
        self.assertEqual(state["paths"][PRIMARY]["trial_until"] - started, 3 * 150 + 60)

    def test_deploy_lets_the_planned_check_reach_the_working_transport(self) -> None:
        # Deploy застаёт проверку на прямом или уже на TLS: путь доходит до SSH и
        # остаётся на нём, а не молчит на TLS до конца установки.
        for caught_on, seconds in (("awg", 300), ("tls", 150)):
            with self.subTest(caught_on=caught_on):
                self.setUp()
                self.on_ssh()
                self.until(lambda state: state["paths"][PRIMARY]["transport"] == caught_on)
                self.applied.clear()
                with mock.patch.object(selector, "deploy_in_progress", return_value=True):
                    took = self.until(lambda state: state["paths"][PRIMARY]["transport"] == "ssh")
                    state = self.steps(120)
                self.assertLessEqual(took, seconds)
                self.assertEqual(self.moves(PRIMARY)[-1], "ssh")
                self.assertEqual((state["paths"][PRIMARY]["transport"], state["paths"][PRIMARY]["fail"]), ("ssh", 0))

    def test_deploy_never_starts_the_circle_again(self) -> None:
        # Замолчал и SSH: во время deploy путь остаётся на нём, прямой не пробуется.
        self.on_ssh()
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "awg")
        self.passes[(PRIMARY, "ssh")] = False
        self.applied.clear()
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            state = self.steps(180)
        self.assertEqual(self.moves(PRIMARY), ["awg", "tls", "ssh"])
        self.assertEqual(state["paths"][PRIMARY]["transport"], "ssh")

    def until_state(self, done) -> dict:
        found: list[dict] = []
        self.until(lambda state: (found.append(state), done(state))[1])
        return found[-1]

    def test_direct_transport_that_came_back_and_failed_again_starts_with_tls(self) -> None:
        self.on_ssh()
        self.passes[(PRIMARY, "awg")] = True
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "awg" and state["paths"][PRIMARY]["fail"] == 0)
        self.steps(5)
        self.passes.update({(PRIMARY, "awg"): False, (PRIMARY, "tls"): True})
        self.applied.clear()
        self.until(lambda state: state["paths"][PRIMARY]["transport"] != "awg")
        self.assertEqual(self.moves(PRIMARY), ["awg", "tls"])

    def test_window_of_a_resting_path_covers_every_transport(self) -> None:
        self.assertEqual(selector.cold_window(self.cfg, PRIMARY), 3 * 150 + 60)
        self.document["paths"][0]["transports"].pop()
        self.assertEqual(selector.cold_window(selector.Config(self.document), PRIMARY), 2 * 150 + 60)


class SilentAddressTests(world_base.WorldCase):
    """Сбой сети, пока путь идёт внутри TLS: SSH ведёт на тот же адрес и не поможет."""

    PORTS = {"awg": ("udp", 443), "tls": ("tcp", 443), "ssh": ("tcp", 2222)}

    def setUp(self) -> None:
        super().setUp()
        for number, path in enumerate(self.document["paths"]):
            path["transports"].append({
                "name": "ssh", "label": "внутри SSH", "endpoint": f"127.0.0.1:{20446 + number}",
                "service": f"kalimera-transit-ssh@{path['name']}.service"})
        self.cfg = selector.Config(self.document)
        self.assertEqual(self.cfg.problems, [])
        for name in self.NAMES:
            self.passes[(name, "ssh")] = True
            self.guards[name].transports.append(
                {"name": "ssh", "label": "внутри SSH", "proto": "tcp", "port": 2222,
                 "service": "kalimera-transit-ssh.service"})
            self.servers[name] = world_base.FakeServer()
            self.serving = self.servers[name]
            guard.tick(self.guards[name], self.now)
        self.steps(12)
        for name in self.NAMES:
            self.passes[(name, "awg")] = False
        self.until(self.works("tls", *self.NAMES))
        self.steps(30)
        self.started = self.now

    def exit_accepts(self, name: str, transport: str, count: int) -> bool:
        return self.servers[name].packets_from_entry(*self.PORTS[transport], count) == "ACCEPT"

    def test_network_failure_does_not_move_the_paths_from_tls_to_ssh(self) -> None:
        for seconds in (70, 100, 200, 240):
            with self.subTest(outage=seconds):
                self.outage(seconds)
                self.steps(3)
                for name in self.NAMES:
                    self.assertEqual(self.entry(name)["fail"], 0, name)
                # Не дольше: через полчаса резерв сам проверит прямой транспорт.
                self.steps(10)
        for name in self.NAMES:
            self.assertEqual(self.transports_seen(name, self.started), ["tls"])
        self.assertIn("следующий транспорт ведёт на тот же адрес, туннель остаётся на прежнем", "\n".join(self.messages))

    def test_status_says_what_the_path_waits_for(self) -> None:
        self.entry_up = False
        state = self.steps(12)
        text = "\n".join(selector.status_lines(self.cfg, state, "auto", self.now))
        self.assertIn("адрес сервера тоже молчит, следующий транспорт ведёт на тот же адрес", " ".join(text.split()))

    def test_blocked_tls_gives_way_to_ssh_as_before(self) -> None:
        # Адрес отвечает, молчит только TLS: это блокировка, и третий транспорт нужен.
        self.passes[(PRIMARY, "tls")] = False
        took = self.until(self.works("ssh", PRIMARY))
        self.assertLessEqual(took, 240)

    def test_long_failure_that_ended_on_ssh_returns_to_tls_at_the_planned_retest(self) -> None:
        for name in self.NAMES:
            self.passes[(name, "tls")] = False
        self.until(self.works("ssh", *self.NAMES))
        for name in self.NAMES:
            self.passes[(name, "tls")] = True
        self.until(self.works("tls", *self.NAMES), limit=2 * 24 * 360)


class DrillTests(ThreeTransportsCase):
    def drill(self, transport: str = "") -> int:
        self.reach[PRIMARY] = self.reach[STANDBY_PATH] = 3
        self.now += 10
        with mock.patch("builtins.print") as printed, mock.patch("sys.stderr"), \
                mock.patch.object(selector.time, "time", return_value=self.now):
            code = selector.command_transport_drill(
                self.cfg, mock.Mock(path=STANDBY_PATH, minutes=5, transport=transport))
        self.said = printed.call_args.args[0]
        return code

    def test_drill_names_the_transport(self) -> None:
        self.steps(3)
        self.assertEqual(self.drill("ssh"), 0)
        self.assertIn("путь ответит внутри SSH", self.said)
        self.assertEqual(self.transport(STANDBY_PATH), "ssh")
        # Учение держит выбранный транспорт, даже если он не отвечает.
        self.passes[(STANDBY_PATH, "ssh")] = False
        state = self.steps(20)
        self.assertEqual(state["paths"][STANDBY_PATH]["transport"], "ssh")
        self.until(lambda current: current["paths"][STANDBY_PATH]["transport"] == "awg")
        self.assertEqual(self.steps(2)["active"], PRIMARY)
        self.assertEqual(self.notices, [])

    def test_drill_without_a_name_checks_tls_as_before(self) -> None:
        self.steps(3)
        self.assertEqual(self.drill(), 0)
        self.assertIn("путь ответит внутри TLS", self.said)
        self.assertEqual(self.transport(STANDBY_PATH), "tls")

    def test_drill_of_a_transport_that_is_off_is_refused(self) -> None:
        for path in self.document["paths"]:
            path["transports"].pop()
        self.cfg = selector.Config(self.document)
        self.steps(3)
        self.assertEqual(self.drill("ssh"), 1)
        self.assertIn("--enable-ssh-transport", self.said)
        self.assertEqual(self.transport(STANDBY_PATH), "awg")


# --- Сторож на EXIT ---


def guard_document(enabled: bool = True) -> dict:
    return json.loads(render(
        ROOT / "roles" / "transit_tls" / "templates" / "guard-config.json.j2",
        **ssh_defaults(transit_ssh_enabled=enabled), security_interserver_peer_ipv4=guard_base.ENTRY,
        exit_wan_interface="eth0", exit_awg_interface="awg3", exit_awg_listen_port=443,
    ))


class GuardTests(guard_base.GuardCase):
    def setUp(self) -> None:
        super().setUp()
        document = guard_document()
        self.assertEqual(document["boot_grace_seconds"], 450)
        document.update(boot_grace_seconds=0, state_dir=str(self.dir / "run"), active_file=str(self.dir / "lib" / "active"))
        self.cfg = guard.Config(document)

    def opened(self) -> list[str]:
        ports = {"awg": ("udp", 443), "tls": ("tcp", 443), "ssh": ("tcp", 2222)}
        return [name for name, (proto, port) in ports.items()
                if self.server.packets_from_entry(proto, port, 0) == "ACCEPT"]

    def wait_for(self, name: str, port: int) -> None:
        for _ in range(12):
            self.server.packets_from_entry("tcp", port)
            self.tick()
            self.assertEqual(len(self.opened()), 1, "открыт ровно один")
        self.assertEqual(self.opened(), [name])

    def test_one_transport_of_three_is_open_and_only_its_unit_runs(self) -> None:
        self.healthy_ticks(3)
        self.assertEqual((self.opened(), self.server.running), (["awg"], set()))
        self.wait_for("tls", 443)
        self.assertEqual(self.server.running, {"kalimera-transit-tls.service"})
        self.wait_for("ssh", 2222)
        # Сторож ведёт сокет: он слушает порт, sshd и приёмник следуют за ним.
        self.assertEqual(self.server.running, {SOCKET})

    def test_disabled_transport_leaves_the_settings_as_they_were(self) -> None:
        document = guard_document(False)
        self.assertEqual([item["name"] for item in document["transports"]], ["awg", "tls"])
        self.assertEqual(document["boot_grace_seconds"], 300)

    def test_transport_switched_off_while_open_gives_way_to_the_direct_one(self) -> None:
        self.wait_for("ssh", 2222)
        document = {**guard_document(False), "boot_grace_seconds": 0,
                    "state_dir": str(self.dir / "run"), "active_file": str(self.dir / "lib" / "active")}
        self.cfg = guard.Config(document)
        self.tick()
        self.assertEqual(self.opened(), ["awg"])


# --- Установщик ---


class InstallerTests(TransportInstallerCase):
    def enable_ssh(self, port: int = 2222) -> bool:
        with mock.patch.object(deploy, "prompt_port", return_value=port), mock.patch.object(deploy, "ui_panel"), \
                mock.patch("builtins.print"):
            return deploy.enable_ssh_transport(self.production, self.vault_password)

    def disable_ssh(self, transport: str = "awg") -> bool:
        state_dir = self.root / "exit-path"
        state_dir.mkdir(exist_ok=True)
        (state_dir / "state.json").write_text(json.dumps({"paths": {"primary": {"transport": transport}}}), encoding="utf-8")
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_exit_path_state_dir"] = str(state_dir)
        deploy.yaml_write(self.entry_path, entry)
        with mock.patch.object(deploy, "prompt_bool", return_value=True), mock.patch("builtins.print"):
            return deploy.disable_ssh_transport(self.production, self.vault_password)

    def material(self) -> dict:
        return read_vault(self.vault_path)["vault_transit_tls"]

    def test_transport_needs_the_fallback_one(self) -> None:
        self.enable()
        with self.assertRaises(SystemExit) as stopped:
            self.enable_ssh()
        self.assertIn("--enable-fallback-transport", str(stopped.exception.code))
        self.assertNotIn("transit_ssh_enabled", deploy.load_yaml(self.all_path))

    def test_every_exit_gets_its_own_keys_and_keeps_the_certificate(self) -> None:
        self.enable()
        self.enable_transport()
        before = self.material()
        self.assertTrue(self.enable_ssh())
        settings = deploy.load_yaml(self.all_path)
        self.assertEqual((settings["transit_ssh_enabled"], settings["transit_ssh_port"]), (True, 2222))
        after, seen = self.material(), set()
        self.assertEqual(set(after), {"exit-managed", STANDBY})
        for host, values in after.items():
            for key, value in before[host].items():
                self.assertEqual(values[key], value, f"{host}: {key}")
            for owner in ("host", "client"):
                private = serialization.load_ssh_private_key(values[f"ssh_{owner}_key"].encode(), password=None)
                public = private.public_key().public_bytes(
                    serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
                self.assertEqual(values[f"ssh_{owner}_public"], public)
                seen.add(public)
        self.assertEqual(len(seen), 4)
        self.assertFalse(self.enable_ssh())
        self.assertEqual(self.material(), after)

    def test_port_that_would_lock_the_server_is_refused(self) -> None:
        self.enable()
        self.enable_transport()
        hosts = self.exit_hosts()
        for port in (22, int(hosts["exit-managed"]["ssh_listen_port"]), 443, 4434):
            with self.subTest(port=port), self.assertRaises(SystemExit):
                self.enable_ssh(port)
        self.assertNotIn("transit_ssh_enabled", deploy.load_yaml(self.all_path))
        # И наоборот: SSH нового сервера не может занять порт транспорта.
        settings = {"transit_ssh_enabled": True, "transit_ssh_port": 2222}
        self.assertIn("третьего транспорта", deploy.exit_ssh_port_problem(settings, 22, 2222, "нового EXIT"))
        self.assertEqual(deploy.exit_ssh_port_problem(settings, 22, 56777, "нового EXIT"), "")

    def test_new_server_gets_ssh_keys_only_when_the_transport_is_on(self) -> None:
        self.assertEqual(set(deploy.transit_material("st-4k7m2x.example.com", {})), {"uuid", "certificate", "private_key"})
        first, second = (deploy.transit_material("st-4k7m2x.example.com", {"transit_ssh_enabled": True}) for _ in range(2))
        self.assertEqual(len(first), 7)
        self.assertNotEqual(first["ssh_host_public"], second["ssh_host_public"])
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        # Замена, третий EXIT и включение: ключи сервера создаёт одна функция.
        self.assertEqual(source.count("= transit_material("), 3)
        self.assertEqual(source.count("transit_tls_certificate("), 2)

    def test_disable_keeps_tls_and_is_refused_while_ssh_carries_the_tunnel(self) -> None:
        self.enable()
        self.enable_transport()
        self.enable_ssh()
        with self.assertRaises(SystemExit) as stopped:
            self.disable_ssh("ssh")
        self.assertIn("exit-path retest", str(stopped.exception.code))
        self.assertTrue(self.disable_ssh("tls"), "туннель внутри TLS выключению SSH не мешает")
        settings = deploy.load_yaml(self.all_path)
        self.assertEqual((settings["transit_tls_enabled"], settings.get("transit_ssh_enabled")), (True, None))
        for values in self.material().values():
            self.assertEqual(set(values), {"uuid", "certificate", "private_key"})
        self.assertFalse(self.disable_ssh())

    def test_disabling_the_fallback_transport_takes_ssh_with_it(self) -> None:
        self.enable()
        self.enable_transport()
        self.enable_ssh()
        self.assertTrue(self.disable_transport())
        settings = deploy.load_yaml(self.all_path)
        for key in ("transit_tls_enabled", "transit_ssh_enabled", "transit_ssh_port"):
            self.assertNotIn(key, settings)

    def test_gateway_and_help_know_the_commands(self) -> None:
        gateway = (ROOT / "roles/security/templates/kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'--resume --enable-ssh-transport'|'--resume --disable-ssh-transport'|", gateway)
        titles = deploy.FEATURE_TITLES
        self.assertEqual(titles["ssh-transport"], "третий транспорт туннеля (SSH)")
        flags = [item.flag for item in deploy.FEATURE_SWITCHES]
        self.assertLess(flags.index("--disable-ssh-transport"), flags.index("--disable-fallback-transport"))
        self.assertLess(flags.index("--enable-fallback-transport"), flags.index("--enable-ssh-transport"))


# --- Роль ---


def directives(text: str) -> dict[str, str]:
    rows = (line.split(None, 1) for line in text.splitlines() if line.strip() and not line.startswith("#"))
    return {row[0]: row[1] for row in rows}


class RoleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))

    def unit(self, name: str, **changes: object) -> str:
        return render(TEMPLATES / f"{name}.j2", **ssh_defaults(**changes))

    def test_separate_sshd_gives_nothing_but_the_tunnel(self) -> None:
        found = directives(render(TEMPLATES / "sshd_config.j2", **ssh_defaults()))
        expected = {"Port": "2222", "AllowUsers": "kalimera-transit", "MaxSessions": "0", "PermitTTY": "no",
                    "AllowTcpForwarding": "local", "PermitOpen": "127.0.0.1:20450", "PermitListen": "none",
                    "AllowStreamLocalForwarding": "no", "AllowAgentForwarding": "no", "X11Forwarding": "no",
                    "PermitTunnel": "no", "PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no",
                    "AuthenticationMethods": "publickey", "UsePAM": "no", "LogLevel": "ERROR"}
        self.assertEqual({key: found.get(key) for key in expected}, expected)
        # Основной sshd прежний: перенаправление портов в нём запрещено.
        main = (ROOT / "roles/security/templates/sshd-awg.conf.j2").read_text(encoding="utf-8")
        self.assertIn("\nDisableForwarding yes\n", main)
        self.assertNotIn("transit_ssh", main)
        key = next(task for task in self.tasks if task["name"] == "Открытый ключ ENTRY для третьего транспорта")
        self.assertTrue(key["ansible.builtin.copy"]["content"].startswith("restrict,port-forwarding,permitopen="))

    def test_nothing_starts_at_boot_and_sshd_has_no_rights(self) -> None:
        for name in ("kalimera-transit-ssh.socket", "kalimera-transit-ssh.service", "kalimera-transit-ssh-relay.service",
                     "kalimera-transit-ssh@.service", "kalimera-transit-ssh-link@.service"):
            text = self.unit(name) + "\n"
            self.assertNotIn("[Install]", text, name)
            if name.endswith(".service"):
                self.assertIn("\nCapabilityBoundingSet=\n", text, name)
                self.assertIn("\nNoNewPrivileges=true\n", text, name)
                self.assertRegex(text, r"\nUser=(kalimera-transit|sing-box)\n", name)
                self.assertIn("StartLimitIntervalSec=0", text.split("[Service]")[0], name)
        # Без NoDelay неполный пакет к ENTRY ждал бы до 40 мс: на стенде 8 Мбит/с вместо 66.
        socket_unit = self.unit("kalimera-transit-ssh.socket")
        self.assertIn("\nNoDelay=true\n", socket_unit)
        self.assertIn("\nListenStream=0.0.0.0:2222\n", socket_unit)
        for name in ("kalimera-transit-ssh.service", "kalimera-transit-ssh-relay.service"):
            self.assertIn(f"\nPartOf={SOCKET}\n", self.unit(name))
        self.assertIn("\nPartOf=kalimera-transit-ssh@%i.service\n", self.unit("kalimera-transit-ssh-link@.service"))

    def test_keys_are_read_from_the_protected_storage(self) -> None:
        for name, credential in (("kalimera-transit-ssh.service", "host.key:{}/transit-ssh-host.key"),
                                 ("kalimera-transit-ssh-relay.service", "transit.json:{}/transit-ssh-server.json"),
                                 ("kalimera-transit-ssh@.service", "transit.json:{}/transit-ssh-%i.json"),
                                 ("kalimera-transit-ssh-link@.service", "client.key:{}/transit-ssh-%i.key")):
            plain, sealed = self.unit(name), self.unit(name, runtime_secrets_enabled=True)
            self.assertIn("LoadCredential=" + credential.format("/etc/sing-box") + "\n", plain)
            self.assertIn("LoadCredential=" + credential.format("/run/kalimera-secrets/sing-box") + "\n", sealed)
            self.assertIn("Requires=kalimera-secrets-unlock.service", sealed)

    def test_role_never_starts_a_transport(self) -> None:
        handlers = yaml.safe_load((ROLE / "handlers" / "main.yml").read_text(encoding="utf-8"))
        for item in handlers:
            command = (item.get("ansible.builtin.command") or {}).get("argv")
            if command:
                self.assertEqual(command[:2], ["/usr/bin/systemctl", "try-restart"], item["name"])
        for task in self.tasks:
            unit = task.get("ansible.builtin.systemd_service") or {}
            self.assertIn(unit.get("state"), (None, "stopped"), task["name"])
            self.assertNotIn("enabled", unit, task["name"])

    def test_secrets_are_never_shown_and_everything_installed_is_removed(self) -> None:
        installed: dict[str, set] = {"entry": set(), "exit": set()}
        removed: dict[str, set] = {"entry": set(), "exit": set()}

        def names(value: str, items: list) -> set:
            found = set()
            for item in items or [None]:
                if isinstance(item, str):
                    item = environment().from_string(item).render(**ssh_defaults())
                elif isinstance(item, dict):
                    item = {key: environment().from_string(text).render(**ssh_defaults()) for key, text in item.items()}
                for path in ("primary", "standby", "third"):
                    found.add(environment().from_string(value).render(
                        **ssh_defaults(), item=item, transit_ssh_path={"name": path}))
            return found

        for task in self.tasks:
            text = yaml.safe_dump(task, allow_unicode=True)
            if re.search(r"vault_transit_tls\[[^]]+\]\.(uuid|ssh_\w+_key)|client_key", text):
                self.assertIs(task.get("no_log"), True, task["name"])
            when = task.get("when", [])
            when = [when] if isinstance(when, str) else when
            role = "exit" if "awg_node_role == 'exit'" in when else "entry"
            loop = task.get("loop") if isinstance(task.get("loop"), list) else []
            module = task.get("ansible.builtin.copy") or task.get("ansible.builtin.template")
            if module and not str(module["dest"]).startswith("/run/"):
                installed[role] |= names(module["dest"], loop)
            gone = task.get("ansible.builtin.file") or {}
            if gone.get("state") == "absent" and "not (transit_ssh_enabled | bool)" in when:
                removed[role] |= names(gone["path"], loop)
        for role, paths in installed.items():
            self.assertGreater(len(paths), 4)
            left = {path for path in paths - removed[role] if str(Path(path).parent.as_posix()) not in removed[role]}
            self.assertEqual(left, set(), role)

    def test_role_follows_the_fallback_transport_everywhere(self) -> None:
        for name in ("site.yml", "entry.yml", "exit.yml"):
            roles = re.findall(r"- role: (\w+)", (ROOT / "playbooks" / name).read_text(encoding="utf-8"))
            for index, role in enumerate(roles):
                self.assertEqual(role == "transit_tls", index + 1 < len(roles) and roles[index + 1] == "transit_ssh", name)

    def test_selector_settings_end_with_ssh(self) -> None:
        selector_role = ROOT / "roles" / "entry_exit_path"
        defaults = yaml.safe_load((selector_role / "defaults" / "main.yml").read_text(encoding="utf-8"))
        values = {key: value for key, value in defaults.items() if "{{" not in str(value)}
        values.update(
            entry_exit_interface="awg3", entry_exit_tunnel_address="10.77.0.2/32", awg3_peer_tunnel_address="10.77.0.1",
            entry_standby_exit_interface="awg4", entry_standby_exit_tunnel_address="10.78.0.2/32",
            entry_standby_exit_peer_tunnel_address="10.78.0.1", entry_exit_table=100,
            security_interserver_peer_ipv4="192.0.2.20", entry_exit_endpoint="192.0.2.20:443",
            entry_standby_exit_public_ipv4="198.51.100.7", entry_standby_exit_endpoint="198.51.100.7:443",
            transit_tls_enabled=True)
        template = selector_role / "templates" / "config.json.j2"
        plain = json.loads(render(template, **values))
        document = json.loads(render(template, transit_ssh_enabled=True, **values))
        for index, path in enumerate(document["paths"]):
            self.assertEqual(path["transports"].pop(), {
                "name": "ssh", "label": "внутри SSH", "endpoint": f"127.0.0.1:{20446 + index}",
                "service": f"kalimera-transit-ssh@{path['name']}.service"})
        self.assertEqual(document, plain)


# --- Настоящие программы ---


def free_port(kind: int = socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(os.environ.get("KALIMERA_TEST_SING_BOX") and shutil.which("ssh") and Path("/usr/sbin/sshd").exists(),
                     "нужны ssh, sshd и KALIMERA_TEST_SING_BOX")
class RealChainTests(TransportInstallerCase):
    """UDP проходит через ssh и sshd с настройками роли; sshd работает от текущего пользователя."""

    def start(self, *argv: object) -> subprocess.Popen:
        process = subprocess.Popen([str(item) for item in argv], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process

    def put(self, name: str, text: str) -> Path:
        path = self.stand / name
        path.write_text(text.strip() + "\n", encoding="utf-8", newline="\n")
        path.chmod(0o600)
        return path

    def ask(self, port: int, data: bytes, seconds: float) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.connect(("127.0.0.1", port))
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                try:
                    sock.send(data)
                    return sock.recv(4000)
                except OSError:
                    time.sleep(0.1)
        return b""

    def test_tunnel_packets_pass_and_nothing_else_does(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("sshd от root здесь не проверяется")
        self.stand = self.root / "stand"
        self.stand.mkdir(mode=0o755)
        sing_box = os.environ["KALIMERA_TEST_SING_BOX"].split(":")[0]
        echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        echo.bind(("127.0.0.1", 0))
        self.addCleanup(echo.close)

        def answer() -> None:
            while True:
                try:
                    data, peer = echo.recvfrom(4000)
                    echo.sendto(data, peer)
                except OSError:
                    return

        threading.Thread(target=answer, daemon=True).start()
        material = deploy.transit_material("st-4k7m2x.example.com", {"transit_ssh_enabled": True})
        awg, udp, link = echo.getsockname()[1], free_port(socket.SOCK_DGRAM), free_port()
        values = ssh_defaults(transit_ssh_port=free_port(), transit_ssh_relay_port=free_port(),
                              transit_ssh_user=getpass.getuser(), transit_ssh_config_dir=str(self.stand),
                              exit_awg_listen_port=awg, transit_ssh_material=material)
        path = {"name": "primary", "address": "127.0.0.1", "awg_port": awg, "local_port": udp, "link_port": link,
                "uuid": material["uuid"]}
        self.put("known_hosts", f"transit-primary {material['ssh_host_public']}")
        self.put("authorized_keys", f"restrict,port-forwarding,permitopen=\"127.0.0.1:{values['transit_ssh_relay_port']}\" "
                                    f"{material['ssh_client_public']}")
        host_key, client_key = self.put("host.key", material["ssh_host_key"]), self.put("client.key", material["ssh_client_key"])
        settings = self.put("sshd_config", render(TEMPLATES / "sshd_config.j2", **values))
        link_settings = self.put("primary.conf", render(TEMPLATES / "link.conf.j2", transit_ssh_path=path, **values))
        self.start(sing_box, "-D", self.stand, "-c",
                   self.put("server.json", render(TEMPLATES / "relay-server.json.j2", **values)), "run")
        self.start("/usr/sbin/sshd", "-D", "-e", "-o", "StrictModes=no", "-f", settings, "-h", host_key)
        time.sleep(1)
        self.start("ssh", "-F", link_settings, "-i", client_key, "exit")
        self.start(sing_box, "-D", self.stand, "-c",
                   self.put("client.json", render(TEMPLATES / "client.json.j2", transit_ssh_path=path, **values)), "run")
        self.assertEqual(self.ask(udp, b"first", 20), b"first")
        for size in (148, 1280, 1420):
            data = os.urandom(size)
            self.assertEqual(self.ask(udp, data, 3), data, size)

        # Тем же ключом: команда, чужой порт и обратный порт не проходят.
        base = ["ssh", "-F", str(link_settings), "-i", str(client_key), "-o", "ClearAllForwardings=yes"]
        command = subprocess.run([*base, "-o", "SessionType=default", "exit", "id"], capture_output=True, text=True, timeout=15)
        self.assertNotEqual(command.returncode, 0)
        self.assertEqual(command.stdout, "")
        stranger = subprocess.run([*base, "-W", f"127.0.0.1:{values['transit_ssh_port']}", "exit"],
                                  input="", capture_output=True, text=True, timeout=15)
        self.assertNotIn("SSH-2.0", stranger.stdout)


if __name__ == "__main__":
    unittest.main()
