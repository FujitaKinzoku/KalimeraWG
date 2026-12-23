"""Неиспользуемые порты VPN закрыты, а клиент установки управляется как остальные.

Требования владельца:

1. Внешний порт профиля открыт, только пока у профиля есть клиенты. Профили old
   и mobile/AWG3+ и раньше выключались вместе с последним клиентом; у основного
   профиля порт оставался открытым всегда.
2. Клиент, созданный установщиком, был пиром inventory: vpn-user показывал его в
   списке, но не мог ни выдать его конфиг, ни удалить. Теперь он один раз
   передаётся команде vpn-user.

Команды vpn-user и awg-client-port формируются из шаблонов и выполняются в bash
с подставными ufw, iptables, awg и systemctl: видно, какие правила остаются после
создания и удаления клиентов. Задачи роли выполняет настоящий ansible-playbook
на локальном каталоге. Перенос клиента в установщике проверяется на настоящем
Ansible Vault.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from test_one_run_install import EVERYTHING, NOTHING, WizardCase
from test_selective_proxy import ShellCase, render
from test_standby_exit import InstallerCase, deploy, read_vault, write_vault

ROOT = Path(__file__).parents[1]
CLIENT_PORT = ROOT / "roles" / "operations" / "templates" / "awg-client-port.sh.j2"
VPN_USER = ROOT / "roles" / "operations" / "templates" / "vpn-user.sh.j2"
PROFILE_PARAMS = ROOT / "roles" / "operations" / "templates" / "client-profile.params.j2"
INITIAL_CLIENTS = ROOT / "roles" / "entry" / "tasks" / "initial_clients.yml"
ENTRY_TASKS = ROOT / "roles" / "entry" / "tasks" / "main.yml"
SECURITY_TASKS = ROOT / "roles" / "security" / "tasks" / "main.yml"
OPERATIONS_TASKS = ROOT / "roles" / "operations" / "tasks" / "main.yml"
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
SELF_HEAL = ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2"

FAKE_TOOL = r"""#!/usr/bin/env bash
# Подставная команда: записывает вызов и ведёт правила UFW в файле.
state={state}
name="$(basename "$0")"
printf '%s %s\n' "$name" "$*" >>"$state/calls.log"
rules="$state/ufw.rules"
case "$name" in
    ufw)
        if [[ "${{1:-}}" == allow ]]; then
            # ufw allow in on WAN proto udp to any port PORT comment TEXT
            line="$4 $6 ${{10}}"
            grep -Fxq "$line" "$rules" 2>/dev/null || echo "$line" >>"$rules"
        elif [[ "${{1:-}}" == --force && "${{2:-}}" == delete ]]; then
            # ufw --force delete allow in on WAN proto udp to any port PORT
            line="$6 $8 ${{12}}"
            if [[ -f "$rules" ]]; then
                grep -Fxv "$line" "$rules" >"$rules.new" || true
                mv "$rules.new" "$rules"
            fi
        elif [[ "${{1:-}}" == status ]]; then
            echo 'Status: active'
            [[ ! -f "$rules" ]] || cat "$rules"
        fi
        ;;
    iptables)
        # iptables -w 10 -C ufw-user-input -i WAN -p udp --dport PORT -j ACCEPT
        if [[ " $* " == *" -C ufw-user-input "* ]]; then
            grep -Fxq "$6 $8 ${{10}}" "$rules" 2>/dev/null || exit 1
        fi
        ;;
    awg)
        case "${{1:-}}" in
            genkey|genpsk) head -c 32 /dev/urandom | base64 ;;
            pubkey)
                python3 -c 'import base64, hashlib, sys
print(base64.b64encode(hashlib.sha256(sys.stdin.buffer.read()).digest()).decode())'
                ;;
            show)
                case "${{3:-}}" in
                    public-key) printf '%s' 'server-public-key-fixture-000000' | base64 ;;
                    peers) [[ ! -f "$state/peers-$2" ]] || cat "$state/peers-$2" ;;
                esac
                ;;
        esac
        ;;
    systemctl)
        case "${{1:-}}" in
            is-active)
                shift
                [[ "${{1:-}}" != --quiet ]] || shift
                [[ -e "$state/active-$1" ]] || exit 3
                ;;
            restart) [[ ! -e "$state/apply-fails" ]] || exit 1 ;;
        esac
        ;;
esac
"""


def key(label: str) -> str:
    """Ключ AmneziaWG из 32 байт, выводимых из подписи: 43 знака и знак равенства."""
    return base64.b64encode(hashlib.sha256(label.encode()).digest()).decode()


def write_profile_params(directory: Path, **variables) -> None:
    """Файлы параметров профилей в том виде, в каком их ставит роль operations."""
    directory.mkdir(parents=True, exist_ok=True)
    profiles = ["standard"]
    if variables.get("entry_legacy_client_available"):
        profiles.append("old")
    if variables.get("entry_mobile_client_available"):
        profiles.append("mobile")
    for profile in profiles:
        path = directory / f"{profile}.params"
        path.write_text(render(PROFILE_PARAMS, client_profile=profile, **variables), encoding="utf-8")
        path.chmod(0o600)


class PortCase(ShellCase):
    """ENTRY в каталоге: vpn-user и awg-client-port с подставными командами системы."""

    def setUp(self) -> None:
        super().setUp()
        self.peers = {name: self.dir / "peers" / name for name in ("main", "legacy", "mobile")}
        self.output = self.dir / "clients"
        self.conf = self.dir / "conf"
        self.backups = self.dir / "backups"
        for directory in (*self.peers.values(), self.output, self.conf, self.backups):
            directory.mkdir(parents=True)
        for name in ("ufw", "iptables", "awg", "systemctl", "ip", "kalimera-secretctl", "awg-old", "awg-mobile"):
            tool = self.fakebin / name
            tool.write_text(FAKE_TOOL.format(state=shlex.quote(str(self.dir))), encoding="utf-8")
            tool.chmod(0o755)
        self.rules = self.dir / "ufw.rules"
        self.marker = self.dir / "ufw-policy.sha256"
        self.marker.write_text("fingerprint|" + "0" * 64 + "\n", encoding="utf-8")
        common = {
            "entry_client_interface": "awg0",
            "entry_awg0_listen_port": 443,
            "awg_local_peer_dir": str(self.peers["main"]),
            "entry_wan_interface": "eth0",
            "security_ufw_policy_marker": str(self.marker),
        }
        self.port = self.install("awg-client-port", self.local(render(CLIENT_PORT, **common)))
        # Параметры маскировки профилей vpn-user читает из файлов рядом с peer-файлами
        # (в хранилище секретов): их ставит роль operations перед самой программой.
        self.profile_params = self.dir / "peers" / "client-profiles"
        self.vpn_settings = {
            **common,
            "awg_client_output_dir": str(self.output),
            "awg_client_port_path": str(self.port),
            "awg_client_profile_dir": str(self.profile_params),
            "runtime_secrets_enabled": True,
            "runtime_secrets_ctl_path": str(self.fakebin / "kalimera-secretctl"),
            "entry_awg0_obfuscation": deploy.awg_server_obfuscation(),
            "entry_awg_client_default_profile": "balanced",
            "entry_client_subnet": "10.66.0.0/24",
            "entry_client_listen_address": "10.66.0.1",
            "entry_public_endpoint": "entry.example",
            "entry_awg_client_mtu": 1320,
            "entry_legacy_client_available": True,
            "awg_legacy_local_peer_dir": str(self.peers["legacy"]),
            "entry_legacy_client_interface": "awg-old",
            "entry_legacy_awg_obfuscation": deploy.awg_legacy_server_obfuscation(),
            "entry_legacy_client_subnet": "10.67.0.0/24",
            "entry_legacy_client_listen_address": "10.67.0.1",
            "entry_legacy_client_listen_port": 39744,
            "entry_legacy_client_mtu": 1240,
            "entry_mobile_client_available": True,
            "awg_mobile_local_peer_dir": str(self.peers["mobile"]),
            "entry_mobile_client_interface": "awg-mobile",
            "awg3_mobile_config_path": str(self.conf / "awg-mobile.conf"),
            "awg3_mobile_tools_binary_path": str(self.fakebin / "awg"),
            "awg3_mobile_service_name": "awg-quick@awg-mobile.service",
            "entry_mobile_awg_obfuscation": deploy.awg_mobile_awg3_obfuscation(),
            "entry_mobile_client_subnet": "10.68.0.0/24",
            "entry_mobile_client_listen_address": "10.68.0.1",
            "entry_mobile_client_listen_port": 8443,
            "entry_mobile_client_mtu": 1320,
            "vault_awg_entry_mobile_header_protection_key": key("header"),
            "awg3_mobile_persistent_keepalive": "22-30",
            "awg3_mobile_content_padding_addition": "10-100",
            "awg3_mobile_rekey_after_time": "120-180",
            "awg3_mobile_rekey_timeout": "5-8",
            "awg3_mobile_reject_after_time": "180-240",
            "awg3_mobile_keepalive_timeout": "10-15",
            "awg3_mobile_max_handshake_attempts": "18-24",
            "awg3_mobile_random_trailers": True,
            "awg3_mobile_disable_cookies": True,
        }
        write_profile_params(self.profile_params, **self.vpn_settings)
        self.vpn = self.install("vpn-user", self.local(render(VPN_USER, **self.vpn_settings)))

    def local(self, text: str) -> str:
        """Пути системы в тексте программы ведут во временный каталог."""
        return (
            text.replace("/etc/amnezia/amneziawg", str(self.conf))
            .replace("/usr/local/sbin/", f"{self.fakebin}/")
            .replace("/usr/bin/awg", str(self.fakebin / "awg"))
            .replace("/root/config-backups", str(self.backups))
        )

    def port_open(self, port: int = 443) -> bool:
        return self.rules.is_file() and f"eth0 udp {port}" in self.rules.read_text(encoding="utf-8").splitlines()

    def open_port(self, port: int = 443) -> None:
        with self.rules.open("a", encoding="utf-8") as handle:
            handle.write(f"eth0 udp {port}\n")

    def add_peer(self, kind: str, name: str, address: str = "10.66.0.9/32", config: bool = True) -> None:
        self.peers[kind].joinpath(f"{name}.peer").write_text(
            f"{key(name)}\n{key(name + '-psk')}\n{address}\nbalanced\n", encoding="utf-8"
        )
        if config:
            self.output.joinpath(f"{name}.conf").write_text(
                f"[Interface]\nPrivateKey = {key(name + '-private')}\nMTU = 1320\n", encoding="utf-8"
            )

    def marker_matches_rules(self) -> bool:
        status = "Status: active" + (
            "\n" + self.rules.read_text(encoding="utf-8").rstrip("\n") if self.rules.is_file() else ""
        )
        status = status.rstrip("\n")
        return self.marker.read_text(encoding="utf-8") == (
            "fingerprint|" + hashlib.sha256(status.encode()).hexdigest() + "\n"
        )

    def vpn_user(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return self.execute(self.vpn, *arguments)

    def client_port(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return self.execute(self.port, *arguments)


class ClientPortCommandTests(PortCase):
    def test_port_without_clients_is_closed_and_the_snapshot_follows(self) -> None:
        self.open_port()
        result = self.client_port("sync")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.port_open())
        self.assertIn("Внешний UDP/443 закрыт: клиентов основного профиля нет.", result.stdout)
        # awg-health сверяет правила с этим отпечатком: без обновления закрытый порт
        # выглядел бы посторонним изменением политики UFW.
        self.assertTrue(self.marker_matches_rules())
        self.assertEqual(self.client_port("check").returncode, 0)

    def test_port_opens_for_the_first_client(self) -> None:
        self.add_peer("main", "laptop")
        result = self.client_port("sync")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.port_open())
        self.assertIn("Внешний UDP/443 открыт: у основного профиля есть клиенты.", result.stdout)
        self.assertIn("ufw allow in on eth0 proto udp to any port 443 comment Клиенты AmneziaWG", self.calls.read_text())
        self.assertTrue(self.marker_matches_rules())

    def test_consistent_state_is_left_alone(self) -> None:
        before = self.marker.read_text(encoding="utf-8")
        self.assertEqual(self.client_port("sync").stdout, "")
        self.add_peer("main", "laptop")
        self.open_port()
        self.assertEqual(self.client_port("sync").stdout, "")
        self.assertEqual(self.call_lines("ufw "), [])
        self.assertEqual(self.marker.read_text(encoding="utf-8"), before)

    def test_peer_written_into_the_interface_config_also_keeps_the_port(self) -> None:
        # Пир, заданный в inventory вручную, остаётся в конфигурации интерфейса.
        (self.conf / "awg0.conf").write_text(
            "[Interface]\nListenPort = 443\n\n[Peer]\n#_Name = manual\nPublicKey = x\n", encoding="utf-8"
        )
        self.client_port("sync")
        self.assertTrue(self.port_open())
        self.assertIn("клиентов: 1", self.client_port("status").stdout)

    def test_check_names_a_mismatch_in_both_directions(self) -> None:
        self.assertEqual(self.client_port("check").returncode, 0)
        self.open_port()
        self.assertNotEqual(self.client_port("check").returncode, 0)
        self.add_peer("main", "laptop")
        self.assertEqual(self.client_port("check").returncode, 0)
        self.rules.unlink()
        self.assertNotEqual(self.client_port("check").returncode, 0)

    def test_status_names_port_state_and_client_count(self) -> None:
        self.assertEqual(
            self.client_port("status").stdout, "Клиентский интерфейс awg0: внешний UDP/443 закрыт; клиентов: 0\n"
        )
        self.add_peer("main", "laptop")
        self.add_peer("main", "phone")
        self.client_port("sync")
        self.assertEqual(
            self.client_port().stdout, "Клиентский интерфейс awg0: внешний UDP/443 открыт; клиентов: 2\n"
        )

    def test_missing_snapshot_does_not_stop_the_command(self) -> None:
        self.marker.unlink()
        self.add_peer("main", "laptop")
        self.assertEqual(self.client_port("sync").returncode, 0)
        self.assertTrue(self.port_open())
        self.assertFalse(self.marker.exists())

    def test_other_ports_of_the_firewall_are_not_touched(self) -> None:
        self.open_port(8443)
        self.open_port()
        self.client_port("sync")
        self.assertTrue(self.port_open(8443))
        self.assertFalse(self.port_open())

    def test_unknown_arguments_are_refused(self) -> None:
        for arguments in (("open",), ("sync", "now"), ("check", "x")):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.client_port(*arguments).returncode, 2)
        self.assertEqual(self.call_lines("ufw "), [])


class VpnUserPortTests(PortCase):
    def test_first_client_of_the_main_profile_opens_its_port(self) -> None:
        self.assertFalse(self.port_open())
        result = self.vpn_user("laptop", "balanced")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.port_open())
        self.assertTrue((self.peers["main"] / "laptop.peer").is_file())
        self.assertIn("Внешний UDP/443 открыт", result.stdout)
        self.assertTrue(self.marker_matches_rules())
        # Сохранение в зашифрованное состояние идёт после открытия порта.
        calls = self.calls.read_text(encoding="utf-8").splitlines()
        sealed = max(index for index, line in enumerate(calls) if line.startswith("kalimera-secretctl seal"))
        opened = max(index for index, line in enumerate(calls) if line.startswith("ufw allow"))
        self.assertLess(opened, sealed)

    def test_second_client_changes_nothing_in_the_firewall(self) -> None:
        self.vpn_user("laptop", "balanced")
        self.calls.write_text("", encoding="utf-8")
        result = self.vpn_user("router", "masking")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.call_lines("ufw "), [])
        self.assertTrue(self.port_open())

    def test_port_closes_only_with_the_last_client(self) -> None:
        self.vpn_user("laptop", "balanced")
        self.vpn_user("router", "masking")
        first = self.vpn_user("delete", "laptop", "--yes")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue(self.port_open())
        last = self.vpn_user("delete", "router", "--yes")
        self.assertEqual(last.returncode, 0, last.stderr)
        self.assertFalse(self.port_open())
        self.assertIn("Внешний UDP/443 закрыт: клиентов основного профиля нет.", last.stdout)
        self.assertTrue(self.marker_matches_rules())
        # Интерфейс основного профиля не выключается: на его адресе слушает DNS ENTRY.
        self.assertEqual(self.call_lines("awg-old "), [])
        self.assertFalse(any("disable" in line for line in self.call_lines("systemctl ")))

    def test_mobile_and_old_clients_do_not_touch_the_main_port(self) -> None:
        mobile = self.vpn_user("phone", "mobile")
        self.assertEqual(mobile.returncode, 0, mobile.stderr)
        old = self.vpn_user("keenetic", "old")
        self.assertEqual(old.returncode, 0, old.stderr)
        self.assertFalse(self.port_open())
        self.assertEqual(self.call_lines("ufw "), [])
        # Интерфейсы этих профилей включаются своими командами вместе с первым клиентом.
        self.assertEqual(self.call_lines("awg-mobile "), ["awg-mobile on --allow-empty"])
        self.assertEqual(self.call_lines("awg-old "), ["awg-old on --allow-empty"])

    def test_last_mobile_client_switches_its_interface_off(self) -> None:
        self.add_peer("mobile", "phone", "10.68.0.2/32")
        result = self.vpn_user("delete", "phone", "--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.call_lines("awg-mobile "), ["awg-mobile off"])

    def test_client_that_could_not_be_created_does_not_leave_the_port_open(self) -> None:
        self.flag("apply-fails")
        result = self.vpn_user("laptop", "balanced")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.peers["main"] / "laptop.peer").exists())
        self.assertFalse(self.port_open())

    def test_cancelled_removal_keeps_the_port(self) -> None:
        self.vpn_user("laptop", "balanced")
        self.flag("apply-fails")
        result = self.vpn_user("delete", "laptop", "--yes")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.peers["main"] / "laptop.peer").is_file())
        self.assertTrue(self.port_open())

    def test_list_shows_which_ports_are_open_and_why(self) -> None:
        self.vpn_user("laptop", "balanced")
        self.add_peer("mobile", "phone", "10.68.0.2/32")
        self.add_peer("mobile", "tablet", "10.68.0.3/32")
        self.flag("active-awg-quick@awg-mobile.service")
        result = self.vpn_user("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        footer = lines[lines.index("Внешние порты (открыты, только пока у профиля есть клиенты):") + 1:]
        self.assertEqual(
            [" ".join(line.split()) for line in footer],
            [
                "основной профиль UDP/443 открыт клиентов: 1",
                "mobile/AWG3+ UDP/8443 открыт клиентов: 2",
                "old UDP/39744 закрыт клиентов: 0",
            ],
        )

    def test_list_names_a_port_that_does_not_match_the_clients(self) -> None:
        self.open_port()
        result = self.vpn_user("list")
        self.assertIn("не согласован: awg-health", result.stdout)

    def test_adopted_client_is_exported_and_removed_like_any_other(self) -> None:
        # Клиент установки после передачи - обычный peer-файл и конфигурация.
        self.add_peer("main", "user", "10.66.0.2/32")
        self.open_port()
        listed = self.vpn_user("list").stdout
        self.assertRegex(listed, r"(?m)^user\s+balanced\s+10\.66\.0\.2/32\s+local\s")
        exported = self.vpn_user("export", "user")
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertIn(f"PrivateKey = {key('user-private')}", exported.stdout)
        removed = self.vpn_user("delete", "user", "--yes")
        self.assertEqual(removed.returncode, 0, removed.stderr)
        self.assertFalse((self.peers["main"] / "user.peer").exists())
        self.assertFalse((self.output / "user.conf").exists())
        self.assertFalse(self.port_open())

    def test_client_without_a_saved_config_says_where_its_key_is(self) -> None:
        # Конфигурация клиента установки на управляющем узле не сохранилась.
        self.add_peer("main", "user", "10.66.0.2/32", config=False)
        result = self.vpn_user("export", "user")
        self.assertEqual(result.returncode, 1)
        self.assertIn("закрытый ключ есть только в файле, выданном при установке", result.stderr)
        self.assertIn("vpn-user delete user --yes", result.stderr)
        self.assertEqual(self.vpn_user("delete", "user", "--yes").returncode, 0)

    def test_peer_kept_in_the_inventory_is_explained(self) -> None:
        (self.conf / "awg0.conf").write_text(
            "[Interface]\n\n[Peer]\n#_Name = manual\nPublicKey = x\nAllowedIPs = 10.66.0.7/32\n", encoding="utf-8"
        )
        for command in (("export", "manual"), ("delete", "manual", "--yes")):
            with self.subTest(command=command):
                result = self.vpn_user(*command)
                self.assertEqual(result.returncode, 2)
                self.assertIn("kalimera-deploy --resume передаёт такого клиента команде vpn-user", result.stderr)


class AdoptionTests(InstallerCase):
    """Установщик: пир inventory становится записью о клиенте для vpn-user."""

    def setUp(self) -> None:
        super().setUp()
        self.clients = self.root / "state" / "clients"
        self.clients.mkdir(parents=True)
        entry = deploy.load_yaml(self.entry_path)
        entry.update(entry_awg_client_default_profile="masking")
        deploy.yaml_write(self.entry_path, entry)

    def peer(self, name: str, address: str = "10.66.0.2/32", **changes) -> dict:
        peer = {
            "name": name, "public_key": key(name), "preshared_key": key(name + "-psk"), "allowed_ips": [address],
        }
        peer.update(changes)
        return peer

    def set_vault(self, **values) -> None:
        vault = read_vault(self.vault_path)
        vault.update(values)
        write_vault(self.vault_path, vault)

    def saved_config(self, directory: Path, name: str, private: str | None = None) -> Path:
        path = directory / f"{name}.conf"
        path.write_text(
            f"[Interface]\nPrivateKey = {private or key(name + '-private')}\nMTU = 1380\n", encoding="utf-8"
        )
        return path

    def adopt(self) -> list[str]:
        with mock.patch("builtins.print") as printed:
            moved = deploy.adopt_inventory_clients(self.production, self.vault_password, self.clients)
        self.printed = " ".join(str(arg) for call in printed.call_args_list for arg in call.args)
        return moved

    def finish(self) -> list[str]:
        return deploy.finish_initial_clients(self.production, self.vault_password, self.clients)

    def test_client_of_each_profile_moves_out_of_the_peer_lists(self) -> None:
        config = self.saved_config(self.clients, "user")
        self.set_vault(
            vault_entry_client_peers=[self.peer("user")],
            vault_entry_legacy_client_peers=[self.peer("keenetic", "10.67.0.2/32")],
            vault_entry_mobile_client_peers=[self.peer("phone", "10.68.0.2/32")],
        )
        self.assertEqual(self.adopt(), ["user", "keenetic", "phone"])
        vault = read_vault(self.vault_path)
        for name in ("vault_entry_client_peers", "vault_entry_legacy_client_peers", "vault_entry_mobile_client_peers"):
            self.assertEqual(vault[name], [])
        records = {item["name"]: item for item in vault["vault_entry_initial_clients"]}
        self.assertEqual(
            records["user"],
            {
                "name": "user", "kind": "main", "profile": "masking", "public_key": key("user"),
                "preshared_key": key("user-psk"), "address": "10.66.0.2/32", "config_source": str(config),
            },
        )
        self.assertEqual((records["keenetic"]["kind"], records["keenetic"]["profile"]), ("legacy", "old"))
        self.assertEqual((records["phone"]["kind"], records["phone"]["profile"]), ("mobile", "mobile/AWG3+"))
        # Конфигурации этих клиентов на управляющем узле нет: клиент переносится без неё.
        self.assertEqual(records["phone"]["config_source"], "")
        self.assertIn("user, keenetic, phone", self.printed)
        self.assertIn("ключи и адрес не меняются", self.printed)

    def test_second_run_changes_nothing(self) -> None:
        self.set_vault(vault_entry_client_peers=[self.peer("user")])
        self.adopt()
        before = self.vault_path.read_bytes()
        self.assertEqual(self.adopt(), [])
        self.assertEqual(self.vault_path.read_bytes(), before)

    def test_peer_that_vpn_user_cannot_hold_stays_in_the_inventory(self) -> None:
        # vpn-user хранит клиента одним адресом /32 и обязательным PSK.
        odd = [
            self.peer("no-psk", preshared_key=""),
            self.peer("two-addresses", allowed_ips=["10.66.0.3/32", "10.66.0.4/32"]),
            self.peer("subnet", allowed_ips=["10.66.1.0/24"]),
            self.peer("bad name"),
            self.peer("bad-key", public_key="short"),
            "not-a-mapping",
        ]
        self.set_vault(vault_entry_client_peers=[*odd, self.peer("user")])
        self.assertEqual(self.adopt(), ["user"])
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_entry_client_peers"], odd)
        self.assertEqual([item["name"] for item in vault["vault_entry_initial_clients"]], ["user"])

    def test_cascade_without_inventory_clients_is_not_touched(self) -> None:
        self.set_vault(vault_entry_client_peers=[], vault_entry_mobile_client_peers=[])
        before = self.vault_path.read_bytes()
        self.assertEqual(self.adopt(), [])
        self.assertEqual(self.vault_path.read_bytes(), before)
        self.assertEqual(self.printed, "")

    def test_interface_configs_kept_by_hand_are_left_alone(self) -> None:
        # Пир остался бы в конфигурации интерфейса, и удалённый клиент вернулся бы.
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_manage_awg_configs"] = False
        deploy.yaml_write(self.entry_path, entry)
        self.set_vault(vault_entry_client_peers=[self.peer("user")])
        self.assertEqual(self.adopt(), [])
        self.assertNotIn("vault_entry_initial_clients", read_vault(self.vault_path))

    def test_record_leaves_the_vault_after_the_deploy_and_flags_are_cleared(self) -> None:
        entry = deploy.load_yaml(self.entry_path)
        entry.update(entry_mobile_client_enabled=True, entry_legacy_client_enabled=True)
        deploy.yaml_write(self.entry_path, entry)
        self.set_vault(vault_entry_mobile_client_peers=[self.peer("phone", "10.68.0.2/32")])
        self.adopt()
        self.assertEqual(self.finish(), ["phone"])
        vault = read_vault(self.vault_path)
        self.assertNotIn("vault_entry_initial_clients", vault)
        self.assertEqual(vault["vault_entry_mobile_client_peers"], [])
        entry = deploy.load_yaml(self.entry_path)
        # Иначе deploy заново включал бы профиль, последнего клиента которого удалили.
        self.assertIs(entry["entry_mobile_client_enabled"], False)
        self.assertIs(entry["entry_legacy_client_enabled"], False)
        self.assertEqual(self.finish(), [])

    def test_finish_without_a_record_changes_nothing(self) -> None:
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_mobile_client_enabled"] = True
        deploy.yaml_write(self.entry_path, entry)
        before = (self.vault_path.read_bytes(), self.entry_path.read_text(encoding="utf-8"))
        self.assertEqual(self.finish(), [])
        self.assertEqual((self.vault_path.read_bytes(), self.entry_path.read_text(encoding="utf-8")), before)

    def local_controller(self, output: Path) -> None:
        entry = deploy.load_yaml(self.entry_path)
        entry.update(
            runtime_secrets_controller_client_state_path=str(self.clients), awg_client_output_dir=str(output)
        )
        deploy.yaml_write(self.entry_path, entry)

    def test_entry_controller_keeps_one_copy_of_the_client_config(self) -> None:
        output = self.root / "awg-client-configs"
        output.mkdir()
        self.local_controller(output)
        own = self.saved_config(self.clients, "user")
        self.saved_config(output, "user")
        self.set_vault(vault_entry_client_peers=[self.peer("user")])
        self.adopt()
        self.finish()
        # Конфиг теперь выдаёт vpn-user; вторая копия пережила бы удаление клиента.
        self.assertFalse(own.exists())
        self.assertTrue((output / "user.conf").is_file())

    def test_only_copy_of_the_config_is_never_deleted(self) -> None:
        output = self.root / "awg-client-configs"
        output.mkdir()
        self.local_controller(output)
        self.set_vault(vault_entry_client_peers=[self.peer("user"), self.peer("other", "10.66.0.3/32")])
        own = self.saved_config(self.clients, "user")
        other = self.saved_config(self.clients, "other")
        # У vpn-user конфига нет либо он от другого ключа: копия установщика остаётся.
        self.saved_config(output, "other", private=key("someone-else"))
        self.adopt()
        self.finish()
        self.assertTrue(own.is_file())
        self.assertTrue(other.is_file())

    def test_separate_controller_keeps_its_own_copy(self) -> None:
        output = self.root / "awg-client-configs"
        output.mkdir()
        own = self.saved_config(self.clients, "user")
        self.saved_config(output, "user")
        self.set_vault(vault_entry_client_peers=[self.peer("user")])
        self.adopt()
        self.finish()
        self.assertTrue(own.is_file())

    def test_profile_names_match_what_vpn_user_writes(self) -> None:
        self.assertEqual(deploy.initial_client_profile("mobile"), "mobile/AWG3+")
        self.assertEqual(deploy.initial_client_profile("legacy"), "old")
        self.assertEqual(deploy.initial_client_profile("main", "performance"), "performance")
        self.assertEqual(deploy.initial_client_profile("main", None), "balanced")
        vpn_user = VPN_USER.read_text(encoding="utf-8")
        self.assertIn("readonly profile_label='mobile/AWG3+'", vpn_user)
        self.assertIn("readonly profile_label=old", vpn_user)


class FreshInstallTests(WizardCase):
    """Чистая установка: первый клиент сразу идёт к vpn-user, а не в списки пиров."""

    def record(self) -> dict:
        records = self.vault_at_first_deploy["vault_entry_initial_clients"]
        self.assertEqual(len(records), 1)
        return records[0]

    def test_first_client_is_handed_to_vpn_user_by_the_first_deploy(self) -> None:
        self.install(NOTHING)
        record = self.record()
        self.assertEqual(
            {name: record[name] for name in ("name", "kind", "profile", "address")},
            {"name": "vpn-user", "kind": "main", "profile": "balanced", "address": "10.66.0.2/32"},
        )
        self.assertEqual(record["config_source"], str(self.state / "clients" / "vpn-user.conf"))
        for name in ("vault_entry_client_peers", "vault_entry_legacy_client_peers", "vault_entry_mobile_client_peers"):
            self.assertEqual(self.vault_at_first_deploy[name], [])
        # Ключ в записи - открытый ключ того самого конфига, что выдан владельцу.
        text = (self.state / "clients" / "vpn-user.conf").read_text(encoding="utf-8")
        private = next(line.split(" = ", 1)[1] for line in text.splitlines() if line.startswith("PrivateKey = "))
        self.assertEqual(record["public_key"], deploy.awg_public_key(private))

    def test_record_is_gone_from_the_vault_when_the_install_is_over(self) -> None:
        self.install(NOTHING)
        vault = self.vault()
        self.assertNotIn("vault_entry_initial_clients", vault)
        self.assertEqual(vault["vault_entry_client_peers"], [])

    def test_mobile_first_client_starts_its_profile_once(self) -> None:
        self.install(EVERYTHING, profile="4")
        record = self.record()
        self.assertEqual((record["kind"], record["profile"], record["address"]), ("mobile", "mobile/AWG3+", "10.68.0.2/32"))
        # Первый deploy включает интерфейс профиля; дальше его состояние определяют клиенты.
        self.assertIs(self.entry_at_first_deploy["entry_mobile_client_enabled"], True)
        self.assertIs(self.load("group_vars", "entry.yml")["entry_mobile_client_enabled"], False)

    def test_old_first_client_starts_its_profile_once(self) -> None:
        self.install(NOTHING, profile="5")
        record = self.record()
        self.assertEqual((record["kind"], record["profile"], record["address"]), ("legacy", "old", "10.67.0.2/32"))
        self.assertIs(self.entry_at_first_deploy["entry_legacy_client_enabled"], True)
        self.assertIs(self.load("group_vars", "entry.yml")["entry_legacy_client_enabled"], False)

    def test_summary_sends_the_owner_to_vpn_user(self) -> None:
        self.install(NOTHING)
        for text in ("vpn-user export ИМЯ", "открыт, пока у профиля есть клиенты"):
            self.assertIn(text, self.printed)
        self.assertNotIn("выключен до создания", self.printed)


def stripped(tasks: list[dict]) -> list[dict]:
    """Те же задачи без владельца root: тест идёт от обычного пользователя."""
    result = copy.deepcopy(tasks)
    for task in result:
        for value in task.values():
            if isinstance(value, dict):
                value.pop("owner", None)
                value.pop("group", None)
    return result


@unittest.skipUnless(shutil.which("ansible-playbook"), "нужен ansible-playbook")
class RoleTasksTests(unittest.TestCase):
    """Задачи ролей настоящим Ansible: передача клиента и решение о порте."""

    DECISION = (
        "Подсчёт локальных клиентов основного профиля AWG",
        "Проверка отметок о клиентах установки основного профиля",
        "Решение о внешнем порте основного профиля AWG",
    )

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.peers = {name: self.dir / "peers" / name for name in ("main", "legacy", "mobile")}
        self.output = self.dir / "clients"
        self.markers = self.dir / "peers" / "initial"
        self.controller = self.dir / "controller"
        self.controller.mkdir()
        (self.dir / "initial_clients.yml").write_text(
            yaml.safe_dump(stripped(yaml.safe_load(INITIAL_CLIENTS.read_text(encoding="utf-8"))), allow_unicode=True),
            encoding="utf-8",
        )
        security = yaml.safe_load(SECURITY_TASKS.read_text(encoding="utf-8"))
        decision = [task for task in security if task.get("name") in self.DECISION]
        self.assertEqual([task["name"] for task in decision], list(self.DECISION))
        playbook = [{
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "tasks": [
                # Порядок ролей на ENTRY: security решает о порте раньше, чем entry
                # записывает клиента.
                *decision,
                {
                    "name": "adopt",
                    "ansible.builtin.include_tasks": str(self.dir / "initial_clients.yml"),
                    "vars": {
                        "entry_initial_client_marker_dir": str(self.markers),
                        "entry_initial_client_output_dir": str(self.output),
                        "entry_initial_client_dirs": {name: str(path) for name, path in self.peers.items()},
                        "entry_initial_client_mtu": {"main": 1320, "legacy": 1240, "mobile": 1300},
                    },
                    "when": "vault_entry_initial_clients | default([]) | length > 0",
                },
                {
                    "name": "result",
                    "ansible.builtin.copy": {
                        "dest": str(self.dir / "decision.json"),
                        "content": "{{ {'in_use': security_main_awg_in_use | bool} | to_json }}",
                    },
                },
            ],
        }]
        (self.dir / "play.yml").write_text(yaml.safe_dump(playbook, allow_unicode=True), encoding="utf-8")

    def record(self, name: str, kind: str, address: str, config: bool = True) -> dict:
        source = self.controller / f"{name}.conf"
        if config:
            source.write_text(
                f"[Interface]\nPrivateKey = {key(name + '-private')}\nAddress = {address}\nMTU = 1380\nJc = 5\n",
                encoding="utf-8",
            )
        return {
            "name": name, "kind": kind, "profile": deploy.initial_client_profile(kind, "balanced"),
            "public_key": key(name), "preshared_key": key(name + "-psk"), "address": address,
            "config_source": str(source),
        }

    def play(self, initial: list[dict] | None = None, inventory: list[dict] | None = None) -> bool:
        variables = {
            "awg_node_role": "entry",
            "awg_local_peer_dir": str(self.peers["main"]),
            "awg_initial_client_marker_dir": str(self.markers),
            "vault_entry_client_peers": inventory or [],
            "entry_legacy_client_available": True,
            "entry_mobile_client_available": True,
        }
        if initial is not None:
            variables["vault_entry_initial_clients"] = initial
        (self.dir / "vars.json").write_text(json.dumps(variables), encoding="utf-8")
        result = subprocess.run(
            ["ansible-playbook", "-i", "localhost,", str(self.dir / "play.yml"), "-e", f"@{self.dir / 'vars.json'}"],
            env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_BECOME": "false", "ANSIBLE_LOCALHOST_WARNING": "False",
                 "ANSIBLE_RETRY_FILES_ENABLED": "False"},
            cwd=str(self.dir), capture_output=True, text=True, timeout=180,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-3000:])
        self.output_text = result.stdout
        return bool(json.loads((self.dir / "decision.json").read_text(encoding="utf-8"))["in_use"])

    def test_client_is_written_exactly_as_vpn_user_writes_its_own(self) -> None:
        clients = [self.record("user", "main", "10.66.0.2/32"), self.record("phone", "mobile", "10.68.0.2/32")]
        # Клиент ещё не записан, но порт основного профиля уже должен быть открыт.
        self.assertTrue(self.play(clients))
        self.assertEqual(
            (self.peers["main"] / "user.peer").read_text(encoding="utf-8"),
            f"{key('user')}\n{key('user-psk')}\n10.66.0.2/32\nbalanced\n",
        )
        self.assertEqual(
            (self.peers["mobile"] / "phone.peer").read_text(encoding="utf-8").splitlines()[2:],
            ["10.68.0.2/32", "mobile/AWG3+"],
        )
        for path in (self.peers["main"] / "user.peer", self.output / "user.conf"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        # Конфиг - тот же, что на управляющем узле, с согласованным MTU профиля.
        config = (self.output / "user.conf").read_text(encoding="utf-8")
        self.assertIn(f"PrivateKey = {key('user-private')}\n", config)
        self.assertIn("MTU = 1320\n", config)
        self.assertIn("Jc = 5\n", config)
        self.assertIn("MTU = 1300\n", (self.output / "phone.conf").read_text(encoding="utf-8"))
        self.assertTrue((self.markers / "user").is_file())
        # Ключи клиента в вывод Ansible не попадают.
        for secret in (key("user-psk"), key("user-private"), key("user")):
            self.assertNotIn(secret, self.output_text)

    def test_removed_client_is_not_created_again_while_the_record_lingers(self) -> None:
        # Deploy прошёл, запись из Vault убрать не успели, а владелец клиента удалил.
        clients = [self.record("user", "main", "10.66.0.2/32")]
        self.play(clients)
        (self.peers["main"] / "user.peer").unlink()
        (self.output / "user.conf").unlink()
        self.assertFalse(self.play(clients))
        self.assertFalse((self.peers["main"] / "user.peer").exists())
        self.assertFalse((self.output / "user.conf").exists())

    def test_second_deploy_does_not_rewrite_the_client(self) -> None:
        clients = [self.record("user", "main", "10.66.0.2/32")]
        self.play(clients)
        config = self.output / "user.conf"
        config.write_text(config.read_text(encoding="utf-8").replace("MTU = 1320", "MTU = 1280"), encoding="utf-8")
        self.assertTrue(self.play(clients))
        self.assertIn("MTU = 1280\n", config.read_text(encoding="utf-8"))

    def test_client_without_a_config_on_the_controller_is_still_handed_over(self) -> None:
        self.play([self.record("user", "main", "10.66.0.2/32", config=False)])
        self.assertTrue((self.peers["main"] / "user.peer").is_file())
        self.assertFalse((self.output / "user.conf").exists())
        self.assertTrue((self.markers / "user").is_file())

    def test_port_follows_the_clients_of_the_main_profile_only(self) -> None:
        self.assertFalse(self.play())
        # Клиент другого профиля основной порт не открывает.
        self.assertFalse(self.play([self.record("phone", "mobile", "10.68.0.2/32")]))
        self.assertTrue(self.play(inventory=[{"name": "manual", "public_key": "x", "allowed_ips": ["10.66.0.7/32"]}]))
        self.peers["main"].mkdir(parents=True, exist_ok=True)
        (self.peers["main"] / "laptop.peer").write_text("x\n", encoding="utf-8")
        self.assertTrue(self.play())

    def test_incomplete_record_stops_the_deploy_before_anything_is_written(self) -> None:
        broken = self.record("user", "main", "10.66.0.0/24")
        (self.dir / "vars.json").write_text("{}", encoding="utf-8")
        variables = {
            "awg_node_role": "entry", "awg_local_peer_dir": str(self.peers["main"]),
            "awg_initial_client_marker_dir": str(self.markers), "vault_entry_client_peers": [],
            "vault_entry_initial_clients": [broken],
        }
        (self.dir / "vars.json").write_text(json.dumps(variables), encoding="utf-8")
        result = subprocess.run(
            ["ansible-playbook", "-i", "localhost,", str(self.dir / "play.yml"), "-e", f"@{self.dir / 'vars.json'}"],
            env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_BECOME": "false"},
            cwd=str(self.dir), capture_output=True, text=True, timeout=180,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.peers["main"] / "user.peer").exists())


class WiringTests(unittest.TestCase):
    def test_client_is_handed_over_before_the_interface_config_changes(self) -> None:
        # Иначе клиент, которым пользуются, пропал бы из интерфейса, если deploy
        # остановится между изменением конфигурации и записью peer-файла.
        tasks = yaml.safe_load(ENTRY_TASKS.read_text(encoding="utf-8"))
        names = [task.get("name") for task in tasks]
        self.assertLess(
            names.index("Передача клиентов установки команде vpn-user"),
            names.index("Безопасное применение: ENTRY сервер - этап 3"),
        )
        handover = tasks[names.index("Передача клиентов установки команде vpn-user")]
        self.assertEqual(handover["ansible.builtin.include_tasks"], "initial_clients.yml")
        self.assertIn("entry_manage_awg_configs | bool", handover["when"])

    def test_marker_lives_in_the_sealed_state_next_to_the_peer_files(self) -> None:
        # Перезагрузка посреди неудачного deploy возвращает прежнее состояние целиком:
        # отметка без peer-файла навсегда оставила бы клиента без доступа.
        defaults = yaml.safe_load((ROOT / "roles" / "operations" / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(defaults["awg_initial_client_marker_dir"], "/etc/awg/initial-clients")
        self.assertTrue(defaults["awg_local_peer_dir"].startswith("/etc/awg/"))
        sealed = (ROOT / "roles" / "runtime_secrets" / "templates" / "config.json.j2").read_text(encoding="utf-8")
        self.assertIn("{'source': '/etc/awg', 'target': 'awg'}", sealed)
        self.assertIn("{'source': '/root/awg-client-configs', 'target': 'clients'}", sealed)

    def test_inventory_without_any_client_is_accepted(self) -> None:
        text = ENTRY_TASKS.read_text(encoding="utf-8")
        self.assertNotIn("(vault_entry_mobile_client_peers | default([]) | length) > 0", text)

    def test_deploy_opens_the_main_port_only_for_existing_clients(self) -> None:
        tasks = yaml.safe_load(SECURITY_TASKS.read_text(encoding="utf-8"))
        by_name = {task.get("name"): task for task in tasks}
        allow = by_name["Разрешение клиентского AWG только на внешнем интерфейсе ENTRY"]
        close = by_name["Закрытие внешнего порта основного профиля AWG без клиентов"]
        self.assertIn("security_main_awg_in_use | bool", allow["when"])
        self.assertIn("not (security_main_awg_in_use | bool)", close["when"])
        self.assertIs(close["community.general.ufw"]["delete"], True)
        for name in ("port", "proto", "interface", "direction"):
            self.assertEqual(close["community.general.ufw"][name], allow["community.general.ufw"][name])

    def test_deploy_ends_with_the_same_command_that_vpn_user_calls(self) -> None:
        tasks = yaml.safe_load(OPERATIONS_TASKS.read_text(encoding="utf-8"))
        names = [task.get("name") for task in tasks]
        sync = tasks[names.index("Согласование внешнего порта клиентского AWG с числом клиентов")]
        self.assertEqual(sync["ansible.builtin.command"]["argv"], ["{{ awg_client_port_path }}", "sync"])
        self.assertGreater(names.index(sync["name"]), names.index("Согласование: администрирование - этап 22"))
        installed = next(task for task in tasks if task.get("name") == "Установка: администрирование - этап 10")
        self.assertIn({"src": "awg-client-port.sh.j2", "dest": "awg-client-port"}, installed["loop"])

    def test_health_check_has_its_own_repair(self) -> None:
        label = "внешний порт клиентского AWG открыт только при наличии клиентов"
        self.assertIn(f"check '{label}'", HEALTH.read_text(encoding="utf-8"))
        heal = SELF_HEAL.read_text(encoding="utf-8")
        self.assertIn(f"'{label}')\n            plan_action=client_port_sync ;;", heal)
        self.assertIn("client_port_sync) {{ awg_client_port_path", heal)
        self.assertIn(" client_port_sync ", heal[heal.index("readonly -a action_order=("):])

    def test_resume_hands_the_client_over_and_finishes_after_the_deploy(self) -> None:
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        start = source.index("    if args.resume:")
        resume = source[start:source.index("    if production.exists():", start)]
        adopt = resume.index('adopt_inventory_clients(production, vault_password, state_root / "clients")')
        deploy_run = resume.index('repo, hosts_path, vault_password, "playbooks/site.yml", final_variables')
        finish = resume.index('finish_initial_clients(production, vault_password, state_root / "clients")')
        seal = resume.index("seal_local_controller_state(production)")
        self.assertLess(adopt, deploy_run)
        self.assertLess(deploy_run, finish)
        # Удаление второй копии конфига должно попасть в зашифрованное состояние.
        self.assertLess(finish, seal)


if __name__ == "__main__":
    unittest.main()
