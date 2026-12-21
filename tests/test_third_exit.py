"""Третий EXIT: установщик, роли и экраны.

Третий EXIT - ещё один резерв к резервному: свой туннель на ENTRY (awg5), свои
ключи, подсеть, порт и профиль. Каскады с одним и двумя EXIT не меняются: это
проверяют прежние наборы. Здесь - подключение и отключение третьего сервера,
шаблоны ролей с ним и то, как его показывают экраны.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import yaml

from test_cold_standby import RoleTests
from test_fallback_transport import render
from test_standby_exit import STANDBY, InstallerCase, deploy, read_vault, selector, write_vault

ROOT = Path(__file__).parents[1]
THIRD = selector.THIRD
THIRD_ADDRESS = "198.51.100.9"


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


class ThirdInstallerCase(InstallerCase):
    def enable_third(
        self,
        address: str = THIRD_ADDRESS,
        user: str = "root",
        proceed: bool = False,
        tls_name: str = "",
    ) -> bool:
        answers = iter([address, user, tls_name])
        ports = iter([22, 56777])
        with mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(answers)), \
                mock.patch.object(deploy, "prompt_port", side_effect=lambda *_a, **_k: next(ports)), \
                mock.patch.object(deploy.getpass, "getpass", return_value="third-password"), \
                mock.patch.object(deploy, "require_public_endpoint"), \
                mock.patch.object(deploy, "resolve_single_public_ipv4", side_effect=lambda value, _label: value), \
                mock.patch.object(deploy, "bootstrap_key", return_value="third-password") as bootstrap, \
                mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", return_value="192.0.2.10"), \
                mock.patch.object(deploy, "probe_tcp_route", return_value=dict(self.CLEAN_ROUTE)), \
                mock.patch.object(deploy, "prompt_bool", return_value=proceed), \
                mock.patch.object(deploy, "ui_panel"), \
                mock.patch("builtins.print"):
            self.third_bootstrap = bootstrap
            return deploy.enable_third_exit(self.production, self.vault_password)

    def hosts(self) -> dict:
        return deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"]

    def entry(self) -> dict:
        return deploy.load_yaml(self.entry_path)

    def disable_third(self, confirm: bool = True, active: str = "awg3") -> bool:
        state_dir = Path(self.tmp.name) / "exit-path"
        state_dir.mkdir(exist_ok=True)
        (state_dir / "active").write_text(active + "\n", encoding="utf-8")
        entry = self.entry()
        entry["entry_exit_path_state_dir"] = str(state_dir)
        deploy.yaml_write(self.entry_path, entry)
        with mock.patch.object(deploy, "prompt_bool", return_value=confirm), \
                mock.patch.object(deploy, "forget_ssh_host"), \
                mock.patch.object(deploy, "ui_panel"), \
                mock.patch("builtins.print"):
            return deploy.disable_third_exit(self.production, self.vault_password)


class InstallerTests(ThirdInstallerCase):
    def test_third_exit_needs_the_standby_exit(self) -> None:
        with self.assertRaises(SystemExit) as stopped, mock.patch("builtins.print"):
            self.enable_third()
        self.assertIn("Сначала подключите резервный", str(stopped.exception.code))
        self.assertEqual(list(self.hosts()), ["exit-managed"])

    def test_enable_writes_a_third_host_with_its_own_tunnel(self) -> None:
        self.enable()
        self.assertTrue(self.enable_third())
        self.assertEqual(list(self.hosts()), ["exit-managed", deploy.STANDBY_EXIT_HOST, deploy.THIRD_EXIT_HOST])
        third = self.hosts()[deploy.THIRD_EXIT_HOST]
        self.assertEqual((third["exit_standby"], third["exit_path_name"]), (True, "third"))
        self.assertEqual(third["ansible_host"], THIRD_ADDRESS)
        self.assertEqual(third["vault_exit_peers"], "{{ vault_third_exit_peers }}")
        self.assertEqual(third["awg3_transit_private_key"], "{{ vault_awg_third_exit_private_key }}")
        entry = self.entry()
        self.assertIs(entry["entry_third_exit_enabled"], True)
        self.assertEqual(entry["entry_third_exit_interface"], "awg5")
        self.assertEqual(entry["entry_third_exit_endpoint"], f"{THIRD_ADDRESS}:443")
        # Своя подсеть и свой порт: не те, что у основного и резервного.
        self.assertNotIn(
            entry["entry_third_exit_subnet"], ("10.77.0.0/24", entry["entry_standby_exit_subnet"])
        )
        self.assertNotIn(
            entry["entry_third_exit_listen_port"],
            (entry["awg3_transit_listen_port"], entry["entry_standby_exit_listen_port"]),
        )
        self.assertEqual(entry["entry_third_exit_obfuscation"]["s4"], entry["entry_awg1_obfuscation"]["s4"])
        vault = read_vault(self.vault_path)
        for key in deploy.THIRD_EXIT_VAULT_KEYS[:-1]:
            self.assertIn(key, vault)
        self.assertNotEqual(vault["vault_awg_third_exit_private_key"], vault["vault_awg_standby_exit_private_key"])
        self.assertEqual(self.third_bootstrap.call_args.args[-1], "третий EXIT")

    def test_second_enable_changes_nothing(self) -> None:
        self.enable()
        self.enable_third()
        before = self.hosts_path.read_text(encoding="utf-8")
        with mock.patch("builtins.print"):
            self.assertFalse(deploy.enable_third_exit(self.production, self.vault_password))
        self.assertEqual(self.hosts_path.read_text(encoding="utf-8"), before)

    def test_address_of_another_server_is_refused(self) -> None:
        self.enable()
        with self.assertRaises(SystemExit):
            self.enable_third(address="198.51.100.7")
        self.assertNotIn(deploy.THIRD_EXIT_HOST, self.hosts())

    def test_fallback_transport_gets_a_name_and_a_certificate_for_the_third(self) -> None:
        self.enable()
        all_vars = deploy.load_yaml(self.all_path)
        all_vars.update(transit_tls_enabled=True, transit_tls_port=443)
        deploy.yaml_write(self.all_path, all_vars)
        hosts_document = deploy.load_yaml(self.hosts_path)
        exits = hosts_document["all"]["children"]["exit"]["hosts"]
        exits["exit-managed"]["transit_tls_server_name"] = "a.example.com"
        exits[deploy.STANDBY_EXIT_HOST]["transit_tls_server_name"] = "b.example.com"
        deploy.yaml_write(self.hosts_path, hosts_document)
        deploy.update_production_vault(
            self.production, self.vault_password,
            {deploy.TRANSIT_TLS_VAULT_KEY: {"exit-managed": {"uuid": "1"}, deploy.STANDBY_EXIT_HOST: {"uuid": "2"}}},
        )
        with mock.patch.object(deploy, "transit_tls_name_problem", return_value=""):
            self.assertTrue(self.enable_third(tls_name="c.example.com"))
        self.assertEqual(self.hosts()[deploy.THIRD_EXIT_HOST]["transit_tls_server_name"], "c.example.com")
        material = read_vault(self.vault_path)[deploy.TRANSIT_TLS_VAULT_KEY]
        self.assertEqual(set(material), {"exit-managed", deploy.STANDBY_EXIT_HOST, deploy.THIRD_EXIT_HOST})
        self.assertIn("PRIVATE KEY", material[deploy.THIRD_EXIT_HOST]["private_key"])
        self.assertEqual(material["exit-managed"], {"uuid": "1"}, "прежние сертификаты не тронуты")

    def test_disable_returns_the_cascade_to_two_exits(self) -> None:
        self.enable()
        self.enable_third()
        self.assertTrue(self.disable_third())
        self.assertEqual(list(self.hosts()), ["exit-managed", deploy.STANDBY_EXIT_HOST])
        self.assertEqual([key for key in self.entry() if key.startswith("entry_third_exit_")], [])
        vault = read_vault(self.vault_path)
        self.assertEqual([key for key in deploy.THIRD_EXIT_VAULT_KEYS if key in vault], [])
        self.assertIn("vault_awg_standby_exit_private_key", vault, "резервный EXIT остался")
        self.assertIs(self.entry()["entry_standby_exit_enabled"], True)

    def test_disable_is_refused_while_traffic_goes_through_the_third(self) -> None:
        self.enable()
        self.enable_third()
        with self.assertRaises(SystemExit) as stopped:
            self.disable_third(active="awg5")
        self.assertIn("идёт через третий EXIT", str(stopped.exception.code))
        self.assertIn(deploy.THIRD_EXIT_HOST, self.hosts())

    def test_standby_cannot_leave_before_the_third(self) -> None:
        self.enable()
        self.enable_third()
        with self.assertRaises(SystemExit) as stopped:
            self.disable()
        self.assertIn("--disable-third-exit", str(stopped.exception.code))
        self.assertIn(deploy.STANDBY_EXIT_HOST, self.hosts())

    def test_size_masking_and_i1_reach_the_third_profile(self) -> None:
        self.enable()
        self.enable_third()
        exit_vars = deploy.load_yaml(self.exit_path)
        exit_vars["exit_awg_obfuscation"] = dict(self.entry()["entry_awg1_obfuscation"])
        deploy.yaml_write(self.exit_path, exit_vars)
        before = self.entry()["entry_third_exit_obfuscation"]
        with mock.patch.object(deploy, "prompt_bool", return_value=True), mock.patch.object(deploy, "ui_panel"), \
                mock.patch("builtins.print"):
            self.assertTrue(deploy.set_size_masking(self.production, True))
        after = self.entry()["entry_third_exit_obfuscation"]
        self.assertNotEqual(after["h1"], before["h1"])
        self.assertEqual(self.hosts()[deploy.THIRD_EXIT_HOST]["exit_awg_obfuscation"]["h1"], after["h1"])
        self.assertIn("third", deploy.signature_state(self.production))

    def test_reboot_plan_names_the_third_path(self) -> None:
        self.enable()
        self.enable_third()
        document = deploy.load_yaml(self.hosts_path)
        self.assertEqual(deploy.reboot_exit_path(document, deploy.THIRD_EXIT_HOST), "third")
        self.assertEqual(deploy.reboot_exit_path(document, deploy.STANDBY_EXIT_HOST), "standby")
        self.assertEqual(deploy.reboot_exit_path(document, "exit-managed"), "primary")
        self.assertEqual(deploy.SERVER_NAMES[deploy.THIRD_EXIT_HOST], "EXIT третий")

    def test_commands_and_their_order(self) -> None:
        flags = [switch.flag for switch in deploy.FEATURE_SWITCHES]
        self.assertLess(flags.index("--disable-third-exit"), flags.index("--disable-standby-exit"))
        self.assertLess(flags.index("--enable-standby-exit"), flags.index("--enable-third-exit"))
        self.assertIn("third-exit", deploy.FEATURES_NEEDING_STANDBY_EXIT)
        self.assertIn(("--enable-third-exit", "enable_third_exit"), deploy.DEFERRAL_BLOCKING_FLAGS)
        gateway = (ROOT / "roles/security/templates/kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'--resume --enable-third-exit'", gateway)
        self.assertIn("--enable-standby-exit|--enable-third-exit) deploy_needs_password=1 ;;", gateway)
        self.assertIn("|--disable-third-exit|", gateway)
        tools = (ROOT / "roles/terminal/templates/kalimera-shell-tools.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'--resume --enable-third-exit '*", tools)


class WizardTests(ThirdInstallerCase):
    SERVER = deploy.StandbyExitServer("203.0.113.7", "203.0.113.7", "root", 22, 56777, "x")
    THIRD_SERVER = deploy.StandbyExitServer(THIRD_ADDRESS, THIRD_ADDRESS, "root", 22, 56777, "y")

    def test_third_exit_is_asked_after_the_standby(self) -> None:
        answers = [True, False, True, True, False, False]
        with mock.patch.object(deploy, "prompt_bool", side_effect=answers) as asked, \
                mock.patch.object(deploy, "ask_install_standby_exit", return_value=self.SERVER), \
                mock.patch.object(deploy, "ask_install_third_exit", return_value=self.THIRD_SERVER) as third, \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            result = deploy.ask_install_resilience("exit.invalid", {22}, set(), True)
        self.assertEqual(result.third, self.THIRD_SERVER)
        self.assertEqual(asked.call_args_list[2].args, ("Подключить третий EXIT", False))
        # Адрес резервного уже занят: третьему нужен другой сервер.
        self.assertIn("203.0.113.7", third.call_args.args[1])
        self.assertIn(f"третий EXIT ({THIRD_ADDRESS})", deploy.install_resilience_summary(result))

    def test_without_the_standby_the_third_is_not_offered(self) -> None:
        with mock.patch.object(deploy, "prompt_bool", side_effect=[False, True, False, False]) as asked, \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            result = deploy.ask_install_resilience("exit.invalid", {22}, set(), True)
        self.assertIsNone(result.third)
        self.assertNotIn(("Подключить третий EXIT", False), [call.args for call in asked.call_args_list])

    def test_clean_install_connects_the_third_after_the_transport(self) -> None:
        order: list[str] = []
        resilience = deploy.InstallResilience(
            self.SERVER, deploy.TransitTlsAnswers(443, {}), True, True, True, third=self.THIRD_SERVER,
            third_tls_name="c.example.com",
        )
        with mock.patch.object(deploy, "enable_standby_exit", side_effect=lambda *_a: order.append("standby")), \
                mock.patch.object(deploy, "enable_fallback_transport", side_effect=lambda *_a: order.append("tls")), \
                mock.patch.object(deploy, "enable_third_exit",
                                  side_effect=lambda *args: order.append(("third", args[2], args[3]))), \
                mock.patch.object(deploy, "ensure_runtime_secret_material"), \
                mock.patch.object(deploy, "ensure_admin_account_material"), \
                mock.patch.object(deploy, "set_loss_switch"), mock.patch.object(deploy, "set_dns_via_exit"), \
                mock.patch.object(deploy, "set_fastest_path"):
            deploy.apply_install_resilience(self.production, self.vault_password, self.root, resilience)
        self.assertEqual(order, ["standby", "tls", ("third", self.THIRD_SERVER, "c.example.com")])


class SelectorConfigTests(RoleTests):
    THIRD_VARIABLES = {
        "entry_third_exit_enabled": True,
        "entry_third_exit_interface": "awg5",
        "entry_third_exit_tunnel_address": "10.79.0.2/32",
        "entry_third_exit_peer_tunnel_address": "10.79.0.1",
        "entry_third_exit_public_ipv4": THIRD_ADDRESS,
        "entry_third_exit_endpoint": f"{THIRD_ADDRESS}:443",
        "entry_third_exit_persistent_keepalive": 25,
    }

    def test_third_path_reaches_the_selector(self) -> None:
        document = self.render(**self.THIRD_VARIABLES)
        self.assertEqual([path["name"] for path in document["paths"]], ["primary", "standby", "third"])
        third = document["paths"][2]
        self.assertEqual(
            (third["interface"], third["tunnel_address"], third["server_address"], third["endpoint"]),
            ("awg5", "10.79.0.2", THIRD_ADDRESS, f"{THIRD_ADDRESS}:443"),
        )
        cfg = selector.Config(document)
        self.assertEqual(cfg.names, ("primary", "standby", "third"))
        self.assertTrue(cfg.cold_standby)
        self.assertEqual(cfg.problems, [])

    def test_two_exit_cascades_keep_two_paths(self) -> None:
        self.assertEqual([path["name"] for path in self.render()["paths"]], ["primary", "standby"])

    def test_fallback_transport_of_the_third_path(self) -> None:
        document = self.render(transit_tls_enabled=True, **self.THIRD_VARIABLES)
        transports = document["paths"][2]["transports"]
        self.assertEqual(transports[0]["endpoint"], f"{THIRD_ADDRESS}:443")
        self.assertEqual(transports[1]["endpoint"], "127.0.0.1:20445")
        self.assertEqual(transports[1]["service"], "kalimera-transit-tls@third.service")


class TemplateTests(RoleTests):
    def test_interface_config_is_the_standby_one_with_third_names(self) -> None:
        standby = (ROOT / "roles/entry/templates/awg-standby.conf.j2").read_text(encoding="utf-8")
        third = (ROOT / "roles/entry/templates/awg-third.conf.j2").read_text(encoding="utf-8")
        self.assertEqual(third.replace("third", "standby"), standby)

    def test_routing_knows_the_third_tunnel(self) -> None:
        template = (ROOT / "roles/entry_routing/templates/awg-entry-routing.sh.j2").read_text(encoding="utf-8")
        line = next(item for item in template.splitlines() if item.startswith("readonly -a EXIT_IFS="))
        env = __import__("jinja2").Environment()
        env.filters.update(bool=lambda value: value is True, quote=lambda value: str(value))
        rendered = env.from_string(line).render(
            entry_standby_exit_enabled=True, entry_standby_exit_interface="awg4",
            entry_third_exit_enabled=True, entry_third_exit_interface="awg5",
        )
        self.assertEqual(rendered, 'readonly -a EXIT_IFS=("$EXIT_IF" awg4 awg5)')
        two = env.from_string(line).render(entry_standby_exit_enabled=True, entry_standby_exit_interface="awg4")
        self.assertEqual(two, 'readonly -a EXIT_IFS=("$EXIT_IF" awg4)')
        service = (ROOT / "roles/entry_routing/templates/awg-entry-routing.service.j2").read_text(encoding="utf-8")
        self.assertIn("awg-quick@{{ entry_third_exit_interface | default('awg5') }}.service", service)

    def test_tasks_and_handlers_cover_the_third_interface(self) -> None:
        tasks = (ROOT / "roles/entry/tasks/main.yml").read_text(encoding="utf-8")
        self.assertIn("template: awg-third.conf.j2", tasks)
        self.assertIn('enabled: "{{ entry_third_exit_enabled | default(false) | bool }}"', tasks)
        self.assertIn("Удаление конфигурации отключённого третьего EXIT", tasks)
        handlers = (ROOT / "roles/entry/handlers/main.yml").read_text(encoding="utf-8")
        self.assertIn("[entry_third_exit_interface | default('awg5')] if entry_third_exit_enabled", handlers)
        manage = (ROOT / "roles/entry/tasks/manage_config.yml").read_text(encoding="utf-8")
        self.assertIn("(groups['exit'] | default([]))[2:3]", manage)

    def test_firewall_health_and_self_heal_know_the_third_tunnel(self) -> None:
        security = (ROOT / "roles/security/tasks/main.yml").read_text(encoding="utf-8")
        self.assertEqual(security.count("[entry_third_exit_interface | default('awg5')]"), 3)
        self.assertIn("Изоляция служебного AWG третьего EXIT", security)
        health = (ROOT / "roles/health/templates/awg-health.sh.j2").read_text(encoding="utf-8")
        self.assertIn("check 'служба AWG до третьего EXIT'", health)
        heal = (ROOT / "roles/health/templates/awg-self-heal.sh.j2").read_text(encoding="utf-8")
        self.assertIn("plan_action=transit_third", heal)
        self.assertIn("transit_third) restart_unit awg-quick@", heal)

    def test_preflight_accepts_the_third_server_only_as_installed(self) -> None:
        preflight = (ROOT / "roles/preflight/tasks/main.yml").read_text(encoding="utf-8")
        self.assertIn("groups['exit'] | default([]) | length in [1, 2, 3]", preflight)
        self.assertIn("(hostvars[groups['exit'][2]].exit_path_name | default('')) == 'third'", preflight)

    def test_dns_forwards_to_the_third_resolver_without_the_cold_standby(self) -> None:
        text = (ROOT / "roles/entry_dns/templates/90-awg-dot.conf.j2").read_text(encoding="utf-8")
        self.assertIn("forward-addr: {{ entry_third_exit_peer_tunnel_address }}@53", text)

    def test_mtu_is_measured_to_the_third_server(self) -> None:
        site = (ROOT / "playbooks/site.yml").read_text(encoding="utf-8")
        self.assertIn("([entry_third_exit_public_ipv4]", site)

    def test_exit_side_names_the_third_server(self) -> None:
        for path in ("roles/exit_warp/templates/config.json.j2", "roles/exit_reverse_probe/templates/config.json.j2"):
            with self.subTest(path=path):
                self.assertIn("'третий EXIT' if (exit_path_name | default('')) == 'third'",
                              (ROOT / path).read_text(encoding="utf-8"))
        report = (ROOT / "roles/cascade_check/templates/kalimera-report.sh.j2").read_text(encoding="utf-8")
        self.assertIn("check_tunnel \"$entry_third_iface\" 'ENTRY–EXIT третий'", report)


class ScreenTests(RoleTests):
    def test_cascade_check_collects_the_third_report(self) -> None:
        text = (ROOT / "roles/cascade_check/templates/cascade-check.sh.j2").read_text(encoding="utf-8")
        self.assertIn('collect_remote EXIT3 "$third_host" "$third_port" "$third_tunnel_host"', text)
        self.assertIn("tcp_row 'ENTRY → EXIT третий: SSH'", text)
        self.assertIn("titles[EXIT3]='EXIT третий: удалённый отчёт'", text)
        self.assertEqual(len(re.findall(r'"\$seg" == EXIT3', text)), 3)

    def test_remote_channel_knows_exit3(self) -> None:
        text = (ROOT / "roles/cascade_check/templates/kalimera-remote.py.j2").read_text(encoding="utf-8")
        self.assertIn('TARGET_NAMES = ("front", "exit", "exit2", "exit3")', text)
        self.assertIn('"third": "exit3"', text)
        defaults = yaml.safe_load((ROOT / "roles/cascade_check/defaults/main.yml").read_text(encoding="utf-8"))
        self.assertIn("exit3", defaults["cascade_check_remote_target"])

    def test_map_and_maintenance_know_exit3(self) -> None:
        status = (ROOT / "roles/terminal/templates/kalimera-status.py.j2").read_text(encoding="utf-8")
        self.assertIn('NODE_PATH = {"exit": "primary", "exit2": "standby", "exit3": "third"}', status)
        self.assertIn('nodes.append({"id": "exit3", "title": "EXIT третий"', status)
        maintenance = (ROOT / "roles/operations/templates/cascade-maintenance.py.j2").read_text(encoding="utf-8")
        self.assertIn('PATHS = {"exit": "primary", "exit2": "standby", "exit3": "third"}', maintenance)


class ResumeAfterEnableTests(ThirdInstallerCase):
    """Шаги обычного --resume после подключения третьего EXIT.

    На рабочем каскаде `--enable-third-exit` остановился на учётных записях: проверка
    допускала в группе exit не больше двух серверов.
    """

    def test_all_three_exit_servers_share_the_exit_accounts(self) -> None:
        self.enable()
        self.enable_third()
        with mock.patch("builtins.print"):
            deploy.ensure_admin_account_material(self.production, self.vault_password, ROOT)
        hosts = self.hosts()
        self.assertEqual(list(hosts), ["exit-managed", deploy.STANDBY_EXIT_HOST, deploy.THIRD_EXIT_HOST])
        for values in hosts.values():
            self.assertEqual(values["security_admin_password_hash"], "{{ vault_exit_kalimera_password_hash }}")
            self.assertEqual(values["security_root_password_hash"], "{{ vault_exit_root_password_hash }}")

    def test_fourth_exit_server_is_still_refused(self) -> None:
        self.enable()
        self.enable_third()
        document = deploy.load_yaml(self.hosts_path)
        document["all"]["children"]["exit"]["hosts"]["exit-fourth"] = {"ansible_host": "198.51.100.44"}
        deploy.yaml_write(self.hosts_path, document)
        with mock.patch("builtins.print"), self.assertRaises(SystemExit):
            deploy.ensure_admin_account_material(self.production, self.vault_password, ROOT)

    def test_third_exit_is_managed_through_its_tunnel_too(self) -> None:
        self.enable()
        self.enable_third()
        entry = self.entry()
        entry["awg3_peer_tunnel_address"] = "10.77.0.1"
        deploy.yaml_write(self.entry_path, entry)
        addresses = deploy.exit_tunnel_addresses(self.production, deploy.load_yaml(self.hosts_path))
        self.assertEqual(
            addresses,
            {
                "exit-managed": entry["awg3_peer_tunnel_address"],
                deploy.STANDBY_EXIT_HOST: entry["entry_standby_exit_peer_tunnel_address"],
                deploy.THIRD_EXIT_HOST: entry["entry_third_exit_peer_tunnel_address"],
            },
        )

    def test_bootstrap_password_of_the_third_exit_is_removed_with_the_others(self) -> None:
        self.enable()
        self.enable_third(user="ubuntu")
        self.assertIn("vault_exit_third_become_password", read_vault(self.vault_path))
        with mock.patch("builtins.print"):
            deploy.remove_bootstrap_become_passwords(self.production, self.vault_password)
        self.assertNotIn("vault_exit_third_become_password", read_vault(self.vault_path))

    def test_inventory_steps_of_a_plain_resume_accept_three_exit_servers(self) -> None:
        # Шаги --resume до Ansible, которые читают и правят inventory, - без
        # подмен: тесты общего запуска их подменяют, и именно так ошибка
        # «по одному хосту каждой роли» дошла до рабочего каскада.
        self.enable()
        self.enable_third()
        with mock.patch("builtins.print"):
            deploy.migrate_production_inventory(self.production)
            deploy.repair_standby_exit_inventory(self.production)
            deploy.ensure_mobile_awg3_vault_material(self.production, self.vault_password)
            deploy.ensure_admin_account_material(self.production, self.vault_password, ROOT)
            hosts_document = deploy.load_yaml(self.hosts_path)
            # Установщик пишет каждому серверу пользователя, порт и ключ; в стенде
            # они есть только у подключённых им серверов.
            for group in hosts_document["all"]["children"].values():
                for values in group.get("hosts", {}).values():
                    values.setdefault("ansible_host", "192.0.2.10")
                    values.setdefault("ansible_port", 56777)
                    if values.get("ansible_connection") != "local":
                        values.setdefault("ansible_user", "kalimera")
                        values.setdefault("ansible_ssh_private_key_file", "/root/.ssh/awg-iac-production")
            deploy.yaml_write(self.hosts_path, hosts_document)
            with mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", return_value="192.0.2.10"):
                deploy.refresh_saved_automation_sources(hosts_document, self.hosts_path)
            deploy.show_deployment_summary(self.production)
        hosts = self.hosts()
        self.assertEqual(list(hosts), ["exit-managed", deploy.STANDBY_EXIT_HOST, deploy.THIRD_EXIT_HOST])
        third = hosts[deploy.THIRD_EXIT_HOST]
        self.assertEqual(third["exit_path_name"], "third")
        self.assertEqual(third["ansible_host"], THIRD_ADDRESS)
        self.assertEqual(
            deploy.cascade_reboot_plan(deploy.load_yaml(self.hosts_path)),
            ["front", deploy.STANDBY_EXIT_HOST, deploy.THIRD_EXIT_HOST, "exit-managed", "entry"],
        )

    def test_new_primary_cannot_take_the_address_or_the_name_of_the_third(self) -> None:
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        replace = source[source.index("def replace_exit("):source.index("def ", source.index("def replace_exit(") + 4)]
        self.assertIn('str(entry_vars.get("entry_third_exit_public_ipv4", "")),', replace)
        # Занят адрес и имя любого EXIT, кроме того места, которое заменяется.
        self.assertIn("*(address for name, address in exit_addresses.items() if name != slot.name),", replace)
        self.assertIn("if name != slot.host and isinstance(values, dict)", replace)


SSSS_TOOLS = bool(shutil.which("ssss-split") and shutil.which("ssss-combine"))


class SharesTests(ThirdInstallerCase):
    """Пятый сервер (третий EXIT рядом с FRONT) получает досчитанную долю ключа.

    В наборе пять долей: четыре серверам, пятая - аварийная копия владельца. Доля
    для пятого сервера досчитывается на той же прямой: ключ, выданные доли и копия
    владельца не меняются. Настоящие доли создаёт и проверяет пакет ssss.
    """

    def real_shares(self) -> tuple[str, list[str]]:
        key = secrets.token_hex(32)
        shares = deploy.split_runtime_secret(key, threshold=2, total=5)
        vault = read_vault(self.vault_path)
        vault["vault_runtime_secret_shares"] = shares
        vault["vault_runtime_secret_key_sha256"] = hashlib.sha256(bytes.fromhex(key)).hexdigest()
        write_vault(self.vault_path, vault)
        return key, shares

    def ensure(self) -> None:
        with mock.patch("builtins.print"):
            deploy.ensure_runtime_secret_material(self.production, self.vault_password)

    def indices(self) -> dict[str, int]:
        children = deploy.load_yaml(self.hosts_path)["all"]["children"]
        return {
            name: values["runtime_secrets_share_index"]
            for group in ("entry", "exit", "front")
            for name, values in children[group]["hosts"].items()
        }

    def opens(self, first: str, second: str) -> bool:
        key_sha256 = read_vault(self.vault_path)["vault_runtime_secret_key_sha256"]
        return deploy.runtime_shares_combine_to(first, second, key_sha256)

    @unittest.skipUnless(SSSS_TOOLS, "нужны ssss-split и ssss-combine")
    def test_computed_shares_equal_what_ssss_itself_makes(self) -> None:
        for _ in range(3):
            key = secrets.token_hex(32)
            shares = deploy.split_runtime_secret(key, threshold=2, total=9)
            key_sha256 = hashlib.sha256(bytes.fromhex(key)).hexdigest()
            self.assertEqual(deploy.extend_runtime_shares(shares[:5], 9, key_sha256), shares)
            self.assertEqual(deploy.extend_runtime_shares(shares[:2], 9, key_sha256), shares)

    @unittest.skipUnless(SSSS_TOOLS, "нужны ssss-split и ssss-combine")
    def test_fifth_server_gets_the_sixth_share_and_the_owner_keeps_the_fifth(self) -> None:
        _key, shares = self.real_shares()
        self.enable()
        self.ensure()
        self.assertEqual(read_vault(self.vault_path)["vault_runtime_secret_shares"], shares)
        self.enable_third()
        self.ensure()
        self.assertEqual(
            self.indices(),
            {"entry-managed": 1, "exit-managed": 2, "front-managed": 3,
             "exit-standby-managed": 4, deploy.THIRD_EXIT_HOST: 6},
        )
        vault = read_vault(self.vault_path)
        extended = vault["vault_runtime_secret_shares"]
        # Прежние пять долей не изменились, шестая открывает тот же ключ и с долей
        # владельца, и с долей любого сервера.
        self.assertEqual(extended[:5], shares)
        self.assertEqual(len(extended), 6)
        self.assertEqual(vault["vault_runtime_secret_owner_share_index"], 5)
        self.assertTrue(self.opens(extended[5], shares[4]))
        self.assertTrue(self.opens(extended[5], shares[2]))
        self.assertEqual(deploy.load_yaml(self.all_path)["runtime_secrets_total_shares"], 6)
        self.assertIn(deploy.THIRD_EXIT_HOST, vault["vault_runtime_exchange_public_keys"])

    @unittest.skipUnless(SSSS_TOOLS, "нужны ssss-split и ssss-combine")
    def test_owner_share_is_never_given_out_after_a_server_leaves(self) -> None:
        self.real_shares()
        self.enable()
        self.enable_third()
        self.ensure()
        self.disable_third()
        self.ensure()
        self.assertNotIn(deploy.THIRD_EXIT_HOST, self.indices())
        self.assertEqual(len(read_vault(self.vault_path)["vault_runtime_secret_shares"]), 6)
        # Снова подключённый третий EXIT получает освободившуюся шестую долю, а не
        # пятую - копию владельца.
        self.enable_third(address="198.51.100.19")
        self.ensure()
        self.assertEqual(self.indices()[deploy.THIRD_EXIT_HOST], 6)

    def test_shares_that_do_not_agree_are_refused_and_nothing_changes(self) -> None:
        # В наборе стенда все доли одинаковые: на одной прямой они не лежат.
        self.enable()
        self.enable_third()
        before = self.vault_path.read_bytes()
        with self.assertRaises(SystemExit) as raised:
            self.ensure()
        self.assertIn("не согласованы", str(raised.exception))
        self.assertEqual(self.vault_path.read_bytes(), before)


if __name__ == "__main__":
    import unittest

    unittest.main()
