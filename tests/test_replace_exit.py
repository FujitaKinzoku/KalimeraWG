"""Замена EXIT новым сервером: kalimera-deploy --resume --replace-exit.

Самое уязвимое место каскада - зарубежный адрес EXIT: блокируют именно его.
Резервный EXIT берёт трафик на себя сам, но вернуть запас раньше было нечем:
установщик умел подключать и отключать только резервный сервер, а с недоступным
основным не проходил ни один deploy. Здесь проверяется, что новый сервер занимает
место основного целиком, что прежнему ничего не остаётся от нового туннеля и что
отказ на любом шаге до установки ключа не меняет ни inventory, ни Vault.

С v4.0.0 одной командой заменялся только основной EXIT. Резервный и третий
заменялись в обход (отключить и подключить заново), проверка трафика не знала о
третьем EXIT, а второй сервер, не отвечающий по SSH, останавливал любую замену.
Классы ниже проверяют замену любого из трёх мест, проверку трафика по состоянию
переключателя путей, замену без сервера, который не отвечает, и вход на новый
сервер по ключу без пароля.
"""

from __future__ import annotations

import itertools
import json
import unittest
from pathlib import Path
from unittest import mock

from test_standby_exit import InstallerCase, deploy, read_vault, selector, write_vault
from test_transport_selector import TransportCase

ROOT = Path(__file__).parents[1]
OLD = "192.0.2.20"
NEW = "203.0.113.50"
STANDBY = "198.51.100.7"
THIRD = "198.51.100.9"
FRONT = "192.0.2.30"


class ReplaceCase(InstallerCase):
    def setUp(self) -> None:
        super().setUp()
        entry = deploy.load_yaml(self.entry_path)
        entry.update(
            {
                "entry_exit_tunnel_address": "10.77.0.2/32",
                "entry_exit_endpoint": f"{OLD}:443",
                "awg3_peer_endpoint_host": OLD,
                "awg3_transit_obfuscation": dict(entry["entry_awg1_obfuscation"]),
            }
        )
        deploy.yaml_write(self.entry_path, entry)
        exit_vars = deploy.load_yaml(self.exit_path)
        exit_vars.update(
            {
                "exit_awg_obfuscation": dict(entry["entry_awg1_obfuscation"]),
                "awg3_transit_obfuscation": dict(entry["entry_awg1_obfuscation"]),
                "runtime_secrets_advertise_ipv4": OLD,
            }
        )
        deploy.yaml_write(self.exit_path, exit_vars)
        # Установленный сервер: вход kalimera с паролем sudo из Vault.
        hosts = deploy.load_yaml(self.hosts_path)
        hosts["all"]["children"]["exit"]["hosts"]["exit-managed"].update(
            {
                "ansible_become": True,
                "ansible_become_method": "sudo",
                "ansible_become_password": "{{ vault_exit_kalimera_password }}",
                "ansible_ssh_private_key_file": str(self.home / ".ssh" / "awg-iac-production"),
                "security_allow_ssh_port_change": False,
                "security_previous_ssh_port": 22,
                "security_automation_source_ipv4": "192.0.2.10",
            }
        )
        deploy.yaml_write(self.hosts_path, hosts)
        vault = read_vault(self.vault_path)
        vault.update(
            {
                "vault_awg_entry_exit_private_key": "old-entry-transit-key",
                "vault_awg_entry_exit_peer_public_key": "old-exit-public",
                "vault_awg_entry_exit_entry_public_key": "old-entry-public",
                "vault_awg_entry_exit_psk": "old-psk",
                "vault_awg3_header_protection_key": "old-header-key",
                "vault_exit_peers": [{"name": "entry", "public_key": "old-entry-public",
                                      "allowed_ips": ["10.77.0.2/32"], "preshared_key": "old-psk"}],
                "vault_runtime_exchange_private_keys": {
                    "entry-managed": "entry-exchange", "exit-managed": "old-exit-exchange",
                },
                "vault_runtime_exchange_public_keys": {
                    "entry-managed": "entry-exchange-pub", "exit-managed": "old-exit-exchange-pub",
                },
            }
        )
        write_vault(self.vault_path, vault)
        self.dns: dict[str, str] = {}
        self.all_vars_before = self.all_path.read_text(encoding="utf-8")

    def traffic_through(self, interface: str) -> None:
        """Какой интерфейс выбрал переключатель путей на этом ENTRY."""
        state_dir = Path(self.tmp.name) / "exit-path"
        state_dir.mkdir(exist_ok=True)
        (state_dir / "active").write_text(interface + "\n", encoding="utf-8")
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_exit_path_state_dir"] = str(state_dir)
        deploy.yaml_write(self.entry_path, entry)

    def snapshot(self) -> tuple:
        return (
            self.hosts_path.read_text(encoding="utf-8"),
            self.entry_path.read_text(encoding="utf-8"),
            self.exit_path.read_text(encoding="utf-8"),
            self.all_path.read_text(encoding="utf-8"),
            read_vault(self.vault_path),
        )

    def replace(
        self,
        address: str = NEW,
        user: str = "root",
        confirmations: tuple[bool, ...] = (True,),
        tls_name: str | None = None,
        bootstrap: object = None,
        route: dict | None = None,
        target: str = "primary",
        silent: tuple[str, ...] = (),
        password: str = "initial-password",
        key_accepted: bool = True,
        sudo_without_password: bool = True,
        state_root: Path | None = None,
        inventory_at_start: str = "",
        skip_allowed: bool = False,
        key_file: str = "",
    ) -> bool:
        """silent - адреса серверов каскада, которые не отвечают по SSH.

        key_file - ответ на вопрос о файле ключа владельца. Вопрос задаётся после
        пустого пароля; пустой ответ - на сервере уже стоит управляющий ключ. При
        отказе сервера вопрос повторяется, поэтому пустых ответов сколько угодно.
        """
        answers = itertools.chain(
            [address, user] + ([key_file] if not password else [])
            + ([tls_name] if tls_name is not None else []),
            itertools.repeat("") if not password else [],
        )
        ports = iter([22, 56777])
        decisions = iter(confirmations)
        self.events: list[str] = []
        self.probed: list[str] = []

        def bootstrap_key(*_args, **_kwargs) -> str:
            self.events.append("bootstrap")
            if isinstance(bootstrap, BaseException):
                raise bootstrap
            return "initial-password"

        def forget(host: str, ports_: set[int]) -> None:
            self.events.append(f"forget {host} {sorted(ports_)}")

        def answers_ssh(host: str, *_rest: object) -> bool:
            self.probed.append(host)
            # Новый сервер отвечает по ключу, только если ключ на нём уже стоит.
            return key_accepted if host == address else host not in silent

        with mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(answers)) as asked, \
                mock.patch.object(deploy, "prompt_port", side_effect=lambda *_a, **_k: next(ports)), \
                mock.patch.object(deploy, "prompt_bool", side_effect=lambda *_a, **_k: next(decisions)) as confirmed, \
                mock.patch.object(deploy.getpass, "getpass", return_value=password), \
                mock.patch.object(deploy, "ssh_connection_works", side_effect=answers_ssh), \
                mock.patch.object(deploy, "passwordless_sudo_works", return_value=sudo_without_password), \
                mock.patch.object(deploy, "require_public_endpoint"), \
                mock.patch.object(
                    deploy, "resolve_single_public_ipv4",
                    side_effect=lambda value, _label: self.dns.get(value, value),
                ), \
                mock.patch.object(deploy, "bootstrap_key", side_effect=bootstrap_key), \
                mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", return_value="192.0.2.10"), \
                mock.patch.object(
                    deploy, "probe_tcp_route", return_value=dict(route or self.CLEAN_ROUTE)
                ), \
                mock.patch.object(deploy, "forget_ssh_host", side_effect=forget), \
                mock.patch.object(deploy, "ui_panel") as panel, \
                mock.patch("builtins.print") as printed:
            self.asked = asked
            self.confirmed = confirmed
            self.panel = panel
            self.printed = printed
            return deploy.replace_exit(
                self.production, self.vault_password, target, state_root, inventory_at_start, skip_allowed
            )

    def primary(self) -> dict:
        return deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"]["exit-managed"]

    def exit_host(self, name: str) -> dict:
        return deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"][name]

    def path_state(self, active: str, failing: tuple[str, ...] = (), known: bool = True) -> None:
        """Что записал переключатель путей: интерфейс с трафиком и пути, чья проверка не проходит."""
        self.traffic_through(active)
        state_dir = Path(self.tmp.name) / "exit-path"
        if known:
            paths = {name: {"fail": 5 if name in failing else 0} for name in ("primary", "standby", "third")}
            (state_dir / "state.json").write_text(json.dumps({"paths": paths}), encoding="utf-8")
        else:
            (state_dir / "state.json").unlink(missing_ok=True)

    def enable_third(self, address: str = THIRD) -> bool:
        answers = iter([address, "root", ""])
        ports = iter([22, 56777])
        with mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(answers)), \
                mock.patch.object(deploy, "prompt_port", side_effect=lambda *_a, **_k: next(ports)), \
                mock.patch.object(deploy.getpass, "getpass", return_value="third-password"), \
                mock.patch.object(deploy, "require_public_endpoint"), \
                mock.patch.object(deploy, "resolve_single_public_ipv4", side_effect=lambda value, _label: value), \
                mock.patch.object(deploy, "bootstrap_key", return_value="third-password"), \
                mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", return_value="192.0.2.10"), \
                mock.patch.object(deploy, "probe_tcp_route", return_value=dict(self.CLEAN_ROUTE)), \
                mock.patch.object(deploy, "prompt_bool", return_value=False), \
                mock.patch.object(deploy, "ui_panel"), \
                mock.patch("builtins.print"):
            return deploy.enable_third_exit(self.production, self.vault_password)


class ReplaceTests(ReplaceCase):
    def test_new_server_takes_the_place_of_the_primary_everywhere(self) -> None:
        old_profile = deploy.load_yaml(self.entry_path)["entry_awg1_obfuscation"]
        self.assertTrue(self.replace())
        host = self.primary()
        self.assertEqual(
            {key: host[key] for key in (
                "ansible_host", "ansible_user", "ansible_port", "ssh_listen_port",
                "security_allow_ssh_port_change", "security_automation_source_ipv4",
                "runtime_secrets_share_index", "ansible_become",
            )},
            {
                "ansible_host": NEW, "ansible_user": "root", "ansible_port": 22,
                "ssh_listen_port": 56777, "security_allow_ssh_port_change": True,
                "security_automation_source_ipv4": "192.0.2.10",
                # Доля ключа хранилища та же: её номер закреплён за местом в каскаде.
                "runtime_secrets_share_index": 2, "ansible_become": True,
            },
        )
        # От прежнего входа kalimera ничего не осталось: новый сервер ещё с root.
        for stale in ("ansible_become_password", "ansible_become_method", "security_previous_ssh_port"):
            self.assertNotIn(stale, host)
        entry = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry["security_interserver_peer_ipv4"], NEW)
        self.assertEqual(entry["entry_exit_endpoint"], f"{NEW}:443")
        self.assertEqual(entry["awg3_peer_endpoint_host"], NEW)
        exit_vars = deploy.load_yaml(self.exit_path)
        self.assertEqual(exit_vars["runtime_secrets_advertise_ipv4"], NEW)
        # Адрес ENTRY на стороне EXIT не тронут.
        self.assertEqual(exit_vars["security_interserver_peer_ipv4"], "192.0.2.10")
        # Профиль маскировки новый и один на обе стороны туннеля; S4 прежний: он
        # входит в расчёт MTU, записанного в клиентских конфигах.
        profile = entry["entry_awg1_obfuscation"]
        self.assertNotEqual(profile, old_profile)
        self.assertEqual(profile["s4"], old_profile["s4"])
        self.assertEqual(entry["awg3_transit_obfuscation"], profile)
        self.assertEqual(exit_vars["exit_awg_obfuscation"], profile)
        self.assertEqual(exit_vars["awg3_transit_obfuscation"], profile)
        # Новый сервер проходит тот же двухшаговый переход SSH, что при установке.
        self.assertIs(deploy.load_yaml(self.all_path)["security_finalize_admin_access"], False)
        self.assertIn(f"forget {OLD} [22, 56777]", self.events)
        self.assertLess(self.events.index("bootstrap"), self.events.index(f"forget {OLD} [22, 56777]"))
        self.assertIn(f"{OLD} → {NEW}", self.printed.call_args.args[0])

    def test_old_server_keeps_nothing_of_the_new_tunnel(self) -> None:
        before = read_vault(self.vault_path)
        self.replace()
        vault = read_vault(self.vault_path)
        # По одному имени в строке: два имени переменных подряд сканер секретов
        # принимает за пару «ключ - значение».
        rotated = (
            "vault_awg_entry_exit_private_key",
            "vault_awg_entry_exit_peer_public_key",
            "vault_awg_entry_exit_entry_public_key",
            "vault_awg_entry_exit_psk",
            "vault_awg_exit_private_key",
            "vault_awg3_header_protection_key",
        )
        for key in rotated:
            self.assertNotEqual(vault[key], before[key], key)
        # Обе стороны согласованы между собой.
        self.assertEqual(
            deploy.awg_public_key(vault["vault_awg_exit_private_key"]),
            vault["vault_awg_entry_exit_peer_public_key"],
        )
        self.assertEqual(
            deploy.awg_public_key(vault["vault_awg_entry_exit_private_key"]),
            vault["vault_awg_entry_exit_entry_public_key"],
        )
        self.assertEqual(
            vault["vault_exit_peers"],
            [{
                "name": "entry",
                "public_key": vault["vault_awg_entry_exit_entry_public_key"],
                "allowed_ips": ["10.77.0.2/32"],
                "preshared_key": vault["vault_awg_entry_exit_psk"],
            }],
        )
        # Ключи обмена долями хранилища у нового сервера будут свои: запись
        # прежнего убрана, её создаст следующий шаг deploy.
        self.assertEqual(vault["vault_runtime_exchange_private_keys"], {"entry-managed": "entry-exchange"})
        self.assertEqual(vault["vault_runtime_exchange_public_keys"], {"entry-managed": "entry-exchange-pub"})
        with mock.patch("builtins.print"):
            deploy.ensure_runtime_secret_material(self.production, self.vault_password)
        renewed = read_vault(self.vault_path)["vault_runtime_exchange_private_keys"]["exit-managed"]
        self.assertNotEqual(renewed, "old-exit-exchange")
        # Учётные записи те же, что на прежнем EXIT, и остальной Vault не тронут.
        for key in ("vault_exit_kalimera_password", "vault_exit_kalimera_password_hash",
                    "vault_exit_root_password_hash", "vault_entry_kalimera_password",
                    "vault_runtime_secret_shares", "vault_runtime_secret_key_sha256"):
            self.assertEqual(vault[key], before[key], key)

    def test_owner_is_told_what_stays_on_the_old_server(self) -> None:
        self.replace()
        text = " ".join(self.panel.call_args.args[1])
        self.assertIn(f"Прежний сервер ({OLD}) не изменяется", text)
        self.assertIn("удалите его у хостера", text)
        # Без резервного EXIT замена - это перерыв, и об этом сказано до вопроса.
        self.assertIn("зарубежный трафик не будет работать", text)
        self.confirmed.assert_called_once_with("Заменить основной EXIT новым сервером", False)

    def test_declined_replacement_changes_nothing(self) -> None:
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(confirmations=(False,))
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.events, [])

    def test_server_that_refuses_the_key_changes_nothing(self) -> None:
        # Неверный пароль, закрытый порт, сервер ещё не готов: всё это выясняется до
        # того, как inventory и Vault перестанут описывать работающий каскад.
        before = self.snapshot()
        with self.assertRaises(SystemExit):
            self.replace(bootstrap=SystemExit("Не удалось установить SSH-ключ"))
        self.assertEqual(self.snapshot(), before)

    def test_lossy_route_is_reported_before_anything_changes(self) -> None:
        before = self.snapshot()
        lossy = {"count": 100, "clean": 90, "slow": 8, "failed": 2, "rtt_ms": 90}
        with self.assertRaises(SystemExit) as stopped:
            self.replace(confirmations=(True, False), route=lossy)
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn("bootstrap", self.events)
        self.assertIn("Новый основной EXIT не подключён", self.printed.call_args.args[0])

    def test_address_of_another_cascade_server_is_refused(self) -> None:
        before = self.snapshot()
        for taken in ("192.0.2.10", "192.0.2.30"):
            with self.assertRaises(SystemExit) as stopped:
                self.replace(address=taken)
            self.assertIn("уже занят другим сервером каскада", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)

    def test_quarantined_address_is_released_before_the_reinstalled_server_is_connected(self) -> None:
        # ENTRY сам отклоняет соединения с этим адресом: проверка маршрута винила бы хостера.
        before = self.snapshot()
        record = Path(self.tmp.name) / "quarantine.json"
        record.write_text(json.dumps({"primary": {"address": OLD}}), encoding="utf-8")
        with mock.patch.object(deploy, "EXIT_PATH_SCRIPT", record), \
                mock.patch.object(deploy, "EXIT_PATH_QUARANTINE", record):
            with self.assertRaises(SystemExit) as stopped:
                self.replace(address=OLD, confirmations=(True, True))
            self.assertIn("exit-path quarantine off", str(stopped.exception))
            self.assertEqual((self.snapshot(), self.events), (before, []))
            # Новому адресу карантин прежнего не мешает.
            self.assertTrue(self.replace())

    def test_reinstalled_server_on_the_same_address_is_confirmed(self) -> None:
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(address=OLD, confirmations=(True, False))
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(self.snapshot(), before)
        self.assertTrue(self.replace(address=OLD, confirmations=(True, True)))
        self.assertEqual(
            self.confirmed.call_args.args[0],
            "Адрес совпадает с нынешним основным EXIT. Сервер переустановлен начисто",
        )
        # Переустановленный сервер предъявит новый ключ узла: прежняя запись о нём
        # убирается до первого подключения.
        self.assertEqual(self.events, [f"forget {OLD} [22, 56777]", "bootstrap"])
        self.assertEqual(self.primary()["ansible_host"], OLD)

    def test_sudo_user_gets_its_password_into_the_vault(self) -> None:
        self.replace(user="ubuntu")
        self.assertEqual(self.primary()["ansible_user"], "ubuntu")
        self.assertEqual(self.primary()["ansible_become_password"], "{{ vault_exit_become_password }}")
        self.assertEqual(read_vault(self.vault_path)["vault_exit_become_password"], "initial-password")

    def test_userspace_transit_is_refused(self) -> None:
        entry = deploy.load_yaml(self.entry_path)
        entry["awg3_transit_enabled"] = True
        deploy.yaml_write(self.entry_path, entry)
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace()
        self.assertIn("kernel-модулем AmneziaWG", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)


class ReplaceWithStandbyTests(ReplaceCase):
    def setUp(self) -> None:
        super().setUp()
        self.enable()
        self.dns = {}

    def test_traffic_on_the_primary_stops_the_replacement(self) -> None:
        # Deploy удерживает путь от переключения: трафик, оставшийся на основном
        # EXIT, не шёл бы никуда до конца установки нового сервера.
        self.traffic_through("awg3")
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace()
        self.assertIn("exit-path use standby", str(stopped.exception))
        self.assertIn("exit-path auto", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)

    def test_standby_carries_the_traffic_and_stays_untouched(self) -> None:
        self.traffic_through("awg4")
        hosts_before = deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"]
        entry_before = deploy.load_yaml(self.entry_path)
        vault_before = read_vault(self.vault_path)
        self.assertTrue(self.replace())
        hosts = deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"]
        self.assertEqual(list(hosts), ["exit-managed", deploy.STANDBY_EXIT_HOST])
        self.assertEqual(hosts[deploy.STANDBY_EXIT_HOST], hosts_before[deploy.STANDBY_EXIT_HOST])
        entry = deploy.load_yaml(self.entry_path)
        for key, value in entry_before.items():
            if key.startswith("entry_standby_exit_"):
                self.assertEqual(entry[key], value, key)
        vault = read_vault(self.vault_path)
        for key in deploy.STANDBY_EXIT_VAULT_KEYS:
            if key in vault_before:
                self.assertEqual(vault[key], vault_before[key], key)
        # S4 у обоих туннелей по-прежнему один: MTU каскада общий.
        self.assertEqual(
            entry["entry_awg1_obfuscation"]["s4"], entry["entry_standby_exit_obfuscation"]["s4"]
        )
        text = " ".join(self.panel.call_args.args[1])
        self.assertIn("трафик всё это время идёт через резервный EXIT", text)
        self.assertNotIn("не будет работать", text)

    def test_address_of_the_standby_is_refused(self) -> None:
        self.traffic_through("awg4")
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(address=STANDBY)
        self.assertIn("уже занят другим сервером каскада", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)


class ReplaceWithFallbackTransportTests(ReplaceCase):
    """Запасной транспорт: имя должно указывать на новый адрес, ключ - новый."""

    def setUp(self) -> None:
        super().setUp()
        self.enable()
        self.traffic_through("awg4")
        hosts = deploy.load_yaml(self.hosts_path)
        exit_hosts = hosts["all"]["children"]["exit"]["hosts"]
        exit_hosts["exit-managed"]["transit_tls_server_name"] = "st-4k7m2x.example.com"
        exit_hosts[deploy.STANDBY_EXIT_HOST]["transit_tls_server_name"] = "lm-9vu8g1.example.com"
        deploy.yaml_write(self.hosts_path, hosts)
        all_vars = deploy.load_yaml(self.all_path)
        all_vars.update({"transit_tls_enabled": True, "transit_tls_port": 443})
        deploy.yaml_write(self.all_path, all_vars)
        vault = read_vault(self.vault_path)
        vault[deploy.TRANSIT_TLS_VAULT_KEY] = {
            "exit-managed": {"uuid": "old-uuid", "certificate": "old-cert", "private_key": "old-key"},
            deploy.STANDBY_EXIT_HOST: {"uuid": "standby-uuid", "certificate": "standby-cert",
                                       "private_key": "standby-key"},
        }
        write_vault(self.vault_path, vault)

    def test_name_that_still_points_at_the_old_address_stops_the_replacement(self) -> None:
        self.dns = {"st-4k7m2x.example.com": OLD}
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(tls_name="st-4k7m2x.example.com")
        self.assertIn(f"указывает на {OLD}, а адрес нового EXIT - {NEW}", str(stopped.exception))
        self.assertIn("Исправьте A-запись", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn("bootstrap", self.events)
        # Прежнее имя предложено по умолчанию: обычно меняют запись, а не имя.
        self.assertEqual(self.asked.call_args.args[1], "st-4k7m2x.example.com")

    def test_new_server_gets_its_own_certificate_and_identifier(self) -> None:
        self.dns = {"st-4k7m2x.example.com": NEW}
        self.assertTrue(self.replace(tls_name="st-4k7m2x.example.com"))
        material = read_vault(self.vault_path)[deploy.TRANSIT_TLS_VAULT_KEY]
        self.assertEqual(
            material[deploy.STANDBY_EXIT_HOST],
            {"uuid": "standby-uuid", "certificate": "standby-cert", "private_key": "standby-key"},
        )
        new = material["exit-managed"]
        self.assertNotEqual(new["uuid"], "old-uuid")
        self.assertIn("BEGIN CERTIFICATE", new["certificate"])
        self.assertIn("PRIVATE KEY", new["private_key"])
        self.assertEqual(self.primary()["transit_tls_server_name"], "st-4k7m2x.example.com")

    def test_another_name_may_be_given_but_not_the_standby_one(self) -> None:
        self.dns = {"nw-7q2c5d.example.com": NEW, "lm-9vu8g1.example.com": NEW}
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(tls_name="lm-9vu8g1.example.com")
        self.assertIn("своё имя запасного транспорта", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)
        self.assertTrue(self.replace(tls_name="nw-7q2c5d.example.com"))
        self.assertEqual(self.primary()["transit_tls_server_name"], "nw-7q2c5d.example.com")


class ThreeExitCase(ReplaceCase):
    """Установленный каскад с основным, резервным и третьим EXIT."""

    def setUp(self) -> None:
        super().setUp()
        self.enable()
        self.enable_third()
        self.dns = {}
        # Подключение каждого сервера оставляет переход SSH незавершённым. Здесь
        # он давно пройден: вход kalimera, управляемый порт.
        all_vars = deploy.load_yaml(self.all_path)
        all_vars["security_finalize_admin_access"] = True
        deploy.yaml_write(self.all_path, all_vars)
        hosts = deploy.load_yaml(self.hosts_path)
        for name in (deploy.STANDBY_EXIT_HOST, deploy.THIRD_EXIT_HOST):
            hosts["all"]["children"]["exit"]["hosts"][name].update(
                {
                    "ansible_user": "kalimera",
                    "ansible_port": 56777,
                    "ansible_become_method": "sudo",
                    "ansible_become_password": "{{ vault_exit_kalimera_password }}",
                    "security_allow_ssh_port_change": False,
                    "security_previous_ssh_port": 22,
                }
            )
        deploy.yaml_write(self.hosts_path, hosts)
        self.state_root = Path(self.tmp.name) / "state"
        self.state_root.mkdir()

    def applied(self) -> str:
        """Записать, что нынешний inventory применён целиком; вернуть его отпечаток."""
        digest = deploy.cascade_state.inventory_digest(self.production)
        deploy.cascade_state.remember_applied(
            self.state_root, {"id": "0123456789ab", "version": "4.0.0", "commit": "", "inventory": digest}, "run"
        )
        return digest


class ReplaceReserveTests(ThreeExitCase):
    """Резервный и третий EXIT заменяются так же, как основной: одной командой."""

    PLACES = (
        ("standby", "exit-standby-managed", STANDBY, "резервный EXIT", "РЕЗЕРВНОГО EXIT"),
        ("third", "exit-third-managed", THIRD, "третий EXIT", "ТРЕТЬЕГО EXIT"),
    )

    def test_new_server_takes_the_place_of_a_reserve_exit(self) -> None:
        for name, host_name, old, who, title in self.PLACES:
            new = NEW if name == "standby" else "203.0.113.60"
            with self.subTest(place=name):
                self.path_state("awg3")
                prefix = f"entry_{name}_exit_"
                host_before = self.exit_host(host_name)
                entry_before = deploy.load_yaml(self.entry_path)
                exit_before = self.exit_path.read_text(encoding="utf-8")
                vault_before = read_vault(self.vault_path)
                self.assertTrue(self.replace(address=new, target=name))
                host = self.exit_host(host_name)
                self.assertEqual(
                    {key: host[key] for key in (
                        "ansible_host", "ansible_user", "ansible_port", "ssh_listen_port",
                        "security_allow_ssh_port_change", "runtime_secrets_advertise_ipv4",
                    )},
                    {
                        "ansible_host": new, "ansible_user": "root", "ansible_port": 22,
                        "ssh_listen_port": 56777, "security_allow_ssh_port_change": True,
                        "runtime_secrets_advertise_ipv4": new,
                    },
                )
                for stale in ("ansible_become_password", "ansible_become_method", "security_previous_ssh_port"):
                    self.assertNotIn(stale, host)
                # Место в каскаде прежнее: адреса внутри туннеля, порт на ENTRY, доля
                # ключа хранилища и имена секретов остаются за ним.
                for key in ("exit_standby", "exit_awg_address", "exit_awg_subnet", "awg_interserver_entry_address",
                            "awg3_peer_endpoint_port", "awg3_peer_tunnel_address", "awg3_transit_private_key",
                            "vault_exit_peers", "runtime_secrets_share_index"):
                    self.assertEqual(host.get(key), host_before.get(key), key)
                entry = deploy.load_yaml(self.entry_path)
                self.assertEqual(entry[prefix + "public_ipv4"], new)
                self.assertEqual(entry[prefix + "endpoint"], f"{new}:443")
                for key in ("tunnel_address", "peer_tunnel_address", "subnet", "listen_port", "interface", "host"):
                    self.assertEqual(entry[prefix + key], entry_before[prefix + key], key)
                # Профиль маскировки новый и один на обе стороны; S4 общий для каскада.
                profile = entry[prefix + "obfuscation"]
                self.assertNotEqual(profile, entry_before[prefix + "obfuscation"])
                self.assertEqual(profile["s4"], entry["entry_awg1_obfuscation"]["s4"])
                self.assertEqual(host["exit_awg_obfuscation"], profile)
                self.assertEqual(host["awg3_transit_obfuscation"], profile)
                # Остальные серверы и общие настройки группы не тронуты.
                for key, value in entry_before.items():
                    if not key.startswith(prefix):
                        self.assertEqual(entry[key], value, key)
                self.assertEqual(self.exit_path.read_text(encoding="utf-8"), exit_before)
                vault = read_vault(self.vault_path)
                rotated = {
                    f"vault_awg_entry_{name}_exit_private_key",
                    f"vault_awg_entry_{name}_exit_peer_public_key",
                    f"vault_awg_entry_{name}_exit_entry_public_key",
                    f"vault_awg_entry_{name}_exit_psk",
                    f"vault_awg_{name}_exit_private_key",
                    f"vault_awg_{name}_header_protection_key",
                    f"vault_{name}_exit_peers",
                }
                for key, value in vault_before.items():
                    if key in rotated:
                        self.assertNotEqual(vault[key], value, key)
                    elif not key.startswith("vault_runtime_exchange_"):
                        self.assertEqual(vault.get(key), value, key)
                self.assertEqual(
                    deploy.awg_public_key(vault[f"vault_awg_{name}_exit_private_key"]),
                    vault[f"vault_awg_entry_{name}_exit_peer_public_key"],
                )
                self.assertEqual(
                    vault[f"vault_{name}_exit_peers"],
                    [{
                        "name": "entry",
                        "public_key": vault[f"vault_awg_entry_{name}_exit_entry_public_key"],
                        "allowed_ips": [entry[prefix + "tunnel_address"]],
                        "preshared_key": vault[f"vault_awg_entry_{name}_exit_psk"],
                    }],
                )
                self.assertEqual(self.panel.call_args.args[0], f"ЗАМЕНА {title}")
                self.assertEqual(self.confirmed.call_args_list[0].args, (f"Заменить {who} новым сервером", False))
                self.assertIn(f"{who} заменён ({old} → {new})", self.printed.call_args.args[0])
                self.assertIn(f"forget {old} [22, 56777]", self.events)
                self.assertIs(deploy.load_yaml(self.all_path)["security_finalize_admin_access"], False)

    def test_place_that_is_not_in_the_cascade_cannot_be_replaced(self) -> None:
        hosts = deploy.load_yaml(self.hosts_path)
        del hosts["all"]["children"]["exit"]["hosts"]["exit-third-managed"]
        deploy.yaml_write(self.hosts_path, hosts)
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(target="third")
        self.assertIn("нет третьего EXIT", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)


class TrafficGuardTests(ThreeExitCase):
    """Замена не обрывает трафик: он обязан идти через другой EXIT."""

    def test_traffic_on_the_third_lets_the_primary_be_replaced(self) -> None:
        # Найдено разбором v4.0.0: проверка знала только резервный EXIT и при
        # трафике на третьем отказывала, говоря, что он идёт через основной.
        self.path_state("awg5")
        self.assertTrue(self.replace())
        text = " ".join(self.panel.call_args.args[1])
        self.assertIn("трафик всё это время идёт через третий EXIT", text)

    def test_traffic_on_the_replaced_server_stops_the_replacement(self) -> None:
        for interface, name, who in (("awg3", "primary", "основной EXIT"), ("awg4", "standby", "резервный EXIT"),
                                     ("awg5", "third", "третий EXIT")):
            with self.subTest(place=name):
                self.path_state(interface)
                before = self.snapshot()
                with self.assertRaises(SystemExit) as stopped:
                    self.replace(target=name)
                text = str(stopped.exception)
                self.assertIn(f"трафик сейчас идёт через {who}", text)
                self.assertIn("exit-path auto", text)
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.probed, [], "серверы не опрашивались")

    def test_advice_names_a_path_whose_check_passes(self) -> None:
        self.path_state("awg3", failing=("standby",))
        with self.assertRaises(SystemExit) as stopped:
            self.replace()
        self.assertIn("exit-path use third;", str(stopped.exception))
        self.path_state("awg4", failing=("third",))
        with self.assertRaises(SystemExit) as stopped:
            self.replace(target="standby")
        self.assertIn("exit-path use primary;", str(stopped.exception))

    def test_no_working_exit_left_is_not_a_dead_end(self) -> None:
        # Трафик числится за заменяемым сервером, а переводить его некуда: проверка
        # остальных EXIT не проходит. Отказ здесь оставлял каскад без выхода.
        self.path_state("awg3", failing=("primary", "standby", "third"))
        self.assertTrue(self.replace())
        text = " ".join(self.panel.call_args.args[1])
        self.assertIn("зарубежной связи нет и сейчас", text)
        self.assertEqual(self.primary()["ansible_host"], NEW)

    def test_only_working_exit_is_not_replaced_while_the_others_are_silent(self) -> None:
        # Найдено независимой проверкой: трафик идёт через исправный основной EXIT,
        # а проверка резервного и третьего не проходит. Замена основного начиналась
        # с пояснением «зарубежной связи нет и сейчас» и обрывала единственную связь.
        self.path_state("awg3", failing=("standby", "third"))
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace()
        text = str(stopped.exception)
        self.assertIn("трафик сейчас идёт через основной EXIT, и это единственный путь", text)
        self.assertIn("резервный EXIT, третий EXIT не отвечает", text)
        self.assertIn("kalimera-deploy --resume --replace-exit standby", text)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.probed, [], "серверы не опрашивались")
        # То же для резервного, через который идёт трафик.
        self.path_state("awg4", failing=("primary", "third"))
        with self.assertRaises(SystemExit) as stopped:
            self.replace(target="standby")
        self.assertIn("--replace-exit primary", str(stopped.exception))
        # EXIT, который не отвечает, при этом заменяется: трафик идёт не через него.
        self.path_state("awg3", failing=("standby", "third"))
        self.assertTrue(self.replace(target="standby"))
        self.assertIn("трафик всё это время идёт через основной EXIT", " ".join(self.panel.call_args.args[1]))

    def test_unknown_state_of_the_paths_is_treated_as_working(self) -> None:
        # Переключатель не записал состояние путей: считается, что трафик есть куда
        # перевести, и замена сервера с трафиком не начинается.
        self.path_state("awg3", known=False)
        with self.assertRaises(SystemExit) as stopped:
            self.replace()
        self.assertIn("exit-path use standby;", str(stopped.exception))


class SilentServerTests(ThreeExitCase):
    """Вместе с заменяемым не отвечает ещё один сервер каскада."""

    def setUp(self) -> None:
        super().setUp()
        self.path_state("awg5")

    def test_replacement_without_a_silent_reserve_needs_consent(self) -> None:
        start = self.applied()
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(silent=(STANDBY,), confirmations=(True, False),
                         state_root=self.state_root, inventory_at_start=start)
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(self.snapshot(), before)
        self.assertIsNone(deploy.pending_replacement(self.state_root))
        question = self.confirmed.call_args.args[0]
        self.assertEqual(question, "Продолжить без сервера, который не отвечает (exit-standby-managed)")
        text = " ".join(self.panel.call_args.args[1])
        self.assertIn("Не отвечает по SSH и в замене не участвует: exit-standby-managed.", text)

        self.assertTrue(self.replace(silent=(STANDBY,), confirmations=(True, True),
                                     state_root=self.state_root, inventory_at_start=start))
        self.assertEqual(self.primary()["ansible_host"], NEW)
        mark = deploy.pending_replacement(self.state_root)
        self.assertEqual((mark["slot"], mark["host"], mark["skip"]),
                         ("primary", "exit-managed", ["exit-standby-managed"]))
        # Отпечаток - inventory, каким его оставила замена: по нему следующий запуск
        # узнаёт, что в inventory нет ничего, кроме неё.
        self.assertEqual(mark["inventory"], deploy.cascade_state.inventory_digest(self.production))
        self.assertNotEqual(mark["inventory"], start)

    def test_front_may_be_silent_too_and_the_key_skips_the_question(self) -> None:
        start = self.applied()
        self.assertTrue(self.replace(silent=(STANDBY, FRONT), confirmations=(True,), skip_allowed=True,
                                     state_root=self.state_root, inventory_at_start=start))
        self.assertEqual(deploy.pending_replacement(self.state_root)["skip"],
                         ["exit-standby-managed", "front-managed"])

    def test_silent_primary_is_replaced_first(self) -> None:
        # Основной EXIT в запуске обязателен: пока он не отвечает, заменить можно
        # только его самого.
        start = self.applied()
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(target="standby", silent=(OLD,), state_root=self.state_root, inventory_at_start=start)
        text = str(stopped.exception)
        self.assertIn(f"Основной EXIT ({OLD}) не отвечает по SSH", text)
        self.assertIn("kalimera-deploy --resume --replace-exit primary", text)
        self.assertEqual(self.snapshot(), before)
        # Сам заменяемый сервер не опрашивается: он может быть мёртв.
        self.assertTrue(self.replace(silent=(OLD,), state_root=self.state_root, inventory_at_start=start))
        self.assertNotIn(OLD, self.probed)

    def test_replacement_without_a_server_needs_a_fully_applied_inventory(self) -> None:
        start = self.applied()
        all_vars = deploy.load_yaml(self.all_path)
        all_vars["transit_tls_port"] = 8443
        deploy.yaml_write(self.all_path, all_vars)
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(silent=(STANDBY,), confirmations=(True, True), state_root=self.state_root,
                         inventory_at_start=deploy.cascade_state.inventory_digest(self.production))
        self.assertIn("только поверх inventory, применённого целиком", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)
        self.assertNotEqual(deploy.cascade_state.inventory_digest(self.production), start)
        # Без каталога состояния сверить нечем: замена без сервера не начинается.
        with self.assertRaises(SystemExit):
            self.replace(silent=(STANDBY,), confirmations=(True, True))
        self.assertEqual(self.snapshot(), before)

    def test_unfinished_ssh_transition_is_finished_first(self) -> None:
        start = self.applied()
        all_vars = deploy.load_yaml(self.all_path)
        all_vars["security_finalize_admin_access"] = False
        deploy.yaml_write(self.all_path, all_vars)
        with self.assertRaises(SystemExit) as stopped:
            self.replace(silent=(STANDBY,), state_root=self.state_root, inventory_at_start=start)
        self.assertIn("не завершён переход SSH прежней операции", str(stopped.exception))

    def test_everything_answers_and_nothing_is_asked_or_skipped(self) -> None:
        start = self.applied()
        self.assertTrue(self.replace(state_root=self.state_root, inventory_at_start=start))
        self.assertEqual(self.confirmed.call_count, 1)
        self.assertEqual(deploy.pending_replacement(self.state_root)["skip"], [])
        self.assertEqual(sorted(set(self.probed) - {NEW}), sorted([FRONT, STANDBY, THIRD]))


class DomainWrittenBeforeTests(ThreeExitCase):
    """kalimera-deploy --domains меняет inventory вне применения и каскад не запирает."""

    def setUp(self) -> None:
        super().setUp()
        self.front_path = self.production / "group_vars" / "front.yml"
        front = deploy.load_yaml(self.front_path) if self.front_path.is_file() else {}
        deploy.yaml_write(self.front_path, {
            **front, "front_relay_enabled": True, "front_enabled": True, "front_access_modes": ["cdn"],
            "front_origin_domain": "front.example.com", "front_cdn_domain": "cdn.example.com",
            "front_xhttp_path": "/Path123"})
        self.applied()

    def domains(self, *words: str, problem: str = "") -> None:
        with mock.patch.object(deploy, "spare_domain_review", return_value=(problem, [])), \
                mock.patch.object(deploy, "prompt_bool", return_value=True), mock.patch("builtins.print"):
            deploy.run_domains_command(self.production, list(words), self.state_root)

    def digest(self) -> str:
        return deploy.cascade_state.inventory_digest(self.production)

    def settled(self) -> bool:
        return deploy.cascade_state.inventory_is_applied(self.state_root, self.digest())

    def skipped(self) -> list[str]:
        """Без кого пойдёт замена основного EXIT, пока третий молчит."""
        hosts = deploy.load_yaml(self.hosts_path)
        third = hosts["all"]["children"]["exit"]["hosts"][deploy.THIRD_EXIT_HOST]
        with mock.patch.object(deploy, "unreachable_servers", return_value=[("exit", deploy.THIRD_EXIT_HOST, third)]):
            return deploy.servers_skipped_by_replacement(
                hosts, deploy.load_yaml(self.all_path), "exit-managed", self.state_root, self.digest())

    def test_list_the_servers_do_not_read_counts_as_applied(self) -> None:
        for words, problem in ((("add", "new.example.net"), "не отвечает по HTTPS"), (("remove", "new.example.net"), "")):
            with self.subTest(words=words):
                before = self.digest()
                self.domains(*words, problem=problem)
                self.assertNotEqual(self.digest(), before)
                self.assertTrue(self.settled())
                self.assertEqual(deploy.stopped_run_inventory(self.state_root), "")
                self.assertEqual(self.skipped(), [deploy.THIRD_EXIT_HOST])

    def test_accepted_domain_waits_for_resume_but_blocks_nothing(self) -> None:
        self.domains("add", "new.example.net")
        self.assertFalse(self.settled())
        self.assertEqual(deploy.stopped_run_inventory(self.state_root, plain_only=True), self.digest())
        self.assertEqual(self.skipped(), [deploy.THIRD_EXIT_HOST])
        # Ещё одна команда поверх первой отметку продолжает.
        self.domains("add", "late.example.net", problem="не отвечает по HTTPS")
        self.assertFalse(self.settled())
        self.assertEqual(self.skipped(), [deploy.THIRD_EXIT_HOST])

    def test_unapplied_changes_of_another_run_stay_unapplied(self) -> None:
        front = deploy.load_yaml(self.front_path)
        deploy.yaml_write(self.front_path, {**front, "front_xhttp_path": "/Other456"})
        for problem in ("не отвечает по HTTPS", ""):
            self.domains("add", "new.example.net", problem=problem)
            self.assertFalse(self.settled())
            with self.assertRaises(SystemExit) as stopped:
                self.skipped()
            self.assertIn("ещё не применены целиком", str(stopped.exception))

    def test_interrupted_replacement_can_still_be_continued(self) -> None:
        deploy.remember_replacement(self.state_root, self.production, schema=1, slot="third", host=deploy.THIRD_EXIT_HOST)
        self.domains("add", "new.example.net")
        self.assertEqual(deploy.pending_replacement(self.state_root)["inventory"], self.digest())


class ReplacementMarkTests(ThreeExitCase):
    """Отметка о замене, которая ещё не применена целиком."""

    def setUp(self) -> None:
        super().setUp()
        self.path_state("awg5")
        self.start = self.applied()
        self.replace(silent=(STANDBY,), confirmations=(True, True),
                     state_root=self.state_root, inventory_at_start=self.start)

    def test_interrupted_run_leaves_the_inventory_it_wrote(self) -> None:
        # Запуск после замены пишет в inventory дальше (ключи обмена долями, итог
        # перехода SSH) и может оборваться: при выходе запоминается то, что есть.
        all_vars = deploy.load_yaml(self.all_path)
        all_vars["security_finalize_admin_access"] = True
        deploy.yaml_write(self.all_path, all_vars)
        self.assertNotEqual(deploy.pending_replacement(self.state_root)["inventory"],
                            deploy.cascade_state.inventory_digest(self.production))
        deploy.refresh_replacement(self.state_root, self.production)
        mark = deploy.pending_replacement(self.state_root)
        self.assertEqual(mark["inventory"], deploy.cascade_state.inventory_digest(self.production))
        self.assertEqual(mark["skip"], ["exit-standby-managed"])

    def test_only_the_replacement_and_its_plain_continuation_refresh_the_mark(self) -> None:
        # Найдено независимой проверкой: отметку при выходе обновлял любой запуск.
        # Команда, которая изменила inventory и остановилась, выдавала свои
        # изменения за замену, и следующий запуск применял их без пропущенного сервера.
        left = deploy.cascade_state.inventory_digest(self.production)
        self.assertEqual(deploy.pending_replacement(self.state_root)["inventory"], left)
        # Сама замена и обычное применение поверх того, что она оставила.
        self.assertTrue(deploy.refreshes_replacement(True, False, self.state_root, "до замены"))
        self.assertTrue(deploy.refreshes_replacement(False, False, self.state_root, left))
        # Другая команда отметку не обновляет.
        self.assertFalse(deploy.refreshes_replacement(False, True, self.state_root, left))
        # Она изменила inventory и остановилась: обычный запуск после неё - уже не
        # продолжение замены.
        all_vars = deploy.load_yaml(self.all_path)
        all_vars["entry_exit_fastest_path_enabled"] = True
        deploy.yaml_write(self.all_path, all_vars)
        after = deploy.cascade_state.inventory_digest(self.production)
        self.assertNotEqual(after, left)
        self.assertFalse(deploy.refreshes_replacement(False, False, self.state_root, after))
        # Без отметки обновлять нечего.
        deploy.forget_replacement(self.state_root)
        self.assertFalse(deploy.refreshes_replacement(False, False, self.state_root, left))
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn(
            "        if refreshes_replacement(\n"
            "            bool(alone_flags), bool(switch_flags or separate_modes), state_root, inventory_at_start\n"
            "        ):\n"
            "            atexit.register(refresh_replacement, state_root, production)\n", source)
        self.assertEqual(source.count("atexit.register(refresh_replacement"), 1)

    def test_consent_covers_only_the_servers_named_in_the_question(self) -> None:
        # Согласие продолжать без резервного EXIT не значит согласия на FRONT, который
        # замолчал после вопроса: раньше остаток запуска пропускал его молча.
        self.addCleanup(deploy.DEFERRED_HOSTS.clear)
        deploy.DEFERRED_HOSTS[:] = ["exit-standby-managed"]
        deploy.require_consented_deferral(self.state_root, False)
        deploy.DEFERRED_HOSTS[:] = ["exit-standby-managed", "front-managed"]
        with self.assertRaises(SystemExit) as stopped:
            deploy.require_consented_deferral(self.state_root, False)
        text = str(stopped.exception)
        self.assertIn("Не отвечает по SSH ещё один сервер: front-managed.", text)
        self.assertIn("kalimera-deploy --resume --skip-unreachable", text)
        # Ключ --skip-unreachable дал сам владелец: он относится ко всем.
        deploy.require_consented_deferral(self.state_root, True)
        deploy.DEFERRED_HOSTS.clear()
        deploy.require_consented_deferral(self.state_root, False)
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        # Ключ запоминается до того, как согласие в вопросе замены включит пропуск.
        self.assertLess(source.index("    skip_by_flag = bool(args.skip_unreachable)\n"),
                        source.index("                args.skip_unreachable = True\n"))
        tail = source[source.index("        DEFERRED_HOSTS[:] = verify_saved_inventory_access("):]
        self.assertLess(tail.index("require_consented_deferral(state_root, skip_by_flag)"),
                        tail.index("require_deferral_allowed("))

    def test_applied_replacement_drops_the_mark(self) -> None:
        hosts = deploy.load_yaml(self.hosts_path)
        all_vars = deploy.load_yaml(self.all_path)
        # Замена ещё идёт: inventory отличается от применённого.
        deploy.settle_replacement(
            self.state_root, hosts, all_vars, deploy.cascade_state.inventory_digest(self.production))
        self.assertIsNotNone(deploy.pending_replacement(self.state_root))
        # Применён, но переход SSH нового сервера не завершён: отметка нужна.
        digest = self.applied()
        deploy.settle_replacement(self.state_root, hosts, all_vars, digest)
        self.assertIsNotNone(deploy.pending_replacement(self.state_root))
        # Применён целиком: запуск оборвался в самом конце, отметку убирает следующий.
        hosts["all"]["children"]["exit"]["hosts"]["exit-managed"]["security_allow_ssh_port_change"] = False
        all_vars["security_finalize_admin_access"] = True
        deploy.settle_replacement(self.state_root, hosts, all_vars, digest)
        self.assertIsNone(deploy.pending_replacement(self.state_root))
        # Без отметки обе функции ничего не делают и не создают её.
        deploy.refresh_replacement(self.state_root, self.production)
        deploy.forget_replacement(self.state_root)
        self.assertIsNone(deploy.pending_replacement(self.state_root))


class KeyLoginTests(ReplaceCase):
    """Хостер создаёт сервер только с входом по SSH-ключу: пароля нет."""

    def test_server_with_the_control_key_needs_no_password(self) -> None:
        self.assertTrue(self.replace(password=""))
        self.assertNotIn("bootstrap", self.events)
        self.assertEqual(self.primary()["ansible_host"], NEW)
        shown = [call.args[0] for call in self.printed.call_args_list if call.args]
        # Ключ, который указывают хостеру, показан до вопроса о пароле.
        self.assertTrue(any("укажите при создании сервера" in line for line in shown))
        # Ключ стоит отдельной строкой с её начала: так он помещается в окно.
        self.assertIn("pub", shown)
        self.assertTrue(any("вход по управляющему ключу уже работает" in line for line in shown))

    def test_no_password_and_no_key_changes_nothing(self) -> None:
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(password="", key_accepted=False)
        self.assertIn("не принимает управляющий ключ", str(stopped.exception))
        self.assertIn("Ничего не изменено.", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)

    def test_sudo_user_without_a_password_gets_none_in_the_vault(self) -> None:
        vault = read_vault(self.vault_path)
        vault["vault_exit_become_password"] = "left-by-the-old-server"
        write_vault(self.vault_path, vault)
        self.assertTrue(self.replace(user="ubuntu", password=""))
        self.assertEqual(self.primary()["ansible_user"], "ubuntu")
        self.assertNotIn("ansible_become_password", self.primary())
        self.assertNotIn("vault_exit_become_password", read_vault(self.vault_path))

    def test_sudo_that_asks_for_a_password_is_named(self) -> None:
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(user="ubuntu", password="", sudo_without_password=False)
        self.assertIn("sudo пользователя ubuntu требует пароль", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)


class ChoiceTests(ThreeExitCase):
    """Какой EXIT заменяется: имя в ключе команды либо ответ владельца."""

    def choose(self, requested: str, answers: tuple[str, ...] = ()) -> str:
        replies = iter(answers)
        with mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(replies)) as asked, \
                mock.patch.object(deploy, "ui_panel") as panel, mock.patch("builtins.print"):
            self.asked = asked
            self.panel = panel
            return deploy.choose_exit_to_replace(self.production, requested)

    def test_named_place_is_taken_without_a_question(self) -> None:
        for name in ("primary", "standby", "third"):
            self.assertEqual(self.choose(name), name)
        self.asked.assert_not_called()

    def test_owner_picks_by_number_and_the_failing_server_is_suggested(self) -> None:
        self.path_state("awg3", failing=("standby",))
        self.assertEqual(self.choose(deploy.REPLACE_EXIT_ASK, ("5", "2")), "standby")
        self.assertEqual(self.asked.call_args.args, ("Номер сервера, который заменяется", "2"))
        lines = self.panel.call_args.args[1]
        self.assertEqual(lines, [
            f"1  основной EXIT  {OLD}: через него идёт зарубежный трафик",
            f"2  резервный EXIT  {STANDBY}: проверка пути не проходит",
            f"3  третий EXIT  {THIRD}",
        ])
        self.assertEqual(self.choose(deploy.REPLACE_EXIT_ASK, ("third",)), "third")

    def test_single_exit_is_replaced_without_a_question(self) -> None:
        hosts = deploy.load_yaml(self.hosts_path)
        for name in ("exit-standby-managed", "exit-third-managed"):
            del hosts["all"]["children"]["exit"]["hosts"][name]
        deploy.yaml_write(self.hosts_path, hosts)
        self.assertEqual(self.choose(deploy.REPLACE_EXIT_ASK), "primary")
        self.asked.assert_not_called()
        with self.assertRaises(SystemExit) as stopped:
            self.choose("standby")
        self.assertIn("В каскаде нет резервного EXIT", str(stopped.exception))


class CommandTests(unittest.TestCase):
    def test_admin_gateway_allows_the_command(self) -> None:
        gateway = (
            ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
        ).read_text(encoding="utf-8")
        # Команда передаёт рабочую учётную запись новому серверу, поэтому
        # выполняется только с паролем sudo.
        self.assertIn(
            "'--resume --replace-front'|'--resume --enable-standby-exit'|'--resume --enable-third-exit'|"
            "'--resume --replace-exit')",
            gateway,
        )
        self.assertIn('password_only "kalimera-deploy $*" ;;', gateway)
        self.assertIn("--replace-exit,", gateway)
        # Место можно назвать в самой команде: её присылает переключатель путей,
        # когда сервер нужно заменить.
        named = ("'--resume --replace-exit primary'|'--resume --replace-exit standby'|"
                 "'--resume --replace-exit third')")
        self.assertIn(named + '\n                password_only "kalimera-deploy $*" ;;', gateway)
        shell = (
            ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2"
        ).read_text(encoding="utf-8")
        self.assertIn(named + '\n                _kalimera_admin_password kalimera-deploy "$@" ;;', shell)

    def test_command_runs_alone_and_before_the_secret_material_step(self) -> None:
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        # Команда спрашивает данные сервера: она не объединяется с другими.
        self.assertIn('("--replace-exit", args.replace_exit),', source)
        # Ключи обмена долями новому серверу создаёт шаг, который идёт следом.
        self.assertLess(
            source.index("production, vault_password, choose_exit_to_replace(production, args.replace_exit),"),
            source.index("ensure_runtime_secret_material(production, vault_password)\n        pending"),
        )

    def test_key_names_the_place_or_lets_the_installer_ask(self) -> None:
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        block = source[source.index('        "--replace-exit",\n'):]
        block = block[:block.index("    parser.add_argument(")]
        self.assertIn('nargs="?"', block)
        self.assertIn("const=REPLACE_EXIT_ASK", block)
        self.assertIn('default=""', block)
        self.assertIn("choices=(REPLACE_EXIT_ASK, *(slot.name for slot in EXIT_SLOTS))", block)
        self.assertEqual([slot.name for slot in deploy.EXIT_SLOTS], ["primary", "standby", "third"])
        self.assertEqual([slot.host for slot in deploy.EXIT_SLOTS],
                         ["exit-managed", deploy.STANDBY_EXIT_HOST, deploy.THIRD_EXIT_HOST])

    def test_path_selector_names_the_command_for_each_exit(self) -> None:
        self.assertEqual(selector.REPLACE_ADVICE, {
            "primary": "kalimera-deploy --resume --replace-exit primary",
            "standby": "kalimera-deploy --resume --replace-exit standby",
            "third": "kalimera-deploy --resume --replace-exit third",
        })


class SelectorAddressChangeTests(TransportCase):
    """Переключатель путей: у пути сменился адрес сервера."""

    def on_tls(self) -> None:
        self.steps(3)
        self.passes[("primary", "awg")] = self.passes[("primary", "tls")] = False
        self.until(lambda state: state["paths"]["primary"]["transport"] == "tls")

    def replace_server(self) -> None:
        self.cfg.paths["primary"]["transports"][0]["endpoint"] = f"{NEW}:443"

    def test_path_stuck_on_tls_of_the_old_server_starts_the_new_one_on_direct(self) -> None:
        # Найдено при разборе замены: прежний сервер недоступен, путь по очереди
        # пробует оба транспорта и к моменту замены может числиться на запасном.
        # Сторож на только что установленном EXIT держит открытым прямой, а deploy
        # транспорт не меняет: без сброса туннель до нового сервера не поднялся бы.
        self.on_tls()
        self.messages.clear()
        self.replace_server()
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            state = self.step()
        self.assertEqual(state["paths"]["primary"]["transport"], "awg")
        self.assertEqual(state["paths"]["primary"]["direct_endpoint"], f"{NEW}:443")
        self.assertIn("основной EXIT: адрес сервера сменился", self.messages[0])
        # Прямой транспорт прежнего сервера на ENTRY больше не закрыт, нового - не закрывался.
        self.assertEqual(self.closed[-1], [])
        self.assertEqual(self.applied[-2:], [("primary", "awg"), ("standby", "awg")])
        # Новый сервер ответил: путь работает на прямом транспорте.
        self.passes[("primary", "awg")] = True
        state = self.step()
        self.assertEqual(state["paths"]["primary"]["fail"], 0)
        self.assertEqual(state["paths"]["primary"]["transport"], "awg")

    def test_unchanged_address_resets_nothing(self) -> None:
        self.on_tls()
        since = selector.read_state(self.cfg)["paths"]["primary"]["transport_since"]
        state = self.step()
        self.assertEqual(state["paths"]["primary"]["transport"], "tls")
        self.assertEqual(state["paths"]["primary"]["transport_since"], since)

    def test_first_check_after_an_upgrade_only_records_the_address(self) -> None:
        # Состояние прежней версии адреса не содержит: это не замена сервера.
        self.on_tls()
        state = selector.read_state(self.cfg)
        state["paths"]["primary"]["direct_endpoint"] = None
        selector.write_state(self.cfg, state)
        state = self.step()
        self.assertEqual(state["paths"]["primary"]["transport"], "tls")
        self.assertEqual(state["paths"]["primary"]["direct_endpoint"], "198.51.100.1:443")

    def test_traffic_waits_for_the_new_server_to_answer(self) -> None:
        self.steps(3)
        self.replace_server()
        self.passes[("primary", "awg")] = False
        state = self.steps(4)
        # Путь на новом адресе ещё не отвечал: устойчивым он не считается, и трафик
        # ушёл на резервный, как при обычном отказе.
        self.assertIsNone(state["paths"]["primary"]["healthy_since"])
        self.assertEqual(state["active"], "standby")


if __name__ == "__main__":
    unittest.main()
