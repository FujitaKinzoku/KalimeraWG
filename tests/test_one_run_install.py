"""Чистая установка одним запуском: резервный EXIT, запасной транспорт и функции.

Требование владельца: каскад разворачивается за один запуск, со всем, что раньше
включалось отдельными командами. Мастер спрашивает только то, чего знать не может
(второй сервер, доменные имена), а inventory сразу собирается полным.

Мастер проходится целиком, с настоящим Ansible Vault; команды на серверах
подменены. Отдельно проверяются вопросы раздела: ошибка в ответе не должна
обрывать мастер, в котором уже введено больше двадцати значений.
"""

from __future__ import annotations

import base64
import contextlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml
from ansible.parsing.vault import VaultLib, VaultSecret

from test_standby_exit import InstallerCase, deploy, read_vault, write_vault

ROOT = Path(__file__).parents[1]
STANDBY = "exit-standby-managed"
ADMIN_KEY = "ssh-ed25519 " + base64.b64encode(b"fixture-admin-public-key-material").decode()
WIZARD_VAULT_PASSWORD = b"fixture-vault-value"
ADDRESSES = {
    "entry.invalid": "198.51.100.10",
    "exit.invalid": "198.51.100.20",
    "standby.invalid": "203.0.113.7",
    "st-4k7m2x.example.com": "198.51.100.20",
    "lm-9vu8g1.example.com": "203.0.113.7",
}
# Раздел устойчивости, все ответы по умолчанию: резервный EXIT, запасной
# транспорт на 443 и функции без вопросов. Два последних ответа - обратная
# проверка (измерение, по умолчанию «нет») и выход через WARP: по умолчанию
# «нет», он принимает условия сторонней службы.
EVERYTHING = [
    "",
    "standby.invalid",
    "operator",
    "22",
    "",
    "",
    "",
    "st-4k7m2x.example.com",
    "lm-9vu8g1.example.com",
    # Третий EXIT: по умолчанию «нет».
    "",
    "",
    "",
    "",
]
NOTHING = ["n", "n", "n", "n", "n"]
CLEAN_ROUTE = {"count": 100, "clean": 100, "slow": 0, "failed": 0, "rtt_ms": 90}


class WizardCase(unittest.TestCase):
    """Проход мастера чистой установки от первого вопроса до итоговой сводки."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.repo = root / "repo"
        self.home = root / "home"
        shutil.copytree(ROOT / "inventory" / "example", self.repo / "inventory" / "example")
        ssh_key = self.home / ".ssh" / "awg-iac-production"
        ssh_key.parent.mkdir(parents=True)
        ssh_key.write_text("fixture-private-key\n", encoding="utf-8")
        Path(str(ssh_key) + ".pub").write_text("ssh-ed25519 AAAA fixture\n", encoding="utf-8")
        vault_password = self.home / ".config" / "awg-iac" / "production-vault.pass"
        vault_password.parent.mkdir(parents=True)
        vault_password.write_bytes(WIZARD_VAULT_PASSWORD + b"\n")
        vault_password.chmod(0o600)
        self.production = self.repo / "inventory" / "production"
        self.state = self.home / ".local" / "share" / "awg-iac" / "production"
        # Что уже существовало, когда на сервер ставился управляющий ключ.
        self.bootstrapped: list[tuple[str, bool]] = []
        self.vault_at_first_deploy: dict | None = None
        self.entry_at_first_deploy: dict | None = None
        self.hosts_at_first_deploy: dict | None = None

    def answers(self, resilience: list[str], local_entry: bool, profile: str) -> list[str]:
        lines = ["y"] if local_entry else ["n", "entry.invalid"]
        lines += [
            "exit.invalid", "n", "root" if local_entry else "ubuntu", "deployer",
            "22", "2222", "56777", "56778", "", "", "39744", "", ADMIN_KEY,
        ]
        # Вопрос о пароле sudo задаётся только для входа не под root.
        lines += ([] if local_entry else [""]) + [""]
        lines += ["1", "n", "y", "y", "exit.invalid", "entry.invalid"]
        lines += resilience
        lines += ["vpn-user", profile, "10.66.0.0/24", "10.67.0.0/24", "10.68.0.0/24", "10.77.0.0/24", "y"]
        return lines

    def install(
        self,
        resilience: list[str],
        *,
        local_entry: bool = False,
        profile: str = "2",
        route: dict | None = None,
        hidden: list[str] | None = None,
        patches: tuple = (),
    ) -> None:
        """hidden - ответы на скрытые вопросы вместо обычных паролей; patches - подмены сверх общих."""
        answers = iter(self.answers(resilience, local_entry, profile))
        hidden = iter(
            hidden if hidden is not None
            else ([] if local_entry else ["entry-login-value"]) + ["exit-login-value", "standby-login-value"]
        )

        def simulated_run(argv, **_kwargs):
            # Что видит первый deploy серверов: Vault, серверы и переменные ENTRY на тот момент.
            if self.vault_at_first_deploy is None and any(
                str(item).endswith("playbooks/site.yml") for item in argv
            ):
                self.vault_at_first_deploy = self.vault()
                self.entry_at_first_deploy = self.load("group_vars", "entry.yml")
                self.hosts_at_first_deploy = self.load("hosts.yml")
            self.state.mkdir(parents=True, exist_ok=True)
            (self.state / "amneziawg-package-lock.txt").write_text(
                "amneziawg=1.0\namneziawg-dkms=1.0\namneziawg-tools=1.0\n", encoding="utf-8"
            )
            (self.state / "mtu.yml").write_text(
                "shared_outer_pmtu: 1450\ntransit_mtu: 1320\nclient_mtu: 1320\n"
                "legacy_client_mtu: 1240\nmobile_client_mtu: 1320\n",
                encoding="utf-8",
            )

        def bootstrap(_host, _user, _port, password, _key, label):
            self.bootstrapped.append((label, self.production.exists()))
            return password

        # Подмен больше двадцати: вложенный with такой длины Python не принимает.
        with contextlib.ExitStack() as stack:
            for patcher in (
                mock.patch.object(deploy.Path, "home", return_value=self.home),
                mock.patch("builtins.input", side_effect=lambda _="": next(answers)),
                mock.patch("getpass.getpass", side_effect=lambda _="": next(hidden)),
                mock.patch.object(deploy, "require_command", side_effect=lambda name: name),
                mock.patch.object(
                    deploy, "hash_account_password", side_effect=lambda value: f"$6$fixture${value[:8]}"
                ),
                mock.patch.object(deploy, "show_generated_account_passwords"),
                mock.patch.object(deploy, "detect_local_public_ipv4", return_value="198.51.100.10"),
                mock.patch.object(deploy, "detect_local_ssh_port", return_value=22),
                # Локальный ENTRY ставится от root, а тесты идут от обычного пользователя:
                # ранняя проверка мастера подменена вместе с установкой ключа.
                mock.patch.object(deploy, "require_root_for_local_entry"),
                mock.patch.object(deploy, "install_local_key"),
                mock.patch.object(deploy, "seal_local_controller_state"),
                mock.patch.object(deploy, "run_controller_backup", return_value=False),
                mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", return_value="198.51.100.10"),
                mock.patch.object(
                    deploy,
                    "split_runtime_secret",
                    return_value=[f"kalimerawgruntimev1-{index}-{'a' * 64}" for index in range(1, 6)],
                ),
                mock.patch.object(deploy, "cleanup_deployment"),
                mock.patch.object(deploy, "bootstrap_key", side_effect=bootstrap),
                # Проверка адреса объёмом идёт по SSH на настоящий сервер; сама она
                # проверена на настоящем sshd в tests/test_tunnel_management.py.
                mock.patch.object(
                    deploy, "ssh_volume_check",
                    return_value=(deploy.ADDRESS_CHECK_BYTES, deploy.ADDRESS_CHECK_BYTES),
                ),
                mock.patch.object(deploy, "require_public_endpoint"),
                mock.patch.object(
                    deploy,
                    "resolve_single_public_ipv4",
                    side_effect=lambda value, _label: ADDRESSES.get(value, value),
                ),
                mock.patch.object(sys, "argv", ["interactive_deploy.py", "--repo-root", str(self.repo)]),
                *patches,
            ):
                stack.enter_context(patcher)
            run = stack.enter_context(mock.patch.object(deploy, "run", side_effect=simulated_run))
            probe = stack.enter_context(
                mock.patch.object(deploy, "probe_tcp_route", return_value=dict(route or CLEAN_ROUTE))
            )
            printed = stack.enter_context(mock.patch("builtins.print"))
            deploy.main()
        self.run_calls = [call.args[0] for call in run.call_args_list]
        # Окружение получают только запуски ansible-playbook: по нему плагин
        # знает место этапа в общем deploy.
        self.run_envs = [call.kwargs["env"] for call in run.call_args_list if call.kwargs.get("env")]
        self.probe = probe
        self.printed = "\n".join(" ".join(str(arg) for arg in call.args) for call in printed.call_args_list)
        # Все ответы израсходованы: мастер не задал ни лишнего, ни недостающего вопроса.
        self.assertEqual(list(answers), [])

    def load(self, *parts: str) -> dict:
        return yaml.safe_load(self.production.joinpath(*parts).read_text(encoding="utf-8"))

    def vault(self) -> dict:
        encrypted = (self.production / "group_vars" / "all" / "vault.yml").read_bytes()
        return yaml.safe_load(VaultLib([("default", VaultSecret(WIZARD_VAULT_PASSWORD))]).decrypt(encrypted))

    def exit_hosts(self) -> dict:
        return self.load("hosts.yml")["all"]["children"]["exit"]["hosts"]

    def ssh_checks(self) -> list[str]:
        """Проверки входа kalimera после первого этапа: адрес и порт."""
        checks = []
        for argv in self.run_calls:
            target = next((str(item) for item in argv if str(item).startswith("kalimera@")), None)
            if target:
                checks.append(f"{target}:{argv[argv.index('-p') + 1]}")
        return checks


class EverythingInOneRunTests(WizardCase):
    def test_default_answers_install_the_whole_cascade_in_two_site_runs(self) -> None:
        self.install(EVERYTHING)
        site = [argv for argv in self.run_calls if any(str(item).endswith("playbooks/site.yml") for item in argv)]
        # Те же два этапа, что у базового каскада: дополнительных запусков нет.
        self.assertEqual(len(site), 2)
        self.assertIn("awg_prepare_apt=true", site[0])
        self.assertIn("awg_restore_apt=true", site[1])
        self.assertEqual(list(self.exit_hosts()), ["exit-managed", STANDBY])
        self.assertIn("Вместе с каскадом ставится: резервный EXIT (203.0.113.7)", self.printed)

    def test_standby_exit_is_installed_and_moved_to_the_working_account(self) -> None:
        self.install(EVERYTHING)
        standby = self.exit_hosts()[STANDBY]
        self.assertTrue(standby["exit_standby"])
        self.assertEqual(standby["ansible_host"], "203.0.113.7")
        # После первого этапа сервер работает под kalimera на новом порту, как остальные.
        self.assertEqual(standby["ansible_user"], "kalimera")
        self.assertEqual(standby["ansible_port"], 56778)
        self.assertEqual(standby["security_previous_ssh_port"], 22)
        self.assertFalse(standby["security_allow_ssh_port_change"])
        self.assertEqual(standby["ansible_become_method"], "sudo")
        self.assertEqual(standby["ansible_become_password"], "{{ vault_exit_kalimera_password }}")
        self.assertEqual(standby["security_admin_password_hash"], "{{ vault_exit_kalimera_password_hash }}")
        self.assertEqual(standby["security_automation_source_ipv4"], "198.51.100.10")
        self.assertIn("kalimera@203.0.113.7:56778", self.ssh_checks())
        self.assertIn("kalimera@exit.invalid:56778", self.ssh_checks())
        self.assertIs(self.load("group_vars", "all", "main.yml")["security_finalize_admin_access"], True)

    def test_key_reaches_the_standby_before_the_inventory_becomes_production(self) -> None:
        # Неверный пароль резервного сервера не должен оставлять половину установки.
        self.install(EVERYTHING)
        self.assertIn(("резервный EXIT", False), self.bootstrapped)
        self.assertTrue(all(not existed for _label, existed in self.bootstrapped))

    def test_initial_password_of_the_standby_does_not_stay_in_the_vault(self) -> None:
        self.install(EVERYTHING)
        vault = self.vault()
        for key in ("vault_exit_become_password", "vault_exit_standby_become_password"):
            self.assertNotIn(key, vault)
        self.assertNotIn("standby-login-value", yaml.safe_dump(vault))

    def test_tunnel_to_the_standby_has_its_own_keys_and_a_share_of_the_store(self) -> None:
        self.install(EVERYTHING)
        vault = self.vault()
        entry = self.load("group_vars", "entry.yml")
        self.assertTrue(entry["entry_standby_exit_enabled"])
        self.assertEqual(entry["entry_standby_exit_public_ipv4"], "203.0.113.7")
        self.assertEqual(entry["entry_standby_exit_subnet"], "10.78.0.0/24")
        self.assertEqual(
            vault["vault_awg_entry_standby_exit_peer_public_key"],
            deploy.awg_public_key(vault["vault_awg_standby_exit_private_key"]),
        )
        self.assertNotEqual(vault["vault_awg_standby_exit_private_key"], vault["vault_awg_exit_private_key"])
        self.assertEqual(
            set(vault["vault_runtime_exchange_public_keys"]), {"entry-managed", "exit-managed", STANDBY}
        )
        hosts = self.load("hosts.yml")["all"]["children"]
        indices = [
            hosts["entry"]["hosts"]["entry-managed"]["runtime_secrets_share_index"],
            hosts["exit"]["hosts"]["exit-managed"]["runtime_secrets_share_index"],
            hosts["exit"]["hosts"][STANDBY]["runtime_secrets_share_index"],
        ]
        self.assertEqual(indices, [1, 2, 3])

    def test_fallback_transport_gets_a_name_and_a_certificate_for_each_exit(self) -> None:
        self.install(EVERYTHING)
        all_vars = self.load("group_vars", "all", "main.yml")
        self.assertIs(all_vars["transit_tls_enabled"], True)
        self.assertEqual(all_vars["transit_tls_port"], 443)
        hosts = self.exit_hosts()
        self.assertEqual(hosts["exit-managed"]["transit_tls_server_name"], "st-4k7m2x.example.com")
        self.assertEqual(hosts[STANDBY]["transit_tls_server_name"], "lm-9vu8g1.example.com")
        material = self.vault()["vault_transit_tls"]
        self.assertEqual(set(material), {"exit-managed", STANDBY})
        for item in material.values():
            self.assertIn("BEGIN CERTIFICATE", item["certificate"])

    def test_size_masking_is_on_and_both_tunnels_have_single_headers(self) -> None:
        self.install(EVERYTHING)
        all_vars = self.load("group_vars", "all", "main.yml")
        entry = self.load("group_vars", "entry.yml")
        exit_vars = self.load("group_vars", "exit.yml")
        self.assertEqual(all_vars["awg3_content_padding_addition"], "10-100")
        self.assertIs(all_vars["awg3_random_trailers"], True)
        self.assertIs(all_vars["awg3_disable_cookies"], True)
        self.assertEqual(entry["awg3_mobile_content_padding_addition"], "10-100")
        self.assertIs(entry["awg3_mobile_random_trailers"], True)
        self.assertIs(entry["awg3_mobile_disable_cookies"], True)
        # С диапазонами H1-H4 хвосты давали около 3% потерь: здесь значения одиночные.
        standby = self.exit_hosts()[STANDBY]
        for profile in (
            entry["entry_awg1_obfuscation"],
            exit_vars["exit_awg_obfuscation"],
            entry["entry_standby_exit_obfuscation"],
            standby["exit_awg_obfuscation"],
            entry["entry_mobile_awg_obfuscation"],
        ):
            self.assertTrue(deploy.awg_headers_are_single(profile), profile)
        # Стороны каждого туннеля получили один и тот же профиль.
        self.assertEqual(entry["entry_awg1_obfuscation"], exit_vars["exit_awg_obfuscation"])
        self.assertEqual(entry["entry_standby_exit_obfuscation"], standby["exit_awg_obfuscation"])
        self.assertEqual(entry["entry_standby_exit_obfuscation"]["s4"], entry["entry_awg1_obfuscation"]["s4"])
        self.assertEqual(deploy.size_masking_state(self.production), {"transit": True, "mobile": True})

    def test_first_packet_is_a_dns_response_on_every_profile(self) -> None:
        self.install(EVERYTHING)
        state = deploy.signature_state(self.production)
        self.assertEqual(state, {"primary": "dns", "standby": "dns", "clients": "dns", "mobile": "dns"})

    def test_foreign_dns_and_loss_switch_are_on(self) -> None:
        self.install(EVERYTHING)
        self.assertIs(self.load("group_vars", "all", "main.yml")["entry_dns_default_via_exit"], True)
        self.assertIs(self.load("group_vars", "entry.yml")[deploy.LOSS_SWITCH_KEY], True)

    def test_summary_names_the_standby_and_the_enabled_functions(self) -> None:
        self.install(EVERYTHING)
        for text in (
            "SSH резервного EXIT",
            "kalimera@203.0.113.7:56778",
            "Канал до резервного EXIT",
            "TLS по TCP/443",
            "ответ DNS, свой у этой установки",
            "резолвер EXIT внутри туннеля",
            "exit-path status",
        ):
            self.assertIn(text, self.printed)
        # У включённого нет подсказки с командой включения.
        self.assertNotIn("--enable-standby-exit", self.printed)
        self.assertNotIn("--enable-size-masking", self.printed)

    def test_first_mobile_client_gets_the_masked_profile(self) -> None:
        # Хвосты обязаны совпадать на обеих сторонах: конфиг первого клиента
        # пишется теми же значениями, что профиль сервера.
        self.install(EVERYTHING, profile="4")
        text = (self.state / "clients" / "vpn-user.conf").read_text(encoding="utf-8")
        self.assertIn("ContentPaddingAddition = 10-100\n", text)
        self.assertIn("RandomTrailers = on\n", text)
        self.assertIn("DisableCookies = on\n", text)
        entry = self.load("group_vars", "entry.yml")
        for key in ("h1", "h2", "h3", "h4"):
            self.assertIn(f"{key.upper()} = {entry['entry_mobile_awg_obfuscation'][key]}\n", text)

    def test_local_entry_measures_the_route_and_is_not_probed_over_ssh(self) -> None:
        self.install(EVERYTHING, local_entry=True)
        self.probe.assert_called_once_with("203.0.113.7", 22)
        checks = self.ssh_checks()
        self.assertEqual(sorted(checks), ["kalimera@203.0.113.7:56778", "kalimera@exit.invalid:56778"])
        entry = self.load("hosts.yml")["all"]["children"]["entry"]["hosts"]["entry-managed"]
        self.assertEqual(entry["ansible_connection"], "local")
        self.assertEqual(entry["ansible_user"], "kalimera")

    def test_remote_controller_does_not_measure_the_route(self) -> None:
        self.install(EVERYTHING)
        self.probe.assert_not_called()
        self.assertIn("Маршрут от ENTRY до резервного EXIT не проверен", self.printed)

    def test_every_ansible_run_reports_its_stage_of_the_deploy(self) -> None:
        # Проценты и время до конца: каждый запуск знает своё место среди шести этапов.
        self.install(EVERYTHING)
        self.assertEqual([env["KALIMERA_PROGRESS_STAGE"] for env in self.run_envs], deploy.CLEAN_INSTALL_STAGES)
        self.assertEqual(
            [env["KALIMERA_PROGRESS_LABEL"] for env in self.run_envs],
            [
                "шаг 1 из 6: аудит серверов",
                "шаг 2 из 6: установка серверов",
                "шаг 3 из 6: настройка серверов",
                "шаг 4 из 6: проверка каскада",
                "шаг 5 из 6: запуск мониторинга",
                "шаг 6 из 6: проверка каскада",
            ],
        )
        floors = [int(env["KALIMERA_PROGRESS_FLOOR"]) for env in self.run_envs]
        self.assertEqual(floors, sorted(floors))
        self.assertGreater(floors[-1], 90)
        for env in self.run_envs:
            self.assertEqual(env["KALIMERA_PROGRESS_GROUPS"], "entry,exit")
            self.assertIn("kalimera_progress", env["ANSIBLE_CALLBACKS_ENABLED"])
            self.assertEqual(env["KALIMERA_PROGRESS_PROFILE"], str(self.state / "deploy-timing.json"))
        self.assertRegex(self.printed, r"Deploy занял \d+ с\.")
        self.assertIsNone(deploy.DEPLOY_PROGRESS)


class PartialChoiceTests(WizardCase):
    def test_everything_declined_gives_the_plain_cascade(self) -> None:
        self.install(NOTHING)
        self.assertEqual(list(self.exit_hosts()), ["exit-managed"])
        all_vars = self.load("group_vars", "all", "main.yml")
        entry = self.load("group_vars", "entry.yml")
        for key in ("transit_tls_enabled", "entry_dns_default_via_exit", "awg3_random_trailers"):
            self.assertFalse(all_vars.get(key), key)
        self.assertFalse(entry.get("entry_standby_exit_enabled"))
        self.assertFalse(entry.get(deploy.LOSS_SWITCH_KEY))
        self.assertEqual(entry["awg3_mobile_content_padding_addition"], "0")
        self.assertIn("Ставится базовый каскад без дополнительных функций", self.printed)
        # Сводка называет команду, которой включается каждая функция.
        for flag in ("--enable-standby-exit", "--enable-fallback-transport", "--enable-size-masking",
                     "--enable-dns-via-exit", "--enable-loss-switch"):
            self.assertIn(flag, self.printed)

    def test_without_a_second_server_the_rest_is_still_enabled(self) -> None:
        # Второго сервера нет: маскировка и DNS через EXIT включаются одним ответом.
        self.install(["n", "", ""])
        self.assertEqual(list(self.exit_hosts()), ["exit-managed"])
        all_vars = self.load("group_vars", "all", "main.yml")
        self.assertIs(all_vars["awg3_random_trailers"], True)
        self.assertIs(all_vars["entry_dns_default_via_exit"], True)
        self.assertFalse(all_vars.get("transit_tls_enabled"))
        # Уходить с теряющего пути некуда: без резервного EXIT правило не включается.
        self.assertFalse(self.load("group_vars", "entry.yml").get(deploy.LOSS_SWITCH_KEY))
        self.assertIn("Вместе с каскадом ставится: маскировка размеров пакетов", self.printed)

    def test_standby_without_the_fallback_transport(self) -> None:
        self.install(["", "standby.invalid", "root", "22", "", "n", "", "", "", ""])
        self.assertEqual(list(self.exit_hosts()), ["exit-managed", STANDBY])
        self.assertFalse(self.load("group_vars", "all", "main.yml").get("transit_tls_enabled"))
        self.assertNotIn("vault_transit_tls", self.vault())
        self.assertIs(self.load("group_vars", "entry.yml")[deploy.LOSS_SWITCH_KEY], True)

    def test_functions_can_be_chosen_one_by_one(self) -> None:
        # Отказ от общего ответа: маскировка - нет, DNS через EXIT - да.
        self.install(["n", "n", "n", "y", ""])
        all_vars = self.load("group_vars", "all", "main.yml")
        self.assertFalse(all_vars.get("awg3_random_trailers"))
        self.assertIs(all_vars["entry_dns_default_via_exit"], True)


class StandbyQuestionTests(unittest.TestCase):
    SERVER = deploy.StandbyExitServer("standby.invalid", "203.0.113.7", "root", 22, 56777, "secret")

    def ask(self, asked: list, verdicts: list[str], again: list[bool], check_route: bool = True):
        with mock.patch.object(deploy, "ask_standby_exit_server", side_effect=asked) as question, \
                mock.patch.object(deploy, "standby_route_verdict", side_effect=verdicts) as verdict, \
                mock.patch.object(deploy, "prompt_bool", side_effect=again) as repeat, \
                mock.patch("builtins.print") as printed:
            result = deploy.ask_install_standby_exit(56777, {"198.51.100.20"}, check_route)
        self.question, self.verdict, self.repeat = question, verdict, repeat
        self.printed = " ".join(str(arg) for call in printed.call_args_list for arg in call.args)
        return result

    def test_clean_route_asks_nothing_more(self) -> None:
        self.assertEqual(self.ask([self.SERVER], ["clean"], []), self.SERVER)
        self.verdict.assert_called_once_with("203.0.113.7", 22)
        self.repeat.assert_not_called()

    def test_mistake_in_the_answer_repeats_the_question_instead_of_ending_the_wizard(self) -> None:
        result = self.ask([SystemExit("Адрес резервного EXIT должен быть публичным IPv4-адресом"), self.SERVER],
                          ["clean"], [True])
        self.assertEqual(result, self.SERVER)
        self.assertEqual(self.question.call_count, 2)
        self.assertIn("должен быть публичным", self.printed)

    def test_lossy_route_lets_the_owner_name_another_server(self) -> None:
        other = self.SERVER._replace(host="other.invalid", ipv4="203.0.113.99")
        self.assertEqual(self.ask([self.SERVER, other], ["declined", "clean"], [True]), other)

    def test_owner_may_insist_on_a_lossy_route(self) -> None:
        self.assertEqual(self.ask([self.SERVER], ["accepted"], []), self.SERVER)

    def test_silent_port_is_reported_and_the_cascade_may_go_on_without_a_standby(self) -> None:
        self.assertIsNone(self.ask([self.SERVER], ["silent"], [False]))
        self.assertIn("не отвечает на TCP-порту 22", self.printed)
        self.assertIn("без резервного EXIT", self.printed)

    def test_route_is_measured_only_from_entry(self) -> None:
        self.assertEqual(self.ask([self.SERVER], [], [], check_route=False), self.SERVER)
        self.verdict.assert_not_called()


class TransportQuestionTests(unittest.TestCase):
    EXITS = {"exit-managed": "192.0.2.20", STANDBY: "198.51.100.7"}

    def ask(self, lines: list[str], table: dict[str, list[str]]):
        """table: по имени - что вернёт каждое следующее разрешение имени."""
        remaining = {name: list(values) for name, values in table.items()}

        def resolve(value: str, _label: str) -> str:
            answers = remaining.get(value)
            if answers is None:
                return value
            return answers.pop(0) if len(answers) > 1 else answers[0]

        with mock.patch("builtins.input", side_effect=lines), \
                mock.patch.object(deploy, "resolve_single_public_ipv4", side_effect=resolve), \
                mock.patch("builtins.print") as printed:
            result = deploy.ask_install_transit_tls(self.EXITS, {22, 56777})
        self.printed = " ".join(str(arg) for call in printed.call_args_list for arg in call.args)
        return result

    def test_names_that_point_at_the_servers_are_accepted(self) -> None:
        result = self.ask(
            ["", "ST-4k7m2x.Example.com.", "lm-9vu8g1.example.com"],
            {"st-4k7m2x.example.com": ["192.0.2.20"], "lm-9vu8g1.example.com": ["198.51.100.7"]},
        )
        self.assertEqual(result.port, 443)
        self.assertEqual(
            result.names, {"exit-managed": "st-4k7m2x.example.com", STANDBY: "lm-9vu8g1.example.com"}
        )

    def test_record_fixed_during_the_wizard_is_checked_again_by_enter(self) -> None:
        # Имя ещё указывает не туда: владелец исправляет запись и нажимает Enter.
        result = self.ask(
            ["", "st-4k7m2x.example.com", "", "lm-9vu8g1.example.com"],
            {"st-4k7m2x.example.com": ["203.0.113.9", "192.0.2.20"], "lm-9vu8g1.example.com": ["198.51.100.7"]},
        )
        self.assertEqual(result.names["exit-managed"], "st-4k7m2x.example.com")
        self.assertIn("указывает на 203.0.113.9, а адрес основного EXIT - 192.0.2.20", self.printed)
        self.assertIn("нажмите Enter для повторной проверки", self.printed)

    def test_wrong_and_repeated_names_are_asked_again(self) -> None:
        result = self.ask(
            ["", "не имя", "st-4k7m2x.example.com", "st-4k7m2x.example.com", "lm-9vu8g1.example.com"],
            {"st-4k7m2x.example.com": ["192.0.2.20"], "lm-9vu8g1.example.com": ["198.51.100.7"]},
        )
        self.assertEqual(result.names[STANDBY], "lm-9vu8g1.example.com")
        self.assertIn("должно быть доменным именем", self.printed)
        self.assertIn("Каждому EXIT нужно своё имя", self.printed)

    def test_name_that_does_not_resolve_is_asked_again(self) -> None:
        def resolve(value: str, label: str) -> str:
            if value == "none.example.com":
                deploy.fail(f"Не удалось разрешить {label} в IPv4")
            return {"st-4k7m2x.example.com": "192.0.2.20", "lm-9vu8g1.example.com": "198.51.100.7"}.get(value, value)

        with mock.patch("builtins.input", side_effect=["", "none.example.com", "st-4k7m2x.example.com",
                                                       "lm-9vu8g1.example.com"]), \
                mock.patch.object(deploy, "resolve_single_public_ipv4", side_effect=resolve), \
                mock.patch("builtins.print") as printed:
            result = deploy.ask_install_transit_tls(self.EXITS, set())
        self.assertEqual(result.names["exit-managed"], "st-4k7m2x.example.com")
        self.assertIn("Не удалось разрешить", " ".join(str(c.args[0]) for c in printed.call_args_list))

    def test_dash_leaves_the_cascade_without_the_fallback_transport(self) -> None:
        self.assertIsNone(self.ask(["", "-"], {}))
        self.assertIn("без запасного транспорта", self.printed)

    def test_port_taken_by_ssh_is_asked_again(self) -> None:
        result = self.ask(
            ["56777", "8443", "st-4k7m2x.example.com", "lm-9vu8g1.example.com"],
            {"st-4k7m2x.example.com": ["192.0.2.20"], "lm-9vu8g1.example.com": ["198.51.100.7"]},
        )
        self.assertEqual(result.port, 8443)
        self.assertIn("TCP-порт 56777 занят SSH", self.printed)


class SectionTests(unittest.TestCase):
    def ask(self, answers: list[bool], standby, transport=None):
        with mock.patch.object(deploy, "prompt_bool", side_effect=answers) as asked, \
                mock.patch.object(deploy, "ask_install_standby_exit", return_value=standby) as server, \
                mock.patch.object(deploy, "ask_install_transit_tls", return_value=transport) as tls, \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            result = deploy.ask_install_resilience("exit.invalid", {22, 56777}, {"198.51.100.20"}, True, 56777)
        self.asked, self.server, self.tls = asked, server, tls
        return result

    def test_every_default_is_yes(self) -> None:
        server = StandbyQuestionTests.SERVER
        transport = deploy.TransitTlsAnswers(443, {"exit-managed": "a.example.com", STANDBY: "b.example.com"})
        result = self.ask([True, True, False, True, False, False], server, transport)
        # С резервным EXIT тем же ответом включаются и холодный резерв, и выбор
        # самого быстрого пути.
        self.assertEqual(
            result, deploy.InstallResilience(server, transport, True, True, True, True, fastest_path=True)
        )
        # Обратная проверка и выход через WARP спрашиваются последними, и ответ
        # по умолчанию у обоих - «нет».
        # Третий EXIT спрашивается после запасного транспорта, по умолчанию «нет».
        self.assertEqual(
            [call.args[1] for call in self.asked.call_args_list], [True, True, False, True, False, False]
        )
        self.assertEqual(self.asked.call_args_list[-2].args[0], deploy.REVERSE_PROBE_QUESTION)
        # Имена сверяются с адресами обоих EXIT, порт - с их портами SSH.
        self.tls.assert_called_once_with(
            {"exit-managed": "exit.invalid", STANDBY: "203.0.113.7"}, {22, 56777}
        )

    def test_without_a_standby_the_transport_and_the_loss_switch_are_not_offered(self) -> None:
        result = self.ask([False, True, False], None)
        self.assertEqual(result, deploy.InstallResilience(None, None, True, True, False))
        self.server.assert_not_called()
        self.tls.assert_not_called()
        self.assertNotIn("теряющего пути", self.asked.call_args_list[-2].args[0])
        self.assertNotIn("самого быстрого пути", self.asked.call_args_list[-2].args[0])
        self.assertFalse(result.fastest_path)

    def test_server_that_was_not_named_turns_the_transport_off_too(self) -> None:
        # Владелец согласился на резервный EXIT, но в итоге сервер не назвал.
        result = self.ask([True, True, False], None)
        self.assertIsNone(result.standby)
        self.assertIsNone(result.transit_tls)
        self.assertFalse(result.loss_switch)
        self.tls.assert_not_called()

    def test_summary_lists_only_what_is_installed(self) -> None:
        server = StandbyQuestionTests.SERVER
        self.assertEqual(deploy.install_resilience_summary(deploy.InstallResilience(None, None, False, False, False)), "")
        text = deploy.install_resilience_summary(
            deploy.InstallResilience(server, deploy.TransitTlsAnswers(8443, {}), True, False, True)
        )
        self.assertEqual(
            text,
            "резервный EXIT (203.0.113.7), запасной транспорт на TCP/8443, уход с теряющего пути, "
            "холодный резерв, маскировка размеров пакетов",
        )
        refused = deploy.InstallResilience(server, None, False, False, False, False)
        self.assertEqual(deploy.install_resilience_summary(refused), "резервный EXIT (203.0.113.7)")

    def test_mobile_fields_follow_the_masking_choice(self) -> None:
        plain = deploy.install_mobile_features(False)
        masked = deploy.install_mobile_features(True)
        self.assertEqual(plain, deploy.AWG3_MOBILE_FEATURE_DEFAULTS)
        self.assertEqual(masked["content_padding_addition"], deploy.SIZE_MASKING_PADDING)
        self.assertIs(masked["random_trailers"], True)
        self.assertIs(masked["disable_cookies"], True)
        # Остальные поля профиля маскировка не трогает.
        for key in ("rekey_after_time", "keepalive_timeout", "persistent_keepalive"):
            self.assertEqual(masked[key], plain[key])
        self.assertEqual(deploy.AWG3_MOBILE_FEATURE_DEFAULTS["random_trailers"], False)


class PreparedAnswersTests(InstallerCase):
    """Команды включения с готовыми ответами мастера: без вопросов и без сети."""

    SERVER = deploy.StandbyExitServer(
        "standby.invalid", "198.51.100.7", "operator", 22, 56777, "initial-password", "192.0.2.10"
    )

    def add_prepared(self, server=None) -> bool:
        refuse = AssertionError("с готовыми ответами вопросов быть не должно")
        with mock.patch.object(deploy, "prompt", side_effect=refuse), \
                mock.patch.object(deploy, "prompt_port", side_effect=refuse), \
                mock.patch.object(deploy, "prompt_bool", side_effect=refuse), \
                mock.patch.object(deploy.getpass, "getpass", side_effect=refuse), \
                mock.patch.object(deploy, "bootstrap_key", side_effect=refuse), \
                mock.patch.object(deploy, "probe_tcp_route", side_effect=refuse), \
                mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", side_effect=refuse), \
                mock.patch.object(deploy, "ui_panel") as panel, mock.patch("builtins.print"):
            self.panel = panel
            return deploy.enable_standby_exit(self.production, self.vault_password, server or self.SERVER)

    def test_prepared_server_is_written_without_questions_or_ssh(self) -> None:
        self.assertTrue(self.add_prepared())
        self.panel.assert_not_called()
        standby = deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"][STANDBY]
        self.assertEqual(standby["ansible_host"], "198.51.100.7")
        self.assertEqual(standby["ansible_user"], "operator")
        self.assertEqual(standby["ssh_listen_port"], 56777)
        self.assertEqual(standby["security_automation_source_ipv4"], "192.0.2.10")
        self.assertEqual(read_vault(self.vault_path)["vault_exit_standby_become_password"], "initial-password")

    def test_server_without_an_installed_key_is_refused(self) -> None:
        before = self.hosts_path.read_text(encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.add_prepared(self.SERVER._replace(automation_source_ipv4=""))
        self.assertEqual(self.hosts_path.read_text(encoding="utf-8"), before)

    def test_address_of_another_cascade_server_is_refused(self) -> None:
        with self.assertRaises(SystemExit):
            self.add_prepared(self.SERVER._replace(ipv4="192.0.2.20"))
        self.assertNotIn("vault_awg_standby_exit_private_key", read_vault(self.vault_path))

    def test_prepared_names_are_written_without_resolving_them_again(self) -> None:
        self.add_prepared()
        answers = deploy.TransitTlsAnswers(8443, {"exit-managed": "st.example.com", STANDBY: "lm.example.com"})
        refuse = AssertionError("имена уже сверены мастером")
        with mock.patch.object(deploy, "prompt", side_effect=refuse), \
                mock.patch.object(deploy, "prompt_port", side_effect=refuse), \
                mock.patch.object(deploy, "resolve_single_public_ipv4", side_effect=refuse), \
                mock.patch.object(deploy, "ui_panel") as panel, mock.patch("builtins.print"):
            self.assertTrue(deploy.enable_fallback_transport(self.production, self.vault_password, answers))
        panel.assert_not_called()
        all_vars = deploy.load_yaml(self.all_path)
        self.assertEqual(all_vars["transit_tls_port"], 8443)
        hosts = deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"]
        self.assertEqual(hosts[STANDBY]["transit_tls_server_name"], "lm.example.com")
        self.assertEqual(set(read_vault(self.vault_path)["vault_transit_tls"]), {"exit-managed", STANDBY})

    def test_incomplete_names_are_refused_before_anything_is_written(self) -> None:
        self.add_prepared()
        for names in ({"exit-managed": "st.example.com"},
                      {"exit-managed": "st.example.com", STANDBY: "st.example.com"}):
            with self.subTest(names=names), mock.patch("builtins.print"), self.assertRaises(SystemExit):
                deploy.enable_fallback_transport(
                    self.production, self.vault_password, deploy.TransitTlsAnswers(443, names)
                )
        self.assertNotIn("transit_tls_enabled", deploy.load_yaml(self.all_path))
        self.assertNotIn("vault_transit_tls", read_vault(self.vault_path))

    def test_ssh_transition_removes_the_initial_password_of_the_standby(self) -> None:
        self.add_prepared()
        vault = read_vault(self.vault_path)
        vault["vault_exit_become_password"] = "primary-initial-password"
        write_vault(self.vault_path, vault)
        self.assertTrue(deploy.remove_bootstrap_become_passwords(self.production, self.vault_password))
        vault = read_vault(self.vault_path)
        self.assertNotIn("vault_exit_standby_become_password", vault)
        self.assertNotIn("vault_exit_become_password", vault)
        # Пароль рабочей учётной записи остаётся: он нужен для sudo при deploy.
        self.assertEqual(vault["vault_exit_kalimera_password"], "exit-password")


if __name__ == "__main__":
    unittest.main()
