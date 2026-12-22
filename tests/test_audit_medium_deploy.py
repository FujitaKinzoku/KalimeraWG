"""Регрессионные тесты второго прохода аудита 2026-12-22: установщик kalimera-deploy.

Продолжение tests/test_audit_20261222.py; остальные области второго прохода -
в файлах tests/test_audit_medium_*.py. Каждый тест воспроизводит найденную
ошибку: на коде до исправления он не проходит. Номера в названиях классов -
номера находок из AUDIT_REPORT.md.
"""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import shutil
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import test_combined_flags as combined_base
import test_front_restore as front_base
import test_one_run_install as wizard_base
import test_replace_exit as replace_base
from test_standby_exit import deploy, read_vault

FRONT_USERS = {
    "schema": 1,
    "users": [{"name": "phone", "id": "11111111-1111-4111-8111-111111111111", "mode": "cdn"}],
}
FRONT_PAIR = {"decryption": "fixture-decryption-0001", "encryption": "fixture-encryption-0001"}
# Ответы подготовки замены FRONT: адрес, пользователь SSH, текущий и новый порт
# SSH, новый origin-домен, e-mail Certbot.
NEW_FRONT_ANSWERS = ["198.51.100.40", "root", "22", "56777", "new-origin.example.com", "owner@example.com"]


class DeployA01RollbackReturnsOnlyFrontValues(combined_base.CombinedCase):
    """DEPLOY-A-01. Откат замены FRONT возвращал четыре файла целиком из копии.

    hosts.yml, entry.yml, front.yml и Vault заменялись снимком, сделанным при
    --replace-front: всё, что другие команды записали в них после подготовки,
    пропадало, а group_vars/all/main.yml и exit.yml оставались новыми. Состояние
    замены не проверялось: маркер прерванной подготовки позволял вернуть inventory
    и Vault того дня когда угодно.
    """

    def setUp(self) -> None:
        super().setUp()
        front = deploy.load_yaml(self.front_path)
        front.update(
            {
                "front_origin_domain": "old-origin.example.com",
                "front_direct_domain": "old-origin.example.com",
                "front_cdn_domain": "edge.example.com",
                "front_client_domain": "edge.example.com",
                "front_access_modes": ["direct", "cdn"],
                "front_certbot_email": "old@example.com",
            }
        )
        deploy.yaml_write(self.front_path, front)
        self.marker = self.state_root / "front-replacement" / "current.json"
        self.old_front_hosts = self.front_hosts()

    def front_hosts(self) -> dict:
        return deploy.load_yaml(self.hosts_path)["all"]["children"]["front"]["hosts"]

    def prepare(self, secure_write: object = None) -> str:
        """Подготовить замену FRONT командой --replace-front, как это делает владелец."""
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(deploy, "_read_front_users_over_ssh", return_value=dict(FRONT_USERS))
            )
            stack.enter_context(
                mock.patch.object(deploy, "read_front_vless_encryption_pair", return_value=dict(FRONT_PAIR))
            )
            if secure_write is not None:
                stack.enter_context(mock.patch.object(deploy, "secure_write", side_effect=secure_write))
            return self.run_deploy("--replace-front", answers=NEW_FRONT_ANSWERS, hidden=["initial-password"])

    def test_rollback_keeps_what_other_commands_wrote_after_the_prepare(self) -> None:
        before_entry = deploy.load_yaml(self.entry_path)
        before_front = deploy.load_yaml(self.front_path)
        before_vault = read_vault(self.vault_path)
        self.prepare()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.front_hosts()["front-managed"]["ansible_host"], "198.51.100.40")
        self.assertEqual(deploy.load_yaml(self.front_path)["front_replacement_state"], "prepared")
        self.assertEqual(read_vault(self.vault_path)["vault_front_vless_users"], FRONT_USERS)
        # Между подготовкой и откатом владелец подключил резервный EXIT (Vault,
        # entry.yml, hosts.yml, all/main.yml) и включил сайт в корне FRONT (front.yml).
        self.add_standby()
        front = deploy.load_yaml(self.front_path)
        front["front_site_enabled"] = True
        deploy.yaml_write(self.front_path, front)
        between_entry = deploy.load_yaml(self.entry_path)
        between_vault = read_vault(self.vault_path)
        between_all = self.all_path.read_bytes()
        between_exit = self.exit_path.read_bytes()

        text = self.run_deploy("--rollback-front-replacement")

        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        # Прежний FRONT возвращён, резервный EXIT на месте.
        self.assertEqual(self.front_hosts(), self.old_front_hosts)
        self.assertEqual(list(self.exit_hosts()), ["exit-managed", combined_base.STANDBY])
        entry = deploy.load_yaml(self.entry_path)
        self.assertIs(entry["entry_standby_exit_enabled"], True)
        expected_entry = {
            key: value for key, value in between_entry.items() if key not in deploy.FRONT_REPLACEMENT_ENTRY_KEYS
        }
        expected_entry.update(
            {key: before_entry[key] for key in deploy.FRONT_REPLACEMENT_ENTRY_KEYS if key in before_entry}
        )
        self.assertEqual(entry, expected_entry)
        self.assertEqual(entry["front_public_ipv4"], "192.0.2.30")
        # В front.yml возвращено всё, что записала подготовка, и только это.
        self.assertEqual(deploy.load_yaml(self.front_path), {**before_front, "front_site_enabled": True})
        vault = read_vault(self.vault_path)
        self.assertEqual(
            vault,
            {key: value for key, value in between_vault.items() if key not in deploy.FRONT_REPLACEMENT_VAULT_KEYS},
        )
        self.assertGreater(len(vault), len(before_vault), "ключи резервного EXIT остались в Vault")
        self.assertEqual(self.all_path.read_bytes(), between_all)
        self.assertEqual(self.exit_path.read_bytes(), between_exit)
        # Маркер снимается после проверенного deploy, как и раньше.
        self.assertFalse(self.marker.exists())
        self.assertIn("Откат FRONT применён и проверен", text)

    def test_marker_of_an_interrupted_prepare_rolls_nothing_back(self) -> None:
        real_write = deploy.secure_write

        def interrupted(path, data, mode=0o600):
            # Ctrl+C после записи маркера, перед первой записью в Vault.
            if path.name.startswith(".vault.yml."):
                raise KeyboardInterrupt
            return real_write(path, data, mode)

        self.prepare(secure_write=interrupted)
        self.assertIsInstance(self.stopped, KeyboardInterrupt)
        self.assertEqual(self.snapshot(), self.before)
        self.assertTrue(self.marker.is_file())
        # Позже FRONT переехал на другой сервер, а в Vault появился новый ключ.
        hosts = deploy.load_yaml(self.hosts_path)
        hosts["all"]["children"]["front"]["hosts"]["front-managed"]["ansible_host"] = "198.51.100.99"
        deploy.yaml_write(self.hosts_path, hosts)
        entry = deploy.load_yaml(self.entry_path)
        entry["front_public_ipv4"] = "198.51.100.99"
        deploy.yaml_write(self.entry_path, entry)
        deploy.update_production_vault(self.production, self.vault_password, {"vault_added_later": "value"})

        self.run_deploy("--rollback-front-replacement")

        self.assertIsInstance(self.stopped, SystemExit)
        self.assertIn("не подготовлена", str(self.stopped))
        self.assertIn("состояние: active", str(self.stopped))
        # Отказ называет выход: нынешний inventory применяет обычный запуск.
        self.assertIn("kalimera-deploy --resume", str(self.stopped))
        self.assert_nothing_changed()
        self.assertEqual(self.front_hosts()["front-managed"]["ansible_host"], "198.51.100.99")
        self.assertEqual(read_vault(self.vault_path)["vault_added_later"], "value")

    def test_rollback_made_by_the_previous_version_is_finished_after_the_upgrade(self) -> None:
        # Найдено независимой проверкой. Прежняя версия возвращала четыре файла
        # целиком и отметку в маркер не ставила. Её deploy отката не прошёл, владелец
        # обновился и повторил команду: она отказывала «откатывать нечего», хотя
        # значения уже возвращены, и маркер оставался до следующей замены.
        self.prepare()
        self.assertIsNone(self.stopped, self.stopped)
        backup = Path(json.loads(self.marker.read_text(encoding="utf-8"))["backup"])
        for name, target in (
            ("hosts.yml", self.hosts_path), ("entry.yml", self.entry_path),
            ("front.yml", self.front_path), ("vault.yml", self.vault_path),
        ):
            deploy.restore_file(target, (backup / name).read_bytes())
        self.assertEqual(json.loads(self.marker.read_text(encoding="utf-8")), {"backup": str(backup)})
        self.assertEqual(self.front_hosts(), self.old_front_hosts)
        # Новый выпуск дописал в inventory своё: значения FRONT сверяются по ключам.
        entry = deploy.load_yaml(self.entry_path)
        entry["fixture_release_variable"] = True
        deploy.yaml_write(self.entry_path, entry)

        text = self.run_deploy("--rollback-front-replacement")

        # До починки: SystemExit «Замена FRONT сейчас не подготовлена (состояние: active)».
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.snapshot(), self.before)
        self.assertEqual(self.site_runs(), 1)
        self.assertIn("уже стоят значения прежнего FRONT из копии", text)
        self.assertIn("Откат FRONT применён и проверен", text)
        self.assertFalse(self.marker.exists())

    def test_only_the_values_of_the_old_front_count_as_already_returned(self) -> None:
        self.prepare()
        self.assertIsNone(self.stopped, self.stopped)
        backup = Path(json.loads(self.marker.read_text(encoding="utf-8"))["backup"])

        def saved(name: str) -> dict:
            return deploy.load_yaml(backup / name)

        hosts, entry, front = saved("hosts.yml"), saved("entry.yml"), saved("front.yml")
        matches = deploy.front_matches_replacement_copy
        self.assertTrue(matches(backup, hosts, entry, front))
        # Записи других команд совпадению не мешают.
        self.assertTrue(
            matches(backup, hosts, {**entry, "entry_standby_exit_enabled": True}, {**front, "front_site_enabled": True})
        )
        # Любое значение FRONT, которое отличается от копии: возвращать есть что.
        moved = saved("hosts.yml")
        moved["all"]["children"]["front"]["hosts"]["front-managed"]["ansible_host"] = "198.51.100.99"
        self.assertFalse(matches(backup, moved, entry, front))
        self.assertFalse(matches(backup, hosts, {**entry, "front_public_ipv4": "198.51.100.99"}, front))
        self.assertFalse(matches(backup, hosts, entry, {**front, "front_origin_domain": "other.example.com"}))
        # Ключ подготовки, которого в копии не было, откат удалил бы.
        self.assertNotIn("front_previous_origin_domain", front)
        self.assertFalse(
            matches(backup, hosts, entry, {**front, "front_previous_origin_domain": "old-origin.example.com"})
        )
        # Ключ из копии, которого в inventory нет, откат вернул бы.
        self.assertIn("front_certbot_email", front)
        self.assertFalse(
            matches(backup, hosts, entry, {key: value for key, value in front.items() if key != "front_certbot_email"})
        )
        # Копия, которая не читается, совпадением не считается.
        (backup / "entry.yml").write_text("- не словарь\n", encoding="utf-8")
        self.assertFalse(matches(backup, hosts, entry, front))
        (backup / "entry.yml").unlink()
        self.assertFalse(matches(backup, hosts, entry, front))

    def test_rollback_is_repeated_after_its_deploy_failed(self) -> None:
        self.prepare()
        self.assertIsNone(self.stopped, self.stopped)
        # Откат записан в inventory, но deploy не начался: сервер не ответил.
        with mock.patch.object(deploy, "begin_protected_phase", side_effect=SystemExit("сервер не ответил")):
            self.run_deploy("--rollback-front-replacement")
        self.assertEqual(str(self.stopped), "сервер не ответил")
        self.assertEqual(self.front_hosts(), self.old_front_hosts)
        self.assertTrue(self.marker.is_file())

        text = self.run_deploy("--rollback-front-replacement")

        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.snapshot(), self.before)
        self.assertEqual(self.site_runs(), 1)
        self.assertIn("уже восстановлен прошлым запуском", text)
        self.assertFalse(self.marker.exists())

    def test_copy_that_does_not_open_stops_the_rollback_before_any_write(self) -> None:
        self.prepare()
        self.assertIsNone(self.stopped, self.stopped)
        backup = next(path for path in self.marker.parent.iterdir() if path.is_dir())
        (backup / "vault.yml").write_bytes(b"not a vault\n")

        self.run_deploy("--rollback-front-replacement")

        self.assertIn("Не удалось открыть Vault из резервной копии FRONT", str(self.stopped))
        self.assert_nothing_changed()
        self.assertEqual(deploy.load_yaml(self.front_path)["front_replacement_state"], "prepared")


class DeployA03ExitSshPortsAreChecked(replace_base.ReplaceCase):
    """DEPLOY-A-03. SSH-порт нового EXIT не сверялся с портами, занятыми на EXIT.

    Третий EXIT подключался с портом SSH, равным порту запасного транспорта:
    сторож транспорта закрывает этот порт, и ENTRY терял SSH к серверу. Порт
    проверки адреса сервера (4434) не сверялся ни одной командой: deploy
    останавливался на проверке роли security, когда inventory, Vault и отметка
    замены уже были записаны.
    """

    def ask(self, command, *arguments: object, answers: list[str], ports: list[int]):
        """Выполнить команду установщика с ответами владельца: слова и порты отдельно."""
        typed, numbers = iter(answers), iter(ports)
        with contextlib.ExitStack() as stack:
            enter = stack.enter_context
            enter(mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(typed)))
            enter(mock.patch.object(deploy, "prompt_port", side_effect=lambda *_a, **_k: next(numbers)))
            enter(mock.patch.object(deploy, "prompt_bool", return_value=True))
            enter(mock.patch.object(deploy.getpass, "getpass", return_value="initial-password"))
            enter(mock.patch.object(deploy, "ssh_connection_works", return_value=True))
            enter(mock.patch.object(deploy, "passwordless_sudo_works", return_value=True))
            enter(mock.patch.object(deploy, "require_public_endpoint"))
            enter(mock.patch.object(deploy, "resolve_single_public_ipv4", side_effect=lambda value, _label: value))
            enter(mock.patch.object(deploy, "transit_tls_name_problem", return_value=""))
            self.bootstrap = enter(mock.patch.object(deploy, "bootstrap_key", return_value="initial-password"))
            enter(mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", return_value="192.0.2.10"))
            enter(mock.patch.object(deploy, "probe_tcp_route", return_value=dict(self.CLEAN_ROUTE)))
            enter(mock.patch.object(deploy, "forget_ssh_host"))
            enter(mock.patch.object(deploy, "ui_panel"))
            enter(mock.patch("builtins.print"))
            return command(self.production, self.vault_password, *arguments)

    def refused(self, command, *arguments: object, answers: list[str], ports: list[int]) -> str:
        """Команда остановлена до первой записи и до входа на новый сервер; вернуть причину."""
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.ask(command, *arguments, answers=answers, ports=ports)
        self.assertEqual(self.snapshot(), before)
        self.bootstrap.assert_not_called()
        return str(stopped.exception)

    def turn_the_transport_on(self, port: int) -> None:
        all_vars = deploy.load_yaml(self.all_path)
        all_vars.update(transit_tls_enabled=True, transit_tls_port=port)
        deploy.yaml_write(self.all_path, all_vars)
        hosts = deploy.load_yaml(self.hosts_path)
        exits = hosts["all"]["children"]["exit"]["hosts"]
        exits["exit-managed"]["transit_tls_server_name"] = "a.example.com"
        exits[deploy.STANDBY_EXIT_HOST]["transit_tls_server_name"] = "b.example.com"
        deploy.yaml_write(self.hosts_path, hosts)

    def test_third_exit_cannot_take_the_transport_port_for_ssh(self) -> None:
        self.assertTrue(self.enable())
        self.turn_the_transport_on(8443)
        # И новый управляемый порт, и порт, на котором SSH слушает сейчас.
        answers = [replace_base.THIRD, "root", "c.example.com"]
        for ports in ([22, 8443], [8443, 56777]):
            reason = self.refused(deploy.enable_third_exit, answers=answers, ports=ports)
            self.assertIn("Порт SSH третьего EXIT совпадает с TCP-портом запасного транспорта (8443)", reason)
        self.assertTrue(self.ask(deploy.enable_third_exit, answers=answers, ports=[22, 56777]))
        self.assertEqual(self.exit_host(deploy.THIRD_EXIT_HOST)["ssh_listen_port"], 56777)

    def test_address_check_port_is_refused_for_every_new_exit(self) -> None:
        reason = self.refused(deploy.enable_standby_exit, answers=[replace_base.STANDBY, "root"], ports=[22, 4434])
        self.assertIn("Порт SSH резервного EXIT совпадает с портом проверки адреса сервера (4434)", reason)
        self.assertTrue(self.enable())
        reason = self.refused(deploy.enable_third_exit, answers=[replace_base.THIRD, "root"], ports=[4434, 56777])
        self.assertIn("Порт SSH третьего EXIT совпадает с портом проверки адреса сервера (4434)", reason)
        reason = self.refused(
            deploy.replace_exit, "standby", answers=[replace_base.NEW, "root"], ports=[22, 4434]
        )
        self.assertIn("Порт SSH нового EXIT совпадает с портом проверки адреса сервера (4434)", reason)

    def test_replacement_still_refuses_the_transport_port(self) -> None:
        self.assertTrue(self.enable())
        self.turn_the_transport_on(8443)
        reason = self.refused(
            deploy.replace_exit, "standby", answers=[replace_base.NEW, "root"], ports=[22, 8443]
        )
        self.assertIn("Порт SSH нового EXIT совпадает с TCP-портом запасного транспорта (8443)", reason)

    def test_ports_are_taken_from_the_inventory(self) -> None:
        problem = deploy.exit_ssh_port_problem
        self.assertEqual(problem({}, 22, 56777, "EXIT"), "")
        # Порт проверки адреса задан в inventory: занят он, а не 4434.
        self.assertIn("(5555)", problem({"security_liveness_port": 5555}, 22, 5555, "EXIT"))
        self.assertEqual(problem({"security_liveness_port": 5555}, 22, 4434, "EXIT"), "")
        # Проверка адреса и запасной транспорт выключены: их порты свободны.
        self.assertEqual(problem({"security_liveness_enabled": False}, 4434, 56777, "EXIT"), "")
        self.assertEqual(problem({"transit_tls_port": 8443}, 22, 8443, "EXIT"), "")
        # Значение задано шаблоном: его сверит роль во время deploy.
        self.assertEqual(problem({"security_liveness_port": "{{ custom_port }}"}, 22, 4434, "EXIT"), "")


class DeployA03WizardChecksExitSshPorts(wizard_base.WizardCase):
    """DEPLOY-A-03. Мастер чистой установки принимал для SSH порт, занятый на EXIT.

    Третий EXIT спрашивается после порта запасного транспорта и с ним не
    сверялся. Порт проверки адреса сервера не сверялся вовсе: первый deploy
    останавливался на проверке роли security с уже записанным inventory.
    """

    def answers(self, resilience: list[str], local_entry: bool, profile: str) -> list[str]:
        lines = super().answers(resilience, local_entry, profile)
        # Новый управляемый SSH-порт EXIT: порт проверки адреса сервера.
        lines[lines.index("56778")] = "4434"
        return lines

    def test_clean_install_stops_at_the_ports_before_any_server_is_touched(self) -> None:
        with self.assertRaises(SystemExit) as stopped:
            self.install(wizard_base.NOTHING)
        self.assertIn("Порт SSH EXIT сервера совпадает с портом проверки адреса сервера (4434)", str(stopped.exception))
        self.assertFalse(self.production.exists())
        self.assertEqual(self.bootstrapped, [])

    def test_third_exit_is_asked_again_when_it_takes_the_transport_port(self) -> None:
        standby = deploy.StandbyExitServer("203.0.113.7", "203.0.113.7", "root", 22, 56777, "x")
        transport = deploy.TransitTlsAnswers(
            8443, {"exit-managed": "a.example.com", wizard_base.STANDBY: "b.example.com"}
        )
        # Третий EXIT назван дважды: сначала с портом транспорта, затем с другим.
        typed = iter(["198.51.100.9", "root", "22", "8443", "198.51.100.9", "root", "22", "56790"])
        # Да: резервный EXIT, транспорт, третий EXIT, «указать заново», функции.
        # Нет: обратная проверка и выход через WARP.
        decisions = iter([True, True, True, True, True, False, False])
        with mock.patch("builtins.input", side_effect=lambda _="": next(typed)), \
                mock.patch.object(deploy, "prompt_bool", side_effect=lambda *_a, **_k: next(decisions)), \
                mock.patch.object(deploy.getpass, "getpass", return_value="third-password") as secret, \
                mock.patch.object(deploy, "ask_install_standby_exit", return_value=standby), \
                mock.patch.object(deploy, "ask_install_transit_tls", return_value=transport), \
                mock.patch.object(deploy, "ask_install_third_tls_name", return_value="c.example.com"), \
                mock.patch.object(deploy, "require_public_endpoint"), \
                mock.patch.object(deploy, "resolve_single_public_ipv4", side_effect=lambda value, _label: value), \
                mock.patch.object(deploy, "ui_panel"), \
                mock.patch("builtins.print") as printed:
            result = deploy.ask_install_resilience("exit.invalid", {22, 56777}, {"198.51.100.20"}, False, 56777)
        self.assertEqual((result.third.port, result.third.new_port), (22, 56790))
        text = " ".join(str(argument) for call in printed.call_args_list for argument in call.args)
        self.assertIn("Порт SSH третьего EXIT совпадает с TCP-портом запасного транспорта (8443)", text)
        # Пароль спрошен один раз: у сервера, порты которого подошли.
        self.assertEqual(secret.call_count, 1)
        self.assertEqual(list(typed) + list(decisions), [])


class DeployB06FrontStateCopySurvivesAFailedWrite(front_base.RestoreCase):
    """DEPLOY-B-06. Прежняя копия состояния FRONT убиралась до записи новой.

    Когда на ENTRY кончалось место, запись новой копии обрывалась, а текущей уже
    не было. --restore-front в этом состоянии сообщал, что копии нет, и предлагал
    ставить FRONT с новыми пользователями, хотя целая предыдущая копия лежала
    рядом: команда её не читала.
    """

    ONE_USER = {"schema": 1, "users": front_base.USERS["users"][:1]}

    def location(self, previous: bool = False) -> tuple[Path, Path]:
        directory = self.state_root / "front-state"
        if previous:
            return directory / "state.previous.vault", directory / "status.previous.json"
        return directory / "state.vault", directory / "status.json"

    def lose_the_current_copy(self) -> None:
        """Состояние после оборванной записи: текущая копия стала предыдущей, новой нет."""
        for current, previous in zip(self.location(), self.location(previous=True)):
            os.replace(current, previous)

    def panel_text(self) -> str:
        return " ".join(self.panel.call_args.args[1])

    def test_failed_write_of_a_new_copy_keeps_the_current_one(self) -> None:
        self.copy(front_base.state_archive())
        stored, status_path = self.location()
        before = (stored.read_bytes(), status_path.read_bytes())
        real_write = deploy.cascade_state.write_private
        # Место кончилось на файле копии либо на сведениях о ней.
        for failing in ("state.", "status."):

            def full_disk(path: Path, text: str, failing: str = failing) -> None:
                if path.parent == stored.parent and path.name.startswith(failing):
                    raise OSError(errno.ENOSPC, "No space left on device")
                real_write(path, text)

            with mock.patch.object(deploy.cascade_state, "write_private", side_effect=full_disk), \
                    self.assertRaises(OSError):
                self.copy(front_base.state_archive({"users.json": self.ONE_USER}))
            status = deploy.front_state_status(self.state_root)
            self.assertIsNotNone(status, failing)
            self.assertEqual(status["users"], 2)
            self.assertEqual((stored.read_bytes(), status_path.read_bytes()), before)
            self.assertEqual(deploy.load_front_state(self.state_root, self.vault_password).users, 2)
            # Недописанная копия рядом не остаётся.
            self.assertEqual(sorted(path.name for path in stored.parent.iterdir()), ["state.vault", "status.json"])
        # Когда место появилось, копия обновляется, а прежняя остаётся предыдущей.
        self.copy(front_base.state_archive({"users.json": self.ONE_USER}))
        self.assertEqual(deploy.front_state_status(self.state_root)["users"], 1)
        previous = self.location(previous=True)
        self.assertEqual((previous[0].read_bytes(), previous[1].read_bytes()), before)

    def test_restore_takes_the_previous_copy_when_the_current_one_is_gone(self) -> None:
        self.copy(front_base.state_archive())
        self.lose_the_current_copy()
        self.assertIsNone(deploy.front_state_status(self.state_root))
        self.assertTrue(self.restore())
        text = self.panel_text()
        self.assertIn("Последняя копия состояния FRONT не найдена: берётся предыдущая.", text)
        self.assertIn("пользователей 2, ссылок подписки 1", text)
        self.assertNotIn("Копии состояния FRONT на этом ENTRY нет", text)
        # Вопроса о новых пользователях нет: состояние берётся из копии.
        self.confirmed.assert_called_once_with("Восстановить FRONT на новом сервере", False)
        # Роль front получает пользователей из этой копии тем же путём, что всегда.
        self.assertTrue(deploy.prepare_front_restore_dir(self.state_root, self.vault_password))
        directory = Path(json.loads(deploy.front_restore_arguments()[1])["front_restore_state_dir"])
        self.addCleanup(shutil.rmtree, directory, True)
        self.assertEqual(
            json.loads((directory / "state" / "users.json").read_text(encoding="utf-8")), front_base.USERS
        )
        self.assertTrue(all(path.is_file() for path in self.location(previous=True)))

    def test_restore_takes_the_previous_copy_when_the_current_one_does_not_open(self) -> None:
        self.copy(front_base.state_archive())
        self.copy(front_base.state_archive({"users.json": self.ONE_USER}))
        self.location()[0].write_text("$ANSIBLE_VAULT;1.1;AES256\n00\n", encoding="ascii")
        self.assertTrue(self.restore())
        text = self.panel_text()
        self.assertIn("Последняя копия состояния FRONT не открывается: берётся предыдущая.", text)
        self.assertIn("пользователей 2, ссылок подписки 1", text)
        self.assertEqual(deploy.load_front_state(self.state_root, self.vault_password).users, 2)
        self.assertEqual(deploy.front_state_status(self.state_root)["users"], 2)

    def test_refusal_leaves_the_copies_as_they_were(self) -> None:
        self.copy(front_base.state_archive())
        self.lose_the_current_copy()
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.restore(confirmations=(False,))
        self.assertEqual(stopped.exception.code, 0)
        self.assertIn("берётся предыдущая", self.panel_text())
        self.assertEqual(self.snapshot(), before)
        self.assertIsNone(deploy.front_state_status(self.state_root))
        self.assertIsNotNone(deploy.front_state_status(self.state_root, previous=True))

    def test_previous_copy_that_does_not_open_stops_the_restore(self) -> None:
        self.copy(front_base.state_archive())
        self.lose_the_current_copy()
        self.location(previous=True)[0].write_text("$ANSIBLE_VAULT;1.1;AES256\n00\n", encoding="ascii")
        before = self.snapshot()
        # Отказ раньше любого вопроса: FRONT с новыми пользователями не предлагается.
        with self.assertRaises(SystemExit) as stopped:
            self.restore(confirmations=(True, True))
        self.assertIn("не открывается", str(stopped.exception))
        self.confirmed.assert_not_called()
        self.assertEqual(self.snapshot(), before)


@contextlib.contextmanager
def failing_inventory_write(production: Path, number: int, failure: BaseException):
    """Запись number-го файла inventory обрывается: кончилось место или нажато Ctrl+C.

    Считаются только файлы внутри inventory; calls[0] - сколько записей начато.
    """
    real_write = deploy.secure_write
    calls = [0]

    def write(path: Path, data: bytes, mode: int = 0o600) -> None:
        if production in path.parents:
            calls[0] += 1
            if calls[0] == number:
                raise failure
        real_write(path, data, mode)

    with mock.patch.object(deploy, "secure_write", side_effect=write):
        yield calls


def inventory_files(production: Path) -> dict[str, bytes]:
    """Каждый файл inventory байт в байт, вместе с недописанными временными."""
    return {
        path.relative_to(production).as_posix(): path.read_bytes()
        for path in sorted(production.rglob("*"))
        if path.is_file()
    }


FULL_DISK = OSError(errno.ENOSPC, "No space left on device")


class DeployA02CommandWritesAllFilesOrNone(replace_base.ReplaceCase):
    """DEPLOY-A-02. Команда писала файлы inventory и Vault по очереди.

    Обрыв, Ctrl+C или нехватка места между двумя записями оставляли inventory
    изменённым наполовину: новые H1-H4 у всех EXIT при прежних у ENTRY, ключи
    нового сервера в Vault при прежнем inventory и без отметки замены.
    """

    def masking(self, enabled: bool) -> bool:
        with mock.patch.object(deploy, "prompt_bool", return_value=True), \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            return deploy.set_size_masking(self.production, enabled)

    def assert_all_or_nothing(self, command, files: int) -> None:
        """Сбой на любом файле, кроме первого, оставляет inventory прежним байт в байт."""
        before = inventory_files(self.production)
        for failure in (FULL_DISK, KeyboardInterrupt()):
            for number in range(2, files + 1):
                with self.subTest(failure=type(failure).__name__, file=number):
                    with failing_inventory_write(self.production, number, failure) as calls, \
                            self.assertRaises(type(failure)):
                        command()
                    self.assertEqual(calls[0], number)
                    self.assertEqual(inventory_files(self.production), before)

    def test_size_masking_never_reaches_only_one_side_of_a_tunnel(self) -> None:
        self.assertTrue(self.enable())
        before = inventory_files(self.production)
        # hosts.yml, exit.yml, entry.yml, all/main.yml.
        self.assert_all_or_nothing(lambda: self.masking(True), files=4)
        self.assertTrue(self.masking(True))
        after = inventory_files(self.production)
        for name in ("hosts.yml", "group_vars/exit.yml", "group_vars/entry.yml", "group_vars/all/main.yml"):
            self.assertNotEqual(after[name], before[name], name)
        self.assertEqual(set(after), set(before), "временных файлов не осталось")
        entry = deploy.load_yaml(self.entry_path)
        self.assertEqual(
            entry["entry_awg1_obfuscation"]["h1"], deploy.load_yaml(self.exit_path)["exit_awg_obfuscation"]["h1"]
        )
        self.assertEqual(
            entry["entry_standby_exit_obfuscation"]["h1"],
            self.exit_host(deploy.STANDBY_EXIT_HOST)["exit_awg_obfuscation"]["h1"],
        )
        # Выключение пишет два файла.
        self.assert_all_or_nothing(lambda: self.masking(False), files=2)

    def test_replacement_leaves_no_new_keys_without_the_new_server(self) -> None:
        state_root = self.root / "state"
        kept = mock.Mock()
        with mock.patch.object(deploy, "keep_dns_changes", kept):
            # Vault, entry.yml, exit.yml, hosts.yml, all/main.yml.
            self.assert_all_or_nothing(lambda: self.replace(state_root=state_root), files=5)
            self.assertIsNone(deploy.pending_replacement(state_root))
            # Запись DNS остаётся за новым сервером, только когда inventory меняется.
            kept.assert_not_called()
            self.assertTrue(self.replace(state_root=state_root))
        kept.assert_called_once_with()
        self.assertEqual(self.primary()["ansible_host"], replace_base.NEW)
        self.assertEqual(deploy.pending_replacement(state_root)["slot"], "primary")

    def test_new_exit_is_never_enabled_without_its_host(self) -> None:
        # Vault, entry.yml, hosts.yml, all/main.yml.
        self.assert_all_or_nothing(self.enable, files=4)
        self.assertTrue(self.enable())
        self.assert_all_or_nothing(self.enable_third, files=3)
        self.assertTrue(self.enable_third())
        self.assertEqual(
            list(deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"]),
            ["exit-managed", deploy.STANDBY_EXIT_HOST, deploy.THIRD_EXIT_HOST],
        )

    def enable_front(self) -> bool:
        """Подключить FRONT командой --enable-front: вход не под root, прямой режим, без сайта."""
        typed = iter(["198.51.100.60", "ubuntu", "front.example.com", "owner@example.com", "1"])
        numbers = iter([22, 56777])
        with mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(typed)), \
                mock.patch.object(deploy, "prompt_port", side_effect=lambda *_a, **_k: next(numbers)), \
                mock.patch.object(deploy, "prompt_bool", return_value=False), \
                mock.patch.object(deploy.getpass, "getpass", return_value="front-password"), \
                mock.patch.object(deploy, "require_public_endpoint"), \
                mock.patch.object(deploy, "resolve_single_public_ipv4", side_effect=lambda value, _label: value), \
                mock.patch.object(deploy, "bootstrap_key", return_value="front-password"), \
                mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", return_value="192.0.2.10"), \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            return deploy.enable_front_profile(self.production, self.vault_password)

    def test_front_is_never_named_in_entry_without_its_host(self) -> None:
        # Каскад без FRONT.
        hosts = deploy.load_yaml(self.hosts_path)
        del hosts["all"]["children"]["front"]
        deploy.yaml_write(self.hosts_path, hosts)
        self.front_path.unlink()
        entry = deploy.load_yaml(self.entry_path)
        del entry["front_public_ipv4"]
        deploy.yaml_write(self.entry_path, entry)
        # Vault, entry.yml, front.yml, hosts.yml.
        self.assert_all_or_nothing(self.enable_front, files=4)
        self.assertFalse(self.front_path.exists())
        self.assertTrue(self.enable_front())
        front = deploy.load_yaml(self.hosts_path)["all"]["children"]["front"]["hosts"]["front-managed"]
        self.assertEqual((front["ansible_host"], front["ansible_user"]), ("198.51.100.60", "ubuntu"))
        self.assertEqual(deploy.load_yaml(self.entry_path)["front_public_ipv4"], "198.51.100.60")
        self.assertEqual(deploy.load_yaml(self.front_path)["front_origin_domain"], "front.example.com")
        self.assertEqual(read_vault(self.vault_path)["vault_front_become_password"], "front-password")
        for path in (self.front_path, self.vault_path, self.hosts_path):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600, path.name)

    def test_files_take_their_places_in_a_row_with_signals_held_back(self) -> None:
        self.assertTrue(self.enable())
        watched = {signal.SIGHUP, signal.SIGINT, signal.SIGTERM}
        real_replace = os.replace
        held: list[bool] = []
        ready: list[int] = []

        def replace(source: Path, target: Path) -> None:
            # Все временные файлы уже записаны, сигналы отложены до конца набора.
            ready.append(len([name for name in inventory_files(self.production) if name.endswith(".tmp")]))
            held.append(watched <= signal.pthread_sigmask(signal.SIG_BLOCK, []))
            real_replace(source, target)

        mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        with mock.patch.object(deploy.os, "replace", side_effect=replace):
            self.assertTrue(self.masking(True))
        self.assertEqual(held, [True] * 4)
        self.assertEqual(ready, [4, 3, 2, 1])
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []), mask)

    def test_vault_changes_of_one_command_add_up(self) -> None:
        writes = deploy.InventoryWrites()
        self.assertTrue(writes.vault(self.production, self.vault_password, {"vault_first": "1"}))
        self.assertTrue(
            writes.vault(self.production, self.vault_password, {"vault_second": "2"}, remove=("vault_exit_peers",))
        )
        self.assertFalse(writes.vault(self.production, self.vault_password, {"vault_first": "1"}))
        self.assertNotIn("vault_first", read_vault(self.vault_path), "до apply файл прежний")
        writes.apply()
        vault = read_vault(self.vault_path)
        self.assertEqual((vault["vault_first"], vault["vault_second"]), ("1", "2"))
        self.assertNotIn("vault_exit_peers", vault)
        self.assertEqual(self.vault_path.stat().st_mode & 0o777, 0o600)


class DeployA02SingleCommandRun(combined_base.CombinedCase):
    """DEPLOY-A-02. Запуск с одной командой оставлял inventory изменённым наполовину.

    Копия inventory с одной записью применяется только к нескольким командам;
    одна команда пишет прямо в inventory, и прерывание между её файлами раньше
    оставляло часть из них новыми.
    """

    def test_interrupted_single_command_changes_nothing_and_runs_no_deploy(self) -> None:
        self.add_standby()
        with failing_inventory_write(self.production, 2, KeyboardInterrupt()) as calls:
            self.run_deploy("--enable-size-masking", answers=["y"])
        self.assertIsInstance(self.stopped, KeyboardInterrupt)
        # Прерывание пришло после ответа владельца, на втором файле команды.
        self.assertEqual((len(self.questions()), self.untouched, calls[0]), (1, [True], 2))
        self.assert_nothing_changed()
        # Повтор команды проходит целиком.
        self.run_deploy("--enable-size-masking", answers=["y"])
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        self.assertEqual(deploy.size_masking_state(self.production)["transit"], True)


class AppliedCascadeCase(combined_base.CombinedCase):
    """Работающий каскад с резервным EXIT: inventory применён целиком, проверка доступа настоящая.

    Каждый сервер отвечает по SSH, кроме названных в self.down; по адресу внутри
    туннеля отвечают серверы из self.tunnel_up.
    """

    STANDBY_ADDRESS = "203.0.113.7"
    PRIMARY_ADDRESS = "192.0.2.20"

    def setUp(self) -> None:
        super().setUp()
        self.add_standby()
        hosts = deploy.load_yaml(self.hosts_path)
        # Переход SSH давно пройден: вход kalimera по ключу, управляемый порт.
        for group in ("exit", "front"):
            for variables in hosts["all"]["children"][group]["hosts"].values():
                variables.update(
                    {
                        "ansible_user": "kalimera",
                        "ansible_port": 56777,
                        "ansible_ssh_private_key_file": str(self.home / ".ssh" / "awg-iac-production"),
                        "security_allow_ssh_port_change": False,
                    }
                )
        deploy.yaml_write(self.hosts_path, hosts)
        all_vars = deploy.load_yaml(self.all_path)
        all_vars["security_finalize_admin_access"] = True
        deploy.yaml_write(self.all_path, all_vars)
        deploy.repair_standby_exit_inventory(self.production)
        self.down: set[str] = set()
        self.tunnel_up: set[str] = set()
        self.addCleanup(deploy.DEFERRED_HOSTS.clear)
        self.addCleanup(deploy.TUNNEL_HOSTS.clear)
        self.mark_applied()

    def mark_applied(self) -> str:
        """Записать, что нынешний inventory применён ко всем серверам; вернуть его отпечаток."""
        digest = deploy.cascade_state.inventory_digest(self.production)
        deploy.cascade_state.remember_applied(
            self.state_root, {"id": "0123456789ab", "version": "4.0.0", "commit": "", "inventory": digest}, "run"
        )
        return digest

    def release_migration(self, _production: Path) -> bool:
        """Миграция inventory нового выпуска: дописывает переменную, которой раньше не было."""
        all_vars = deploy.load_yaml(self.all_path)
        if all_vars.get("fixture_release_variable") is True:
            return False
        all_vars["fixture_release_variable"] = True
        deploy.yaml_write(self.all_path, all_vars)
        return True

    def run_checked(self, *flags: str, migration: bool = False, access: object = None, **options: object) -> str:
        """Запуск main() с настоящей проверкой доступа; migration - выпуск с миграцией inventory."""

        def works(host: str, _user: str, _port: int, _key: Path, tunnel_address: str = "") -> bool:
            return host in self.tunnel_up if tunnel_address else host not in self.down

        real = {"verify_saved_inventory_access"} | ({"migrate_production_inventory"} if migration else set())
        steps = tuple(name for name in combined_base.MAIN_STEPS if name not in real)
        with contextlib.ExitStack() as stack:
            enter = stack.enter_context
            enter(mock.patch.object(combined_base, "MAIN_STEPS", steps))
            enter(mock.patch.object(deploy, "ssh_connection_works", side_effect=works))
            enter(mock.patch.object(deploy, "TUNNEL_SSH_CONFIG", self.root / "tunnel.ssh"))
            enter(mock.patch.dict(os.environ))
            if migration:
                enter(mock.patch.object(deploy, "migrate_production_inventory", side_effect=self.release_migration))
            if access is not None:
                enter(mock.patch.object(deploy, "verify_saved_inventory_access", side_effect=access))
            return self.run_deploy(*flags, **options)

    def use_the_tunnel_address(self) -> None:
        """У основного EXIT есть адрес внутри туннеля, и по нему он отвечает."""
        entry = deploy.load_yaml(self.entry_path)
        entry["awg3_peer_tunnel_address"] = "10.77.0.1"
        deploy.yaml_write(self.entry_path, entry)
        self.mark_applied()
        self.down, self.tunnel_up = {self.PRIMARY_ADDRESS}, {self.PRIMARY_ADDRESS}


class DeployB02StoppedRunDoesNotBlockTheNamedKey(AppliedCascadeCase):
    """DEPLOY-B-02. Запуск писал в inventory раньше проверки SSH, и названный им ключ отказывал.

    Команда включения функции и миграция inventory нового выпуска записывали
    изменения, затем проверка доступа останавливала запуск на сервере, который
    не отвечает, и советовала kalimera-deploy --resume --skip-unreachable (для EXIT
    с рабочим туннелем - --via-tunnel). Запуск с этим ключом отказывал: inventory
    на его старте уже не равен применённому. Выхода установщик не называл.
    """

    REFUSED = "не применены целиком"

    def assert_stopped_with(self, key: str) -> None:
        """Запуск остановлен проверкой доступа, и она назвала команду с этим ключом."""
        self.assertIsInstance(self.stopped, SystemExit)
        self.assertIn("Сохранённый управляющий SSH-канал недоступен", str(self.stopped))
        self.assertIn(f"kalimera-deploy --resume {key}", str(self.stopped))
        self.assertEqual(self.site_runs(), 0)

    def assert_stopped_without(self, key: str) -> None:
        """Запуск остановлен, а ключ не назван: запуск с ним отказал бы. Сказано почему."""
        self.assertIsInstance(self.stopped, SystemExit)
        message = str(self.stopped)
        self.assertIn("Сохранённый управляющий SSH-канал недоступен", message)
        self.assertNotIn(f"kalimera-deploy --resume {key}", message)
        self.assertIn(f"{key}", message)
        self.assertIn("идёт только поверх inventory, применённого", message)
        self.assertEqual(self.site_runs(), 0)

    def test_feature_written_before_the_check_is_applied_with_the_named_key(self) -> None:
        self.down = {self.STANDBY_ADDRESS}
        self.run_checked("--enable-loss-switch")
        self.assert_stopped_with("--skip-unreachable")
        # Команда уже записана в inventory: он больше не равен применённому.
        self.assertIs(deploy.load_yaml(self.entry_path)[deploy.LOSS_SWITCH_KEY], True)
        self.assertNotEqual(self.snapshot(), self.before)

        text = self.run_checked("--skip-unreachable")

        # До исправления: SystemExit «В inventory есть изменения, которые ещё не применены целиком».
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        self.assertEqual(deploy.DEFERRED_HOSTS, [combined_base.STANDBY])
        self.assertIn(f"Сервер не отвечает по SSH и пропущен: {combined_base.STANDBY}.", text)
        # Применено то, что записала остановленная команда, и ничего не потеряно.
        self.assertIs(deploy.load_yaml(self.entry_path)[deploy.LOSS_SWITCH_KEY], True)
        self.assertEqual(self.snapshot(), self.before)
        # Отметка остановленного запуска после применения не остаётся.
        self.assertEqual(deploy.stopped_run_inventory(self.state_root), "")

    def test_first_run_of_a_new_release_does_not_block_the_run_without_the_server(self) -> None:
        self.down = {self.STANDBY_ADDRESS}
        self.run_checked(migration=True)
        self.assert_stopped_with("--skip-unreachable")
        self.assertIs(deploy.load_yaml(self.all_path)["fixture_release_variable"], True)

        self.run_checked("--skip-unreachable", migration=True)

        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)

    def test_several_stopped_commands_are_applied_together(self) -> None:
        self.down = {self.STANDBY_ADDRESS}
        self.run_checked("--enable-loss-switch")
        self.assert_stopped_with("--skip-unreachable")
        self.run_checked("--enable-dns-via-exit")
        self.assert_stopped_with("--skip-unreachable")

        self.run_checked("--skip-unreachable")

        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        self.assertIs(deploy.load_yaml(self.entry_path)[deploy.LOSS_SWITCH_KEY], True)
        self.assertIs(deploy.load_yaml(self.all_path)["entry_dns_default_via_exit"], True)

    def test_run_through_the_tunnel_goes_after_a_stopped_run_of_a_new_release(self) -> None:
        self.use_the_tunnel_address()
        self.run_checked(migration=True)
        self.assert_stopped_with("--via-tunnel")

        self.run_checked("--via-tunnel", migration=True)

        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        self.assertEqual(deploy.TUNNEL_HOSTS, {"exit-managed": "10.77.0.1"})

    def test_command_left_in_the_inventory_is_not_offered_the_tunnel(self) -> None:
        # Через туннель применяется только то, что самого туннеля не касается:
        # изменения команды ждут публичного адреса EXIT, как и раньше. Но ключ
        # --via-tunnel после такой команды больше не называется.
        self.use_the_tunnel_address()
        self.run_checked("--enable-dns-via-exit")
        self.assert_stopped_without("--via-tunnel")
        self.assertIn("По адресу внутри туннеля отвечает: exit-managed.", str(self.stopped))
        self.run_checked("--via-tunnel")
        self.assertIn(self.REFUSED, str(self.stopped))
        self.assertEqual(self.site_runs(), 0)

    def test_change_made_after_the_stopped_run_is_not_applied_without_the_server(self) -> None:
        self.down = {self.STANDBY_ADDRESS}
        self.run_checked("--enable-loss-switch")
        self.assert_stopped_with("--skip-unreachable")
        # Кто-то ещё изменил inventory: это уже не только остановленная команда.
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_awg0_listen_port"] = 8443
        deploy.yaml_write(self.entry_path, entry)
        self.run_checked("--skip-unreachable")
        self.assertIn(self.REFUSED, str(self.stopped))
        self.assertEqual(self.site_runs(), 0)

    def test_stopped_run_does_not_cover_changes_that_were_there_before_it(self) -> None:
        # Изменения прежней операции так и не применены: остановленный запуск
        # поверх них применёнными их не делает.
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_awg0_listen_port"] = 8443
        deploy.yaml_write(self.entry_path, entry)
        self.down = {self.STANDBY_ADDRESS}
        self.run_checked("--enable-loss-switch")
        # Ключ не назван: запуск с ним отказал бы из-за прежних изменений.
        self.assert_stopped_without("--skip-unreachable")
        self.assertEqual(deploy.stopped_run_inventory(self.state_root), "")
        self.run_checked("--skip-unreachable")
        self.assertIn(self.REFUSED, str(self.stopped))

    def test_controller_that_never_recorded_an_apply_is_not_offered_the_key(self) -> None:
        # Первый запуск с выпуском, который ведёт ревизию: что применено, ещё не записано.
        (self.state_root / deploy.cascade_state.APPLIED_NAME).unlink()
        self.down = {self.STANDBY_ADDRESS}
        self.run_checked()
        self.assert_stopped_without("--skip-unreachable")
        self.run_checked("--skip-unreachable")
        self.assertIn("ещё не записал, какая конфигурация применена", str(self.stopped))

    def test_new_server_written_before_the_check_is_not_applied_without_another(self) -> None:
        # Подключение третьего EXIT без сервера не выполняется (общие ключи, переход
        # SSH нового сервера): его записи ждут FRONT, и ключ после него не называется.
        self.down = {"192.0.2.30"}
        self.run_checked(
            "--enable-third-exit", "--enable-dns-via-exit",
            answers=["198.51.100.9", "root", "22", "56790"], hidden=["initial-password"],
        )
        self.assert_stopped_without("--skip-unreachable")
        self.assertIn(deploy.THIRD_EXIT_HOST, self.exit_hosts())
        self.assertEqual(deploy.stopped_run_inventory(self.state_root), "")
        self.run_checked("--skip-unreachable")
        self.assertIsInstance(self.stopped, SystemExit)
        self.assertEqual(self.site_runs(), 0)

    def test_run_that_wrote_nothing_keeps_the_key_whatever_its_command(self) -> None:
        # Смена маскировки пишет в inventory после проверки доступа: остановленный
        # запуск ничего не оставил, и обычное применение без сервера возможно.
        self.down = {self.STANDBY_ADDRESS}
        self.run_checked("--rotate-front-disguise", answers=["y"])
        self.assert_stopped_with("--skip-unreachable")
        self.assertEqual(self.snapshot(), self.before)
        self.assertEqual(deploy.stopped_run_inventory(self.state_root), "")
        self.run_checked("--skip-unreachable")
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)

    def test_maintenance_time_is_still_not_changed_without_the_server(self) -> None:
        # Время обслуживания без сервера не меняется: сочетание с --skip-unreachable
        # установщик отклоняет, остановленная команда этот запрет не обходит, а
        # проверка доступа после неё ключ не называет.
        self.down = {self.STANDBY_ADDRESS}
        self.run_checked("--maintenance-time", "02:20", "--maintenance-zone", "Asia/Manila", resume=False)
        self.assert_stopped_without("--skip-unreachable")
        self.assertEqual(
            deploy.load_yaml(self.all_path)["awg_maintenance_calendar"], "*-*-* 02:20:00 Asia/Manila"
        )
        self.run_checked("--skip-unreachable")
        self.assertIn(self.REFUSED, str(self.stopped))
        self.run_checked(
            "--maintenance-time", "02:20", "--maintenance-zone", "Asia/Manila", "--skip-unreachable", resume=False
        )
        self.assertEqual(self.stopped.code, 2)

    # Прерванная замена сервера. Найдено независимой проверкой: запуск с ключом
    # --skip-unreachable принимает inventory, каким его оставила замена, а проверка
    # доступа об этом не знала и говорила «без этого сервера конфигурация сейчас не
    # применится». До исправления находки она этот ключ называла, и он работал.

    def leave_an_interrupted_replacement(self, host: str = "exit-managed", slot: str = "primary") -> None:
        """Inventory, каким его оставила прерванная замена сервера, и её отметка на контроллере."""
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_exit_endpoint"] = "198.51.100.77:443"
        deploy.yaml_write(self.entry_path, entry)
        deploy.remember_replacement(
            self.state_root, self.production, schema=1, slot=slot, host=host, skip=[],
            started=deploy.cascade_state.stamp(),
        )

    def run_to_the_exit(self, *flags: str, **options: object) -> str:
        """run_checked и то, что main() делает при выходе: atexit в тестовом запуске подменён."""
        answers: list[bool] = []
        real = deploy.refreshes_replacement

        def asked(*arguments: object) -> bool:
            answers.append(real(*arguments))
            return answers[-1]

        with mock.patch.object(deploy, "refreshes_replacement", side_effect=asked):
            text = self.run_checked(*flags, **options)
        if answers and answers[0]:
            deploy.refresh_replacement(self.state_root, self.production)
        return text

    def test_interrupted_replacement_goes_on_with_the_named_key(self) -> None:
        self.leave_an_interrupted_replacement()
        self.down = {self.STANDBY_ADDRESS}
        self.run_to_the_exit()
        # До починки: «Без этого сервера конфигурация сейчас не применится».
        self.assert_stopped_with("--skip-unreachable")
        self.assertNotIn("не применится", str(self.stopped))
        # Inventory замены принимается по её отметке: отметка остановленного запуска не ставится.
        self.assertEqual(deploy.stopped_run_inventory(self.state_root), "")

        self.run_to_the_exit("--skip-unreachable")

        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        self.assertEqual(deploy.DEFERRED_HOSTS, [combined_base.STANDBY])
        self.assertIsNone(deploy.pending_replacement(self.state_root))

    def test_continued_replacement_keeps_the_key_after_the_migration_of_a_new_release(self) -> None:
        # Остановленный запуск сам дописал inventory (миграция выпуска): при выходе
        # он обновляет отпечаток в отметке о замене, и запуск с ключом его принимает.
        self.leave_an_interrupted_replacement()
        left = deploy.pending_replacement(self.state_root)["inventory"]
        self.down = {self.STANDBY_ADDRESS}
        self.run_to_the_exit(migration=True)
        self.assert_stopped_with("--skip-unreachable")
        self.assertIs(deploy.load_yaml(self.all_path)["fixture_release_variable"], True)
        self.assertNotEqual(deploy.pending_replacement(self.state_root)["inventory"], left)

        self.run_to_the_exit("--skip-unreachable", migration=True)

        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)

    def test_replacement_stopped_by_the_check_is_continued_with_the_key(self) -> None:
        def replaced(*_arguments: object) -> bool:
            # Новый сервер записан в inventory, отметка поставлена. Дальше запуск дописал
            # inventory (как ключи нового сервера), а резервный EXIT замолчал уже после
            # вопросов замены.
            self.leave_an_interrupted_replacement()
            all_vars = deploy.load_yaml(self.all_path)
            all_vars["fixture_written_after_the_mark"] = True
            deploy.yaml_write(self.all_path, all_vars)
            self.down = {self.STANDBY_ADDRESS}
            return True

        with mock.patch.object(deploy, "replace_exit", side_effect=replaced), \
                mock.patch.object(deploy, "choose_exit_to_replace", return_value="primary"):
            self.run_to_the_exit("--replace-exit", "primary")
        self.assert_stopped_with("--skip-unreachable")
        self.assertEqual(deploy.stopped_run_inventory(self.state_root), "")

        self.run_to_the_exit("--skip-unreachable")

        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        self.assertEqual(deploy.DEFERRED_HOSTS, [combined_base.STANDBY])

    def test_new_server_of_the_replacement_is_not_offered_to_be_skipped(self) -> None:
        # Не отвечает сам новый сервер замены: без него её не закончить, и ключ не называется.
        self.leave_an_interrupted_replacement(host=combined_base.STANDBY, slot="standby")
        self.down = {self.STANDBY_ADDRESS}
        self.run_to_the_exit()
        self.assert_stopped_without("--skip-unreachable")
        self.run_to_the_exit("--skip-unreachable")
        self.assertIn("Это новый сервер, который ставится этой заменой", str(self.stopped))
        self.assertEqual(self.site_runs(), 0)

    def test_other_command_on_top_of_a_replacement_is_not_offered_the_key(self) -> None:
        # Команда изменила inventory поверх прерванной замены: это уже не только замена.
        self.leave_an_interrupted_replacement()
        self.down = {self.STANDBY_ADDRESS}
        self.run_to_the_exit("--enable-loss-switch")
        self.assert_stopped_without("--skip-unreachable")
        self.run_to_the_exit("--skip-unreachable")
        self.assertIn(self.REFUSED, str(self.stopped))
        self.assertEqual(self.site_runs(), 0)

    def test_replacement_does_not_cover_the_ssh_transition_of_another_server(self) -> None:
        self.leave_an_interrupted_replacement()
        hosts = deploy.load_yaml(self.hosts_path)
        hosts["all"]["children"]["front"]["hosts"]["front-managed"]["security_allow_ssh_port_change"] = True
        deploy.yaml_write(self.hosts_path, hosts)
        deploy.refresh_replacement(self.state_root, self.production)
        self.down = {self.STANDBY_ADDRESS}
        self.run_to_the_exit()
        self.assert_stopped_without("--skip-unreachable")
        self.run_to_the_exit("--skip-unreachable")
        self.assertIn("не завершён переход SSH", str(self.stopped))
        self.assertEqual(self.site_runs(), 0)

    def test_replacement_on_a_controller_that_never_recorded_an_apply_is_not_offered_the_key(self) -> None:
        self.leave_an_interrupted_replacement()
        (self.state_root / deploy.cascade_state.APPLIED_NAME).unlink()
        self.down = {self.STANDBY_ADDRESS}
        self.run_to_the_exit()
        self.assert_stopped_without("--skip-unreachable")
        self.run_to_the_exit("--skip-unreachable")
        self.assertIn("ещё не записал, какая конфигурация применена", str(self.stopped))


class DeployB05SummaryNamesWhatTheRunLeftOut(AppliedCascadeCase):
    """DEPLOY-B-05. Итог запуска без сервера говорил «каскад настроен и проверен».

    Объявление о пропущенном сервере и строка об отложенной конфигурации туннеля
    печатались до итога: в рамку и в kalimera-deploy --attach они не попадали, а
    рамка оставалась зелёной. Зелёной она оставалась и тогда, когда ключ API
    провайдера DNS не прошёл проверку или копия контроллера не создаётся вовсе.
    """

    FULL = "deploy завершён: каскад настроен и проверен"

    def report(self) -> dict:
        """Итог последнего запуска, как его читает kalimera-deploy --attach."""
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        return deploy.SESSION.report or {}

    def through_the_tunnel(self, deferred: str) -> dict:
        """Запуск через туннель; deferred - отметка, которую оставили роли ENTRY и EXIT."""
        self.use_the_tunnel_address()
        marker = self.root / "tunnel-config-deferred"
        if deferred:
            marker.write_text(deferred, encoding="utf-8")
        # Отметку прошлого запуска установщик снимает до применения; здесь её
        # «ставят роли», поэтому снятие подменено.
        with mock.patch.object(deploy, "TUNNEL_CONFIG_DEFERRED", marker), \
                mock.patch.object(deploy, "forget_tunnel_config_deferral"):
            self.text = self.run_checked("--via-tunnel")
        return self.report()

    def test_skipped_server_is_named_in_the_summary_and_the_summary_is_a_warning(self) -> None:
        self.down = {self.STANDBY_ADDRESS}
        text = self.run_checked("--skip-unreachable")
        report = self.report()
        self.assertEqual(report["status"], "WARN")
        self.assertEqual(report["title"], f"deploy завершён не полностью: без {combined_base.STANDBY}")
        line = next(line for line in report["lines"] if combined_base.STANDBY in line)
        self.assertIn("Сервер пропущен и остался на прежней ревизии", line)
        self.assertIn("kalimera-deploy --resume", line)
        # Строка идёт в итоге, после шагов deploy, а не только до них.
        self.assertGreaterEqual(text.index("Сервер пропущен и остался на прежней ревизии"), self.deploy_started[-1])

    def test_deferred_tunnel_configuration_is_in_the_summary(self) -> None:
        report = self.through_the_tunnel("entry:awg3\nexit:exit-managed\n")
        self.assertEqual(report["status"], "WARN")
        self.assertEqual(report["title"], "deploy завершён не полностью: конфигурация туннеля отложена")
        line = next(line for line in report["lines"] if "Конфигурация туннеля до EXIT" in line)
        self.assertIn("не установлена (на ENTRY: awg3; на EXIT: exit-managed)", line)
        self.assertIn("kalimera-deploy --resume", line)
        # Строка печатается один раз: в итоге.
        self.assertEqual(self.text.count("Конфигурация туннеля до EXIT в этом выпуске изменилась"), 1)

    def test_both_reasons_share_one_title(self) -> None:
        # Публичный адрес основного EXIT не отвечает, резервный EXIT не отвечает совсем.
        self.use_the_tunnel_address()
        self.down.add(self.STANDBY_ADDRESS)
        marker = self.root / "tunnel-config-deferred"
        marker.write_text("entry:awg3\n", encoding="utf-8")
        with mock.patch.object(deploy, "TUNNEL_CONFIG_DEFERRED", marker), \
                mock.patch.object(deploy, "forget_tunnel_config_deferral"):
            self.run_checked("--via-tunnel", "--skip-unreachable")
        report = self.report()
        self.assertEqual(
            report["title"],
            f"deploy завершён не полностью: без {combined_base.STANDBY}; конфигурация туннеля отложена",
        )
        self.assertEqual(report["status"], "WARN")

    def test_complete_runs_keep_the_title_and_the_colour(self) -> None:
        self.run_checked()
        report = self.report()
        self.assertEqual((report["title"], report["status"]), (self.FULL, "OK"))
        # Запуск через туннель, в котором конфигурация туннеля не менялась, - полный.
        report = self.through_the_tunnel("")
        self.assertEqual((report["title"], report["status"]), (self.FULL, "OK"))
        self.assertNotIn("Конфигурация туннеля до EXIT", self.text)

    def summary_lines(self, action) -> list[str]:
        """Строки, которые действие печатает в итог deploy."""
        report = deploy.FinalReport()
        with mock.patch.object(deploy, "color_output_enabled", return_value=True), \
                mock.patch.object(deploy.atexit, "register"), \
                contextlib.redirect_stdout(io.StringIO()):
            report.begin()
            try:
                action()
            finally:
                report.stop()
        return list(report.lines or [])

    def backup(self, **replaced: object) -> list[str]:
        """Копия контроллера в конце deploy; replaced - что подменено в установщике."""

        def action() -> None:
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(deploy, "copy_front_state"))
                stack.enter_context(mock.patch.object(deploy, "note_dns_api_checked"))
                for name, value in replaced.items():
                    stack.enter_context(mock.patch.object(deploy, name, **value))
                deploy.run_controller_backup(self.repo, self.production, self.vault_password)

        return self.summary_lines(action)

    def test_refused_dns_key_and_a_missing_backup_make_the_summary_a_warning(self) -> None:
        status = deploy.FinalReport.status_of
        other = {"return_value": False}
        # Сохранённый ключ API провайдера DNS не открылся.
        lines = self.backup(
            dns_api_status={"return_value": {"expires_on": ""}},
            cascade_dns_names={"return_value": []},
            load_dns_token={"side_effect": ValueError("файл ключа не открывается")},
            local_controller=other,
        )
        self.assertIn("Ключ API провайдера DNS не прошёл проверку: файл ключа не открывается.", lines)
        self.assertEqual(status(lines), "WARN")
        # Проверка ключа оборвалась.
        lines = self.backup(dns_api_check={"side_effect": SystemExit("провайдер не ответил")}, local_controller=other)
        self.assertIn("Ключ API провайдера DNS не проверен: провайдер не ответил", lines)
        self.assertEqual(status(lines), "WARN")
        # Хранилище секретов на ENTRY не настроено: копии контроллера нет совсем.
        lines = self.backup(dns_api_check={"return_value": None}, read_runtime_secrets_config={"return_value": None})
        self.assertEqual(len(lines), 1)
        self.assertIn("резервная копия контроллера не создаётся", lines[0])
        self.assertEqual(status(lines), "WARN")

    def test_ordinary_lines_of_the_summary_stay_green(self) -> None:
        status = deploy.FinalReport.status_of
        # Управляющий компьютер отдельный: копию он не создаёт по устройству каскада.
        lines = self.backup(dns_api_check={"return_value": None}, local_controller={"return_value": False})
        self.assertEqual(len(lines), 1)
        self.assertEqual(status(lines), "OK")
        # Итог подключения резервного EXIT: «отдельный пароль не создаётся».
        lines = self.summary_lines(
            lambda: deploy.report_feature_completion([deploy.single_switch_arguments(
                next(switch for switch in deploy.FEATURE_SWITCHES if switch.flag == "--enable-standby-exit")
            )])
        )
        self.assertIn("отдельный пароль не создаётся", " ".join(lines))
        self.assertEqual(status(lines), "OK")


class DeployB08HungProgramsDoNotHoldTheDeploy(unittest.TestCase):
    """DEPLOY-B-08. Зависшая проверка держала запуск и блокировку deploy бессрочно.

    cascade-check между перезагрузками серверов, kalimera-secretctl seal перед
    ними и короткие проверки по SSH запускались без срока, а ssh - ещё и без
    проверки связи. Программа, которая замерла, оставляла cascade-reboot,
    еженедельное окно или kalimera-deploy --resume ждать её с занятой блокировкой.
    """

    # Сколько молчит подставная программа; срок ожидания в тестах много меньше.
    HANG_SECONDS = 4
    TERM = 0.5

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)

    def program(self, name: str, answer: str = "exit 0") -> Path:
        """Программа, которая отмечает запуск, молчит HANG_SECONDS секунд и затем отвечает как исправная."""
        path = self.dir / name
        path.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$@\" > '{path}.args'\n"
            f"echo run >> '{path}.runs'\n"
            f"sleep {self.HANG_SECONDS}\n"
            f"{answer}\n",
            encoding="utf-8",
        )
        path.chmod(0o755)
        return path

    def arguments(self, program: Path) -> list[str]:
        return Path(f"{program}.args").read_text(encoding="utf-8").splitlines()

    @contextlib.contextmanager
    def bounded(self, name: str):
        """Срок ожидания name на время теста - TERM секунд; ждать дольше молчания программы нельзя."""
        started = time.monotonic()
        with mock.patch.object(deploy, name, self.TERM, create=True):
            yield
        self.assertLess(time.monotonic() - started, self.HANG_SECONDS)

    def test_hung_cascade_check_is_a_failed_check_and_is_not_repeated(self) -> None:
        check = self.program("cascade-check")
        with mock.patch.object(deploy, "CASCADE_CHECK_PATH", check), mock.patch("builtins.print") as printed, \
                self.bounded("CASCADE_CHECK_TIMEOUT_SECONDS"):
            self.assertFalse(deploy.wait_for_cascade(attempts=3, delay_seconds=0))
        # Одна попытка: повтор зависшей проверки держал бы блокировку ещё на срок.
        self.assertEqual(Path(f"{check}.runs").read_text(encoding="utf-8").split(), ["run"])
        shown = " ".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn("FAIL cascade-check не завершился за", shown)

    def test_cascade_check_that_answers_is_read_as_before(self) -> None:
        check = self.dir / "cascade-check"
        check.write_text("#!/bin/sh\necho 'WARN  entry  замечание'\nexit 3\n", encoding="utf-8")
        check.chmod(0o755)
        with mock.patch.object(deploy, "CASCADE_CHECK_PATH", check), mock.patch("builtins.print"):
            result = deploy.run_cascade_check()
            self.assertEqual((result.returncode, result.stdout), (3, "WARN  entry  замечание\n"))
            self.assertTrue(deploy.wait_for_cascade(attempts=1, delay_seconds=0))

    def test_hung_seal_does_not_let_the_reboot_start(self) -> None:
        secretctl = self.program("kalimera-secretctl")
        production = self.dir / "production"
        deploy.yaml_write(
            production / "group_vars" / "all" / "main.yml", {"runtime_secrets_ctl_path": str(secretctl)}
        )
        marker = self.dir / "lists.seal-pending"
        marker.write_text("", encoding="utf-8")
        with mock.patch.object(deploy, "LIST_SEAL_PENDING", marker), self.bounded("LIST_SEAL_TIMEOUT_SECONDS"):
            # False - «изменения списков не сохранены»: перезагрузка не начинается.
            self.assertFalse(deploy.save_pending_list_changes(production))
        self.assertEqual(self.arguments(secretctl), ["seal"])

    def assert_ssh_watches_the_connection(self, ssh: Path) -> None:
        arguments = self.arguments(ssh)
        for option in ("ServerAliveInterval=5", "ServerAliveCountMax=3", "ConnectionAttempts=1", "ConnectTimeout=10"):
            self.assertIn(option, arguments)
        self.assertEqual(arguments[arguments.index("-p") + 1:][:2], ["56777", "kalimera@198.51.100.20"])

    def test_ssh_login_check_that_froze_stops_the_run_and_says_why(self) -> None:
        ssh = self.program("ssh")
        with mock.patch.object(deploy, "require_command", return_value=str(ssh)), \
                self.bounded("SSH_CHECK_TIMEOUT"), self.assertRaises(SystemExit) as stopped:
            deploy.check_ssh("198.51.100.20", "kalimera", 56777, self.dir / "key")
        self.assertIn("Вход по SSH на kalimera@198.51.100.20:56777 не ответил за", str(stopped.exception))
        self.assert_ssh_watches_the_connection(ssh)

    def test_frozen_session_gives_no_source_address_instead_of_waiting(self) -> None:
        ssh = self.program("ssh", "echo '8.8.8.8 49152 198.51.100.20 56777'")
        with mock.patch.object(deploy, "require_command", return_value=str(ssh)), self.bounded("SSH_CHECK_TIMEOUT"):
            self.assertEqual(
                deploy.remote_observed_ssh_source_ipv4("198.51.100.20", "kalimera", 56777, self.dir / "key"), ""
            )
        self.assert_ssh_watches_the_connection(ssh)

    def test_frozen_login_is_a_server_that_does_not_answer(self) -> None:
        ssh = self.program("ssh")
        with mock.patch.object(deploy, "require_command", return_value=str(ssh)), self.bounded("SSH_CHECK_TIMEOUT"):
            self.assertFalse(deploy.ssh_connection_works("198.51.100.20", "kalimera", 56777, self.dir / "key"))
        self.assert_ssh_watches_the_connection(ssh)

    def test_ssh_that_answers_is_read_as_before(self) -> None:
        ssh = self.dir / "ssh"
        # Адрес сеанса печатается только той команде, которая его спрашивает.
        ssh.write_text(
            "#!/bin/sh\ncase \"$*\" in *SSH_CONNECTION*) echo '8.8.8.8 49152 198.51.100.20 56777' ;; esac\n",
            encoding="utf-8",
        )
        ssh.chmod(0o755)
        with mock.patch.object(deploy, "require_command", return_value=str(ssh)):
            deploy.check_ssh("198.51.100.20", "kalimera", 56777, self.dir / "key")
            self.assertTrue(deploy.ssh_connection_works("198.51.100.20", "kalimera", 56777, self.dir / "key"))
            self.assertEqual(
                deploy.remote_observed_ssh_source_ipv4("198.51.100.20", "kalimera", 56777, self.dir / "key"),
                "8.8.8.8",
            )


class DeployB03ComponentUpdateSaysWhatHappensToClients(combined_base.CombinedCase):
    """DEPLOY-B-03. --update-components молча создавал заново профили клиентов AmneziaWG.

    Команда меняет S1-S4 и H1-H4 клиентских интерфейсов ENTRY: ни один выданный
    конфиг AmneziaWG после неё не подключается. Справка ключа говорила только об
    обновлении пакетов, перед запуском не было ни слова, а итог сообщал
    «обновлены транзакционно и успешно проверены».
    """

    CONSEQUENCE = "перестанут подключаться все выданные конфиги AmneziaWG"
    RECREATE = "'vpn-user list', затем для каждого 'vpn-user delete ИМЯ --yes' и 'vpn-user ИМЯ ПРОФИЛЬ'"

    def setUp(self) -> None:
        super().setUp()
        # Проверенный manifest выпуска команда читает из каталога проекта.
        for relative in ("inventory/example/group_vars/entry.yml", "roles/awg3_transit/defaults/main.yml"):
            target = self.repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(combined_base.ROOT / relative, target)
        entry = deploy.load_yaml(self.entry_path)
        entry.update(
            entry_awg0_obfuscation=deploy.awg_server_obfuscation(),
            entry_legacy_awg_obfuscation=deploy.awg_legacy_server_obfuscation(),
            entry_mobile_awg_obfuscation=deploy.awg_mobile_awg3_obfuscation(),
        )
        deploy.yaml_write(self.entry_path, entry)
        self.profiles = self.client_profiles()

    def client_profiles(self) -> dict:
        entry = deploy.load_yaml(self.entry_path)
        return {
            key: {name: entry[key][name] for name in ("s1", "s2", "h1", "h2", "h3", "h4")}
            for key in ("entry_awg0_obfuscation", "entry_legacy_awg_obfuscation", "entry_mobile_awg_obfuscation")
        }

    def update(self) -> str:
        """Запуск --update-components; self.seen - что было на экране и в inventory перед записью профилей."""
        real = deploy.prepare_component_update
        self.seen: list[tuple[str, bool]] = []

        def prepare(repo: Path, production: Path) -> None:
            screen = getattr(sys.stdout, "wrapped", sys.stdout)
            self.seen.append((screen.getvalue(), self.snapshot() == self.before))
            real(repo, production)

        with mock.patch.object(deploy, "require_amneziawg_ppa"), \
                mock.patch.object(deploy, "prepare_component_update", side_effect=prepare):
            return self.run_deploy("--update-components")

    def test_owner_is_told_before_the_change_and_in_the_summary(self) -> None:
        text = self.update()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        # Последствие названо до первой записи и до первого шага deploy.
        (shown, untouched), = self.seen
        self.assertIn(self.CONSEQUENCE, shown)
        self.assertIn(self.RECREATE, shown)
        self.assertIn("kalimera-deploy --resume --update-amneziawg", shown)
        self.assertTrue(untouched)
        self.assertLess(text.index(self.CONSEQUENCE), self.deploy_started[0])
        # Команда действительно сменила S и H всех трёх клиентских профилей.
        after = self.client_profiles()
        for key, before in self.profiles.items():
            self.assertNotEqual(after[key], before, key)
        # Итог говорит, что стало с клиентами и что делать; он же идёт в --attach.
        summary = text[self.deploy_started[-1]:]
        self.assertIn("Компоненты каскада обновлены транзакционно и успешно проверены.", summary)
        self.assertIn("выданные раньше конфиги AmneziaWG (обычные, KeeneticOS и mobile/AWG3+) больше не подключаются", summary)
        self.assertIn(self.RECREATE, summary)
        reported = " ".join((deploy.SESSION.report or {}).get("lines", []))
        self.assertIn("больше не подключаются", reported)
        self.assertIn(self.RECREATE, reported)

    def test_command_asks_nothing_new(self) -> None:
        # Вопроса о подтверждении нет: запуск без терминала идёт как раньше.
        self.update()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.questions(), [])
        self.assertEqual(self.site_runs(), 1)

    def test_export_is_not_named_as_the_way_back(self) -> None:
        # vpn-user export обновляет в сохранённом конфиге только I1-I5, таймеры и MTU:
        # S1-S4 и H1-H4 в нём прежние, с новым профилем сервера он не подключится.
        template = (combined_base.ROOT / "roles/operations/templates/vpn-user.sh.j2").read_text(encoding="utf-8")
        replaced = template[template.index("print_user_config() {"):template.index("export_user_config() {")]
        self.assertIn("/^(I[1-5]|MTU|RekeyAfterTime|", replaced)
        self.assertNotRegex(replaced, r"\bS[1-4]\b|\bH[1-4]\b")
        self.assertIn("'vpn-user export ИМЯ' выдаст конфиг с прежними S1-S4 и H1-H4", deploy.COMPONENT_UPDATE_CLIENTS)

    def test_help_of_the_key_names_the_consequence(self) -> None:
        text = " ".join(self.run_deploy("--help").split())
        self.assertEqual(self.stopped.code, 0)
        described = text[text.rindex("--update-components"):][:700]
        self.assertIn("все выданные конфиги AmneziaWG перестанут подключаться", described)
        self.assertIn("клиентов создают заново", described)


class DeployB04PlaceOfTheReplacedExitBelongsToItsRun(combined_base.CombinedCase):
    """DEPLOY-B-04 (доработка). Место заменённого EXIT оставалось в переменной модуля.

    Итог замены называет место по переменной, которую ставит сама замена. Её никто
    не сбрасывал: следующий запуск в том же процессе, не дошедший до своей замены,
    называл место прежней.
    """

    def test_summary_does_not_name_the_place_of_an_earlier_replacement(self) -> None:
        deploy.REPLACED_EXIT_SLOT = "standby"
        self.addCleanup(setattr, deploy, "REPLACED_EXIT_SLOT", "")
        with mock.patch.object(deploy, "replace_exit") as replaced:
            text = self.run_deploy("--replace-exit")
        replaced.assert_called_once()
        self.assertIn("Основной EXIT заменён, каскад проверен.", text)
        self.assertNotIn("Резервный EXIT заменён", text)


class Front05UpdateWithRollbackKeepsTheCdnCheckMandatory(combined_base.CombinedCase):
    """FRONT-05: обновление с автоматическим откатом при молчащем CDN.

    Роль front на работавшем FRONT принимает молчащий CDN за предупреждение, а
    проверка в конце deploy считает его обязательным. Обновление с автоматическим
    откатом в аварии CDN применялось бы и тут же откатывалось, с двумя
    перезапусками службы. В таком запуске установщик оставляет проверку CDN
    обязательной (front_cdn_check_required), в обычном и при самом откате - нет.
    """

    def site_variables(self) -> list:
        return [call.args[4] for call in self.ansible.call_args_list if call.args[3] == "playbooks/site.yml"]

    def update(self) -> str:
        with mock.patch.object(deploy, "require_amneziawg_ppa"), \
                mock.patch.object(deploy, "prepare_amneziawg_update"):
            return self.run_deploy("--update-amneziawg")

    def test_usual_run_lets_the_role_go_on(self) -> None:
        self.run_deploy()
        self.assertIsNone(self.stopped, self.stopped)
        (variables,) = self.site_variables()
        self.assertNotIn("front_cdn_check_required", variables)

    def test_update_with_rollback_keeps_the_check_mandatory(self) -> None:
        self.update()
        self.assertIsNone(self.stopped, self.stopped)
        (variables,) = self.site_variables()
        self.assertIs(variables["front_cdn_check_required"], True)

    def test_rollback_itself_is_not_stopped_by_a_silent_cdn(self) -> None:
        # Проверка после обновления не прошла: установщик возвращает прежние версии
        # вторым запуском site.yml. Его молчащий CDN останавливать не должен.
        def after_update(_production: Path) -> bool:
            # До site.yml установщик спрашивает о том же: останавливается только шаг после обновления.
            if len(self.site_variables()) == 1:
                raise SystemExit("проверка не прошла")
            return False

        with mock.patch.object(deploy, "front_restored", side_effect=after_update):
            self.update()
        self.assertIsInstance(self.stopped, SystemExit)
        self.assertIn("Предыдущая рабочая версия компонентов восстановлена", str(self.stopped))
        forward, back = self.site_variables()
        self.assertIs(forward["front_cdn_check_required"], True)
        self.assertIs(back["front_cdn_check_required"], False)
        self.assertIs(back["awg_package_rollback"], True)


if __name__ == "__main__":
    unittest.main()
