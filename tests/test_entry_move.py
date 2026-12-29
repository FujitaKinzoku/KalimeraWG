"""Смена публичного адреса ENTRY: проверка готовности и перевод каскада.

Облако меняет адрес целиком. Допустить новый на EXIT и FRONT может только
владелец (entry-address allow, tests/test_entry_address.py), остальное делает
kalimera-deploy --resume --entry-move: узнаёт новый адрес у серверов, меняет
A-записи и inventory, возвращает связь коротким сценарием entry-move.yml и
применяет конфигурацию целиком. --entry-move-check ничего не меняет.

Здесь команды идут через main() установщика с DNS-провайдером в памяти, а
сценарий выполняет настоящий Ansible на временных файлах. Правила UFW, настоящие
sshd и туннель проверены на стенде WSL.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import yaml

import test_kalimera_menu
import test_status_screen
from test_combined_flags import CombinedCase
from test_dns_api import OTHER_ZONE
from test_named_profile import ENTRY, FRONT, MOVED, NAME, NamedCase
from test_standby_exit import deploy

ROOT = Path(__file__).parents[1]
PLAYBOOK = shutil.which("ansible-playbook")
EXIT = "192.0.2.20"
THIRD = "9.9.9.9"
FINGERPRINT = "SHA256:" + "a" * 43


class MoveCase(CombinedCase):
    """Каскад, в inventory которого всюду прежний адрес ENTRY."""

    def setUp(self) -> None:
        super().setUp()
        NamedCase.prepare(self)
        exit_vars = deploy.load_yaml(self.exit_path)
        exit_vars.update(security_interserver_peer_ipv4=ENTRY, awg3_peer_endpoint_host=ENTRY)
        deploy.yaml_write(self.exit_path, exit_vars)
        entry = deploy.load_yaml(self.entry_path)
        entry["runtime_secrets_advertise_ipv4"] = ENTRY
        deploy.yaml_write(self.entry_path, entry)
        hosts = deploy.load_yaml(self.hosts_path)
        for group in ("exit", "front"):
            for variables in hosts["all"]["children"][group]["hosts"].values():
                variables["security_automation_source_ipv4"] = ENTRY
                variables["ansible_user"] = "kalimera"
                variables["ansible_ssh_private_key_file"] = str(self.root / "id_ed25519")
        hosts["all"]["children"]["entry"]["hosts"]["entry-managed"]["ssh_listen_port"] = 56777
        deploy.yaml_write(self.hosts_path, hosts)
        clients = self.state_root / "clients"
        clients.mkdir(parents=True)
        self.client = clients / "laptop.conf"
        self.client.write_text(f"[Interface]\nPrivateKey = x\n\n[Peer]\nEndpoint = {ENTRY}:443\n"
                               "AllowedIPs = 0.0.0.0/0\n", encoding="utf-8")
        self.mark_applied()
        self.observed = MOVED
        self.banner = "SSH-2.0-OpenSSH_9.6p1"
        self.left = ""
        self.commands: list[str] = []
        self.adhoc: list[tuple] = []

        def answer(variables: dict, command: str) -> str:
            self.commands.append(f"{variables['ansible_host']} {command}")
            return self.banner if "/dev/tcp/" in command else "есть"

        def adhoc(_repo, _hosts, _vault, group, module, command, **_options):
            self.adhoc.append((group, module, command))
            return types.SimpleNamespace(returncode=0, stdout=f"{group} | CHANGED | rc=0 >>\n{self.left}")

        for patcher in (
            mock.patch.object(deploy, "server_answer", side_effect=answer),
            mock.patch.object(deploy, "ansible_adhoc", side_effect=adhoc),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def mark_applied(self) -> None:
        self.state_root.mkdir(parents=True, exist_ok=True)
        deploy.cascade_state.remember_applied(
            self.state_root, {"inventory": deploy.cascade_state.inventory_digest(self.production)}, "run"
        )

    def add_name(self) -> None:
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_client_endpoint_name"] = NAME
        deploy.yaml_write(self.entry_path, entry)
        self.cloud.zones["example.net"] = OTHER_ZONE
        self.cloud.add(NAME, ENTRY, zone=OTHER_ZONE)
        self.mark_applied()

    def move(self, *flags: str, answers: tuple = ("y",)) -> str:
        return self.run_deploy("--entry-move", *flags, answers=answers)

    def playbooks(self) -> list[str]:
        return [call.args[3] for call in self.ansible.call_args_list]

    def record(self) -> dict | None:
        return deploy.pending_replacement(self.state_root)

    def inventory_text(self) -> str:
        return "".join(path.read_text(encoding="utf-8") for path in sorted(self.production.rglob("*.yml")))

    def assert_untouched(self) -> None:
        self.assert_nothing_changed()
        self.assertIsNone(self.record())
        self.assertIn(f"Endpoint = {ENTRY}:443", self.client.read_text(encoding="utf-8"))


class MoveTests(MoveCase):
    def test_the_whole_cascade_gets_the_address_that_servers_see(self) -> None:
        before = self.inventory_text()
        text = self.move()
        self.assertIsNone(self.stopped, self.stopped)
        # Меняется только адрес: остальное в inventory прежнее.
        self.assertEqual(self.inventory_text(), before.replace(ENTRY, MOVED))
        self.assertEqual(before.count(ENTRY), 6)
        self.assertIn(f"Endpoint = {MOVED}:443", self.client.read_text(encoding="utf-8"))
        # Связь возвращается раньше полного применения.
        self.assertEqual(self.playbooks()[:2], ["playbooks/entry-move.yml", "playbooks/site.yml"])
        self.assertEqual(self.ansible.call_args_list[0].args[4], {"entry_move_previous": ENTRY})
        self.assertIn(f"Каскад переведён на новый адрес ENTRY: {ENTRY} → {MOVED}.", text)
        self.assertIn("vpn-user export ИМЯ", text)
        self.assertNotIn("Существующая конфигурация повторно применена", text)
        self.assertNotIn("Прежний адрес ENTRY ещё записан", text)
        self.assertIsNone(self.record())
        # Новый адрес проверен снаружи: туда, куда придут клиенты.
        self.assertIn(f"/dev/tcp/{MOVED}/56777", self.commands[0])

    def test_names_follow_before_the_inventory(self) -> None:
        self.add_name()
        self.set_key()
        original = deploy.InventoryWrites.apply
        seen = []

        def apply(writes, *arguments) -> None:
            seen.append(self.cloud.content(NAME))
            original(writes, *arguments)

        with mock.patch.object(deploy.InventoryWrites, "apply", apply):
            text = self.move()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(seen[0], [MOVED])
        self.assertEqual(self.cloud.content(NAME), [MOVED])
        self.assertEqual(self.cloud.content("front.example.com"), [FRONT])
        self.assertIn("выключите и снова включите его", text)

    set_key = NamedCase.set_key

    def test_a_refused_key_leaves_the_record_to_the_owner(self) -> None:
        self.add_name()
        self.set_key()
        self.cloud.down = True
        text = self.move(answers=("y", "", "+"))
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIn(f"впишите {MOVED} в список разрешённых адресов ключа", text)
        self.assertIn(f"Измените A-запись сами: {NAME} → {MOVED}", text)
        # Владелец отложил запись: каскад переведён, а итог напоминает о ней.
        self.assertEqual(self.site_runs(), 1)
        self.assertRegex(text, rf"A-запись {NAME} \(.*\) не готова: имя указывает на {ENTRY}")

    def after_the_tunnel(self) -> bool:
        """Зарубежный DNS через EXIT: имена находятся, когда EXIT знает новый адрес ENTRY."""
        return ("deploy", "playbooks/entry-move.yml") in self.events

    def test_the_record_waits_for_the_tunnel_that_carries_dns(self) -> None:
        self.add_name()
        self.set_key()
        self.resolver.works = self.after_the_tunnel
        seen = []
        original = deploy.restore_links_after_move
        with mock.patch.object(deploy, "restore_links_after_move",
                               side_effect=lambda *arguments: (seen.append(self.cloud.content(NAME)), original(*arguments))):
            text = self.move()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual((seen, self.cloud.content(NAME)), ([[ENTRY]], [MOVED]))
        self.assertIn(f"Запись {NAME} → {MOVED} установщик изменит сам, когда вернёт туннель", text)
        # Провайдер ни в чём не отказывал, и вопросов о записи нет.
        self.assertNotIn("впишите", text)
        self.assertNotIn("не готова", text)

    def test_without_a_key_the_owner_is_not_asked_to_prove_the_record(self) -> None:
        self.add_name()
        self.resolver.works = self.after_the_tunnel
        text = self.move()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIn(f"Измените A-запись сами: {NAME} → {MOVED}, без проксирования. Проверить её можно будет", text)
        self.assertRegex(text, rf"A-запись {NAME} \(.*\) не готова: .*{deploy.ENTRY_MOVE_COMMAND}")

    def test_the_repeated_command_fixes_a_record_left_behind(self) -> None:
        self.add_name()
        self.set_key()
        self.cloud.down = True
        self.move(answers=("y", "", "+"))
        self.assertEqual(self.cloud.content(NAME), [ENTRY])
        self.cloud.down = False
        self.mark_applied()
        text = self.move(answers=())
        self.assertEqual(self.stopped.code, 0)
        self.assertIn(f"Адрес ENTRY не менялся ({MOVED}), но на него указывают не все имена", text)
        self.assertEqual(self.cloud.content(NAME), [MOVED])
        self.assertEqual((self.playbooks(), self.snapshot() == self.before), ([], True))

    def test_an_endpoint_written_as_a_name_stays_a_name(self) -> None:
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_public_endpoint"] = "vpn.example.com"
        deploy.yaml_write(self.entry_path, entry)
        self.resolver.v4["vpn.example.com"] = [MOVED]
        text = self.move(answers=("y", ""))
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_public_endpoint"], "vpn.example.com")
        self.assertIn(f"Измените A-запись сами: vpn.example.com → {MOVED}", text)
        self.assertNotIn(ENTRY, self.inventory_text())

    def test_a_quarantined_server_is_not_sent_to_the_hoster(self) -> None:
        record = self.root / "quarantine.json"
        record.write_text(json.dumps({"primary": {"address": EXIT}}), encoding="utf-8")
        with mock.patch.object(deploy, "EXIT_PATH_SCRIPT", record), \
                mock.patch.object(deploy, "EXIT_PATH_QUARANTINE", record):
            for observed in ({FRONT: MOVED}, {FRONT: ENTRY}):
                with self.subTest(observed=observed):
                    self.observed = observed
                    self.move(answers=())
                    self.assertIn(f"Адрес {EXIT} в карантине", str(self.stopped))
                    self.assert_untouched()

    def test_servers_that_refuse_entry_are_named_with_the_command(self) -> None:
        self.observed = {FRONT: MOVED}
        self.move(answers=())
        text = str(self.stopped)
        self.assertIn(f"основной EXIT ({EXIT})", text)
        self.assertNotIn(FRONT, text)
        self.assertIn(f"ssh -p 56777 kalimera@{EXIT}", text)
        # Второй сервер уже показал новый адрес: его и называет команда.
        self.assertIn(f"entry-address allow {MOVED}", text)
        self.assert_untouched()
        self.observed = {}
        self.move(answers=())
        self.assertIn("entry-address allow НОВЫЙ_АДРЕС", str(self.stopped))
        self.assertIn("Новый адрес ENTRY - в панели облака", str(self.stopped))
        self.assert_untouched()

    def test_an_unchanged_address_is_not_a_move(self) -> None:
        self.observed = ENTRY
        text = self.move(answers=())
        self.assertEqual(self.stopped.code, 0)
        self.assertIn(f"Адрес ENTRY не менялся: серверы видят его с {ENTRY}", text)
        self.assert_untouched()
        self.observed = {EXIT: ENTRY}
        self.move(answers=())
        self.assertIn("Дело не в адресе ENTRY", str(self.stopped))
        self.assertNotIn("entry-address allow", str(self.stopped))
        self.assert_untouched()

    def test_two_addresses_at_once_are_refused(self) -> None:
        self.observed = {EXIT: MOVED, FRONT: THIRD}
        self.move(answers=())
        self.assertIn("Серверы видят ENTRY с разных адресов", str(self.stopped))
        self.assert_untouched()

    def test_an_outgoing_only_address_needs_an_explicit_yes(self) -> None:
        # Без своего адреса сервер выходит через общий шлюз облака: клиенты по
        # такому адресу не подключатся.
        self.banner = ""
        text = self.move(answers=("",))
        self.assertEqual(self.stopped.code, 0)
        self.assertIn("общий адрес облака только для исходящих", " ".join(text.split()))
        self.assert_untouched()
        self.move(answers=("y",))
        self.assertIsNone(self.stopped, self.stopped)

    def test_a_dead_front_is_skipped_only_on_the_flag(self) -> None:
        self.observed = {EXIT: MOVED}
        self.move(answers=())
        self.assertIn("--skip-unreachable", str(self.stopped))
        self.assert_untouched()
        self.move("--skip-unreachable")
        self.assertIsNone(self.stopped, self.stopped)
        self.assertNotIn(ENTRY, self.inventory_text())
        # Основной EXIT не пропускается и с ключом.
        self.mark_applied()
        self.client.write_text(f"Endpoint = {ENTRY}:443\n", encoding="utf-8")
        self.observed = {FRONT: THIRD}
        self.move("--skip-unreachable", answers=())
        self.assertIn(f"основной EXIT ({EXIT})", str(self.stopped))
        self.assert_untouched()

    def test_a_dead_front_is_not_skipped_over_unapplied_changes(self) -> None:
        deploy.yaml_write(self.exit_path, {**deploy.load_yaml(self.exit_path), "changed": True})
        self.observed = {EXIT: MOVED}
        # И вторая попытка не должна принять чужие изменения за часть смены адреса.
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                self.move("--skip-unreachable", answers=())
                self.assertIn("изменения, которые ещё не применены целиком", str(self.stopped))
                self.assert_untouched()

    def test_a_domain_added_before_does_not_hold_the_move_without_front(self) -> None:
        before = deploy.cascade_state.inventory_digest(self.production)
        served = deploy.front_values_for_servers(self.production)
        path = self.production / "group_vars" / "front.yml"
        deploy.yaml_write(path, {**deploy.load_yaml(path), "front_spare_cdn_domains": ["one.example.net"]})
        deploy.remember_domains_written(self.state_root, self.production, before, served)
        self.assertFalse(deploy.cascade_state.inventory_is_applied(
            self.state_root, deploy.cascade_state.inventory_digest(self.production)))
        self.observed = {EXIT: MOVED}
        self.move("--skip-unreachable")
        self.assertIsNone(self.stopped, self.stopped)
        self.assertNotIn(ENTRY, self.inventory_text())
        self.assertEqual(deploy.load_yaml(path)["front_spare_cdn_domains"], ["one.example.net"])

    def test_a_separate_controller_is_sent_to_the_documentation(self) -> None:
        hosts = deploy.load_yaml(self.hosts_path)
        entry = hosts["all"]["children"]["entry"]["hosts"]["entry-managed"]
        entry.pop("ansible_connection")
        entry.update(ansible_host=ENTRY, ansible_user="kalimera", ansible_port=56777)
        deploy.yaml_write(self.hosts_path, hosts)
        self.move(answers=())
        self.assertIn("Каскадом управляют с отдельной машины", str(self.stopped))
        self.assert_nothing_changed()

    def test_places_with_the_old_address_are_named(self) -> None:
        self.left = "/etc/hosts\nправила UFW\nшум\n"
        text = self.move()
        self.assertIn("Прежний адрес ENTRY ещё записан на exit-managed: /etc/hosts, правила UFW.", text)
        self.assertEqual([group for group, _module, _command in self.adhoc],
                         ["entry-managed", "exit-managed", "front-managed"])


class InterruptedMoveTests(MoveCase):
    def interrupted(self) -> None:
        """Смена остановилась на полном применении: inventory уже новый."""
        self.failing = ("playbooks/site.yml",)
        self.move()
        self.assertIsInstance(self.stopped, SystemExit)
        self.failing = ()
        self.assertEqual(self.record()["moved"], {"old": [ENTRY], "new": MOVED})
        self.assertEqual((self.record()["slot"], self.record()["host"]), ("entry", "entry-managed"))
        self.assertNotIn(ENTRY, self.inventory_text())

    def test_a_plain_resume_finishes_the_move(self) -> None:
        self.interrupted()
        text = self.run_deploy()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.playbooks()[:2], ["playbooks/entry-move.yml", "playbooks/site.yml"])
        self.assertEqual(self.ansible.call_args_list[0].args[4], {"entry_move_previous": ENTRY})
        self.assertIn(f"Каскад переведён на новый адрес ENTRY: {ENTRY} → {MOVED}.", text)
        self.assertIsNone(self.record())
        # Следующий запуск - обычный: о смене адреса он уже не говорит.
        text = self.run_deploy()
        self.assertEqual(self.playbooks()[0], "playbooks/site.yml")
        self.assertIn("Существующая конфигурация повторно применена", text)
        self.assertNotIn("новый адрес ENTRY", text)

    def test_the_repeated_command_goes_on_without_questions(self) -> None:
        self.interrupted()
        text = self.move(answers=())
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIn("продолжаю прерванную смену", text)
        self.assertEqual(self.site_runs(), 1)
        self.assertIsNone(self.record())

    def test_a_second_change_remembers_both_old_addresses(self) -> None:
        self.interrupted()
        self.observed = THIRD
        self.failing = ("playbooks/site.yml",)
        self.move()
        self.assertEqual(self.record()["moved"], {"old": [ENTRY, MOVED], "new": THIRD})
        self.assertNotIn(MOVED, self.inventory_text())
        self.assertEqual(self.ansible.call_args_list[0].args[4], {"entry_move_previous": f"{ENTRY},{MOVED}"})
        # Облако вернуло самый первый адрес: прежним он больше не считается.
        self.observed = ENTRY
        self.move()
        self.assertEqual(self.record()["moved"], {"old": [MOVED, THIRD], "new": ENTRY})

    def test_the_short_step_only_speeds_things_up(self) -> None:
        self.failing = ("playbooks/entry-move.yml",)
        text = self.move()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIn("Быстро вернуть связь по новому адресу не удалось", text)
        # Шаг повторяется один раз.
        self.assertEqual(self.playbooks()[:3], ["playbooks/entry-move.yml"] * 2 + ["playbooks/site.yml"])
        self.assertEqual(self.site_runs(), 1)
        self.assertIsNone(self.record())

    def test_without_dns_the_full_run_is_not_started_in_vain(self) -> None:
        # Зарубежный DNS через EXIT, а туннель не вернулся: site.yml остановился бы
        # на проверке DNS, не дойдя до EXIT.
        self.failing = ("playbooks/entry-move.yml",)
        self.resolver.works = lambda: False
        self.move()
        self.assertIn("полное применение не начато", str(self.stopped))
        self.assertIn(deploy.ENTRY_MOVE_COMMAND, str(self.stopped))
        self.assertEqual(self.pauses.count(deploy.MOVED_DNS_PAUSE_SECONDS), deploy.MOVED_DNS_ATTEMPTS - 1)
        self.assertEqual(self.site_runs(), 0)
        self.assertEqual(self.record()["moved"], {"old": [ENTRY], "new": MOVED})
        # Причина устранена: повтор команды продолжает.
        self.failing, self.resolver.works = (), lambda: True
        self.move(answers=())
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIsNone(self.record())

    def test_an_unfinished_replacement_keeps_its_own_record(self) -> None:
        # Замена ещё не применена: иначе её отметку убрал бы сам запуск.
        (self.state_root / deploy.cascade_state.APPLIED_NAME).unlink()
        deploy.remember_replacement(self.state_root, self.production, schema=1, slot="standby", host="exit-standby",
                                    skip=[], started="вчера")
        self.failing = ("playbooks/site.yml",)
        self.move()
        self.assertEqual((self.record()["slot"], self.record()["host"]), ("standby", "exit-standby"))
        self.assertEqual(self.record()["moved"]["new"], MOVED)

    def test_a_write_cut_off_in_the_middle_is_repeated(self) -> None:
        def cut(_writes, before_replace=None) -> None:
            before_replace()
            raise KeyboardInterrupt

        with mock.patch.object(deploy.InventoryWrites, "apply", cut):
            self.move()
        self.assertIsInstance(self.stopped, KeyboardInterrupt)
        self.assertIn(ENTRY, self.inventory_text())
        self.move()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertNotIn(ENTRY, self.inventory_text())
        self.assertIsNone(self.record())

    def test_files_that_were_not_written_are_finished_by_any_resume(self) -> None:
        # Процесс погиб между переименованиями: адрес в части файлов уже новый.
        for written in (1, 2):
            for command in (lambda: self.run_deploy(), lambda: self.move(answers=())):
                with self.subTest(written=written):
                    def cut(writes, before_replace=None, count=written) -> None:
                        before_replace()
                        for path, content in list(writes.contents.items())[:count]:
                            path.write_bytes(content)
                        raise KeyboardInterrupt

                    self.observed = MOVED
                    with mock.patch.object(deploy.InventoryWrites, "apply", cut):
                        self.move()
                    self.assertIsInstance(self.stopped, KeyboardInterrupt)
                    self.assertTrue(ENTRY in self.inventory_text() and MOVED in self.inventory_text())
                    text = command()
                    self.assertIsNone(self.stopped, self.stopped)
                    self.assertIn("в inventory была прервана: закончена", text)
                    self.assertEqual(self.playbooks()[0], "playbooks/entry-move.yml")
                    self.assertNotIn(ENTRY, self.inventory_text())
                    self.assertIn(f"Endpoint = {MOVED}:443", self.client.read_text(encoding="utf-8"))
                    self.assertIsNone(self.record())
                    # Вернуть прежний адрес для следующего случая.
                    for path in [*self.production.rglob("*.yml"), self.client]:
                        path.write_text(path.read_text(encoding="utf-8").replace(MOVED, ENTRY), encoding="utf-8")
                    self.mark_applied()


class UnnoticedMoveTests(MoveCase):
    """Обычный запуск с нового адреса: раньше он менял ключи и падал в конце."""

    def refresh(self) -> bool:
        with mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", return_value=MOVED), \
                mock.patch("builtins.print"):
            return deploy.refresh_saved_automation_sources(deploy.load_yaml(self.hosts_path), self.hosts_path)

    def test_a_plain_resume_names_the_command(self) -> None:
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stop:
            self.refresh()
        self.assertIn(f"видит его с {MOVED}, а в inventory {ENTRY}", str(stop.exception))
        self.assertIn("kalimera-deploy --resume --entry-move", str(stop.exception))
        self.assertEqual(self.snapshot(), before)

    def test_a_separate_outgoing_address_is_still_followed(self) -> None:
        # Исходящий адрес отличался от адреса для клиентов и раньше: это не смена.
        hosts = deploy.load_yaml(self.hosts_path)
        for group in ("exit", "front"):
            for variables in hosts["all"]["children"][group]["hosts"].values():
                variables["security_automation_source_ipv4"] = THIRD
        deploy.yaml_write(self.hosts_path, hosts)
        self.assertTrue(self.refresh())
        self.assertEqual(self.exit_hosts()["exit-managed"]["security_automation_source_ipv4"], MOVED)


class CheckTests(MoveCase):
    """kalimera-deploy --entry-move-check: готовность и порядок."""

    set_key = NamedCase.set_key

    def setUp(self) -> None:
        super().setUp()
        self.observed = ENTRY
        self.copy(stored="exit-managed,front-managed")
        key = self.root / "ssh_host_ed25519_key.pub"
        key.write_text("ssh-ed25519 AAAA root@entry\n", encoding="utf-8")
        run = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout=f"256 {FINGERPRINT} root (ED25519)\n"))
        for patcher in (mock.patch.object(deploy, "ENTRY_HOST_KEY", key),
                        mock.patch.object(deploy.SESSION, "run", run)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def copy(self, stored: str = "", failed: str = "", hours: float = 1) -> None:
        status = self.root / "backup-status"
        epoch = int(time.time() - hours * 3600)
        status.write_text(f"{epoch}\t2026-12-28 10:00:00 UTC\tdigest\t{stored}\t{failed}\t1\n", encoding="utf-8")
        patcher = mock.patch.object(deploy, "CONTROLLER_BACKUP_STATUS", status)
        patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, *answers: str) -> str:
        text = self.run_deploy("--entry-move-check", answers=answers, resume=False)
        self.assert_nothing_changed()
        return " ".join(text.split())

    def test_a_ready_cascade_gets_the_order_with_its_own_addresses(self) -> None:
        self.add_name()
        self.set_key()
        text = self.check("y", "y", "y", "y")
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIn("адрес ENTRY можно менять", text)
        # FRONT первым: пока он не знает адрес, VLESS не работает ни у кого.
        self.assertLess(text.index(f"kalimera@{FRONT}"), text.index(f"kalimera@{EXIT}"))
        self.assertIn(FINGERPRINT, text)
        self.assertIn("ssh -p 56777 kalimera@НОВЫЙ", text)
        self.assertIn("kalimera-deploy --resume --entry-move", text)
        self.assertIn("ограничен по IP", text)
        self.assertEqual(self.cloud.writes(), [])

    def test_any_no_means_not_yet(self) -> None:
        for number in range(3):
            with self.subTest(question=number):
                text = self.check(*["y"] * number, "")
                self.assertEqual(self.stopped.code, 1)
                self.assertIn("Адрес ENTRY пока не меняйте", text)
                self.assertNotIn("можно менять", text)

    def test_without_the_named_profile_the_owner_is_warned_but_not_stopped(self) -> None:
        text = self.check("y", "y", "y")
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIn("Запасной профиль с именем выключен", text)
        self.assertIn("--enable-named-profile", text)

    def refused(self, *expected: str) -> None:
        text = self.check()
        self.assertEqual(self.stopped.code, 1)
        for part in expected:
            self.assertIn(part, text)
        # Порядок не показан: менять адрес рано.
        self.assertNotIn("В панели облака смените адрес", text)

    def test_what_is_missing_is_named(self) -> None:
        self.observed = {EXIT: ENTRY}
        self.refused(f"FRONT ({FRONT}): не пускает ENTRY по SSH")
        self.observed = {EXIT: ENTRY, FRONT: MOVED}
        self.refused(f"FRONT ({FRONT}): видит ENTRY с {MOVED}, а в inventory {ENTRY}")
        self.observed = ENTRY
        with mock.patch.object(deploy, "server_answer", return_value=""):
            self.refused("нет команды entry-address")
        self.copy()
        self.refused("Свежей копии состояния ENTRY на других серверах нет")
        self.copy(stored="exit-managed", hours=72)
        self.refused("Свежей копии состояния ENTRY на других серверах нет")
        self.copy(stored="exit-managed,front-managed")
        deploy.yaml_write(self.exit_path, {**deploy.load_yaml(self.exit_path), "changed": True})
        self.refused("Конфигурация применена не целиком")

    def test_quarantine_is_not_taken_for_a_refusal(self) -> None:
        self.observed = {FRONT: ENTRY}
        record = self.root / "quarantine.json"
        record.write_text(json.dumps({"primary": {"address": EXIT}}), encoding="utf-8")
        with mock.patch.object(deploy, "EXIT_PATH_SCRIPT", record), \
                mock.patch.object(deploy, "EXIT_PATH_QUARANTINE", record):
            self.refused(f"({EXIT}): адрес в карантине", "exit-path quarantine off")

    def test_a_record_that_leads_elsewhere_is_a_stop(self) -> None:
        self.add_name()
        self.resolver.v4[NAME] = [THIRD]
        self.refused(NAME, f"имя указывает на {THIRD}")

    def test_command_goes_alone(self) -> None:
        for flags in (("--entry-move-check", "--resume"), ("--entry-move-check", "--dns-api"),
                      ("--resume", "--entry-move", "--enable-exit-warp"), ("--entry-move",),
                      ("--resume", "--entry-move", "--restore-front"), ("--resume", "--entry-move", "--via-tunnel")):
            with self.subTest(flags=flags):
                self.run_deploy(*flags, resume=False)
                self.assertNotIn(self.stopped.code if self.stopped else 0, (0, None))
                self.assert_nothing_changed()


class AddressTests(unittest.TestCase):
    def test_only_the_whole_address_is_replaced(self) -> None:
        document = {"a": ENTRY, "b": [f"{ENTRY}:443", f"1{ENTRY}", f"{ENTRY}8", f"{ENTRY}.8", f"3.{ENTRY}"],
                    "c": {"d": f"из {ENTRY}.", "e": 8, "f": None, ENTRY: "ключ"}}
        self.assertEqual(deploy.with_new_address(document, [ENTRY], MOVED), {
            "a": MOVED, "b": [f"{MOVED}:443", f"1{ENTRY}", f"{ENTRY}8", f"{ENTRY}.8", f"3.{ENTRY}"],
            "c": {"d": f"из {MOVED}.", "e": 8, "f": None, ENTRY: "ключ"}})

    def test_client_files_change_only_in_the_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "phone.conf"
            path.write_text(f"[Interface]\nDNS = {ENTRY}\n[Peer]\nEndpoint = {ENTRY}:443\n", encoding="utf-8")
            other = Path(directory) / "other.conf"
            other.write_text(f"[Peer]\nEndpoint = {NAME}:443\n", encoding="utf-8")
            deploy.move_client_endpoints(Path(directory), [ENTRY], MOVED)
            self.assertEqual(path.read_text(encoding="utf-8"),
                             f"[Interface]\nDNS = {ENTRY}\n[Peer]\nEndpoint = {MOVED}:443\n")
            self.assertEqual(other.read_text(encoding="utf-8"), f"[Peer]\nEndpoint = {NAME}:443\n")
            self.assertEqual(len(list(Path(directory).iterdir())), 2)


def play(group: str) -> dict:
    plays = yaml.safe_load((ROOT / "playbooks/entry-move.yml").read_text(encoding="utf-8"))
    return next(item for item in plays if item["hosts"] == group)


class PlaybookTests(unittest.TestCase):
    """playbooks/entry-move.yml: настоящий Ansible, подставные программы серверов."""

    def test_the_tunnel_rule_is_the_one_the_full_run_makes(self) -> None:
        # Иначе после полного применения остались бы два правила.
        rule = next(task["community.general.ufw"] for task in play("exit")["tasks"] if "community.general.ufw" in task)
        security = yaml.safe_load((ROOT / "roles/security/tasks/main.yml").read_text(encoding="utf-8"))
        managed = next(task["community.general.ufw"] for task in security
                       if task["name"] == "Разрешение межсерверного AWG только от второго сервера")
        self.assertEqual({key: value for key, value in rule.items() if key != "interface"},
                         {key: value for key, value in managed.items() if key != "interface"})

    def test_both_plays_check_the_fact_boundary_first(self) -> None:
        for group in ("exit", "front"):
            self.assertEqual(play(group)["pre_tasks"][0]["ansible.builtin.include_tasks"], "tasks/fact-boundary.yml")
            self.assertIs(play(group)["gather_facts"], False)
        # Сбой одного EXIT не должен лишать нового адреса остальные серверы.
        self.assertNotIn("any_errors_fatal", play("exit"))

    def stand(self, group: str, **variables: object) -> tuple[Path, dict]:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        work = Path(directory.name)
        (work / "bin").mkdir()
        for name in ("systemctl", "xray", "kalimera-secretctl", "guard"):
            tool = work / "bin" / name
            tool.write_text(f"#!/bin/sh\necho \"{name} $*\" >>{work}/calls\n", encoding="utf-8")
            tool.chmod(0o755)
        # Правило UFW проверяется отдельно, контрольные суммы - путь на сервере.
        tasks = [task for task in play(group)["tasks"] if "community.general.ufw" not in task
                 and "awg-managed-integrity" not in str(task)]
        values = {"front_xray_base_config_path": f"{work}/config.base.json", "front_xray_config_path": f"{work}/config.json",
                  "front_bucket_config_path": f"{work}/bucket.json", "front_xray_binary_path": f"{work}/bin/xray",
                  "runtime_secrets_ctl_path": f"{work}/bin/kalimera-secretctl", "runtime_secrets_enabled": True,
                  "transport_guard_config_dir": str(work), "transport_guard_script_path": f"{work}/bin/guard",
                  "exit_wan_interface": "ens3", "transit_tls_enabled": True, "security_interserver_peer_ipv4": MOVED,
                  "entry_move_previous": f"{THIRD},{ENTRY}", **variables}
        local = {"ansible_connection": "local", "ansible_python_interpreter": shutil.which("python3")}
        (work / "inventory.yml").write_text(yaml.safe_dump({"all": {"children": {
            "entry": {"hosts": {"entry-managed": {**local, "entry_public_endpoint": values.pop("endpoint", MOVED)}}},
            group: {"hosts": {f"{group}-managed": local}}}}}), encoding="utf-8")
        (work / "play.yml").write_text(yaml.safe_dump([{
            "name": "Стенд", "hosts": group, "gather_facts": False, "become": False, "vars": values,
            "tasks": tasks}], allow_unicode=True, width=10000), encoding="utf-8")
        return work, values

    def run_play(self, work: Path) -> list[str]:
        (work / "calls").write_text("", encoding="utf-8")
        environment = {**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_BECOME": "False",
                       "ANSIBLE_CACHE_PLUGIN": "memory", "ANSIBLE_LOCAL_TEMP": str(work / "tmp"), "ANSIBLE_NOCOLOR": "1",
                       "PATH": f"{work}/bin:{os.environ['PATH']}"}
        result = subprocess.run([PLAYBOOK, "-i", str(work / "inventory.yml"), str(work / "play.yml")], cwd=work,
                                env=environment, capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return (work / "calls").read_text(encoding="utf-8").splitlines()

    @staticmethod
    def xray(address: str) -> dict:
        return {"outbounds": [{"tag": "to-entry", "protocol": "vless", "settings": {"address": address, "port": 8444}},
                              {"tag": "other", "settings": {"address": f"1{ENTRY}"}}]}

    @unittest.skipIf(PLAYBOOK is None or os.name == "nt", "нужен ansible-playbook на Linux")
    def test_front_leads_to_the_new_address(self) -> None:
        work, _values = self.stand("front")
        # Базовый файл пишет шаблон, рабочий - vless-user: отступы у них разные.
        (work / "config.base.json").write_text(json.dumps(self.xray(ENTRY), indent=2), encoding="utf-8")
        (work / "config.json").write_text(json.dumps(self.xray(ENTRY), separators=(",", ":")), encoding="utf-8")
        calls = self.run_play(work)
        for name in ("config.base.json", "config.json"):
            self.assertEqual(json.loads((work / name).read_text(encoding="utf-8")), self.xray(MOVED), name)
        # Канала через бакет нет, и файл его службы не появился.
        self.assertFalse((work / "bucket.json").exists())
        self.assertEqual(calls, [f"xray run -test -c {work}/config.json", "systemctl try-restart xray.service",
                                 "systemctl try-restart kalimera-bucket.service", "kalimera-secretctl seal"])
        self.assertEqual(self.run_play(work), [])

    @unittest.skipIf(PLAYBOOK is None or os.name == "nt", "нужен ansible-playbook на Linux")
    def test_front_that_uses_a_name_is_left_alone(self) -> None:
        work, _values = self.stand("front", endpoint="vpn.example.com")
        text = json.dumps(self.xray("vpn.example.com"), indent=2)
        (work / "config.json").write_text(text, encoding="utf-8")
        self.assertEqual(self.run_play(work), [])
        self.assertEqual((work / "config.json").read_text(encoding="utf-8"), text)

    @unittest.skipIf(PLAYBOOK is None or os.name == "nt", "нужен ansible-playbook на Linux")
    def test_the_transport_guard_learns_the_address(self) -> None:
        # Порт запасного транспорта открывает сторож и только адресу из своих
        # настроек: без этого туннель внутри TLS не поднялся бы.
        work, _values = self.stand("exit")
        settings = {"peer_ipv4": ENTRY, "wan_interface": "ens3", "transports": []}
        (work / "config.json").write_text(json.dumps(settings, indent=4), encoding="utf-8")
        self.assertEqual(self.run_play(work), ["guard tick"])
        self.assertEqual(json.loads((work / "config.json").read_text(encoding="utf-8")), {**settings, "peer_ipv4": MOVED})
        self.assertEqual(self.run_play(work), [])
        work, _values = self.stand("exit", transit_tls_enabled=False)
        self.assertEqual(self.run_play(work), [])


class WiringTests(unittest.TestCase):
    def test_menu_and_help_offer_the_commands_on_entry_only(self) -> None:
        menu = test_kalimera_menu.menu_module
        for role in ("entry", "exit"):
            catalogue = str(test_status_screen.Server(role).namespace["menu_data"]())
            for command in ("kalimera-deploy --entry-move-check", "kalimera-deploy --resume --entry-move"):
                with self.subTest(role=role, command=command):
                    self.assertEqual(command in catalogue, role == "entry")
        session = menu.Session(test_kalimera_menu.data("entry"), test_kalimera_menu.FakeRunner())
        commands = [node.shown_command() for _path, node in menu.walk(menu.build_tree(session))]
        self.assertIn("kalimera-deploy --entry-move-check", commands)
        self.assertIn("kalimera-deploy --resume --entry-move", commands)

    def test_the_stage_has_a_name(self) -> None:
        self.assertEqual(deploy.deploy_progress.stage_title("entry-move.yml"), "связь с новым адресом ENTRY")


if __name__ == "__main__":
    unittest.main()
