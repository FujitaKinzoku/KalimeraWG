"""Применение конфигурации без сервера, который не отвечает по SSH.

Раньше один не ответивший сервер останавливал любой запуск: упавший резервный
EXIT или FRONT не давал изменить остальные серверы. С ключом --skip-unreachable
запуск идёт без такого сервера. Пропустить можно только резервный EXIT и FRONT:
основной путь трафика (ENTRY и основной EXIT) обязан участвовать. Пропущенный
сервер остаётся на прежней ревизии, cascade-check называет его отставшим, а
следующий обычный запуск приводит его к нынешней.

Здесь проверяются решение установщика, аргументы Ansible, операции, которые без
сервера не выполняются, и задачи site.yml и роли runtime_secrets. Сами задачи
проверяет настоящий Ansible (стенд в описании PR): чистый Jinja2 их выражений
не вычисляет.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(Path(__file__).parent))
import test_interactive_deploy as installer  # noqa: E402
import test_status_screen as screen  # noqa: E402

MODULE = installer.MODULE
SOURCE = installer.MODULE_PATH.read_text(encoding="utf-8")
SITE = yaml.safe_load((ROOT / "playbooks/site.yml").read_text(encoding="utf-8"))


def host(address: str, **extra: object) -> dict:
    return {"ansible_host": address, "ansible_user": "kalimera", "ansible_port": 56777,
            "ansible_ssh_private_key_file": "/root/.ssh/awg-iac-production", **extra}


HOSTS = {"all": {"children": {
    "entry": {"hosts": {"entry-managed": {"ansible_connection": "local"}}},
    "exit": {"hosts": {"exit-managed": host("198.51.100.20"),
                       "exit-standby-managed": host("198.51.100.40", exit_standby=True)}},
    "front": {"hosts": {"front-managed": host("203.0.113.30")}},
}}}


class DecisionTests(unittest.TestCase):
    def verify(self, down: set[str], allow: bool) -> list[str]:
        def works(address: str, _user: str, _port: int, _key: Path) -> bool:
            return address not in down

        with mock.patch.object(MODULE, "ssh_connection_works", side_effect=works):
            return MODULE.verify_saved_inventory_access(copy.deepcopy(HOSTS), allow)

    def test_everything_reachable_defers_nothing(self) -> None:
        self.assertEqual(self.verify(set(), True), [])
        self.assertEqual(self.verify(set(), False), [])

    def test_only_the_standby_exit_and_front_can_be_skipped(self) -> None:
        self.assertEqual(self.verify({"198.51.100.40"}, True), ["exit-standby-managed"])
        self.assertEqual(self.verify({"203.0.113.30"}, True), ["front-managed"])
        self.assertEqual(self.verify({"198.51.100.40", "203.0.113.30"}, True),
                         ["exit-standby-managed", "front-managed"])

    def test_without_the_key_the_run_stops_and_names_the_key(self) -> None:
        with self.assertRaises(SystemExit) as stop:
            self.verify({"198.51.100.40"}, False)
        text = str(stop.exception)
        self.assertIn("exit-standby-managed: kalimera@198.51.100.40:56777", text)
        self.assertIn("Ansible и аварийная очистка не запускались", text)
        self.assertIn("kalimera-deploy --resume --skip-unreachable", text)

    def test_primary_exit_is_never_skipped(self) -> None:
        # Основной EXIT - конец основного пути трафика: без него применять нечего.
        for down in ({"198.51.100.20"}, {"198.51.100.20", "198.51.100.40"}):
            for allow in (True, False):
                with self.subTest(down=sorted(down), allow=allow), self.assertRaises(SystemExit) as stop:
                    self.verify(down, allow)
                text = str(stop.exception)
                self.assertIn("exit-managed: kalimera@198.51.100.20:56777", text)
                self.assertNotIn("kalimera-deploy --resume --skip-unreachable", text)
                self.assertEqual("пропускает только резервный EXIT и FRONT" in text, allow)

    def stopped(self, down: set[str]) -> str:
        with self.assertRaises(SystemExit) as stop:
            self.verify(down, False)
        return str(stop.exception)

    def test_silence_of_every_server_points_to_the_address_of_entry(self) -> None:
        everyone = {"198.51.100.20", "198.51.100.40", "203.0.113.30"}
        text = self.stopped(everyone)
        self.assertIn("Не ответил ни один сервер каскада", text)
        self.assertIn("entry-address allow НОВЫЙ_АДРЕС", text)
        self.assertIn("kalimera-deploy --resume --entry-move", text)
        for address in everyone:
            self.assertNotIn("entry-address", self.stopped(everyone - {address}))

    def test_quarantine_is_named_as_the_reason(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "quarantine.json"
            path.write_text('{"primary": {"address": "198.51.100.20"}}', encoding="utf-8")
            with mock.patch.object(MODULE, "EXIT_PATH_SCRIPT", path), \
                    mock.patch.object(MODULE, "EXIT_PATH_QUARANTINE", path):
                self.assertIn("Адрес 198.51.100.20 в карантине: ENTRY к нему не обращается. Вернуть: exit-path "
                              "quarantine off", self.stopped({"198.51.100.20"}))
                self.assertNotIn("карантин", self.stopped({"198.51.100.40"}))

    def test_a_single_exit_is_the_primary_even_if_it_is_the_only_one(self) -> None:
        hosts = copy.deepcopy(HOSTS)
        del hosts["all"]["children"]["exit"]["hosts"]["exit-standby-managed"]
        with mock.patch.object(MODULE, "ssh_connection_works", return_value=False), \
                self.assertRaises(SystemExit):
            MODULE.verify_saved_inventory_access(hosts, True)
        self.assertFalse(MODULE.deferrable_host("exit", {"exit_standby": False}))
        self.assertFalse(MODULE.deferrable_host("exit", {}))
        self.assertFalse(MODULE.deferrable_host("entry", {"exit_standby": True}))
        self.assertTrue(MODULE.deferrable_host("exit", {"exit_standby": True}))
        self.assertTrue(MODULE.deferrable_host("front", {}))


class ArgumentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.addCleanup(MODULE.DEFERRED_HOSTS.clear)
        MODULE.DEFERRED_HOSTS.clear()

    def test_ansible_gets_the_limit_and_the_list_of_skipped_servers(self) -> None:
        self.assertEqual(MODULE.deferred_arguments(), [])
        MODULE.DEFERRED_HOSTS[:] = ["exit-standby-managed", "front-managed"]
        arguments = MODULE.deferred_arguments()
        self.assertEqual(arguments[:2], ["--limit", "all:!exit-standby-managed:!front-managed"])
        self.assertEqual(arguments[2], "-e")
        self.assertEqual(json.loads(arguments[3]),
                         {"kalimera_deferred_hosts": ["exit-standby-managed", "front-managed"]})

    def test_every_playbook_of_the_run_and_the_cleanup_are_limited(self) -> None:
        runner = SOURCE[SOURCE.index("def ansible(\n"):SOURCE.index("# Операции, которые меняют сам отложенный сервер")]
        self.assertIn("    argv.extend(deferred_arguments())\n", runner)
        self.assertLess(runner.index("argv.extend(deferred_arguments())"), runner.index("run_playbook(argv"))
        cleanup = SOURCE[SOURCE.index("def cleanup_deployment("):SOURCE.index("def awg_private_key()")]
        self.assertIn("        *deferred_arguments(),\n", cleanup)

    def test_source_refresh_does_not_wait_for_a_skipped_server(self) -> None:
        MODULE.DEFERRED_HOSTS[:] = ["exit-standby-managed"]
        asked = []

        def observed(address: str, *_rest: object) -> str:
            asked.append(address)
            return "192.0.2.10"

        hosts = copy.deepcopy(HOSTS)
        with mock.patch.object(MODULE, "remote_observed_ssh_source_ipv4", side_effect=observed), \
                mock.patch.object(MODULE, "yaml_write"), mock.patch("builtins.print"):
            MODULE.refresh_saved_automation_sources(hosts, Path("/nonexistent/hosts.yml"))
        self.assertEqual(asked, ["198.51.100.20", "203.0.113.30"])

    def flags(self, **enabled: bool) -> mock.Mock:
        names = [attribute for _flag, attribute in MODULE.DEFERRAL_BLOCKING_FLAGS]
        values = dict.fromkeys(names, False)
        values.update(enabled)
        return mock.Mock(**values)

    def test_operations_about_the_skipped_server_or_shared_keys_are_refused(self) -> None:
        MODULE.refuse_blocking_flags(self.flags(), False, "Операция")
        # Замена EXIT - единственная операция, которая идёт и без пропущенного
        # сервера: она меняет ключи только туннеля до нового сервера. Иначе два
        # погибших сервера не давали бы заменить ни один из них.
        self.assertEqual(MODULE.DEFERRAL_ALLOWED_FLAGS, {"--replace-exit"})
        MODULE.refuse_blocking_flags(self.flags(replace_exit="standby"), False, "Операция")
        for flag, attribute in MODULE.DEFERRAL_BLOCKING_FLAGS:
            if flag in MODULE.DEFERRAL_ALLOWED_FLAGS:
                continue
            with self.subTest(flag=flag), self.assertRaises(SystemExit) as stop:
                MODULE.refuse_blocking_flags(self.flags(**{attribute: True}), False, "С ключом операция")
            self.assertIn(f"С ключом операция {flag} не выполняется", str(stop.exception))
            self.assertIn("Ничего не изменено.", str(stop.exception))
            # Имя признака и ключ существуют в установщике: опечатка сняла бы запрет молча.
            self.assertIn(f'"{flag}"', SOURCE)
            self.assertRegex(SOURCE, rf"\bargs\.{attribute}\b")
        with self.assertRaisesRegex(SystemExit, "--restore-entry"):
            MODULE.refuse_blocking_flags(self.flags(), True, "Операция")

    def allowed(self, applied: dict | None, start: str = "aaa", pending: bool = False,
                replacement: dict | None = None, hosts: dict | None = None, **enabled: object) -> None:
        MODULE.DEFERRED_HOSTS[:] = ["exit-standby-managed"]
        with mock.patch.object(MODULE, "ssh_transition_pending", return_value=pending), \
                mock.patch.object(MODULE, "pending_replacement", return_value=replacement), \
                mock.patch.object(MODULE.cascade_state, "applied_revision", return_value=applied):
            MODULE.require_deferral_allowed(
                self.flags(**enabled), False, hosts or {}, {}, Path("/nonexistent"), start)

    def test_skipping_is_allowed_only_on_top_of_a_fully_applied_inventory(self) -> None:
        # Обычный случай: inventory до запуска - тот, что применён целиком.
        self.allowed({"id": "0123456789ab", "inventory": "aaa"})
        # В inventory остались изменения прежней операции (замена EXIT уже
        # записала новые ключи и остановилась): без сервера они не применяются.
        with self.assertRaises(SystemExit) as stop:
            self.allowed({"id": "0123456789ab", "inventory": "bbb"})
        self.assertIn("В inventory есть изменения, которые ещё не применены целиком", str(stop.exception))
        self.assertIn("exit-standby-managed", str(stop.exception))
        # Контроллер ещё не знает, что применено: первый запуск с этим выпуском - полный.
        for unknown in (None, {}, {"id": "0123456789ab"}, {"inventory": ""}):
            with self.subTest(applied=unknown), self.assertRaises(SystemExit) as stop:
                self.allowed(unknown)
            self.assertIn("ещё не записал, какая конфигурация применена", str(stop.exception))

    def test_skipping_is_refused_while_the_ssh_transition_is_pending(self) -> None:
        # Первый этап перехода выключает Fail2Ban и ждёт входа на каждый сервер:
        # без сервера он не кончился бы, а Fail2Ban остался бы выключенным.
        with self.assertRaises(SystemExit) as stop:
            self.allowed({"id": "0123456789ab", "inventory": "aaa"}, pending=True)
        self.assertIn("не завершён переход SSH", str(stop.exception))

    REPLACEMENT = {"schema": 1, "slot": "primary", "host": "exit-managed", "skip": ["exit-standby-managed"],
                   "inventory": "bbb"}

    def test_replacement_of_an_exit_goes_on_without_the_skipped_server(self) -> None:
        # Замена основного EXIT при погибшем резервном. Новый сервер проходит
        # переход SSH, а inventory уже отличается от применённого: и то и другое -
        # сама замена. Раньше каждое из этих условий останавливало запуск, и два
        # погибших сервера нельзя было заменить ни в каком порядке.
        applied = {"id": "0123456789ab", "inventory": "aaa"}
        new_server = {"all": {"children": {"exit": {"hosts": {
            "exit-managed": {"security_allow_ssh_port_change": True},
            "exit-standby-managed": {"exit_standby": True},
        }}}}}
        # Тот же запуск, что записал замену: inventory до него был применён целиком.
        self.allowed(applied, pending=True, replacement=self.REPLACEMENT, hosts=new_server, replace_exit="primary")
        # Запуск после прерванной замены: inventory таков, каким она его оставила.
        self.allowed(applied, start="bbb", pending=True, replacement=self.REPLACEMENT, hosts=new_server)
        # В inventory появилось что-то ещё: это уже не только замена.
        with self.assertRaises(SystemExit) as stop:
            self.allowed(applied, start="ccc", pending=True, replacement=self.REPLACEMENT, hosts=new_server)
        self.assertIn("В inventory есть изменения, которые ещё не применены целиком", str(stop.exception))
        # Без отметки о замене те же изменения по-прежнему останавливают запуск.
        with self.assertRaises(SystemExit):
            self.allowed(applied, start="bbb")

    def test_replacement_does_not_cover_a_transition_of_another_server(self) -> None:
        applied = {"id": "0123456789ab", "inventory": "aaa"}
        foreign = {"all": {"children": {
            "exit": {"hosts": {"exit-managed": {"security_allow_ssh_port_change": True}}},
            "front": {"hosts": {"front-managed": {"security_allow_ssh_port_change": True}}},
        }}}
        with self.assertRaises(SystemExit) as stop:
            self.allowed(applied, pending=True, replacement=self.REPLACEMENT, hosts=foreign)
        self.assertIn("не завершён переход SSH", str(stop.exception))

    def test_the_new_server_itself_cannot_be_skipped(self) -> None:
        applied = {"id": "0123456789ab", "inventory": "aaa"}
        replaced = dict(self.REPLACEMENT, slot="standby", host="exit-standby-managed", skip=[])
        with self.assertRaises(SystemExit) as stop:
            self.allowed(applied, replacement=replaced)
        self.assertIn("Это новый сервер, который ставится этой заменой", str(stop.exception))
        self.assertIn("kalimera-deploy --resume --replace-exit.", str(stop.exception))
        # Новый FRONT, восстановленный из копии, пропустить так же нельзя.
        MODULE.DEFERRED_HOSTS[:] = ["front-managed"]
        restored = dict(self.REPLACEMENT, slot="front", host="front-managed", skip=[])
        with mock.patch.object(MODULE, "ssh_transition_pending", return_value=False), \
                mock.patch.object(MODULE, "pending_replacement", return_value=restored), \
                mock.patch.object(MODULE.cascade_state, "applied_revision", return_value=applied), \
                self.assertRaises(SystemExit) as stop:
            MODULE.require_deferral_allowed(self.flags(), False, {}, {}, Path("/nonexistent"), "aaa")
        self.assertIn("kalimera-deploy --resume --restore-front.", str(stop.exception))

    def test_ssh_transition_of_the_new_server_does_not_wait_for_a_skipped_one(self) -> None:
        # Первый этап перехода проверяет вход kalimera на каждом сервере и
        # переписывает запись о нём. Пропущенный сервер в переходе не участвовал.
        hosts = {"all": {"children": {
            "entry": {"hosts": {"entry-managed": {"ansible_connection": "local"}}},
            "exit": {"hosts": {
                "exit-managed": host("203.0.113.50", ansible_user="root", ansible_port=22, ssh_listen_port=56777,
                                     security_allow_ssh_port_change=True),
                "exit-standby-managed": host("198.51.100.40", exit_standby=True, ssh_listen_port=56777,
                                             ansible_become_password="{{ vault_exit_kalimera_password }}"),
            }},
        }}}
        untouched = copy.deepcopy(hosts["all"]["children"]["exit"]["hosts"]["exit-standby-managed"])
        MODULE.DEFERRED_HOSTS[:] = ["exit-standby-managed"]
        checked = []
        with tempfile.TemporaryDirectory() as directory:
            hosts_path = Path(directory) / "hosts.yml"
            all_path = Path(directory) / "group_vars" / "all" / "main.yml"
            all_path.parent.mkdir(parents=True)
            MODULE.yaml_write(all_path, {"security_manage_admin_account": True,
                                         "security_finalize_admin_access": False})
            with mock.patch.object(MODULE, "ansible"), \
                    mock.patch.object(MODULE, "check_ssh", side_effect=lambda address, *_rest: checked.append(address)), \
                    mock.patch.object(MODULE, "require_operator_ssh_confirmation"), \
                    mock.patch.object(MODULE, "remove_bootstrap_become_passwords"), \
                    mock.patch("builtins.print"):
                self.assertTrue(MODULE.complete_ssh_transition(
                    ROOT, hosts_path, Path(directory) / "vault.pass", hosts, Path(directory) / "mtu.yml",
                    Path(directory) / "lock.txt"))
            saved = MODULE.load_yaml(hosts_path)["all"]["children"]["exit"]["hosts"]
        self.assertEqual(checked, ["203.0.113.50"])
        self.assertEqual(saved["exit-standby-managed"], untouched)
        self.assertEqual((saved["exit-managed"]["ansible_user"], saved["exit-managed"]["ansible_port"]),
                         ("kalimera", 56777))

    def test_the_run_announces_the_skipped_server_and_notes_it_in_the_journal(self) -> None:
        MODULE.DEFERRED_HOSTS[:] = ["exit-standby-managed"]
        operation = MODULE.cascade_state.Operation()
        with mock.patch.object(MODULE.cascade_state, "OPERATION", operation), mock.patch("builtins.print") as shown:
            MODULE.announce_deferred_hosts()
        text = shown.call_args.args[0]
        self.assertIn("Сервер не отвечает по SSH и пропущен: exit-standby-managed.", text)
        self.assertIn("kalimera-deploy --resume", text)
        self.assertEqual(operation.notes, ["отложен: exit-standby-managed"])

    def test_refusal_comes_before_the_first_write_to_the_inventory(self) -> None:
        # Запрет по ключам команды проверяется сразу после разбора аргументов:
        # операция, которая без сервера не выполняется, не успевает записать в
        # inventory и Vault ни строки. Отпечаток inventory снимается там же.
        body = SOURCE[SOURCE.index("def main() -> None:"):]
        early = body.index("    inventory_at_start = cascade_state.inventory_digest(production)")
        guard = body.index('        refuse_blocking_flags(args, bool(args.restore_entry), "С ключом --skip-unreachable операция")')
        lock = body.index("        busy = SESSION.acquire(sys.argv[1:])")
        self.assertLess(early, guard)
        self.assertLess(guard, lock)
        # Всё, что пишет в inventory и Vault, вызывается в main позже.
        for writer in ("enable_standby_exit(", "prepare_front_replacement(", "enable_front_profile(",
                       "enable_mobile_profile(", "rollback_front_replacement(", "replace_exit(", "yaml_write("):
            calls = [match.start() for match in re.finditer(r"(?<![A-Za-z_.])" + re.escape(writer), body)]
            self.assertTrue(calls, writer)
            self.assertGreater(min(calls), guard, writer)
        self.assertIn('parser.error("--skip-unreachable работает только вместе с --resume")', SOURCE)
        flow = SOURCE[SOURCE.index("        DEFERRED_HOSTS[:] = verify_saved_inventory_access("):]
        flow = flow[:flow.index("        if transactional:")]
        self.assertIn("args, restoring, hosts_document, all_vars, state_root, inventory_at_start", flow)
        self.assertLess(flow.index("require_deferral_allowed("),
                        flow.index("refresh_saved_automation_sources(hosts_document, hosts_path)"))


class GatewayTests(unittest.TestCase):
    def test_gateway_allows_only_the_plain_resume_with_the_key(self) -> None:
        gateway = screen.GATEWAY.read_text(encoding="utf-8")
        self.assertIn("            '--resume --skip-unreachable') ;;", gateway)
        # Кроме обычного применения ключ сочетается только с запуском через туннель и с
        # переездом на новый адрес ENTRY: не ответивший FRONT или запасной EXIT переезд не держит.
        self.assertIn("            '--resume --via-tunnel --skip-unreachable'|'--resume --skip-unreachable --via-tunnel') ;;",
                      gateway)
        self.assertEqual([line.strip() for line in gateway.splitlines()
                          if "--skip-unreachable" in line and not line.lstrip().startswith("#")],
                         ["'--resume --entry-move'|'--resume --entry-move --skip-unreachable'|"
                          "'--resume --skip-unreachable --entry-move') ;;",
                          "'--resume --skip-unreachable') ;;",
                          "'--resume --via-tunnel --skip-unreachable'|'--resume --skip-unreachable --via-tunnel') ;;"])
        self.assertIn("--skip-unreachable", screen.gateway_deploy_flags())
        names = screen.Server("entry").names()
        self.assertIn("kalimera-deploy --resume --skip-unreachable", names)
        menu = (ROOT / "roles/terminal/files/kalimera-menu.py").read_text(encoding="utf-8")
        self.assertIn('"kalimera-deploy --resume --skip-unreachable"', menu)


class PlaybookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.play = next(play for play in SITE if play.get("name") == "Двустороннее согласование MTU между ENTRY и EXIT")

    def test_skipped_standby_takes_no_part_in_the_mtu_agreement(self) -> None:
        variables = self.play["vars"]
        # Фильтр difference порядок серверов не сохраняет (проверено настоящим
        # Ansible): обычный запуск получил бы участников в другом порядке.
        self.assertIn("reject('in', kalimera_deferred_hosts | default([])) | list", variables["awg_mtu_participants"])
        self.assertNotIn("difference(", variables["awg_mtu_participants"])
        self.assertIn("not (awg_mtu_standby_deferred | bool)", variables["awg_mtu_peer_ipv4s"])
        self.assertIn("(groups['exit'] | default([]))[1:] | intersect(kalimera_deferred_hosts | default([]))",
                      variables["awg_mtu_standby_deferred"])

    def test_agreed_mtu_never_rises_while_the_standby_path_is_not_measured(self) -> None:
        names = [task.get("name") for task in self.play["tasks"]]
        order = ["Выбор минимального результата обоих направлений",
                 "Измеренный общий MTU до ограничения прежним значением",
                 "Чтение действующего согласованного MTU",
                 "Действующий согласованный MTU этого сервера",
                 "Общий MTU не выше действующего",
                 "Согласование MTU клиентского интерфейса с каскадом",
                 "Сохранение результата MTU на серверах"]
        positions = [names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))
        for name in order[2:5]:
            task = self.play["tasks"][names.index(name)]
            # Действующее значение читается и для потолка, и в запуске через туннель, где MTU не меняется.
            self.assertIn("(awg_mtu_hold_ceiling | bool) or (awg_mtu_frozen | bool)", task["when"])
        self.assertEqual(self.play["vars"]["awg_mtu_frozen"],
                         "{{ (kalimera_tunnel_managed_hosts | default([])) | length > 0 }}")
        limit = self.play["tasks"][names.index(order[4])]["ansible.builtin.set_fact"]
        for value in limit.values():
            self.assertIn("| min", value)
            self.assertIn("select('gt', 0)", value)
        # Отложенный резервный EXIT держит потолок всегда, и ключ --raise-mtu его не снимает.
        ceiling = " ".join(self.play["vars"]["awg_mtu_hold_ceiling"].split())
        self.assertTrue(ceiling.startswith("{{ (awg_mtu_standby_deferred | bool) or"), ceiling)
        self.assertIn("(awg_mtu_keep_stable | default(true) | bool) and not (awg_mtu_raise | default(false) | bool)",
                      ceiling)
        # Чьё действующее значение служит потолком: при пропущенном резервном EXIT -
        # всех участников, для правила «сам только вниз» - одного ENTRY.
        hosts = " ".join(self.play["vars"]["awg_mtu_ceiling_hosts"].split())
        self.assertIn("awg_mtu_participants if (awg_mtu_standby_deferred | bool)", hosts)
        self.assertIn("select('in', groups['entry'] | default([]))", hosts)
        for value in limit.values():
            self.assertIn("awg_mtu_ceiling_hosts | map('extract', hostvars,", value)

    def test_skipped_share_holder_keeps_its_pinned_host_key(self) -> None:
        template = (ROOT / "roles/runtime_secrets/templates/known_hosts.j2").read_text(encoding="utf-8")
        self.assertIn("{% if hostvars[peer].runtime_secrets_ssh_host_public_key is defined %}", template)
        self.assertIn("runtime_secrets_previous_known_hosts", template)
        tasks = yaml.safe_load((ROOT / "roles/runtime_secrets/tasks/main.yml").read_text(encoding="utf-8"))
        names = [task.get("name") for task in tasks]
        order = ["Наличие прежнего файла host keys держателей долей",
                 "Чтение прежних host keys держателей долей", "Прежние строки host keys отложенных держателей",
                 "У каждого отложенного держателя есть прежний закреплённый ключ",
                 "Установка проверенных host keys держателей долей"]
        positions = [names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))
        check = tasks[names.index(order[3])]
        self.assertEqual(check["loop"],
                         "{{ runtime_secrets_peer_inventory_hosts | intersect(kalimera_deferred_hosts | default([])) }}")
        self.assertIn("ssh-ed25519 [A-Za-z0-9+/=]+$", check["ansible.builtin.assert"]["that"][0])
        # Новый сервер (файла ещё нет) закреплённого ключа иметь не может: проверка
        # относится только к серверу, у которого файл уже есть.
        self.assertIn("runtime_secrets_previous_known_hosts_stat.stat.exists | default(true)", check["when"])
        for name in order[:3]:
            condition = " ".join(tasks[names.index(name)]["when"])
            self.assertIn("intersect(kalimera_deferred_hosts | default([]))", condition)

    # Переменные inventory и умолчания ролей: известны Ansible и без самого сервера.
    INVENTORY_VARIABLES = {
        "ansible_host", "ansible_port", "ssh_listen_port", "runtime_secrets_advertise_ipv4", "security_admin_user",
        # local только у ENTRY, когда каскадом управляют с него.
        "ansible_connection",
        "security_interserver_listen_port", "exit_awg_subnet", "exit_awg_interface", "exit_standby",
        # Какой это резерв: standby или third (третий EXIT); пишет установщик.
        "exit_path_name",
        "awg3_transit_enabled", "awg3_transit_listen_port", "awg3_peer_endpoint_port", "front_origin_domain",
        "front_cdn_domain", "front_access_modes", "front_cdn_state", "front_site_enabled",
        # Запасной CDN: домены пишет установщик в group_vars FRONT.
        "front_spare_cdn_domains",
        # Канал через бакет: включён ли он, пишет установщик там же.
        "front_bucket_enabled",
        # Выключатель запасного пути управления EXIT: ENTRY читает его у самого EXIT.
        "security_tunnel_management_enabled",
    }

    def sources(self) -> list[tuple[str, int, str]]:
        lines = []
        for path in [*(ROOT / "roles").rglob("*.yml"), *(ROOT / "roles").rglob("*.j2"),
                     *(ROOT / "playbooks").rglob("*.yml")]:
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                lines.append((path.relative_to(ROOT).as_posix(), number, line))
        return lines

    def test_no_task_reads_a_run_time_fact_of_a_server_that_may_be_skipped(self) -> None:
        # Факты, собранные в запуске, есть только у серверов, которые в нём
        # участвуют; переменные inventory известны и без сервера. Единственный
        # факт резервного EXIT и FRONT, который читают другие серверы, - ключ узла
        # для обмена долями, и он обработан в known_hosts.j2. Новое обращение к
        # факту сломало бы запуск с отложенным сервером: тест заставляет его заметить.
        pattern = re.compile(r"hostvars\[(groups\['(?:exit|front)'\]\[\d\]|peer|item|host)\]\.([A-Za-z_0-9]+)")
        seen, unexpected = set(), []
        for name, number, line in self.sources():
            for match in pattern.finditer(line):
                attribute = match.group(2)
                seen.add(attribute)
                if attribute in self.INVENTORY_VARIABLES:
                    continue
                if attribute == "runtime_secrets_ssh_host_public_key" and name.endswith("known_hosts.j2"):
                    continue
                unexpected.append(f"{name}:{number}: {match.group(0)}")
        self.assertEqual(unexpected, [])
        self.assertIn("runtime_secrets_ssh_host_public_key", seen)
        self.assertGreater(len(seen & self.INVENTORY_VARIABLES), 10)
        # Ни одна из этих переменных не задаётся задачей во время запуска.
        for name, number, line in self.sources():
            if not name.endswith(".yml") or "/defaults/" in name or name.startswith("inventory/"):
                continue
            key = line.strip().split(":", 1)[0]
            if key in self.INVENTORY_VARIABLES - {"ansible_host", "ansible_port"} and "/tasks/" in name:
                self.fail(f"{name}:{number}: переменная {key} задаётся задачей")

    def test_facts_are_gathered_across_servers_only_among_the_participants(self) -> None:
        # Сбор значений со всех серверов (map extract hostvars): факты запуска
        # собираются только по списку участников согласования MTU, в который
        # отложенный сервер не входит; остальное - переменные inventory.
        facts = {"awg3_directional_outer_pmtu", "awg3_directional_effective_mtu", "awg_mtu_previous_transit",
                 "awg_mtu_previous_outer"}
        inventory = self.INVENTORY_VARIABLES | {"runtime_secrets_share_index"}
        extract = re.compile(r"map\('extract', hostvars, '(\w+)'\)")
        # awg_mtu_ceiling_hosts - часть того же списка участников (см. переменные сценария).
        from_participants = re.compile(
            r"awg_mtu_(?:participants|ceiling_hosts)\s*\|\s*map\('extract', hostvars, '(\w+)'\)")
        seen = set()
        for name, number, line in self.sources():
            for match in extract.finditer(line):
                attribute = match.group(1)
                seen.add(attribute)
                if attribute in inventory:
                    continue
                self.assertIn(attribute, facts, f"{name}:{number}")
                self.assertEqual(name, "playbooks/site.yml")
        self.assertLessEqual(facts, seen)
        site = (ROOT / "playbooks/site.yml").read_text(encoding="utf-8")
        collapsed = re.sub(r"\s+", " ", site)
        for attribute in facts:
            total = len(re.findall(rf"map\('extract', hostvars, '{attribute}'\)", collapsed))
            bound = sum(1 for match in from_participants.finditer(collapsed) if match.group(1) == attribute)
            self.assertEqual((attribute, bound), (attribute, total))
        ceiling = " ".join(next(play for play in SITE if play.get("name") ==
                                "Двустороннее согласование MTU между ENTRY и EXIT")["vars"]["awg_mtu_ceiling_hosts"].split())
        self.assertEqual(ceiling, "{{ awg_mtu_participants if (awg_mtu_standby_deferred | bool) else "
                                  "(awg_mtu_participants | select('in', groups['entry'] | default([])) | list) }}")


# ansible-playbook лежит рядом с интерпретатором тестов (то же окружение, что у
# установщика), даже когда его каталога нет в PATH.
ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(candidate) for candidate in [Path(sys.executable).with_name("ansible-playbook")] if candidate.is_file()), "")


@unittest.skipUnless(ANSIBLE_PLAYBOOK and os.name != "nt", "нужен ansible-playbook")
class RealAnsibleTests(unittest.TestCase):
    """Настоящий Ansible на настоящих задачах: согласование MTU и закреплённые ключи.

    Из playbooks/site.yml и роли runtime_secrets берутся сами задачи и переменные;
    серверы - записи inventory с локальным подключением, «измеренные» значения
    заданы переменными. Аргументы запуска строит установщик (deferred_arguments).
    Чистый Jinja2 этих выражений не вычисляет: так была найдена перестановка
    серверов фильтром difference.
    """

    KEYS = {"entry-managed": "ssh-ed25519 AAAAENTRYnew", "exit-managed": "ssh-ed25519 AAAAEXITnew",
            "exit-standby-managed": "ssh-ed25519 AAAASTANDBYnew", "front-managed": "ssh-ed25519 AAAAFRONTnew"}
    OLD_STANDBY = "[198.51.100.40]:56777 ssh-ed25519 AAAASTANDBYold"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(MODULE.DEFERRED_HOSTS.clear)
        self.work = Path(directory.name)
        (self.work / "out").mkdir()
        mtu_play = next(play for play in SITE if play.get("name") == "Двустороннее согласование MTU между ENTRY и EXIT")
        wanted = ("Выбор минимального результата обоих направлений",
                  "Измеренный общий MTU до ограничения прежним значением",
                  "Чтение действующего согласованного MTU",
                  "Действующий согласованный MTU этого сервера",
                  "Общий MTU не выше действующего")
        mtu_tasks = [task for task in mtu_play["tasks"] if task.get("name") in wanted]
        self.assertEqual(len(mtu_tasks), 5)
        role = yaml.safe_load((ROOT / "roles/runtime_secrets/tasks/main.yml").read_text(encoding="utf-8"))
        key_names = ("Наличие прежнего файла host keys держателей долей",
                     "Чтение прежних host keys держателей долей", "Прежние строки host keys отложенных держателей",
                     "У каждого отложенного держателя есть прежний закреплённый ключ",
                     "Установка проверенных host keys держателей долей")
        key_tasks = [task for task in role if task.get("name") in key_names]
        self.assertEqual(len(key_tasks), 5)
        for task in key_tasks:
            for key, value in task.items():
                if key.startswith("ansible.builtin.") and isinstance(value, dict):
                    value.pop("owner", None)
                    value.pop("group", None)
                    if value.get("src") == "known_hosts.j2":
                        value["src"] = str(ROOT / "roles/runtime_secrets/templates/known_hosts.j2")
        tasks = [{"name": "Измерение (подставное)", "ansible.builtin.set_fact": {
            "awg3_directional_outer_pmtu": "{{ fake_outer }}", "awg3_directional_effective_mtu": "{{ fake_effective }}"},
            "when": "awg_node_role in ['entry', 'exit']"}]
        for task in mtu_tasks:
            tasks.append(json.loads(json.dumps(task).replace("/var/lib/awg-iac/mtu.yml",
                                                             "{{ stand }}/state/{{ inventory_hostname }}/mtu.yml")))
        tasks.append({"name": "Итог сервера", "ansible.builtin.copy": {
            "dest": "{{ stand }}/out/{{ inventory_hostname }}.json",
            "content": "{{ {'peers': awg_mtu_peer_ipv4s, 'participants': awg_mtu_participants, "
                       "'transit': awg3_shared_effective_mtu | int, "
                       "'measured': awg_mtu_measured_effective | int} | to_json }}"},
            "when": "awg_node_role in ['entry', 'exit']"})
        plays = [
            {"name": "MTU", "hosts": "all", "gather_facts": False, "vars": mtu_play["vars"], "tasks": tasks},
            {"name": "Ключи узлов", "hosts": "all", "gather_facts": False, "tasks": [
                {"name": "Ключ узла", "ansible.builtin.set_fact": {"runtime_secrets_ssh_host_public_key": "{{ fake_key }}"}}]},
            {"name": "Закреплённые ключи на ENTRY", "hosts": "entry", "gather_facts": False,
             "vars": {"runtime_secrets_enabled": True, "runtime_secrets_known_hosts_path": "{{ stand }}/state/known_hosts",
                      "runtime_secrets_peer_inventory_hosts": ["exit-managed", "exit-standby-managed", "front-managed"]},
             "tasks": key_tasks},
        ]
        (self.work / "play.yml").write_text(yaml.safe_dump(plays, allow_unicode=True, sort_keys=False), encoding="utf-8")

    def run_play(self, standby_effective: int, deferred: list, previous: int | None,
                 known_hosts: str | None, extra: tuple = (),
                 previous_by_host: dict | None = None, previous_text: str | None = None) -> tuple[int, dict, str, str]:
        def server(name: str, address: str, role: str, effective: int = 1420, **extra: object) -> dict:
            return {"ansible_connection": "local", "ansible_host": address, "ssh_listen_port": 56777,
                    "awg_node_role": role, "fake_outer": 1500, "fake_effective": effective,
                    "fake_key": self.KEYS[name], "stand": str(self.work), **extra}

        inventory = {"all": {"children": {
            "entry": {"hosts": {"entry-managed": server(
                "entry-managed", "192.0.2.10", "entry", security_interserver_peer_ipv4="198.51.100.20",
                entry_standby_exit_enabled=True, entry_standby_exit_public_ipv4="198.51.100.40")}},
            "exit": {"hosts": {
                "exit-managed": server("exit-managed", "198.51.100.20", "exit",
                                       security_interserver_peer_ipv4="192.0.2.10"),
                "exit-standby-managed": server("exit-standby-managed", "198.51.100.40", "exit", standby_effective,
                                               exit_standby=True, security_interserver_peer_ipv4="192.0.2.10")}},
            "front": {"hosts": {"front-managed": server("front-managed", "203.0.113.30", "front")}},
        }}}
        (self.work / "hosts.yml").write_text(yaml.safe_dump(inventory, sort_keys=False), encoding="utf-8")
        for name in ("entry-managed", "exit-managed"):
            state = self.work / "state" / name
            state.mkdir(parents=True, exist_ok=True)
            saved = (previous_by_host or {}).get(name, previous)
            if previous_text is not None:
                (state / "mtu.yml").write_text(previous_text, encoding="utf-8")
            elif saved is not None:
                (state / "mtu.yml").write_text(f"shared_outer_pmtu: 1460\ntransit_mtu: {saved}\n", encoding="utf-8")
        pinned = self.work / "state" / "known_hosts"
        if known_hosts is not None:
            pinned.write_text(known_hosts, encoding="utf-8")
        MODULE.DEFERRED_HOSTS[:] = deferred
        arguments = MODULE.deferred_arguments()
        environment = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False",
                           ANSIBLE_INVENTORY_UNPARSED_WARNING="False", ANSIBLE_DISPLAY_SKIPPED_HOSTS="False",
                           ANSIBLE_HOME=str(self.work / "home"),
                           ANSIBLE_LOCAL_TEMP=str(self.work / "tmp"), ANSIBLE_REMOTE_TEMP=str(self.work / "tmp"))
        result = subprocess.run([ANSIBLE_PLAYBOOK, "-i", str(self.work / "hosts.yml"),
                                 str(self.work / "play.yml"), "-e", "awg_adoption_mode=apply", *arguments,
                                 *[part for value in extra for part in ("-e", value)]],
                                capture_output=True, text=True, cwd=self.work, env=environment, timeout=300, check=False)
        outputs = {item.stem: json.loads(item.read_text(encoding="utf-8")) for item in (self.work / "out").glob("*.json")}
        return (result.returncode, outputs, pinned.read_text(encoding="utf-8") if pinned.exists() else "",
                result.stdout + result.stderr)

    def test_ordinary_run_is_unchanged(self) -> None:
        code, out, pinned, log = self.run_play(1380, [], None, None)
        self.assertEqual(code, 0, log[-1500:])
        everyone = ["entry-managed", "exit-managed", "exit-standby-managed"]
        self.assertEqual({name: item["participants"] for name, item in out.items()}, dict.fromkeys(everyone, everyone))
        self.assertEqual(out["entry-managed"]["peers"], ["198.51.100.20", "198.51.100.40"])
        self.assertEqual({item["transit"] for item in out.values()}, {1380})
        self.assertEqual(pinned.splitlines(), [f"[198.51.100.20]:56777 {self.KEYS['exit-managed']}",
                                               f"[198.51.100.40]:56777 {self.KEYS['exit-standby-managed']}",
                                               f"[203.0.113.30]:56777 {self.KEYS['front-managed']}"])
        self.assertNotIn("Чтение прежних host keys", log)
        # Действующего MTU ещё нет (первый запуск): применяется измеренный.
        self.assertEqual({item["measured"] for item in out.values()}, {1380})

    def test_measured_mtu_above_the_current_one_is_not_applied_by_itself(self) -> None:
        # Действует 1380, путь теперь позволяет 1420: обычный запуск ничего не
        # поднимает, интерфейсы AmneziaWG не перезапускаются.
        code, out, _pinned, log = self.run_play(1420, [], 1380, None)
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1380})
        self.assertEqual({item["measured"] for item in out.values()}, {1420}, "измеренное значение не потеряно")

    def test_raise_flag_applies_the_measured_mtu(self) -> None:
        code, out, _pinned, log = self.run_play(1420, [], 1380, None, extra=("awg_mtu_raise=true",))
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1420})

    def test_measured_mtu_below_the_current_one_is_applied_at_once(self) -> None:
        code, out, _pinned, log = self.run_play(1340, [], 1420, None)
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1340})

    def test_stale_value_on_an_exit_does_not_lower_the_cascade(self) -> None:
        # На EXIT, который раньше стоял в другом каскаде, остался файл с меньшим
        # значением. Потолок правила «сам только вниз» - действующее значение ENTRY.
        code, out, _pinned, log = self.run_play(1420, [], 1420, None, previous_by_host={"exit-managed": 1280})
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1420})

    def test_value_of_entry_is_the_ceiling(self) -> None:
        code, out, _pinned, log = self.run_play(1420, [], 1420, None, previous_by_host={"entry-managed": 1380})
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1380})

    def test_ceiling_of_a_skipped_standby_counts_every_participant(self) -> None:
        # Путь до пропущенного резервного EXIT не измерен: потолок, как и раньше, -
        # наименьшее действующее значение среди участников.
        code, out, _pinned, log = self.run_play(
            1420, ["exit-standby-managed"], 1420,
            self.OLD_STANDBY + "\n[198.51.100.20]:56777 ssh-ed25519 OLD\n", previous_by_host={"exit-managed": 1380})
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1380})

    def test_damaged_saved_file_does_not_stop_the_run(self) -> None:
        # Файл теперь читается при каждом обычном запуске: повреждённый не должен
        # останавливать deploy. Действующего значения в нём нет - применяется измеренное.
        for text in ("transit_mtu: [1380\nshared_outer_pmtu: {\n", ": : :\n\ttransit_mtu 1380\n", "",
                     "transit_mtu: много\n", "transit_mtu: 99999999999\n"):
            with self.subTest(text=text):
                code, out, _pinned, log = self.run_play(1420, [], None, None, previous_text=text)
                self.assertEqual(code, 0, log[-1500:])
                self.assertEqual({item["transit"] for item in out.values()}, {1420})

    def test_saved_value_is_read_among_other_lines(self) -> None:
        text = "# состояние MTU\ndirectional_outer_pmtu: 1500\nshared_outer_pmtu: 1460\ntransit_mtu: 1380\nclient_mtu: 1380\n"
        code, out, _pinned, log = self.run_play(1420, [], None, None, previous_text=text)
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1380})

    def test_file_written_by_the_playbook_is_read_back(self) -> None:
        # Строки файла - те, что пишет сама задача «Сохранение результата MTU на серверах».
        play = next(play for play in SITE if play.get("name") == "Двустороннее согласование MTU между ENTRY и EXIT")
        save = next(task for task in play["tasks"] if task.get("name") == "Сохранение результата MTU на серверах")
        content = save["ansible.builtin.copy"]["content"]
        self.assertIn("\ntransit_mtu: {{ awg3_shared_effective_mtu }}\n", "\n" + content)
        self.assertIn("\nshared_outer_pmtu: {{ awg3_shared_outer_pmtu }}\n", "\n" + content)

    TUNNEL = ('{"kalimera_tunnel_managed_hosts": ["exit-managed"]}',)

    def test_run_through_the_tunnel_does_not_change_the_mtu(self) -> None:
        # Измерение идёт к публичному адресу EXIT, который как раз не отвечает, и
        # даёт заниженное значение: в запуске через туннель оно не применяется.
        code, out, _pinned, log = self.run_play(1340, [], 1420, None, extra=self.TUNNEL)
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1420})
        self.assertEqual({item["measured"] for item in out.values()}, {1340})
        # Больше действующего тоже не применяется, и ключ --raise-mtu тут ни при чём.
        code, out, _pinned, log = self.run_play(1420, [], 1380, None, extra=(*self.TUNNEL, "awg_mtu_raise=true"))
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1380})
        # Обычный запуск меньшее значение применяет сразу, как раньше.
        code, out, _pinned, log = self.run_play(1340, [], 1420, None)
        self.assertEqual({item["transit"] for item in out.values()}, {1340})

    def test_run_through_the_tunnel_without_a_saved_mtu_uses_the_measured_one(self) -> None:
        code, out, _pinned, log = self.run_play(1380, [], None, None, extra=self.TUNNEL)
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1380})

    def test_switch_returns_the_old_behaviour(self) -> None:
        code, out, _pinned, log = self.run_play(1420, [], 1380, None, extra=("awg_mtu_keep_stable=false",))
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual({item["transit"] for item in out.values()}, {1420})

    def test_raise_flag_does_not_lift_the_ceiling_of_a_skipped_standby(self) -> None:
        code, out, _pinned, log = self.run_play(
            1380, ["exit-standby-managed"], 1380,
            self.OLD_STANDBY + "\n[198.51.100.20]:56777 ssh-ed25519 OLD\n", extra=("awg_mtu_raise=true",))
        self.assertEqual(code, 0, log[-1500:])
        # Остальные серверы измерили 1420, но путь до резервного EXIT не измерен.
        self.assertEqual({item["transit"] for item in out.values()}, {1380})

    def test_skipped_standby_is_left_out_and_keeps_its_pinned_key(self) -> None:
        code, out, pinned, log = self.run_play(1380, ["exit-standby-managed"], 1380,
                                               self.OLD_STANDBY + "\n[198.51.100.20]:56777 ssh-ed25519 OLD\n")
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual(sorted(out), ["entry-managed", "exit-managed"])
        for item in out.values():
            self.assertEqual(item["participants"], ["entry-managed", "exit-managed"])
            # Измерено 1420, но путь до резервного EXIT не измерен: MTU остаётся прежним.
            self.assertEqual(item["transit"], 1380)
        self.assertEqual(out["entry-managed"]["peers"], ["198.51.100.20"])
        self.assertEqual(pinned.splitlines(), [f"[198.51.100.20]:56777 {self.KEYS['exit-managed']}", self.OLD_STANDBY,
                                               f"[203.0.113.30]:56777 {self.KEYS['front-managed']}"])

    def test_skipped_server_without_a_pinned_key_stops_the_run(self) -> None:
        before = "[198.51.100.20]:56777 ssh-ed25519 OLD\n"
        code, _out, pinned, log = self.run_play(1380, ["exit-standby-managed"], 1380, before)
        self.assertNotEqual(code, 0)
        self.assertIn("его ключ узла на этом сервере", log.replace("\n", " "))
        self.assertEqual(pinned, before, "файл закреплённых ключей не тронут")

    def test_new_server_is_set_up_without_the_key_of_a_skipped_one(self) -> None:
        # Замена EXIT при погибшем резервном: на новом сервере файла закреплённых
        # ключей ещё нет, и строки пропущенного держателя взять неоткуда. Запуск
        # не останавливается: остальные держатели закреплены, а строка пропущенного
        # появится при первом запуске с его участием.
        code, _out, pinned, log = self.run_play(1380, ["exit-standby-managed"], 1380, None)
        self.assertEqual(code, 0, log[-1500:])
        self.assertEqual(pinned.splitlines(), [f"[198.51.100.20]:56777 {self.KEYS['exit-managed']}",
                                               f"[203.0.113.30]:56777 {self.KEYS['front-managed']}"])


if __name__ == "__main__":
    unittest.main()
