"""Подключение новых команд: шлюз администратора, загрузочный сценарий deploy, плейбук.

kalimera-settings (что действует на сервере и откуда) и cascade-maintenance
(плановые работы) оператор вызывает через шлюз администратора; слои настроек
каскада читает контроллер на ENTRY. Здесь настоящий шлюз и настоящий сценарий
deploy запускаются в bash: проверяется, какие формы команд они пропускают, а
какие нет, и что чтение слоёв не трогает управляющее окружение.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

import test_cascade_reboot as reboot
import test_kalimera_remote as remote

ROOT = Path(__file__).parents[1]
BASH = shutil.which("bash")
SITE = yaml.safe_load((ROOT / "playbooks" / "site.yml").read_text(encoding="utf-8"))
SHELL_TOOLS = ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2"
MAINTENANCE = ROOT / "roles" / "operations" / "templates" / "cascade-maintenance.py.j2"


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class GatewayTests(unittest.TestCase):
    """Настоящий шлюз администратора с подставными программами."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        root = Path(cls.directory.name)
        cls.gateways = {(role, tier): remote.FakeGateway(root, role, tier)
                        for role in ("entry", "exit", "front") for tier in ("open", "password")}

    def run_gateway(self, role: str, *arguments: str, tier: str = "open") -> tuple[int, str, str]:
        result = self.gateways[(role, tier)].run(*arguments)
        return result.returncode, result.stdout.decode("utf-8"), result.stderr.decode("utf-8")

    def test_server_view_is_allowed_everywhere(self) -> None:
        for role in ("entry", "exit", "front"):
            for arguments in ((), ("--json",), ("--report",), ("--help",)):
                with self.subTest(role=role, arguments=arguments):
                    code, out, err = self.run_gateway(role, "kalimera-settings", *arguments)
                    self.assertEqual((code, err), (0, ""))
                    self.assertEqual(out.strip(), " ".join(("kalimera-settings", *arguments)))

    def test_layers_are_read_by_the_controller_on_entry(self) -> None:
        for arguments, expected in (((), "deploy --settings"), (("awg_maintenance_calendar",),
                                    "deploy --settings awg_maintenance_calendar"),
                                    (("--all",), "deploy --settings --all"), (("--json",), "deploy --settings --json")):
            with self.subTest(arguments=arguments):
                code, out, err = self.run_gateway("entry", "kalimera-settings", "layers", *arguments)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(out.strip(), expected)

    def test_layers_take_one_plain_name_and_nothing_else(self) -> None:
        for arguments in (("a", "b"), ("--resume",), ("x;id",), ("../../etc/passwd",), ("$(id)",), ("a b",),
                          ("--all", "--json"), ("x" * 100,), ("",)):
            with self.subTest(arguments=arguments):
                code, out, err = self.run_gateway("entry", "kalimera-settings", "layers", *arguments)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("Разрешено: kalimera-settings layers", err)

    def test_layers_on_other_servers_point_to_entry(self) -> None:
        for role in ("exit", "front"):
            code, out, err = self.run_gateway(role, "kalimera-settings", "layers")
            self.assertEqual((code, out), (2, ""))
            self.assertIn("Слои настроек каскада показывает ENTRY: kalimera-settings layers", err)

    def test_unknown_forms_of_the_view_are_refused(self) -> None:
        for arguments in (("--evil",), ("--json", "--report"), ("status",), ("--report", "x")):
            with self.subTest(arguments=arguments):
                code, out, err = self.run_gateway("entry", "kalimera-settings", *arguments)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("Разрешено: kalimera-settings", err)

    def test_maintenance_commands_reach_the_program_with_their_arguments(self) -> None:
        for role in ("entry", "exit", "front"):
            for arguments in ((), ("status",), ("status", "--json"), ("start", "exit", "--minutes", "45"),
                              ("start", "--reason", "замена диска"), ("finish",), ("finish", "--force"),
                              ("mark", "begin", "60"), ("mark", "end"), ("active",), ("--help",)):
                with self.subTest(role=role, arguments=arguments):
                    code, out, err = self.run_gateway(role, "cascade-maintenance", *arguments)
                    self.assertEqual((code, err), (0, ""))
                    self.assertEqual(out.strip(), " ".join(("cascade-maintenance", *arguments)))

    def test_unknown_maintenance_command_is_refused(self) -> None:
        for arguments in (("tick",), ("--state-dir", "/tmp"), ("reboot",)):
            with self.subTest(arguments=arguments):
                code, out, err = self.run_gateway("entry", "cascade-maintenance", *arguments)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("Разрешено: cascade-maintenance", err)

    def tier_seen_by_the_program(self, role: str, tier: str, **environment: str) -> str:
        gateway = self.gateways[(role, tier)]
        stub = gateway.bin / "cascade-maintenance"
        previous = stub.read_text(encoding="utf-8")
        stub.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$KALIMERA_GATEWAY_TIER"\n', encoding="utf-8")
        clean = {key: value for key, value in os.environ.items() if key != "KALIMERA_REMOTE_KIND"}
        try:
            result = subprocess.run([BASH, str(gateway.path), "cascade-maintenance", "start"],
                                    capture_output=True, timeout=30, env={**clean, **environment})
        finally:
            stub.write_text(previous, encoding="utf-8")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout.decode().strip()

    def test_program_learns_the_tier_of_the_gateway(self) -> None:
        # Без пароля sudo программа сама откажется начинать работы: уровень шлюза
        # она получает от него, а не из окружения оператора.
        for tier in ("open", "password"):
            self.assertEqual(self.tier_seen_by_the_program("entry", tier, KALIMERA_GATEWAY_TIER="password"), tier)

    def test_admin_key_of_entry_counts_as_the_password_tier(self) -> None:
        # Канал ENTRY выполняет команды через шлюз без пароля. Ключ изменений ENTRY
        # выдаёт после пароля sudo, поэтому шлюз сервера даёт такой команде тот же
        # уровень; ключ просмотра и любое другое значение - нет.
        for role in ("exit", "front"):
            self.assertEqual(self.tier_seen_by_the_program(role, "open", KALIMERA_REMOTE_KIND="admin"), "password")
            for kind in ("view", "", "ADMIN", "password"):
                self.assertEqual(self.tier_seen_by_the_program(role, "open", KALIMERA_REMOTE_KIND=kind), "open", kind)

    def test_operator_cannot_pass_the_channel_mark_through_sudo(self) -> None:
        # sudo сбрасывает окружение оператора: переменная канала от него до шлюза не доходит.
        sudoers = (ROOT / "roles/security/templates/kalimera-admin.sudoers.j2").read_text(encoding="utf-8")
        defaults = [line for line in sudoers.splitlines() if line.startswith("Defaults")]
        self.assertTrue(any("env_reset" in line for line in defaults), defaults)
        self.assertNotIn("KALIMERA", " ".join(defaults))
        self.assertNotIn("SETENV", sudoers)
        self.assertNotIn("!env_reset", sudoers)

    def test_missing_programs_are_named(self) -> None:
        gateway = self.gateways[("front", "open")]
        for name in ("cascade-maintenance", "kalimera-settings"):
            stub = gateway.bin / name
            hidden = stub.with_name(name + ".hidden")
            stub.rename(hidden)
            try:
                result = gateway.run(name)
            finally:
                hidden.rename(stub)
            self.assertEqual(result.returncode, 127)
            self.assertIn(f"Команда {name} не установлена на этом сервере", result.stderr.decode("utf-8"))


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class MarkChainTests(unittest.TestCase):
    """Отметка работ по команде ENTRY: вся цепочка на стороне сервера настоящая.

    Программа канала (serve), шлюз администратора и cascade-maintenance отрендерены
    из своих шаблонов и запускаются друг другом, как на EXIT. Подменены только
    каталог состояния программы и проверка «запущено от root».
    """

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
        environment.filters["to_json"] = lambda value: json.dumps(value, ensure_ascii=False)
        environment.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
        program = environment.from_string(MAINTENANCE.read_text(encoding="utf-8")).render(
            awg_node_role="exit", groups={"entry": ["entry-a"], "exit": ["exit-a"], "front": ["front-a"]},
            inventory_hostname="exit-a", kalimera_maintenance_dir=str(self.root / "state"))
        self.assertEqual(program.count("    if os.geteuid() != 0:\n"), 1)
        program = program.replace("    if os.geteuid() != 0:\n", "    if False:\n")
        self.gateways = {}
        for tier in ("open", "password"):
            gateway = remote.FakeGateway(self.root, "exit", tier)
            tool = gateway.bin / "cascade-maintenance"
            tool.write_text(f"#!{sys.executable}\n{program}", encoding="utf-8")
            tool.chmod(0o755)
            self.gateways[tier] = gateway
        self.mark = self.root / "state" / "mark"

    def serve(self, mode: str, *argv: str) -> tuple[int, str, str]:
        """Запрос ENTRY, пришедший по ключу просмотра (view) или ключу изменений (admin)."""
        ns = remote.program("exit")
        out, err = remote.Stream(), remote.Stream()
        request = json.dumps({"version": 1, "argv": list(argv), "input": "", "terminal": None}).encode()
        self.addCleanup(signal.signal, signal.SIGHUP, signal.getsignal(signal.SIGHUP))
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(sys, "stdout", out), \
                mock.patch.object(sys, "stdin", mock.Mock(buffer=io.BytesIO(request))), \
                mock.patch.object(sys, "stderr", err), \
                mock.patch.dict(ns, {"GATEWAY": str(self.gateways["open"].path)}):
            try:
                code = ns["serve"](mode)
            except SystemExit as stop:
                code = stop.code
        return code, out.text(), err.text()

    def operator(self, tier: str, *arguments: str) -> tuple[int, str, str]:
        """Оператор сервера: sudo сбрасывает его окружение, переменной канала в нём нет."""
        clean = {key: value for key, value in os.environ.items() if not key.startswith("KALIMERA_")}
        result = subprocess.run([BASH, str(self.gateways[tier].path), "cascade-maintenance", *arguments],
                                capture_output=True, timeout=60, env=clean)
        return result.returncode, result.stdout.decode("utf-8"), result.stderr.decode("utf-8")

    def test_admin_key_of_entry_sets_and_removes_the_mark(self) -> None:
        code, out, err = self.serve("admin", "cascade-maintenance", "mark", "begin", "30")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Отметка плановых работ поставлена до", out)
        self.assertEqual(self.mark.read_text(encoding="utf-8").splitlines()[2], "entry")
        # Состояние отдаётся и по ключу просмотра.
        code, out, _err = self.serve("view", "cascade-maintenance", "status", "--json")
        self.assertEqual(code, 0)
        self.assertIs(json.loads(out)["local"]["active"], True)
        code, out, err = self.serve("admin", "cascade-maintenance", "mark", "end")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Отметка плановых работ снята.", out)
        self.assertFalse(self.mark.exists())

    def test_view_key_cannot_set_the_mark(self) -> None:
        code, out, _err = self.serve("view", "cascade-maintenance", "mark", "begin", "30")
        self.assertEqual((code, out), (2, ""))
        self.assertFalse(self.mark.exists())

    def test_operator_needs_the_sudo_password_and_cannot_use_the_channel_form(self) -> None:
        # Без пароля sudo оператор сервера не приостановит его сообщения ни одной из форм.
        for arguments, words in ((("mark", "begin", "30"), "ставит и снимает ENTRY"),
                                 (("start", "--minutes", "30"), "с паролем sudo"),
                                 (("finish",), "с паролем sudo")):
            with self.subTest(arguments=arguments):
                code, out, err = self.operator("open", *arguments)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(words, err)
                self.assertFalse(self.mark.exists())
        code, out, err = self.operator("password", "start", "--minutes", "30")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Плановые работы на этом сервере (EXIT): до", out)
        self.assertEqual(self.mark.read_text(encoding="utf-8").splitlines()[2], "local")
        # Состояние и проверка отметки паролей не требуют.
        self.assertEqual(self.operator("open", "active")[0], 0)
        self.assertIn("Идут работы на этом сервере", self.operator("open")[1])


class DeploySettingsTests(unittest.TestCase):
    """Настоящий сценарий deploy: --settings читает inventory и больше ничего не делает."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.repo = self.root / "KalimeraWG"
        (self.repo / "scripts" / "lib").mkdir(parents=True)
        (self.repo / "roles" / "health" / "defaults").mkdir(parents=True)
        for name in ("deploy", "VERSION"):
            shutil.copy(ROOT / name, self.repo / name)
        for name in ("settings_layers.py", "deploy_progress.py"):
            shutil.copy(ROOT / "scripts" / "lib" / name, self.repo / "scripts" / "lib" / name)
        (self.repo / "roles" / "health" / "defaults" / "main.yml").write_text(
            "awg_self_heal_enabled: true\n", encoding="utf-8")
        # python3 сценария - интерпретатор тестов: в нём есть PyYAML, как в окружении контроллера.
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "python3").symlink_to(sys.executable)
        self.home = self.root / "home"
        self.home.mkdir()

    def inventory(self) -> None:
        production = self.repo / "inventory" / "production"
        (production / "group_vars" / "all").mkdir(parents=True)
        (production / "group_vars" / "all" / "main.yml").write_text(
            "awg_maintenance_calendar: '*-*-* 05:20:00'\nexit_awg_listen_port: 443\n", encoding="utf-8")
        (production / "group_vars" / "exit.yml").write_text("exit_awg_mtu: 1380\n", encoding="utf-8")
        (production / "hosts.yml").write_text(yaml.safe_dump({"all": {"children": {
            "entry": {"hosts": {"entry-a": {"ansible_host": "192.0.2.10"}}},
            "exit": {"hosts": {"exit-a": {"ansible_host": "198.51.100.20"},
                               "exit-b": {"ansible_host": "198.51.100.40", "exit_standby": True,
                                          "exit_awg_listen_port": 8443}}},
        }}}), encoding="utf-8")

    def deploy(self, *arguments: str) -> tuple[int, str, str]:
        environment = {"PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "HOME": str(self.home),
                       "KALIMERA_REPORT_STYLE": "plain", "LANG": os.environ.get("LANG", "C.UTF-8")}
        result = subprocess.run([BASH, str(self.repo / "deploy"), *arguments], capture_output=True, text=True,
                                env=environment, timeout=120, stdin=subprocess.DEVNULL)
        return result.returncode, result.stdout, result.stderr

    def test_layers_are_shown_without_touching_the_controller_environment(self) -> None:
        self.inventory()
        code, out, err = self.deploy("--settings")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("СЛОИ НАСТРОЕК", out)
        self.assertIn("exit_awg_listen_port", out, "исключение резервного EXIT названо")
        # Ни виртуального окружения, ни пакетов: команда только читает файлы.
        self.assertFalse((self.home / ".local").exists())

    def test_one_setting_and_all_settings(self) -> None:
        self.inventory()
        code, out, _err = self.deploy("--settings", "exit_awg_listen_port")
        self.assertEqual(code, 0)
        self.assertIn("EXIT резервный", out)
        self.assertIn("8443", out)
        self.assertIn("сервер · hosts.yml", out)
        self.assertIn("443 · каскад · group_vars/all/main.yml", out)
        code, out, _err = self.deploy("--settings", "--all")
        self.assertEqual(code, 0)
        self.assertIn("exit_awg_mtu: 1380", out)
        code, out, _err = self.deploy("--settings", "--json")
        self.assertEqual(code, 0)
        self.assertTrue(out.lstrip().startswith("{"))

    def test_unknown_setting_is_said(self) -> None:
        self.inventory()
        code, out, err = self.deploy("--settings", "exit_awg_listen_prot")
        self.assertEqual(code, 1)
        self.assertIn("exit_awg_listen_port", out + err, "близкое имя подсказано")

    def test_other_forms_are_refused_before_anything_runs(self) -> None:
        self.inventory()
        for arguments in (("--settings", "a", "b"), ("--settings", "--resume"), ("--settings", "--all", "--json")):
            with self.subTest(arguments=arguments):
                code, out, err = self.deploy(*arguments)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("Использование: deploy --settings [ИМЯ | --all]", err)
        self.assertFalse((self.home / ".local").exists())

    def test_missing_inventory_is_said(self) -> None:
        code, out, err = self.deploy("--settings")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Не найден production inventory", err)


class PlaybookTests(unittest.TestCase):
    def test_settings_role_is_the_last_one_on_every_server(self) -> None:
        # Последней: к этому времени известны переменные всех ролей сервера.
        for name in ("Настройка ENTRY сервера", "Настройка EXIT сервера", "Настройка FRONT сервера"):
            play = next(play for play in SITE if play.get("name") == name)
            last = play["roles"][-1]
            self.assertEqual(last, {"role": "settings", "when": "awg_adoption_mode == 'apply'"}, name)

    def test_both_programs_are_under_the_integrity_check(self) -> None:
        text = (ROOT / "roles/operations/templates/awg-managed-integrity.sh.j2").read_text(encoding="utf-8")
        self.assertIn("{{ kalimera_maintenance_command_path | default('/usr/local/sbin/cascade-maintenance') }}", text)
        self.assertIn("{{ kalimera_settings_command_path | default('/usr/local/sbin/kalimera-settings') }}", text)

    def test_maintenance_program_and_its_state_directory_are_installed(self) -> None:
        tasks = yaml.safe_load((ROOT / "roles/operations/tasks/main.yml").read_text(encoding="utf-8"))
        by_name = {task["name"]: task for task in tasks if "name" in task}
        directory = by_name["Создание каталога состояния плановых работ"]["ansible.builtin.file"]
        # Отметку читают программы без прав root (экран состояния через шлюз - от root,
        # но путь должен читаться и службами): каталог открыт на чтение.
        self.assertEqual((directory["path"], directory["mode"]), ("{{ kalimera_maintenance_dir }}", "0755"))
        program = by_name["Установка программы плановых работ"]["ansible.builtin.template"]
        self.assertEqual((program["src"], program["dest"], program["mode"]),
                         ("cascade-maintenance.py.j2", "{{ kalimera_maintenance_command_path }}", "0750"))
        defaults = yaml.safe_load((ROOT / "roles/operations/defaults/main.yml").read_text(encoding="utf-8"))
        self.assertEqual(defaults["kalimera_maintenance_dir"], "/var/lib/kalimera/maintenance")
        self.assertEqual(defaults["kalimera_maintenance_mark_path"], "{{ kalimera_maintenance_dir }}/mark")
        self.assertIs(defaults["cascade_reboot_drain_enabled"], True)

    def test_every_reader_of_the_mark_uses_the_same_path(self) -> None:
        expected = "kalimera_maintenance_mark_path | default('/var/lib/kalimera/maintenance/mark')"
        for path in ("roles/health/templates/awg-self-heal.sh.j2", "roles/operations/templates/telegram-monitor.sh.j2",
                     "roles/operations/templates/reboot-guard.sh.j2",
                     "roles/cascade_check/templates/kalimera-report.sh.j2"):
            with self.subTest(path=path):
                self.assertIn(expected, (ROOT / path).read_text(encoding="utf-8"))

    def test_shell_asks_for_the_password_to_begin_and_end_works_on_every_server(self) -> None:
        tools = SHELL_TOOLS.read_text(encoding="utf-8")
        # Одна функция для всех ролей, вне блока команд ENTRY.
        self.assertEqual(tools.count("function cascade-maintenance {"), 1)
        entry = tools.index("{% if awg_node_role | default('') == 'entry' %}")
        function = tools.index("function cascade-maintenance {")
        self.assertLess(tools.index("{% endif %}", entry), function)
        body = tools[function:tools.index("\n    }\n", function)]
        self.assertIn("start|finish) _kalimera_admin_password cascade-maintenance \"$@\" ;;", body)
        self.assertIn("*) _kalimera_admin cascade-maintenance \"$@\" ;;", body)
        self.assertIn('function kalimera-settings { _kalimera_admin kalimera-settings "$@"; }', tools)


class InstallerFlagTests(unittest.TestCase):
    def notice(self, text: str | None) -> str:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mtu.yml"
            if text is not None:
                path.write_text(text, encoding="utf-8")
            return reboot.MODULE.mtu_raise_notice(path)

    def test_notice_only_when_the_path_allows_more_than_is_applied(self) -> None:
        notice = self.notice("transit_mtu: 1380\nmeasured_transit_mtu: 1420\n")
        self.assertIn("позволяет MTU 1420, действует 1380", notice)
        self.assertIn("kalimera-deploy --resume --raise-mtu", notice)
        for text in ("transit_mtu: 1420\nmeasured_transit_mtu: 1420\n", "transit_mtu: 1420\nmeasured_transit_mtu: 1380\n",
                     "transit_mtu: 1380\n", "measured_transit_mtu: 1420\n", "", "- список\n", ": : :",
                     "transit_mtu: много\nmeasured_transit_mtu: 1420\n", None):
            with self.subTest(text=text):
                self.assertEqual(self.notice(text), "")

    def test_notice_is_not_printed_when_a_server_was_skipped(self) -> None:
        # С пропущенным резервным EXIT ключ --raise-mtu MTU не поднимет: совет был бы ложным.
        source = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn("        mtu_notice = mtu_raise_notice(mtu_result)\n", source)
        # То же в запуске через туннель: общий MTU в нём не меняется вовсе.
        self.assertIn("        if mtu_notice and not DEFERRED_HOSTS and not TUNNEL_HOSTS:\n", source)

    def test_raise_flag_needs_resume(self) -> None:
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(sys, "argv", ["interactive_deploy.py", "--repo-root", directory, "--raise-mtu"]), \
                mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit) as stop:
                reboot.MODULE.main()
        self.assertEqual(stop.exception.code, 2)

    def test_raise_flag_reaches_the_playbook_as_a_variable(self) -> None:
        source = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn('if args.raise_mtu:', source)
        self.assertIn('final_variables["awg_mtu_raise"] = True', source)
        play = next(play for play in SITE if play.get("name") == "Двустороннее согласование MTU между ENTRY и EXIT")
        self.assertIn("awg_mtu_raise | default(false)", play["vars"]["awg_mtu_hold_ceiling"])


if __name__ == "__main__":
    unittest.main()
