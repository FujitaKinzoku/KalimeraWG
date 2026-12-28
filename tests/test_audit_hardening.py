"""Исправления после аудита v3.10.0.

Граница «SSH-ключ администратора без пароля sudo не равен root»:

- шлюз команд не передаёт служебные аргументы и требует пароль там, где команда
  раскрывает секреты каскада или отдаёт рабочую учётную запись новому серверу;
- Python, который root запускает из скриптов, не берёт модули из каталога
  вызывающего, а запросы скриптов не читаются через readline;
- вводимые значения и ответ старого FRONT не становятся шаблоном Ansible.

И ошибки, найденные тем же аудитом: профиль канала после --update-components,
состояние mobile при deploy, таймеры mobile/AWG3+, перенос пары VLESS Encryption.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
SUDOERS = ROOT / "roles" / "security" / "templates" / "kalimera-admin.sudoers.j2"
SHELL_TOOLS = ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2"
FRONT_BACKEND = ROOT / "roles" / "front_backend" / "templates" / "front-backend.json.j2"
OPERATIONS = ROOT / "roles" / "operations" / "templates"
BASH = shutil.which("bash")


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DEPLOY = load("interactive_deploy_audit", ROOT / "scripts" / "lib" / "interactive_deploy.py")


def environment() -> jinja2.Environment:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined, keep_trailing_newline=True)  # noqa: S701
    env.filters["quote"] = lambda value: shlex.quote(str(value))
    env.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
    return env


def render(path: Path, **variables: object) -> str:
    # Как у Ansible: без сбора сведений ansible_facts - пустой словарь.
    return environment().from_string(path.read_text(encoding="utf-8")).render(**{"ansible_facts": {}, **variables})


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class GatewayTests(unittest.TestCase):
    """Шлюз, который sudoers разрешает администратору без пароля."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        deploy = self.repo / "deploy"
        deploy.write_text('#!/usr/bin/env bash\nprintf "deploy %s\\n" "$*"\n', encoding="utf-8")
        deploy.chmod(0o755)

    def gateway(self, tier: str, role: str = "entry") -> Path:
        text = render(
            GATEWAY,
            awg_node_role=role,
            security_controller_repo_path=str(self.repo),
            security_admin_command_tier=tier,
            security_admin_password_command_path="/usr/local/libexec/kalimera-admin-password",
        )
        # Тест идёт не от root: проверяется разбор аргументов, а не права.
        text = text.replace("[[ $EUID -eq 0 ]]", "true")
        path = self.root / f"gateway-{tier}-{role}"
        path.write_text(text, encoding="utf-8")
        return path

    def run_gateway(self, tier: str, *arguments: str, role: str = "entry") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [BASH, str(self.gateway(tier, role)), *arguments], capture_output=True, text=True, timeout=30
        )

    def test_service_actions_are_not_reachable_without_a_password(self) -> None:
        for arguments in (
            ("transport-guard", "tick"),
            ("transport-guard", "--config", "/tmp/x", "status"),
            ("transport-guard", "status", "--json", "extra"),
            ("exit-path", "tick"),
            ("exit-path", "--config", "/tmp/x", "use", "standby"),
            ("exit-path", "--config=/tmp/x", "status"),
            ("telegram-test", "--notify", "текст"),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_gateway("open", *arguments)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("Разрешено:", result.stderr)

    def test_preferred_path_is_chosen_the_same_way_as_a_pinned_one(self) -> None:
        # exit-path prefer - команда оператора, как exit-path use: без служебных
        # аргументов. Обе меняют путь трафика, поэтому идут с паролем sudo; раньше
        # шлюз выполнял их и под именем без пароля.
        tool = self.root / "exit-path"
        tool.write_text('#!/usr/bin/env bash\nprintf "exit-path %s\\n" "$*"\n', encoding="utf-8")
        tool.chmod(0o755)
        gateways = {}
        for tier in ("open", "password"):
            gateways[tier] = self.gateway(tier)
            gateways[tier].write_text(
                gateways[tier].read_text(encoding="utf-8").replace("/usr/local/sbin/exit-path", str(tool)),
                encoding="utf-8",
            )

        def call(tier: str, *arguments: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [BASH, str(gateways[tier]), "exit-path", *arguments], capture_output=True, text=True, timeout=30
            )

        for arguments in (("prefer", "standby"), ("prefer", "primary"), ("use", "standby")):
            with self.subTest(arguments=arguments):
                result = call("password", *arguments)
                self.assertEqual((result.returncode, result.stdout), (0, f"exit-path {' '.join(arguments)}\n"))
                refused = call("open", *arguments)
                self.assertEqual((refused.returncode, refused.stdout), (2, ""))
                self.assertIn("только с паролем sudo", refused.stderr)
                self.assertIn("kalimera-admin-password exit-path " + " ".join(arguments), refused.stderr)
        # Состояние путей - без пароля.
        result = call("open", "status")
        self.assertEqual((result.returncode, result.stdout), (0, "exit-path status\n"))
        for arguments in (("prefer", "standby", "--config", "/tmp/x"), ("prefer", "tick"), ("--config=/tmp/x", "prefer", "standby")):
            for tier in ("open", "password"):
                with self.subTest(arguments=arguments, tier=tier):
                    result = call(tier, *arguments)
                    self.assertEqual((result.returncode, result.stdout), (2, ""))
                    self.assertIn("use ПУТЬ, prefer ПУТЬ|auto, auto", result.stderr)
                    self.assertIn("ПУТЬ - primary, standby или third", result.stderr)

    def test_operations_that_hand_out_secrets_need_the_password(self) -> None:
        for arguments in (
            ("kalimera-deploy", "--resume", "--replace-exit"),
            ("kalimera-deploy", "--resume", "--replace-front"),
            ("kalimera-deploy", "--resume", "--enable-standby-exit"),
            ("controller-backup", "key"),
        ):
            with self.subTest(arguments=arguments):
                refused = self.run_gateway("open", *arguments)
                self.assertEqual(refused.returncode, 2)
                self.assertIn("только с паролем sudo", refused.stderr)
                self.assertIn("/usr/local/libexec/kalimera-admin-password " + " ".join(arguments), refused.stderr)
                self.assertNotIn("deploy ", refused.stdout)
                allowed = self.run_gateway("password", *arguments)
                self.assertEqual(allowed.returncode, 0, allowed.stderr)
                self.assertTrue(allowed.stdout.startswith("deploy "), allowed.stdout)

    def test_everyday_views_stay_without_a_password_and_changes_do_not(self) -> None:
        # Раньше под именем без пароля шли и обычное применение конфигурации, и
        # обновление компонентов, и создание копии контроллера. Теперь без пароля -
        # только просмотр; изменение выполняется под именем с паролем.
        for arguments, expected in (
            (("kalimera-deploy", "--summary"), "deploy --summary"),
            (("kalimera-deploy", "--attach"), "deploy --attach"),
            (("kalimera-deploy", "--journal"), "deploy --journal"),
            (("cascade-reboot", "status"), "deploy --cascade-reboot-status"),
            (("maintenance-time", "show"), "deploy --maintenance-show"),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_gateway("open", *arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)
        for arguments, expected in (
            (("kalimera-deploy", "--resume"), "deploy --resume"),
            (("kalimera-deploy", "--resume", "--update-sing-box"), "deploy --resume --update-sing-box"),
            (("kalimera-deploy", "--resume", "--disable-standby-exit"), "deploy --resume --disable-standby-exit"),
            (("controller-backup",), "deploy --controller-backup"),
        ):
            with self.subTest(arguments=arguments):
                refused = self.run_gateway("open", *arguments)
                self.assertEqual((refused.returncode, refused.stdout), (2, ""))
                self.assertIn("только с паролем sudo", refused.stderr)
                self.assertIn("/usr/local/libexec/kalimera-admin-password " + " ".join(arguments), refused.stderr)
                result = self.run_gateway("password", *arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)

    def test_password_gateway_is_not_in_the_passwordless_rule(self) -> None:
        sudoers = render(
            SUDOERS,
            security_admin_user="kalimera",
            security_admin_command_path="/usr/local/libexec/kalimera-admin-command",
            security_admin_password_command_path="/usr/local/libexec/kalimera-admin-password",
            runtime_secrets_enabled=False,
        )
        rules = [line for line in sudoers.splitlines() if line and not line.startswith(("#", "Defaults"))]
        self.assertEqual(rules, ["kalimera ALL=(root) NOPASSWD: /usr/local/libexec/kalimera-admin-command *"])
        tasks = (ROOT / "roles" / "security" / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertIn('dest: "{{ security_admin_password_command_path }}"', tasks)
        self.assertIn("security_admin_command_tier: password", tasks)

    def test_shell_functions_route_password_operations(self) -> None:
        tools = SHELL_TOOLS.read_text(encoding="utf-8")
        self.assertIn("sudo /usr/local/libexec/kalimera-admin-password \"$@\"", tools)
        for line in (
            "'--resume --replace-front'|'--resume --enable-standby-exit'|'--resume --enable-third-exit'|"
            "'--resume --replace-exit')",
            "_kalimera_admin_password controller-backup key",
        ):
            self.assertIn(line, tools)


class IsolatedInterpreterTests(unittest.TestCase):
    """Скрипты, которые root запускает из каталога вызывающего."""

    def sources(self) -> list[Path]:
        paths = [path for path in (ROOT / "roles").rglob("*") if path.suffix in (".j2", ".yml", ".sh")]
        return paths + [ROOT / "deploy"]

    def test_inline_python_does_not_import_from_the_callers_directory(self) -> None:
        # python3 - и python3 -c ставят текущий каталог первым в sys.path: файл
        # ipaddress.py или json.py в домашнем каталоге администратора выполнился
        # бы от root. Ключ -I убирает и каталог, и переменные окружения.
        pattern = re.compile(r"python3(?:\.\d+)?\s+(?!-I\b)(-\s|-c\b|-m\b)")
        found = []
        for path in self.sources():
            if path == ROOT / "deploy":
                continue  # создаёт окружение управляющего узла из каталога репозитория
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if pattern.search(line):
                    found.append(f"{path.relative_to(ROOT)}:{number}")
        self.assertEqual(found, [])

    def test_prompts_do_not_use_readline(self) -> None:
        # read -e отдаёт строку readline с привязками bash: Esc, Ctrl-E раскрывает
        # $(...) в набранном тексте, то есть выполняет команду от root.
        found = []
        for path in self.sources():
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if re.search(r"\bread\s+(-[A-Za-z]*\s+)*-[A-Za-z]*e", line):
                    found.append(f"{path.relative_to(ROOT)}:{number}")
        # Единственное место - загрузочный вопрос ./deploy, и только при прямом
        # запуске от root: через sudo ограниченного администратора readline нет.
        deploy = (ROOT / "deploy").read_text(encoding="utf-8")
        guard = 'if [[ -t 0 && ( -z "${SUDO_USER:-}" || "${SUDO_USER}" == root ) ]]; then'
        self.assertEqual(len(found), 1, found)
        self.assertTrue(found[0].startswith("deploy:"), found)
        self.assertIn(guard, deploy)
        self.assertLess(deploy.index(guard), deploy.index("IFS= read -e -r answer"))
        self.assertLess(deploy.index("IFS= read -e -r answer"), deploy.index("        else\n", deploy.index(guard)))

    def test_hidden_config_option_is_gone(self) -> None:
        for name, relative in (
            ("exit_path_audit", "roles/entry_exit_path/files/kalimera-exit-path.py"),
            ("transport_guard_audit", "roles/transit_tls/files/kalimera-transport-guard.py"),
        ):
            module = load(name, ROOT / relative)
            for arguments in (["--config", "/tmp/x", "status"], ["--conf", "/tmp/x", "status"]):
                with self.subTest(tool=name, arguments=arguments), mock.patch("sys.stderr"):
                    with self.assertRaises(SystemExit) as raised:
                        module.main(arguments)
                    self.assertEqual(raised.exception.code, 2)


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class NameValidationTests(unittest.TestCase):
    FUNCTIONS = (
        ("dot-switch.sh.j2", "validate_tls_name"),
        ("doh-switch.sh.j2", "validate_tls_name"),
        ("reality-dest-switch.sh.j2", "validate_domain"),
    )

    def check(self, template: str, function: str, value: str) -> int:
        text = (OPERATIONS / template).read_text(encoding="utf-8")
        start = text.index(f"{function}() {{")
        body = text[start:text.index("\n}\n", start) + 3]
        script = f'{body}\n{function} "$1"\n'
        return subprocess.run([BASH, "-c", script, "check", value], capture_output=True, timeout=30).returncode

    def test_only_one_line_of_plain_characters_is_a_name(self) -> None:
        for template, function in self.FUNCTIONS:
            with self.subTest(template=template):
                self.assertEqual(self.check(template, function, "one.one.one.one"), 0)
                self.assertEqual(self.check(template, function, "dns.example-host.org"), 0)
                # Всё после перевода строки раньше не проверялось и попадало в конфиг.
                self.assertNotEqual(self.check(template, function, 'one.one.one.one\nserver:\nusername: ""'), 0)
                self.assertNotEqual(self.check(template, function, "\none.one"), 0)
                # Без имени сертификат сервера DoT не проверяется.
                self.assertNotEqual(self.check(template, function, ""), 0)
                self.assertNotEqual(self.check(template, function, "bad name.org"), 0)
                self.assertNotEqual(self.check(template, function, "a..b"), 0)


class TemplateMarkerTests(unittest.TestCase):
    def test_markers_are_refused(self) -> None:
        for value in ("{{ 7*7 }}", "pa{%ss", "x{#y", "{{lookup('pipe','id')}}"):
            self.assertTrue(DEPLOY.template_marker_problem(value), value)
        for value in ("", "p@ss{w}ord", "{ {", "100%", 7, None):
            self.assertEqual(DEPLOY.template_marker_problem(value), "", value)

    def test_secret_prompt_asks_again(self) -> None:
        with mock.patch.object(DEPLOY.getpass, "getpass", side_effect=["Ab{%9x", "{{x}}", "good"]) as asked, \
                mock.patch("builtins.print") as printed:
            self.assertEqual(DEPLOY.prompt_secret("Пароль: "), "good")
        self.assertEqual(asked.call_count, 3)
        self.assertIn("Ansible принимает их за начало шаблона", printed.call_args_list[0].args[0])

    def test_text_prompt_asks_again(self) -> None:
        with mock.patch("builtins.input", side_effect=["{{ x }}", " name "]), mock.patch("builtins.print"):
            self.assertEqual(DEPLOY.prompt("Имя"), "name")

    def test_every_stored_secret_goes_through_the_checked_prompt(self) -> None:
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        direct = re.findall(r'getpass\.getpass\(\s*f?"([^"]*)', source)
        # Напрямую остаются только значения, которые в inventory и Vault не попадают
        # как есть: токен Telegram проверяется по образцу, ключ восстановления - формат.
        for label in direct:
            self.assertFalse(re.search(r"SOCKS5|Пароль SSH|пароль SSH", label), label)

    def test_site_title_with_a_template_is_refused(self) -> None:
        self.assertTrue(DEPLOY.front_site_title_problem("{{lookup('pipe','sh /home/kalimera/p')}}"))
        self.assertEqual(DEPLOY.front_site_title_problem("Заметки о путешествиях"), "")

    def test_front_registry_is_rebuilt_from_checked_fields(self) -> None:
        identifier = "22222222-2222-4222-8222-222222222222"
        state = {
            "schema": 1,
            "extra": "{{ lookup('pipe','id') }}",
            "users": [{"name": "phone", "id": identifier.upper(), "mode": "cdn", "note": "{{ 7*7 }}"}],
        }
        self.assertEqual(
            DEPLOY.checked_front_users_state(state),
            {"schema": 1, "users": [{"name": "phone", "id": identifier, "mode": "cdn"}]},
        )
        for record in (
            {"name": "{{ lookup('pipe','id') }}", "id": identifier, "mode": "cdn"},
            {"name": "phone", "id": "not-a-uuid", "mode": "cdn"},
            {"name": "phone", "id": identifier, "mode": "{{ x }}"},
            "phone",
        ):
            with self.subTest(record=record), self.assertRaises(SystemExit):
                DEPLOY.checked_front_users_state({"schema": 1, "users": [record]})
        duplicate = {"name": "phone", "id": identifier, "mode": "cdn"}
        with self.assertRaises(SystemExit):
            DEPLOY.checked_front_users_state({"schema": 1, "users": [duplicate, duplicate]})


class FrontBackendRouteTests(unittest.TestCase):
    VALUES = {
        "reality_fallback_port": 8444,
        "reality_fallback_front_client_uuid": "00000000-0000-4000-8000-000000000000",
        "reality_fallback_dest": "example.org",
        "reality_fallback_dest_port": 443,
        "reality_fallback_private_key": "fixture-private-key",
        "reality_fallback_short_id": "0123456789abcdef",
        "entry_exit_mark": "0x1",
        "entry_ru_mark": "0x2",
        "reality_fallback_ru_rule_set_path": "/rules/ru-domains.json",
        "reality_fallback_ru_zone_rule_set_path": "/rules/ru-zone.json",
        "reality_fallback_se_rule_set_path": "/rules/se-domains.json",
        "reality_fallback_proxy_rule_set_path": "/rules/proxy-domains.json",
        "reality_fallback_proxy_address_rule_set_path": "/rules/proxy-addresses.json",
        "entry_dns_default_port": 5353,
        "entry_client_listen_address": "10.66.0.1",
    }

    def rules(self, **variables: object) -> list[dict]:
        return json.loads(render(FRONT_BACKEND, **{**self.VALUES, **variables}))["route"]["rules"]

    def test_names_are_resolved_and_internal_addresses_refused_before_any_exit(self) -> None:
        for variables in ({}, {"entry_ru_proxy_enabled": True}, {"entry_ru_proxy_enabled": True, "entry_ru_proxy_scope": "selected"}):
            with self.subTest(variables=variables):
                rules = self.rules(**variables)
                first_exit = next(index for index, rule in enumerate(rules) if "outbound" in rule)
                head = rules[:first_exit]
                # Последний отказ - DNS поверх TLS (порт 853), как у клиентов AmneziaWG.
                self.assertEqual([rule.get("action") for rule in head],
                                 ["sniff", "hijack-dns", "resolve", "resolve", "resolve", "reject", "reject", "reject"])
                self.assertEqual(head[7]["port"], 853)
                private, listed = head[5], head[6]
                self.assertIs(private["ip_is_private"], True)
                # ip_is_private не включает адреса операторского NAT.
                self.assertIn("100.64.0.0/10", listed["ip_cidr"])
                self.assertIn("0.0.0.0/8", listed["ip_cidr"])
                # Российские зоны и списки разрешает dnsmasq ENTRY, остальное - Unbound:
                # тот же резолвер, которым потом пользуется выход.
                self.assertEqual(head[2]["server"], "entry-split-dns")
                self.assertEqual(head[2]["domain_suffix"], [".ru", ".xn--p1ai"])
                self.assertEqual(head[3]["server"], "entry-split-dns")
                self.assertEqual(head[4]["server"], "bootstrap-unbound")
                self.assertEqual(head[4]["type"], "logical")
                self.assertTrue(all(part["invert"] is True for part in head[4]["rules"]))
                self.assertEqual(head[4]["rules"][1]["rule_set"], head[3]["rule_set"])
                for rule in head[2:]:
                    if rule.get("type") != "logical":
                        self.assertEqual(rule["inbound"], ["front-reality-in"])

    def test_proxy_domains_use_the_entry_resolver_only_with_the_proxy(self) -> None:
        # entry-domain тоже разрешает dnsmasq ENTRY: тот же резолвер, что у AmneziaWG.
        self.assertEqual(self.rules()[3]["rule_set"], ["front-ru-domains", "front-entry-domains"])
        self.assertEqual(self.rules(entry_ru_proxy_enabled=True)[3]["rule_set"],
                         ["front-ru-domains", "front-proxy-domains", "front-entry-domains"])

    def test_the_address_of_the_server_itself_is_refused(self) -> None:
        rules = self.rules(ansible_facts={"default_ipv4": {"address": "203.0.113.7"}})
        self.assertIn("203.0.113.7/32", rules[6]["ip_cidr"])
        self.assertEqual(len(self.rules()[6]["ip_cidr"]), 3)


class ClientIsolationTests(unittest.TestCase):
    def test_client_zones_do_not_reach_private_networks(self) -> None:
        defaults = yaml.safe_load((ROOT / "roles" / "security" / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(
            defaults["security_client_private_destinations"],
            ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"],
        )
        tasks = yaml.safe_load((ROOT / "roles" / "security" / "tasks" / "main.yml").read_text(encoding="utf-8"))
        by_name = {task["name"]: task for task in tasks if isinstance(task, dict) and "name" in task}
        entry = by_name["Запрет доступа клиентских зон к частным сетям за ENTRY и EXIT"]
        exit_task = by_name["Запрет пересылки из туннеля в metadata и частные сети хостера на EXIT"]
        for task in (entry, exit_task):
            rule = task["community.general.ufw"]
            self.assertEqual((rule["rule"], rule["route"], rule["insert"]), ("deny", True, 1))
        self.assertIn("product(security_client_private_destinations)", entry["loop"])
        self.assertIn("entry_mobile_client_interface", entry["loop"])
        self.assertEqual(entry["when"], "awg_node_role == 'entry'")
        self.assertIn("169.254.0.0/16", exit_task["loop"])
        self.assertEqual(exit_task["when"], "awg_node_role == 'exit'")
        # Запреты стоят после разрешающих правил в файле, но вставляются первыми.
        names = [task.get("name") for task in tasks if isinstance(task, dict)]
        self.assertGreater(names.index(entry["name"]), names.index("Разрешение: безопасность - этап 10"))


class ComponentUpdateTests(unittest.TestCase):
    def test_both_ends_of_the_kernel_tunnel_get_the_same_profile(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            production = repo / "inventory" / "production"
            (production / "group_vars" / "all").mkdir(parents=True)
            (repo / "inventory" / "example" / "group_vars").mkdir(parents=True)
            (repo / "roles" / "awg3_transit" / "defaults").mkdir(parents=True)
            shutil.copy(ROOT / "inventory" / "example" / "group_vars" / "entry.yml",
                        repo / "inventory" / "example" / "group_vars" / "entry.yml")
            shutil.copy(ROOT / "roles" / "awg3_transit" / "defaults" / "main.yml",
                        repo / "roles" / "awg3_transit" / "defaults" / "main.yml")
            before = DEPLOY.awg3_transit_obfuscation()
            DEPLOY.yaml_write(production / "group_vars" / "all" / "main.yml", {})
            DEPLOY.yaml_write(production / "group_vars" / "entry.yml",
                              {"entry_awg1_obfuscation": before, "awg3_transit_obfuscation": before})
            DEPLOY.yaml_write(production / "group_vars" / "exit.yml",
                              {"exit_awg_obfuscation": before, "awg3_transit_obfuscation": before})
            DEPLOY.prepare_component_update(repo, production)
            entry = DEPLOY.load_yaml(production / "group_vars" / "entry.yml")
            exit_vars = DEPLOY.load_yaml(production / "group_vars" / "exit.yml")
        # На kernel-движке ENTRY берёт entry_awg1_obfuscation, EXIT - exit_awg_obfuscation.
        self.assertEqual(entry["entry_awg1_obfuscation"], exit_vars["exit_awg_obfuscation"])
        self.assertEqual(entry["awg3_transit_obfuscation"], exit_vars["awg3_transit_obfuscation"])
        self.assertEqual(entry["entry_awg1_obfuscation"], entry["awg3_transit_obfuscation"])
        # Профиль новый, но S4 прежний: на нём держатся MTU и профиль резервного EXIT.
        self.assertNotEqual(entry["entry_awg1_obfuscation"]["h1"], before["h1"])
        self.assertEqual(entry["entry_awg1_obfuscation"]["s4"], before["s4"])


class MobileProfileTests(unittest.TestCase):
    def test_handshake_age_stays_within_the_wireguard_limit(self) -> None:
        defaults = yaml.safe_load((ROOT / "roles" / "awg3_mobile" / "defaults" / "main.yml").read_text(encoding="utf-8"))
        installer = DEPLOY.AWG3_MOBILE_FEATURE_DEFAULTS
        self.assertEqual(defaults["awg3_mobile_rekey_after_time"], installer["rekey_after_time"])
        self.assertEqual(defaults["awg3_mobile_persistent_keepalive"], installer["persistent_keepalive"])
        rekey = int(str(installer["rekey_after_time"]).split("-")[-1])
        keepalive = int(str(installer["persistent_keepalive"]).split("-")[-1])
        reject = int(str(installer["reject_after_time"]).split("-")[0])
        # Ключ обновляется с первым пакетом после RekeyAfterTime; на простаивающем
        # соединении это keepalive. Обычный WireGuard: 120 + 25 при сроке ключа 180.
        self.assertLessEqual(rekey, 120)
        self.assertLessEqual(keepalive, 25)
        self.assertLess(rekey + keepalive + 8, min(reject, 180))

    def test_resume_replaces_only_the_former_default_timers(self) -> None:
        def migrate(values: dict) -> dict:
            with tempfile.TemporaryDirectory() as directory:
                production = Path(directory)
                (production / "group_vars" / "all").mkdir(parents=True)
                DEPLOY.yaml_write(production / "group_vars" / "entry.yml", values)
                DEPLOY.yaml_write(production / "group_vars" / "exit.yml", {})
                DEPLOY.yaml_write(production / "group_vars" / "all" / "main.yml", {})
                DEPLOY.yaml_write(production / "hosts.yml", {"all": {"children": {}}})
                with mock.patch("builtins.print"):
                    DEPLOY.migrate_production_inventory(production)
                return DEPLOY.load_yaml(production / "group_vars" / "entry.yml")

        migrated = migrate({"awg3_mobile_rekey_after_time": "120-180", "awg3_mobile_persistent_keepalive": "22-30"})
        self.assertEqual(migrated["awg3_mobile_rekey_after_time"], "100-120")
        self.assertEqual(migrated["awg3_mobile_persistent_keepalive"], "20-25")
        custom = migrate({"awg3_mobile_rekey_after_time": "90-110", "awg3_mobile_persistent_keepalive": "15"})
        self.assertEqual(custom["awg3_mobile_rekey_after_time"], "90-110")
        self.assertEqual(str(custom["awg3_mobile_persistent_keepalive"]), "15")

    def test_deploy_keeps_mobile_that_is_enabled_but_not_running(self) -> None:
        tasks = (ROOT / "roles" / "awg3_mobile" / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertIn('argv: [/usr/bin/systemctl, is-enabled, --quiet, "{{ awg3_mobile_service_name }}"]', tasks)
        decision = tasks[tasks.index("awg3_mobile_should_start: >-"):tasks.index("- name: Применение состояния mobile AWG 3.1")]
        self.assertIn("awg3_mobile_enabled_before.rc == 0", decision)
        self.assertLess(tasks.index("register: awg3_mobile_enabled_before"), tasks.index("awg3_mobile_should_start: >-"))


class FrontReplacementTests(unittest.TestCase):
    def test_pair_is_accepted_only_in_the_form_xray_writes(self) -> None:
        good = ("mlkem768x25519plus.native.600s." + "A" * 60, "mlkem768x25519plus.native.0rtt." + "b-_" * 30)
        self.assertEqual(DEPLOY.checked_front_vless_pair(good[0] + "\n", good[1] + "\n"),
                         {"decryption": good[0], "encryption": good[1]})
        for decryption, encryption in (
            ("", good[1]),
            (good[0], "{{ lookup('pipe','id') }}" + "x" * 20),
            (good[0], "two words here and there"),
            ("short", good[1]),
        ):
            with self.subTest(decryption=decryption[:12], encryption=encryption[:12]):
                self.assertIsNone(DEPLOY.checked_front_vless_pair(decryption, encryption))

    def test_new_front_takes_the_pair_before_it_would_generate_one(self) -> None:
        tasks = (ROOT / "roles" / "front" / "tasks" / "main.yml").read_text(encoding="utf-8")
        transfer = tasks.index('- name: "Перенос: пара VLESS Encryption прежнего FRONT"')
        check = tasks.index('- name: "Проверка: пара VLESS Encryption уже создана"')
        generate = tasks.index('- name: "Генерация: пара VLESS Encryption (ML-KEM-768 + X25519)"')
        self.assertLess(transfer, check)
        self.assertLess(check, generate)
        block = tasks[transfer:check]
        self.assertIn("force: false", block)
        self.assertIn("no_log: true", block)
        self.assertIn("vault_front_vless_encryption_pair is mapping", block)
        playbook = yaml.safe_load((ROOT / "playbooks" / "read-front-vless-encryption.yml").read_text(encoding="utf-8"))
        self.assertEqual(playbook[0]["hosts"], "front")
        self.assertIs(playbook[0]["become"], True)
        read = (ROOT / "roles" / "front" / "tasks" / "read-vless-encryption.yml").read_text(encoding="utf-8")
        self.assertIn("ansible.builtin.fetch:", read)
        self.assertIn("no_log: true", read)

    def test_pair_is_read_through_become_and_not_through_the_passwordless_command(self) -> None:
        # Закрытая часть пары не должна быть доступна сеансу без пароля sudo.
        backup = (ROOT / "roles" / "front" / "templates" / "vless-user.py.j2").read_text(encoding="utf-8")
        # Реестр и число выданных ссылок подписки. Сами ключи ссылок, свои списки
        # устройств и резервные каскады этой командой не выдаются.
        block = backup[backup.index('if args.command == "backup":'):backup.index('if args.command == "export":')]
        self.assertIn('print(json.dumps({"schema": 1, "users": users,', block)
        self.assertIn('"subscriptions": len(names & set(load_tokens()))}, ensure_ascii=False))', block)
        self.assertEqual(block.count("print("), 1)
        for secret in ("load_device_direct", "load_stored_reserves", '"tokens"'):
            self.assertNotIn(secret, block)
        self.assertNotIn("vless-decryption", backup)


class SmallFixTests(unittest.TestCase):
    def test_export_ownership_is_set_through_the_descriptor(self) -> None:
        source = (ROOT / "roles" / "front" / "templates" / "vless-user.py.j2").read_text(encoding="utf-8")
        body = source[source.index("def atomic_write("):source.index("def validate_state(")]
        self.assertIn("os.fchmod(output.fileno(), mode)", body)
        self.assertIn("os.fchown(output.fileno(), owner[0], owner[1])", body)
        # По имени владельца менять нельзя: каталог принадлежит администратору.
        self.assertNotIn("os.chown(", body)
        self.assertNotIn("os.chmod(", body)

    def test_userspace_engine_is_refused_with_a_standby_exit(self) -> None:
        toggle = load("toggle_transit_engine_audit", ROOT / "scripts" / "toggle-transit-engine.py")
        with tempfile.TemporaryDirectory() as directory:
            production = Path(directory)
            (production / "group_vars").mkdir()
            entry = production / "group_vars" / "entry.yml"
            exit_path = production / "group_vars" / "exit.yml"
            entry.write_text("entry_standby_exit_enabled: true\nawg3_transit_enabled: false\n", encoding="utf-8")
            exit_path.write_text("awg3_transit_enabled: false\n", encoding="utf-8")
            before = (entry.read_text(encoding="utf-8"), exit_path.read_text(encoding="utf-8"))
            with self.assertRaises(SystemExit) as raised:
                toggle.set_transit_engine(production, "userspace")
            self.assertIn("несовместим с резервным EXIT", str(raised.exception))
            self.assertEqual((entry.read_text(encoding="utf-8"), exit_path.read_text(encoding="utf-8")), before)
            # Kernel-движок с резервным EXIT разрешён.
            toggle.set_transit_engine(production, "kernel")

    def test_failed_start_does_not_leave_the_interface_enabled(self) -> None:
        for name in ("awg-mobile.sh.j2", "awg-old.sh.j2"):
            text = (OPERATIONS / name).read_text(encoding="utf-8")
            self.assertIn('if ! systemctl enable --now "$service"; then', text)
            failure = text[text.index('if ! systemctl enable --now "$service"; then'):]
            self.assertLess(failure.index('systemctl disable --now "$service"'), failure.index("exit 1"))

    def test_unfinished_deploy_returns_telegram_monitoring(self) -> None:
        cleanup = yaml.safe_load((ROOT / "playbooks" / "cleanup.yml").read_text(encoding="utf-8"))[0]["tasks"]
        by_name = {task["name"]: task for task in cleanup}
        restore = by_name["Возврат мониторинга Telegram после незавершённого deploy"]
        self.assertEqual(restore["ansible.builtin.systemd_service"]["state"], "started")
        self.assertIs(restore["ansible.builtin.systemd_service"]["enabled"], True)
        self.assertIn("awg_telegram_monitor_enabled | default(false) | bool", restore["when"])
        self.assertIn("Снятие отметки отложенного мониторинга Telegram", by_name)

    def test_disabling_telegram_removes_the_token_from_the_runtime_store(self) -> None:
        tasks = yaml.safe_load((ROOT / "roles" / "operations" / "tasks" / "main.yml").read_text(encoding="utf-8"))
        task = next(item for item in tasks if item.get("name") == "Удаление токена Telegram из хранилища runtime-секретов")
        self.assertEqual(task["ansible.builtin.file"]["state"], "absent")
        self.assertTrue(task["ansible.builtin.file"]["path"].endswith("/telegram"))
        self.assertIn("runtime_secrets_enabled | default(false) | bool", task["when"])
        self.assertIs(task["no_log"], True)

    def test_recovery_share_export_finds_the_controller_environment(self) -> None:
        source = (ROOT / "scripts" / "export-runtime-recovery-share.py").read_text(encoding="utf-8")
        self.assertIn("except ModuleNotFoundError:", source)
        self.assertIn('"awg-iac" / "controller-venv" / "bin" / "python"', source)
        self.assertIn("os.execv(str(_venv_python), [str(_venv_python), *sys.argv])", source)
        # Под sudo HOME может остаться от вызывающего: окружение ищется и в
        # домашнем каталоге пользователя, от которого программа работает.
        self.assertIn("pwd.getpwuid(os.geteuid()).pw_dir", source)

    def test_recovery_share_export_switches_to_the_environment_with_ansible(self) -> None:
        if os.name == "nt":
            self.skipTest("нужен POSIX")
        script = ROOT / "scripts" / "export-runtime-recovery-share.py"
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            venv = home / ".local" / "share" / "awg-iac" / "controller-venv" / "bin"
            venv.mkdir(parents=True)
            # Подставное окружение: печатает, как его вызвали.
            fake = venv / "python"
            fake.write_text('#!/bin/sh\necho "venv $*"\n', encoding="utf-8")
            fake.chmod(0o755)
            # Интерпретатор без ansible: импорт падает, программа ищет окружение.
            blocker = home / "block"
            blocker.mkdir()
            (blocker / "ansible.py").write_text("raise ModuleNotFoundError('ansible')\n", encoding="utf-8")
            result = subprocess.run(
                [shutil.which("python3") or "python3", str(script), "--share-index", "5"],
                capture_output=True, text=True, timeout=30,
                env={"HOME": str(home), "PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(blocker)},
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"venv {script} --share-index 5")


class ExitPathDrillTests(unittest.TestCase):
    def setUp(self) -> None:
        self.selector = load("exit_path_drill_audit", ROOT / "roles" / "entry_exit_path" / "files" / "kalimera-exit-path.py")

    def test_drill_is_guarded_and_repeated_switches_are_silent(self) -> None:
        source = (ROOT / "roles" / "entry_exit_path" / "files" / "kalimera-exit-path.py").read_text(encoding="utf-8")
        drill = source[source.index("def command_transport_drill("):source.index("# --- Скорость и объём через путь ---")]
        guard = drill.index('if state["active"] == name:')
        self.assertLess(guard, drill.index('state["paths"][name]["transport_drill_until"] = '))
        self.assertIn("if read_mode(cfg) in PATH_NAMES:", drill)
        self.assertIn("if not path_is_healthy(state, other):", drill)
        manage = source[source.index("def manage_transports("):source.index("def decide(")]
        self.assertIn('previous_worked = bool(entry.get("transport_ok"))', manage)
        self.assertIn("if previous_worked and reason not in (", manage)


if __name__ == "__main__":
    unittest.main()
