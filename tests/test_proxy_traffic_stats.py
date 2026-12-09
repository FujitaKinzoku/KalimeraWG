"""Статистика трафика через RU-прокси по доменам (ru-proxy traffic).

sing-box отдаёт список соединений через clash_api на локальном адресе с ключом,
сборщик kalimera-proxy-stats складывает приросты счётчиков соединений с выходом
ru-socks по доменам и пишет итог в /run. Здесь проверяются: шаблон sing-box
(clash_api, правило sniff первым, вход в постоянную сессию SOAX), расчёт по
последовательности снимков /connections, файл итога, вывод и разбор аргументов
ru-proxy traffic, регистрация службы в проверках сервера.

Если задана переменная KALIMERA_TEST_SING_BOX (пути к бинарникам sing-box через
двоеточие), шаблон дополнительно проверяется настоящим `sing-box check`.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
ROLE = ROOT / "roles" / "sing_box"
TEMPLATE = ROLE / "templates" / "config.json.j2"
PROGRAM = ROLE / "files" / "kalimera-proxy-stats.py"
RU_PROXY = ROOT / "roles" / "operations" / "templates" / "ru-proxy.sh.j2"
# Фиктивный секрет clash_api собирается из частей: сканер утечек принимал
# строку присваивания за ключ API.
SECRET = "".join(["0123456789abcdef"] * 4)

SPEC = importlib.util.spec_from_file_location("kalimera_proxy_stats", PROGRAM)
assert SPEC and SPEC.loader
stats_module = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = stats_module
SPEC.loader.exec_module(stats_module)


def environment(strict: bool = True) -> jinja2.Environment:
    env = jinja2.Environment(
        trim_blocks=True,
        keep_trailing_newline=True,
        undefined=jinja2.StrictUndefined if strict else jinja2.Undefined,
    )
    env.filters["bool"] = lambda value: value if isinstance(value, bool) else str(value).lower() in ("true", "yes", "1")
    env.filters["to_json"] = lambda value: json.dumps(value)
    env.filters["quote"] = lambda value: shlex.quote(str(value))
    env.filters["basename"] = lambda value: str(value).rstrip("/").rsplit("/", 1)[-1]
    return env


def base_variables(**extra: object) -> dict:
    variables = {
        "entry_ru_proxy_interface": "sb-ru",
        "entry_ru_tun_address": "172.19.0.1/30",
        "entry_ru_tun_mtu": 1380,
        "entry_ru_tun_stack": "gvisor",
        "entry_ru_endpoint_independent_nat": True,
        "entry_dns_ru_port": 5354,
        "entry_dns_default_port": 5353,
        "entry_dns_doh_server": "77.88.8.8",
        "entry_dns_doh_path": "/dns-query",
        "entry_dns_doh_tls_name": "common.dot.dns.yandex.net",
        "entry_proxy_server": "proxy.example.net",
        "entry_proxy_port": 1080,
        "entry_wan_interface": "eth0",
        "vault_proxy_username": "rules-user",
        "vault_proxy_password": "package-pass",
        # Пароль пакета для постоянной сессии - отдельная переменная.
        "vault_soax_auto_password": "session-pass",
        "sing_box_clash_api_listen": "127.0.0.1",
        "sing_box_clash_api_port": 9097,
        "sing_box_clash_api_secret": SECRET,
    }
    variables.update(extra)
    return variables


def render_config(**extra: object) -> dict:
    text = environment().from_string(TEMPLATE.read_text(encoding="utf-8")).render(**base_variables(**extra))
    return json.loads(text)


def socks(config: dict) -> dict:
    return next(outbound for outbound in config["outbounds"] if outbound["tag"] == "ru-socks")


def role_defaults() -> dict:
    return yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))


def config_for(directory: Path, **extra: object) -> stats_module.Config:
    document = {
        "api": "127.0.0.1:9097",
        "secret_path": str(directory / "secret"),
        "state_dir": str(directory / "state"),
        "outbound": "ru-socks",
        "service": "kalimera-proxy-stats.service",
        "poll_seconds": 5,
        "write_seconds": 30,
    }
    document.update(extra)
    return stats_module.Config(document)


def connection(identifier: str, upload: int, download: int, host: str = "", ip: str = "198.51.100.10",
               chains: tuple[str, ...] = ("ru-socks",)) -> dict:
    return {
        "id": identifier,
        "upload": upload,
        "download": download,
        "chains": list(chains),
        "metadata": {"host": host, "destinationIP": ip, "destinationPort": "443",
                     "sourceIP": "10.8.0.2", "sourcePort": "50000", "network": "tcp"},
    }


def snapshot(upload_total: int, download_total: int, *connections: dict) -> dict:
    return {"uploadTotal": upload_total, "downloadTotal": download_total, "connections": list(connections)}


# --- Шаблон sing-box ---


class TemplateTests(unittest.TestCase):
    def test_sniff_on_the_proxy_inbound_is_the_first_rule(self) -> None:
        rules = render_config()["route"]["rules"]
        self.assertEqual(rules[0], {"inbound": ["ru-tun"], "action": "sniff"})
        self.assertEqual(rules[1], {"inbound": ["dns-in"], "action": "hijack-dns"})
        # sniff - единственное новое правило: выход и назначение не меняются.
        self.assertEqual(len(rules), 2)
        self.assertEqual(render_config()["route"]["final"], "ru-socks")

    def test_sniff_stays_first_with_the_legacy_reality_inbound(self) -> None:
        config = render_config(**reality_variables(Path("/tmp")))
        rules = config["route"]["rules"]
        self.assertEqual(rules[0], {"inbound": ["ru-tun"], "action": "sniff"})
        self.assertIn({"inbound": ["reality-in"], "action": "sniff"}, rules)

    def test_clash_api_listens_only_locally_with_the_server_secret(self) -> None:
        config = render_config()
        self.assertEqual(
            config["experimental"],
            {"clash_api": {"external_controller": "127.0.0.1:9097", "secret": SECRET}},
        )
        # Политика «без журналов» не меняется.
        self.assertTrue(config["log"]["disabled"])
        self.assertTrue(config["dns"]["disable_cache"])

    def test_without_a_secret_there_is_no_clash_api(self) -> None:
        config = render_config(sing_box_clash_api_secret="")
        self.assertNotIn("experimental", config)
        variables = base_variables()
        del variables["sing_box_clash_api_secret"]
        text = environment(strict=False).from_string(TEMPLATE.read_text(encoding="utf-8")).render(**variables)
        self.assertNotIn("experimental", json.loads(text))

    def test_without_soax_auto_the_credentials_are_unchanged(self) -> None:
        outbound = socks(render_config())
        self.assertEqual(
            (outbound["server"], outbound["server_port"], outbound["username"], outbound["password"]),
            ("proxy.example.net", 1080, "rules-user", "package-pass"),
        )
        override = {"server": "o.example.net", "server_port": 1081, "username": "u", "password": "p"}
        outbound = socks(render_config(sing_box_runtime_proxy_override=override))
        self.assertEqual(
            (outbound["server"], outbound["server_port"], outbound["username"], outbound["password"]),
            ("o.example.net", 1081, "u", "p"),
        )

    def test_soax_auto_logs_in_to_the_stateful_session(self) -> None:
        outbound = socks(render_config(entry_soax_auto_enabled=True, entry_soax_auto_session_ready=True,
                                       entry_soax_auto_session_name="kw0123456789"))
        self.assertEqual(
            (outbound["server"], outbound["server_port"], outbound["username"], outbound["password"]),
            ("proxy.soax.com", 1337, "stateful-kw0123456789", "session-pass"),
        )
        # Адрес шлюза можно задать в inventory.
        outbound = socks(render_config(
            entry_soax_auto_enabled="true", entry_soax_auto_session_ready="True", entry_soax_auto_session_name="kwx",
            entry_soax_auto_proxy_server="gw.example.net", entry_soax_auto_proxy_port=2000,
        ))
        self.assertEqual((outbound["server"], outbound["server_port"]), ("gw.example.net", 2000))

    def test_unconfirmed_session_keeps_the_previous_login(self) -> None:
        # Первая проверка сессию не подтвердила (нет ключа с правом записи,
        # нет узла, API недоступен): sing-box не переходит на несуществующее имя.
        for ready in (False, "False", None):
            with self.subTest(ready=ready):
                extra = {} if ready is None else {"entry_soax_auto_session_ready": ready}
                outbound = socks(render_config(entry_soax_auto_enabled=True,
                                               entry_soax_auto_session_name="kwabc", **extra))
                self.assertEqual(
                    (outbound["server"], outbound["server_port"], outbound["username"], outbound["password"]),
                    ("proxy.example.net", 1080, "rules-user", "package-pass"),
                )

    def test_soax_auto_ignores_a_local_override(self) -> None:
        # Переопределение ru-proxy-set при сессии не читается совсем: ни имя,
        # ни адрес, ни прежний пароль, иначе пароль пакета из Vault был бы потерян.
        override = {"server": "o.example.net", "server_port": 1081, "username": "country-ru", "password": "oldpass"}
        outbound = socks(render_config(
            entry_soax_auto_enabled=True, entry_soax_auto_session_ready=True, entry_soax_auto_session_name="kwabc",
            sing_box_runtime_proxy_override=override,
        ))
        self.assertEqual(
            (outbound["server"], outbound["server_port"], outbound["username"], outbound["password"]),
            ("proxy.soax.com", 1337, "stateful-kwabc", "session-pass"),
        )

    def test_session_password_is_its_own_variable(self) -> None:
        # Повод: установщик записывал пароль пакета в vault_proxy_password, и
        # прежний вход (запасной, до подтверждения сессии и после выключения)
        # получал чужой пароль. Ветка сессии берёт только vault_soax_auto_password,
        # прежний вход - только свои значения.
        session = {"entry_soax_auto_enabled": True, "entry_soax_auto_session_ready": True,
                   "entry_soax_auto_session_name": "kwabc"}
        variables = base_variables(**session, vault_soax_password="legacy-pass")
        del variables["vault_soax_auto_password"]
        text = environment().from_string(TEMPLATE.read_text(encoding="utf-8")).render(**variables)
        self.assertEqual(socks(json.loads(text))["password"], "", "ни пароль RU-прокси, ни старое имя не берутся")
        legacy = socks(render_config(entry_soax_auto_enabled=True, entry_soax_auto_session_ready=False,
                                     entry_soax_auto_session_name="kwabc"))
        self.assertEqual((legacy["username"], legacy["password"]), ("rules-user", "package-pass"))

    def test_keep_renders_exactly_the_live_login(self) -> None:
        # Прежний вход не прошёл проверку, а sing-box в сессии: deploy подставляет
        # ровно нынешний вход, что бы ни было в Vault и переопределении.
        live = {"server": "gw.soax.example", "server_port": 1337, "username": "stateful-kwold", "password": "live-pass"}
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                outbound = socks(render_config(
                    entry_soax_auto_enabled=enabled, entry_soax_auto_session_ready=False,
                    entry_soax_auto_session_name="kwnew", entry_soax_auto_login_choice="keep",
                    entry_soax_auto_live_login=live,
                    sing_box_runtime_proxy_override={"server": "o", "server_port": 1, "username": "u", "password": "p"},
                ))
                self.assertEqual(
                    (outbound["server"], outbound["server_port"], outbound["username"], outbound["password"]),
                    ("gw.soax.example", 1337, "stateful-kwold", "live-pass"))
        # Нынешний вход без имени (sing-box без входа) - так и остаётся.
        outbound = socks(render_config(entry_soax_auto_login_choice="keep",
                                       entry_soax_auto_live_login={"server": "gw", "server_port": 1080}))
        self.assertNotIn("username", outbound)

    def test_choice_of_the_role_wins_over_the_old_condition(self) -> None:
        session = socks(render_config(entry_soax_auto_enabled=True, entry_soax_auto_session_ready=False,
                                      entry_soax_auto_session_name="kwabc", entry_soax_auto_login_choice="session"))
        self.assertEqual(session["username"], "stateful-kwabc")
        legacy = socks(render_config(entry_soax_auto_enabled=True, entry_soax_auto_session_ready=True,
                                     entry_soax_auto_session_name="kwabc", entry_soax_auto_login_choice="legacy"))
        self.assertEqual(legacy["username"], "rules-user")

    def test_soax_auto_off_ignores_the_session_name(self) -> None:
        outbound = socks(render_config(entry_soax_auto_enabled=False, entry_soax_auto_session_ready=True,
                                       entry_soax_auto_session_name="kwabc"))
        self.assertEqual(outbound["username"], "rules-user")


def reality_variables(root: Path, private_key: str = "x", uuid: str = "00000000-0000-4000-8000-000000000001",
                      short_id: str = "0123456789abcdef") -> dict:
    return {
        "reality_fallback_enabled": True,
        "front_backend_enabled": False,
        "reality_fallback_port": 443,
        "reality_fallback_client_uuid": uuid,
        "reality_fallback_dest": "yandex.ru",
        "reality_fallback_dest_port": 443,
        "reality_fallback_private_key": private_key,
        "reality_fallback_short_id": short_id,
        "entry_exit_mark": "0x1",
        "reality_fallback_ru_rule_set_path": str(root / "ru.json"),
        "reality_fallback_ru_zone_rule_set_path": str(root / "zone.json"),
        "reality_fallback_se_rule_set_path": str(root / "se.json"),
        "reality_fallback_entry_rule_set_path": str(root / "entry.json"),
    }


def sing_box_binaries() -> list[str]:
    value = os.environ.get("KALIMERA_TEST_SING_BOX", "")
    return [path for path in value.split(":") if path and os.access(path, os.X_OK)]


class RealSingBoxCheckTests(unittest.TestCase):
    """Шаблон проверяет настоящий sing-box: все варианты на каждой версии."""

    def setUp(self) -> None:
        self.binaries = sing_box_binaries()
        if not self.binaries:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ("ru.json", "zone.json", "se.json", "entry.json"):
            (self.root / name).write_text('{"version": 1, "rules": []}\n', encoding="utf-8")

    def variants(self, binary: str) -> dict[str, dict]:
        keypair = subprocess.run([binary, "generate", "reality-keypair"], capture_output=True, text=True,
                                 check=True).stdout
        private_key = next(line.split(":", 1)[1].strip() for line in keypair.splitlines()
                           if line.startswith("PrivateKey:"))
        return {
            "plain": {},
            "no-secret": {"sing_box_clash_api_secret": ""},
            "soax-auto": {"entry_soax_auto_enabled": True, "entry_soax_auto_session_ready": True,
                          "entry_soax_auto_session_name": "kw0123456789"},
            "soax-auto-keep": {"entry_soax_auto_enabled": True, "entry_soax_auto_login_choice": "keep",
                               "entry_soax_auto_live_login": {"server": "proxy.soax.com", "server_port": 1337,
                                                              "username": "stateful-kwold", "password": "x"}},
            "reality": reality_variables(self.root, private_key=private_key),
        }

    def test_every_variant_passes_sing_box_check(self) -> None:
        for binary in self.binaries:
            version = subprocess.run([binary, "version"], capture_output=True, text=True).stdout.splitlines()[0]
            for name, extra in self.variants(binary).items():
                with self.subTest(version=version, variant=name):
                    path = self.root / f"{name}.json"
                    path.write_text(json.dumps(render_config(**extra)), encoding="utf-8")
                    result = subprocess.run([binary, "check", "-c", str(path)], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)


class RoleTests(unittest.TestCase):
    def test_defaults(self) -> None:
        defaults = role_defaults()
        self.assertEqual(defaults["sing_box_clash_api_listen"], "127.0.0.1")
        self.assertEqual(defaults["sing_box_clash_api_port"], 9097)
        self.assertEqual(defaults["sing_box_clash_api_secret_path"], "{{ sing_box_config_path | dirname }}/clash-api.secret")
        self.assertEqual(defaults["entry_proxy_stats_state_dir"], "/run/kalimera-proxy-stats")
        self.assertEqual(defaults["entry_proxy_stats_poll_seconds"], 5)
        self.assertEqual(defaults["entry_proxy_stats_write_seconds"], 30)
        # Ключа в репозитории нет.
        for path in (ROLE / "defaults" / "main.yml", ROOT / "inventory" / "example" / "group_vars" / "entry.yml"):
            self.assertNotIn("sing_box_clash_api_secret:", path.read_text(encoding="utf-8"))

    def tasks(self) -> list[dict]:
        return yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))

    def test_secret_is_generated_on_the_server_before_the_config_is_rendered(self) -> None:
        tasks = self.tasks()
        names = [task["name"] for task in tasks]
        generate = names.index("Ключ clash_api для статистики трафика RU-прокси")
        parse = names.index("Разбор ключа clash_api для конфигурации sing-box")
        render = next(index for index, task in enumerate(tasks) if task.get("block") and any(
            step.get("ansible.builtin.template", {}).get("src") == "config.json.j2" for step in task["block"]))
        self.assertLess(generate, parse)
        self.assertLess(parse, render)
        task = tasks[generate]
        script = task["ansible.builtin.shell"]["cmd"]
        self.assertIn("/usr/bin/sing-box generate rand --hex 32", script)
        self.assertIn("umask 077", script)
        self.assertIn("chmod 0600", script)
        self.assertIn("[0-9a-f]{64}", script)
        for index in (generate, parse, names.index("Чтение ключа clash_api для конфигурации sing-box")):
            self.assertTrue(tasks[index].get("no_log"), names[index])
            self.assertEqual(tasks[index]["when"], "entry_ru_proxy_enabled | bool")

    def test_soax_auto_login_is_checked_before_rendering(self) -> None:
        tasks = self.tasks()
        names = [task["name"] for task in tasks]
        task = next(task for task in tasks if task["name"] == "Проверка: вход в постоянную сессию SOAX")
        that = " ".join(task["ansible.builtin.assert"]["that"])
        self.assertIn("^[a-z0-9]{1,16}$", that)
        self.assertIn("vault_soax_auto_password", that)
        self.assertIn("vault_proxy_password", that)
        self.assertIn("entry_soax_auto_live_login", that)
        self.assertIn("entry_soax_auto_enabled | default(false) | bool", " ".join(task["when"]))
        self.assertIn("--disable-soax-auto", task["ansible.builtin.assert"]["fail_msg"])
        self.assertIn("--enable-soax-auto", task["ansible.builtin.assert"]["fail_msg"])
        self.assertLess(names.index("Выбор входа sing-box в RU-прокси"), names.index(task["name"]))

    def test_login_choice_expression_is_the_one_in_the_template(self) -> None:
        # Одно выражение выбора ветки: факт роли sing_box и значение по умолчанию в шаблоне.
        task = next(task for task in self.tasks() if task["name"] == "Выбор входа sing-box в RU-прокси")
        expression = task["ansible.builtin.set_fact"]["sing_box_proxy_login"]
        self.assertTrue(expression.startswith("{{ ") and expression.endswith(" }}"))
        self.assertIn("sing_box_proxy_login | default(" + expression[3:-3] + ")",
                      TEMPLATE.read_text(encoding="utf-8"))

    @staticmethod
    def assert_passes(conditions: list[str], variables: dict) -> bool:
        env = environment()
        env.tests["match"] = lambda value, pattern: __import__("re").match(pattern, str(value)) is not None
        env.tests["mapping"] = lambda value: isinstance(value, dict)
        return all(env.from_string("{{ (" + condition + ") | bool }}").render(**variables) == "True"
                   for condition in conditions)

    def login_choice(self, variables: dict) -> str:
        task = next(task for task in self.tasks() if task["name"] == "Выбор входа sing-box в RU-прокси")
        return environment().from_string(task["ansible.builtin.set_fact"]["sing_box_proxy_login"]).render(**variables)

    def test_soax_auto_check_matches_the_rendered_password(self) -> None:
        # Повод: проверка принимала пароль из локального переопределения, а ветка
        # сессии его не читает - и рендер давал пустой пароль под stateful-<имя>.
        task = next(task for task in self.tasks() if task["name"] == "Проверка: вход в постоянную сессию SOAX")
        conditions = task["ansible.builtin.assert"]["that"]
        override = {"server": "o.example.net", "server_port": 1081, "username": "u", "password": "override-pass"}
        live = {"server": "proxy.soax.com", "server_port": 1337, "username": "stateful-kwabc", "password": "live-pass"}
        drop = object()
        cases = {
            "сессия, пароль пакета": ({"entry_soax_auto_session_ready": True}, "session-pass", True),
            "сессия, только переопределение": ({"entry_soax_auto_session_ready": True, "vault_soax_auto_password": drop,
                                                "vault_proxy_password": drop,
                                                "sing_box_runtime_proxy_override": override}, "", False),
            "сессия, только пароль RU-прокси": ({"entry_soax_auto_session_ready": True,
                                                 "vault_soax_auto_password": drop}, "", False),
            "прежний вход, только переопределение": ({"entry_soax_auto_session_ready": False,
                                                      "vault_proxy_password": drop,
                                                      "sing_box_runtime_proxy_override": override},
                                                     "override-pass", True),
            "прежний вход, Vault": ({"entry_soax_auto_session_ready": False, "vault_soax_auto_password": drop},
                                    "package-pass", True),
            # Имя без пароля SOAX не примет: deploy останавливается.
            "прежний вход, без пароля": ({"entry_soax_auto_session_ready": False, "vault_proxy_password": drop},
                                         "", False),
            # Без имени и пароля (re-review 3, дефект 5) - не останавливает: sing-box без входа.
            "прежний вход, без имени и пароля": ({"entry_soax_auto_session_ready": False, "vault_proxy_password": drop,
                                                  "vault_proxy_username": drop}, "", True),
            "нынешний вход без изменений": ({"entry_soax_auto_login_choice": "keep",
                                             "entry_soax_auto_live_login": live}, "live-pass", True),
            "нынешний вход без настроек": ({"entry_soax_auto_login_choice": "keep",
                                            "entry_soax_auto_live_login": {}}, None, False),
        }
        for name, (extra, expected, passes) in cases.items():
            with self.subTest(case=name):
                variables = base_variables(entry_soax_auto_enabled=True, entry_soax_auto_session_name="kwabc",
                                           **{key: value for key, value in extra.items() if value is not drop})
                for key, value in extra.items():
                    if value is drop:
                        variables.pop(key, None)
                variables.setdefault("sing_box_runtime_proxy_override", {})
                variables["sing_box_proxy_login"] = self.login_choice(variables)
                self.assertEqual(self.assert_passes(conditions, variables), passes)
                if expected is None:
                    continue
                text = environment().from_string(TEMPLATE.read_text(encoding="utf-8")).render(**variables)
                self.assertEqual(socks(json.loads(text)).get("password", ""), expected)
        # Прежнее условие этот случай пропускало при пустом пароле в рендере.
        old = ["((sing_box_runtime_proxy_override.password | default('')) or "
               "(vault_proxy_password | default(vault_soax_password | default('')))) | length > 0"]
        only_override = base_variables(entry_soax_auto_enabled=True, entry_soax_auto_session_ready=True,
                                       entry_soax_auto_session_name="kwabc", sing_box_runtime_proxy_override=override)
        for key in ("vault_soax_auto_password", "vault_proxy_password"):
            only_override.pop(key)
        only_override["sing_box_proxy_login"] = self.login_choice(only_override)
        self.assertTrue(self.assert_passes(old, only_override))
        self.assertFalse(self.assert_passes(conditions, only_override))

    def test_check_runs_whenever_the_branch_is_not_the_plain_legacy_one(self) -> None:
        task = next(task for task in self.tasks() if task["name"] == "Проверка: вход в постоянную сессию SOAX")
        env = environment()

        def runs(**variables: object) -> bool:
            values = {"entry_ru_proxy_enabled": True, **variables}
            return all(env.from_string("{{ (" + condition + ") | bool }}").render(**values) == "True"
                       for condition in task["when"])

        self.assertTrue(runs(entry_soax_auto_enabled=True, sing_box_proxy_login="legacy"))
        self.assertTrue(runs(entry_soax_auto_enabled=False, sing_box_proxy_login="keep"), "keep после выключения")
        self.assertFalse(runs(entry_soax_auto_enabled=False, sing_box_proxy_login="legacy"), "без SOAX - как прежде")
        warning = next(task for task in self.tasks()
                       if task["name"] == "Предупреждение: прежний вход RU-прокси без имени и пароля")
        self.assertIn("--enable-ru-proxy", warning["ansible.builtin.debug"]["msg"])
        self.assertNotIn("sudo", warning["ansible.builtin.debug"]["msg"])

    def test_collector_is_installed_with_the_proxy_and_removed_without_it(self) -> None:
        tasks = self.tasks()
        installed = {task.get("ansible.builtin.copy", {}).get("src") for task in tasks}
        self.assertIn("kalimera-proxy-stats.py", installed)
        templates = {task.get("ansible.builtin.template", {}).get("src") for task in tasks}
        self.assertTrue({"kalimera-proxy-stats.json.j2", "kalimera-proxy-stats.service.j2"} <= templates)
        enable = next(task for task in tasks if task["name"] == "Включение сборщика статистики RU-прокси")
        self.assertEqual(enable["when"], "entry_ru_proxy_enabled | bool")
        self.assertTrue(enable["ansible.builtin.systemd_service"]["enabled"])
        remove = next(task for task in tasks if task["name"] == "Удаление сборщика статистики выключенного RU-прокси")
        self.assertIn("{{ sing_box_clash_api_secret_path }}", remove["loop"])
        self.assertIn("{{ entry_proxy_stats_state_dir }}", remove["loop"])
        handlers = yaml.safe_load((ROLE / "handlers" / "main.yml").read_text(encoding="utf-8"))
        self.assertIn("Перезапустить сборщик статистики RU-прокси", [h.get("listen") for h in handlers])

    def test_collector_config_template_is_read_by_the_program(self) -> None:
        defaults = role_defaults()
        variables = {key: value for key, value in defaults.items() if "{{" not in str(value)}
        variables["sing_box_clash_api_secret_path"] = "/etc/sing-box/clash-api.secret"
        text = environment().from_string(
            (ROLE / "templates" / "kalimera-proxy-stats.json.j2").read_text(encoding="utf-8")
        ).render(**variables)
        cfg = stats_module.Config(json.loads(text))
        self.assertEqual(cfg.api, "127.0.0.1:9097")
        self.assertEqual(cfg.outbound, "ru-socks")
        self.assertEqual(cfg.stats_path, Path("/run/kalimera-proxy-stats/stats.json"))
        self.assertEqual((cfg.poll_seconds, cfg.write_seconds), (5, 30))

    def test_unit_is_sandboxed_and_keeps_its_runtime_directory(self) -> None:
        defaults = role_defaults()
        text = environment().from_string(
            (ROLE / "templates" / "kalimera-proxy-stats.service.j2").read_text(encoding="utf-8")
        ).render(**{key: value for key, value in defaults.items() if "{{" not in str(value)})
        lines = set(text.splitlines())
        for directive in (
            "ExecStart=/usr/local/sbin/kalimera-proxy-stats run",
            "RuntimeDirectory=kalimera-proxy-stats",
            "RuntimeDirectoryMode=0700",
            "RuntimeDirectoryPreserve=yes",
            "CapabilityBoundingSet=",
            "NoNewPrivileges=true",
            "ProtectSystem=strict",
            "ProtectHome=true",
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "UMask=0077",
            "Restart=on-failure",
            "WantedBy=multi-user.target",
        ):
            self.assertIn(directive, lines)
        self.assertNotIn("ReadWritePaths=/run", lines)

    def test_config_rejects_a_non_local_api_address(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for api in ("192.0.2.1:9097", "example.com:9097", "127.0.0.1:0", "127.0.0.1:x"):
                with self.subTest(api=api), self.assertRaises(ValueError):
                    config_for(Path(directory), api=api)
            self.assertEqual(config_for(Path(directory), api="[::1]:9097").api, "[::1]:9097")


# --- Подсчёт ---


class DomainTests(unittest.TestCase):
    def test_registrable_domain(self) -> None:
        cases = {
            "mail.yandex.ru": "yandex.ru",
            "yandex.ru": "yandex.ru",
            "a.b.c.example.com": "example.com",
            "shop.example.com.ru": "example.com.ru",
            "www.mos.msk.ru": "mos.msk.ru",
            "news.bbc.co.uk": "bbc.co.uk",
            "x.y.com.tr": "y.com.tr",
            "localhost": "localhost",
            "198.51.100.7": "198.51.100.7",
            "2001:db8::1": "2001:db8::1",
            "xn--80ak6aa92e.xn--p1ai": "xn--80ak6aa92e.xn--p1ai",
            "(неизвестно)": "(неизвестно)",
        }
        for host, domain in cases.items():
            with self.subTest(host=host):
                self.assertEqual(stats_module.registrable_domain(host), domain)

    def test_host_comes_from_sniffing_or_the_destination_address(self) -> None:
        host_of = stats_module.host_of
        self.assertEqual(host_of(connection("1", 0, 0, host="WWW.Example.COM.")), "www.example.com")
        self.assertEqual(host_of(connection("1", 0, 0, host="", ip="203.0.113.5")), "203.0.113.5")
        self.assertEqual(host_of(connection("1", 0, 0, host="", ip="2001:DB8::5")), "2001:db8::5")
        self.assertEqual(host_of(connection("1", 0, 0, host="", ip="")), "(неизвестно)")

    def test_names_that_are_not_dns_names_never_reach_the_screen(self) -> None:
        host_of = stats_module.host_of
        for bad in ("evil\x1b[31m.com", "a b.com", "x" * 300, "имя.рф", "a/b", "-start.com"):
            with self.subTest(host=bad):
                self.assertEqual(host_of(connection("1", 0, 0, host=bad, ip="203.0.113.5")), "203.0.113.5")


class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = config_for(Path(self.tmp.name))
        self.collector = stats_module.Collector(self.cfg, stats_module.empty_stats(self.cfg, 1000, "boot"))
        self.stats = self.collector.stats

    def test_bytes_before_the_first_poll_are_not_counted(self) -> None:
        self.collector.apply(snapshot(500, 9000, connection("a", 500, 9000, host="www.example.com")), 1000)
        self.assertEqual(self.stats["domains"], {})
        self.assertEqual(self.stats["sing_box"]["download"], 0)
        self.assertTrue(self.stats["sing_box"]["reachable"])
        self.assertEqual(self.stats["last_poll_at"], 1000)

    def test_growth_is_summed_per_domain_and_per_host(self) -> None:
        apply = self.collector.apply
        apply(snapshot(100, 1000, connection("a", 100, 1000, host="www.example.com")), 1000)
        apply(snapshot(260, 4500,
                       connection("a", 150, 3000, host="www.example.com"),
                       connection("b", 10, 500, host="cdn.example.com"),
                       connection("c", 100, 1000, host="news.bbc.co.uk")), 1005)
        self.assertEqual(self.stats["domains"]["example.com"], {"upload": 60, "download": 2500, "connections": 1})
        self.assertEqual(self.stats["domains"]["bbc.co.uk"], {"upload": 100, "download": 1000, "connections": 1})
        self.assertEqual(self.stats["hosts"]["www.example.com"]["download"], 2000)
        self.assertEqual(self.stats["hosts"]["www.example.com"]["connections"], 0)
        self.assertEqual(self.stats["hosts"]["cdn.example.com"],
                         {"upload": 10, "download": 500, "connections": 1, "domain": "example.com"})
        self.assertEqual(self.stats["proxy"], {"upload": 160, "download": 3500, "connections": 2})
        self.assertEqual(self.stats["sing_box"]["download"], 3500)
        self.assertEqual(self.stats["unattributed"], {"upload": 0, "download": 0})

    def test_closed_connections_go_to_unattributed(self) -> None:
        apply = self.collector.apply
        apply(snapshot(10, 100, connection("a", 10, 100, host="a.example.org")), 1000)
        apply(snapshot(20, 300, connection("a", 20, 300, host="a.example.org")), 1005)
        # Соединение закрылось, передав ещё 50 байт после прошлого опроса, и между
        # опросами прошло короткое соединение на 700 байт: видно только по итогам.
        apply(snapshot(25, 1050), 1010)
        self.assertEqual(self.stats["domains"]["example.org"]["download"], 200)
        self.assertEqual(self.stats["unattributed"], {"upload": 5, "download": 750})
        self.assertEqual(self.stats["sing_box"]["download"], 950)
        # Исчезнувшее соединение не вспоминается.
        self.assertEqual(self.collector.seen, {})

    def test_only_connections_through_the_proxy_outbound_are_attributed(self) -> None:
        apply = self.collector.apply
        apply(snapshot(0, 0), 1000)
        apply(snapshot(30, 3000,
                       connection("a", 10, 1000, host="ru.example.ru"),
                       connection("b", 20, 2000, host="other.example.com", chains=("direct-exit",))), 1005)
        self.assertEqual(set(self.stats["domains"]), {"example.ru"})
        self.assertEqual(self.stats["other"], {"upload": 20, "download": 2000})
        self.assertEqual(self.stats["unattributed"], {"upload": 0, "download": 0})

    def test_connection_without_a_name_is_counted_by_its_address(self) -> None:
        apply = self.collector.apply
        apply(snapshot(0, 0), 1000)
        apply(snapshot(5, 70, connection("u", 5, 70, host="", ip="1.1.1.1")), 1005)
        self.assertEqual(self.stats["domains"]["1.1.1.1"]["download"], 70)

    def test_sing_box_restart_starts_its_counters_again(self) -> None:
        apply = self.collector.apply
        apply(snapshot(100, 5000, connection("a", 100, 5000, host="x.example.com")), 1000)
        apply(snapshot(150, 6000, connection("a", 150, 6000, host="x.example.com")), 1005)
        apply(snapshot(10, 400, connection("n", 10, 400, host="y.example.com")), 1010)
        self.assertEqual(self.stats["sing_box"]["restarts"], 1)
        self.assertEqual(self.stats["sing_box"]["download"], 1000 + 400)
        self.assertEqual(self.stats["hosts"]["y.example.com"]["download"], 400)
        self.assertEqual(self.stats["domains"]["example.com"]["download"], 1400)

    def test_failed_poll_keeps_the_count_and_the_next_poll_continues(self) -> None:
        apply = self.collector.apply
        apply(snapshot(0, 100, connection("a", 0, 100, host="x.example.com")), 1000)
        self.collector.fail("sing-box не принимает соединения на 127.0.0.1:9097: служба остановлена", 1005)
        self.assertFalse(self.stats["sing_box"]["reachable"])
        self.assertIn("служба остановлена", self.stats["sing_box"]["error"])
        apply(snapshot(0, 900, connection("a", 0, 900, host="x.example.com")), 1010)
        self.assertTrue(self.stats["sing_box"]["reachable"])
        self.assertEqual(self.stats["sing_box"]["error"], "")
        self.assertEqual(self.stats["domains"]["example.com"]["download"], 800)

    def test_counter_that_went_back_is_taken_as_new(self) -> None:
        apply = self.collector.apply
        apply(snapshot(0, 0), 1000)
        apply(snapshot(0, 500, connection("a", 0, 500, host="x.example.com")), 1005)
        apply(snapshot(0, 600, connection("a", 0, 100, host="x.example.com")), 1010)
        self.assertEqual(self.stats["domains"]["example.com"]["download"], 600)

    def test_garbage_in_the_snapshot_is_ignored(self) -> None:
        apply = self.collector.apply
        apply({"uploadTotal": "x", "connections": None}, 1000)
        apply({"uploadTotal": 5, "downloadTotal": 5, "connections": ["x", {"id": ""},
                                                                         {"id": "z", "upload": "bad"}]}, 1005)
        self.assertEqual(self.stats["proxy"]["download"], 0)
        self.assertEqual(set(self.collector.seen), {"z"})

    def test_number_of_names_is_limited(self) -> None:
        apply = self.collector.apply
        apply(snapshot(0, 0), 1000)
        with mock.patch.object(stats_module, "MAX_HOSTS", 2), mock.patch.object(stats_module, "MAX_DOMAINS", 2):
            apply(snapshot(0, 30,
                           connection("1", 0, 10, host="a.one.com"),
                           connection("2", 0, 10, host="b.two.com"),
                           connection("3", 0, 10, host="c.three.com")), 1005)
        self.assertEqual(set(self.stats["hosts"]), {"a.one.com", "b.two.com", stats_module.OVERFLOW})
        self.assertEqual(self.stats["domains"][stats_module.OVERFLOW]["download"], 10)

    def test_client_addresses_are_not_stored(self) -> None:
        apply = self.collector.apply
        apply(snapshot(0, 0), 1000)
        apply(snapshot(1, 1, connection("a", 1, 1, host="x.example.com")), 1005)
        self.assertNotIn("10.8.0.2", json.dumps(self.stats))


# --- Файл итога и служба ---


class StatsFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.cfg = config_for(self.dir)
        self.cfg.state_dir.mkdir()

    def test_file_is_root_only_and_replaced_atomically(self) -> None:
        path = self.cfg.stats_path
        path.write_text("old", encoding="utf-8")
        path.chmod(0o644)
        stats = stats_module.empty_stats(self.cfg, 1000, "boot")
        stats_module.write_stats(self.cfg, stats, 1234)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["updated_at"], 1234)
        self.assertEqual(sorted(p.name for p in self.cfg.state_dir.iterdir()), ["stats.json"])

    def test_failed_write_leaves_the_old_file_and_no_temporary(self) -> None:
        path = self.cfg.stats_path
        path.write_text('{"old": true}', encoding="utf-8")
        with mock.patch.object(stats_module.os, "replace", side_effect=OSError("disk")), \
                self.assertRaises(OSError):
            stats_module.atomic_write(path, "new")
        self.assertEqual(path.read_text(encoding="utf-8"), '{"old": true}')
        self.assertEqual(sorted(p.name for p in self.cfg.state_dir.iterdir()), ["stats.json"])

    def test_restart_of_the_service_continues_the_count_of_this_boot(self) -> None:
        stats = stats_module.empty_stats(self.cfg, 1000, "boot-1")
        stats["domains"]["example.com"] = {"download": 5, "upload": 1, "connections": 1}
        stats_module.write_stats(self.cfg, stats, 1100)
        again = stats_module.load_previous(self.cfg, 2000, "boot-1")
        self.assertEqual(again["started_at"], 1000)
        self.assertEqual(again["domains"]["example.com"]["download"], 5)
        self.assertFalse(again["sing_box"]["reachable"])
        fresh = stats_module.load_previous(self.cfg, 2000, "boot-2")
        self.assertEqual((fresh["started_at"], fresh["domains"]), (2000, {}))

    def test_broken_file_starts_a_new_count(self) -> None:
        for text in ("{", '{"version": 99}', '{"version": 1, "boot_id": "b", "started_at": 1}', "[]"):
            with self.subTest(text=text):
                self.cfg.stats_path.write_text(text, encoding="utf-8")
                self.assertEqual(stats_module.load_previous(self.cfg, 5, "b")["started_at"], 5)

    def test_run_writes_the_result_and_stops_on_sigterm(self) -> None:
        cfg = config_for(self.dir, poll_seconds=1, write_seconds=1)
        snapshots = iter([
            snapshot(0, 0, connection("a", 0, 0, host="www.example.com")),
            snapshot(0, 400, connection("a", 0, 400, host="www.example.com")),
        ])
        calls = []

        def fake_fetch(_cfg: object) -> dict:
            calls.append(1)
            try:
                return next(snapshots)
            except StopIteration:
                os.kill(os.getpid(), signal.SIGTERM)
                raise stats_module.CollectorError("sing-box не принимает соединения") from None

        saved = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
        self.addCleanup(lambda: [signal.signal(signum, handler) for signum, handler in saved.items()])
        stderr = io.StringIO()
        with mock.patch.object(stats_module, "fetch", side_effect=fake_fetch), \
                mock.patch.object(stats_module.os, "geteuid", return_value=0), \
                contextlib.redirect_stderr(stderr):
            self.assertEqual(stats_module.command_run(cfg), 0)
        self.assertEqual(len(calls), 3)
        document = json.loads(cfg.stats_path.read_text(encoding="utf-8"))
        self.assertEqual(document["domains"]["example.com"]["download"], 400)
        self.assertFalse(document["sing_box"]["reachable"])
        self.assertEqual(stat.S_IMODE(cfg.stats_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(cfg.state_dir.stat().st_mode), 0o700)
        # В журнал - только смена состояния, без имён сайтов.
        self.assertNotIn("example.com", stderr.getvalue())

    def test_run_refuses_without_root(self) -> None:
        with mock.patch.object(stats_module.os, "geteuid", return_value=1000), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(stats_module.command_run(self.cfg), 2)


class FakeApi(BaseHTTPRequestHandler):
    status = 200
    body = b"{}"
    seen_authorization: list[str] = []

    def do_GET(self) -> None:  # noqa: N802 - имя метода задаёт http.server
        type(self).seen_authorization.append(self.headers.get("Authorization", ""))
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(type(self).body)

    def log_message(self, *_args: object) -> None:
        pass


class FetchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.server = HTTPServer(("127.0.0.1", 0), FakeApi)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.shutdown)
        FakeApi.seen_authorization = []
        self.cfg = config_for(self.dir, api=f"127.0.0.1:{self.server.server_address[1]}")
        (self.dir / "secret").write_text(SECRET + "\n", encoding="ascii")

    def test_request_carries_the_secret_and_returns_the_document(self) -> None:
        FakeApi.status, FakeApi.body = 200, json.dumps(snapshot(1, 2)).encode()
        self.assertEqual(stats_module.fetch(self.cfg)["downloadTotal"], 2)
        self.assertEqual(FakeApi.seen_authorization, [f"Bearer {SECRET}"])

    def test_errors_are_named_without_the_secret(self) -> None:
        cases = [(401, b"{}", "HTTP 401"), (500, b"{}", "HTTP 500"), (200, b"not json", "не разобран"),
                 (200, b"[1]", "не разобран")]
        for status, body, expected in cases:
            FakeApi.status, FakeApi.body = status, body
            with self.subTest(status=status, body=body), self.assertRaises(stats_module.CollectorError) as caught:
                stats_module.fetch(self.cfg)
            self.assertIn(expected, str(caught.exception))
            self.assertNotIn(SECRET, str(caught.exception))

    def test_missing_secret_and_stopped_sing_box(self) -> None:
        (self.dir / "secret").unlink()
        with self.assertRaises(stats_module.CollectorError) as caught:
            stats_module.fetch(self.cfg)
        self.assertIn("нет файла ключа", str(caught.exception))
        (self.dir / "secret").write_text(SECRET, encoding="ascii")
        self.server.shutdown()
        self.server.server_close()
        with self.assertRaises(stats_module.CollectorError) as caught:
            stats_module.fetch(self.cfg)
        self.assertIn("sing-box", str(caught.exception))
        self.assertNotIn(SECRET, str(caught.exception))


# --- Вывод ---


def sample_stats(cfg: stats_module.Config, now: int) -> dict:
    stats = stats_module.empty_stats(cfg, now - 3 * 3600 - 12 * 60, "boot")
    stats["updated_at"] = now - 20
    stats["sing_box"].update({"reachable": True, "download": 3 * 1024 ** 3, "upload": 90 * 1024 ** 2})
    stats["proxy"] = {"download": 2 * 1024 ** 3, "upload": 80 * 1024 ** 2, "connections": 42}
    stats["unattributed"] = {"download": 1024 ** 3, "upload": 10 * 1024 ** 2}
    for index in range(25):
        name = f"site{index:02d}.example.ru"
        stats["hosts"][f"www.{name}"] = {"download": 1000 * (index + 1), "upload": index, "connections": 1,
                                         "domain": name}
        stats["domains"][name] = {"download": 1000 * (index + 1), "upload": index, "connections": 1}
    return stats


class ShowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.cfg = config_for(self.dir)
        self.cfg.state_dir.mkdir()
        self.now = 1_800_000_000
        self.config_path = self.dir / "config.json"
        self.config_path.write_text(json.dumps({
            "api": "127.0.0.1:9097", "secret_path": str(self.dir / "secret"),
            "state_dir": str(self.cfg.state_dir), "service": "kalimera-proxy-stats.service",
        }), encoding="utf-8")

    def show(self, *arguments: str, state: str = "active", style: str = "plain") -> tuple[int, str]:
        output = io.StringIO()
        with mock.patch.object(stats_module, "service_state", return_value=state), \
                mock.patch.object(stats_module.time, "time", return_value=self.now), \
                mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": style}), \
                contextlib.redirect_stdout(output):
            code = stats_module.main(["show", *arguments], config_path=self.config_path)
        return code, output.getvalue()

    def write(self, stats: dict) -> None:
        self.cfg.stats_path.write_text(json.dumps(stats), encoding="utf-8")

    def test_plain_output_lists_the_top_domains(self) -> None:
        self.write(sample_stats(self.cfg, self.now))
        code, text = self.show()
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", text)
        self.assertIn("Счёт идёт с: ", text)
        self.assertIn("3 ч 12 мин", text)
        self.assertIn("Весь трафик sing-box: получено 3.0 ГБ, отправлено 90.0 МБ", text)
        self.assertIn("Через прокси по сайтам: получено 2.0 ГБ, отправлено 80.0 МБ, соединений: 42", text)
        self.assertIn("Не распределено: получено 1.0 ГБ", text)
        self.assertIn("Состояние: сборщик работает", text)
        table = [line for line in text.splitlines() if line.startswith("site")]
        self.assertEqual(len(table), 20)
        self.assertTrue(table[0].startswith("site24.example.ru"))
        self.assertIn("Показано 20 из 25", text)
        self.assertIn("Домен", text)
        self.assertRegex(text, r"\n-+  -+  -+  -+\n")

    def test_top_and_hosts(self) -> None:
        self.write(sample_stats(self.cfg, self.now))
        _code, text = self.show("--top", "3", "--hosts")
        rows = [line for line in text.splitlines() if line.startswith("www.site")]
        self.assertEqual([row.split()[0] for row in rows],
                         ["www.site24.example.ru", "www.site23.example.ru", "www.site22.example.ru"])
        self.assertIn("ru-proxy traffic --hosts --top 0", text)
        _code, text = self.show("--top", "0")
        self.assertEqual(len([line for line in text.splitlines() if line.startswith("site")]), 25)
        self.assertNotIn("Показано", text)

    def test_terminal_screen_uses_the_shared_style(self) -> None:
        self.write(sample_stats(self.cfg, self.now))
        code, text = self.show(style="fancy")
        self.assertEqual(code, 0)
        self.assertIn("KalimeraWG", text)
        self.assertIn("ДОМЕНЫ", text)
        self.assertIn("ru-proxy traffic: сборщик работает", text)

    def test_warnings_for_a_stopped_collector_and_an_unreachable_sing_box(self) -> None:
        stats = sample_stats(self.cfg, self.now)
        self.write(stats)
        _code, text = self.show(state="inactive")
        self.assertIn("сборщик не запущен (служба: inactive)", text)
        self.assertIn("sudo systemctl enable --now kalimera-proxy-stats.service", text)
        stats["sing_box"].update({"reachable": False, "error": "sing-box не принимает соединения"})
        self.write(stats)
        _code, text = self.show()
        self.assertIn("счёт остановлен: sing-box не принимает соединения", text)
        stats["sing_box"]["reachable"] = True
        stats["updated_at"] = self.now - 600
        self.write(stats)
        _code, text = self.show()
        self.assertIn("итог давно не обновлялся", text)

    def test_missing_result_says_how_to_start_the_collector(self) -> None:
        code, text = self.show(state="inactive")
        self.assertEqual(code, 1)
        self.assertIn("не запущен", text)
        self.assertIn("sudo systemctl enable --now kalimera-proxy-stats.service", text)
        self.assertIn("kalimera-deploy --resume", text)
        code, text = self.show(state="active")
        self.assertEqual(code, 1)
        self.assertIn("ещё не записал итог", text)

    def test_empty_result(self) -> None:
        stats = stats_module.empty_stats(self.cfg, self.now - 60, "boot")
        stats["sing_box"]["reachable"] = True
        stats["updated_at"] = self.now
        self.write(stats)
        code, text = self.show()
        self.assertEqual(code, 0)
        self.assertIn("Через RU-прокси ещё ничего не прошло.", text)

    def test_bad_top_value_is_refused(self) -> None:
        for value in ("-1", "x", "123456", ""):
            with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as caught:
                stats_module.main(["show", "--top", value], config_path=self.config_path)
            self.assertEqual(caught.exception.code, 2)

    def test_formatting(self) -> None:
        self.assertEqual(stats_module.format_bytes(512), "512 Б")
        self.assertEqual(stats_module.format_bytes(1536), "1.5 КБ")
        self.assertEqual(stats_module.format_bytes(5 * 1024 ** 4), "5.0 ТБ")
        self.assertEqual(stats_module.format_period(59), "59 с")
        self.assertEqual(stats_module.format_period(3600), "1 ч")
        self.assertEqual(stats_module.format_period(3 * 86400 + 3600), "3 дн 1 ч")


# --- ru-proxy traffic ---


FAKE_PROGRAM = """#!/usr/bin/env bash
printf '%s\\n' "$*" >>{log}
echo shown
"""


class RuProxyTrafficTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bash = shutil.which("bash")
        if self.bash is None or os.name == "nt":
            self.skipTest("нужен bash на Linux")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.log = self.dir / "calls.log"
        self.program = self.dir / "kalimera-proxy-stats"
        self.program.write_text(FAKE_PROGRAM.format(log=shlex.quote(str(self.log))), encoding="utf-8")
        self.program.chmod(0o755)

    def script(self, enabled: bool = True, program: Path | None = None) -> Path:
        text = environment(strict=False).from_string(RU_PROXY.read_text(encoding="utf-8")).render(
            entry_ru_proxy_enabled=enabled,
            entry_proxy_stats_script_path=str(program or self.program),
            entry_ru_proxy_probe_url="https://probe.example/ip",
        )
        text = text.replace("[[ $EUID -eq 0 ]] ||", "true ||", 1)
        path = self.dir / "ru-proxy"
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
        return path

    def run_script(self, script: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([self.bash, str(script), *arguments], capture_output=True, text=True, timeout=30)

    def calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def test_arguments_are_passed_to_the_collector(self) -> None:
        script = self.script()
        for arguments, expected in (
            ((), "show"),
            (("--hosts",), "show --hosts"),
            (("--top", "5"), "show --top 5"),
            (("--top", "0", "--hosts"), "show --top 0 --hosts"),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_script(script, "traffic", *arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "shown\n")
                self.assertEqual(self.calls()[-1], expected)

    def test_bad_arguments_are_refused_before_the_collector_runs(self) -> None:
        script = self.script()
        for arguments in (("--top",), ("--top", "x"), ("--top", "-1"), ("--top", "123456"),
                          ("--hosts", "--hosts"), ("--top", "1", "--top", "2"), ("--json",), ("hosts",)):
            with self.subTest(arguments=arguments):
                result = self.run_script(script, "traffic", *arguments)
                self.assertEqual(result.returncode, 2)
                self.assertTrue(result.stderr.strip())
        self.assertEqual(self.calls(), [])

    def test_usage_names_the_new_subcommand(self) -> None:
        script = self.script()
        result = self.run_script(script, "--help")
        self.assertEqual(result.stdout.strip(), "Использование: ru-proxy {on|off|status|traffic [--hosts] [--top N]|refused [list|check "
                         "[ДОМЕН...|--lists]|forget ДОМЕН|keep-proxy ДОМЕН|unkeep ДОМЕН]}")
        result = self.run_script(script, "nonsense")
        self.assertEqual(result.returncode, 2)
        self.assertIn("traffic [--hosts] [--top N]", result.stderr)

    def test_without_a_configured_proxy_or_collector(self) -> None:
        result = self.run_script(self.script(enabled=False), "traffic")
        self.assertEqual(result.returncode, 1)
        self.assertIn("RU-прокси не настроен", result.stdout)
        result = self.run_script(self.script(program=self.dir / "missing"), "traffic")
        self.assertEqual(result.returncode, 1)
        self.assertIn("kalimera-deploy --resume", result.stderr)
        self.assertEqual(self.calls(), [])


# --- Регистрация в проверках сервера ---


class RegistrationTests(unittest.TestCase):
    def test_managed_integrity_lists_the_collector_files(self) -> None:
        template = (ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2").read_text(
            encoding="utf-8")
        block = template[template.index("{% if entry_ru_proxy_enabled | default(false) | bool %}"):]
        block = block[: block.index("{% endif %}")]
        for path in ("entry_proxy_stats_script_path", "entry_proxy_stats_config_dir",
                     "entry_proxy_stats_service_name"):
            self.assertIn(path, block)

    def test_server_audit_checks_that_the_secret_is_root_only(self) -> None:
        template = (ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2").read_text(encoding="utf-8")
        start = template.index("sensitive_modes_ok() {")
        body = template[start: template.index("\nEOF\n", start)]
        self.assertIn("{{ sing_box_clash_api_secret_path | default('/etc/sing-box/clash-api.secret') }}", body)

    def test_self_heal_reruns_a_failed_collector(self) -> None:
        template = (ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2").read_text(encoding="utf-8")
        start = template.index("classify_unit() {")
        body = template[start: template.index("\n}\n", start)]
        self.assertRegex(body, r"kalimera-proxy-stats\.service\)\n(?:\s*#.*\n)*\s*plan_action=\"unit_rerun:\$1\"")

    def test_health_has_no_check_that_depends_on_the_collector(self) -> None:
        # awg-health --strict идёт в конце deploy: статистика не должна его останавливать.
        health = (ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2").read_text(encoding="utf-8")
        self.assertNotIn("kalimera-proxy-stats", health)
        self.assertNotIn("clash", health)

    def test_shared_ui_block_is_copied_verbatim(self) -> None:
        start, end = "# >>> kalimera-ui", "# <<< kalimera-ui"

        def block(path: Path) -> str:
            text = path.read_text(encoding="utf-8")
            self.assertEqual((text.count(start), text.count(end)), (1, 1), path)
            return text[text.index(start): text.index(end) + len(end)]

        self.assertEqual(block(PROGRAM), block(ROOT / "scripts" / "lib" / "deploy_progress.py"))

    def test_docs_describe_the_command(self) -> None:
        doc = (ROOT / "docs" / "proxy-traffic.md").read_text(encoding="utf-8")
        for needle in ("ru-proxy traffic", "--hosts", "--top", "clash_api", "sniff", "/run/kalimera-proxy-stats",
                       "kalimera-proxy-stats.service", "не распределено"):
            self.assertIn(needle, doc)


if __name__ == "__main__":
    unittest.main()
