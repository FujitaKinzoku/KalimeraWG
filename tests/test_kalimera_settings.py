"""kalimera-settings: что действует на сервере и откуда взято значение.

Требование владельца: многие настройки оператор меняет командой на самом сервере,
и локальное значение молча действует вместо записанного в конфигурации каскада.
Нужен явный порядок слоёв (выпуск, каскад, роль, сервер, локальное изменение),
команда, которая показывает действующее значение и его источник, и проверка,
которая делает скрытые локальные изменения видимыми.

Роль settings записывает на сервер, что задаёт конфигурация (файл настроек), и
ставит программу kalimera-settings. Здесь программа отрендерена из шаблона и
работает с файлами во временном каталоге; ответы systemctl и
awg-managed-integrity подставные, а запуск программ и чтение файлов проверяются и
настоящими. Файл настроек собирает сам шаблон роли: чистым Jinja2 с тремя
частями Ansible и настоящим ansible-playbook на копии роли.

Главное правило программы: она не утверждает того, чего не прочитала. Поэтому у
многих проверок есть пара «известно» и «не прочитано».
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
ROLE = ROOT / "roles" / "settings"
TEMPLATE = ROLE / "templates" / "kalimera-settings.py.j2"
MANIFEST_TEMPLATE = ROLE / "templates" / "settings.json.j2"
TASKS = ROLE / "tasks" / "main.yml"
RESOLVER = ROOT / "scripts" / "lib" / "settings_layers.py"
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
REGISTRY = DEFAULTS["settings_registry"]
LOCAL_ONLY = DEFAULTS["settings_local_only"]
KEYS = [item["key"] for item in REGISTRY]
ROLES = ("entry", "exit", "front")

KEEP = "сохранится"
REVERT = "следующий deploy вернёт значение конфигурации"
UNREAD = "не прочитано"
NOT_RECORDED = "что задаёт конфигурация, не записано: на ENTRY kalimera-deploy --resume"
US = "\x1f"
# Имя входа и пароль российского прокси лежат в том же файле, что его адрес.
SECRET_USER = "package-281474-SECRETUSER"
SECRET_PASSWORD = "Pa55-SECRETPASSWORD"
DOT_PAIR = "162.254.86.13 (vno01.dnscry.pt), 185.95.218.43 (dns.digitale-gesellschaft.ch)"

# Что получают серверы от конфигурации: значения переменных, как их вычисляет Ansible.
VARIABLES = {
    "entry_dns_dot_upstreams_resolved": [
        {"address": "162.254.86.13", "tls_name": "vno01.dnscry.pt"},
        {"address": "185.95.218.43", "tls_name": "dns.digitale-gesellschaft.ch"},
    ],
    "entry_dns_doh_server": "77.88.8.8",
    "entry_dns_doh_tls_name": "common.dot.dns.yandex.net",
    "entry_dns_doh_path": "/dns-query",
    "entry_proxy_server": "proxy.example.invalid",
    # Число из шаблона Ansible приходит строкой.
    "entry_proxy_port": "1337",
    "entry_soax_server": "old.example.invalid",
    "entry_soax_port": 5000,
    "entry_ru_proxy_enabled": True,
    "reality_fallback_dest": "yandex.ru",
    "reality_fallback_dest_port": 443,
    "entry_mobile_client_enabled": False,
    "entry_legacy_client_enabled": False,
    "awg_auto_reboot_enabled": True,
    "awg_self_heal_enabled": True,
    "domain_watch_enabled": True,
    "exit_warp_enabled": True,
}
# В каком слое задана каждая переменная подставного inventory.
PLACED = {
    "entry_dot_upstreams": "role",
    "entry_dns_doh_server": "role",
    "entry_dns_doh_tls_name": "role",
    "entry_dns_doh_path": "role",
    "entry_proxy_server": "role",
    "entry_proxy_port": "role",
    "entry_ru_proxy_enabled": "role",
    "reality_fallback_dest": "default",
    "reality_fallback_dest_port": "default",
    "entry_mobile_client_enabled": "role",
    "entry_legacy_client_enabled": "default",
    "awg_auto_reboot_enabled": "cascade",
    "awg_self_heal_enabled": "default",
    "domain_watch_enabled": "default",
    "exit_warp_enabled": "cascade",
}
DEFAULT = object()


def boolean(value: object) -> bool:
    return value is True or str(value).strip().lower() in ("true", "yes", "1", "on")


def environment() -> jinja2.Environment:
    """Jinja2 с фильтрами Ansible, которыми пользуются шаблоны роли."""
    result = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True)
    result.filters["to_json"] = lambda value: json.dumps(value, ensure_ascii=False)
    result.filters["bool"] = boolean
    result.filters["combine"] = lambda left, right: {**left, **right}
    result.filters["to_nice_json"] = lambda value, indent=4, ensure_ascii=True: json.dumps(
        value, indent=indent, sort_keys=True, ensure_ascii=ensure_ascii)
    return result


def render(role: str, features: dict, paths: dict, units: dict, manifest: Path, integrity: Path) -> str:
    return environment().from_string(TEMPLATE.read_text(encoding="utf-8")).render(
        awg_node_role=role, settings_manifest_path=str(manifest), settings_integrity_path=str(integrity),
        settings_paths=paths, settings_units=units, settings_features=features,
        settings_registry=REGISTRY, settings_local_only=LOCAL_ONLY)


def layers_answer(role: str = "entry", **changes: object) -> dict:
    """Ответ settings_layers.py --host ... --json: слой и файл каждой переменной."""
    files = {"host": f"host_vars/{role}-managed.yml", "role": f"group_vars/{role}.yml",
             "cascade": "group_vars/all/main.yml", "default": "roles/x/defaults/main.yml", "unset": ""}
    settings = {}
    for name, layer in {**PLACED, **changes}.items():
        record = layer if isinstance(layer, dict) else {"layer": layer}
        record = {"file": files[record["layer"]], "defined": record["layer"] in ("host", "role", "cascade"),
                  "secret": False, **record}
        settings[name] = record
    return {"host": f"{role}-managed", "title": role.upper(), "settings": settings, "encrypted": []}


def render_manifest(role: str, features: dict, variables: dict, layers: object = None, record: bool = True) -> str:
    """Файл настроек из шаблона роли; вместо Ansible - словарь переменных."""
    engine = environment()

    def lookup(plugin: str, name: str, default: object = None) -> object:
        assert plugin == "ansible.builtin.vars", plugin
        # У настоящего lookup значение по умолчанию None - это «значения нет».
        assert default is not None
        return variables.get(name, default)

    engine.globals["lookup"] = lookup
    values = {"awg_node_role": role, "settings_registry": REGISTRY, "settings_features": features,
              "settings_unset_mark": DEFAULTS["settings_unset_mark"], "settings_record_values": record}
    if layers is not None:
        values["settings_layers_data"] = layers
    return engine.from_string(MANIFEST_TEMPLATE.read_text(encoding="utf-8")).render(**values)


def plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def flat(text: str) -> str:
    """Экран одной строкой: пояснение под таблицей переносится по ширине."""
    return " ".join(plain(text).split())


class Server:
    """Отрендеренная программа на сервере из временного каталога."""

    def __init__(self, role: str = "entry", **features: bool) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.role = role
        # Включены все функции каскада, кроме автонастройки SOAX: при ней вместо
        # адреса прокси показан прежний вход; и кроме выбора самого быстрого пути:
        # при нём обычный путь показывает другая строка.
        self.features = {
            name: name not in ("soax_auto", "fastest_path") for name in DEFAULTS["settings_features"]
        }
        self.features.update(features)
        self.paths = {name: str(self.root / "state" / name) for name in DEFAULTS["settings_paths"]}
        self.units = {"mobile": "awg-quick@awg-mobile.service", "old": "awg-quick@awg-old.service",
                      "self_heal": "awg-self-heal.timer"}
        self.manifest_path = self.root / "kalimera" / "settings.json"
        self.integrity = self.root / "awg-managed-integrity"
        self.script("exit 0")
        self.ns: dict = {"__name__": "kalimera_settings_under_test"}
        source = render(role, self.features, self.paths, self.units, self.manifest_path, self.integrity)
        exec(compile(source, "kalimera-settings", "exec"), self.ns)
        self.real_run = self.ns["run"]
        self.ns["run"] = self.run
        # Модули с автозапуском; ответ systemctl о модуле можно подменить целиком.
        self.enabled: set = set()
        self.unit_answers: dict = {}
        self.integrity_answer: object = subprocess.CompletedProcess([], 0, "", "")
        self.calls: list = []

    def run(self, argv: list, timeout: float = 5, env: dict | None = None):
        self.calls.append({"argv": argv, "timeout": timeout, "env": env})
        if argv[:2] == ["systemctl", "is-enabled"]:
            unit = argv[2]
            if unit in self.unit_answers:
                return self.unit_answers[unit]
            if unit in self.enabled:
                return subprocess.CompletedProcess(argv, 0, "enabled\n", "")
            return subprocess.CompletedProcess(argv, 1, "disabled\n", "")
        if argv == [str(self.integrity), "check"]:
            return self.integrity_answer
        raise AssertionError(f"неожиданный запуск: {argv}")

    def script(self, body: str) -> None:
        """Подставная awg-managed-integrity."""
        self.integrity.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        self.integrity.chmod(0o755)

    def write(self, name: str, text: str = "") -> Path:
        path = Path(self.paths[name])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def write_json(self, name: str, data: object) -> Path:
        return self.write(name, json.dumps(data))

    def deploy(self, layers: object = DEFAULT, record: bool = True, **variables: object) -> dict:
        """Записать файл настроек так, как его записывает роль; None - переменной нет."""
        values = {**VARIABLES, **variables}
        values = {name: value for name, value in values.items() if value is not None}
        found = layers_answer(self.role) if layers is DEFAULT else layers
        text = render_manifest(self.role, self.features, values, found, record)
        self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
        self.manifest_path.write_text(text, encoding="utf-8")
        return json.loads(text)

    def document(self) -> dict:
        return self.ns["collect"]()

    def rows(self) -> dict:
        return {row["key"]: row for row in self.document()["settings"]}

    def row(self, key: str) -> dict:
        return self.rows()[key]

    def screen(self, fancy: bool = False, width: int = 100) -> str:
        ui = self.ns["KalimeraUi"](io.StringIO(), fancy=fancy, width=width)
        return "\n".join(self.ns["screen"](ui, self.document()))

    def main(self, *arguments: str, euid: int = 0, style: str = "plain") -> tuple:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(os, "geteuid", lambda: euid), \
                mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": style, "COLUMNS": "100"}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.ns["main"](list(arguments))
        return code, out.getvalue(), err.getvalue()

    def report(self) -> list:
        code, out, err = self.main("--report")
        assert (code, err) == (0, ""), (code, err)
        assert out.endswith("\n") and out.count("\n") == 1, out
        return out[:-1].split(US)


class SettingsCase(unittest.TestCase):
    def server(self, role: str = "entry", deploy: bool = True, **features: bool) -> Server:
        server = Server(role, **features)
        self.addCleanup(server.directory.cleanup)
        if deploy:
            server.deploy()
        return server


# Каждая настройка списка: на каком сервере она есть, что действует без локального
# изменения и каким слоем это задано, как появляется локальное изменение и что
# тогда показано.
CASES = {
    "dot": {
        "role": "entry", "config": DOT_PAIR, "layer": "role",
        "change": lambda s: s.write_json("dot_override", {"upstreams": [{"address": "9.9.9.9", "tls_name": "dns.quad9.net"}]}),
        "effective": "9.9.9.9 (dns.quad9.net)", "command": "dot-switch custom", "back": "dot-switch reset",
    },
    "doh": {
        "role": "entry", "config": "77.88.8.8/dns-query (TLS: common.dot.dns.yandex.net)", "layer": "role",
        "change": lambda s: s.write_json("doh_override", {"server": "1.1.1.1", "server_port": 443,
                                                          "tls_name": "one.one.one.one", "path": "/dns-query"}),
        "effective": "1.1.1.1/dns-query (TLS: one.one.one.one)", "command": "doh-switch custom", "back": "doh-switch reset",
    },
    "proxy_address": {
        "role": "entry", "config": "proxy.example.invalid:1337", "layer": "role",
        "change": lambda s: s.write_json("proxy_override", {"server": "gate.example.invalid", "server_port": 9000,
                                                            "username": SECRET_USER, "password": SECRET_PASSWORD}),
        "effective": "gate.example.invalid:9000", "command": "ru-proxy-set",
        "back": "ru-proxy-set reset, затем на ENTRY kalimera-deploy --resume",
    },
    "proxy_previous": {
        "role": "entry", "features": {"soax_auto": True}, "config": "proxy.example.invalid:1337", "layer": "role",
        "change": lambda s: s.write_json("proxy_override", {"server": "gate.example.invalid", "server_port": 9000,
                                                            "username": SECRET_USER, "password": SECRET_PASSWORD}),
        "effective": "gate.example.invalid:9000", "command": "ru-proxy-set", "back": "ru-proxy-set reset",
    },
    "ru_proxy": {
        "role": "entry", "config": "включён", "layer": "role",
        "change": lambda s: s.write("proxy_manual_off"),
        "effective": "выключен", "command": "ru-proxy off", "back": "ru-proxy on",
    },
    "reality_dest": {
        "role": "entry", "config": "yandex.ru:443", "layer": "default",
        "change": lambda s: s.write_json("reality_override", {"dest": "vk.com", "dest_port": 443}),
        "effective": "vk.com:443", "command": "reality-dest-switch set", "back": None,
    },
    # У интерфейсов mobile и old локальное изменение - только «в конфигурации
    # включён, на сервере выключен»: обратное - обычный ход работы (UsualStateTests).
    "mobile": {
        "role": "entry", "config": "включён", "layer": "role",
        "variables": {"entry_mobile_client_enabled": True},
        "prepare": lambda s: s.enabled.add(s.units["mobile"]),
        "change": lambda s: s.enabled.discard(s.units["mobile"]),
        "effective": "выключен", "command": "awg-mobile off", "back": "awg-mobile on", "after": REVERT,
    },
    "old": {
        "role": "entry", "config": "включён", "layer": "default",
        "variables": {"entry_legacy_client_enabled": True},
        "prepare": lambda s: s.enabled.add(s.units["old"]),
        "change": lambda s: s.enabled.discard(s.units["old"]),
        "effective": "выключен", "command": "awg-old off", "back": "awg-old on", "after": REVERT,
    },
    "exit_path_mode": {
        "role": "entry", "config": "автоматический", "layer": "default",
        "change": lambda s: s.write("exit_path_mode", "standby\n"),
        "effective": "закреплён: EXIT резервный", "command": "exit-path use standby", "back": "exit-path auto",
    },
    "exit_path_prefer": {
        "role": "entry", "config": "EXIT основной", "layer": "default",
        "change": lambda s: s.write("exit_path_prefer", "standby\n"),
        "effective": "EXIT резервный", "command": "exit-path prefer standby", "back": "exit-path prefer primary",
    },
    # Выбор самого быстрого пути в настройках deploy: локальное изменение -
    # постоянный путь, названный командой exit-path prefer.
    "exit_path_prefer_fastest": {
        "role": "entry", "features": {"fastest_path": True}, "config": "самый быстрый путь", "layer": "default",
        "change": lambda s: s.write("exit_path_prefer", "standby\n"),
        "effective": "EXIT резервный", "command": "exit-path prefer standby", "back": "exit-path prefer auto",
    },
    "exit_path_warp": {
        "role": "entry", "config": "советует", "layer": "default",
        "change": lambda s: s.write("exit_path_warp", "act\n"),
        "effective": "переводит трафик сам", "command": "exit-path warp act", "back": "exit-path warp advise",
    },
    "auto_reboot": {
        "role": "entry", "config": "включена", "layer": "cascade",
        "change": lambda s: s.write("auto_reboot_off", "2027-01-15 08:00:00 UTC\n"),
        "effective": "выключена", "command": "cascade-reboot auto off", "back": "cascade-reboot auto on",
    },
    "self_heal": {
        "role": "front", "config": "включено", "layer": "default",
        "change": lambda s: s.write("self_heal_off"),
        "effective": "выключено", "command": "self-heal off", "back": "self-heal on",
    },
    "domain_watch": {
        "role": "entry", "config": "включено", "layer": "default",
        "change": lambda s: s.write("domain_watch_off"),
        "effective": "выключено", "command": "kalimera-domains off", "back": "kalimera-domains on",
    },
    "domain_watch_mode": {
        "role": "entry", "config": "советует", "layer": "default",
        "change": lambda s: s.write("domain_watch_mode", "act\n"),
        "effective": "заменяет сама", "command": "kalimera-domains act", "back": "kalimera-domains advise",
    },
    "exit_warp": {
        "role": "exit", "config": "включён", "layer": "cascade",
        "change": lambda s: s.write("warp_operator", "off\n"),
        "effective": "выключен", "command": "exit-warp off", "back": "exit-warp on",
    },
    "warp_transport": {
        "role": "exit", "config": "выбирается автоматически", "layer": "default",
        "change": lambda s: s.write("warp_transport_pin", "masque\n"),
        "effective": "закреплён: MASQUE", "command": "exit-warp transport masque", "back": "exit-warp transport auto",
    },
    "warp_account": {
        "role": "exit", "config": "Zero Trust, по настройкам deploy", "layer": "default",
        "change": lambda s: s.write("warp_account_pin", "consumer\n"),
        "effective": "выбрана: обычная регистрация WARP", "command": "exit-warp account consumer",
        "back": "exit-warp account auto",
    },
}


class RegistryTests(SettingsCase):
    """Каждая настройка списка: без локального изменения и с ним, на своём сервере и на чужом."""

    def case_server(self, case: dict) -> Server:
        """Сервер настройки: её функции каскада, значения конфигурации и исходное состояние."""
        server = self.server(case["role"], deploy=False, **case.get("features", {}))
        server.deploy(**case.get("variables", {}))
        case.get("prepare", lambda _server: None)(server)
        return server

    def test_every_setting_of_the_list_has_a_case(self) -> None:
        self.assertEqual(sorted(CASES), sorted(KEYS))
        self.assertEqual(len(set(KEYS)), len(KEYS))

    def test_without_a_local_change_the_configuration_is_in_force(self) -> None:
        for key, case in CASES.items():
            with self.subTest(setting=key):
                server = self.case_server(case)
                row = server.row(key)
                self.assertEqual((row["effective"], row["config"]), (case["config"], case["config"]))
                self.assertEqual((row["source"], row["layer"]), (case["layer"], case["layer"]))
                self.assertEqual((row["differs"], row["level"]), (False, "OK"))
                self.assertEqual((row["after_deploy"], row["command"], row["back"]), (None, None, None))

    def test_local_change_is_in_force_and_names_the_way_back(self) -> None:
        for key, case in CASES.items():
            with self.subTest(setting=key):
                server = self.case_server(case)
                case["change"](server)
                row = server.row(key)
                self.assertEqual((row["effective"], row["source"]), (case["effective"], "local"))
                # Слой и значение конфигурации остаются названы: видно, что именно перекрыто.
                self.assertEqual((row["config"], row["layer"]), (case["config"], case["layer"]))
                self.assertEqual((row["command"], row["back"]), (case["command"], case["back"]))
                # Почти все локальные значения deploy сохраняет; те, что вернёт, - замечание.
                after = case.get("after", KEEP)
                self.assertEqual((row["differs"], row["after_deploy"], row["level"]),
                                 (True, after, "WARN" if after == REVERT else "INFO"))
                # Остальные настройки сервера локальное изменение одной не затрагивает.
                others = [other for other in server.rows().values() if other["key"] != key]
                self.assertEqual({other["source"] for other in others} & {"local", "unknown"}, set())
                document = server.document()
                self.assertEqual(document["changed"], 1)
                if after == REVERT:
                    self.assertEqual((document["verdict"]["level"], document["verdict"]["text"]), ("WARN", f"{REVERT}: 1"))
                else:
                    self.assertEqual((document["verdict"]["level"], document["verdict"]["text"]), (
                        "INFO", "локально изменено: 1 — эти значения действуют вместо конфигурации"))

    def test_setting_is_absent_on_a_server_of_another_role(self) -> None:
        for item in REGISTRY:
            for role in ROLES:
                with self.subTest(setting=item["key"], role=role):
                    features = CASES[item["key"]].get("features", {})
                    self.assertEqual(item["key"] in self.server(role, **features).rows(), role in item["roles"])

    def test_setting_is_absent_without_the_function_it_belongs_to(self) -> None:
        for item in REGISTRY:
            role = CASES[item["key"]]["role"]
            base = CASES[item["key"]].get("features", {})
            for name in item.get("needs", []):
                with self.subTest(setting=item["key"], without=name):
                    self.assertNotIn(item["key"], self.server(role, **{**base, name: False}).rows())
            for name in item.get("without", []):
                with self.subTest(setting=item["key"], with_function=name):
                    self.assertNotIn(item["key"], self.server(role, **{**base, name: True}).rows())

    def test_each_role_shows_its_own_settings_in_the_order_of_the_list(self) -> None:
        self.assertEqual(list(self.server("entry").rows()), [
            "dot", "doh", "proxy_address", "ru_proxy", "reality_dest", "mobile", "old", "exit_path_mode",
            "exit_path_prefer", "exit_path_warp", "auto_reboot", "self_heal", "domain_watch",
            "domain_watch_mode"])
        self.assertEqual(list(self.server("exit").rows()), ["self_heal", "exit_warp", "warp_transport", "warp_account"])
        # Выбор учётной записи WireGuard есть только с Zero Trust.
        self.assertNotIn("warp_account", self.server("exit", warp_zero_trust=False).rows())
        self.assertEqual(list(self.server("front").rows()), ["self_heal"])
        # При автонастройке SOAX файл переопределения хранит прежний вход, а не действующий адрес.
        soax = list(self.server("entry", soax_auto=True).rows())
        self.assertIn("proxy_previous", soax)
        self.assertNotIn("proxy_address", soax)

    def test_other_local_states_of_the_same_settings(self) -> None:
        entry = self.server("entry")
        entry.write("exit_path_mode", "primary\n")
        row = entry.row("exit_path_mode")
        self.assertEqual((row["effective"], row["command"]), ("закреплён: EXIT основной", "exit-path use primary"))
        # Неудачная перезагрузка останавливает автоматику сама; команда выключения главнее.
        entry.write("auto_reboot_blocked", "2027-01-15 08:00:00 UTC: EXIT не вернулся\n")
        row = entry.row("auto_reboot")
        self.assertEqual((row["effective"], row["source"], row["back"]),
                         ("остановлена после неудачи", "local", "cascade-reboot auto on"))
        entry.write("auto_reboot_off")
        self.assertEqual(entry.row("auto_reboot")["effective"], "выключена")
        exit_server = self.server("exit")
        exit_server.write("warp_transport_pin", "wireguard\n")
        row = exit_server.row("warp_transport")
        self.assertEqual((row["effective"], row["command"]), ("закреплён: WireGuard", "exit-warp transport wireguard"))

    def test_file_content_the_cascade_programs_ignore_is_not_a_local_change(self) -> None:
        # Переключатель путей читает неизвестное слово как автоматический выбор,
        # prefer primary - как обычный путь по умолчанию, сторож WARP выключен
        # только словом off, а пустой словарь роль переопределением не считает.
        entry = self.server("entry")
        entry.write("exit_path_mode", "sideways\n")
        entry.write("exit_path_prefer", "primary\n")
        entry.write_json("dot_override", {})
        exit_server = self.server("exit")
        exit_server.write("warp_operator", "on\n")
        exit_server.write("warp_transport_pin", "quic\n")
        for server in (entry, exit_server):
            self.assertEqual(server.document()["changed"], 0)
            self.assertEqual(server.document()["verdict"]["level"], "OK")

    def test_choice_of_the_fastest_path_is_shown_in_both_modes(self) -> None:
        # Обычный путь и резерв в настройках deploy: prefer auto - локальное изменение.
        plain = self.server("entry")
        plain.write("exit_path_prefer", "auto\n")
        row = plain.row("exit_path_prefer")
        self.assertEqual((row["source"], row["after_deploy"]), ("local", KEEP))
        self.assertIn("самый быстрый путь", json.dumps(row, ensure_ascii=False))
        # Самый быстрый путь в настройках deploy: строка своя, prefer primary - изменение.
        fast = self.server("entry", fastest_path=True)
        self.assertNotIn("exit_path_prefer", fast.rows())
        self.assertEqual(fast.document()["changed"], 0)
        fast.write("exit_path_prefer", "primary\n")
        row = fast.row("exit_path_prefer_fastest")
        self.assertEqual(row["source"], "local")
        self.assertIn("exit-path prefer auto", json.dumps(row, ensure_ascii=False))

    def test_local_value_equal_to_the_configuration_is_still_local(self) -> None:
        server = self.server("entry")
        server.write_json("dot_override", {"upstreams": VARIABLES["entry_dns_dot_upstreams_resolved"]})
        server.write_json("proxy_override", {"server": "proxy.example.invalid", "server_port": 1337})
        for key in ("dot", "proxy_address"):
            row = server.row(key)
            self.assertEqual((row["source"], row["differs"], row["after_deploy"]), ("local", False, KEEP))
        self.assertEqual(server.document()["changed"], 2)
        text = flat(server.screen())
        self.assertIn("локально, совпадает с конфигурацией (слой «роль», group_vars/entry.yml)", text)
        self.assertIn("локально изменено: 2 — эти значения действуют вместо конфигурации", text)
        # Отметка выключения при настройке, выключенной и в конфигурации.
        front = self.server("front", deploy=False)
        front.deploy(awg_self_heal_enabled=False)
        front.write("self_heal_off")
        row = front.row("self_heal")
        self.assertEqual((row["effective"], row["source"], row["differs"]), ("выключено", "local", False))

    def test_doh_port_other_than_443_is_shown(self) -> None:
        server = self.server("entry")
        server.write_json("doh_override", {"server": "1.1.1.1", "server_port": 8443, "tls_name": "one.one.one.one",
                                           "path": "/dns-query"})
        self.assertEqual(server.row("doh")["effective"], "1.1.1.1/dns-query (TLS: one.one.one.one), порт 8443")
        # Отличие только в имени TLS - тоже отличие.
        server.write_json("doh_override", {"server": "77.88.8.8", "server_port": 443, "tls_name": "dns.example.invalid",
                                           "path": "/dns-query"})
        self.assertIs(server.row("doh")["differs"], True)

    def test_previous_names_of_the_proxy_variables_are_used(self) -> None:
        server = self.server("entry", deploy=False)
        server.deploy(entry_proxy_server=None, entry_proxy_port=None)
        self.assertEqual(server.row("proxy_address")["effective"], "old.example.invalid:5000")


class RevertTests(SettingsCase):
    """Локальное состояние, которое следующий deploy вернёт к конфигурации."""

    def test_mobile_switched_off_on_the_server_is_switched_on_by_the_next_deploy(self) -> None:
        server = self.server("entry", deploy=False)
        server.deploy(entry_mobile_client_enabled=True)
        row = server.row("mobile")
        self.assertEqual((row["effective"], row["config"], row["source"]), ("выключен", "включён", "local"))
        self.assertEqual((row["after_deploy"], row["level"], row["differs"]), (REVERT, "WARN", True))
        self.assertEqual((row["command"], row["back"]), ("awg-mobile off", "awg-mobile on"))
        document = server.document()
        self.assertEqual(document["verdict"]["level"], "WARN")
        self.assertEqual(document["verdict"]["text"], f"{REVERT}: 1")
        self.assertEqual(document["verdict"]["details"], [
            f"Интерфейс mobile: выключен - {REVERT}; вернуть сейчас: awg-mobile on",
            "локально изменено: 1 — эти значения действуют вместо конфигурации"])
        text = flat(server.screen())
        self.assertRegex(text, r"Интерфейс mobile выключен [!●] локально: awg-mobile ")
        self.assertIn("в конфигурации: включён (слой «роль», group_vars/entry.yml) · изменено: awg-mobile off · "
                      f"вернуть: awg-mobile on · {REVERT}", text)
        self.assertEqual(server.report(), ["WARN", "настройки сервера", f"{REVERT}: интерфейс mobile выключен",
                                           "kalimera-settings"])
        # Включённый в конфигурации и на сервере - обычное состояние.
        server.enabled.add(server.units["mobile"])
        row = server.row("mobile")
        self.assertEqual((row["effective"], row["source"], row["level"]), ("включён", "role", "OK"))

    def test_old_is_switched_on_by_deploy_only_when_deploy_owns_the_interfaces(self) -> None:
        for owned, after, level in ((True, REVERT, "WARN"), (False, KEEP, "INFO")):
            with self.subTest(awg_configs=owned):
                server = self.server("entry", deploy=False, awg_configs=owned)
                server.deploy(entry_legacy_client_enabled=True)
                row = server.row("old")
                self.assertEqual((row["effective"], row["source"]), ("выключен", "local"))
                self.assertEqual((row["after_deploy"], row["level"]), (after, level))

    def test_self_heal_switched_on_against_the_configuration_is_switched_off_by_the_next_deploy(self) -> None:
        server = self.server("exit", deploy=False)
        server.deploy(awg_self_heal_enabled=False)
        self.assertEqual((server.row("self_heal")["effective"], server.row("self_heal")["source"]),
                         ("выключено", "default"))
        # self-heal on включает таймер и при выключенной настройке.
        server.enabled.add(server.units["self_heal"])
        row = server.row("self_heal")
        self.assertEqual((row["effective"], row["source"], row["command"], row["back"]),
                         ("включено", "local", "self-heal on", "self-heal off"))
        self.assertEqual((row["after_deploy"], row["level"]), (REVERT, "WARN"))
        # При включённой настройке таймер не спрашивается вовсе.
        server.deploy()
        server.calls.clear()
        self.assertEqual(server.row("self_heal")["source"], "default")
        self.assertEqual([call for call in server.calls if call["argv"][0] == "systemctl"], [])


class UsualStateTests(SettingsCase):
    """Интерфейс mobile или old, включённый на сервере, - обычный ход работы, а не изменение.

    Признаки entry_mobile_client_enabled и entry_legacy_client_enabled нужны только
    первому deploy: установщик сбрасывает их, а интерфейс включает vpn-user, когда
    появляется клиент этого типа. Поэтому «в конфигурации выключен, на сервере
    включён» - состояние каждого исправного ENTRY с такими клиентами.
    """

    USUAL = {"mobile": "включён на сервере: есть клиенты этого типа (vpn-user) или команда awg-mobile on",
             "old": "включён на сервере: есть клиенты этого типа (vpn-user) или команда awg-old on"}

    def healthy(self) -> Server:
        server = self.server("entry")
        server.enabled.update((server.units["mobile"], server.units["old"]))
        return server

    def test_row_has_a_neutral_source_and_is_not_counted(self) -> None:
        server = self.healthy()
        rows = server.rows()
        for key, note in self.USUAL.items():
            with self.subTest(setting=key):
                row = rows[key]
                self.assertEqual((row["effective"], row["source"], row["config"]), ("включён", "server", "выключен"))
                self.assertEqual((row["differs"], row["level"]), (False, "OK"))
                self.assertEqual((row["after_deploy"], row["command"], row["back"]), (None, None, None))
                self.assertEqual(row["note"], note)
        # Слой конфигурации остаётся назван: видно, где записан признак.
        self.assertEqual((rows["mobile"]["layer"], rows["mobile"]["file"]), ("role", "group_vars/entry.yml"))
        document = server.document()
        self.assertEqual(document["changed"], 0)
        self.assertEqual(document["verdict"], {
            "level": "OK", "text": "локальных изменений нет: действует конфигурация каскада", "details": []})

    def test_healthy_entry_gives_no_permanent_line_in_the_cascade_report(self) -> None:
        self.assertEqual(self.healthy().report(), ["OK", "настройки сервера", "совпадают с конфигурацией каскада", ""])
        # Рядом с настоящим локальным изменением обычное состояние тоже не названо.
        server = self.healthy()
        server.write("proxy_manual_off")
        self.assertEqual(server.report(), [
            "OK", "настройки сервера",
            "локально изменено: российский прокси выключен — действуют вместо конфигурации", "kalimera-settings"])
        self.assertEqual(server.document()["changed"], 1)

    def test_screen_says_why_the_interface_is_on(self) -> None:
        server = self.healthy()
        text = flat(server.screen())
        self.assertIn(f"Интерфейс mobile включён на сервере {self.USUAL['mobile']} · в конфигурации: выключен "
                      "(слой «роль», group_vars/entry.yml)", text)
        self.assertIn(f"Интерфейс old включён на сервере {self.USUAL['old']} · в конфигурации: выключен "
                      "(слой «выпуск», roles/x/defaults/main.yml)", text)
        self.assertIn("OK локальных изменений нет: действует конфигурация каскада", text)
        # Это не локальное изменение: ни отметки, ни цвета, ни слов о возврате.
        fancy = server.screen(fancy=True)
        row = next(line for line in fancy.splitlines() if "Интерфейс mobile" in line)
        self.assertEqual(plain(row), row)
        self.assertNotIn("●", row)
        for word in ("локально", "вернуть", "после deploy", REVERT):
            self.assertNotIn(word, text)
        lines = server.main()[1].splitlines()
        self.assertIn("Интерфейс mobile: включён; источник: на сервере - есть клиенты этого типа (vpn-user) или команда "
                      "awg-mobile on; в конфигурации: выключен (слой «роль», group_vars/entry.yml)", lines)
        self.assertIn("Итог: OK локальных изменений нет: действует конфигурация каскада", lines)
        document = json.loads(server.main("--json")[1])
        row = next(row for row in document["settings"] if row["key"] == "old")
        self.assertEqual((row["source"], row["differs"], row["level"], row["note"]), ("server", False, "OK", self.USUAL["old"]))
        self.assertEqual(document["changed"], 0)

    def test_only_the_state_the_next_deploy_reverts_is_a_finding(self) -> None:
        # В конфигурации включён, на сервере выключен: следующий deploy включит снова.
        server = self.server("entry", deploy=False)
        server.deploy(entry_mobile_client_enabled=True, entry_legacy_client_enabled=True)
        rows = server.rows()
        for key in ("mobile", "old"):
            self.assertEqual((rows[key]["effective"], rows[key]["source"], rows[key]["after_deploy"], rows[key]["level"]),
                             ("выключен", "local", REVERT, "WARN"), key)
        self.assertEqual(server.document()["changed"], 2)
        self.assertEqual(server.report(), [
            "WARN", "настройки сервера", f"{REVERT}: интерфейс mobile выключен, интерфейс old выключен",
            "kalimera-settings"])
        # Включён и там, и там; выключен и там, и там - значение конфигурации, источник - её слой.
        server.enabled.update((server.units["mobile"], server.units["old"]))
        self.assertEqual({(row["effective"], row["source"]) for row in server.rows().values()
                          if row["key"] in ("mobile", "old")}, {("включён", "role"), ("включён", "default")})
        idle = self.server("entry")
        self.assertEqual({(row["effective"], row["source"]) for row in idle.rows().values()
                          if row["key"] in ("mobile", "old")}, {("выключен", "role"), ("выключен", "default")})


class UnreadTests(SettingsCase):
    """Чего программа не прочитала, того она не утверждает."""

    def test_malformed_override_file_is_not_read_as_unchanged(self) -> None:
        broken = {
            "dot": ("dot_override", ["{", "[]", '"text"', '{"upstreams": []}', '{"upstreams": "9.9.9.9"}',
                                     '{"upstreams": [{"address": "9.9.9.9"}]}', '{"upstreams": [["9.9.9.9", "x"]]}']),
            "doh": ("doh_override", ["nonsense", '{"server": "1.1.1.1"}', '{"server": 5, "tls_name": "a", "path": "/"}']),
            "proxy_address": ("proxy_override", ['{"server_port": 1}', '{"server": "a.example.invalid"}',
                                                 '{"server": "a.example.invalid", "server_port": "many"}',
                                                 '{"server": "a.example.invalid", "server_port": true}']),
            "reality_dest": ("reality_override", ['{"dest": ""}', "\x00\x01"]),
        }
        for key, (name, texts) in broken.items():
            for text in texts:
                with self.subTest(setting=key, text=text):
                    server = self.server("entry")
                    path = server.write(name, text)
                    row = server.row(key)
                    self.assertEqual((row["effective"], row["source"], row["level"]), (UNREAD, "unknown", "WARN"))
                    self.assertEqual((row["differs"], row["after_deploy"]), (None, None))
                    self.assertEqual(row["note"], f"файл {path} повреждён")
                    # Что задаёт конфигурация, известно и при нечитаемом локальном файле.
                    self.assertEqual(row["config"], CASES[key]["config"])
                    document = server.document()
                    self.assertEqual((document["changed"], document["verdict"]["level"]), (0, "WARN"))
                    self.assertEqual(document["verdict"]["text"], f"{UNREAD}: 1")

    def test_unreadable_file_is_not_read_as_absent(self) -> None:
        # Каталог на месте файла не читается ни от какого пользователя.
        for role, key, name in (("entry", "dot", "dot_override"), ("entry", "exit_path_mode", "exit_path_mode"),
                                ("exit", "exit_warp", "warp_operator")):
            with self.subTest(setting=key):
                server = self.server(role)
                Path(server.paths[name]).mkdir(parents=True)
                row = server.row(key)
                self.assertEqual((row["effective"], row["level"]), (UNREAD, "WARN"))
                self.assertEqual(row["note"], f"файл {server.paths[name]} не читается")
        # Файл не в UTF-8.
        server = self.server("entry")
        Path(server.write("exit_path_prefer")).write_bytes(b"\xff\xfe\x00standby")
        self.assertEqual(server.row("exit_path_prefer")["effective"], UNREAD)

    @unittest.skipIf(os.name == "nt", "нужны символические ссылки")
    def test_directory_behind_a_dead_link_is_not_read_as_empty(self) -> None:
        # Каталог переопределений при защите секретов - ссылка в tmpfs. После
        # перезагрузки, пока хранилище не открыто, ссылка никуда не ведёт: файлов
        # не видно, но это не значит, что локальных изменений нет.
        server = self.server("entry")
        state = server.root / "state"
        state.symlink_to(server.root / "runtime", target_is_directory=True)
        note = f"каталог {state} недоступен: зашифрованное хранилище сервера не открыто"
        rows = server.rows()
        for key in ("dot", "doh", "proxy_address", "ru_proxy", "reality_dest", "exit_path_mode", "auto_reboot"):
            self.assertEqual((rows[key]["effective"], rows[key]["level"], rows[key]["note"]), (UNREAD, "WARN", note), key)
        document = server.document()
        self.assertEqual((document["changed"], document["verdict"]["level"]), (0, "WARN"))
        self.assertEqual({row["count"] for row in document["local_only"]}, {None})
        self.assertEqual({row["note"] for row in document["local_only"]}, {note})
        self.assertEqual(server.report()[0], "WARN")
        self.assertNotIn("локальных изменений нет", server.screen())
        # Хранилище открыто, каталог пуст: теперь известно, что изменений нет.
        (server.root / "runtime").mkdir()
        self.assertEqual(server.document()["verdict"]["level"], "OK")
        self.assertEqual(server.report(), ["OK", "настройки сервера", "совпадают с конфигурацией каскада", ""])

    def test_mark_that_cannot_be_checked_is_not_read_as_absent(self) -> None:
        server = self.server("entry")
        denied = server.paths["proxy_manual_off"]
        real_stat = os.stat

        def guarded(path, *args, **kwargs):
            if str(path) == denied:
                raise PermissionError(13, "Permission denied")
            return real_stat(path, *args, **kwargs)

        with mock.patch.object(os, "stat", guarded):
            row = server.row("ru_proxy")
        self.assertEqual((row["effective"], row["level"], row["note"]), (UNREAD, "WARN", f"файл {denied} не читается"))
        # Отметка в каталоге, которого нет, - это «отметки нет».
        self.assertEqual(server.row("ru_proxy")["effective"], "включён")

    def test_systemd_that_does_not_answer_is_not_read_as_switched_off(self) -> None:
        server = self.server("entry")
        unit = server.units["mobile"]
        for answer, note in (
            (None, f"systemctl не ответил о модуле {unit}"),
            (subprocess.CompletedProcess([], 1, "", "Failed to connect to bus\n"), f"состояние модуля {unit} не определено"),
        ):
            with self.subTest(answer=answer):
                server.unit_answers[unit] = answer
                row = server.row("mobile")
                self.assertEqual((row["effective"], row["source"], row["level"], row["note"]),
                                 (UNREAD, "unknown", "WARN", note))
        # Модуля нет вовсе или он замаскирован: автозапуска нет.
        for word in ("not-found", "masked", "disabled"):
            server.unit_answers[unit] = subprocess.CompletedProcess([], 4, f"{word}\n", "")
            self.assertEqual(server.row("mobile")["effective"], "выключен")
        # Deploy судит по коду ответа: static и alias для него тоже «включён».
        server.unit_answers[unit] = subprocess.CompletedProcess([], 0, "static\n", "")
        self.assertEqual(server.row("mobile")["effective"], "включён")

    def test_unread_setting_is_named_on_the_screen_and_in_the_report(self) -> None:
        server = self.server("entry")
        path = server.write("dot_override", "{")
        text = flat(server.screen())
        self.assertRegex(text, r"DoT-серверы зарубежных зон не прочитано не определён ")
        self.assertIn(f"файл {path} повреждён · в конфигурации: {DOT_PAIR} (слой «роль», group_vars/entry.yml)", text)
        self.assertIn(f"WARN {UNREAD}: 1", text)
        self.assertEqual(server.document()["verdict"]["details"],
                         [f"DoT-серверы зарубежных зон: {UNREAD} - файл {path} повреждён"])
        self.assertIn("зарубежных зон: не прочитано - файл", text)
        self.assertNotIn("локальных изменений нет", text)
        self.assertEqual(server.report(), ["WARN", "настройки сервера", f"{UNREAD}: DoT-серверы зарубежных зон",
                                           "kalimera-settings"])


class ManifestTests(SettingsCase):
    """Файл настроек: его нет, в нём нет слоёв, в нём нет значения."""

    def test_without_the_file_local_states_are_still_shown(self) -> None:
        server = self.server("entry", deploy=False)
        server.write("proxy_manual_off")
        server.write_json("dot_override", {"upstreams": [{"address": "9.9.9.9", "tls_name": "dns.quad9.net"}]})
        server.enabled.add(server.units["mobile"])
        document = server.document()
        rows = {row["key"]: row for row in document["settings"]}
        self.assertIs(document["manifest"], False)
        # Локальное значение действует; отличается ли оно от конфигурации, неизвестно.
        for key, effective in (("ru_proxy", "выключен"), ("dot", "9.9.9.9 (dns.quad9.net)")):
            self.assertEqual((rows[key]["effective"], rows[key]["source"], rows[key]["differs"], rows[key]["config"]),
                             (effective, "local", None, None))
        # Автозапуск модуля прочитан, но чьё это решение, без конфигурации не сказать.
        self.assertEqual((rows["mobile"]["effective"], rows["mobile"]["source"]), ("включён", "unknown"))
        # Без локального изменения значение не выдумывается.
        self.assertEqual((rows["doh"]["effective"], rows["doh"]["source"], rows["doh"]["config"]),
                         ("задаёт конфигурация", "unknown", None))
        # Значение, которое задаёт сам выпуск, известно и без файла.
        self.assertEqual((rows["exit_path_mode"]["effective"], rows["exit_path_mode"]["source"]),
                         ("автоматический", "default"))
        self.assertEqual(document["changed"], 2)
        self.assertEqual(document["verdict"]["level"], "WARN")
        self.assertEqual(document["verdict"]["text"], "что задаёт конфигурация, не записано")
        text = flat(server.screen())
        self.assertIn(f"! {NOT_RECORDED}", text)
        self.assertRegex(text, r"DoH российских зон задаёт конфигурация не записано ")
        self.assertIn("в конфигурации: не записано · изменено: dot-switch custom · вернуть: dot-switch reset", text)
        self.assertEqual(server.report(), [
            "WARN", "настройки сервера",
            "что задаёт конфигурация, не записано; локально изменено: DoT-серверы, российский прокси выключен",
            "на ENTRY kalimera-deploy --resume; подробности: kalimera-settings"])

    def test_file_that_cannot_be_used_is_reported_and_not_trusted(self) -> None:
        server = self.server("entry")
        good = server.manifest_path.read_text(encoding="utf-8")
        document = json.loads(good)
        for text in ("{", "[]", json.dumps({**document, "schema": 2}), json.dumps({**document, "role": "exit"}),
                     json.dumps({**document, "settings": None})):
            with self.subTest(text=text[:40]):
                server.manifest_path.write_text(text, encoding="utf-8")
                result = server.document()
                self.assertIs(result["manifest"], False)
                self.assertEqual(result["verdict"]["level"], "WARN")
                self.assertEqual(result["verdict"]["details"], [
                    f"что задаёт конфигурация, не записано: файл {server.manifest_path} не прочитан; "
                    "на ENTRY kalimera-deploy --resume"])
                self.assertEqual(server.row("doh")["effective"], "задаёт конфигурация")
        # Каталог на месте файла.
        server.manifest_path.unlink()
        server.manifest_path.mkdir()
        self.assertIs(server.document()["manifest"], False)

    def test_without_layer_data_the_value_is_shown_and_the_source_is_not_invented(self) -> None:
        for layers in (None, {}, {"settings": "нет"}, "текст"):
            with self.subTest(layers=layers):
                server = self.server("entry", deploy=False)
                self.assertIsNone(server.deploy(layers=layers)["layers"])
                row = server.row("doh")
                self.assertEqual((row["effective"], row["source"], row["layer"], row["file"]),
                                 ("77.88.8.8/dns-query (TLS: common.dot.dns.yandex.net)", "unknown", None, None))
                # Настройка без переменной в конфигурации: её источник - выпуск.
                self.assertEqual(server.row("exit_path_prefer")["source"], "default")
                document = server.document()
                self.assertEqual((document["manifest"], document["verdict"]["level"]), (True, "OK"))
                self.assertRegex(flat(server.screen()), r"DoH российских зон 77\.88\.8\.8/dns-query не записано ")
        # Локальное значение без сведений о слое: слой в пояснении не назван.
        server.write("proxy_manual_off")
        self.assertIn("Российский прокси выключен · локально: ru-proxy в конфигурации: включён · изменено: ru-proxy off "
                      "· вернуть: ru-proxy on · после deploy: сохранится", flat(server.screen()))

    def test_layer_closest_to_the_server_names_the_source(self) -> None:
        server = self.server("entry", deploy=False)
        server.deploy(layers=layers_answer("entry", entry_dns_doh_path="host", awg_auto_reboot_enabled="unset"))
        row = server.row("doh")
        self.assertEqual((row["source"], row["file"]), ("host", "host_vars/entry-managed.yml"))
        self.assertEqual(server.row("auto_reboot")["source"], "unset")
        self.assertEqual((server.row("dot")["source"], server.row("dot")["file"]), ("role", "group_vars/entry.yml"))
        text = flat(server.screen())
        for fragment in ("DoH российских зон 77.88.8.8/dns-query сервер ", " включена не задано ",
                         "DoT-серверы зарубежных зон 162.254.86.13, 185.95.218.43 роль ",
                         "Сайт прикрытия REALITY yandex.ru:443 выпуск ", "Автоматическая перезагрузка включена "):
            self.assertIn(fragment, text)

    def test_value_the_role_does_not_see_is_the_release_default_and_not_invented(self) -> None:
        server = self.server("front", deploy=False)
        self.assertEqual(server.deploy(awg_self_heal_enabled=None)["settings"], {
            "self_heal": {"config": {"awg_self_heal_enabled": None}}})
        row = server.row("self_heal")
        self.assertEqual((row["effective"], row["config"], row["source"]),
                         ("значение выпуска по умолчанию", "значение выпуска по умолчанию", "default"))
        # Локальное выключение видно и без значения; отличается ли оно, неизвестно.
        server.write("self_heal_off")
        row = server.row("self_heal")
        self.assertEqual((row["effective"], row["source"], row["differs"]), ("выключено", "local", None))
        # Значение задано в inventory, но не вычислено, или слой неизвестен: это не
        # значение выпуска, и программа его так не называет.
        for layers in (layers_answer("front", awg_self_heal_enabled="cascade"), None):
            with self.subTest(layers=layers):
                other = self.server("front", deploy=False)
                other.deploy(layers=layers, awg_self_heal_enabled=None)
                row = other.row("self_heal")
                self.assertEqual((row["effective"], row["config"]), ("задаёт конфигурация", None))
                self.assertRegex(flat(other.screen()), r"Самовосстановление задаёт конфигурация (каскад|не записано) ")

    def test_secret_value_is_neither_written_nor_shown(self) -> None:
        server = self.server("entry", deploy=False)
        hidden = {"layer": "role", "secret": True}
        written = server.deploy(layers=layers_answer("entry", entry_proxy_server=hidden))
        self.assertEqual(written["settings"]["proxy_address"]["config"]["entry_proxy_server"], None)
        row = server.row("proxy_address")
        self.assertEqual((row["effective"], row["config"]), ("скрыто", "скрыто"))
        self.assertNotIn("proxy.example.invalid", json.dumps(server.document(), ensure_ascii=False))

    def test_template_and_program_cover_the_same_settings(self) -> None:
        names = list(DEFAULTS["settings_features"])
        variants = [dict.fromkeys(names, True), dict.fromkeys(names, False)]
        variants += [{**dict.fromkeys(names, True), name: False} for name in names]
        variants += [{**dict.fromkeys(names, False), name: True} for name in names]
        for role in ROLES:
            for features in variants:
                with self.subTest(role=role, features=features):
                    server = self.server(role, deploy=False, **features)
                    written = server.deploy()
                    self.assertEqual((written["schema"], written["role"]), (1, role))
                    self.assertEqual(sorted(written["settings"]), sorted(server.rows()))
                    for key, record in written["settings"].items():
                        item = REGISTRY[KEYS.index(key)]
                        self.assertEqual(list(record), ["config"])
                        self.assertEqual(sorted(record["config"]), sorted(item.get("config_vars", [])))

    def test_file_has_nothing_that_changes_between_identical_runs(self) -> None:
        server = self.server("entry", deploy=False)
        first = json.dumps(server.deploy(), sort_keys=True)
        self.assertEqual(json.dumps(server.deploy(), sort_keys=True), first)
        self.assertEqual(sorted(json.loads(first)), ["layers", "role", "schema", "settings"])
        template = MANIFEST_TEMPLATE.read_text(encoding="utf-8")
        for word in ("now(", "ansible_date_time", "ansible_facts.date_time", "epoch", "strftime", "random", "kalimera_revision"):
            self.assertNotIn(word, template)
        # Без вычисления значений (запись после неудачи) их в файле нет вовсе.
        self.assertIsNone(server.deploy(record=False)["settings"])


class SecrecyTests(SettingsCase):
    def test_proxy_login_and_password_never_leave_the_file(self) -> None:
        for features in ({}, {"soax_auto": True}):
            for content in (
                {"server": "gate.example.invalid", "server_port": 9000, "username": SECRET_USER, "password": SECRET_PASSWORD},
                # Повреждённый файл: причина названа без его содержимого.
                {"server_port": 9000, "username": SECRET_USER, "password": SECRET_PASSWORD},
                {"server": SECRET_USER, "server_port": SECRET_PASSWORD},
            ):
                with self.subTest(features=features, content=sorted(content)):
                    server = self.server("entry", **features)
                    server.write_json("proxy_override", content)
                    outputs = [server.screen(fancy=True), server.screen(fancy=False), server.main()[1],
                               server.main(style="fancy")[1], server.main("--json")[1], server.main("--report")[1],
                               json.dumps(server.document(), ensure_ascii=False, default=str)]
                    for index, text in enumerate(outputs):
                        self.assertTrue(text)
                        for secret in (SECRET_USER, SECRET_PASSWORD, "username", "password"):
                            if content.get("server") == SECRET_USER and secret == SECRET_USER:
                                # Адрес прокси секретом не является, чем бы он ни был.
                                continue
                            self.assertNotIn(secret, text, f"вывод {index}")
        # Действующий адрес при этом показан.
        server = self.server("entry")
        server.write_json("proxy_override", {"server": "gate.example.invalid", "server_port": 9000,
                                             "username": SECRET_USER, "password": SECRET_PASSWORD})
        self.assertIn("gate.example.invalid:9000", server.main()[1])

    def test_program_does_not_keep_names_of_secret_fields(self) -> None:
        source = TEMPLATE.read_text(encoding="utf-8")
        for word in ("username", "password", "vault_"):
            self.assertNotIn(word, source)
        for item in REGISTRY:
            for name in item.get("layer_vars", []) + item.get("config_vars", []) + item.get("fields", []):
                self.assertNotRegex(name, r"password|passwd|secret|token|private|psk|credential|username|vault")


class ReportTests(SettingsCase):
    """--report: одна строка для cascade-check, поля через US, как у self-heal --report."""

    def test_no_local_changes(self) -> None:
        for role in ROLES:
            self.assertEqual(self.server(role).report(),
                             ["OK", "настройки сервера", "совпадают с конфигурацией каскада", ""])

    def test_local_changes_that_stay_are_named_and_are_not_a_remark(self) -> None:
        server = self.server("entry")
        server.write_json("dot_override", {"upstreams": [{"address": "9.9.9.9", "tls_name": "dns.quad9.net"}]})
        server.write("proxy_manual_off")
        self.assertEqual(server.report(), [
            "OK", "настройки сервера",
            "локально изменено: DoT-серверы, российский прокси выключен — действуют вместо конфигурации",
            "kalimera-settings"])

    def test_remarks_come_first_and_the_rest_is_still_named(self) -> None:
        server = self.server("entry", deploy=False)
        server.deploy(entry_mobile_client_enabled=True)
        server.write("auto_reboot_off")
        server.write("doh_override", "{")
        self.assertEqual(server.report(), [
            "WARN", "настройки сервера",
            f"{REVERT}: интерфейс mobile выключен; {UNREAD}: DoH российских зон; "
            "локально изменено: автоматическая перезагрузка выключена",
            "kalimera-settings"])

    def test_line_has_exactly_four_fields_and_no_managed_files_check(self) -> None:
        server = self.server("entry")
        server.integrity_answer = subprocess.CompletedProcess([], 1, "/usr/local/sbin/awg-health: FAILED\n", "")
        fields = server.report()
        self.assertEqual(len(fields), 4)
        self.assertEqual(fields[0], "OK")
        self.assertEqual([call for call in server.calls if call["argv"][0] == str(server.integrity)], [])
        # Тем же разбором, что в cascade-check (check_self_heal): read с IFS=US.
        bash = shutil.which("bash")
        if bash is None or os.name == "nt":
            self.skipTest("нужен bash")
        server.write("proxy_manual_off")
        line = US.join(server.report())
        script = "IFS=$'\\x1f' read -r status label value hint <<<\"$1\" || true; printf '%s|%s|%s|%s' \"$status\" \"$label\" \"$value\" \"$hint\""
        parsed = subprocess.run([bash, "-c", script, "bash", line], capture_output=True, text=True, check=True).stdout
        self.assertEqual(parsed, "OK|настройки сервера|локально изменено: российский прокси выключен — действуют "
                                 "вместо конфигурации|kalimera-settings")

    def test_failure_inside_the_program_is_a_remark_and_not_silence(self) -> None:
        server = self.server("entry")
        server.ns["load_manifest"] = lambda: 1 / 0
        code, out, err = server.main("--report")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, US.join(["WARN", "настройки сервера", "не прочитаны (ZeroDivisionError)",
                                       "kalimera-settings"]) + "\n")


class ManagedFilesTests(SettingsCase):
    def test_files_that_match(self) -> None:
        server = self.server("exit")
        document = server.document()
        self.assertEqual(document["managed"], {"state": "ok", "files": []})
        call = next(call for call in server.calls if call["argv"][0] == str(server.integrity))
        self.assertEqual((call["argv"], call["timeout"]), ([str(server.integrity), "check"], 20))
        # Строки sha256sum разбираются по слову FAILED: перевода быть не должно.
        self.assertEqual(call["env"]["LC_ALL"], "C")
        self.assertIn("✓ совпадают с применённой конфигурацией", server.screen())
        self.assertIn("Управляемые файлы: совпадают с применённой конфигурацией\n", server.main()[1])

    def test_changed_files_are_listed_up_to_eight(self) -> None:
        server = self.server("exit")
        names = [f"/usr/local/sbin/program-{index}" for index in range(11)]
        server.integrity_answer = subprocess.CompletedProcess(
            [], 1, "".join(f"{name}: FAILED\n" for name in names[:10]) + f"{names[10]}: FAILED open or read\n",
            "sha256sum: WARNING: 1 listed file could not be read\nsha256sum: WARNING: 10 computed checksums did NOT match\n")
        document = server.document()
        self.assertEqual(document["managed"], {"state": "changed", "files": names})
        self.assertEqual(document["verdict"], {"level": "WARN", "text": "изменены управляемые файлы: 11", "details": []})
        text = server.screen()
        self.assertIn("! изменены после последнего применения конфигурации: 11", text)
        for name in names[:8]:
            self.assertIn(f"\n      {name}\n", text)
        for name in names[8:]:
            self.assertNotIn(name, text)
        self.assertIn("\n      и ещё 3\n", text)
        self.assertIn("→ вернуть к конфигурации: на ENTRY kalimera-deploy --resume", text)
        self.assertNotIn("совпадают с применённой", text)
        output = server.main()[1]
        self.assertIn("Управляемые файлы: изменены после последнего применения конфигурации: 11\n"
                      "  /usr/local/sbin/program-0\n", output)
        self.assertIn("\n  и ещё 3\n", output)

    def test_check_that_did_not_run_is_never_reported_as_a_match(self) -> None:
        cases = {
            "manifest": (subprocess.CompletedProcess([], 1, "", "Манифест управляемых файлов отсутствует.\n"),
                         "Манифест управляемых файлов отсутствует"),
            "silent": (subprocess.CompletedProcess([], 2, "", ""), "код завершения 2"),
            "timeout": (None, "awg-managed-integrity не ответила за 20 с"),
        }
        for name, (answer, reason) in cases.items():
            with self.subTest(case=name):
                server = self.server("front")
                server.integrity_answer = answer
                document = server.document()
                self.assertEqual(document["managed"], {"state": "unknown", "files": [], "reason": reason})
                self.assertEqual(document["verdict"], {"level": "WARN", "text": "управляемые файлы не проверены",
                                                       "details": []})
                text = server.screen()
                self.assertIn(f"! проверка не выполнена: {reason}", text)
                self.assertNotIn("совпадают с применённой", text)
                self.assertIn(f"Управляемые файлы: проверка не выполнена: {reason}\n", server.main()[1])

    def test_program_that_is_missing_or_cannot_start(self) -> None:
        server = self.server("front")
        server.integrity.chmod(0o644)
        self.assertEqual(server.document()["managed"]["reason"], "программа awg-managed-integrity не запускается")
        server.integrity.unlink()
        document = server.document()
        self.assertEqual(document["managed"], {"state": "unknown", "files": [],
                                               "reason": "программа awg-managed-integrity не установлена"})
        self.assertEqual(document["verdict"]["level"], "WARN")
        self.assertEqual([call for call in server.calls if call["argv"][0] == str(server.integrity)], [])

    @unittest.skipUnless(shutil.which("sh") and os.name != "nt", "нужен sh")
    def test_real_program_is_started_and_stopped_at_the_time_limit(self) -> None:
        server = self.server("front")
        server.ns["run"] = server.real_run
        server.script("echo '/etc/ssh/sshd_config.d/00-awg-managed.conf: FAILED'; echo 'sha256sum: WARNING' >&2; exit 1")
        self.assertEqual(server.ns["managed_state"](),
                         {"state": "changed", "files": ["/etc/ssh/sshd_config.d/00-awg-managed.conf"]})
        server.script("exit 0")
        self.assertEqual(server.ns["managed_state"](), {"state": "ok", "files": []})
        # Программа, которая не отвечает: её останавливают, итог - «не выполнена».
        mark = server.root / "started"
        server.script(f"echo $$ >{mark}; exec sleep 30")
        server.ns["MANAGED_TIMEOUT"] = 0.5
        state = server.ns["managed_state"]()
        self.assertEqual((state["state"], state["reason"]), ("unknown", "awg-managed-integrity не ответила за 0.5 с"))
        pid = int(mark.read_text(encoding="utf-8"))
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            self.fail("программа не остановлена")


def fill_lists(server: Server) -> None:
    """Списки, клиенты и запомненные отказы на ENTRY."""
    policy = Path(server.paths["domain_policy"])
    policy.mkdir(parents=True)
    (policy / "ru-domain").write_text("# комментарий\n\nexample.ru\n  \nbank.example.ru\n", encoding="utf-8")
    for name in ("se-domain", "entry-domain", "proxy-domain", "proxy-address", "warp-bypass", "client-direct"):
        (policy / name).write_text("", encoding="utf-8")
    (policy / "proxy-domain").write_text("a.example\nb.example\nc.example\n", encoding="utf-8")
    server.write("ru_direct_ports", "443\n8443\n")
    for name, count in (("peers_main", 3), ("peers_old", 0), ("peers_mobile", 1)):
        directory = Path(server.paths[name])
        directory.mkdir(parents=True)
        for index in range(count):
            (directory / f"user{index}.peer").write_text("key\n", encoding="utf-8")
        # Каталог и посторонний файл клиентами не считаются.
        (directory / "initial").mkdir()
        (directory / "notes.txt").write_text("x", encoding="utf-8")
    server.write_json("proxy_refusals", {"version": 1, "entries": [{"domain": "a"}, {"domain": "b"}], "keep_proxy": []})


class LocalOnlyTests(SettingsCase):
    """Сведения, которых в конфигурации каскада нет: что есть на сервере и сколько."""

    def counts(self, server: Server) -> dict:
        return {row["key"]: row["count"] for row in server.document()["local_only"]}

    def test_entry_lists_clients_and_refusals(self) -> None:
        server = self.server("entry")
        fill_lists(server)
        self.assertEqual(self.counts(server), {
            "ru_domain": 2, "se_domain": 0, "entry_domain": 0, "proxy_domain": 3, "proxy_address": 0, "warp_bypass": 0,
            "client_direct": 0, "ru_direct_ports": 2, "clients": 3, "clients_old": 0, "clients_mobile": 1,
            "proxy_refusals": 2})
        rows = {row["key"]: row for row in server.document()["local_only"]}
        self.assertEqual(rows["proxy_refusals"], {"key": "proxy_refusals", "title": "Сайты с отказом SOAX", "count": 2,
                                                  "command": "ru-proxy refused"})
        text = server.screen()
        self.assertRegex(text, r"▌ ТОЛЬКО НА ЭТОМ СЕРВЕРЕ ─+ в конфигурации каскада не хранится")
        self.assertRegex(text, r"Что +Сколько +Управление")
        self.assertRegex(text, r"Домены российского маршрута +2 +ru-domain *\n")
        self.assertRegex(text, r"Клиенты AmneziaWG +3 +vpn-user *\n")
        self.assertIn("Клиенты профиля mobile: 1; управление: vpn-user\n", server.main()[1])
        # Локальных изменений настроек при этом нет: списки - не переопределения.
        self.assertEqual(server.document()["verdict"]["level"], "OK")

    def test_list_of_a_switched_off_function_is_shown_only_when_it_is_not_empty(self) -> None:
        server = self.server("entry", proxy=False, exit_warp=False, front=False, old=False, mobile=False)
        fill_lists(server)
        self.assertEqual(self.counts(server), {
            "ru_domain": 2, "se_domain": 0, "entry_domain": 0, "proxy_domain": 3, "ru_direct_ports": 2, "clients": 3,
            "clients_mobile": 1, "proxy_refusals": 2})

    def test_what_does_not_exist_is_not_shown(self) -> None:
        self.assertEqual(self.server("entry").document()["local_only"], [])
        self.assertEqual(self.server("exit").document()["local_only"], [])
        self.assertNotIn("ТОЛЬКО НА ЭТОМ СЕРВЕРЕ", self.server("exit").screen())
        self.assertNotIn("Только на этом сервере", self.server("exit").main()[1])

    def test_front_counts_vless_users(self) -> None:
        server = self.server("front")
        server.write_json("vless_users", {"schema": 1, "users": [{"name": "a"}, {"name": "b"}, {"name": "c"}]})
        self.assertEqual(server.document()["local_only"], [
            {"key": "vless_users", "title": "Пользователи VLESS", "count": 3, "command": "vless-user"}])
        # Те же файлы на сервере другой роли программу не интересуют.
        entry = self.server("entry")
        entry.write_json("vless_users", {"schema": 1, "users": [{"name": "a"}]})
        self.assertEqual(entry.document()["local_only"], [])

    def test_unreadable_list_is_not_counted_as_empty(self) -> None:
        server = self.server("front")
        path = server.write("vless_users", '{"users": 3}')
        document = server.document()
        self.assertEqual(document["local_only"], [
            {"key": "vless_users", "title": "Пользователи VLESS", "count": None, "command": "vless-user",
             "note": f"файл {path} повреждён"}])
        self.assertEqual(document["verdict"]["level"], "WARN")
        self.assertEqual(document["verdict"]["details"], [f"Пользователи VLESS: {UNREAD} - файл {path} повреждён"])
        self.assertRegex(server.screen(), rf"Пользователи VLESS +{UNREAD} +vless-user")
        self.assertIn(f"Пользователи VLESS: {UNREAD}; управление: vless-user\n", server.main()[1])


class ScreenTests(SettingsCase):
    def changed(self) -> Server:
        server = self.server("entry")
        server.write_json("dot_override", {"upstreams": [{"address": "9.9.9.9", "tls_name": "dns.quad9.net"},
                                                         {"address": "149.112.112.112", "tls_name": "dns.quad9.net"}]})
        server.write("proxy_manual_off")
        server.write("exit_path_mode", "standby\n")
        return server

    def test_sections_follow_the_task_and_the_summary_is_last(self) -> None:
        server = self.server("entry")
        fill_lists(server)
        text = server.screen()
        lines = text.splitlines()
        self.assertEqual(lines[0], "KalimeraWG · настройки сервера" + " " * 65 + "ENTRY")
        order = ["▌ ЧТО ДЕЙСТВУЕТ И ОТКУДА", "Настройка", "▌ ТОЛЬКО НА ЭТОМ СЕРВЕРЕ", "▌ УПРАВЛЯЕМЫЕ ФАЙЛЫ", "┌",
                 "OK  локальных изменений нет: действует конфигурация каскада", "└",
                 "→ слои конфигурации каскада: kalimera-settings layers (на ENTRY)"]
        positions = [text.index(fragment) for fragment in order]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(lines[-1], "  → слои конфигурации каскада: kalimera-settings layers (на ENTRY)")
        self.assertRegex(text, r"Настройка +Действует +Источник")
        self.assertRegex(text, r"DoT-серверы зарубежных зон +162\.254\.86\.13, 185\.95\.218\.43 +роль *\n")
        self.assertRegex(text, r"Автоматическая перезагрузка +включена +каскад *\n")
        self.assertRegex(text, r"Выбор пути до EXIT +автоматический +выпуск *\n")
        self.assertEqual(self.server("exit").screen().splitlines()[0][-4:], "EXIT")

    def test_local_change_has_a_second_line_under_its_row(self) -> None:
        server = self.changed()
        lines = server.screen().splitlines()
        index = next(number for number, line in enumerate(lines) if line.startswith("  DoT-серверы зарубежных зон"))
        self.assertRegex(lines[index], r"DoT-серверы зарубежных зон +9\.9\.9\.9, 149\.112\.112\.112 +· локально: dot-switch *$")
        tail = []
        for line in lines[index + 1:]:
            if not line.startswith("      "):
                break
            tail.append(line.strip())
        self.assertEqual(" ".join(tail), (
            "полностью: 9.9.9.9 (dns.quad9.net), 149.112.112.112 (dns.quad9.net) · "
            f"в конфигурации: {DOT_PAIR} (слой «роль», group_vars/entry.yml) · "
            "изменено: dot-switch custom · вернуть: dot-switch reset · после deploy: сохранится"))
        text = flat(server.screen())
        self.assertIn("Российский прокси выключен · локально: ru-proxy в конфигурации: включён (слой «роль», "
                      "group_vars/entry.yml) · изменено: ru-proxy off · вернуть: ru-proxy on · после deploy: сохранится",
                      text)
        self.assertIn("в конфигурации: автоматический (слой «выпуск») · изменено: exit-path use standby · "
                      "вернуть: exit-path auto · после deploy: сохранится", text)
        self.assertIn("INFO локально изменено: 3 — эти значения действуют вместо конфигурации", text)
        # Строки без локального изменения пояснения не имеют.
        index = next(number for number, line in enumerate(lines) if line.startswith("  DoH российских зон"))
        self.assertFalse(lines[index + 1].startswith("      "))

    def test_setting_that_no_command_returns_says_so(self) -> None:
        server = self.server("entry")
        server.write_json("reality_override", {"dest": "vk.com", "dest_port": 8443})
        text = flat(server.screen())
        self.assertIn("Сайт прикрытия REALITY vk.com:8443 · локально: reality-dest-switch в конфигурации: yandex.ru:443 "
                      "(слой «выпуск», roles/x/defaults/main.yml) · изменено: reality-dest-switch set · после deploy: "
                      "сохранится · командой не вернуть: при FRONT reality-dest-switch reset отказывает", text)
        self.assertNotIn("вернуть: reality", text)

    def test_terminal_output_differs_only_by_colour_and_marks(self) -> None:
        server = self.changed()
        fancy = server.screen(fancy=True)
        self.assertIn("\x1b[", fancy)
        # Без цвета состояние называет знак, в терминале - цветная точка.
        marks = str.maketrans("●✓!", "···")
        self.assertEqual(plain(fancy).translate(marks), server.screen(fancy=False).translate(marks))
        self.assertIn("\x1b[36m● локально: dot-switch", fancy)
        # Строка, которую вернёт deploy, - жёлтая.
        server.deploy(entry_mobile_client_enabled=True)
        self.assertRegex(server.screen(fancy=True), r"\x1b\[33m● локально: awg-mobile")

    def test_nothing_is_wider_than_the_screen(self) -> None:
        server = self.changed()
        fill_lists(server)
        server.write("doh_override", "{")
        server.deploy(entry_mobile_client_enabled=True)
        server.integrity_answer = subprocess.CompletedProcess(
            [], 1, "".join(f"/etc/systemd/system/{'x' * 90}-{index}.service: FAILED\n" for index in range(12)), "")
        for width in (48, 60, 80, 100):
            for fancy in (True, False):
                for line in server.screen(fancy=fancy, width=width).splitlines():
                    with self.subTest(width=width, fancy=fancy):
                        self.assertLessEqual(len(plain(line)), width, plain(line))

    def test_plain_output_carries_the_same_facts_as_simple_lines(self) -> None:
        server = self.changed()
        fill_lists(server)
        code, out, err = server.main()
        self.assertEqual((code, err), (0, ""))
        for mark in ("\x1b", "▌", "┌", "│", "━", "●"):
            self.assertNotIn(mark, out)
        lines = out.splitlines()
        self.assertEqual(lines[0], "Настройки сервера ENTRY")
        self.assertIn(
            "DoT-серверы зарубежных зон: 9.9.9.9 (dns.quad9.net), 149.112.112.112 (dns.quad9.net); "
            f"источник: локально (dot-switch); в конфигурации: {DOT_PAIR} (слой «роль», group_vars/entry.yml); "
            "изменено: dot-switch custom; вернуть: dot-switch reset; после deploy: сохранится", lines)
        self.assertIn("DoH российских зон: 77.88.8.8/dns-query (TLS: common.dot.dns.yandex.net); "
                      "источник: роль (group_vars/entry.yml)", lines)
        self.assertIn("Выбор пути до EXIT: закреплён: EXIT резервный; источник: локально (exit-path); "
                      "в конфигурации: автоматический (слой «выпуск»); изменено: exit-path use standby; "
                      "вернуть: exit-path auto; после deploy: сохранится", lines)
        self.assertIn("Самовосстановление: включено; источник: выпуск (roles/x/defaults/main.yml)", lines)
        self.assertIn("Только на этом сервере, в конфигурации каскада не хранится:", lines)
        self.assertIn("Клиенты AmneziaWG: 3; управление: vpn-user", lines)
        self.assertIn("Управляемые файлы: совпадают с применённой конфигурацией", lines)
        self.assertEqual(lines[-2:], ["Итог: INFO локально изменено: 3 — эти значения действуют вместо конфигурации",
                                      "Слои конфигурации каскада: kalimera-settings layers (на ENTRY)"])
        # Каждое значение экрана есть и в простом выводе.
        screen = server.screen()
        for row in server.document()["settings"]:
            self.assertIn(row["effective"], out)
            self.assertIn(row["title"], screen)

    def test_decoration_is_only_for_a_terminal(self) -> None:
        server = self.changed()
        fancy = server.main(style="fancy")[1]
        self.assertIn("\x1b[", fancy)
        self.assertIn("▌ ", plain(fancy))
        self.assertEqual(plain(fancy).splitlines()[0][:30], "KalimeraWG · настройки сервера")
        # Без терминала и без принуждения - простые строки.
        out, err = io.StringIO(), io.StringIO()
        environment_values = {key: value for key, value in os.environ.items()
                              if key not in ("KALIMERA_REPORT_STYLE", "NO_COLOR")}
        with mock.patch.object(os, "geteuid", lambda: 0), mock.patch.dict(os.environ, environment_values, clear=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(server.ns["main"]([]), 0)
        self.assertEqual(out.getvalue(), server.main()[1])
        self.assertNotIn("\x1b", out.getvalue())


class JsonTests(SettingsCase):
    def test_shape(self) -> None:
        server = self.server("entry")
        fill_lists(server)
        server.write_json("dot_override", {"upstreams": [{"address": "9.9.9.9", "tls_name": "dns.quad9.net"}]})
        code, out, err = server.main("--json")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.count("\n"), 1)
        document = json.loads(out)
        self.assertEqual(list(document), ["schema", "role", "manifest", "settings", "local_only", "managed", "changed",
                                          "verdict"])
        self.assertEqual((document["schema"], document["role"], document["manifest"], document["changed"]),
                         (1, "entry", True, 1))
        fields = ["key", "title", "effective", "source", "layer", "file", "config", "differs", "after_deploy", "command",
                  "back", "level", "note"]
        for row in document["settings"]:
            self.assertEqual(list(row), fields)
        self.assertEqual(document["settings"][0], {
            "key": "dot", "title": "DoT-серверы зарубежных зон", "effective": "9.9.9.9 (dns.quad9.net)",
            "source": "local", "layer": "role", "file": "group_vars/entry.yml", "config": DOT_PAIR, "differs": True,
            "after_deploy": KEEP, "command": "dot-switch custom", "back": "dot-switch reset", "level": "INFO",
            "note": None})
        self.assertEqual(document["settings"][1], {
            "key": "doh", "title": "DoH российских зон",
            "effective": "77.88.8.8/dns-query (TLS: common.dot.dns.yandex.net)", "source": "role", "layer": "role",
            "file": "group_vars/entry.yml", "config": "77.88.8.8/dns-query (TLS: common.dot.dns.yandex.net)",
            "differs": False, "after_deploy": None, "command": None, "back": None, "level": "OK", "note": None})
        for row in document["local_only"]:
            self.assertEqual(list(row), ["key", "title", "count", "command"])
        self.assertEqual(document["managed"], {"state": "ok", "files": []})
        self.assertEqual(document["verdict"], {
            "level": "INFO", "text": "локально изменено: 1 — эти значения действуют вместо конфигурации", "details": []})
        # Документ тот же, что показывает экран.
        self.assertEqual(document, json.loads(json.dumps(server.ns["public"](server.document()))))


class CommandLineTests(SettingsCase):
    def test_program_runs_as_root_only(self) -> None:
        server = self.server("entry")
        for arguments in ((), ("--json",), ("--report",)):
            with self.subTest(arguments=arguments):
                self.assertEqual(server.main(*arguments, euid=1000), (1, "", "kalimera-settings запускается от root.\n"))
        self.assertEqual(server.calls, [])

    def test_help(self) -> None:
        server = self.server("entry")
        for argument in ("-h", "--help"):
            code, out, err = server.main(argument, euid=1000)
            self.assertEqual((code, err), (0, ""))
            self.assertTrue(out.startswith("Использование: kalimera-settings [--json | --report]\n"))
            for word in ("--json", "--report", "layers"):
                self.assertIn(word, out)

    def test_unknown_arguments(self) -> None:
        server = self.server("entry")
        for arguments in (("--bogus",), ("--json", "--report"), ("--json", "x"), ("status",), ("--help", "x"), ("",)):
            with self.subTest(arguments=arguments):
                self.assertEqual(server.main(*arguments),
                                 (2, "", "Использование: kalimera-settings [--json | --report]\n"))
        self.assertEqual(server.calls, [])

    def test_layers_belong_to_entry(self) -> None:
        server = self.server("exit")
        for arguments in (("layers",), ("layers", "--name", "exit_warp_enabled")):
            self.assertEqual(server.main(*arguments, euid=1000),
                             (2, "", "Слои настроек каскада показывает ENTRY: kalimera-settings layers\n"))


class ListTests(unittest.TestCase):
    """Список настроек - данные: по нему работают и шаблон файла настроек, и программа."""

    def test_list_holds_only_text(self) -> None:
        def check(value: object, where: str) -> None:
            if isinstance(value, dict):
                for key, item in value.items():
                    self.assertIsInstance(key, str, where)
                    check(item, f"{where}.{key}")
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    check(item, f"{where}[{index}]")
            else:
                # Выражений Jinja в списке нет: программа получает его как есть.
                self.assertIsInstance(value, str, where)
                self.assertNotRegex(value, r"\{\{|\{%", where)

        check(REGISTRY, "settings_registry")
        check(LOCAL_ONLY, "settings_local_only")

    def test_every_reference_of_the_list_exists(self) -> None:
        server = Server("entry")
        self.addCleanup(server.directory.cleanup)
        paths, units, features = (DEFAULTS[name] for name in ("settings_paths", "settings_units", "settings_features"))
        for item in REGISTRY:
            with self.subTest(setting=item["key"]):
                self.assertTrue(set(item["roles"]) <= set(ROLES) and item["roles"])
                self.assertTrue(set(item.get("needs", []) + item.get("without", [])) <= set(features))
                self.assertIn(item["local"], server.ns["READERS"])
                self.assertIn(item["config"], ("switch", "dot", "doh", "endpoint", "fixed"))
                self.assertTrue(item["program"] and item["title"])
                if item["config"] == "fixed":
                    self.assertTrue(item["config_text"])
                    self.assertEqual(item.get("layer_vars", []) + item.get("config_vars", []), [])
                else:
                    self.assertTrue(item["layer_vars"] and item["config_vars"])
                if item["config"] == "switch":
                    self.assertEqual(sorted(item["words"]), ["disabled", "enabled"])
                if item["local"] == "flag":
                    for flag in item["flags"]:
                        self.assertIn(flag["source"], paths)
                        self.assertIn(flag["state"], item["states"])
                    if "unit" in item:
                        self.assertIn(item["unit"], units)
                        self.assertIn("enabled", item["states"])
                elif item["local"] == "unit":
                    self.assertIn(item["source"], units)
                    self.assertEqual(sorted(item["states"]), ["disabled", "enabled"])
                else:
                    self.assertIn(item["source"], paths)
                for name, state in item["states"].items():
                    if "usual" in state:
                        # Обычный ход работы - не изменение: ни команды возврата, ни
                        # судьбы при deploy, ни названия для отчёта у него нет.
                        self.assertEqual(sorted(state), ["text", "usual", "value"], name)
                        self.assertTrue(state["usual"] and state["text"], name)
                        self.assertEqual((item["local"], state["value"]), ("unit", "enabled"), name)
                        continue
                    self.assertTrue(state["brief"], name)
                    self.assertIn(state["deploy"], ("keep", "revert"))
                    self.assertTrue(state.get("back") or state.get("note"), "нет ни команды возврата, ни пояснения")
                    self.assertIn(state.get("deploy_if", "proxy"), features)
                    if item["local"] not in ("dot", "doh", "endpoint"):
                        self.assertTrue(state["text"])
                    if item["config"] == "switch":
                        self.assertIn(state["value"], ("enabled", "disabled"))
        for item in LOCAL_ONLY:
            with self.subTest(local_only=item["key"]):
                self.assertTrue(set(item["roles"]) <= set(ROLES))
                self.assertIn(item["source"], paths)
                self.assertIn(item["count"], server.ns["COUNTERS"])
                self.assertTrue(set(item.get("needs", [])) <= set(features))
                self.assertTrue(item["title"] and item["command"])
        self.assertEqual(len({item["key"] for item in LOCAL_ONLY}), len(LOCAL_ONLY))

    def test_paths_come_from_the_variables_of_the_roles_that_own_them(self) -> None:
        # Переменная и значение по умолчанию в выражении - те же, что у роли-владельца.
        owners = {
            "dot_override": ("entry_dns", "entry_dns_dot_override_path"),
            "doh_override": ("sing_box", "sing_box_dns_override_path"),
            "proxy_override": ("sing_box", "sing_box_runtime_override_path"),
            "proxy_manual_off": ("sing_box", "entry_ru_proxy_manual_disabled_flag"),
            "reality_override": ("sing_box", "sing_box_reality_dest_override_path"),
            "exit_path_mode": ("entry_exit_path", "entry_exit_path_mode_file"),
            "self_heal_off": ("health", "awg_self_heal_manual_off_flag"),
            "domain_policy": ("operations", "awg_domain_policy_dir"),
            "ru_direct_ports": ("entry_routing", "entry_ru_direct_tcp_ports_file"),
            "peers_main": ("operations", "awg_local_peer_dir"),
            "peers_old": ("operations", "awg_legacy_local_peer_dir"),
            "peers_mobile": ("operations", "awg_mobile_local_peer_dir"),
            "proxy_refusals": ("sing_box", "entry_proxy_refusals_list_path"),
        }
        for name, (role, variable) in owners.items():
            with self.subTest(path=name):
                value = yaml.safe_load((ROOT / "roles" / role / "defaults" / "main.yml").read_text(encoding="utf-8"))[variable]
                self.assertEqual(DEFAULTS["settings_paths"][name], "{{ " + variable + " | default('" + value + "') }}")
        directories = {"auto_reboot_off": ("operations", "awg_auto_reboot_state_dir", "/auto-off"),
                       "auto_reboot_blocked": ("operations", "awg_auto_reboot_state_dir", "/auto-blocked"),
                       "domain_watch_off": ("domain_watch", "domain_watch_state_dir", "/off"),
                       "domain_watch_mode": ("domain_watch", "domain_watch_state_dir", "/mode"),
                       "warp_operator": ("exit_warp", "exit_warp_data_dir", "/operator"),
                       "warp_transport_pin": ("exit_warp", "exit_warp_data_dir", "/transport-pin"),
                       "warp_account_pin": ("exit_warp", "exit_warp_data_dir", "/account")}
        for name, (role, variable, tail) in directories.items():
            with self.subTest(path=name):
                value = yaml.safe_load((ROOT / "roles" / role / "defaults" / "main.yml").read_text(encoding="utf-8"))[variable]
                self.assertEqual(DEFAULTS["settings_paths"][name],
                                 "{{ " + variable + " | default('" + value + "') }}" + tail)
        front = yaml.safe_load((ROOT / "roles" / "front" / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(front["front_vless_users_path"], "{{ front_xray_state_dir }}/users.json")
        self.assertEqual(DEFAULTS["settings_paths"]["vless_users"],
                         "{{ front_vless_users_path | default('" + front["front_xray_state_dir"] + "/users.json') }}")
        self.assertEqual(sorted(DEFAULTS["settings_paths"]), sorted([*owners, *directories, "exit_path_prefer", "exit_path_warp", "vless_users"]))

    def test_role_runs_only_when_switched_on_and_never_stops_the_deploy_for_layers(self) -> None:
        role = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
        self.assertIs(DEFAULTS["kalimera_settings_enabled"], True)
        # Вся роль - один блок: выключатель стоит на нём, а его rescue не даёт
        # ни одной задаче справочной роли остановить deploy.
        self.assertEqual(len(role), 1)
        self.assertEqual(role[0]["when"], "kalimera_settings_enabled | bool")
        self.assertEqual([sorted(step) for step in role[0]["rescue"]], [["ansible.builtin.debug", "name"]])
        tasks = role[0]["block"]
        resolver = tasks[0]
        self.assertEqual(resolver["ansible.builtin.command"]["argv"][:2],
                         ["{{ ansible_playbook_python }}", "{{ settings_layers_script }}"])
        self.assertEqual(resolver["ansible.builtin.command"]["argv"][2::2][:4], ["--inventory", "--roles", "--host", "--names"])
        self.assertEqual(resolver["ansible.builtin.command"]["argv"][-1], "--json")
        self.assertEqual({key: resolver[key] for key in ("delegate_to", "become", "changed_when", "failed_when", "check_mode")},
                         {"delegate_to": "localhost", "become": False, "changed_when": False, "failed_when": False,
                          "check_mode": False})
        self.assertEqual(DEFAULTS["settings_layers_script"], "{{ playbook_dir }}/../scripts/lib/settings_layers.py")
        self.assertEqual(DEFAULTS["settings_roles_dir"], "{{ playbook_dir }}/../roles")
        installed = {}
        for task in tasks:
            for step in task.get("block", [task]):
                module = step.get("ansible.builtin.template")
                if module:
                    installed[module["src"]] = (module["dest"], module["owner"], module["group"], module["mode"])
        self.assertEqual(installed, {
            # В файле настроек адрес прокси и серверы DNS: он закрыт от других пользователей.
            "settings.json.j2": ("{{ settings_manifest_path }}", "root", "root", "0640"),
            "kalimera-settings.py.j2": ("{{ settings_program_path }}", "root", "root", "0755")})
        self.assertEqual((DEFAULTS["settings_manifest_path"], DEFAULTS["settings_program_path"]), (
            "/etc/kalimera/settings.json",
            "{{ kalimera_settings_command_path | default('/usr/local/sbin/kalimera-settings') }}"))

    @unittest.skipUnless(RESOLVER.is_file() and os.name != "nt", "нет scripts/lib/settings_layers.py")
    def test_answer_of_the_real_layer_program_is_understood(self) -> None:
        names = sorted({name for item in REGISTRY for name in item.get("layer_vars", []) + item.get("config_vars", [])})
        result = subprocess.run(
            [sys.executable, str(RESOLVER), "--inventory", str(ROOT / "inventory" / "example"), "--roles",
             str(ROOT / "roles"), "--host", "entry.example.invalid", "--names", ",".join(names), "--json"],
            capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        answer = json.loads(result.stdout)
        self.assertEqual(sorted(answer["settings"]), names)
        for name, record in answer["settings"].items():
            self.assertIn(record["layer"], ("host", "role", "cascade", "default", "unset"), name)
            self.assertIsInstance(record["file"], str, name)
            self.assertIs(record["secret"], False, name)
        server = Server("entry")
        self.addCleanup(server.directory.cleanup)
        server.deploy(layers=answer)
        rows = server.rows()
        self.assertEqual((rows["auto_reboot"]["source"], rows["auto_reboot"]["file"]), ("cascade", "group_vars/all/main.yml"))
        self.assertEqual((rows["dot"]["source"], rows["dot"]["file"]), ("role", "group_vars/entry.yml"))
        self.assertEqual((rows["reality_dest"]["source"], rows["reality_dest"]["file"]),
                         ("default", "roles/sing_box/defaults/main.yml"))
        self.assertEqual((rows["self_heal"]["source"], rows["self_heal"]["file"]),
                         ("default", "roles/health/defaults/main.yml"))


# ansible-playbook лежит рядом с интерпретатором тестов, даже когда его каталога нет в PATH.
ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(candidate) for candidate in [Path(sys.executable).with_name("ansible-playbook")] if candidate.is_file()), "")

# Подставная программа слоёв: тот же вызов, что у scripts/lib/settings_layers.py.
FAKE_RESOLVER = r'''
import argparse
import json
import sys
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--inventory", required=True)
parser.add_argument("--roles", required=True)
parser.add_argument("--host", required=True)
parser.add_argument("--names", required=True)
parser.add_argument("--json", action="store_true", required=True)
args = parser.parse_args()
here = Path(__file__).parent
with open(here / "calls.jsonl", "a", encoding="utf-8") as handle:
    handle.write(json.dumps(vars(args)) + "\n")
mode = Path(__file__).stem
if mode == "fail":
    print("сервера нет в inventory", file=sys.stderr)
    raise SystemExit(3)
if mode == "garbage":
    print("Слои настроек: это не JSON")
    raise SystemExit(0)
release = {"awg_self_heal_enabled": "health", "reality_fallback_dest": "sing_box",
           "reality_fallback_dest_port": "sing_box", "entry_dns_dot_upstreams_resolved": "entry_dns"}
settings = {}
for name in args.names.split(","):
    if name in release:
        layer, file = "default", f"roles/{release[name]}/defaults/main.yml"
    elif name in ("awg_auto_reboot_enabled", "exit_warp_enabled"):
        layer, file = "cascade", "group_vars/all/main.yml"
    else:
        layer, file = "role", "group_vars/entry.yml"
    settings[name] = {"layer": layer, "file": file, "defined": layer != "default", "secret": False}
print(json.dumps({"host": args.host, "title": "сервер", "settings": settings,
                  "encrypted": ["group_vars/all/vault.yml"]}))
'''


def without_owner(tasks: list) -> list:
    """Задачи роли без владельца файлов: тест работает не от root."""
    for task in tasks:
        for key, value in task.items():
            if key in ("block", "rescue", "always"):
                without_owner(value)
            elif key.startswith("ansible.builtin.") and isinstance(value, dict):
                value.pop("owner", None)
                value.pop("group", None)
    return tasks


@unittest.skipUnless(ANSIBLE_PLAYBOOK and os.name != "nt", "нужен ansible-playbook")
class RealAnsibleTests(unittest.TestCase):
    """Роль настоящим Ansible.

    Роль settings стоит последней в сценарии сервера и записывает значения
    переменных других ролей. Видны ли ей значения по умолчанию этих ролей, чистый
    Jinja2 не покажет. Здесь сценарии серверов повторяют playbooks/site.yml: от
    каждой роли берётся её настоящий defaults/main.yml (без задач), inventory -
    копия примера с локальным подключением, последней идёт настоящая роль
    settings. Файлы пишутся во временный каталог, владелец файлов не задаётся.
    """

    HOSTS = {"entry": "entry-managed", "exit": "exit-managed", "front": "front-managed"}

    @classmethod
    def setUpClass(cls) -> None:
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.work = Path(directory.name)
        site = yaml.safe_load((ROOT / "playbooks" / "site.yml").read_text(encoding="utf-8"))
        cls.site_roles: dict = {}
        for play in site:
            if play.get("hosts") in ROLES and play.get("roles"):
                names = [item["role"] if isinstance(item, dict) else item for item in play["roles"]]
                cls.site_roles.setdefault(play["hosts"], []).extend(name for name in names if name != "settings")
        assert sorted(cls.site_roles) == sorted(ROLES), cls.site_roles
        for name in sorted({name for names in cls.site_roles.values() for name in names}):
            target = cls.work / "roles" / name
            (target / "meta").mkdir(parents=True)
            (target / "meta" / "main.yml").write_text("---\ndependencies: []\n", encoding="utf-8")
            defaults = ROOT / "roles" / name / "defaults" / "main.yml"
            if defaults.is_file():
                (target / "defaults").mkdir()
                shutil.copy(defaults, target / "defaults" / "main.yml")
        shutil.copytree(ROLE, cls.work / "roles" / "settings")
        tasks = without_owner(yaml.safe_load(TASKS.read_text(encoding="utf-8")))
        (cls.work / "roles" / "settings" / "tasks" / "main.yml").write_text(
            yaml.safe_dump(tasks, allow_unicode=True, sort_keys=False), encoding="utf-8")
        shutil.copytree(ROOT / "inventory" / "example", cls.work / "inventory")
        for mode in ("answer", "garbage", "fail"):
            (cls.work / f"{mode}.py").write_text(FAKE_RESOLVER, encoding="utf-8")
        (cls.work / "playbooks").mkdir()

    def play(self, name: str, hosts: dict, plays: dict, extra: dict | None = None) -> tuple:
        """Запустить сценарий: серверы (переменные по именам) и роли каждой группы."""
        groups: dict = {}
        for host, variables in hosts.items():
            group = variables.pop("group")
            groups.setdefault(group, {"hosts": {}})["hosts"][host] = {
                "ansible_connection": "local", "settings_layers_script": str(self.work / "answer.py"), **variables}
        (self.work / "inventory" / "hosts.yml").write_text(
            yaml.safe_dump({"all": {"children": groups}}, sort_keys=False), encoding="utf-8")
        book = [{"name": group, "hosts": group, "gather_facts": False, "roles": [*roles, "settings"]}
                for group, roles in plays.items()]
        (self.work / "playbooks" / f"{name}.yml").write_text(yaml.safe_dump(book, sort_keys=False), encoding="utf-8")
        variables = {
            "ansible_become": False,
            "ansible_python_interpreter": sys.executable,
            "settings_manifest_path": str(self.work / name) + "/{{ inventory_hostname }}/etc/kalimera/settings.json",
            "settings_program_path": str(self.work / name) + "/{{ inventory_hostname }}/kalimera-settings",
            **(extra or {}),
        }
        (self.work / f"{name}.json").write_text(json.dumps(variables), encoding="utf-8")
        environment_values = dict(
            os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False", ANSIBLE_INVENTORY_UNPARSED_WARNING="False",
            ANSIBLE_DISPLAY_SKIPPED_HOSTS="False", ANSIBLE_RETRY_FILES_ENABLED="False",
            ANSIBLE_ROLES_PATH=str(self.work / "roles"), ANSIBLE_HOME=str(self.work / "home"),
            ANSIBLE_LOCAL_TEMP=str(self.work / "tmp"), ANSIBLE_REMOTE_TEMP=str(self.work / "tmp"))
        environment_values.pop("ANSIBLE_CONFIG", None)
        result = subprocess.run(
            [ANSIBLE_PLAYBOOK, "-i", str(self.work / "inventory" / "hosts.yml"),
             str(self.work / "playbooks" / f"{name}.yml"), "-e", f"@{self.work / f'{name}.json'}"],
            capture_output=True, text=True, cwd=self.work, env=environment_values, timeout=600, check=False)
        log = result.stdout + result.stderr
        recap = {match.group(1): {key: int(value) for key, value in re.findall(r"(\w+)=(\d+)", match.group(2))}
                 for match in re.finditer(r"^(\S+)\s+: (ok=.*)$", log, flags=re.MULTILINE)}
        return result.returncode, recap, log

    def manifest(self, name: str, host: str) -> dict:
        return json.loads((self.work / name / host / "etc" / "kalimera" / "settings.json").read_text(encoding="utf-8"))

    def program(self, name: str, host: str) -> dict:
        """Установленная программа: с её настоящими настройками, но с файлами во временном каталоге."""
        path = self.work / name / host / "kalimera-settings"
        namespace: dict = {"__name__": "kalimera_settings_installed"}
        exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), namespace)
        return namespace

    def whole_cascade(self) -> dict:
        return {
            "entry-managed": {"group": "entry", "entry_mobile_client_available": True, "entry_legacy_client_available": True,
                              "entry_standby_exit_enabled": True, "reality_fallback_enabled": True, "front_enabled": True,
                              "front_backend_enabled": True, "entry_manage_awg_configs": True},
            "exit-managed": {"group": "exit", "exit_warp_enabled": True},
            "front-managed": {"group": "front"},
        }

    def test_role_writes_the_values_of_other_roles_and_a_second_run_changes_nothing(self) -> None:
        code, recap, log = self.play("first", self.whole_cascade(), self.site_roles)
        self.assertEqual(code, 0, log[-3000:])
        for host in self.HOSTS.values():
            self.assertEqual((recap[host]["failed"], recap[host]["rescued"], recap[host]["unreachable"]), (0, 0, 0), log[-3000:])
            self.assertGreaterEqual(recap[host]["changed"], 2)
        before = {host: (self.work / "first" / host / "etc" / "kalimera" / "settings.json").read_bytes()
                  for host in self.HOSTS.values()}
        code, recap, log = self.play("first", self.whole_cascade(), self.site_roles)
        self.assertEqual(code, 0, log[-3000:])
        self.assertEqual({host: recap[host]["changed"] for host in self.HOSTS.values()},
                         dict.fromkeys(self.HOSTS.values(), 0), log[-3000:])
        for host, content in before.items():
            self.assertEqual((self.work / "first" / host / "etc" / "kalimera" / "settings.json").read_bytes(), content)
            # Файл - JSON с первого символа до перевода строки в конце.
            self.assertTrue(content.startswith(b"{\n") and content.endswith(b"}\n"), content[:40])

        entry = self.manifest("first", "entry-managed")
        self.assertEqual((entry["schema"], entry["role"]), (1, "entry"))
        self.assertEqual(sorted(entry["settings"]), sorted([
            "dot", "doh", "proxy_address", "ru_proxy", "reality_dest", "mobile", "old", "exit_path_mode",
            "exit_path_prefer", "auto_reboot", "self_heal"]))
        values = {key: record["config"] for key, record in entry["settings"].items()}
        # Значения по умолчанию других ролей сценария видны роли settings:
        # entry_dns вычисляет пару DoT, sing_box задаёт сайт прикрытия, health и
        # operations - свои переключатели.
        self.assertEqual(values["dot"], {"entry_dns_dot_upstreams_resolved": VARIABLES["entry_dns_dot_upstreams_resolved"]})
        self.assertEqual(values["reality_dest"]["reality_fallback_dest"], "yandex.ru")
        self.assertEqual(str(values["reality_dest"]["reality_fallback_dest_port"]), "443")
        self.assertIs(values["self_heal"]["awg_self_heal_enabled"], True)
        self.assertIs(values["auto_reboot"]["awg_auto_reboot_enabled"], True)
        self.assertIs(values["mobile"]["entry_mobile_client_enabled"], False)
        self.assertIs(values["ru_proxy"]["entry_ru_proxy_enabled"], True)
        self.assertEqual(values["doh"], {"entry_dns_doh_server": "77.88.8.8", "entry_dns_doh_path": "/dns-query",
                                         "entry_dns_doh_tls_name": "common.dot.dns.yandex.net"})
        self.assertEqual(values["proxy_address"]["entry_proxy_server"], "proxy.soax.com")
        self.assertEqual(str(values["proxy_address"]["entry_proxy_port"]), "1337")
        self.assertEqual((values["exit_path_mode"], values["exit_path_prefer"]), ({}, {}))
        # Из ответа программы управляющего узла на сервер уходит только слой и файл
        # каждой настройки: список зашифрованных файлов inventory серверу не нужен.
        self.assertEqual(sorted(entry["layers"]), ["settings"])
        for host in self.HOSTS.values():
            self.assertNotIn("vault", (self.work / "first" / host / "etc" / "kalimera" / "settings.json")
                             .read_text(encoding="utf-8"))
        self.assertEqual(entry["layers"]["settings"]["awg_auto_reboot_enabled"],
                         {"layer": "cascade", "file": "group_vars/all/main.yml", "defined": True, "secret": False})
        calls = [json.loads(line) for line in (self.work / "calls.jsonl").read_text(encoding="utf-8").splitlines()]
        call = next(item for item in calls if item["host"] == "entry-managed")
        self.assertEqual(Path(call["inventory"]), self.work / "inventory")
        self.assertEqual(Path(call["roles"]).resolve(), (self.work / "roles").resolve())
        wanted = {name for item in REGISTRY if "entry" in item["roles"]
                  for name in item.get("layer_vars", []) + item.get("config_vars", [])}
        self.assertEqual(sorted(call["names"].split(",")), sorted(wanted))

        exit_manifest = self.manifest("first", "exit-managed")
        self.assertEqual({key: record["config"] for key, record in exit_manifest["settings"].items()}, {
            "self_heal": {"awg_self_heal_enabled": True}, "exit_warp": {"exit_warp_enabled": True}, "warp_transport": {}})
        self.assertEqual(self.manifest("first", "front-managed")["settings"],
                         {"self_heal": {"config": {"awg_self_heal_enabled": True}}})

        # Установленная программа: права, запуск и чтение записанного файла.
        for host in self.HOSTS.values():
            path = self.work / "first" / host / "kalimera-settings"
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((path.parent / "etc" / "kalimera" / "settings.json").stat().st_mode), 0o640)
        ns = self.program("first", "entry-managed")
        # Пути - из переменных ролей-владельцев, с настоящими значениями.
        self.assertEqual(ns["CONFIG"]["paths"]["dot_override"], "/etc/awg/dot-override.json")
        self.assertEqual(ns["CONFIG"]["paths"]["exit_path_prefer"], "/var/lib/kalimera-exit-path/prefer")
        self.assertEqual(ns["CONFIG"]["paths"]["auto_reboot_blocked"], "/var/lib/kalimera/cascade-reboot/auto-blocked")
        self.assertEqual(ns["CONFIG"]["units"], {"mobile": "awg-quick@awg-mobile.service", "old": "awg-quick@awg-old.service",
                                                 "self_heal": "awg-self-heal.timer"})
        self.assertEqual(ns["CONFIG"]["integrity"], "/usr/local/sbin/awg-managed-integrity")
        self.assertEqual({name for name, value in ns["CONFIG"]["features"].items() if ns["truthy"](value)},
                         {"dot", "proxy", "reality", "front", "mobile", "old", "awg_configs", "standby_exit"})
        self.assertEqual(ns["REGISTRY"], REGISTRY)
        self.assertEqual(ns["LOCAL_ONLY"], LOCAL_ONLY)
        state = self.work / "first" / "state"
        ns["PATHS"].update({key: str(state / key) for key in ns["PATHS"]})
        ns["run"] = lambda argv, timeout=5, env=None: subprocess.CompletedProcess(argv, 1, "disabled\n", "")
        ns["CONFIG"]["integrity"] = str(state / "absent")
        rows = {row["key"]: row for row in ns["collect"]()["settings"]}
        self.assertEqual(sorted(rows), sorted(entry["settings"]))
        self.assertEqual((rows["dot"]["effective"], rows["dot"]["source"], rows["dot"]["file"]),
                         (DOT_PAIR, "role", "group_vars/entry.yml"))
        self.assertEqual((rows["reality_dest"]["effective"], rows["reality_dest"]["source"]), ("yandex.ru:443", "default"))
        self.assertEqual((rows["proxy_address"]["effective"], rows["auto_reboot"]["effective"], rows["auto_reboot"]["source"]),
                         ("proxy.soax.com:1337", "включена", "cascade"))
        self.assertEqual({row["level"] for row in rows.values()}, {"OK"})
        # Программа запускается и сама: без root она отказывает одной строкой.
        if os.geteuid() != 0:
            result = subprocess.run([sys.executable, str(self.work / "first" / "exit-managed" / "kalimera-settings")],
                                    capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (1, "", "kalimera-settings запускается от root.\n"))

    def test_deploy_goes_on_when_layers_or_values_cannot_be_written(self) -> None:
        hosts = {
            # Программа слоёв печатает не JSON, а одно из значений вычислить нельзя.
            "entry-managed": {"group": "entry", "settings_layers_script": str(self.work / "garbage.py"),
                              "entry_proxy_server": "{{ 'proxy' | no_such_filter }}"},
            # Программа слоёв завершилась с ошибкой, а значение ссылается на переменную,
            # которой нет: оно записывается как null, остальные - как есть.
            "exit-managed": {"group": "exit", "settings_layers_script": str(self.work / "fail.py"),
                             "exit_warp_enabled": True, "awg_self_heal_enabled": "{{ no_such_variable }}"},
            # Программы слоёв нет вовсе.
            "exit-standby-managed": {"group": "exit", "settings_layers_script": str(self.work / "absent.py")},
            # Роль выключена.
            "front-managed": {"group": "front", "kalimera_settings_enabled": False},
        }
        plays = {"entry": self.site_roles["entry"], "exit": self.site_roles["exit"], "front": self.site_roles["front"]}
        code, recap, log = self.play("second", hosts, plays)
        self.assertEqual(code, 0, log[-3000:])
        self.assertEqual({host: recap[host]["failed"] for host in hosts}, dict.fromkeys(hosts, 0), log[-3000:])
        entry = self.manifest("second", "entry-managed")
        self.assertEqual((entry["schema"], entry["role"], entry["layers"], entry["settings"]), (1, "entry", None, None))
        self.assertEqual(recap["entry-managed"]["rescued"], 2)
        for host, self_heal in (("exit-managed", None), ("exit-standby-managed", True)):
            written = self.manifest("second", host)
            self.assertIsNone(written["layers"])
            self.assertEqual(written["settings"]["self_heal"], {"config": {"awg_self_heal_enabled": self_heal}})
            self.assertEqual(recap[host]["rescued"], 0)
        self.assertEqual(self.manifest("second", "exit-managed")["settings"]["exit_warp"],
                         {"config": {"exit_warp_enabled": True}})
        self.assertFalse((self.work / "second" / "front-managed").exists())
        # Программа с таким файлом говорит, что значения не записаны, и ничего не выдумывает.
        ns = self.program("second", "entry-managed")
        state = self.work / "second" / "state"
        ns["PATHS"].update({key: str(state / key) for key in ns["PATHS"]})
        ns["run"] = lambda argv, timeout=5, env=None: None
        document = ns["collect"]()
        self.assertIs(document["manifest"], False)
        self.assertEqual(document["verdict"]["level"], "WARN")
        self.assertIn("что задаёт конфигурация, не записано", document["verdict"]["text"])

    def test_role_never_stops_the_deploy(self) -> None:
        # Каталог файла настроек создать нельзя (на его месте файл). Роль справочная:
        # сценарий сервера не останавливается, а оператор видит предупреждение.
        (self.work / "fourth").mkdir()
        (self.work / "fourth" / "front-managed").write_text("", encoding="utf-8")
        code, recap, log = self.play("fourth", {"front-managed": {"group": "front"}}, {"front": []})
        self.assertEqual(code, 0, log[-3000:])
        self.assertEqual((recap["front-managed"]["failed"], recap["front-managed"]["rescued"]), (0, 1), log[-3000:])
        self.assertIn("Файл настроек сервера или программа kalimera-settings не обновлены", log)

    def test_variable_of_a_role_outside_the_play_is_written_as_null(self) -> None:
        # Сценарий без роли health: её значения по умолчанию роли settings не видны.
        code, recap, log = self.play("third", {"front-managed": {"group": "front"}}, {"front": []})
        self.assertEqual(code, 0, log[-3000:])
        self.assertEqual(self.manifest("third", "front-managed")["settings"],
                         {"self_heal": {"config": {"awg_self_heal_enabled": None}}})
        ns = self.program("third", "front-managed")
        ns["PATHS"].update({key: str(self.work / "third" / "state" / key) for key in ns["PATHS"]})
        row = ns["collect"]()["settings"][0]
        self.assertEqual((row["key"], row["effective"]), ("self_heal", "значение выпуска по умолчанию"))


if __name__ == "__main__":
    unittest.main()
