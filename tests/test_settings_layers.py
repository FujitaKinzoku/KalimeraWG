"""Слои настроек каскада: какое значение получает сервер и из какого файла.

Требование владельца: по каждой переменной inventory видно значение, которое
действует на каждом сервере, и слой, откуда оно взято: выпуск, каскад, роль или
сервер. Отвечает на это scripts/lib/settings_layers.py: он читает inventory в
том же порядке, что и Ansible, не запуская его и не зная пароля Vault.

Здесь проверяются порядок слоёв (в том числе сверкой с настоящим
ansible-inventory), чтение каталогов и одиночных файлов, пропуск зашифрованных
файлов, скрытие секретов на экране и в JSON, названия серверов, списки
исключений и повторов, экраны и команда.
"""

from __future__ import annotations

import contextlib
import io
import itertools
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
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import deploy_progress  # noqa: E402
import settings_layers  # noqa: E402

MODULE = ROOT / "scripts" / "lib" / "settings_layers.py"
Ui = deploy_progress.KalimeraUi

# Значения, которые не должны появиться ни на одном экране и ни в одном JSON.
# Они записаны словами через пробел: проверка репозитория на секреты не должна
# принять учебное значение за настоящее. FORBIDDEN ловит и обрезанное значение.
PLAINTEXT = "hunter2 not for screens"
NESTED = "innermost material not for screens"
CIPHER = "6162636465666768"
VAULT_BODY = "36313632363336343635"
VAULT_FILE = f"$ANSIBLE_VAULT;1.1;AES256\n{VAULT_BODY}\n"
FORBIDDEN = ("hunter2", "innermost", CIPHER, VAULT_BODY, "vault_telegram_bot_token")

# Каскад из четырёх серверов. Резервный EXIT записан раньше основного: порядок
# серверов задаёт их роль, а не место в файле.
HOSTS = """\
all:
  children:
    entry:
      hosts:
        entry.test:
          ansible_host: 192.0.2.10
    exit:
      hosts:
        exit-b.test:
          ansible_host: 192.0.2.21
          exit_standby: true
          exit_awg_mtu: 1380
          exit_port: 8443
        exit-a.test:
          ansible_host: 192.0.2.20
    front:
      hosts:
        front.test:
          ansible_host: 192.0.2.30
"""
ALL_MAIN = """\
ansible_user: root
awg_mtu: 1420
exit_awg_mtu: 1400
shared_note: общая
proxy_password: @PLAINTEXT@
telegram_bot_token: "{{ vault_telegram_bot_token }}"
entry_endpoint: "{{ ansible_host }}:443"
ssh_password_authentication: false
dns_servers: [192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.5]
limits: {soft: [1, 2], hard: [3], burst: {a: 1}}
ports: [80, 443]
sealed_note: !vault |
  $ANSIBLE_VAULT;1.1;AES256
  @CIPHER@
clients:
  - name: phone
    private_key: @NESTED@
literal: !unsafe "{{ not a template }}"
""".replace("@PLAINTEXT@", PLAINTEXT).replace("@CIPHER@", CIPHER).replace("@NESTED@", NESTED)


def ansible_inventory() -> str | None:
    """Настоящий ansible-inventory: рядом с интерпретатором тестов либо в PATH."""
    beside = Path(sys.executable).with_name("ansible-inventory")
    return str(beside) if beside.is_file() else shutil.which("ansible-inventory")


def colourless(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


class Case(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.inventory = self.root / "inventory" / "production"
        self.roles = self.root / "roles"
        self.inventory.mkdir(parents=True)
        self.roles.mkdir()

    def write(self, relative: str, content: object, base: Path | None = None) -> Path:
        path = (base or self.inventory) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else yaml.safe_dump(content, allow_unicode=True, sort_keys=False)
        path.write_text(text, encoding="utf-8")
        return path

    def default(self, role: str, values: dict) -> None:
        self.write(f"{role}/defaults/main.yml", values, self.roles)

    def load(self) -> settings_layers.Layers:
        return settings_layers.load(self.inventory, self.roles)

    def cascade(self) -> settings_layers.Layers:
        self.write("hosts.yml", HOSTS)
        self.write("group_vars/all/main.yml", ALL_MAIN)
        self.write("group_vars/all/vault.yml", VAULT_FILE)
        self.write("group_vars/entry.yml", {"awg_mtu": 1420, "entry_port": 443})
        self.write("group_vars/exit/10-main.yml", {"exit_awg_mtu": 1420, "exit_port": 443})
        self.write("group_vars/exit/20-extra.yml", {"exit_port": 8443})
        self.write("host_vars/front.test.yml", {"front_domain": "front.test", "shared_note": "общая"})
        self.default("common", {"awg_backup_root": "/root/config-backups", "ansible_user": "admin"})
        self.default("exit", {"exit_awg_mtu": 1280, "exit_keepalive": 25})
        return self.load()

    def two_servers(self, entry: dict | None = None, exit_: dict | None = None) -> None:
        self.write("hosts.yml", {"all": {"children": {
            "entry": {"hosts": {"e1": entry or {}}}, "exit": {"hosts": {"x1": exit_ or {}}},
        }}})


class PrecedenceTests(Case):
    # Уровень inventory, его слой и файл: от низшего к высшему, как у Ansible.
    LEVELS = (
        ("all_inline", "cascade", "hosts.yml"),
        ("group_inline", "role", "hosts.yml"),
        ("gv_all", "cascade", "group_vars/all.yml"),
        ("gv_group", "role", "group_vars/entry.yml"),
        ("host_inline", "host", "hosts.yml"),
        ("hv_host", "host", "host_vars/e1.yml"),
    )

    def at(self, level: str) -> dict:
        """Переменная upto_X задана на всех уровнях до X включительно; значение - имя уровня."""
        names = [name for name, _layer, _file in self.LEVELS]
        return {f"upto_{name}": level for name in names[names.index(level):]}

    def build(self) -> settings_layers.Layers:
        self.write("hosts.yml", {"all": {
            "vars": self.at("all_inline"),
            "children": {
                "entry": {"vars": self.at("group_inline"), "hosts": {"e1": self.at("host_inline")}},
                "exit": {"hosts": {"x1": None}},
            },
        }})
        self.write("group_vars/all.yml", self.at("gv_all"))
        self.write("group_vars/entry.yml", self.at("gv_group"))
        self.write("host_vars/e1.yml", self.at("hv_host"))
        return self.load()

    def test_every_level_overrides_the_lower_ones(self) -> None:
        layers = self.build()
        self.assertEqual(layers.problems, [])
        for index, (level, layer, file) in enumerate(self.LEVELS):
            with self.subTest(level=level):
                found = layers.resolve("e1", f"upto_{level}")
                self.assertEqual((found["value"], found["layer"], found["file"]), (level, layer, file))
                self.assertTrue(found["defined"])
                # Цепочка идёт от низшего к высшему и называет каждый уровень, где переменная задана.
                self.assertEqual([item["value"] for item in found["chain"]],
                                 [name for name, _layer, _file in self.LEVELS[: index + 1]])
                self.assertEqual([(item["layer"], item["file"]) for item in found["chain"]],
                                 [(layer_, file_) for _name, layer_, file_ in self.LEVELS[: index + 1]])

    def test_group_vars_all_outranks_group_vars_written_in_hosts_file(self) -> None:
        # У Ansible vars группы в hosts.yml ниже group_vars/all: слой «каскад» здесь выше слоя «роль».
        found = self.build().resolve("e1", "upto_gv_all")
        self.assertEqual([item["layer"] for item in found["chain"]], ["cascade", "role", "cascade"])
        self.assertEqual((found["layer"], found["file"]), ("cascade", "group_vars/all.yml"))

    def test_server_of_another_role_gets_only_the_cascade_levels(self) -> None:
        layers = self.build()
        self.assertEqual(layers.resolve("x1", "upto_all_inline")["value"], "all_inline")
        self.assertEqual(layers.resolve("x1", "upto_group_inline")["value"], "all_inline")
        for level in ("gv_all", "gv_group", "host_inline", "hv_host"):
            found = layers.resolve("x1", f"upto_{level}")
            self.assertEqual((found["value"], found["layer"], found["file"]),
                             ("gv_all", "cascade", "group_vars/all.yml"))

    def test_directory_and_single_file_are_read_alike(self) -> None:
        self.two_servers()
        self.write("group_vars/all/main.yml", {"a": "каталог all"})
        self.write("group_vars/entry.yml", {"b": "файл entry"})
        self.write("group_vars/exit/main.yml", {"c": "каталог exit"})
        self.write("host_vars/e1/main.yml", {"d": "каталог e1"})
        self.write("host_vars/x1.yaml", {"e": "файл x1"})
        layers = self.load()
        self.assertEqual(layers.problems, [])
        for host, name, layer, file in (
            ("e1", "a", "cascade", "group_vars/all/main.yml"),
            ("e1", "b", "role", "group_vars/entry.yml"),
            ("x1", "c", "role", "group_vars/exit/main.yml"),
            ("e1", "d", "host", "host_vars/e1/main.yml"),
            ("x1", "e", "host", "host_vars/x1.yaml"),
        ):
            found = layers.resolve(host, name)
            self.assertEqual((found["layer"], found["file"]), (layer, file), name)
        self.assertEqual(layers.resolve("x1", "b")["layer"], "unset")
        self.assertEqual(layers.resolve("e1", "e")["layer"], "unset")

    def test_files_of_a_directory_merge_in_name_order(self) -> None:
        self.two_servers()
        self.write("group_vars/all/10-first.yml", {"order": "first", "only_first": 1})
        self.write("group_vars/all/20-second.yml", {"order": "second"})
        self.write("group_vars/all/15-nested/z.yml", {"order": "nested", "nested": True})
        self.write("group_vars/all/data.json", '{"from_json": 1}')
        self.write("group_vars/all/noext", "from_noext: 1\n")
        # Скрытые и резервные файлы и файлы с посторонним расширением Ansible не читает.
        self.write("group_vars/all/.hidden.yml", {"hidden": 1})
        self.write("group_vars/all/backup.yml~", {"backup": 1})
        self.write("group_vars/all/notes.txt", "from_txt: 1\n")
        layers = self.load()
        found = layers.resolve("e1", "order")
        self.assertEqual((found["value"], found["file"]), ("second", "group_vars/all/20-second.yml"))
        self.assertEqual([item["file"] for item in found["chain"]], [
            "group_vars/all/10-first.yml", "group_vars/all/15-nested/z.yml", "group_vars/all/20-second.yml",
        ])
        self.assertEqual(layers.names(), ["from_json", "from_noext", "nested", "only_first", "order"])
        self.assertEqual(layers.problems, [])

    def test_directory_hides_the_file_of_the_same_name(self) -> None:
        self.two_servers()
        self.write("group_vars/all/main.yml", {"a": 1})
        self.write("group_vars/all.yml", {"a": 2, "lost": 1})
        self.write("host_vars/e1.yml", {"b": "yml"})
        self.write("host_vars/e1.yaml", {"b": "yaml", "lost_too": 1})
        layers = self.load()
        self.assertEqual(layers.resolve("e1", "a")["value"], 1)
        self.assertEqual(layers.resolve("e1", "b")["value"], "yml")
        self.assertEqual(layers.names(), ["a", "b"])
        # Незаметно пропадающий файл назван оператору.
        self.assertEqual(layers.problems, [
            "group_vars/all.yml: Ansible его не читает, потому что есть group_vars/all",
            "host_vars/e1.yaml: Ansible его не читает, потому что есть host_vars/e1.yml",
        ])

    def test_release_defaults_are_the_lowest_layer(self) -> None:
        layers = self.cascade()
        found = layers.resolve("entry.test", "exit_keepalive")
        self.assertEqual((found["layer"], found["file"], found["value"], found["defined"]),
                         ("default", "roles/exit/defaults/main.yml", 25, False))
        chain = layers.resolve("exit-a.test", "exit_awg_mtu")["chain"]
        self.assertEqual([(item["layer"], item["value"]) for item in chain],
                         [("default", 1280), ("cascade", 1400), ("role", 1420)])
        missing = layers.resolve("entry.test", "no_such_setting")
        self.assertEqual((missing["layer"], missing["file"], missing["defined"], missing["chain"]),
                         ("unset", "", False, []))
        self.assertNotIn("value", missing)
        # Значения выпуска в список имён inventory не входят.
        self.assertNotIn("exit_keepalive", layers.names())
        self.assertIn("exit_keepalive", layers.default_names())

    def test_default_of_the_role_named_like_the_group_is_the_closest(self) -> None:
        self.cascade()
        self.default("front", {"front_relay_enabled": "{{ front_enabled | bool }}"})
        self.default("sing_box", {"front_relay_enabled": False})
        layers = self.load()
        front = layers.resolve("front.test", "front_relay_enabled")
        self.assertEqual((front["file"], front["expression"]), ("roles/front/defaults/main.yml", True))
        self.assertEqual(layers.resolve("entry.test", "front_relay_enabled")["file"],
                         "roles/sing_box/defaults/main.yml")
        self.assertEqual(len(front["chain"]), 2)

    def test_roles_directory_is_found_beside_the_inventory(self) -> None:
        self.cascade()
        layers = settings_layers.load(self.inventory)
        self.assertEqual(layers.resolve("entry.test", "exit_keepalive")["layer"], "default")
        # Вместо каталога можно передать сам hosts.yml: остальное Ansible ищет рядом с ним.
        by_file = settings_layers.load(self.inventory / "hosts.yml", self.roles)
        self.assertEqual(by_file.hosts, layers.hosts)
        self.assertEqual(by_file.resolve("exit-b.test", "exit_awg_mtu"), layers.resolve("exit-b.test", "exit_awg_mtu"))


class HostTests(Case):
    def test_order_titles_and_groups_of_a_full_cascade(self) -> None:
        layers = self.cascade()
        self.assertEqual(layers.hosts, ["entry.test", "exit-a.test", "exit-b.test", "front.test"])
        self.assertEqual([layers.title(host) for host in layers.hosts],
                         ["ENTRY", "EXIT основной", "EXIT резервный", "FRONT"])
        self.assertEqual([layers.groups(host) for host in layers.hosts], [["entry"], ["exit"], ["exit"], ["front"]])

    def test_single_exit_and_missing_front(self) -> None:
        self.two_servers()
        layers = self.load()
        self.assertEqual(layers.hosts, ["e1", "x1"])
        self.assertEqual([layers.title(host) for host in layers.hosts], ["ENTRY", "EXIT"])
        self.assertEqual(layers.problems, [])

    def test_standby_mark_is_read_from_any_server_level(self) -> None:
        self.write("hosts.yml", {"all": {"children": {
            "entry": {"hosts": {"e1": None}}, "exit": {"hosts": {"x2": None, "x1": None}},
        }}})
        self.write("host_vars/x2.yml", {"exit_standby": True})
        layers = self.load()
        self.assertEqual(layers.hosts, ["e1", "x1", "x2"])
        self.assertEqual([layers.title(host) for host in layers.hosts], ["ENTRY", "EXIT основной", "EXIT резервный"])

    def test_servers_with_the_same_title_are_told_apart_by_name(self) -> None:
        self.write("hosts.yml", {"all": {"children": {
            "entry": {"hosts": {"e1": None}}, "exit": {"hosts": {"x1": None, "x2": None}},
            "front": {"hosts": {"f1": None, "f2": None}},
        }}})
        layers = self.load()
        self.assertEqual([layers.title(host) for host in layers.hosts],
                         ["ENTRY", "EXIT основной x1", "EXIT основной x2", "FRONT f1", "FRONT f2"])

    def test_unknown_server_is_an_error_not_an_empty_answer(self) -> None:
        layers = self.cascade()
        for call in (
            lambda: layers.resolve("ghost", "awg_mtu"), lambda: layers.title("ghost"), lambda: layers.groups("ghost"),
            lambda: settings_layers.manifest(layers, "ghost", ["awg_mtu"]),
        ):
            with self.assertRaises(settings_layers.UnknownHost) as caught:
                call()
            self.assertEqual(str(caught.exception), "сервера ghost нет в inventory")


class SecretTests(Case):
    def everything(self, layers: settings_layers.Layers) -> str:
        """Всё, что модуль способен вывести: экраны, простой текст, JSON, сообщения о файлах."""
        parts: list[str] = []
        views = [(None, False), (None, True)] + [(name, False) for name in (*layers.names(), "no_such_setting")]
        for name, show_all in views:
            parts += settings_layers.plain(layers, name, show_all)
            for fancy in (False, True):
                parts += settings_layers.screen(layers, Ui(io.StringIO(), fancy=fancy, width=100), name, show_all)
        parts.append(json.dumps(settings_layers.report(layers, detailed=True), ensure_ascii=False))
        for host in layers.hosts:
            parts.append(json.dumps(settings_layers.manifest(layers, host, layers.names()), ensure_ascii=False))
        return "\n".join(parts + layers.problems + layers.encrypted)

    def test_whole_file_vault_is_skipped_and_listed(self) -> None:
        layers = self.cascade()
        self.assertEqual(layers.encrypted, ["group_vars/all/vault.yml"])
        self.assertEqual(layers.problems, [])
        self.assertIn("  group_vars/all/vault.yml: зашифрован, значения не показаны", settings_layers.plain(layers))
        self.assertEqual(settings_layers.report(layers)["encrypted"], ["group_vars/all/vault.yml"])

    def test_inline_vault_is_a_secret_without_a_value(self) -> None:
        # Имя переменной не секретное: значение скрыто из-за тега !vault.
        self.assertFalse(settings_layers.secret_name("sealed_note"))
        found = self.cascade().resolve("entry.test", "sealed_note")
        self.assertEqual((found["layer"], found["file"], found["secret"]), ("cascade", "group_vars/all/main.yml", True))
        self.assertNotIn("value", found)
        self.assertEqual(found["chain"], [{"layer": "cascade", "file": "group_vars/all/main.yml", "secret": True}])

    def test_secret_names_are_masked_everywhere(self) -> None:
        layers = self.cascade()
        for name in ("proxy_password", "clients", "sealed_note", "telegram_bot_token"):
            with self.subTest(name=name):
                found = layers.resolve("entry.test", name)
                self.assertTrue(found["secret"])
                self.assertNotIn("value", found)
                self.assertTrue(all("value" not in item for item in found["chain"]))
        shown = self.everything(layers)
        for forbidden in FORBIDDEN:
            self.assertNotIn(forbidden, shown)
        self.assertIn("  proxy_password: скрыто", settings_layers.plain(layers, show_all=True))
        self.assertIn("  действует: скрыто · каскад · group_vars/all/main.yml",
                      settings_layers.plain(layers, "proxy_password"))

    def test_secret_name_rule(self) -> None:
        hidden = "vault_anything proxy_password admin_passwd api_secret bot_token awg_private transit_psk"
        hidden += " soax_credentials entry_public_key authorized_keys PROXY_PASSWORD"
        for name in hidden.split():
            self.assertTrue(settings_layers.secret_name(name), name)
        # То, что выдаёт каскад наблюдателю или относится к владельцу, тоже скрыто:
        # вывод команды виден без пароля sudo.
        hidden = "entry_awg0_obfuscation exit_awg_obfuscation front_xhttp_path front_site_seed front_certbot_email"
        hidden += " reality_short_id vless_uuid front_xhttp_disguise_names runtime_secrets_recovery_key"
        for name in hidden.split():
            self.assertTrue(settings_layers.secret_name(name), name)
        for name in "awg_mtu keyboard keys_count entry_port".split():
            self.assertFalse(settings_layers.secret_name(name), name)
        # Имя роли runtime_secrets в начале - не признак секрета: это пороги, пути и сроки.
        for name in ("runtime_secrets_threshold runtime_secrets_share_index runtime_secrets_enabled "
                     "runtime_secrets_ctl_path runtime_secrets_peer_timeout_seconds").split():
            self.assertFalse(settings_layers.secret_name(name), name)
        example = settings_layers.load(ROOT / "inventory" / "example", ROOT / "roles")
        masked = sorted(name for name in example.names()
                        if any(example.resolve(host, name)["secret"] for host in example.hosts))
        self.assertEqual(masked, ["entry_awg0_obfuscation", "entry_awg1_obfuscation", "entry_mobile_awg_obfuscation",
                                  "exit_awg_obfuscation"])
        # Выключатель с секретным именем показывается: в нём нечего скрывать.
        self.assertFalse(settings_layers.secret_value("ssh_password_authentication", False))
        self.assertTrue(settings_layers.secret_value("ssh_password_authentication", "no"))
        self.assertEqual(self.cascade().resolve("entry.test", "ssh_password_authentication")["value"], False)

    def test_expression_flag(self) -> None:
        layers = self.cascade()
        self.assertTrue(layers.resolve("entry.test", "entry_endpoint")["expression"])
        self.assertEqual(layers.resolve("entry.test", "entry_endpoint")["value"], "{{ ansible_host }}:443")
        self.assertTrue(layers.resolve("entry.test", "telegram_bot_token")["expression"])
        self.assertFalse(layers.resolve("entry.test", "awg_mtu")["expression"])
        # !unsafe запрещает Ansible вычислять шаблон: такая строка - не выражение.
        literal = layers.resolve("entry.test", "literal")
        self.assertEqual((literal["value"], literal["expression"]), ("{{ not a template }}", False))
        self.write("group_vars/entry.yml", {"blocks": ["{% if x %}a{% endif %}"], "plain_list": ["a", "b"]})
        layers = self.load()
        self.assertTrue(layers.resolve("entry.test", "blocks")["expression"])
        self.assertFalse(layers.resolve("entry.test", "plain_list")["expression"])


class ProblemTests(Case):
    def test_broken_files_are_reported_and_do_not_stop_the_reading(self) -> None:
        self.cascade()
        self.write("group_vars/entry.yml", f"entry_port: 443\nbroken: [1, 2\nleak: {PLAINTEXT}\n")
        self.write("group_vars/exit/10-main.yml", "- a\n- b\n")
        (self.inventory / "host_vars" / "front.test.yml").write_bytes(b"\xff\xfe\x00not utf-8")
        self.write("group_vars/all/zz-code.yml", "run: !!python/object/apply:os.system ['true']\n")
        layers = self.load()
        self.assertEqual(len(layers.problems), 4, layers.problems)
        self.assertRegex(layers.problems[0], r"^group_vars/all/zz-code\.yml: ошибка YAML")
        self.assertRegex(layers.problems[1], r"^group_vars/entry\.yml: ошибка YAML, строка \d+$")
        self.assertEqual(layers.problems[2:], [
            "group_vars/exit/10-main.yml: ожидался словарь переменных",
            "host_vars/front.test.yml: файл не в кодировке UTF-8",
        ])
        # Сообщение об ошибке не цитирует строку файла: в ней может быть секрет.
        self.assertNotIn("hunter2", "\n".join(layers.problems))
        # Остальные файлы прочитаны.
        self.assertEqual(layers.resolve("exit-a.test", "exit_port")["value"], 8443)
        self.assertEqual(layers.resolve("entry.test", "awg_mtu")["layer"], "cascade")
        text = "\n".join(settings_layers.plain(layers))
        self.assertIn("  group_vars/exit/10-main.yml: ожидался словарь переменных", text)
        self.assertIn("Не прочитано файлов: 4, сводка неполная", text)
        screen = settings_layers.screen(layers, Ui(io.StringIO(), fancy=False, width=100))
        self.assertTrue(any(line.startswith("│ WARN  настроек в inventory:") for line in screen), screen[-8:])

    @unittest.skipIf(os.geteuid() == 0, "root читает файлы без прав доступа")
    def test_file_and_directory_without_access_are_reported(self) -> None:
        self.cascade()
        closed_file = self.inventory / "group_vars" / "entry.yml"
        closed_directory = self.inventory / "group_vars" / "exit"
        self.addCleanup(closed_file.chmod, 0o600)
        self.addCleanup(closed_directory.chmod, 0o700)
        closed_file.chmod(0)
        closed_directory.chmod(0)
        layers = self.load()
        self.assertEqual(layers.problems, [
            "group_vars/entry.yml: нет прав на чтение", "group_vars/exit: каталог не читается",
        ])
        self.assertEqual(layers.resolve("exit-a.test", "exit_awg_mtu")["layer"], "cascade")
        self.assertEqual(layers.resolve("entry.test", "entry_port")["layer"], "unset")

    def test_missing_or_broken_hosts_file_leaves_no_servers(self) -> None:
        layers = self.load()
        self.assertEqual((layers.hosts, layers.names(), layers.problems), ([], [], ["hosts.yml: файл не найден"]))
        self.assertEqual(settings_layers.report(layers)["counts"], {"names": 0, "exceptions": 0, "duplicates": 0})
        self.assertIn("ИСКЛЮЧЕНИЯ (значение роли или сервера вместо общего)", settings_layers.plain(layers))
        for content in ("all: [", "- all\n", "all: text\n", "all:\n  children:\n    entry:\n      hosts: [e1]\n"):
            with self.subTest(content=content):
                self.write("hosts.yml", content)
                layers = self.load()
                self.assertEqual(layers.hosts, [])
                self.assertEqual(len(layers.problems), 1)
                self.assertTrue(layers.problems[0].startswith("hosts.yml: "), layers.problems)

    def test_group_looped_through_a_yaml_anchor_does_not_hang(self) -> None:
        self.write("hosts.yml", "all: &loop\n  hosts:\n    e1:\n  children:\n    entry: *loop\n")
        self.assertEqual(self.load().hosts, ["e1"])

    def test_missing_roles_directory_is_reported(self) -> None:
        self.two_servers()
        layers = settings_layers.load(self.inventory, self.root / "nowhere")
        self.assertEqual(len(layers.problems), 1)
        self.assertTrue(layers.problems[0].endswith("каталог ролей не найден, значения выпуска не прочитаны"))

    def test_files_of_absent_groups_and_servers_are_named_idle(self) -> None:
        self.two_servers()
        self.write("group_vars/front.yml", {"front_enabled": True})
        self.write("host_vars/old.yml", {"stale": 1})
        layers = self.load()
        self.assertEqual(layers.names(), [])
        self.assertEqual([(item["file"], item["scope"]) for item in settings_layers.report(layers)["idle"]],
                         [("group_vars/front.yml", "front"), ("host_vars/old.yml", "old")])
        text = settings_layers.plain(layers)
        self.assertIn("  group_vars/front.yml: не действует, серверов группы front в hosts.yml нет", text)
        self.assertIn("  host_vars/old.yml: не действует, сервера old в hosts.yml нет", text)
        # Настройка из такого файла известна, но ни на одном сервере не действует.
        self.assertTrue(layers.knows("front_enabled"))
        self.assertEqual(layers.resolve("e1", "front_enabled")["layer"], "unset")
        self.assertIn("задана и в group_vars/front.yml: файл не действует, его серверов в hosts.yml нет",
                      settings_layers.plain(layers, "front_enabled"))


class ManifestTests(Case):
    def test_manifest_names_layer_and_file_without_values(self) -> None:
        layers = self.cascade()
        names = ["exit_awg_mtu", "awg_mtu", "exit_port", "exit_keepalive", "no_such_setting", "proxy_password"]
        found = settings_layers.manifest(layers, "exit-b.test", names)
        self.assertEqual(found, {
            "host": "exit-b.test",
            "title": "EXIT резервный",
            "settings": {
                "exit_awg_mtu": {"layer": "host", "file": "hosts.yml", "defined": True, "secret": False},
                "awg_mtu": {"layer": "cascade", "file": "group_vars/all/main.yml", "defined": True, "secret": False},
                "exit_port": {"layer": "host", "file": "hosts.yml", "defined": True, "secret": False},
                "exit_keepalive": {"layer": "default", "file": "roles/exit/defaults/main.yml", "defined": False,
                                   "secret": False},
                "no_such_setting": {"layer": "unset", "file": "", "defined": False, "secret": False},
                "proxy_password": {"layer": "cascade", "file": "group_vars/all/main.yml", "defined": True,
                                   "secret": True},
            },
            "encrypted": ["group_vars/all/vault.yml"],
        })
        self.assertEqual(list(found["settings"]), names)
        entry = settings_layers.manifest(layers, "entry.test", ["exit_awg_mtu", "awg_mtu"])
        self.assertEqual(entry["settings"]["exit_awg_mtu"]["layer"], "cascade")
        self.assertEqual((entry["settings"]["awg_mtu"]["layer"], entry["settings"]["awg_mtu"]["file"]),
                         ("role", "group_vars/entry.yml"))


class ReportTests(Case):
    def test_values_are_counted_per_layer_and_file(self) -> None:
        data = settings_layers.report(self.cascade())
        self.assertEqual(
            [(item["layer"], item["word"], item["values"]) for item in data["layers"]],
            [("default", "выпуск", 4), ("cascade", "каскад", 14), ("role", "роль", 5), ("host", "сервер", 9)],
        )
        by_layer = {item["layer"]: [(part["title"], part["file"], part["values"]) for part in item["files"]]
                    for item in data["layers"]}
        self.assertEqual(by_layer["cascade"], [("все серверы", "group_vars/all/main.yml", 14)])
        self.assertEqual(by_layer["role"], [
            ("ENTRY", "group_vars/entry.yml", 2),
            ("EXIT", "group_vars/exit/10-main.yml", 2), ("EXIT", "group_vars/exit/20-extra.yml", 1),
        ])
        self.assertEqual(by_layer["host"], [
            ("ENTRY", "hosts.yml", 1), ("EXIT основной", "hosts.yml", 1), ("EXIT резервный", "hosts.yml", 4),
            ("FRONT", "hosts.yml", 1), ("FRONT", "host_vars/front.test.yml", 2),
        ])
        self.assertEqual([part["file"] for part in data["layers"][0]["files"]],
                         ["roles/common/defaults/main.yml", "roles/exit/defaults/main.yml"])
        self.assertEqual(data["counts"], {"names": 19, "exceptions": 3, "duplicates": 3})
        self.assertEqual(data["hosts"][2], {"host": "exit-b.test", "title": "EXIT резервный", "groups": ["exit"]})
        self.assertNotIn("settings", data)

    def test_exceptions_are_values_of_a_role_or_a_server_over_a_lower_layer(self) -> None:
        exceptions = settings_layers.report(self.cascade())["exceptions"]
        self.assertEqual(
            [(item["name"], item["title"], item["hosts"], item["layer"], item["value"],
              item["over"]["layer"], item["over"]["value"]) for item in exceptions],
            [
                ("exit_awg_mtu", "EXIT", ["exit-a.test", "exit-b.test"], "role", 1420, "cascade", 1400),
                ("exit_awg_mtu", "EXIT резервный", ["exit-b.test"], "host", 1380, "role", 1420),
                # Два файла одной роли: действует тот, что позже по имени.
                ("exit_port", "EXIT", ["exit-a.test", "exit-b.test"], "role", 8443, "role", 443),
            ],
        )
        self.assertEqual((exceptions[2]["file"], exceptions[2]["over"]["file"]),
                         ("group_vars/exit/20-extra.yml", "group_vars/exit/10-main.yml"))

    def test_duplicates_are_the_same_value_in_two_layers(self) -> None:
        duplicates = settings_layers.report(self.cascade())["duplicates"]
        self.assertEqual(
            [(item["name"], item["title"], item["layer"], item["file"], item["over"]["layer"], item["over"]["file"])
             for item in duplicates],
            [
                ("awg_mtu", "ENTRY", "role", "group_vars/entry.yml", "cascade", "group_vars/all/main.yml"),
                ("exit_port", "EXIT резервный", "host", "hosts.yml", "role", "group_vars/exit/20-extra.yml"),
                ("shared_note", "FRONT", "host", "host_vars/front.test.yml", "cascade", "group_vars/all/main.yml"),
            ],
        )

    def test_true_and_one_are_different_values(self) -> None:
        self.two_servers()
        self.write("group_vars/all.yml", {"flag": True, "count": 1, "text": "1"})
        self.write("group_vars/entry.yml", {"flag": 1, "count": "1", "text": "1"})
        data = settings_layers.report(self.load())
        self.assertEqual([item["name"] for item in data["exceptions"]], ["count", "flag"])
        self.assertEqual([item["name"] for item in data["duplicates"]], ["text"])

    def test_upper_record_is_redundant_only_when_it_repeats_the_lower_one_on_every_server(self) -> None:
        # У ENTRY group_vars/all повторяет vars группы из hosts.yml, но для EXIT это единственная запись.
        self.write("hosts.yml", {"all": {"children": {
            "entry": {"vars": {"shared": 1}, "hosts": {"e1": None}}, "exit": {"hosts": {"x1": None}},
        }}})
        self.write("group_vars/all.yml", {"shared": 1})
        data = settings_layers.report(self.load())
        self.assertEqual((data["exceptions"], data["duplicates"]), ([], []))

    def test_secret_exception_carries_no_values(self) -> None:
        self.two_servers(exit_={"proxy_password": f"other {PLAINTEXT}"})
        self.write("group_vars/all.yml", {"proxy_password": PLAINTEXT})
        data = settings_layers.report(self.load())
        self.assertEqual(len(data["exceptions"]), 1)
        item = data["exceptions"][0]
        self.assertEqual((item["secret"], item["over"]["secret"]), (True, True))
        self.assertNotIn("value", item)
        self.assertNotIn("value", item["over"])
        self.assertIn("  proxy_password · EXIT · скрыто (сервер, hosts.yml) вместо скрыто (каскад, group_vars/all.yml)",
                      settings_layers.plain(self.load()))

    def test_detailed_report_resolves_every_setting_for_every_server(self) -> None:
        layers = self.cascade()
        data = settings_layers.report(layers, detailed=True)
        self.assertEqual(sorted(data["settings"]), layers.names())
        self.assertEqual(list(data["settings"]["exit_awg_mtu"]), layers.hosts)
        self.assertEqual(data["settings"]["exit_awg_mtu"]["exit-b.test"], layers.resolve("exit-b.test", "exit_awg_mtu"))
        json.dumps(data)


class ScreenTests(Case):
    def ui(self, fancy: bool = False, width: int = 100) -> Ui:
        return Ui(io.StringIO(), fancy=fancy, width=width)

    def test_plain_overview(self) -> None:
        lines = settings_layers.plain(self.cascade())
        self.assertEqual(lines, [
            "СЛОИ НАСТРОЕК (от низшего к высшему)",
            "  выпуск · все серверы · roles/*/defaults, файлов: 2 · значений: 4",
            "  каскад · все серверы · group_vars/all/main.yml · значений: 14",
            "  роль · ENTRY · group_vars/entry.yml · значений: 2",
            "  роль · EXIT · group_vars/exit/10-main.yml · значений: 2",
            "  роль · EXIT · group_vars/exit/20-extra.yml · значений: 1",
            "  сервер · ENTRY · hosts.yml · значений: 1",
            "  сервер · EXIT основной · hosts.yml · значений: 1",
            "  сервер · EXIT резервный · hosts.yml · значений: 4",
            "  сервер · FRONT · hosts.yml · значений: 1",
            "  сервер · FRONT · host_vars/front.test.yml · значений: 2",
            "  group_vars/all/vault.yml: зашифрован, значения не показаны",
            "",
            "ИСКЛЮЧЕНИЯ (значение роли или сервера вместо общего)",
            "  exit_awg_mtu · EXIT · 1420 (роль, group_vars/exit/10-main.yml) "
            "вместо 1400 (каскад, group_vars/all/main.yml)",
            "  exit_awg_mtu · EXIT резервный · 1380 (сервер, hosts.yml) "
            "вместо 1420 (роль, group_vars/exit/10-main.yml)",
            "  exit_port · EXIT · 8443 (роль, group_vars/exit/20-extra.yml) "
            "вместо 443 (роль, group_vars/exit/10-main.yml)",
            "",
            "ЗАДАНО ДВАЖДЫ (одно значение в двух слоях)",
            "  group_vars/entry.yml (роль ENTRY) повторяет group_vars/all/main.yml (каскад): awg_mtu",
            "  hosts.yml (сервер EXIT резервный) повторяет group_vars/exit/20-extra.yml (роль): exit_port",
            "  host_vars/front.test.yml (сервер FRONT) повторяет group_vars/all/main.yml (каскад): shared_note",
            "  запись в верхнем слое лишняя: её можно убрать, значение не изменится",
            "",
            "Итог: настроек в inventory: 19 · исключений: 3 · задано дважды: 3",
            "подробно об одной настройке: kalimera-settings layers ИМЯ",
            "все значения: kalimera-settings layers --all",
        ])

    def test_overview_screen_has_the_sections_and_the_closing_box(self) -> None:
        layers = self.cascade()
        lines = settings_layers.screen(layers, self.ui())
        text = "\n".join(lines)
        self.assertNotIn("\x1b", text)
        self.assertTrue(lines[0].startswith("KalimeraWG · слои настроек"))
        for heading in ("▌ СЛОИ НАСТРОЕК ", "▌ ИСКЛЮЧЕНИЯ ", "▌ ЗАДАНО ДВАЖДЫ "):
            self.assertEqual(sum(line.startswith(heading) for line in lines), 1, heading)
        self.assertRegex(text, r"\n  Слой +Для кого +Файл +Значений\n")
        self.assertRegex(text, r"\n  выпуск +все серверы +roles/\*/defaults, файлов: 2 +4 *\n")
        self.assertRegex(text, r"\n  роль +ENTRY +group_vars/entry\.yml +2 *\n"
                               r" +EXIT +group_vars/exit/10-main\.yml +2 *\n")
        self.assertRegex(text, r"\n  ○ group_vars/all/vault\.yml: зашифрован, значения не показаны\n")
        self.assertRegex(text, r"\n  exit_awg_mtu +EXIT резервный +1380 \(сервер\) вместо 1420 \(роль\) *\n")
        # Два файла одного слоя различаются именем файла.
        self.assertRegex(text, r"\n  exit_port +EXIT +8443 \(роль, 20-extra\.yml\) "
                               r"вместо 443 \(роль, 10-main\.yml\) *\n")
        self.assertRegex(text, r"\n  · hosts\.yml \(сервер EXIT резервный\) повторяет group_vars/exit/20-extra\.yml "
                               r"\(роль\)\n      exit_port\n")
        self.assertIn("\n  → запись в верхнем слое лишняя: её можно убрать, значение не изменится\n", text)
        box = lines[-6:]
        self.assertTrue(box[0].startswith("┌") and box[-1].startswith("└"), box)
        self.assertIn("│ OK  настроек в inventory: 19 · исключений: 3 · задано дважды: 3", box[1])
        self.assertIn("│ подробно об одной настройке: kalimera-settings layers ИМЯ", box[3])
        self.assertIn("│ все значения: kalimera-settings layers --all", box[4])
        # В терминале тот же текст, отличие только в цвете и отметках состояния.
        fancy = [colourless(line) for line in settings_layers.screen(layers, self.ui(fancy=True))]
        self.assertEqual([line for line in fancy if "▌" in line or "│" in line],
                         [line for line in lines if "▌" in line or "│" in line])

    def test_quiet_inventory_says_there_is_nothing_to_report(self) -> None:
        self.two_servers()
        self.write("group_vars/all.yml", {"a": 1})
        layers = self.load()
        text = "\n".join(settings_layers.screen(layers, self.ui()))
        self.assertIn("  ✓ исключений нет: у ролей и серверов нет значений поверх общих", text)
        self.assertIn("  ✓ повторов нет", text)
        self.assertNotIn("лишняя", text)
        plain = settings_layers.plain(layers)
        self.assertIn("  исключений нет", plain)
        self.assertIn("  повторов нет", plain)

    def test_one_setting_shows_the_value_the_layer_the_file_and_the_chain(self) -> None:
        layers = self.cascade()
        self.assertEqual(settings_layers.plain(layers, "exit_awg_mtu"), [
            "Настройка exit_awg_mtu",
            "",
            "ENTRY, FRONT (entry.test, front.test)",
            "  действует: 1400 · каскад · group_vars/all/main.yml",
            "  перекрыто: 1280 · выпуск · roles/exit/defaults/main.yml",
            "",
            "EXIT основной (exit-a.test)",
            "  действует: 1420 · роль · group_vars/exit/10-main.yml",
            "  перекрыто: 1400 · каскад · group_vars/all/main.yml",
            "  перекрыто: 1280 · выпуск · roles/exit/defaults/main.yml",
            "",
            "EXIT резервный (exit-b.test)",
            "  действует: 1380 · сервер · hosts.yml",
            "  перекрыто: 1420 · роль · group_vars/exit/10-main.yml",
            "  перекрыто: 1400 · каскад · group_vars/all/main.yml",
            "  перекрыто: 1280 · выпуск · roles/exit/defaults/main.yml",
        ])
        text = "\n".join(settings_layers.screen(layers, self.ui(), "exit_awg_mtu"))
        self.assertTrue(text.startswith("KalimeraWG · настройка exit_awg_mtu"))
        self.assertRegex(text, r"\n▌ EXIT резервный ─+ exit-b\.test\n  действует  ✓ 1380 · сервер · hosts\.yml\n"
                               r"  перекрыто  ○ 1420 · роль · group_vars/exit/10-main\.yml\n")

    def test_setting_known_only_to_the_release_says_so(self) -> None:
        layers = self.cascade()
        self.assertEqual(settings_layers.plain(layers, "exit_keepalive"), [
            "Настройка exit_keepalive",
            "",
            "все серверы (entry.test, exit-a.test, exit-b.test, front.test)",
            "  действует: 25 · выпуск · roles/exit/defaults/main.yml",
            "  в inventory не задана: действует значение выпуска",
        ])
        text = "\n".join(settings_layers.screen(layers, self.ui(), "exit_keepalive"))
        self.assertIn("  → в inventory не задана: действует значение выпуска", text)

    def test_setting_absent_on_a_server_and_long_value_in_full(self) -> None:
        layers = self.cascade()
        lines = settings_layers.plain(layers, "front_domain")
        self.assertIn("ENTRY, EXIT (entry.test, exit-a.test, exit-b.test)", lines)
        self.assertIn("  не задано: значения нет ни в inventory, ни в выпуске", lines)
        self.assertIn("  действует: front.test · сервер · host_vars/front.test.yml", lines)
        lines = settings_layers.plain(layers, "limits")
        self.assertIn("  действует: словарь из 3 ключей · каскад · group_vars/all/main.yml", lines)
        # Сокращённое значение одной настройки показано ниже целиком.
        self.assertIn("      burst:", lines)
        self.assertIn("        a: 1", lines)
        self.assertIn("  значение - выражение: показано как записано, без вычисления",
                      settings_layers.plain(layers, "entry_endpoint"))

    def test_unknown_setting_offers_close_names(self) -> None:
        layers = self.cascade()
        self.assertFalse(layers.knows("exit_awg_mtuu"))
        self.assertEqual(settings_layers.plain(layers, "exit_awg_mtuu"), [
            "настройки exit_awg_mtuu нет ни в inventory, ни в значениях выпуска",
            "похожие имена: exit_awg_mtu, awg_mtu",
            "зашифрованные файлы не читаются, настройка может быть в них: group_vars/all/vault.yml",
            "все значения: kalimera-settings layers --all",
        ])
        lines = settings_layers.screen(layers, self.ui(), "exit_keepaliv")
        self.assertIn("│ FAIL  настройки exit_keepaliv нет ни в inventory, ни в значениях выпуска", "\n".join(lines))
        # Значение выпуска тоже подсказывается.
        self.assertIn("│ похожие имена: exit_keepalive", "\n".join(lines))

    def test_all_values_are_grouped_by_the_file_that_wins(self) -> None:
        lines = settings_layers.plain(self.cascade(), show_all=True)
        blocks = [line for line in lines if line and not line.startswith("  ")]
        self.assertEqual(blocks, [
            "каскад · group_vars/all/main.yml · все серверы",
            "роль · group_vars/entry.yml · ENTRY",
            "роль · group_vars/exit/10-main.yml · EXIT",
            "роль · group_vars/exit/20-extra.yml · EXIT",
            "сервер · hosts.yml · ENTRY",
            "сервер · hosts.yml · EXIT основной",
            "сервер · hosts.yml · EXIT резервный",
            "сервер · hosts.yml · FRONT",
            "сервер · host_vars/front.test.yml · FRONT",
            "group_vars/all/vault.yml: зашифрован, значения не показаны",
            "подробно об одной настройке: kalimera-settings layers ИМЯ",
        ])
        start = lines.index("каскад · group_vars/all/main.yml · все серверы")
        self.assertEqual(lines[start + 1: lines.index("", start)], [
            "  ansible_user: root",
            "  awg_mtu: 1420 · кроме: ENTRY",
            "  clients: скрыто",
            "  dns_servers: список из 5",
            "  entry_endpoint: {{ ansible_host }}:443",
            "  exit_awg_mtu: 1400 · кроме: EXIT",
            "  limits: словарь из 3 ключей",
            "  literal: {{ not a template }}",
            "  ports: [80, 443]",
            "  proxy_password: скрыто",
            "  sealed_note: скрыто",
            "  shared_note: общая · кроме: FRONT",
            "  ssh_password_authentication: false",
            "  telegram_bot_token: скрыто",
        ])
        # Значение роли, перекрытое на одном из её серверов; перекрытое везде не показано.
        self.assertIn("  exit_awg_mtu: 1420 · кроме: EXIT резервный", lines)
        self.assertIn("  exit_port: 8443 · кроме: EXIT резервный", lines)
        self.assertNotIn("  exit_port: 443", lines)
        text = "\n".join(settings_layers.screen(self.load(), self.ui(), show_all=True))
        self.assertRegex(text, r"\n▌ роль · group_vars/exit/10-main\.yml ─+ EXIT\n  Настройка +Значение\n"
                               r"  exit_awg_mtu +1420 · кроме: EXIT резервный *\n")

    def test_value_is_shortened_to_one_line(self) -> None:
        brief = settings_layers.brief
        self.assertEqual(brief([1, 2, 3, 4, 5]), "[1, 2, 3, 4, 5]")
        self.assertEqual(brief(["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"]), "список из 5")
        self.assertEqual(brief([{"a": 1}, {"b": 2}]), "список из 2")
        self.assertEqual(brief({"a": [1], "b": 2, "c": 3}), "словарь из 3 ключей")
        self.assertEqual(brief({str(index): [index] for index in range(21)}), "словарь из 21 ключа")
        self.assertEqual(brief({str(index): [index] for index in range(11)}), "словарь из 11 ключей")
        self.assertEqual(brief({"jc": 8, "jmin": 64}), "{jc: 8, jmin: 64}")
        self.assertEqual((brief([]), brief({}), brief(""), brief(None), brief(True), brief(1.5)),
                         ("[]", "{}", '""', "null", "true", "1.5"))
        self.assertEqual(brief("первая строка\n  вторая строка\n"), "первая строка вторая строка")
        self.assertEqual(brief("x" * 100, 20), "x" * 19 + "…")

    def test_nothing_is_wider_than_the_screen(self) -> None:
        layers = self.cascade()
        self.write("group_vars/exit/30-long.yml", {
            "exit_very_long_setting_name_for_the_width_check": "значение " * 30, "exit_awg_mtu": "текст " * 40,
        })
        layers = self.load()
        for width in (48, 60, 80, 100):
            for name, show_all in ((None, False), (None, True), ("exit_awg_mtu", False), ("limits", False),
                                   ("no_such_setting", False)):
                for line in settings_layers.screen(layers, self.ui(fancy=True, width=width), name, show_all):
                    with self.subTest(width=width, name=name, show_all=show_all):
                        self.assertLessEqual(len(colourless(line)), width, colourless(line))


class CommandTests(Case):
    def run_main(self, *arguments: str, style: str = "plain") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": style}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = settings_layers.main(["--inventory", str(self.inventory), "--roles", str(self.roles), *arguments])
        return code, out.getvalue(), err.getvalue()

    def test_manifest_for_ansible_is_pure_json(self) -> None:
        layers = self.cascade()
        names = ["exit_awg_mtu", "exit_keepalive", "no_such_setting", "proxy_password"]
        result = subprocess.run(
            [sys.executable, str(MODULE), "--inventory", str(self.inventory), "--roles", str(self.roles),
             "--host", "exit-b.test", "--names", ",".join(names), "--json"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(json.loads(result.stdout), settings_layers.manifest(layers, "exit-b.test", names))
        # Вывод читает Ansible: в нём только ASCII, от локали он не зависит.
        self.assertTrue(result.stdout.isascii())
        self.assertNotIn("value", result.stdout)

    def test_unknown_server_is_exit_code_two_with_the_message_on_stderr(self) -> None:
        self.cascade()
        self.assertEqual(self.run_main("--host", "ghost", "--names", "awg_mtu", "--json"),
                         (2, "", "сервера ghost нет в inventory\n"))
        self.assertEqual(self.run_main("--names", "awg_mtu"), (2, "", "--names задаётся только вместе с --host\n"))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = settings_layers.main(["--inventory", str(self.root / "nowhere")])
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertIn("каталог inventory не найден", err.getvalue())

    def test_server_without_names_lists_all_its_settings(self) -> None:
        layers = self.cascade()
        code, out, _err = self.run_main("--host", "front.test", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(list(json.loads(out)["settings"]), layers.names())
        code, out, _err = self.run_main("--host", "front.test", "--names", " front_domain , no_such_setting ")
        self.assertEqual((code, out), (0, "FRONT (front.test)\n  front_domain · сервер · host_vars/front.test.yml\n"
                                          "  no_such_setting · не задано\n"))

    def test_full_json_report(self) -> None:
        layers = self.cascade()
        code, out, err = self.run_main("--json")
        self.assertEqual((code, err), (0, ""))
        data = json.loads(out)
        self.assertEqual(data, json.loads(json.dumps(settings_layers.report(layers, detailed=True))))
        self.assertEqual(data["settings"]["exit_awg_mtu"]["exit-b.test"]["value"], 1380)
        self.assertEqual(data["settings"]["proxy_password"]["entry.test"]["secret"], True)
        for forbidden in FORBIDDEN:
            self.assertNotIn(forbidden, out)
        code, out, _err = self.run_main("--json", "--name", "exit_awg_mtu")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hosts"]["exit-a.test"]["layer"], "role")

    def test_human_screens(self) -> None:
        layers = self.cascade()
        code, out, err = self.run_main()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "\n".join(settings_layers.plain(layers)) + "\n")
        code, out, _err = self.run_main("--all")
        self.assertEqual((code, out), (0, "\n".join(settings_layers.plain(layers, show_all=True)) + "\n"))
        code, out, _err = self.run_main("--name", "exit_awg_mtu")
        self.assertEqual((code, out), (0, "\n".join(settings_layers.plain(layers, "exit_awg_mtu")) + "\n"))
        # В терминале - общее оформление KalimeraWG.
        code, out, _err = self.run_main(style="fancy")
        self.assertEqual(code, 0)
        self.assertIn("\x1b[", out)
        self.assertIn("▌ ", out)
        self.assertIn("СЛОИ НАСТРОЕК", colourless(out))

    def test_unknown_setting_is_exit_code_one(self) -> None:
        self.cascade()
        code, out, err = self.run_main("--name", "exit_awg_mtuu")
        self.assertEqual((code, err), (1, ""))
        self.assertIn("настройки exit_awg_mtuu нет ни в inventory, ни в значениях выпуска", out)
        self.assertIn("похожие имена: exit_awg_mtu", out)
        code, out, _err = self.run_main("--name", "exit_awg_mtuu", "--json")
        self.assertEqual((code, json.loads(out)["known"]), (1, False))
        # Настройка, известная только выпуску, - не ошибка.
        self.assertEqual(self.run_main("--name", "exit_keepalive")[0], 0)

    def test_plain_text_works_without_the_shared_ui_module(self) -> None:
        layers = self.cascade()
        with mock.patch.object(settings_layers, "deploy_progress", None):
            code, out, _err = self.run_main(style="fancy")
        self.assertEqual((code, out), (0, "\n".join(settings_layers.plain(layers)) + "\n"))


@unittest.skipUnless(ansible_inventory(), "ansible-inventory не найден: сверка с настоящим Ansible пропущена")
class RealAnsibleTests(Case):
    """Модуль обязан называть то же значение, которое получит сервер от настоящего Ansible."""

    LEVELS = ("all_inline", "group_inline", "gv_all", "gv_group", "host_inline", "hv_host")

    def ansible(self, host: str, inventory: Path | None = None) -> dict:
        environment = {**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"}
        # ANSIBLE_INJECT_FACT_VARS ставит main() установщика: в общем прогоне она остаётся
        # от прежних тестов, и ansible-inventory добавляет к значениям пустой ansible_local.
        for name in ("ANSIBLE_CONFIG", "ANSIBLE_INVENTORY", "ANSIBLE_VARS_ENABLED", "ANSIBLE_PRECEDENCE",
                     "ANSIBLE_INJECT_FACT_VARS"):
            environment.pop(name, None)
        result = subprocess.run(
            [ansible_inventory(), "-i", str((inventory or self.inventory) / "hosts.yml"), "--host", host],
            capture_output=True, text=True, encoding="utf-8", cwd=self.root, env=environment, check=False,
            timeout=300,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def mine(self, layers: settings_layers.Layers, host: str) -> dict:
        """Действующие значения inventory без скрытия: так их отдаёт ansible-inventory."""
        found = {}
        for name in layers.names():
            trace = layers.trace(host, name, defaults=False)
            if trace:
                found[name] = json.loads(json.dumps(settings_layers._plain(trace[-1][1])))
        return found

    def at(self, level: str) -> dict:
        """По переменной на каждое сочетание уровней; значение называет уровень, где оно записано."""
        found = {}
        for size in range(1, len(self.LEVELS) + 1):
            for chosen in itertools.combinations(self.LEVELS, size):
                if level in chosen:
                    name = "v_" + "_".join(chosen)
                    found[name] = f"{name}@{level}"
        return found

    def test_same_values_as_ansible_inventory_for_every_combination_of_levels(self) -> None:
        self.write("hosts.yml", {"all": {
            "vars": self.at("all_inline"),
            "children": {
                "entry": {"vars": self.at("group_inline"), "hosts": {"e1": self.at("host_inline")}},
                "exit": {"hosts": {"x2": {"exit_standby": True}, "x1": None}},
            },
        }})
        self.write("group_vars/all/10-first.yml", {**self.at("gv_all"), "order": "first", "only_first": 1})
        self.write("group_vars/all/15-nested/z.yml", {"order": "nested", "nested": True})
        self.write("group_vars/all/20-second.yml", {"order": "second"})
        self.write("group_vars/all/data.json", '{"from_json": [1, 2]}')
        self.write("group_vars/all/noext", "from_noext: 1\n")
        self.write("group_vars/all/.hidden.yml", {"hidden": 1})
        self.write("group_vars/all/backup.yml~", {"backup": 1})
        self.write("group_vars/all/notes.txt", "from_txt: 1\n")
        # Каталог заслоняет файл с тем же именем; из двух расширений берётся .yml.
        self.write("group_vars/all.yml", {"order": "file beside the directory", "lost": 1})
        self.write("group_vars/entry.yml", self.at("gv_group"))
        self.write("group_vars/exit/main.yml", {"exit_only": "каталог"})
        self.write("group_vars/exit.yaml", {"exit_only": "файл", "lost_exit": 1})
        self.write("host_vars/e1.yml", self.at("hv_host"))
        self.write("host_vars/x1.yaml", {"x1_file": "yaml"})
        self.write("host_vars/x1.json", '{"x1_file": "json"}')
        self.write("host_vars/x2/a.yaml", {"x2_both": "a", "x2_a": 1})
        self.write("host_vars/x2/b.yml", {"x2_both": "b"})
        # Значения разных типов: модуль читает YAML так же, как Ansible.
        self.write("group_vars/all/30-types.yml", (
            "t_yes: yes\nt_int: 42\nt_float: 1.5\nt_null: ~\nt_text: \"строка\"\nt_octal: 0644\n"
            "t_list: [1, two, {three: 3}]\nt_map: {a: 1, b: [x, y], 5: five}\n"
            "t_expression: \"{{ ansible_host }}:443\"\nt_date: 2026-01-15\nt_block: |\n  первая\n  вторая\n"
        ))
        layers = self.load()
        self.assertEqual(layers.hosts, ["e1", "x1", "x2"])
        self.assertEqual(len(self.at("all_inline")), 32)
        for host in layers.hosts:
            with self.subTest(host=host):
                self.assertEqual(self.mine(layers, host), self.ansible(host))
        # Сверка не пустая: на ENTRY действуют все шесть уровней.
        self.assertEqual(layers.resolve("e1", "v_" + "_".join(self.LEVELS))["value"],
                         "v_" + "_".join(self.LEVELS) + "@hv_host")
        self.assertEqual(layers.resolve("x1", "order")["value"], "second")

    def test_same_group_order_as_ansible_inventory(self) -> None:
        # Вложенные группы, сервер в двух группах, порядок групп и сервер без группы.
        self.write("hosts.yml", {
            "all": {
                "hosts": {"lonely": {"v": "lonely-inline"}},
                "children": {
                    "zeta": {"vars": {"v": "zeta-inline", "only_zeta": 1}, "hosts": {"both": None, "ranked": None}},
                    "alpha": {
                        "vars": {"v": "alpha-inline", "only_alpha": 1}, "hosts": {"both": {"hv": "second"}},
                        # Вложенная группа по имени раньше своей родительской, но её значения выше.
                        "children": {"ainner": {"vars": {"v": "ainner-inline"}, "hosts": {"deep": None}}},
                    },
                    "first": {"vars": {"v": "first-inline", "ansible_group_priority": 10}, "hosts": {"ranked": None}},
                },
            },
            "extra": {"vars": {"v": "extra-inline"}, "hosts": {"side": None}},
        })
        for group in ("alpha", "zeta", "ainner", "first", "extra", "ungrouped"):
            self.write(f"group_vars/{group}.yml", {"w": f"{group}-file"})
        layers = self.load()
        self.assertEqual(layers.problems, [])
        self.assertEqual(layers.groups("both"), ["alpha", "zeta"])
        self.assertEqual(layers.groups("deep"), ["alpha", "ainner"])
        self.assertEqual(layers.groups("ranked"), ["zeta", "first"])
        self.assertEqual(layers.groups("lonely"), ["ungrouped"])
        for host in layers.hosts:
            with self.subTest(host=host):
                self.assertEqual(self.mine(layers, host), self.ansible(host))
        self.assertEqual(layers.resolve("ranked", "v")["value"], "first-inline")

    def test_example_inventory_resolves_as_ansible_does(self) -> None:
        example = ROOT / "inventory" / "example"
        layers = settings_layers.load(example, ROOT / "roles")
        for host in layers.hosts:
            with self.subTest(host=host):
                self.assertEqual(self.mine(layers, host), self.ansible(host, example))


class ExampleInventoryTests(unittest.TestCase):
    def test_example_inventory_loads_without_problems(self) -> None:
        layers = settings_layers.load(ROOT / "inventory" / "example", ROOT / "roles")
        self.assertEqual((layers.problems, layers.encrypted), ([], []))
        self.assertEqual(layers.hosts, ["entry.example.invalid", "exit.example.invalid"])
        self.assertEqual([layers.title(host) for host in layers.hosts], ["ENTRY", "EXIT"])
        self.assertGreater(len(layers.names()), 100)
        self.assertGreater(len(layers.default_names()), 500)
        found = layers.resolve("entry.example.invalid", "awg_node_role")
        self.assertEqual((found["value"], found["layer"], found["file"]), ("entry", "role", "group_vars/entry.yml"))
        self.assertEqual(layers.resolve("exit.example.invalid", "ansible_port")["file"], "group_vars/all/main.yml")
        # FRONT в примере описан, но сервера нет: его файл назван недействующим.
        data = settings_layers.report(layers)
        self.assertEqual([item["file"] for item in data["idle"]], ["group_vars/front.yml"])
        for more in ({}, {"show_all": True}, {"name": "awg_node_role"}):
            self.assertTrue(settings_layers.plain(layers, **more))
            self.assertTrue(settings_layers.screen(layers, Ui(io.StringIO(), fancy=True, width=80), **more))
        json.dumps(settings_layers.report(layers, detailed=True))


if __name__ == "__main__":
    unittest.main()
