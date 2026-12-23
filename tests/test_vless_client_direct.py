"""Профили VLESS с доменами «напрямую с телефона»: vless-user на FRONT.

Владелец уже правил профиль на телефоне вручную: правило {domain: [...],
outboundTag: "direct"} перед правилом "proxy" при прежнем выходе freedom
"direct" - и это работает. vless-user делает то же из списка, который ENTRY
передаёт по отдельному ключу (client-direct). Остальной профиль не меняется ни
на байт: шифрование, XHTTP, TLS. Ссылка vless:// маршрутов не переносит, поэтому
правило есть только в JSON. Здесь проверяются приём списка, вставка правила,
выбор групп, отметки о выпуске и устаревшие профили. С переменной
KALIMERA_TEST_XRAY (пути к xray через двоеточие) профили проверяет настоящий
Xray: xray run -test.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
import uuid
from pathlib import Path
from unittest import mock

sys.modules.setdefault("fcntl", types.ModuleType("fcntl"))
sys.modules.setdefault("pwd", types.ModuleType("pwd"))

sys.path.insert(0, str(Path(__file__).parent))
import test_front_xhttp_uplink as uplink  # noqa: E402

ROOT = Path(__file__).parents[1]
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
CASCADE_TASKS = ROOT / "roles" / "cascade_check" / "tasks" / "main.yml"
FRONT_TASKS = ROOT / "roles" / "front" / "tasks" / "main.yml"
BASH = shutil.which("bash")
RECORD = {"name": "phone", "id": str(uuid.UUID(int=3)), "mode": "cdn"}
USERS = [RECORD, {"name": "tablet", "id": str(uuid.UUID(int=5)), "mode": "cdn"}]


def manager() -> dict:
    rendered = uplink.render(uplink.MANAGER_TEMPLATE, uplink.context())
    namespace: dict = {"__name__": "vless_user_client_direct_under_test"}
    exec(compile(rendered, "vless-user", "exec"), namespace)
    return namespace


def xray_binaries() -> list[str]:
    value = os.environ.get("KALIMERA_TEST_XRAY", "")
    return [path for path in value.split(":") if path and os.access(path, os.X_OK)]


def freedom_rules_name(binary: str) -> str:
    """Имя списка правил выхода freedom, которое знает эта программа Xray.

    С Xray-core 26.12.22 список называется firewall. Прежнее имя finalRules эта
    версия читает с предупреждением об устаревшей настройке, а версии до неё
    новое имя молча пропускают: стенд, где сервер пускает трафик к сайту на
    127.0.0.1, называет список по версии сервера, который запускает.
    """
    shown = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=60, check=True).stdout
    version = tuple(int(part) for part in re.match(r"Xray (\d+(?:\.\d+)+)", shown).group(1).split("."))
    return "firewall" if version >= (26, 12, 22) else "finalRules"


def entries(*names: str, match: str = "suffix") -> list[dict]:
    return [{"name": name, "match": match} for name in names]


def document(default: list | None = None, exceptions: list | None = None, **groups: list) -> dict:
    """Список в том виде, в каком его передаёт client-direct с ENTRY."""
    base = {"gov": entries("gosuslugi.ru", "gov.ru"), "banks": entries("sberbank.ru", "tbank.ru"),
            "heavy": entries("rutube.ru", "okcdn.ru"),
            "auto": entries("online.sberbank.ru", "lk.example.net", match="exact"),
            "custom": entries("calls.okcdn.ru", "example.ru")}
    base.update(groups)
    chosen = default if default is not None else ["gov", "banks", "heavy", "auto", "custom"]
    value = {"schema": 1, "groups": base, "default": chosen}
    if exceptions is not None:
        value["except"] = exceptions
    return value


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.ns = manager()
        self.settings = uplink.client_settings()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.writes: list[Path] = []

        def atomic_write(path: Path, data: bytes, mode: int, owner: tuple, mtime_ns: int | None = None) -> None:
            self.writes.append(Path(path))
            Path(path).write_bytes(data)
            if mtime_ns is not None:
                os.utime(path, ns=(mtime_ns, mtime_ns))

        def write_export(filename: str, payload: bytes) -> Path:
            path = self.root / "exports" / filename
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(payload)
            return path

        self.ns.update(CLIENT_DIRECT_FILE=self.root / "client-direct.json", LEDGER_FILE=self.root / "ledger.json",
                       atomic_write=atomic_write, write_export=write_export,
                       SECRETCTL=str(self.root / "missing-secretctl"))

    def receive(self, raw: bytes | dict, encoded: bool = False) -> tuple[int, str, str]:
        data = raw if isinstance(raw, bytes) else json.dumps(raw).encode("utf-8")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(data))), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = self.ns["receive_client_direct"](USERS, seal=False, encoded=encoded)
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def export(self, selection: list | None = None, auto: bool = False) -> tuple[dict, str]:
        out, err = io.BytesIO(), io.StringIO()
        fake_stdout = types.SimpleNamespace(buffer=out, flush=lambda: None)
        with mock.patch.object(sys, "stdout", fake_stdout), contextlib.redirect_stderr(err):
            if auto:
                reserve = self.reserve()
                self.ns["print_auto_export"](RECORD, self.settings, [reserve], selection)
            else:
                self.ns["print_export"](RECORD, self.settings, selection)
        return json.loads(out.getvalue()), err.getvalue()

    def reserve(self) -> dict:
        other = uplink.client_settings(front_direct_domain="origin2.example.invalid",
                                       front_cdn_domain="edge2.example.invalid",
                                       front_vless_encryption=self.settings["encryption"])
        export = self.ns["client_config"]({"name": "phone", "id": str(uuid.UUID(int=4)), "mode": "cdn"}, other)
        path = self.root / "reserve.json"
        path.write_text(json.dumps(export), encoding="utf-8")
        return self.ns["load_reserve_outbound"](str(path), self.settings, "kalimera-reserve-1")


class ReceiveTests(Case):
    def test_valid_list_is_stored_once(self) -> None:
        code, out, err = self.receive(document())
        self.assertEqual(code, 0, err)
        lines = out.splitlines()
        stored = self.ns["load_client_direct"]()
        self.assertEqual(lines[0], f"ok\t{stored['revision']}\tchanged")
        # Профилей ещё никто не выпускал после списка.
        self.assertEqual(lines[1:], ["never\tphone", "never\ttablet"])
        self.writes.clear()
        code, out, _err = self.receive(document())
        self.assertEqual(out.splitlines()[0], f"ok\t{stored['revision']}\tunchanged")
        self.assertEqual(self.writes, [])

    def test_base64_list_from_deploy_is_stored_like_plain_json(self) -> None:
        # deploy передаёт список в base64: строку {...} Ansible портил при подстановке.
        import base64

        raw = json.dumps(document()).encode("utf-8")
        code, out, err = self.receive(base64.b64encode(raw) + b"\n", encoded=True)
        self.assertEqual(code, 0, err)
        stored = self.ns["load_client_direct"]()
        self.assertEqual(out.splitlines()[0], f"ok\t{stored['revision']}\tchanged")
        for broken in (b"{'version': 1}", b"!!!not base64!!!", base64.b64encode(b"vless://x")):
            with self.subTest(raw=broken[:20]):
                self.writes.clear()
                code, _out, err = self.receive(broken, encoded=True)
                self.assertEqual(code, 2)
                self.assertIn("отклонён", err)
                self.assertEqual(self.writes, [])

    def test_broken_lists_are_refused_before_any_write(self) -> None:
        unknown_group = document()
        unknown_group["groups"]["phish"] = entries("example.ru")
        bad_name = document(custom=[{"name": "exa mple.ru", "match": "suffix"}])
        bad_match = document(custom=[{"name": "example.ru", "match": "regexp"}])
        extra_key = document(custom=[{"name": "example.ru", "match": "suffix", "port": 443}])
        bad_default = document(default=["gov", "everything"])
        wrong_revision = dict(document(), revision="0" * 64)
        too_many = document(custom=entries(*[f"d{index}.example.ru" for index in range(4001)]))
        cases = {
            "schema": dict(document(), schema=2), "group": unknown_group, "name": bad_name, "match": bad_match,
            "key": extra_key, "default": bad_default, "revision": wrong_revision, "many": too_many,
            "json": b"vless://not-json", "size": b" " * (512 * 1024 + 1),
        }
        for name, raw in cases.items():
            with self.subTest(case=name):
                code, out, err = self.receive(raw)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("Список «напрямую» отклонён", err)
                self.assertFalse((self.root / "client-direct.json").exists())

    def test_stale_profiles_are_reported_after_a_new_list(self) -> None:
        self.receive(document())
        self.export()
        _code, out, _err = self.receive(document())
        self.assertEqual(out.splitlines()[1:], ["never\ttablet"])
        # Новый банк в группе по умолчанию - профиль phone устарел.
        _code, out, _err = self.receive(document(banks=entries("sberbank.ru", "tbank.ru", "vtb.ru")))
        self.assertEqual(out.splitlines()[1:], ["stale\tphone\texport", "never\ttablet"])
        # Изменение группы, которой нет в профиле, профиль не делает устаревшим.
        self.export(["gov"])
        _code, out, _err = self.receive(document(banks=entries("alfabank.ru")))
        self.assertEqual(out.splitlines()[1:], ["never\ttablet"])

    def test_default_profiles_follow_a_changed_default_selection(self) -> None:
        # Раньше отметка хранила развёрнутый выбор по умолчанию: после
        # «client-direct remove heavy» профиль без --direct оставался «актуален»,
        # хотя новый выпуск уже без heavy.
        self.receive(document())
        self.export()
        self.export(["gov", "banks", "heavy"], auto=True)
        _code, out, _err = self.receive(document(default=["gov", "banks", "auto", "custom"]))
        self.assertEqual(out.splitlines()[1:], ["stale\tphone\texport", "never\ttablet"])
        ledger = json.loads((self.root / "ledger.json").read_text(encoding="utf-8"))
        self.assertTrue(ledger["phone"]["export"]["default"])
        self.assertFalse(ledger["phone"]["auto"]["default"])
        # Выпуск заново по новому выбору - снова актуален.
        profile, _err = self.export()
        self.assertNotIn("domain:rutube.ru", profile["routing"]["rules"][0]["domain"])
        _code, out, _err = self.receive(document(default=["gov", "banks", "auto", "custom"]))
        self.assertEqual(out.splitlines()[1:], ["never\ttablet"])

    def test_exceptions_are_validated_and_counted(self) -> None:
        for name, value in {"type": "music.yandex.ru", "name": ["exa mple.ru"], "item": [5]}.items():
            with self.subTest(case=name):
                code, out, err = self.receive(document(exceptions=value))
                self.assertEqual((code, out), (2, ""))
                self.assertIn("исключениях", err)
        code, _out, err = self.receive(document(exceptions=["music.yandex.ru"]))
        self.assertEqual(code, 0, err)
        stored = self.ns["load_client_direct"]()
        self.assertEqual(stored["except"], ["music.yandex.ru"])
        self.assertNotEqual(stored["revision"], self.ns["clean_client_direct"](document())["revision"])
        # Без исключений сумма та же, что у списка без поля except.
        self.assertEqual(self.ns["clean_client_direct"](document(exceptions=[]))["revision"],
                         self.ns["clean_client_direct"](document())["revision"])

    def test_front_gateway_refuses_the_receive_form(self) -> None:
        if os.name == "nt" or BASH is None:
            self.skipTest("нужен bash")
        fake = self.root / "vless-user"
        fake.write_text('#!/usr/bin/env bash\nprintf "vless-user %s\\n" "$*"\n', encoding="utf-8")
        fake.chmod(0o755)
        def gateway(tier: str) -> Path:
            text = uplink.render(GATEWAY, {"awg_node_role": "front", "security_admin_command_tier": tier})
            text = text.replace("[[ $EUID -eq 0 ]]", "true").replace("executable=/usr/local/sbin/vless-user\n",
                                                                      f"executable={fake}\n")
            written = self.root / f"gateway-{tier}"
            written.write_text(text, encoding="utf-8")
            return written

        path = gateway("open")
        refused = subprocess.run([BASH, str(path), "vless-user", "client-direct-receive"], capture_output=True,
                                 text=True, timeout=30)
        self.assertEqual((refused.returncode, refused.stdout), (2, ""))
        self.assertIn("Разрешено: vless-user list", refused.stderr)
        # Профиль устройства шлюз FRONT выдаёт только с паролем sudo: раньше он
        # выполнял export и под именем без пароля.
        export = ["vless-user", "export", "phone", "--direct", "gov"]
        asked = subprocess.run([BASH, str(path), *export], capture_output=True, text=True, timeout=30)
        self.assertEqual((asked.returncode, asked.stdout), (2, ""))
        self.assertIn("только с паролем sudo", asked.stderr)
        strong = gateway("password")
        allowed = subprocess.run([BASH, str(strong), *export], capture_output=True, text=True, timeout=30)
        self.assertEqual(allowed.stdout, "vless-user export phone --direct gov\n")
        # Форму приёма списка шлюз не выполняет и с паролем.
        refused = subprocess.run([BASH, str(strong), "vless-user", "client-direct-receive"], capture_output=True,
                                 text=True, timeout=30)
        self.assertEqual((refused.returncode, refused.stdout), (2, ""))


class ProfileTests(Case):
    def test_rule_stands_first_and_the_rest_is_unchanged(self) -> None:
        self.receive(document())
        profile, err = self.export()
        rule = profile["routing"]["rules"][0]
        self.assertEqual(rule, {"domain": [
            "domain:example.ru", "domain:gosuslugi.ru", "domain:gov.ru", "full:lk.example.net", "domain:okcdn.ru",
            "domain:rutube.ru", "domain:sberbank.ru", "domain:tbank.ru",
        ], "outboundTag": "direct", "type": "field"})
        # Имена под выбранным доменом лишние: calls.okcdn.ru под okcdn.ru, online.sberbank.ru
        # под sberbank.ru. full: - только само имя, domain: - с поддоменами.
        self.assertNotIn("domain:calls.okcdn.ru", rule["domain"])
        self.assertNotIn("full:online.sberbank.ru", rule["domain"])
        without = json.loads(json.dumps(profile))
        del without["routing"]["rules"][0]
        self.assertEqual(self.ns["json_payload"](without),
                         self.ns["json_payload"](self.ns["client_config"](RECORD, self.settings)))
        self.assertEqual(profile["routing"]["rules"][1], {"network": "tcp,udp", "outboundTag": "proxy",
                                                          "type": "field"})
        self.assertIn({"protocol": "freedom", "tag": "direct"}, profile["outbounds"])
        self.assertIn("группы gov, banks, heavy, auto, custom (8 доменов)", err)
        self.assertIn("ссылка vless:// маршрутов не переносит", err)

    def test_nested_se_domain_names_stay_on_the_cascade(self) -> None:
        # se-domain music.yandex.ru при группе с yandex.ru: на сервере - через EXIT
        # (самое длинное совпадение). Раньше профиль отправлял его напрямую.
        self.receive(document(exceptions=["music.yandex.ru", "news.example.org", "rutube.ru"],
                              gov=entries("gosuslugi.ru", "yandex.ru"),
                              custom=entries("api.music.yandex.ru", "example.ru")))
        profile, err = self.export(["gov", "custom"])
        rules = profile["routing"]["rules"]
        self.assertEqual(rules[0], {"domain": ["domain:api.music.yandex.ru"], "outboundTag": "direct",
                                    "type": "field"})
        self.assertEqual(rules[1], {"domain": ["domain:music.yandex.ru"], "outboundTag": "proxy", "type": "field"})
        self.assertEqual(rules[2]["outboundTag"], "direct")
        self.assertIn("domain:yandex.ru", rules[2]["domain"])
        self.assertEqual(rules[3], {"network": "tcp,udp", "outboundTag": "proxy", "type": "field"})
        self.assertIn("Остаются на каскаде, как на сервере", err)
        # Профиль с резервом: исключение идёт в тот же балансировщик, что общее правило.
        auto, _err = self.export(["gov"], auto=True)
        self.assertEqual(auto["routing"]["rules"][0], {"domain": ["domain:music.yandex.ru"],
                                                       "balancerTag": "kalimera-auto", "type": "field"})
        # Группа без такого домена - исключения нет, профиль как раньше.
        plain, _err = self.export(["banks"])
        self.assertEqual(len(plain["routing"]["rules"]), 2)
        # Новое исключение делает профиль устаревшим.
        _code, out, _err = self.receive(document(exceptions=["mail.yandex.ru", "music.yandex.ru"],
                                                 gov=entries("gosuslugi.ru", "yandex.ru"),
                                                 custom=entries("api.music.yandex.ru", "example.ru")))
        self.assertIn("stale\tphone\tauto", out.splitlines())

    def test_export_says_that_call_media_stays_on_the_cascade(self) -> None:
        self.receive(document())
        _profile, err = self.export()
        self.assertIn("Голос и видео звонков идут по UDP на адрес без имени и остаются на каскаде", err)

    def test_explicit_selection_and_none(self) -> None:
        self.receive(document())
        profile, _err = self.export(["gov"])
        self.assertEqual(profile["routing"]["rules"][0]["domain"], ["domain:gosuslugi.ru", "domain:gov.ru"])
        plain, err = self.export([])
        self.assertEqual(self.ns["json_payload"](plain),
                         self.ns["json_payload"](self.ns["client_config"](RECORD, self.settings)))
        self.assertIn("весь трафик идёт через каскад", err)
        self.assertNotIn("vless://", err)

    def test_profile_without_a_list_from_entry_says_so(self) -> None:
        profile, err = self.export()
        self.assertEqual(self.ns["json_payload"](profile),
                         self.ns["json_payload"](self.ns["client_config"](RECORD, self.settings)))
        self.assertIn("ещё не получен с ENTRY", err)
        self.assertIn("client-direct push", err)
        self.assertFalse((self.root / "ledger.json").exists())

    def test_profile_with_reserve_gets_the_rule_before_the_balancer(self) -> None:
        self.receive(document())
        profile, _err = self.export(["gov"], auto=True)
        rules = profile["routing"]["rules"]
        self.assertEqual(rules[0]["outboundTag"], "direct")
        self.assertEqual(rules[1], {"network": "tcp,udp", "balancerTag": "kalimera-auto", "type": "field"})
        ledger = json.loads((self.root / "ledger.json").read_text(encoding="utf-8"))
        self.assertEqual(ledger["phone"]["auto"]["groups"], ["gov"])

    def test_selection_parser(self) -> None:
        parse = self.ns["direct_selection"]
        self.assertEqual(parse("all"), list(self.ns["CLIENT_DIRECT_GROUPS"]))
        self.assertEqual(parse("none"), [])
        self.assertEqual(parse("heavy, gov"), ["gov", "heavy"])
        for wrong in ("everything", "gov,phish", ",", ""):
            with self.subTest(value=wrong), self.assertRaises(Exception) as raised:
                parse(wrong)
            self.assertIn("доступны", str(raised.exception))

    def test_list_shows_which_profiles_to_export_again(self) -> None:
        self.receive(document())
        self.export()
        self.receive(document(gov=entries("gosuslugi.ru")))
        ui = self.ns["KalimeraUi"](io.StringIO(), fancy=False, width=100)
        lines = self.ns["list_screen"](ui, USERS, self.settings, self.ns["load_client_direct"](),
                                       self.ns["load_ledger"]())
        text = "\n".join(lines)
        self.assertIn("Профиль", text)
        self.assertIn("устарел: export", text)
        self.assertIn("до списка или не выпускался", text)
        self.assertIn("выпустить заново: vless-user export ИМЯ", text)
        self.assertIn("phone, tablet", text)

    def test_real_xray_accepts_the_profiles(self) -> None:
        binaries = xray_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_XRAY не задан")
        # Настоящая пара VLESS Encryption: фиктивную строку Xray не разбирает.
        generated = subprocess.run([binaries[0], "vlessenc"], capture_output=True, text=True, timeout=60).stdout
        encryption = next(line.split('"')[3] for line in generated.splitlines()
                          if line.startswith('"encryption"') and ".0rtt." in line)
        self.settings = uplink.client_settings(front_vless_encryption=encryption)
        self.receive(document(exceptions=["online.example.ru", "music.sberbank.ru"]))
        plain, _err = self.export()
        auto, _err = self.export(auto=True)
        self.assertEqual(plain["routing"]["rules"][0]["outboundTag"], "proxy")
        self.assertEqual(plain["routing"]["rules"][1]["outboundTag"], "direct")
        self.assertEqual(auto["routing"]["rules"][0]["balancerTag"], "kalimera-auto")
        for binary in binaries:
            for name, profile in (("plain", plain), ("auto", auto)):
                with self.subTest(binary=binary, profile=name):
                    path = self.root / f"{name}.json"
                    path.write_text(json.dumps(profile), encoding="utf-8")
                    result = subprocess.run([binary, "run", "-test", "-c", str(path)], capture_output=True,
                                            text=True, timeout=60)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class WiringTests(unittest.TestCase):
    def test_front_key_runs_only_the_receive_command(self) -> None:
        import yaml

        tasks = yaml.safe_load(CASCADE_TASKS.read_text(encoding="utf-8"))
        by_name = {task["name"]: task for task in tasks}
        task = by_name["Ключи ENTRY - у каждого адрес ENTRY и одна команда"]
        self.assertEqual(task["ansible.posix.authorized_key"]["key"], "{{ cascade_check_authorized_key_text }}")
        # Строки собирает отдельный файл задач; настоящим Ansible его проверяет
        # tests/check-ansible-filters.yml.
        lines_task = yaml.safe_load(CASCADE_TASKS.with_name("entry_keys.yml").read_text(encoding="utf-8"))[0]
        text_expression = lines_task["ansible.builtin.set_fact"]["cascade_check_authorized_key_text"]
        env = uplink.environment()
        values = {
            "security_cascade_report_source_ipv4": "198.51.100.10",
            "cascade_check_report_path": "/usr/local/sbin/kalimera-report",
            "cascade_check_client_direct_command": "/usr/local/sbin/vless-user client-direct-receive",
            "cascade_check_entry_public_key_file": {"content": "c3NoLWVkMjU1MTkgQUFBQVJFUE9SVCByZXBvcnQK"},
            "cascade_check_client_direct_public_key_file": {"content": "c3NoLWVkMjU1MTkgQUFBQURJUkVDVCBkaXJlY3QK"},
            # Ключи команд с ENTRY (kalimera-remote) проверяет tests/test_kalimera_remote.py.
            "cascade_check_remote_keys_known": False,
            "cascade_check_remote_path": "/usr/local/libexec/kalimera-remote",
            "cascade_check_remote_view_public_key_file": {"content": ""},
            "cascade_check_remote_admin_public_key_file": {"content": ""},
        }
        env.filters["b64decode"] = lambda value: __import__("base64").b64decode(value).decode()
        for role, count in (("front", 2), ("exit", 1)):
            with self.subTest(role=role):
                scope = dict(values, awg_node_role=role)
                for key, expression in lines_task["vars"].items():
                    scope[key] = env.from_string(expression).render(**scope)
                key = env.from_string(text_expression).render(**scope)
                lines = key.split("\n")
                self.assertEqual(len(lines), count)
                self.assertEqual(lines[0], 'from="198.51.100.10",command="sudo -n /usr/local/sbin/kalimera-report '
                                           '--tsv",no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-pty '
                                           'ssh-ed25519 AAAAREPORT report')
                if count == 2:
                    self.assertEqual(lines[1], 'from="198.51.100.10",command="sudo -n /usr/local/sbin/vless-user '
                                               'client-direct-receive",no-agent-forwarding,no-port-forwarding,'
                                               'no-X11-forwarding,no-pty ssh-ed25519 AAAADIRECT direct')
        self.assertTrue(task["ansible.posix.authorized_key"]["exclusive"])
        sudoers = by_name["Право пользователя отчёта - одна команда через sudo без пароля"]["ansible.builtin.copy"]
        self.assertIn("cascade_check_client_direct_command) if awg_node_role == 'front'", sudoers["content"])

    def test_deploy_hands_the_list_to_front(self) -> None:
        tasks = FRONT_TASKS.read_text(encoding="utf-8")
        read = tasks.index("Чтение: список «напрямую с телефона» на ENTRY")
        hand = tasks.index("Передача: список «напрямую с телефона» в vless-user")
        self.assertLess(tasks.index("Установка: управление VLESS-пользователями"), read)
        self.assertLess(read, hand)
        self.assertIn("argv: [/usr/local/sbin/client-direct, document]", tasks)
        self.assertIn("client-direct-receive, --no-seal, --base64]", tasks)
        self.assertIn('stdin: "{{ front_client_direct_document.stdout | b64encode }}"', tasks)

    def test_deploy_records_the_receipt_and_survives_a_broken_list(self) -> None:
        import yaml

        tasks = {task["name"]: task for task in yaml.safe_load(FRONT_TASKS.read_text(encoding="utf-8"))
                 if isinstance(task, dict) and "name" in task}
        read = tasks["Чтение: список «напрямую с телефона» на ENTRY"]
        # Несобранный список (DataError, код 1) не останавливает FRONT: предупреждение и дальше.
        self.assertEqual(read["failed_when"], False)
        self.assertIn("front_client_direct_document.rc | default(1) == 0",
                      tasks["Передача: список «напрямую с телефона» в vless-user"]["when"])
        warn = tasks["Предупреждение: список «напрямую с телефона» не собран на ENTRY"]
        self.assertIn("front_client_direct_document.rc | default(0) != 0", warn["when"])
        receipt = tasks["Запись: ответ FRONT в состояние передачи client-direct на ENTRY"]
        self.assertEqual(receipt["ansible.builtin.command"]["argv"],
                         ["/usr/local/sbin/client-direct", "receipt", "--base64"])
        self.assertEqual(receipt["ansible.builtin.command"]["stdin"], "{{ front_client_direct_receive.stdout | b64encode }}")
        self.assertEqual(receipt["delegate_to"], "{{ groups['entry'][0] }}")
        self.assertEqual(receipt["failed_when"], False)
        names = list(tasks)
        self.assertLess(names.index("Передача: список «напрямую с телефона» в vless-user"),
                        names.index("Запись: ответ FRONT в состояние передачи client-direct на ENTRY"))


if __name__ == "__main__":
    unittest.main()
