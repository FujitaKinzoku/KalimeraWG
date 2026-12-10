"""Домены «напрямую с телефона»: команда client-direct на ENTRY.

Требование владельца: российские службы не должны видеть адреса каскада (ENTRY
в дата-центре, EXIT, WARP) - только SOAX или адрес самого телефона. Профиль VLESS
получает правило «direct» для выбранных групп: госуслуги, банки целиком, объёмный
трафик и группы proxy-trackers. Здесь проверяется сборка групп из файлов
выпуска и списка отказов SOAX, изменения списка (с зеркалом в entry-domain по
--server), запечатывание и передача на FRONT, разбор ответа FRONT и проверка
аргументов в шлюзе администратора.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import jinja2

ROOT = Path(__file__).parents[1]
PROGRAM = ROOT / "roles" / "operations" / "templates" / "client-direct.py.j2"
DATA = ROOT / "roles" / "operations" / "files" / "client-direct.txt"
TRACKERS = ROOT / "roles" / "operations" / "files" / "proxy-trackers.txt"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
OPERATIONS_TASKS = ROOT / "roles" / "operations" / "tasks" / "main.yml"
OPERATIONS_DEFAULTS = ROOT / "roles" / "operations" / "defaults" / "main.yml"
CASCADE_DEFAULTS = ROOT / "roles" / "cascade_check" / "defaults" / "main.yml"
BASH = shutil.which("bash")


def environment() -> jinja2.Environment:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    env.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
    env.filters["to_json"] = json.dumps
    env.filters["quote"] = lambda value: shlex.quote(str(value))
    return env


def render(path: Path, **variables: object) -> str:
    return environment().from_string(path.read_text(encoding="utf-8")).render(**variables)


def program(**variables: object) -> dict:
    namespace: dict = {"__name__": "client_direct_under_test"}
    exec(compile(render(PROGRAM, **variables), "client-direct", "exec"), namespace)
    return namespace


FAKE = """#!/usr/bin/env bash
# Подставная команда: записывает вызов, отвечает по файлам-переключателям.
state={state}
printf '%s %s\\n' "$(basename "$0")" "$*" >>"$state/calls.log"
case "$(basename "$0")" in
    ssh)
        cat >"$state/ssh-stdin.json"
        [[ ! -e "$state/ssh-fails" ]] || {{ echo 'ssh: connect to host front.example.net port 22: Connection refused' >&2; exit 255; }}
        revision="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["revision"])' "$state/ssh-stdin.json")"
        printf 'ok\\t%s\\tchanged\\n' "$revision"
        [[ ! -e "$state/ssh-stale" ]] || printf 'stale\\tphone\\texport\\nnever\\ttablet\\n'
        ;;
    entry-domain)
        # entry-domain sync запечатывает пакет и снимает пометку, как настоящий;
        # add и del меняют файл списка.
        [[ "$1" != sync ]] || rm -f "$state/seal-pending"
        list="$state/policy/entry-domain"
        touch "$list"
        if [[ "$1" == add ]]; then
            shift
            for name in "$@"; do [[ "$name" == --defer ]] || echo "$name" >>"$list"; done
        elif [[ "$1" == del ]]; then
            shift
            for name in "$@"; do
                [[ "$name" == --defer ]] && continue
                grep -Fxv -- "$name" "$list" >"$list.new" || true
                mv "$list.new" "$list"
            done
        fi
        ;;
    kalimera-secretctl)
        [[ ! -e "$state/seal-fails" ]] || exit 1
        ;;
esac
"""


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.policy = self.root / "policy"
        self.policy.mkdir()
        self.calls = self.root / "calls.log"
        self.calls.write_text("", encoding="utf-8")
        for name in ("ssh", "entry-domain", "kalimera-secretctl"):
            tool = self.bin / name
            tool.write_text(FAKE.format(state=shlex.quote(str(self.root))), encoding="utf-8")
            tool.chmod(0o755)
        self.refusals = self.root / "proxy-refusals.json"
        self.ns = self.make()

    def make(self, *, front: str = "front.example.net", secrets: bool = True, refusals: bool = True,
             data: Path = DATA, trackers: Path = TRACKERS) -> dict:
        ns = program(entry_ru_proxy_enabled=refusals, entry_proxy_refusal_fallback_enabled=True,
                     runtime_secrets_enabled=secrets, awg_client_direct_front_host=front,
                     awg_client_direct_front_port=2222)
        ns.update(
            DATA_FILE=data, TRACKERS_FILE=trackers, POLICY_DIR=self.policy,
            CUSTOM_FILE=self.policy / "client-direct", GROUPS_FILE=self.policy / "client-direct.groups",
            SERVER_FILE=self.policy / "client-direct.server",
            REFUSAL_FILES=(self.root / "missing-state.json", self.refusals),
            ENTRY_DOMAIN=str(self.bin / "entry-domain"), SECRETCTL=str(self.bin / "kalimera-secretctl"),
            SEAL_PENDING=self.root / "seal-pending", STATE_DIR=self.root / "state",
            STATE_FILE=self.root / "state" / "state.json", LOCK_FILE=self.root / "client-direct.lock",
        )
        return ns

    def run_main(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        env = {**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "KALIMERA_REPORT_STYLE": "plain"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch("os.geteuid", return_value=0), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = self.ns["main"](list(arguments))
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def run_with_stdin(self, text: str, *arguments: str) -> tuple[int, str, str]:
        stdin = io.TextIOWrapper(io.BytesIO(text.encode("utf-8")), encoding="utf-8")
        with mock.patch.object(sys, "stdin", stdin):
            return self.run_main(*arguments)

    def write_policy(self, **lists: list[str]) -> None:
        for name, domains in lists.items():
            (self.policy / name.replace("_", "-")).write_text("".join(f"{domain}\n" for domain in domains),
                                                              encoding="utf-8")

    def policy_list(self, name: str) -> list[str]:
        path = self.policy / name
        return path.read_text(encoding="utf-8").split() if path.exists() else []

    def call_lines(self, prefix: str) -> list[str]:
        return [line for line in self.calls.read_text(encoding="utf-8").splitlines() if line.startswith(prefix)]

    def document(self) -> dict:
        return self.ns["build_document"]()


class DataTests(Case):
    def test_groups_of_the_release_file(self) -> None:
        groups = self.ns["read_group_file"](DATA, ("gov", "banks", "heavy"))
        for domain in ("gosuslugi.ru", "gu-st.ru", "gov.ru", "nalog.ru"):
            self.assertIn(domain, groups["gov"])
        # Банк целиком, и те, которым SOAX отказывает (живая проверка 2026-12-07).
        for domain in ("sberbank.ru", "sber.ru", "sbrf.ru", "sbol.ru", "sberbank.com", "alfabank.ru",
                       "alfa-bank.ru", "gazprombank.ru", "psbank.ru", "rshb.ru", "tbank.ru", "tinkoff.ru",
                       "cdn-tinkoff.ru", "vtb.ru", "nspk.ru"):
            self.assertIn(domain, groups["banks"])
        for domain in ("rutube.ru", "rtbcdn.ru", "rutubelist.ru", "vkuservideo.net", "okcdn.ru", "mycdn.me",
                       "userapi.com", "2gis.ru", "2gis.com", "cloud.mail.ru", "rustore.ru"):
            self.assertIn(domain, groups["heavy"])
        text = DATA.read_text(encoding="utf-8")
        self.assertIn("[gov]", text)
        # Каждая группа объясняет, откуда она.
        for header in ("[gov]", "[banks]", "[heavy]"):
            after = text[text.index(header) + len(header):].lstrip("\n")
            self.assertTrue(after.startswith("#"), header)

    def test_trackers_groups_come_from_the_single_source(self) -> None:
        document = self.document()
        trackers = self.ns["read_group_file"](TRACKERS, ("ip-check", "telemetry", "max", "apps", "banks", "heavy"))
        # Проверки адреса и телеметрия - ровно как у сервера; max и apps получают
        # ещё домены своих приложений целиком (разделы [app-...]).
        for group in ("ip-check", "telemetry"):
            self.assertEqual([entry["name"] for entry in document["groups"][group]], sorted(trackers[group]))
        for group in ("max", "apps"):
            names = {entry["name"] for entry in document["groups"][group]}
            self.assertTrue(set(trackers[group]) <= names, group)
        # Rutube владелец относит к объёмному трафику: в apps его нет.
        self.assertNotIn("rutube.ru", trackers["apps"])
        self.assertIn("rutube.ru", trackers["heavy"])

    def test_broken_files_stop_the_command_and_change_nothing(self) -> None:
        cases = {
            "duplicate": "[gov]\ngov.ru\ngov.ru\n[banks]\n[heavy]\n",
            "unknown": "[gov]\nне домен\n[banks]\n[heavy]\n",
            "missing": "[gov]\ngov.ru\n",
            "orphan": "gov.ru\n[gov]\n[banks]\n[heavy]\n",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                broken = self.root / f"{name}.txt"
                broken.write_text(text, encoding="utf-8")
                self.ns = self.make(data=broken)
                code, _out, err = self.run_main("add", "example.ru")
                self.assertEqual(code, 1)
                self.assertIn("Ничего не изменено", err)
                self.assertFalse((self.policy / "client-direct").exists())

    def test_automatic_group_follows_the_soax_refusals(self) -> None:
        self.refusals.write_text(json.dumps({"version": 1, "keep_proxy": ["pay.example.ru"], "entries": [
            {"name": "gosuslugi.ru", "match": "suffix", "port": None},
            {"name": "online.sberbank.ru", "match": "exact", "port": None},
            {"name": "chat.example.net", "match": "exact", "port": 5223},
            # Домен с именем keep-proxy внутри Xray выразить не может: остаётся на сервере.
            {"name": "example.ru", "match": "suffix", "port": None},
            {"name": "bad name", "match": "suffix"},
        ]}), encoding="utf-8")
        self.assertEqual(self.ns["read_auto"](), [
            {"name": "chat.example.net", "match": "exact"},
            {"name": "gosuslugi.ru", "match": "suffix"},
            {"name": "online.sberbank.ru", "match": "exact"},
        ])
        self.ns = self.make(refusals=False)
        self.assertEqual(self.ns["read_auto"](), [])

    def test_default_selection_and_revision(self) -> None:
        first = self.document()
        self.assertEqual(first["default"], list(self.ns["GROUPS"]))
        self.assertEqual(first, self.document(), "та же сборка - та же контрольная сумма")
        expected = hashlib.sha256(json.dumps({"groups": first["groups"], "default": first["default"]},
                                             ensure_ascii=True, sort_keys=True,
                                             separators=(",", ":")).encode("ascii")).hexdigest()
        self.assertEqual(first["revision"], expected)
        (self.policy / "client-direct.groups").write_text("banks\ngov\nnonsense\n", encoding="utf-8")
        second = self.document()
        self.assertEqual(second["default"], ["gov", "banks"])
        self.assertNotEqual(second["revision"], first["revision"])
        size = len(self.ns["document_bytes"](first))
        self.assertLess(size, self.ns["MAX_DOCUMENT_BYTES"])

    def test_front_accepts_the_document_of_entry(self) -> None:
        sys.path.insert(0, str(Path(__file__).parent))
        import test_vless_client_direct as front  # noqa: PLC0415

        manager = front.manager()
        document = self.document()
        raw = json.loads(self.ns["document_bytes"](document))
        self.assertEqual(manager["clean_client_direct"](raw), document)


class WholeAppTests(Case):
    """Приложение идёт либо целиком напрямую, либо целиком через каскад.

    Раньше группа heavy несла CDN и сервер звонков VK, OK и MAX, а их API стояли в
    apps и max: «client-direct remove heavy» отправлял API MAX напрямую, а звонки
    MAX - через каскад; «--direct gov,banks,heavy» - наоборот.
    """

    def names(self, document: dict, group: str) -> set:
        return {entry["name"] for entry in document["groups"][group]}

    def test_every_group_holds_whole_apps(self) -> None:
        document = self.document()
        apps = self.ns["read_apps"](DATA)
        self.assertIn("vk", apps)
        for group, entries in document["groups"].items():
            if group in ("ip-check", "telemetry"):
                continue
            for app, members in apps.items():
                touched = any(self.ns["touches"](entry, member) for entry in entries for member in members)
                if touched:
                    with self.subTest(group=group, app=app):
                        self.assertTrue(set(members) <= self.names(document, group))

    def test_vk_ok_and_max_never_split_between_groups(self) -> None:
        document = self.document()
        vk = {"vk.com", "ok.ru", "oneme.ru", "max.ru", "okcdn.ru", "userapi.com", "mycdn.me", "vkuservideo.net"}
        for group in ("heavy", "max", "apps"):
            with self.subTest(group=group):
                self.assertTrue(vk <= self.names(document, group))
        # Кинопоиск и Облако Mail.ru тянут свои приложения целиком; CDN магазинов -
        # вместе с магазинами.
        heavy = self.names(document, "heavy")
        self.assertTrue({"yandex.ru", "yandex.net", "yastatic.net", "kinopoisk.ru", "mail.ru"} <= heavy)
        apps = self.names(document, "apps")
        self.assertTrue({"ozone.ru", "wbbasket.ru", "wbstatic.net", "avito.st", "yandex.net"} <= apps)

    def test_shared_groups_do_not_pull_apps(self) -> None:
        document = self.document()
        # ipv4-internet.yandex.net и mc.yandex.ru общие: весь Яндекс за ними не идёт.
        self.assertNotIn("yandex.ru", self.names(document, "ip-check"))
        self.assertNotIn("yandex.ru", self.names(document, "telemetry"))
        self.assertNotIn("mail.ru", self.names(document, "ip-check"))

    def test_custom_and_automatic_names_pull_the_whole_app(self) -> None:
        self.refusals.write_text(json.dumps({"version": 1, "entries": [
            {"name": "online.sberbank.ru", "match": "exact", "port": None},
        ]}), encoding="utf-8")
        (self.policy / "client-direct").write_text("api.vk.com\n", encoding="utf-8")
        document = self.document()
        self.assertTrue({"sberbank.ru", "sber.ru", "sbol.ru"} <= self.names(document, "auto"))
        self.assertTrue({"api.vk.com", "vk.com", "max.ru", "okcdn.ru"} <= self.names(document, "custom"))

    def test_calls_are_not_promised_to_go_direct(self) -> None:
        # Правило Xray действует по имени: голос и видео звонков по UDP на адрес без
        # имени остаются на каскаде (проверено настоящим Xray: STUN на 3478 -> proxy).
        text = DATA.read_text(encoding="utf-8")
        self.assertIn("остаются на\n# каскаде", text)
        docs = (ROOT / "docs" / "interactive-deploy.md").read_text(encoding="utf-8")
        self.assertNotIn("видео и звонки VK и OK", docs)
        self.assertIn("Голос и\nвидео звонков идут по UDP", docs)


class ExceptionTests(Case):
    """Имя se-domain внутри домена группы на сервере идёт через EXIT (самое длинное
    совпадение); профиль не должен отправлять его напрямую."""

    def test_nested_se_domain_names_are_passed_as_exceptions(self) -> None:
        first = self.document()
        self.assertEqual(first["except"], [])
        self.write_policy(se_domain=["music.yandex.ru", "2gis.com", "example.org", "# комментарий"])
        document = self.document()
        # 2gis.com стоит в группе сам: группа названа явно и остаётся напрямую.
        self.assertEqual(document["except"], ["music.yandex.ru"])
        self.assertNotEqual(document["revision"], first["revision"])
        expected = hashlib.sha256(json.dumps(
            {"groups": document["groups"], "default": document["default"], "except": ["music.yandex.ru"]},
            ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
        self.assertEqual(document["revision"], expected)
        code, out, _err = self.run_main("list")
        self.assertEqual(code, 0)
        self.assertIn("except\tmusic.yandex.ru", out)

    def test_front_accepts_the_exceptions(self) -> None:
        sys.path.insert(0, str(Path(__file__).parent))
        import test_vless_client_direct as front  # noqa: PLC0415

        self.write_policy(se_domain=["music.yandex.ru"])
        document = self.document()
        raw = json.loads(self.ns["document_bytes"](document))
        self.assertEqual(front.manager()["clean_client_direct"](raw), document)


class ChangeTests(Case):
    def test_add_and_del_keep_a_sorted_list_seal_once_and_push(self) -> None:
        code, out, err = self.run_main("add", "Example.RU.", "bank.example.ru")
        self.assertEqual(code, 0, err)
        self.assertIn("example.ru добавлен в client-direct.", out)
        self.assertEqual((self.policy / "client-direct").read_text(encoding="utf-8"), "bank.example.ru\nexample.ru\n")
        self.assertEqual(self.call_lines("kalimera-secretctl"), ["kalimera-secretctl seal"])
        self.assertFalse((self.root / "seal-pending").exists())
        ssh = self.call_lines("ssh")
        self.assertEqual(len(ssh), 1)
        self.assertIn("-p 2222 kalimera-report@front.example.net", ssh[0])
        self.assertIn("StrictHostKeyChecking=yes", ssh[0])
        pushed = json.loads((self.root / "ssh-stdin.json").read_text(encoding="utf-8"))
        self.assertEqual([entry["name"] for entry in pushed["groups"]["custom"]], ["bank.example.ru", "example.ru"])
        self.assertIn("FRONT получил новый список.", out)
        # Повтор ничего не меняет: пакет не запечатывается снова.
        code, out, _err = self.run_main("add", "example.ru")
        self.assertEqual(code, 0)
        self.assertIn("example.ru уже есть в client-direct.", out)
        self.assertEqual(len(self.call_lines("kalimera-secretctl")), 1)
        code, out, _err = self.run_main("del", "example.ru", "absent.example.org")
        self.assertIn("example.ru удалён из client-direct.", out)
        self.assertIn("absent.example.org не найден в client-direct.", out)
        self.assertEqual((self.policy / "client-direct").read_text(encoding="utf-8"), "bank.example.ru\n")

    def test_server_flag_mirrors_into_entry_domain_with_one_sync(self) -> None:
        code, out, err = self.run_main("add", "bank.example.ru", "pay.example.ru", "--server")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.call_lines("entry-domain"), [
            "entry-domain add bank.example.ru pay.example.ru --defer",
            "entry-domain sync",
        ])
        # entry-domain sync уже запечатал пакет вместе с client-direct: второго seal нет.
        self.assertEqual(self.call_lines("kalimera-secretctl"), [])
        self.assertIn("адреса ENTRY в дата-центре", out)
        self.assertIn("proxy-domain", out)
        self.assertEqual(self.policy_list("client-direct.server"), ["bank.example.ru", "pay.example.ru"])
        self.calls.write_text("", encoding="utf-8")
        code, _out, err = self.run_main("del", "bank.example.ru", "--server")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.call_lines("entry-domain"), [
            "entry-domain del bank.example.ru --defer",
            "entry-domain sync",
        ])
        self.assertEqual(self.policy_list("entry-domain"), ["pay.example.ru"])
        self.assertEqual(self.policy_list("client-direct.server"), ["pay.example.ru"])

    def test_server_flag_never_moves_names_out_of_other_lists(self) -> None:
        # Раньше entry-domain add переносил домен из proxy-domain молча: сайт видел
        # вместо адреса SOAX адрес ENTRY в дата-центре, а del --server потом
        # удалял его из entry-domain, не возвращая в proxy-domain.
        self.write_policy(proxy_domain=["vk.com", "mc.yandex.ru"], ru_domain=["api.ipify.org"],
                          se_domain=["example.org"], entry_domain=["sberbank.ru"])
        code, out, err = self.run_main("add", "vk.com", "api.vk.com", "api.ipify.org", "sberbank.ru",
                                       "new.example.ru", "--server")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.call_lines("entry-domain"), [
            "entry-domain add new.example.ru --defer",
            "entry-domain sync",
        ])
        self.assertIn("Стоят в proxy-domain и остаются там, в entry-domain не переносятся: vk.com.", out)
        self.assertIn("Стоят в ru-domain и остаются там", out)
        self.assertIn("api.vk.com (proxy-domain vk.com)", out)
        self.assertIn("Уже в entry-domain: sberbank.ru.", out)
        self.assertEqual(self.policy_list("proxy-domain"), ["vk.com", "mc.yandex.ru"])
        self.assertEqual(self.policy_list("client-direct.server"), ["new.example.ru"])
        # Группа целиком: только имена без списка политики; домены, поставленные в
        # entry-domain вручную или профилем политики, del --server не трогает.
        self.calls.write_text("", encoding="utf-8")
        code, out, err = self.run_main("remove", "banks", "gov", "--server")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.call_lines("entry-domain"), [])
        # sberbank.ru входит и в группы, которые остались в выборе (приложение
        # целиком), поэтому команда его не трогает вовсе.
        self.assertIn("entry-domain не меняется.", out)
        self.assertEqual(self.policy_list("entry-domain"), ["sberbank.ru", "new.example.ru"])
        code, out, err = self.run_main("del", "new.example.ru", "sberbank.ru", "--server")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.call_lines("entry-domain"), [
            "entry-domain del new.example.ru --defer",
            "entry-domain sync",
        ])
        self.assertEqual(self.policy_list("entry-domain"), ["sberbank.ru"])

    def test_server_flag_with_nothing_to_mirror_still_seals_the_change(self) -> None:
        self.write_policy(proxy_domain=["vk.com"])
        code, _out, err = self.run_main("add", "vk.com", "--server")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.call_lines("entry-domain"), [])
        # client-direct изменился, entry-domain sync не было: пакет запечатывает сама команда.
        self.assertEqual(self.call_lines("kalimera-secretctl"), ["kalimera-secretctl seal"])

    def test_apply_and_remove_change_the_default_selection(self) -> None:
        code, out, _err = self.run_main("remove", "heavy", "apps")
        self.assertEqual(code, 0)
        self.assertEqual((self.policy / "client-direct.groups").read_text(encoding="utf-8").split(),
                         ["gov", "banks", "ip-check", "telemetry", "max", "auto", "custom"])
        self.assertIn("Группа heavy не в выборе по умолчанию.", out)
        self.run_main("remove", "all")
        self.assertEqual((self.policy / "client-direct.groups").read_text(encoding="utf-8"), "")
        self.assertEqual(self.document()["default"], [])
        self.run_main("apply", "banks", "gov")
        self.assertEqual(self.document()["default"], ["gov", "banks"])
        code, _out, err = self.run_main("apply", "nonsense")
        self.assertEqual(code, 2)
        self.assertIn("Неизвестная группа nonsense", err)

    def test_wrong_domains_change_nothing(self) -> None:
        code, _out, err = self.run_main("add", "example.ru", "не домен")
        self.assertEqual(code, 2)
        self.assertIn("ни один домен не изменён", err)
        self.assertFalse((self.policy / "client-direct").exists())
        self.assertEqual(self.call_lines("ssh"), [])

    def test_failed_seal_is_reported_and_retried_by_the_next_change(self) -> None:
        (self.root / "seal-fails").write_text("", encoding="utf-8")
        code, out, err = self.run_main("add", "example.ru")
        self.assertEqual(code, 1)
        self.assertIn("example.ru добавлен в client-direct.", out)
        self.assertIn("sudo kalimera-secretctl seal", err)
        self.assertTrue((self.root / "seal-pending").exists())
        (self.root / "seal-fails").unlink()
        code, _out, _err = self.run_main("add", "example.ru")
        self.assertEqual(code, 0)
        self.assertFalse((self.root / "seal-pending").exists())

    def test_without_runtime_secrets_nothing_is_sealed(self) -> None:
        self.ns = self.make(secrets=False)
        self.assertEqual(self.run_main("add", "example.ru")[0], 0)
        self.assertEqual(self.call_lines("kalimera-secretctl"), [])


class PushTests(Case):
    def test_front_names_the_profiles_to_export_again(self) -> None:
        (self.root / "ssh-stale").write_text("", encoding="utf-8")
        code, out, _err = self.run_main("push")
        self.assertEqual(code, 0)
        self.assertIn("vless-user export ИМЯ", out)
        self.assertIn("phone (export)", out)
        self.assertIn("tablet", out)
        state = json.loads((self.root / "state" / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["result"], "ok")
        self.assertEqual(state["stale"], ["phone (export)"])
        code, out, _err = self.run_main("list")
        self.assertIn("Устаревшие профили: phone (export)", out)

    def test_unreachable_front_keeps_the_change_and_says_how_it_is_retried(self) -> None:
        (self.root / "ssh-fails").write_text("", encoding="utf-8")
        code, out, err = self.run_main("add", "example.ru")
        self.assertEqual(code, 1)
        self.assertIn("example.ru добавлен в client-direct.", out)
        self.assertIn("FRONT не получил список", err)
        self.assertIn("Connection refused", err)
        self.assertIn("client-direct push", err)
        self.assertEqual((self.policy / "client-direct").read_text(encoding="utf-8"), "example.ru\n")
        # Таймер не помечает службу сбоем: причина видна в list.
        self.assertEqual(self.run_main("push", "--quiet")[0], 0)
        self.assertEqual(self.run_main("push")[0], 1)
        code, out, _err = self.run_main("list")
        self.assertIn("передача не удалась", out)

    def test_cascade_without_front_keeps_the_list(self) -> None:
        self.ns = self.make(front="")
        code, out, _err = self.run_main("add", "example.ru")
        self.assertEqual(code, 0)
        self.assertIn("FRONT в каскаде нет", out)
        self.assertEqual(self.call_lines("ssh"), [])

    def test_document_and_show(self) -> None:
        raw = io.BytesIO()
        with mock.patch.object(sys, "stdout", types.SimpleNamespace(buffer=raw)),                 mock.patch("os.geteuid", return_value=0):
            self.assertEqual(self.ns["main"](["document"]), 0)
        self.assertEqual(json.loads(raw.getvalue())["schema"], 1)
        code, out, _err = self.run_main("show", "gov")
        self.assertIn("gosuslugi.ru\n", out)
        self.assertEqual(self.run_main("show", "nonsense")[0], 2)


class ReceiptTests(Case):
    """deploy передаёт список на FRONT мимо push: ответ FRONT записывается на ENTRY.

    Раньше после deploy client-direct list до часа показывал «получил прежний
    список» или неудачную первую передачу таймера (ключа на FRONT ещё не было).
    """

    def test_deploy_receipt_is_recorded(self) -> None:
        (self.root / "ssh-fails").write_text("", encoding="utf-8")
        self.run_main("push", "--quiet")
        _code, out, _err = self.run_main("list")
        self.assertIn("передача не удалась", out)
        revision = self.document()["revision"]
        pushes = len(self.call_lines("ssh"))
        code, out, err = self.run_with_stdin(f"ok\t{revision}\tchanged\nstale\tphone\texport\n", "receipt")
        self.assertEqual(code, 0, err)
        _code, out, _err = self.run_main("list")
        self.assertIn("FRONT: получил нынешний список", out)
        self.assertIn("Устаревшие профили: phone (export)", out)
        # Запись ответа сама на FRONT не ходит.
        self.assertEqual(len(self.call_lines("ssh")), pushes)

    def test_receipt_from_deploy_arrives_in_base64(self) -> None:
        # deploy передаёт ответ FRONT в base64, чтобы Ansible не разбирал его сам.
        import base64

        revision = self.document()["revision"]
        answer = f"ok\t{revision}\tchanged\nstale\tphone\texport\n"
        code, _out, err = self.run_with_stdin(base64.b64encode(answer.encode()).decode() + "\n", "receipt", "--base64")
        self.assertEqual(code, 0, err)
        _code, out, _err = self.run_main("list")
        self.assertIn("FRONT: получил нынешний список", out)
        code, _out, err = self.run_with_stdin("not base64 at all!\n", "receipt", "--base64")
        self.assertEqual(code, 1)
        self.assertIn("не разобран", err)

    def test_foreign_or_broken_receipt_is_not_recorded_as_success(self) -> None:
        code, _out, err = self.run_with_stdin("ok\t" + "0" * 64 + "\tchanged\n", "receipt")
        self.assertEqual(code, 1)
        self.assertIn("client-direct push", err)
        _code, out, _err = self.run_main("list")
        self.assertIn("передача не удалась", out)
        code, _out, err = self.run_with_stdin("garbage\n", "receipt")
        self.assertEqual(code, 1)
        self.assertIn("не разобран", err)


class InstallTests(unittest.TestCase):
    def test_program_data_and_timer_are_installed_on_entry(self) -> None:
        tasks = OPERATIONS_TASKS.read_text(encoding="utf-8")
        self.assertIn("src: client-direct.txt", tasks)
        self.assertIn("src: client-direct.py.j2", tasks)
        self.assertIn("- kalimera-client-direct-push.timer", tasks)
        block = tasks[tasks.index("Включение ежечасной передачи списка client-direct на FRONT"):]
        self.assertIn("awg_client_direct_front_present | bool", block[:block.index("\n- name:")])
        service = (ROOT / "roles" / "operations" / "templates" / "kalimera-client-direct-push.service.j2").read_text(
            encoding="utf-8")
        self.assertIn("ExecStart=/usr/local/sbin/client-direct push --quiet", service)

    def test_key_path_is_the_same_in_both_roles(self) -> None:
        import yaml

        operations = yaml.safe_load(OPERATIONS_DEFAULTS.read_text(encoding="utf-8"))
        cascade = yaml.safe_load(CASCADE_DEFAULTS.read_text(encoding="utf-8"))
        self.assertEqual(operations["awg_client_direct_key_path"], cascade["cascade_check_client_direct_key_path"])
        self.assertEqual(operations["awg_client_direct_known_hosts_path"], cascade["cascade_check_known_hosts_path"])

    def test_rendered_program_compiles_with_the_role_defaults(self) -> None:
        text = render(PROGRAM)
        compile(text, "client-direct", "exec")
        self.assertIn('FRONT_HOST = ""', text)


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class GatewayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        fake = self.root / "client-direct"
        fake.write_text('#!/usr/bin/env bash\nprintf "client-direct %s\\n" "$*"\n', encoding="utf-8")
        fake.chmod(0o755)

    def run_gateway(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        text = render(GATEWAY, awg_node_role="entry", security_controller_repo_path=str(self.root),
                      security_admin_command_tier="open",
                      security_admin_password_command_path="/usr/local/libexec/kalimera-admin-password")
        text = text.replace("[[ $EUID -eq 0 ]]", "true")
        text = text.replace("executable=/usr/local/sbin/client-direct\n", f"executable={self.root / 'client-direct'}\n")
        path = self.root / "gateway"
        path.write_text(text, encoding="utf-8")
        return subprocess.run([BASH, str(path), "client-direct", *arguments], capture_output=True, text=True,
                              timeout=30)

    def test_only_the_documented_forms_pass(self) -> None:
        for arguments in (
            (), ("list",), ("push",), ("show", "gov"), ("add", "example.ru"), ("del", "Example.RU", "a.example.org"),
            ("add", "example.ru", "--server"), ("add", "--server", "example.ru"), ("apply", "banks", "heavy"),
            ("apply", "all"), ("remove", "ip-check", "--server"),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_gateway(*arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), " ".join(("client-direct", *arguments)).strip())
        for arguments in (
            ("document",), ("push", "--quiet"), ("list", "extra"), ("show",), ("show", "Gov"), ("show", "a;b"),
            ("add",), ("add", "--server"), ("add", "example.ru", "--server", "--server"), ("add", "-x"),
            ("add", "exa mple.ru"), ("add", "example.ru;id"), ("add", "../etc"), ("apply", "Banks"),
            ("apply", "banks", "--force"), ("remove",), ("add", ".example.ru"), ("del", "example.ru."),
            ("add", "x" * 300), ("apply", "a" * 21), ("--help",), ("tick",), ("receipt",),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_gateway(*arguments)
                self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)
                self.assertIn("Разрешено: client-direct list", result.stderr)
        many = [f"d{index}.example.ru" for index in range(201)]
        self.assertEqual(self.run_gateway("add", *many).returncode, 2)
        self.assertEqual(self.run_gateway("add", *many[:200]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
