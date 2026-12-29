"""Запасной профиль AmneziaWG: вместо адреса ENTRY в нём имя.

Облако меняет адрес ENTRY целиком, прежний пропадает сразу. Профили с адресом
после этого не работают ни у кого, а в профиле с именем достаточно изменить одну
A-запись. Профиль раздаётся заранее, ключи у обоих одни.

Здесь проверяются: выдача обоих видов командой vpn-user (настоящий bash на
сформированном шаблоне), включение и выключение установщиком - имя, запись через
API провайдера DNS на стенде в памяти и без него, строка cascade-check, меню,
экран и шлюз.
"""

from __future__ import annotations

import re
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_kalimera_menu
import test_status_screen
from test_client_ports import VPN_USER, PortCase, key
from test_combined_flags import CombinedCase
from test_dns_api import OTHER_ZONE, TOKEN, FakeCloudflare
from test_selective_proxy import render
from test_standby_exit import InstallerCase, deploy

ROOT = Path(__file__).parents[1]
# Публичные адреса: установщик не направит имя на адрес, который из интернета не виден.
ENTRY = "8.8.8.8"
MOVED = "8.8.4.4"
FRONT = "1.1.1.1"
NAME = "k7f3a9c2.example.net"
OLD_ADDRESS = "203.0.113.77"


def fields(text: str) -> dict[str, str]:
    return dict(line.split(" = ", 1) for line in text.splitlines() if " = " in line)


class ExportTests(PortCase):
    """vpn-user export ИМЯ и vpn-user export ИМЯ --domain."""

    PORTS = {"main": 443, "legacy": 39744, "mobile": 8443}

    def setUp(self) -> None:
        super().setUp()
        self.rebuild()

    def rebuild(self, **changes: object) -> None:
        settings = {**self.vpn_settings, "entry_public_endpoint": ENTRY, "entry_client_endpoint_name": NAME, **changes}
        self.vpn = self.install("vpn-user", self.local(render(VPN_USER, **settings)))

    def saved(self, kind: str, name: str) -> str:
        """Клиент, выданный до смены адреса: в сохранённом файле прежний адрес ENTRY."""
        self.add_peer(kind, name)
        text = (
            f"[Interface]\nPrivateKey = {key(name + '-private')}\nAddress = 10.66.0.9/24\nMTU = 1320\n\n"
            f"[Peer]\nPublicKey = {key('server')}\nPresharedKey = {key(name + '-psk')}\n"
            f"Endpoint = {OLD_ADDRESS}:{self.PORTS[kind]}\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        )
        (self.output / f"{name}.conf").write_text(text, encoding="utf-8")
        return text

    def export(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        result = self.vpn_user("export", *arguments)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def test_both_profiles_differ_only_in_the_endpoint(self) -> None:
        for kind, port in self.PORTS.items():
            with self.subTest(kind=kind):
                self.saved(kind, f"{kind}-phone")
                main = self.export(f"{kind}-phone").stdout
                named = self.export(f"{kind}-phone", "--domain").stdout
                self.assertEqual(fields(main)["Endpoint"], f"{ENTRY}:{port}")
                self.assertEqual(fields(named)["Endpoint"], f"{NAME}:{port}")
                self.assertEqual(main.replace(f"{ENTRY}:{port}", f"{NAME}:{port}"), named)
                self.assertIn(key(f"{kind}-phone-private"), named)

    def test_saved_address_of_the_former_server_is_never_printed(self) -> None:
        # После переезда ENTRY прежний адрес у другого владельца облака.
        saved = self.saved("main", "laptop")
        self.assertNotIn(OLD_ADDRESS, self.export("laptop").stdout)
        self.assertNotIn(OLD_ADDRESS, self.export("laptop", "--domain").stdout)
        self.rebuild(entry_public_endpoint=MOVED)
        self.assertEqual(fields(self.export("laptop").stdout)["Endpoint"], f"{MOVED}:443")
        # Имя то же: выданный запасной профиль после переезда не меняется.
        self.assertEqual(fields(self.export("laptop", "--domain").stdout)["Endpoint"], f"{NAME}:443")
        # Сохранённый файл лежит в зашифрованном хранилище и не переписывается.
        self.assertEqual((self.output / "laptop.conf").read_text(encoding="utf-8"), saved)

    def test_notes_go_to_the_terminal_and_not_into_the_config(self) -> None:
        self.saved("main", "laptop")
        main = self.export("laptop")
        self.assertIn("vpn-user export laptop --domain", main.stderr)
        named = self.export("laptop", "--domain")
        self.assertIn("Включайте только один из двух профилей", named.stderr)
        for text in (main.stdout, named.stdout):
            self.assertTrue(text.startswith("[Interface]\n"), text[:40])
            self.assertNotIn("профил", text)

    def test_without_the_feature_the_command_names_how_to_enable_it(self) -> None:
        self.saved("main", "laptop")
        self.rebuild(entry_client_endpoint_name="")
        result = self.vpn_user("export", "laptop", "--domain")
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn("kalimera-deploy --resume --enable-named-profile", result.stderr)
        plain = self.export("laptop")
        self.assertNotIn("--domain", plain.stderr)
        self.assertEqual(fields(plain.stdout)["Endpoint"], f"{ENTRY}:443")

    def test_config_without_a_peer_file_is_not_passed_off_as_the_named_one(self) -> None:
        self.saved("main", "lost")
        (self.peers["main"] / "lost.peer").unlink()
        result = self.vpn_user("export", "lost", "--domain")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("нет peer-файла", result.stderr)
        # Обычная выдача такого конфига остаётся прежней.
        self.assertIn(OLD_ADDRESS, self.export("lost").stdout)

    def test_arguments_are_checked(self) -> None:
        self.saved("main", "laptop")
        for arguments in (("export",), ("export", "laptop", "--name"), ("export", "--domain", "laptop"),
                          ("export", "laptop", "--domain", "x")):
            with self.subTest(arguments=arguments):
                result = self.vpn_user(*arguments)
                self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn("vpn-user export NAME [--domain]", self.vpn_user("export").stderr)

    def test_new_client_gets_the_address_and_a_hint_about_the_second_profile(self) -> None:
        result = self.vpn_user("tablet")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(fields(result.stdout)["Endpoint"], f"{ENTRY}:443")
        self.assertIn("vpn-user export tablet --domain", result.stderr)
        self.assertEqual(fields((self.output / "tablet.conf").read_text(encoding="utf-8"))["Endpoint"], f"{ENTRY}:443")


class Resolver:
    """Ответы резолвера ENTRY: имя → адреса IPv4 и IPv6; записи API видны сразу."""

    def __init__(self, cloud: FakeCloudflare) -> None:
        self.cloud = cloud
        self.v4: dict[str, list[str]] = {}
        self.v6: dict[str, list[str]] = {}
        self.asked: list[str] = []
        # Работает ли зарубежный DNS: при DNS через EXIT без туннеля не находится ничего.
        self.works = lambda: True

    def __call__(self, name: str, _port: object, family: int = 0, *_rest: object) -> list[tuple]:
        self.asked.append(name)
        if not self.works():
            raise socket.gaierror(-3, "Temporary failure in name resolution")
        if name in (deploy.DNS_PROBE_NAME, deploy.DNS_API_HOST):
            return [(family, 1, 6, "", ("192.0.2.1", 0))]
        if family == socket.AF_INET6:
            found = self.v6.get(name, [])
        else:
            found = self.v4.get(name) or self.cloud.content(name)
        if not found:
            raise socket.gaierror(-2, "Name or service not known")
        return [(family, 1, 6, "", (address, 0)) for address in found]


class NamedCase(InstallerCase):
    def setUp(self) -> None:
        super().setUp()
        self.prepare()

    def prepare(self) -> None:
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_public_endpoint"] = ENTRY
        deploy.yaml_write(self.entry_path, entry)
        hosts = deploy.load_yaml(self.hosts_path)
        hosts["all"]["children"]["front"]["hosts"]["front-managed"]["ansible_host"] = FRONT
        deploy.yaml_write(self.hosts_path, hosts)
        deploy.yaml_write(self.front_path, {
            "awg_node_role": "front", "front_enabled": True, "front_relay_enabled": True,
            "front_access_modes": ["cdn"], "front_cdn_domain": "cdn.example.org",
            "front_origin_domain": "front.example.com", "front_xhttp_path": "/Path123",
        })
        self.cloud = FakeCloudflare()
        self.cloud.add("front.example.com", FRONT)
        self.resolver = Resolver(self.cloud)
        self.pauses: list[float] = []
        for patcher in (
            mock.patch.object(deploy, "dns_client", side_effect=self.cloud.client),
            mock.patch.object(deploy, "CONTROLLER_BACKUP_DIR", self.root / "controller-backup"),
            mock.patch.object(deploy.socket, "getaddrinfo", side_effect=self.resolver),
            mock.patch.object(deploy.time, "sleep", side_effect=self.pauses.append),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(deploy.DNS_CHANGES.clear)

    def entry(self) -> dict:
        return deploy.load_yaml(self.entry_path)

    def set_key(self, zone: bool = True) -> None:
        """Ключ API сохранён; zone - видна ли ему зона запасного профиля."""
        state = deploy.controller_state_dir()
        state.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(deploy.getpass, "getpass", return_value=TOKEN), \
                mock.patch.object(deploy, "prompt", return_value=""), \
                mock.patch.object(deploy, "prompt_bool", return_value=False), \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            deploy.dns_api_set(self.production, self.vault_password, state)
        if zone:
            self.cloud.zones["example.net"] = OTHER_ZONE
        self.cloud.calls.clear()

    def enable(self, answers: tuple = (), decisions: tuple = ()) -> bool:
        typed, decided = iter(answers), iter(decisions)

        def ask(_label: str, default: str = "") -> str:
            answer = next(typed)
            if callable(answer):
                answer = answer()
            return answer or default

        with mock.patch.object(deploy, "prompt", side_effect=ask), \
                mock.patch.object(deploy, "prompt_bool", side_effect=lambda *_a, **_k: next(decided)) as confirmed, \
                mock.patch.object(deploy, "ui_panel") as panel, mock.patch("builtins.print") as printed:
            self.confirmed, self.panel, self.printed = confirmed, panel, printed
            return deploy.enable_named_profile(self.production, self.vault_password)

    def shown(self) -> str:
        return " ".join(str(call.args[0]) for call in self.printed.call_args_list if call.args)


class EnableTests(NamedCase):
    def test_key_creates_the_record_and_the_name_is_random(self) -> None:
        self.set_key()
        before = self.entry()
        self.assertTrue(self.enable(("Example.NET.", "")))
        name = self.entry()["entry_client_endpoint_name"]
        self.assertRegex(name, r"^[0-9a-f]{8}\.example\.net$")
        self.assertEqual(self.cloud.content(name), [ENTRY])
        record = next(item for item in self.cloud.records.values() if item["name"] == name)
        # Проксируемая запись указывала бы на Cloudflare, а он UDP не пропускает.
        self.assertEqual((record["proxied"], record["ttl"], record["zone"]), (False, 60, OTHER_ZONE))
        self.assertEqual({**before, "entry_client_endpoint_name": name}, self.entry())
        self.assertIn(f"Имя {name} указывает на ENTRY ({ENTRY})", self.shown())
        # До создания записи имя не искали: резолвер запомнил бы отсутствие имени.
        self.assertEqual(set(self.resolver.asked), {name})
        self.assertIn(f"Имя укажет на {ENTRY}", " ".join(self.panel.call_args.args[1]))
        # Второе включение даёт другое имя, угадать его по первому нельзя.
        self.assertTrue(self.enable(("example.net", ""), (False,)))
        self.assertNotEqual(self.entry()["entry_client_endpoint_name"], name)

    def test_without_a_key_the_owner_creates_the_record_and_it_is_checked(self) -> None:
        def created() -> str:
            self.assertEqual(self.resolver.asked, [])
            self.resolver.v4[NAME] = [ENTRY]
            return ""

        self.assertTrue(self.enable(("example.net", NAME, created)))
        self.assertIn(f"Создайте у провайдера DNS A-запись: {NAME} → {ENTRY}", self.shown())
        self.assertEqual(self.entry()["entry_client_endpoint_name"], NAME)
        self.assertEqual(self.cloud.calls, [])

    def test_wrong_records_are_named_and_the_owner_may_stop(self) -> None:
        before = self.entry_path.read_bytes()
        cases = (
            ({}, {}, "имя не находится"),
            ({NAME: [MOVED]}, {}, f"имя указывает на {MOVED}, а адрес ENTRY - {ENTRY}"),
            ({NAME: [ENTRY, MOVED]}, {}, "Нужна одна A-запись"),
            ({NAME: [ENTRY]}, {NAME: ["2001:db8::1"]}, "есть и запись AAAA"),
        )
        for v4, v6, reason in cases:
            with self.subTest(reason=reason):
                self.resolver.v4, self.resolver.v6 = v4, v6
                with self.assertRaises(SystemExit) as stopped:
                    self.enable(("example.net", NAME, "", "-"))
                self.assertEqual(stopped.exception.code, 0)
                self.assertIn(reason, self.shown())
                self.assertEqual(self.entry_path.read_bytes(), before)
        # Владелец знает лучше: запись есть, а резолвер ещё помнит прежний ответ.
        self.resolver.v4, self.resolver.v6 = {}, {}
        self.assertTrue(self.enable(("example.net", NAME, "", "+")))
        self.assertIn(f"Имя {NAME} не проверено", self.shown())
        self.assertNotIn("указывает на ENTRY", self.shown())
        self.assertEqual(self.entry()["entry_client_endpoint_name"], NAME)

    def test_record_that_the_resolver_does_not_see_yet_is_waited_for(self) -> None:
        self.set_key()
        original = self.cloud.content
        with mock.patch.object(self.cloud, "content", side_effect=[[], [], original]) as content:
            content.side_effect = lambda name: original(name) if content.call_count > 2 else []
            self.assertTrue(self.enable(("example.net", NAME)))
        self.assertEqual(sum(self.pauses), 2 * deploy.NAMED_RECORD_PAUSE_SECONDS)

    def test_foreign_record_is_not_taken_over(self) -> None:
        self.set_key()
        self.cloud.add(NAME, MOVED, zone=OTHER_ZONE)
        other = "b1d2e3f4.example.net"
        self.assertTrue(self.enable(("example.net", NAME, "example.net", other)))
        self.assertIn(f"Имя {NAME} занято: его A-запись указывает на {MOVED}", self.shown())
        self.assertEqual(self.cloud.content(NAME), [MOVED])
        self.assertEqual(self.entry()["entry_client_endpoint_name"], other)

    def test_zone_hidden_from_the_key_leaves_the_record_to_the_owner(self) -> None:
        self.set_key(zone=False)
        self.resolver.v4[NAME] = [ENTRY]
        self.assertTrue(self.enable(("example.net", NAME, "")))
        self.assertIn(f"зона имени {NAME} ключу API провайдера DNS не видна", self.shown())
        self.assertIn(f"Создайте у провайдера DNS A-запись: {NAME}", self.shown())
        self.assertEqual(self.cloud.writes(), [])

    def test_domain_of_the_cascade_is_taken_only_on_an_explicit_yes(self) -> None:
        self.resolver.v4 = {"a1.example.com": [ENTRY], NAME: [ENTRY]}
        self.assertTrue(self.enable(("example.com", "a1.example.com", "example.net", NAME, ""), (False,)))
        question, default = self.confirmed.call_args.args
        self.assertIn("В домене example.com уже есть имена каскада (front.example.com)", question)
        self.assertIs(default, False)
        self.assertEqual(self.entry()["entry_client_endpoint_name"], NAME)
        # Согласие принимается, имя самого FRONT - нет.
        self.assertTrue(self.enable(("example.com", "front.example.com", "example.com", "a1.example.com", ""),
                                    (False, True)))
        self.assertIn("front.example.com уже служит каскаду", self.shown())
        self.assertEqual(self.entry()["entry_client_endpoint_name"], "a1.example.com")

    def test_names_that_are_not_names_are_asked_again(self) -> None:
        self.resolver.v4[NAME] = [ENTRY]
        self.assertTrue(self.enable((
            "example", "8.8.8.8", "example.net; id", "example.net", "x.example.org", "example.net", "example.net",
            "example.net", NAME, "",
        )))
        self.assertEqual(self.entry()["entry_client_endpoint_name"], NAME)

    def test_repeat_checks_the_record_and_brings_it_to_the_current_address(self) -> None:
        self.set_key()
        self.assertTrue(self.enable(("example.net", NAME)))
        before = self.entry_path.read_bytes()
        self.assertFalse(self.enable((), (True,)))
        self.assertEqual(self.entry_path.read_bytes(), before)
        self.assertIn(f"Сейчас включён с именем {NAME}", " ".join(self.panel.call_args.args[1]))
        # ENTRY переехал, имя осталось: своя запись меняется, хотя указывает не сюда.
        entry = self.entry()
        entry["entry_public_endpoint"] = MOVED
        deploy.yaml_write(self.entry_path, entry)
        self.assertFalse(self.enable((), (True,)))
        self.assertEqual(self.cloud.content(NAME), [MOVED])

    def test_stop_after_the_api_moved_the_record_puts_it_back(self) -> None:
        self.set_key()
        self.assertTrue(self.enable(("example.net", NAME)))
        entry = self.entry()
        entry["entry_public_endpoint"] = MOVED
        deploy.yaml_write(self.entry_path, entry)
        self.resolver.v4[NAME] = [ENTRY]
        with self.assertRaises(SystemExit):
            self.enable(("-",), (True,))
        self.assertEqual(self.cloud.content(NAME), [ENTRY])

    def test_address_of_entry_comes_from_digits_even_if_clients_use_a_name(self) -> None:
        entry = self.entry()
        entry["entry_public_endpoint"] = "vpn.example.com"
        deploy.yaml_write(self.entry_path, entry)
        self.assertEqual(deploy.entry_public_address(self.production), "")
        with self.assertRaises(SystemExit) as stopped:
            self.enable()
        self.assertIn("нет публичного IPv4-адреса ENTRY", str(stopped.exception))
        exit_vars = deploy.load_yaml(self.exit_path)
        exit_vars["security_interserver_peer_ipv4"] = ENTRY
        deploy.yaml_write(self.exit_path, exit_vars)
        self.assertEqual(deploy.entry_public_address(self.production), ENTRY)
        self.assertIn("vpn.example.com", deploy.cascade_public_names(self.production))

    def test_registered_domain(self) -> None:
        for name, expected in (("a.example.net", "example.net"), ("a.b.example.net", "example.net"),
                               ("a.example.co.uk", "example.co.uk"), ("example.co.uk", "example.co.uk"),
                               ("a.xyz.uk", "xyz.uk"), ("example.net", "example.net")):
            self.assertEqual(deploy.registered_domain(name), expected)

    def test_disable_takes_the_name_out_and_names_what_is_left(self) -> None:
        with mock.patch("builtins.print") as printed:
            self.assertFalse(deploy.disable_named_profile(self.production))
        self.assertIn("не включён", printed.call_args.args[0])
        before = self.entry()
        self.resolver.v4[NAME] = [ENTRY]
        self.enable(("example.net", NAME, ""))
        with mock.patch("builtins.print") as printed:
            self.assertTrue(deploy.disable_named_profile(self.production))
        self.assertEqual(self.entry(), before)
        self.assertIn(f"пока цела A-запись {NAME}", printed.call_args.args[0])


class KeyTests(NamedCase):
    """--dns-api знает имя запасного профиля наравне с именами FRONT и EXIT."""

    def test_name_is_one_of_the_names_of_the_cascade(self) -> None:
        self.set_key()
        self.enable(("example.net", NAME))
        self.assertIn((NAME, deploy.NAMED_PROFILE_TITLE, ENTRY), deploy.cascade_dns_names(self.production))
        # Зона нового имени запомнена: проверка ключа называет его управляемым.
        state = deploy.controller_state_dir()
        self.assertEqual(deploy.dns_api_status(state)["names"][NAME], OTHER_ZONE)
        with mock.patch("builtins.print") as printed:
            deploy.dns_api_check(self.production, self.vault_password, state)
        text = " ".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn(NAME, text)
        line = (self.root / "controller-backup" / deploy.DNS_API_REPORT_NAME).read_text(encoding="utf-8").split("\t")
        self.assertEqual(line[2:5], ["ok", "2", "2"])


class CommandTests(CombinedCase):
    """Команда целиком: main(), deploy и сообщение после него."""

    prepare = NamedCase.prepare

    def setUp(self) -> None:
        super().setUp()
        self.prepare()
        self.resolver.v4[NAME] = [ENTRY]

    def test_enable_and_disable_run_the_deploy(self) -> None:
        text = self.run_deploy("--enable-named-profile", answers=["example.net", NAME, ""])
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_client_endpoint_name"], NAME)
        self.assertIn("Запасной профиль AmneziaWG с именем включён, каскад проверен.", text)
        self.assertIn("vpn-user export ИМЯ --domain", text)
        text = self.run_deploy("--disable-named-profile")
        self.assertIsNone(self.stopped, self.stopped)
        self.assertNotIn("entry_client_endpoint_name", deploy.load_yaml(self.entry_path))
        self.assertIn("Запасной профиль AmneziaWG с именем выключен, каскад проверен.", text)

    def test_together_with_another_feature(self) -> None:
        text = self.run_deploy("--enable-dns-via-exit", "--enable-named-profile", answers=["example.net", NAME, ""])
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.site_runs(), 1)
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_client_endpoint_name"], NAME)
        self.assertIn("Запасной профиль AmneziaWG с именем включён", text)

    def test_stopped_run_names_the_record_that_stays(self) -> None:
        # Имя готово, а общий запуск остановлен до записи: inventory прежний, запись
        # у провайдера осталась.
        run = deploy.StagedRun()
        with mock.patch.object(deploy, "STAGED_RUN", run), mock.patch.object(deploy, "ui_panel"), \
                mock.patch.object(deploy, "prompt", side_effect=["example.net", NAME, ""]), \
                mock.patch("builtins.print"):
            self.assertTrue(deploy.enable_named_profile(self.production, self.vault_password))
        self.assertIn(f"Остановлено. A-запись {NAME} для запасного профиля остаётся", run.stop_note("Остановлено."))
        self.assertEqual(deploy.StagedRun().stop_note("Остановлено."), "Остановлено.")


class ReportTests(unittest.TestCase):
    """Строка cascade-check: настоящий bash, подставной getent."""

    def setUp(self) -> None:
        import test_controller_backup

        self.helpers = test_controller_backup
        self.bash = test_controller_backup.bash_path()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)

    def row(self, answer: str, status: int = 0, **variables: object) -> str:
        tool = self.dir / "getent"
        tool.write_text(f"#!/bin/sh\n[ \"$1 $2\" = 'ahostsv4 {NAME}' ] || exit 9\nprintf '{answer}'\nexit {status}\n",
                        encoding="utf-8")
        tool.chmod(0o755)
        values = {"awg_node_role": "entry", "runtime_secrets_enabled": True, "entry_public_endpoint": ENTRY,
                  "entry_client_endpoint_name": NAME, **variables}
        script = self.dir / "kalimera-report"
        script.write_text(self.helpers.render(self.helpers.REPORT, **values), encoding="utf-8")
        result = subprocess.run(
            [self.bash, "-c", f"source {script}\nPATH={self.dir}:$PATH\ncheck_named_profile\n"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(NAME, result.stdout)
        return result.stdout

    def test_name_that_leads_to_entry_is_one_ok_row(self) -> None:
        answer = f"{ENTRY}     STREAM {NAME}\\n{ENTRY}     DGRAM\\n{ENTRY}     RAW\\n"
        self.assertEqual(self.row(answer).split("\t")[:3],
                         ["ENTRY", "OK", "имя запасного профиля AmneziaWG указывает на ENTRY"])

    def test_missing_and_foreign_records_are_warnings_with_a_command(self) -> None:
        missing = self.row("", status=2)
        self.assertIn("\tWARN\tимя запасного профиля AmneziaWG не находится\t", missing)
        self.assertIn("kalimera-deploy --resume --enable-named-profile", missing)
        foreign = self.row(f"{MOVED} STREAM x\\n{ENTRY} STREAM x\\n")
        self.assertIn(f"\tWARN\tимя запасного профиля AmneziaWG указывает не на ENTRY\t{MOVED} {ENTRY}\t", foreign)

    def test_no_row_without_the_feature_and_on_other_servers(self) -> None:
        self.assertEqual(self.row("", entry_client_endpoint_name=""), "")
        self.assertEqual(self.row("", awg_node_role="exit"), "")
        # Адрес ENTRY в inventory записан именем: сравнить не с чем, но имя находится.
        self.assertIn("\tOK\t", self.row(f"{MOVED} STREAM x\\n", entry_public_endpoint="vpn.example.com",
                                         ansible_host="localhost"))


class WiringTests(unittest.TestCase):
    def test_feature_is_known_everywhere(self) -> None:
        self.assertEqual(deploy.FEATURE_TITLES["named-profile"], "запасной профиль AmneziaWG с именем")
        gateway = (ROOT / "roles/security/templates/kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'--resume --enable-named-profile'|'--resume --disable-named-profile'|", gateway)
        self.assertIn("--enable-named-profile, --disable-named-profile,", gateway)
        self.assertIn("--enable-named-profile|--disable-named-profile|", gateway)

    def test_menu_offers_the_second_config_only_when_there_is_one(self) -> None:
        menu = test_kalimera_menu.menu_module
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                session = menu.Session(test_kalimera_menu.data("entry", named_profile=enabled),
                                       test_kalimera_menu.FakeRunner())
                commands = [node.shown_command() for _path, node in menu.walk(menu.awg_device_menu("phone", session))]
                self.assertEqual("vpn-user export phone --domain" in commands, enabled)
                self.assertIn("vpn-user export phone", commands)

    def test_screens_show_the_state_and_never_the_name(self) -> None:
        for path in ("roles/terminal/templates/kalimera-status.py.j2", "roles/terminal/files/kalimera-menu.py"):
            self.assertNotIn("entry_client_endpoint_name", (ROOT / path).read_text(encoding="utf-8"), path)
        tasks = (ROOT / "roles/terminal/tasks/main.yml").read_text(encoding="utf-8")
        self.assertRegex(tasks, r"terminal_summary_named_profile: >-\n\s+\{\{ \(.*\| length\) > 0 \}\}\n")
        catalogue = str(test_status_screen.Server("entry", terminal_summary_named_profile=True).namespace["menu_data"]())
        self.assertIn("vpn-user export ИМЯ --domain", catalogue)
        catalogue = str(test_status_screen.Server("entry", terminal_summary_named_profile=False).namespace["menu_data"]())
        self.assertNotIn("vpn-user export ИМЯ --domain", catalogue)

    def test_settings_screen_hides_the_name(self) -> None:
        source = (ROOT / "scripts/lib/settings_layers.py").read_text(encoding="utf-8")
        parts = re.search(r'SECRET_NAME = re\.compile\(\n(.*?)\n\)\n', source, re.DOTALL).group(1)
        pattern = re.compile("".join(re.findall(r'r"([^"]*)"', parts)))
        self.assertTrue(pattern.search("entry_client_endpoint_name"))
        self.assertFalse(pattern.search("entry_public_endpoint"))

    def test_default_is_off(self) -> None:
        defaults = deploy.load_yaml(ROOT / "roles/entry/defaults/main.yml")
        self.assertEqual(defaults["entry_client_endpoint_name"], "")
        self.assertIsNone(re.search(r"(?m)^entry_client_endpoint_name:",
                                    (ROOT / "inventory/example/group_vars/entry.yml").read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
