"""Команда domain-route на ENTRY: куда идёт сайт и какое правило это решило.

Требование владельца: видеть в одном месте путь сайта у устройств AmneziaWG и
VLESS и причину, чтобы одним действием направить сайт иначе. Команда только
читает. Здесь проверяется порядок правил (тот же, что у awg-entry-routing и у
backend FRONT), различия двух видов подключения, состояние RU-прокси, список
отказов SOAX, пометка warp-bypass, общий список «напрямую с телефона» и разбор
ответа резолвера.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import test_kalimera_remote as remote  # noqa: E402

ROOT = Path(__file__).parents[1]
PROGRAM = ROOT / "roles" / "operations" / "templates" / "domain-route.py.j2"
OPERATIONS_TASKS = ROOT / "roles" / "operations" / "tasks" / "main.yml"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
FOREIGN, RUSSIAN = "203.0.113.5", "198.51.100.77"


def program(**variables: object) -> dict:
    values = {"entry_ru_proxy_enabled": True, "entry_ru_proxy_scope": "all", "exit_warp_enabled": True,
              "awg_client_direct_front_host": "203.0.113.30", "entry_client_listen_address": "127.0.0.1"}
    values.update(variables)
    namespace: dict = {"__name__": "domain_route_under_test"}
    exec(compile(remote.render(PROGRAM, **values), "domain-route", "exec"), namespace)
    return namespace


def document(**extra: object) -> dict:
    value = {
        "schema": 1, "default": ["banks", "custom"],
        "groups": {
            "banks": [{"name": "bank.example", "match": "suffix"}, {"name": "pay.example", "match": "exact"}],
            "heavy": [{"name": "video.example", "match": "suffix"}],
            "custom": [{"name": "own.example", "match": "suffix"}],
        },
        "except": ["music.bank.example"], "held": ["held.example"],
    }
    value.update(extra)
    return value


class Case(unittest.TestCase):
    variables: dict = {}

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.ns = program(**self.variables)
        self.ns["POLICY_DIR"] = self.root
        self.ns["UDP_MODE_FILE"] = self.root / "proxy-udp.mode"
        self.ns["DIRECT_PORTS_FILE"] = self.root / "ru-direct-ports"
        self.sets: dict = {}
        self.addresses: dict = {}
        self.ns["resolve"] = lambda name: list(self.addresses.get(name, [FOREIGN]))
        self.ns["sets_of"] = lambda address: list(self.sets.get(address, []))

    def lists(self, **content: list) -> None:
        for name, domains in content.items():
            (self.root / name.replace("_", "-")).write_text("\n".join(domains) + "\n", encoding="utf-8")

    def explain(self, name: str, state: str = "ready", refusals: tuple = ((), ()), phone: dict | None = None,
                look_up: bool = True) -> dict:
        return self.ns["explain"](name, self.ns["read_lists"](), state, refusals, phone, look_up)


class OrderTests(Case):
    def test_site_in_no_list_follows_its_address(self) -> None:
        answer = self.explain("example.com")
        self.assertIsNone(answer["owner"])
        for kind in ("awg", "vless"):
            self.assertEqual(answer[kind]["path"], "exit")
            self.assertIn("адрес зарубежный (203.0.113.5)", answer[kind]["why"])
            self.assertIn("Cloudflare WARP", answer[kind]["text"])
        self.addresses["example.com"] = [RUSSIAN]
        self.sets[RUSSIAN] = ["ru"]
        answer = self.explain("example.com")
        for kind in ("awg", "vless"):
            self.assertEqual(answer[kind]["path"], "proxy")
            self.assertIn("адрес российский", answer[kind]["why"])
        self.assertEqual(answer["addresses"], [{"address": RUSSIAN, "sets": ["ru"]}])
        # Адрес узнать не удалось: команда говорит, от чего зависит путь.
        self.addresses["example.com"] = []
        answer = self.explain("example.com")
        self.assertEqual(answer["awg"]["path"], "address")
        self.assertIn("российский адрес - российский маршрут, остальные - через EXIT", answer["awg"]["text"])
        self.assertEqual(self.explain("example.com", look_up=False)["addresses"], [])

    def test_russian_zone_differs_between_the_two_transports(self) -> None:
        # Сайт .ru за рубежом: AmneziaWG решает адрес, VLESS - имя.
        answer = self.explain("shop.example.ru")
        self.assertEqual(answer["awg"]["path"], "exit")
        self.assertEqual(answer["vless"]["path"], "proxy")
        self.assertIn(".ru и .рф у VLESS идут российским маршрутом по имени", answer["vless"]["why"])
        self.assertEqual(self.explain("xn--e1afmkfd.xn--p1ai")["vless"]["path"], "proxy")

    def test_longest_name_decides_and_children_are_named(self) -> None:
        self.lists(se_domain=["example.com"], entry_domain=["bank.example.com"], ru_domain=["deep.bank.example.com"])
        owner = self.ns["owner_of"]
        lists = self.ns["read_lists"]()
        self.assertEqual(owner(lists, "example.com"), ("se-domain", "example.com"))
        self.assertEqual(owner(lists, "www.example.com"), ("se-domain", "example.com"))
        self.assertEqual(owner(lists, "bank.example.com"), ("entry-domain", "bank.example.com"))
        self.assertEqual(owner(lists, "x.bank.example.com"), ("entry-domain", "bank.example.com"))
        self.assertEqual(owner(lists, "deep.bank.example.com"), ("ru-domain", "deep.bank.example.com"))
        self.assertIsNone(owner(lists, "other.example.org"))
        # Зона верхнего уровня владельцем не считается.
        self.assertIsNone(owner({**lists, "ru-domain": ["com"]}, "site.com"))
        answer = self.explain("www.example.com")
        self.assertEqual(answer["awg"]["path"], "exit")
        self.assertEqual(answer["awg"]["why"], "список se-domain (запись example.com)")
        self.assertEqual(self.explain("example.com")["children"], [
            {"list": "entry-domain", "name": "bank.example.com"},
            {"list": "ru-domain", "name": "deep.bank.example.com"},
        ])

    def test_each_list_names_its_path(self) -> None:
        self.lists(se_domain=["se.example"], entry_domain=["entry.example"], ru_domain=["ru.example"],
                   proxy_domain=["proxy.example"])
        for name, path in (("se.example", "exit"), ("entry.example", "entry"), ("ru.example", "proxy"),
                           ("proxy.example", "proxy")):
            answer = self.explain(name)
            with self.subTest(name=name):
                self.assertEqual((answer["awg"]["path"], answer["vless"]["path"]), (path, path))
                self.assertEqual(answer["owner"]["name"], name)
        self.assertEqual(self.explain("entry.example")["awg"]["text"], "напрямую с ENTRY")

    def test_proxy_that_does_not_work_sends_russian_sites_from_entry(self) -> None:
        self.lists(ru_domain=["ru.example"], proxy_domain=["proxy.example"])
        for state, words in (("failopen", "сторож перевёл трафик в обход"), ("manual", "выключен вручную"),
                             ("down", "сейчас не работает")):
            for name in ("ru.example", "proxy.example"):
                answer = self.explain(name, state=state)
                with self.subTest(state=state, name=name):
                    self.assertEqual(answer["awg"]["path"], "entry")
                    self.assertIn(words, answer["awg"]["why"])

    def test_refused_site_goes_from_entry_unless_kept_on_the_proxy(self) -> None:
        self.lists(proxy_domain=["gosuslugi.example"])
        refusals = ([{"name": "gosuslugi.example", "match": "suffix", "port": 443}], [])
        answer = self.explain("esia.gosuslugi.example", refusals=refusals)
        self.assertEqual(answer["awg"]["path"], "entry")
        self.assertIn("SOAX этому сайту отказывает (ru-proxy refused: gosuslugi.example, порт 443)",
                      answer["awg"]["why"])
        kept = (refusals[0], ["esia.gosuslugi.example"])
        self.assertEqual(self.explain("esia.gosuslugi.example", refusals=kept)["awg"]["path"], "proxy")
        exact = ([{"name": "gosuslugi.example", "match": "exact"}], [])
        self.assertEqual(self.explain("esia.gosuslugi.example", refusals=exact)["awg"]["path"], "proxy")
        self.assertEqual(self.explain("gosuslugi.example", refusals=exact)["awg"]["path"], "entry")

    def test_warp_bypass_is_a_mark_on_top_of_the_route(self) -> None:
        self.lists(se_domain=["example.com"], warp_bypass=["example.com"], entry_domain=["bank.example"])
        answer = self.explain("www.example.com")
        self.assertEqual(answer["warp_bypass"], "example.com")
        self.assertIn("мимо WARP (warp-bypass: example.com)", answer["awg"]["text"])
        self.assertNotIn("мимо WARP", self.explain("other.example.org")["awg"]["text"])
        self.assertEqual(self.explain("bank.example")["warp_bypass"], "")

    def test_shared_address_is_reported_for_amneziawg(self) -> None:
        # У AmneziaWG путь пакета решает адрес: набор старше перекрывает список имени,
        # и ответ называет настоящий путь, а не тот, что обещает список.
        self.lists(ru_domain=["ru.example"])
        self.addresses["ru.example"] = [RUSSIAN]
        self.sets[RUSSIAN] = ["force_entry_bank", "force_ru", "ru"]
        answer = self.explain("ru.example")
        self.assertEqual(answer["awg"]["path"], "entry")
        self.assertIn(f"адрес сайта ({RUSSIAN}) занесён в набор entry-domain другим сайтом на том же адресе",
                      answer["awg"]["why"])
        self.assertIn("это правило стоит раньше списка ru-domain", answer["awg"]["why"])
        # VLESS решает по имени: тот же сайт у него идёт по своему списку.
        self.assertEqual((answer["vless"]["path"], answer["vless"]["why"][:17]), ("proxy", "список ru-domain;"))
        # Сайт вне списков на адресе, который занёс другой сайт.
        self.addresses["cdn.example.org"] = [FOREIGN]
        self.sets[FOREIGN] = ["force_exit"]
        answer = self.explain("cdn.example.org")
        self.assertEqual(answer["awg"]["path"], "exit")
        self.assertIn("занесён в набор se-domain другим сайтом на том же адресе", answer["awg"]["why"])
        # VLESS решает по имени: чужой набор адресов на него не действует.
        self.assertIn("адрес зарубежный", answer["vless"]["why"])
        self.sets[FOREIGN] = ["force_proxy_net"]
        answer = self.explain("cdn.example.org")
        self.assertEqual((answer["awg"]["path"], answer["vless"]["path"]), ("proxy", "proxy"))
        self.assertIn("в списке proxy-address", answer["vless"]["why"])


class AddressTests(Case):
    def test_site_with_addresses_of_both_kinds_gets_both_paths(self) -> None:
        self.addresses["example.com"] = [RUSSIAN, FOREIGN, "203.0.113.6"]
        self.sets[RUSSIAN] = ["ru"]
        answer = self.explain("example.com")
        for kind in ("awg", "vless"):
            with self.subTest(kind=kind):
                self.assertEqual(answer[kind]["path"], "mixed")
                self.assertEqual(
                    answer[kind]["text"],
                    f"зависит от адреса: {RUSSIAN} - через RU-прокси (российский адрес прокси); "
                    f"{FOREIGN}, 203.0.113.6 - через EXIT, дальше через Cloudflare WARP "
                    "(пока EXIT держит выход на WARP: exit-warp status)")
                self.assertEqual([part["addresses"] for part in answer[kind]["parts"]],
                                 [[RUSSIAN], [FOREIGN, "203.0.113.6"]])
        # Одинаковый путь у всех адресов - один ответ.
        self.sets[FOREIGN] = ["ru"]
        self.sets["203.0.113.6"] = ["ru"]
        self.assertEqual(self.explain("example.com")["awg"]["path"], "proxy")

    def test_listed_site_is_put_into_its_set_by_the_first_question(self) -> None:
        # Набор списка может быть ещё пуст: адрес попадёт в него при первом вопросе устройства.
        self.lists(se_domain=["example.com"])
        self.addresses["example.com"] = [RUSSIAN]
        self.sets[RUSSIAN] = ["ru"]
        answer = self.explain("example.com")
        self.assertEqual((answer["awg"]["path"], answer["awg"]["why"]), ("exit", "список se-domain"))

    def test_proxy_exceptions_for_amneziawg_are_named(self) -> None:
        self.lists(ru_domain=["ru.example"], proxy_domain=["proxy.example"], se_domain=["se.example"])
        notes = " ".join(self.explain("ru.example")["notes"])
        self.assertIn("UDP и QUIC к этому сайту идут напрямую с ENTRY", notes)
        notes = " ".join(self.explain("proxy.example")["notes"])
        self.assertIn("UDP и QUIC к этому сайту отклоняются, приложение переходит на TCP через прокси", notes)
        self.assertNotIn("ru-direct-ports", notes)
        (self.root / "ru-direct-ports").write_text("465\n587\nмусор\n", encoding="utf-8")
        (self.root / "proxy-udp.mode").write_text("proxy\n", encoding="ascii")
        notes = self.explain("proxy.example")["notes"]
        self.assertEqual(notes, ["у AmneziaWG TCP-порты 465, 587 к этому сайту идут напрямую с ENTRY "
                                 "(ru-direct-ports)"])
        # Сайт, который в прокси не идёт, оговорок о прокси не получает.
        self.assertEqual(self.explain("se.example")["notes"], [])
        self.assertEqual(self.explain("ru.example", state="failopen")["notes"], [])

    def test_address_marked_by_another_site_bypasses_warp(self) -> None:
        self.sets[FOREIGN] = ["warp_bypass"]
        notes = " ".join(self.explain("example.com")["notes"])
        self.assertIn(f"адрес {FOREIGN} занесён в набор warp-bypass другим сайтом", notes)
        self.lists(warp_bypass=["example.com"])
        self.assertNotIn("другим сайтом", " ".join(self.explain("example.com")["notes"]))

    def test_closed_secret_store_is_not_reported_as_empty_lists(self) -> None:
        self.ns["POLICY_DIR"] = self.root / "missing"
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
            self.ns["read_lists"]()
        self.assertEqual(stop.exception.code, 1)
        self.assertIn("Списки доменов недоступны", err.getvalue())


class ScopeTests(Case):
    variables = {"entry_ru_proxy_scope": "selected"}

    def test_proxy_address_comes_before_the_russian_rules(self) -> None:
        # Правило proxy-address стоит раньше российских у обоих видов подключения:
        # в области selected сайт .ru или сайт из ru-domain с таким адресом идёт в прокси.
        self.lists(ru_domain=["listed.example"])
        for name in ("shop.example.ru", "listed.example"):
            self.addresses[name] = [RUSSIAN]
        self.sets[RUSSIAN] = ["force_proxy_net", "ru"]
        for name in ("shop.example.ru", "listed.example"):
            answer = self.explain(name)
            with self.subTest(name=name):
                self.assertEqual((answer["awg"]["path"], answer["vless"]["path"]), ("proxy", "proxy"))
                self.assertIn("в списке proxy-address", answer["vless"]["why"])
                self.assertIn("в списке proxy-address", answer["awg"]["why"])
        # Без такого адреса те же сайты в области selected выходят с ENTRY.
        self.sets[RUSSIAN] = ["ru"]
        answer = self.explain("shop.example.ru")
        self.assertEqual((answer["awg"]["path"], answer["vless"]["path"]), ("entry", "entry"))

    def test_selected_scope_keeps_russian_sites_on_entry(self) -> None:
        self.lists(ru_domain=["ru.example"], proxy_domain=["proxy.example"])
        answer = self.explain("ru.example")
        self.assertEqual(answer["awg"]["path"], "entry")
        self.assertIn("RU-прокси ведёт только proxy-domain и proxy-address", answer["awg"]["why"])
        self.assertEqual(self.explain("proxy.example")["awg"]["path"], "proxy")
        self.addresses["example.com"] = [RUSSIAN]
        self.sets[RUSSIAN] = ["ru"]
        self.assertEqual(self.explain("example.com")["awg"]["path"], "entry")


class BareTests(Case):
    variables = {"entry_ru_proxy_enabled": False, "exit_warp_enabled": False, "awg_client_direct_front_host": ""}

    def test_cascade_without_proxy_warp_and_front(self) -> None:
        self.lists(ru_domain=["ru.example"], proxy_domain=["proxy.example"], warp_bypass=["example.com"],
                   se_domain=["example.com"])
        answer = self.explain("ru.example")
        self.assertEqual((answer["awg"]["path"], answer["vless"], answer["phone"]), ("entry", None, None))
        # proxy-domain без RU-прокси хранится, но на путь не влияет.
        answer = self.explain("proxy.example")
        self.assertEqual(answer["awg"]["path"], "exit")
        self.assertIn("список proxy-domain без RU-прокси не действует", answer["awg"]["why"])
        answer = self.explain("example.com")
        self.assertEqual(answer["awg"]["text"], "через EXIT, в интернет с адреса EXIT")
        self.assertIn("выход через WARP выключен: пометка не действует", " ".join(answer["notes"]))
        self.assertEqual(self.ns["proxy_state"](), "off")
        self.assertIsNone(self.ns["phone_document"]())


class PhoneTests(Case):
    def test_default_groups_decide_and_longer_exception_wins(self) -> None:
        phone = self.ns["phone_path"]
        value = document()
        self.assertEqual(phone("www.bank.example", value)["way"], "direct")
        self.assertEqual((phone("www.bank.example", value)["group"], phone("www.bank.example", value)["rule"]),
                         ("banks", "bank.example"))
        # Исключение длиннее записи группы оставляет имя на каскаде.
        kept = phone("music.bank.example", value)
        self.assertEqual((kept["way"], kept["rule"]), ("cascade", "music.bank.example"))
        self.assertEqual(phone("held.example", value)["way"], "cascade")
        # Запись exact действует только на само имя.
        self.assertEqual(phone("pay.example", value)["way"], "direct")
        self.assertEqual(phone("www.pay.example", value)["way"], "cascade")
        # Группа есть, но по умолчанию не выбрана.
        other = phone("video.example", value)
        self.assertEqual((other["way"], other["other_groups"]), ("cascade", ["heavy"]))
        self.assertIn("не выбраны по умолчанию", other["text"])
        self.assertEqual(phone("unknown.example", value)["text"], "через каскад")
        self.assertIsNone(phone("bank.example", None))

    def test_direct_from_the_phone_is_called_out(self) -> None:
        self.lists(se_domain=["bank.example"])
        answer = self.explain("bank.example", phone=document())
        self.assertEqual(answer["phone"]["way"], "direct")
        self.assertIn("серверные списки на них не действуют", " ".join(answer["notes"]))

    def test_document_comes_from_client_direct(self) -> None:
        tool = self.root / "client-direct"
        tool.write_text("#!/bin/sh\necho '" + json.dumps(document()) + "'\n", encoding="utf-8")
        tool.chmod(0o755)
        self.ns["CLIENT_DIRECT"] = str(tool)
        self.assertEqual(self.ns["phone_document"]()["default"], ["banks", "custom"])
        tool.write_text("#!/bin/sh\necho 'не JSON'\n", encoding="utf-8")
        self.assertIsNone(self.ns["phone_document"]())
        tool.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        self.assertIsNone(self.ns["phone_document"]())
        self.ns["CLIENT_DIRECT"] = str(self.root / "missing")
        self.assertIsNone(self.ns["phone_document"]())


def dns_answer(identifier: int, name: str, addresses: list, rcode: int = 0, cname: bool = True) -> bytes:
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    records = b""
    count = 0
    if cname:
        target = b"\x03cdn\xc0\x0c"
        records += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(target)) + target
        count += 1
    for address in addresses:
        records += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
        count += 1
    return struct.pack(">HHHHHH", identifier, 0x8180 | rcode, 1, count, 0, 0) + question + struct.pack(">HH", 1, 1) \
        + records


class ResolverTests(Case):
    def test_answer_with_an_alias_and_compressed_names(self) -> None:
        parse = self.ns["parse_answer"]
        answer = dns_answer(7, "example.com", ["203.0.113.5", "203.0.113.6", "203.0.113.5"])
        self.assertEqual(parse(answer, 7), ["203.0.113.5", "203.0.113.6"])
        self.assertEqual(parse(answer, 8), [])
        self.assertEqual(parse(dns_answer(7, "example.com", [], rcode=3), 7), [])
        for broken in (b"", b"\x00" * 5, answer[:20], answer[:-3]):
            self.assertIsInstance(parse(broken, 7), list)
        many = dns_answer(7, "example.com", [f"203.0.113.{index}" for index in range(1, 12)], cname=False)
        self.assertEqual(len(parse(many, 7)), self.ns["MAX_ADDRESSES"])

    def test_question_goes_to_the_resolver_of_the_clients(self) -> None:
        namespace = program()
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        self.addCleanup(server.close)
        asked: list = []

        def serve() -> None:
            try:
                packet, peer = server.recvfrom(4096)
            except OSError:
                return
            asked.append(packet)
            server.sendto(dns_answer(struct.unpack(">H", packet[:2])[0], "example.com", [FOREIGN]), peer)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        namespace["RESOLVER_PORT"] = server.getsockname()[1]
        self.assertEqual(namespace["resolve"]("example.com"), [FOREIGN])
        thread.join(5)
        self.assertIn(b"\x07example\x03com\x00\x00\x01\x00\x01", asked[0])
        # Резолвер молчит или не задан: адреса нет, команда отвечает по спискам.
        self.assertEqual(namespace["resolve"]("example.com", timeout=0.2), [])
        namespace["RESOLVER"] = ""
        self.assertEqual(namespace["resolve"]("example.com"), [])

    def test_proxy_state_reads_the_flags_and_the_interface(self) -> None:
        namespace = program(entry_ru_proxy_interface="sb-ru")
        net = self.root / "net" / "sb-ru"
        net.mkdir(parents=True)
        namespace.update(NET_DIR=self.root / "net", PROXY_MANUAL_FLAG=self.root / "manual",
                         PROXY_DISABLED_FLAG=self.root / "disabled")
        self.assertEqual(namespace["proxy_state"](), "down")
        (net / "flags").write_text("0x1003\n", encoding="ascii")
        self.assertEqual(namespace["proxy_state"](), "ready")
        (net / "flags").write_text("0x1002\n", encoding="ascii")
        self.assertEqual(namespace["proxy_state"](), "down")
        (self.root / "disabled").write_text("", encoding="ascii")
        self.assertEqual(namespace["proxy_state"](), "failopen")
        (self.root / "manual").write_text("", encoding="ascii")
        self.assertEqual(namespace["proxy_state"](), "manual")


class CommandTests(Case):
    def run_main(self, *arguments: str, root: bool = True) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        self.ns["phone_document"] = lambda: document()
        self.ns["proxy_state"] = lambda: "ready"
        with mock.patch.object(sys, "argv", ["domain-route", *arguments]), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err), mock.patch.object(os, "geteuid", return_value=0 if root else 1000):
            try:
                code = self.ns["main"]()
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def test_text_is_plain_rows_the_gateway_can_lay_out(self) -> None:
        self.lists(se_domain=["example.com"], entry_domain=["api.example.com"])
        code, out, _err = self.run_main("Example.COM.", "bank.example")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(lines[0], "example.com:")
        self.assertIn("AmneziaWG: через EXIT, дальше через Cloudflare WARP "
                      "(пока EXIT держит выход на WARP: exit-warp status)", lines)
        self.assertIn("  почему: список se-domain", lines)
        self.assertIn("VLESS на телефоне: через каскад", lines)
        self.assertIn("Адреса: 203.0.113.5", lines)
        self.assertIn("Под ним: api.example.com - список entry-domain, идёт своим путём", lines)
        self.assertIn("bank.example:", lines)
        self.assertIn("VLESS на телефоне: напрямую с телефона, мимо каскада (группа banks, запись bank.example)",
                      lines)
        self.assertTrue(lines[-1].startswith("Изменить путь: меню kalimera"))
        # Упрощения ответа названы: от чего он зависит и чего не показывает.
        self.assertIn("Ответ для AmneziaWG верен, пока устройство спрашивает DNS у каскада: свой DoH в приложении "
                      "списки обходит.", lines)
        self.assertIn("«Через EXIT» - через тот EXIT, который сейчас несёт трафик (exit-path status).", lines)
        self.assertNotIn("\x1b", out)

    def test_json_is_what_the_menu_reads(self) -> None:
        self.lists(ru_domain=["ru.example"])
        code, out, _err = self.run_main("--json", "ru.example", "--no-resolve")
        value = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(value["proxy"], {"enabled": True, "scope": "all", "state": "ready"})
        self.assertEqual(len(value["assumptions"]), 2)
        self.assertEqual((value["warp"], value["front"]), (True, True))
        answer = value["answers"][0]
        self.assertEqual(set(answer), {"domain", "owner", "warp_bypass", "children", "addresses", "awg", "vless",
                                       "phone", "notes"})
        self.assertEqual(answer["owner"], {"list": "ru-domain", "name": "ru.example"})
        self.assertEqual(answer["addresses"], [])

    def test_bad_input_changes_nothing_and_says_why(self) -> None:
        for arguments, expected in ((("не домен",), "Некорректный домен"), (("example.com;id",), "Некорректный домен"),
                                    (tuple(f"a{index}.example" for index in range(25)), "не больше 20")):
            code, out, err = self.run_main(*arguments)
            self.assertEqual((code, out), (2, ""))
            self.assertIn(expected, err)
        code, _out, err = self.run_main("example.com", root=False)
        self.assertEqual(code, 1)
        self.assertIn("через управление KalimeraWG", err)

    def test_program_only_reads(self) -> None:
        source = PROGRAM.read_text(encoding="utf-8")
        for forbidden in ("write_text", "write_bytes", ".unlink(", "os.remove", "open(", '"add"', '"del"', "shell=True"):
            self.assertNotIn(forbidden, source, forbidden)
        self.assertEqual(source.count("subprocess.run("), 2)

    def test_role_gateway_and_shell_know_the_command(self) -> None:
        tasks = OPERATIONS_TASKS.read_text(encoding="utf-8")
        self.assertIn("    src: domain-route.py.j2\n    dest: /usr/local/sbin/domain-route\n", tasks)
        gateway = GATEWAY.read_text(encoding="utf-8")
        self.assertIn("|ru-direct-ports|domain-route|f2b-reset|", gateway)
        # JSON для меню шлюз не оформляет: его читает программа.
        self.assertIn("'domain-route '*' --json'*|'domain-route --json'*) ;;\n"
                      "            'domain-route '?*) render_title='куда идёт сайт' ;;", gateway)
        if os.name != "nt" and remote.BASH is not None:
            with tempfile.TemporaryDirectory() as directory:
                entry = remote.FakeGateway(Path(directory), "entry")
                self.assertTrue(entry.accepts("domain-route", "example.com"))
                self.assertTrue(entry.accepts("domain-route", "--json", "example.com"))

    def test_program_renders_without_optional_variables(self) -> None:
        namespace: dict = {"__name__": "bare"}
        exec(compile(remote.render(PROGRAM), "domain-route", "exec"), namespace)
        self.assertEqual((namespace["PROXY_ENABLED"], namespace["WARP_ENABLED"], namespace["FRONT_PRESENT"],
                          namespace["RESOLVER"]), (False, False, False, ""))


if __name__ == "__main__":
    unittest.main()
