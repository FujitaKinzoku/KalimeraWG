"""I1 в форме ответа DNS: канал ENTRY-EXIT и клиентские профили.

I1 - пакет-приманка, который отправитель шлёт перед каждым рукопожатием.
Прежний I1 имел форму QUIC версии 1 длиной 1200-1252 байта. На канале до EXIT он
подходил под правило, которым в 2022 году блокировали весь QUIC за границу: UDP,
первый пакет не короче 1001 байта, версия QUIC 1. А фильтр, который
расшифровывает QUIC, отличает такой пакет от настоящего на любом соединении.
Новый - короткий ответ DNS, как у официального приложения AmneziaVPN, но свой у
каждой установки.

Приёмник I1 не сверяет, поэтому выданные клиентские конфиги продолжают работать,
а новый I1 клиент получает с конфигом, выданным заново, без смены ключей.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
MODULE_PATH = ROOT / "scripts" / "lib" / "interactive_deploy.py"
SPEC = importlib.util.spec_from_file_location("interactive_deploy_transit_signature", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
# Значение defaultSpecialJunk1 из исходников официального клиента AmneziaVPN
# (client/core/utils/constants/protocolConstants.h): ответ DNS на 44 байта.
OFFICIAL_CLIENT_I1 = (
    "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001"
    "c00c000100010000105a00044d583737>"
)


def render(signature: str) -> bytes:
    """Собрать пакет так, как это делает отправитель: <b> дословно, <r> случайно."""
    packet = b""
    for kind, value in re.findall(r"<(r|b) ([0-9a-fx]+)>", signature):
        packet += os.urandom(int(value)) if kind == "r" else bytes.fromhex(value[2:])
    return packet


def parse_dns(packet: bytes) -> dict:
    """Строгий разбор сообщения DNS с одним вопросом и записями A.

    Любое отклонение от формата - исключение: лишние байты, обрезанная запись,
    указатель не на имя из вопроса.
    """
    if len(packet) < 12:
        raise ValueError("короче заголовка")
    counts = [int.from_bytes(packet[offset:offset + 2], "big") for offset in range(4, 12, 2)]
    position = 12
    labels = []
    while True:
        length = packet[position]
        position += 1
        if length == 0:
            break
        if length > 63:
            raise ValueError("недопустимая метка")
        labels.append(packet[position:position + length].decode("ascii"))
        position += length
    question = packet[position:position + 4]
    position += 4
    answers = []
    for _ in range(counts[1]):
        record = packet[position:position + 16]
        if len(record) != 16 or record[:2] != b"\xc0\x0c":
            raise ValueError("запись не ссылается на имя из вопроса")
        if record[2:6] != b"\x00\x01\x00\x01" or record[10:12] != b"\x00\x04":
            raise ValueError("запись не типа A")
        answers.append((int.from_bytes(record[6:10], "big"), tuple(record[12:16])))
        position += 16
    if position != len(packet):
        raise ValueError("лишние байты после записей")
    return {
        "flags": int.from_bytes(packet[2:4], "big"),
        "counts": counts,
        "name": ".".join(labels),
        "question": question,
        "answers": answers,
    }


def matches_broad_quic_rule(packet: bytes) -> bool:
    """Правило 2022 года: пакет не короче 1001 байта с версией QUIC 1."""
    return len(packet) >= 1001 and packet[1:5] == b"\x00\x00\x00\x01"


def quic_profile(build=None) -> dict:
    """Профиль прежнего вида: I1 в форме QUIC, как у установленных каскадов."""
    profile = (build or MODULE.awg3_transit_obfuscation)()
    profile["i1"] = MODULE.awg_signature("quic")
    MODULE.validate_awg_obfuscation(profile)
    return profile


VPN_USER = ROOT / "roles" / "operations" / "templates" / "vpn-user.sh.j2"
PROFILE_PARAMS = ROOT / "roles" / "operations" / "templates" / "client-profile.params.j2"


def without_signature(profile: dict) -> dict:
    return {key: value for key, value in profile.items() if key != "i1"}


class GeneratorTests(unittest.TestCase):
    def test_signature_is_a_wellformed_dns_response(self) -> None:
        sizes = set()
        for _ in range(300):
            signature = MODULE.awg_dns_response_signature()
            packet = render(signature)
            self.assertEqual(len(packet), MODULE.awg_cps_signature_size(signature))
            message = parse_dns(packet)
            # Ответ рекурсивного резолвера без ошибки, один вопрос.
            self.assertEqual(message["flags"], 0x8180)
            self.assertEqual(message["counts"][0], 1)
            self.assertIn(message["counts"][1], (1, 2, 3))
            self.assertEqual(message["counts"][2:], [0, 0])
            self.assertEqual(message["question"], b"\x00\x01\x00\x01")
            name = message["name"]
            prefix, _, rest = name.partition(".")
            self.assertTrue(
                name in MODULE.AWG_DNS_SIGNATURE_NAMES
                or (prefix in MODULE.AWG_DNS_SIGNATURE_PREFIXES and rest in MODULE.AWG_DNS_SIGNATURE_NAMES),
                name,
            )
            # Записи одного набора: общий срок жизни и одна сеть /24.
            self.assertEqual(len({ttl for ttl, _ in message["answers"]}), 1)
            self.assertTrue(20 <= message["answers"][0][0] <= 600)
            self.assertEqual(len({address[:3] for _, address in message["answers"]}), 1)
            self.assertIn(message["answers"][0][1][0], MODULE.AWG_DNS_SIGNATURE_FIRST_OCTETS)
            sizes.add(len(packet))
        self.assertGreaterEqual(min(sizes), 39)
        self.assertLessEqual(max(sizes), MODULE.AWG_DNS_SIGNATURE_MAX_SIZE)
        self.assertGreater(len(sizes), 10)

    def test_names_fit_dns_and_the_size_limit(self) -> None:
        longest = 0
        for name in MODULE.AWG_DNS_SIGNATURE_NAMES:
            self.assertRegex(name, r"^[a-z0-9-]+\.[a-z]+$")
            for prefix in ("",) + MODULE.AWG_DNS_SIGNATURE_PREFIXES:
                full = f"{prefix}.{name}" if prefix else name
                longest = max(longest, sum(len(label) + 1 for label in full.split(".")) + 1)
        # Номер запроса, заголовок, имя, тип и класс вопроса, три записи.
        self.assertLessEqual(2 + 10 + longest + 4 + 3 * 16, MODULE.AWG_DNS_SIGNATURE_MAX_SIZE)
        self.assertEqual(len(set(MODULE.AWG_DNS_SIGNATURE_NAMES)), len(MODULE.AWG_DNS_SIGNATURE_NAMES))
        for octet in MODULE.AWG_DNS_SIGNATURE_FIRST_OCTETS:
            # Не частные, не служебные и не групповые сети.
            self.assertNotIn(octet, (0, 10, 100, 127, 169, 172, 192, 198, 203))
            self.assertLess(octet, 224)

    def test_dns_signature_cannot_match_the_broad_quic_rule(self) -> None:
        for _ in range(200):
            signature = MODULE.awg_dns_response_signature()
            # Байты на месте версии QUIC: второй байт номера запроса и флаги
            # 0x8180 с началом счётчика вопросов. Флаги в подписи постоянны.
            self.assertTrue(signature.startswith("<r 2><b 0x81800001"), signature)
            self.assertLess(MODULE.awg_cps_signature_size(signature), 1001)
            self.assertFalse(matches_broad_quic_rule(render(signature)))
        # Прежний I1 под это правило подходит: ради этого он и заменён.
        for _ in range(20):
            self.assertTrue(matches_broad_quic_rule(render(MODULE.awg_signature("quic"))))

    def test_signature_uses_only_tags_every_implementation_parses(self) -> None:
        # <b 0x...> и <r N> разбирают и модуль ядра (junk.c), и amneziawg-go.
        for _ in range(100):
            signature = MODULE.awg_dns_response_signature()
            self.assertRegex(signature, r"^(?:<r [0-9]+>|<b 0x(?:[0-9a-f]{2})+>)+$")

    def test_signatures_differ_between_installations(self) -> None:
        signatures = {MODULE.awg_dns_response_signature() for _ in range(200)}
        self.assertGreater(len(signatures), 190)
        self.assertNotIn(OFFICIAL_CLIENT_I1, signatures)

    def test_two_sends_of_one_signature_differ(self) -> None:
        signature = MODULE.awg_dns_response_signature()
        packets = {render(signature) for _ in range(20)}
        self.assertGreater(len(packets), 15)
        self.assertEqual(len({len(packet) for packet in packets}), 1)
        self.assertEqual(len({parse_dns(packet)["name"] for packet in packets}), 1)

    def test_kind_of_a_signature(self) -> None:
        self.assertEqual(MODULE.awg_signature_kind(MODULE.awg_dns_response_signature()), "dns")
        self.assertEqual(MODULE.awg_signature_kind(OFFICIAL_CLIENT_I1), "dns")
        self.assertEqual(MODULE.awg_signature_kind(MODULE.awg_quic_initial_signature()), "quic")
        self.assertEqual(MODULE.awg_signature_kind(MODULE.awg_signature("quic")), "quic")
        for other in ("", None, "<r 40>", "<b 0x4a><r 90>"):
            self.assertEqual(MODULE.awg_signature_kind(other), "other")
        with self.assertRaises(SystemExit), mock.patch("builtins.print"):
            MODULE.awg_signature("stun")

    def test_official_client_signature_is_what_the_comment_says(self) -> None:
        message = parse_dns(render(OFFICIAL_CLIENT_I1))
        self.assertEqual(len(render(OFFICIAL_CLIENT_I1)), 44)
        self.assertEqual(message["name"], "icloud.com")
        self.assertEqual(message["counts"], [1, 1, 0, 0])

    def test_every_profile_with_signature_packets_gets_the_dns_one(self) -> None:
        for build in (MODULE.awg_server_obfuscation, MODULE.awg_mobile_awg3_obfuscation,
                      MODULE.awg3_transit_obfuscation):
            for _ in range(20):
                profile = build()
                self.assertEqual(MODULE.awg_signature_kind(profile["i1"]), "dns", build.__name__)
                parse_dns(render(profile["i1"]))
                # awg-health требует все пять пакетов: I2-I5 остаются.
                self.assertTrue(all(profile[f"i{index}"] for index in range(2, 6)))
        # У профиля KeeneticOS до 5.1 этих пакетов нет вообще.
        legacy = MODULE.awg_legacy_server_obfuscation()
        self.assertTrue(all(legacy[f"i{index}"] == "" for index in range(1, 6)))
        # Клиент наследует I1 профиля сервера.
        server = MODULE.awg_server_obfuscation()
        self.assertEqual(MODULE.awg_client_obfuscation("balanced", server)["i1"], server["i1"])

    def test_new_path_takes_the_kind_of_the_primary_one(self) -> None:
        dns_primary = MODULE.awg3_transit_obfuscation()
        standby = MODULE.standby_transit_profile(dns_primary)
        self.assertEqual(MODULE.awg_signature_kind(standby["i1"]), "dns")
        self.assertNotEqual(standby["i1"], dns_primary["i1"])
        # Владелец вернул QUIC-подобный I1: новый путь получает такой же.
        quic_primary = quic_profile()
        standby = MODULE.standby_transit_profile(quic_primary)
        self.assertEqual(MODULE.awg_signature_kind(standby["i1"]), "quic")
        self.assertEqual(standby["s4"], quic_primary["s4"])

    def test_replacing_the_signature_keeps_the_rest_of_the_profile(self) -> None:
        before = quic_profile()
        signature = MODULE.awg_signature("dns")
        after = MODULE.awg_profile_with_signature(before, signature)
        self.assertEqual(after["i1"], signature)
        self.assertEqual(without_signature(after), without_signature(before))
        self.assertEqual(MODULE.awg_signature_kind(before["i1"]), "quic")


class InventoryTests(unittest.TestCase):
    """Каскад, установленный раньше: во всех профилях QUIC-подобный I1."""

    ALL_QUIC = {"primary": "quic", "standby": "quic", "clients": "quic", "mobile": "quic"}
    ALL_DNS = {"primary": "dns", "standby": "dns", "clients": "dns", "mobile": "dns"}

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.production = Path(self.directory.name)
        (self.production / "group_vars" / "all").mkdir(parents=True)
        self.transit = quic_profile()
        self.standby = quic_profile()
        self.mobile = quic_profile(MODULE.awg_mobile_awg3_obfuscation)
        self.clients = quic_profile(MODULE.awg_server_obfuscation)
        self.legacy = MODULE.awg_legacy_server_obfuscation()

    def write(self, standby: bool = True, mobile: bool = True) -> None:
        entry = {
            "entry_awg0_obfuscation": dict(self.clients),
            "entry_legacy_awg_obfuscation": dict(self.legacy),
            "entry_awg1_obfuscation": dict(self.transit),
            "awg3_transit_obfuscation": dict(self.transit),
        }
        if mobile:
            entry["entry_mobile_awg_obfuscation"] = dict(self.mobile)
        hosts = {"all": {"children": {"exit": {"hosts": {"exit-managed": {"ansible_host": "192.0.2.20"}}}}}}
        if standby:
            entry["entry_standby_exit_obfuscation"] = dict(self.standby)
            hosts["all"]["children"]["exit"]["hosts"][MODULE.STANDBY_EXIT_HOST] = {
                "ansible_host": "198.51.100.7",
                "exit_awg_obfuscation": dict(self.standby),
                "awg3_transit_obfuscation": dict(self.standby),
            }
        documents = {
            "hosts.yml": hosts,
            "group_vars/all/main.yml": {"awg3_random_trailers": True},
            "group_vars/entry.yml": entry,
            "group_vars/exit.yml": {
                "exit_awg_obfuscation": dict(self.transit),
                "awg3_transit_obfuscation": dict(self.transit),
            },
        }
        for name, document in documents.items():
            (self.production / name).write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")

    def read(self, name: str) -> dict:
        return yaml.safe_load((self.production / name).read_text(encoding="utf-8"))

    def snapshot(self) -> dict[str, bytes]:
        return {name: (self.production / name).read_bytes() for name in
                ("hosts.yml", "group_vars/all/main.yml", "group_vars/entry.yml", "group_vars/exit.yml")}

    def run_command(self, dns: bool, answer: str = "y") -> bool:
        with mock.patch("builtins.input", return_value=answer), mock.patch("builtins.print"):
            return MODULE.set_dns_signature(self.production, dns)

    def test_enable_changes_the_first_packet_of_every_profile(self) -> None:
        self.write()
        self.assertEqual(MODULE.signature_state(self.production), self.ALL_QUIC)
        all_before = (self.production / "group_vars" / "all" / "main.yml").read_bytes()
        self.assertTrue(self.run_command(True))
        entry, exit_vars, hosts = self.read("group_vars/entry.yml"), self.read("group_vars/exit.yml"), self.read("hosts.yml")
        standby_host = hosts["all"]["children"]["exit"]["hosts"][MODULE.STANDBY_EXIT_HOST]

        primary = entry["entry_awg1_obfuscation"]
        self.assertEqual(MODULE.awg_signature_kind(primary["i1"]), "dns")
        # Обе стороны канала получают один профиль.
        for copy in (entry["awg3_transit_obfuscation"], exit_vars["exit_awg_obfuscation"],
                     exit_vars["awg3_transit_obfuscation"]):
            self.assertEqual(copy, primary)
        standby = entry["entry_standby_exit_obfuscation"]
        self.assertEqual(standby_host["exit_awg_obfuscation"], standby)
        self.assertEqual(standby_host["awg3_transit_obfuscation"], standby)
        clients, mobile = entry["entry_awg0_obfuscation"], entry["entry_mobile_awg_obfuscation"]

        # Меняется только I1: ключи, H, S, I2-I5 прежние, перевыпуск не нужен.
        changed = ((primary, self.transit), (standby, self.standby), (clients, self.clients), (mobile, self.mobile))
        for after, before in changed:
            self.assertEqual(MODULE.awg_signature_kind(after["i1"]), "dns")
            parse_dns(render(after["i1"]))
            self.assertEqual(without_signature(after), without_signature(before))
        # У каждого профиля свой пакет.
        self.assertEqual(len({after["i1"] for after, _ in changed}), 4)
        # Профиль без I1 и общие настройки не тронуты.
        self.assertEqual(entry["entry_legacy_awg_obfuscation"], self.legacy)
        self.assertEqual((self.production / "group_vars" / "all" / "main.yml").read_bytes(), all_before)
        self.assertEqual(MODULE.signature_state(self.production), self.ALL_DNS)

    def test_repeat_and_return_to_quic(self) -> None:
        self.write()
        self.run_command(True)
        enabled = self.snapshot()
        self.assertFalse(self.run_command(True))
        self.assertEqual(self.snapshot(), enabled)

        self.assertTrue(self.run_command(False))
        entry = self.read("group_vars/entry.yml")
        for key in ("entry_awg1_obfuscation", "entry_standby_exit_obfuscation",
                    "entry_awg0_obfuscation", "entry_mobile_awg_obfuscation"):
            self.assertEqual(MODULE.awg_signature_kind(entry[key]["i1"]), "quic")
            self.assertTrue(1200 <= MODULE.awg_cps_signature_size(entry[key]["i1"]) <= 1252)
        self.assertEqual(self.read("group_vars/exit.yml")["exit_awg_obfuscation"], entry["entry_awg1_obfuscation"])
        self.assertEqual(MODULE.signature_state(self.production), self.ALL_QUIC)
        self.assertFalse(self.run_command(False))

    def test_profiles_already_switched_are_left_as_they_are(self) -> None:
        # Каскад, где команда уже меняла только канал до EXIT: туннель второй
        # раз не трогается, меняются одни клиентские профили.
        self.transit["i1"] = MODULE.awg_signature("dns")
        self.standby["i1"] = MODULE.awg_signature("dns")
        self.write()
        self.assertEqual(MODULE.signature_state(self.production),
                         {"primary": "dns", "standby": "dns", "clients": "quic", "mobile": "quic"})
        exit_before = (self.production / "group_vars" / "exit.yml").read_bytes()
        hosts_before = self.read("hosts.yml")
        with mock.patch("builtins.input", return_value="y"), mock.patch("builtins.print") as printed:
            self.assertTrue(MODULE.set_dns_signature(self.production, True))
        text = "\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertNotIn("Туннель до EXIT перезапустится", text)
        self.assertIn("vpn-user export", text)
        entry = self.read("group_vars/entry.yml")
        self.assertEqual(entry["entry_awg1_obfuscation"], self.transit)
        self.assertEqual(entry["entry_standby_exit_obfuscation"], self.standby)
        self.assertEqual(self.read("group_vars/exit.yml"), yaml.safe_load(exit_before))
        self.assertEqual(self.read("hosts.yml"), hosts_before)
        self.assertEqual(MODULE.signature_state(self.production), self.ALL_DNS)

    def test_path_left_behind_is_brought_to_the_same_kind(self) -> None:
        # Резервный EXIT подключён позже и получил другой вид: команда не
        # отвечает «уже включено», пока хоть один профиль отличается.
        for profile in (self.transit, self.clients, self.mobile):
            profile["i1"] = MODULE.awg_signature("dns")
        self.write()
        self.assertEqual(MODULE.signature_state(self.production), {**self.ALL_DNS, "standby": "quic"})
        self.assertTrue(self.run_command(True))
        self.assertEqual(MODULE.signature_state(self.production), self.ALL_DNS)
        self.assertEqual(self.read("group_vars/entry.yml")["entry_awg0_obfuscation"], self.clients)

    def test_cascade_without_standby_and_mobile(self) -> None:
        self.write(standby=False, mobile=False)
        self.assertTrue(self.run_command(True))
        entry = self.read("group_vars/entry.yml")
        self.assertEqual(MODULE.awg_signature_kind(entry["entry_awg1_obfuscation"]["i1"]), "dns")
        self.assertNotIn("entry_standby_exit_obfuscation", entry)
        self.assertNotIn("entry_mobile_awg_obfuscation", entry)
        self.assertEqual(MODULE.signature_state(self.production), {"primary": "dns", "clients": "dns"})
        self.assertFalse(self.run_command(True))

    def test_nothing_changes_without_confirmation(self) -> None:
        self.write()
        before = self.snapshot()
        with self.assertRaises(SystemExit):
            self.run_command(True, answer="")
        self.assertEqual(self.snapshot(), before)

    def test_incomplete_inventory_stops_before_any_write(self) -> None:
        self.write()
        entry = self.read("group_vars/entry.yml")
        del entry["entry_standby_exit_obfuscation"]
        (self.production / "group_vars" / "entry.yml").write_text(yaml.safe_dump(entry), encoding="utf-8")
        before = self.snapshot()
        with self.assertRaises(SystemExit):
            self.run_command(True)
        self.assertEqual(self.snapshot(), before)

        self.write()
        (self.production / "group_vars" / "exit.yml").write_text("{}\n", encoding="utf-8")
        before = self.snapshot()
        with self.assertRaises(SystemExit):
            self.run_command(True)
        self.assertEqual(self.snapshot(), before)

    def test_warning_says_what_happens_to_clients(self) -> None:
        self.write()
        with mock.patch("builtins.input", return_value="y"), mock.patch("builtins.print") as printed:
            MODULE.set_dns_signature(self.production, True)
        text = "\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn("ответа", text)
        self.assertIn("Туннель до EXIT перезапустится", text)
        self.assertIn("Выданные конфиги продолжают работать", text)
        self.assertIn("vpn-user export", text)


CLIENT_HEAD = (
    "[Interface]\nPrivateKey = PRIVATE-PLACEHOLDER\nAddress = 10.8.0.2/24\nDNS = 10.8.0.1\nMTU = 1380\n"
    "Jc = 6\nJmin = 70\nJmax = 200\n"
)
CLIENT_TAIL = (
    "\n[Peer]\nPublicKey = PUBLIC-PLACEHOLDER\nPresharedKey = SHARED-PLACEHOLDER\n"
    "Endpoint = 192.0.2.10:443\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
)


def client_config(profile: dict, mobile: bool = False, legacy: bool = False) -> str:
    """Клиентский конфиг в том виде, в каком его пишет vpn-user."""
    if legacy:
        body = "".join(f"{key.upper()} = {profile[key]}\n" for key in ("s1", "s2", "h1", "h2", "h3", "h4"))
        return CLIENT_HEAD + body + CLIENT_TAIL
    body = "".join(
        f"{key.upper()} = {profile[key]}\n"
        for key in ("s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5")
    )
    if mobile:
        body += "HeaderProtectionKey = HEADER-PLACEHOLDER\nRandomTrailers = on\n"
    return CLIENT_HEAD + body + CLIENT_TAIL


def signature_lines(text: str) -> dict[str, str]:
    return dict(re.findall(r"^(I[1-5]) = (.*)$", text, re.MULTILINE))


def other_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if not re.match(r"^I[1-5] = ", line)]


class SavedClientConfigTests(unittest.TestCase):
    """Конфиги клиентов, которые хранит управляющий узел."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.clients = Path(self.directory.name) / "clients"
        self.clients.mkdir()
        self.old_standard = quic_profile(MODULE.awg_server_obfuscation)
        self.old_mobile = quic_profile(MODULE.awg_mobile_awg3_obfuscation)
        self.legacy = MODULE.awg_legacy_server_obfuscation()
        (self.clients / "router.conf").write_text(client_config(self.old_standard), encoding="utf-8")
        (self.clients / "phone.conf").write_text(client_config(self.old_mobile, mobile=True), encoding="utf-8")
        (self.clients / "old-router.conf").write_text(client_config(self.legacy, legacy=True), encoding="utf-8")
        self.entry = {
            "entry_awg0_obfuscation": MODULE.awg_profile_with_signature(self.old_standard, MODULE.awg_signature("dns")),
            "entry_mobile_awg_obfuscation": MODULE.awg_profile_with_signature(self.old_mobile, MODULE.awg_signature("dns")),
            "entry_legacy_awg_obfuscation": self.legacy,
        }

    def read(self, name: str) -> str:
        return (self.clients / name).read_text(encoding="utf-8")

    def test_saved_configs_get_the_packets_of_their_profile(self) -> None:
        before = {name: self.read(name) for name in ("router.conf", "phone.conf", "old-router.conf")}
        MODULE.update_saved_client_configs_signature(self.clients, self.entry)
        for name, key in (("router.conf", "entry_awg0_obfuscation"), ("phone.conf", "entry_mobile_awg_obfuscation")):
            after = self.read(name)
            profile = self.entry[key]
            self.assertEqual(signature_lines(after), {f"I{index}": profile[f"i{index}"] for index in range(1, 6)})
            self.assertEqual(MODULE.awg_signature_kind(signature_lines(after)["I1"]), "dns")
            # Ключи, адрес, H, S и всё остальное - байт в байт.
            self.assertEqual(other_lines(after), other_lines(before[name]))
            self.assertEqual((self.clients / name).stat().st_mode & 0o777, 0o600)
        # У профиля без I1 менять нечего.
        self.assertEqual(self.read("old-router.conf"), before["old-router.conf"])
        self.assertEqual(sorted(path.name for path in self.clients.iterdir()),
                         ["old-router.conf", "phone.conf", "router.conf"])

    def test_repeat_writes_nothing(self) -> None:
        MODULE.update_saved_client_configs_signature(self.clients, self.entry)
        with mock.patch.object(MODULE, "secure_write") as written:
            MODULE.update_saved_client_configs_signature(self.clients, self.entry)
        written.assert_not_called()

    def test_untouched_cascade_keeps_configs_byte_for_byte(self) -> None:
        before = self.read("router.conf")
        entry = {"entry_awg0_obfuscation": self.old_standard, "entry_mobile_awg_obfuscation": self.old_mobile}
        with mock.patch.object(MODULE, "secure_write") as written:
            MODULE.update_saved_client_configs_signature(self.clients, entry)
        written.assert_not_called()
        self.assertEqual(self.read("router.conf"), before)

    def test_empty_profile_value_and_missing_profile_change_nothing(self) -> None:
        before = self.read("router.conf")
        MODULE.update_saved_client_configs_signature(
            self.clients, {"entry_awg0_obfuscation": {**self.entry["entry_awg0_obfuscation"], "i1": "", "i2": ""}}
        )
        after = signature_lines(self.read("router.conf"))
        self.assertEqual(after["I1"], self.old_standard["i1"])
        self.assertEqual(after["I2"], self.old_standard["i2"])
        MODULE.update_saved_client_configs_signature(self.clients, {})
        MODULE.update_saved_client_configs_signature(self.clients / "missing", self.entry)
        self.assertEqual(other_lines(self.read("router.conf")), other_lines(before))

    def test_profile_of_a_saved_config(self) -> None:
        self.assertEqual(MODULE.client_config_signature_profile(self.read("router.conf")), "entry_awg0_obfuscation")
        self.assertEqual(MODULE.client_config_signature_profile(self.read("phone.conf")), "entry_mobile_awg_obfuscation")
        self.assertIsNone(MODULE.client_config_signature_profile(self.read("old-router.conf")))


@unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "нужен bash")
class VpnUserExportTests(unittest.TestCase):
    """vpn-user export выдаёт сохранённый конфиг с I1-I5 текущего профиля сервера."""

    START = "# I1-I5 - пакеты-приманки"
    END = "export_user_config() {"
    # Таймеры текущего профиля mobile/AWG3+ на сервере.
    TIMERS = {
        "awg3_mobile_rekey_after_time": "100-120",
        "awg3_mobile_rekey_timeout": "5-8",
        "awg3_mobile_reject_after_time": "180-240",
        "awg3_mobile_keepalive_timeout": "10-15",
        "awg3_mobile_max_handshake_attempts": "18-24",
        "awg3_mobile_persistent_keepalive": "20-25",
    }
    TIMER_LINE = re.compile(
        r"^(RekeyAfterTime|RekeyTimeout|RejectAfterTime|KeepaliveTimeout|MaxHandshakeAttempts|PersistentKeepalive) = "
    )

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        for name in ("output", "main", "mobile"):
            (self.root / name).mkdir()
        self.old_standard = quic_profile(MODULE.awg_server_obfuscation)
        self.old_mobile = quic_profile(MODULE.awg_mobile_awg3_obfuscation)
        self.standard = MODULE.awg_profile_with_signature(self.old_standard, MODULE.awg_signature("dns"))
        self.mobile = MODULE.awg_profile_with_signature(self.old_mobile, MODULE.awg_signature("dns"))

    def functions(self, standard: dict, mobile: dict | None) -> str:
        text = VPN_USER.read_text(encoding="utf-8")
        snippet = text[text.index(self.START):text.index(self.END)]
        environment = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)  # noqa: S701 - bash
        environment.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
        variables = {
            "entry_awg0_obfuscation": standard,
            "entry_mobile_awg_obfuscation": mobile or {},
            "entry_mobile_client_available": mobile is not None,
            "entry_awg_client_mtu": self.client_mtu,
            "entry_mobile_client_mtu": self.client_mtu,
            # Порт тот же, что в сохранённых конфигах этих тестов.
            "entry_mobile_client_listen_port": 443,
            **self.TIMERS,
        }
        # Пакеты и таймеры профиля команда берёт из файлов параметров в хранилище
        # секретов: здесь они формируются из того же шаблона, что ставит роль.
        params = environment.from_string(PROFILE_PARAMS.read_text(encoding="utf-8"))
        profiles = self.root / "profiles"
        profiles.mkdir(exist_ok=True)
        for profile in ("standard", "mobile") if mobile is not None else ("standard",):
            (profiles / f"{profile}.params").write_text(
                params.render(
                    client_profile=profile,
                    vault_awg_entry_mobile_header_protection_key="HEADER-PLACEHOLDER",
                    awg3_mobile_content_padding_addition="0",
                    awg3_mobile_random_trailers=True,
                    awg3_mobile_disable_cookies=False,
                    **variables,
                ) + "\n",
                encoding="utf-8",
            )
        functions = environment.from_string(snippet).render(**variables)
        return f"profile_params_dir={shlex.quote(str(profiles))}\n" + functions

    # MTU клиентов на сервере: такой же, как в сохранённых конфигах этих тестов.
    client_mtu = 1380

    def test_export_brings_the_client_mtu_up_to_date(self) -> None:
        # MTU каскада уменьшился после обновления компонентов или замены EXIT.
        self.client_mtu = 1356
        for name, saved, peer_dir in (
            ("router", client_config(self.old_standard), "main"),
            ("phone", client_config(self.old_mobile, mobile=True), "mobile"),
        ):
            with self.subTest(name=name):
                self.assertIn("MTU = 1380\n", saved)
                exported = self.export(name, saved, peer_dir)
                self.assertIn("MTU = 1356\n", exported)
                self.assertNotIn("MTU = 1380\n", exported)

    def export(self, name: str, saved: str, peer_dir: str | None, standard: dict | None = None,
               mobile: dict | None = None, with_mobile: bool = True) -> str:
        (self.root / "output" / f"{name}.conf").write_text(saved, encoding="utf-8")
        if peer_dir:
            (self.root / peer_dir / f"{name}.peer").write_text("key\npsk\n10.8.0.2/32\nbalanced\n", encoding="utf-8")
        script = (
            "set -Eeuo pipefail\n"
            f"main_peer_dir={shlex.quote(str(self.root / 'main'))}\n"
            f"mobile_peer_dir={shlex.quote(str(self.root / 'mobile'))}\n"
            "main_port=443\n"
            + self.functions(standard or self.standard, (mobile or self.mobile) if with_mobile else None)
            + f'print_user_config {shlex.quote(str(self.root / "output" / f"{name}.conf"))} '
              f'"$(user_signature_kind {shlex.quote(name)})" 192.0.2.10\n'
        )
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
        return result.stdout

    def test_standard_client_gets_the_current_packets_and_keeps_everything_else(self) -> None:
        saved = client_config(self.old_standard)
        exported = self.export("router", saved, "main")
        self.assertEqual(signature_lines(exported), {f"I{index}": self.standard[f"i{index}"] for index in range(1, 6)})
        self.assertEqual(MODULE.awg_signature_kind(signature_lines(exported)["I1"]), "dns")
        parse_dns(render(signature_lines(exported)["I1"]))
        self.assertEqual(other_lines(exported), other_lines(saved))
        # Порядок строк прежний: меняются значения, а не расположение.
        self.assertEqual([line.split(" = ")[0] for line in exported.splitlines()],
                         [line.split(" = ")[0] for line in saved.splitlines()])
        # Сохранённый файл не трогается: он лежит в зашифрованном хранилище.
        self.assertEqual((self.root / "output" / "router.conf").read_text(encoding="utf-8"), saved)

    def test_mobile_client_gets_the_packets_of_the_mobile_profile(self) -> None:
        saved = client_config(self.old_mobile, mobile=True)
        exported = self.export("phone", saved, "mobile")
        self.assertEqual(signature_lines(exported)["I1"], self.mobile["i1"])
        self.assertNotEqual(signature_lines(exported)["I1"], self.standard["i1"])
        self.assertEqual(self.without_timers(exported), self.without_timers(saved))

    def without_timers(self, text: str) -> list[str]:
        return [line for line in other_lines(text) if not self.TIMER_LINE.match(line)]

    def test_mobile_client_gets_the_current_timers_without_new_keys(self) -> None:
        # Конфиг выдан до исправления: с диапазонами, при которых рукопожатие на
        # простаивающем соединении старело дольше срока жизни ключа WireGuard.
        former = (
            "RekeyAfterTime = 120-180\nRekeyTimeout = 5-8\nRejectAfterTime = 180-240\n"
            "KeepaliveTimeout = 10-15\nMaxHandshakeAttempts = 18-24\n"
        )
        saved = client_config(self.old_mobile, mobile=True).replace(
            "RandomTrailers = on\n", former + "RandomTrailers = on\n"
        ).replace("PersistentKeepalive = 25\n", "PersistentKeepalive = 22-30\n")
        exported = self.export("phone", saved, "mobile")
        lines = dict(line.split(" = ", 1) for line in exported.splitlines() if " = " in line)
        self.assertEqual(lines["RekeyAfterTime"], "100-120")
        self.assertEqual(lines["PersistentKeepalive"], "20-25")
        self.assertEqual(lines["RejectAfterTime"], "180-240")
        # Наибольший возраст рукопожатия на простаивающем соединении не больше,
        # чем у обычного WireGuard (120 + 25), и меньше срока жизни его ключа.
        worst = int(lines["RekeyAfterTime"].split("-")[1]) + int(lines["PersistentKeepalive"].split("-")[1])
        self.assertLessEqual(worst, 145)
        # Ключи, адрес и остальные поля прежние, порядок строк тот же.
        self.assertEqual(self.without_timers(exported), self.without_timers(saved))
        self.assertEqual([line.split(" = ")[0] for line in exported.splitlines()],
                         [line.split(" = ")[0] for line in saved.splitlines()])

    def test_standard_client_keeps_its_keepalive(self) -> None:
        # У обычного профиля таймеров нет: PersistentKeepalive остаётся как выдан.
        saved = client_config(self.old_standard)
        exported = self.export("router", saved, "main")
        self.assertIn("PersistentKeepalive = 25\n", exported)

    def test_legacy_and_unknown_clients_are_printed_as_saved(self) -> None:
        legacy = client_config(MODULE.awg_legacy_server_obfuscation(), legacy=True)
        self.assertEqual(self.export("old-router", legacy, None), legacy)
        # Mobile не установлен: его ветки в команде нет, конфиг выдаётся как есть.
        saved = client_config(self.old_mobile, mobile=True)
        self.assertEqual(self.export("phone", saved, "mobile", with_mobile=False), saved)

    def test_unchanged_profile_exports_the_saved_config(self) -> None:
        saved = client_config(self.standard)
        self.assertEqual(self.export("router", saved, "main"), saved)

    def test_empty_packet_in_the_profile_does_not_blank_the_client_line(self) -> None:
        saved = client_config(self.old_standard)
        exported = self.export("router", saved, "main", standard={**self.standard, "i3": ""})
        lines = signature_lines(exported)
        self.assertEqual(lines["I3"], self.old_standard["i3"])
        self.assertEqual(lines["I1"], self.standard["i1"])

    def test_export_goes_through_the_substitution(self) -> None:
        text = VPN_USER.read_text(encoding="utf-8")
        body = text[text.index(self.END):text.index("delete_user() {")]
        self.assertIn('kind="$(user_signature_kind "$name")"', body)
        self.assertIn('print_user_config "$output" "$kind" "$host"', body)
        self.assertNotIn('cat -- "$output"', body)


class WiringTests(unittest.TestCase):
    def test_flags_are_wired(self) -> None:
        source = MODULE_PATH.read_text(encoding="utf-8")
        gateway = GATEWAY.read_text(encoding="utf-8")
        for flag in ("--enable-dns-signature", "--disable-dns-signature"):
            self.assertIn(f'("{flag}", args.{flag[2:].replace("-", "_")}),', source)
            self.assertIn(f"'--resume {flag}'|", gateway)
            self.assertIn(f"{flag},", gateway)
        self.assertIn("set_dns_signature(production, True)", source)
        self.assertIn("set_dns_signature(production, False)", source)

    def test_saved_configs_are_updated_after_the_command_and_before_the_deploy(self) -> None:
        source = MODULE_PATH.read_text(encoding="utf-8")
        command = source.index("set_dns_signature(production, True)")
        update = source.index("update_saved_client_configs_signature(\n                state_root")
        deploy = source.index('"playbooks/site.yml", final_variables', update)
        self.assertLess(command, update)
        self.assertLess(update, deploy)
        # Обновлённые конфиги попадают в зашифрованный пакет вместе с MTU.
        self.assertLess(deploy, source.index("seal_local_controller_state(production)", deploy))

    def test_templates_print_the_signature_as_it_is(self) -> None:
        for path, variable in (
            (ROOT / "roles" / "entry" / "templates" / "awg1.conf.j2", "entry_awg1_obfuscation"),
            (ROOT / "roles" / "entry" / "templates" / "awg-standby.conf.j2", "entry_standby_exit_obfuscation"),
            (ROOT / "roles" / "exit" / "templates" / "awg0.conf.j2", "exit_awg_obfuscation"),
            (ROOT / "roles" / "entry" / "templates" / "awg0.conf.j2", "entry_awg0_obfuscation"),
            (ROOT / "roles" / "awg3_mobile" / "templates" / "mobile.conf.j2", "entry_mobile_awg_obfuscation"),
        ):
            self.assertIn(f"I1 = {{{{ {variable}.i1 }}}}", path.read_text(encoding="utf-8"), path.name)


if __name__ == "__main__":
    unittest.main()
