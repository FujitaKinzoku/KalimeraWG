"""Выход через WARP на EXIT (roles/exit_warp, docs/exit-warp.md).

Решение владельца: адрес, с которым соединяется ENTRY, не должен быть адресом,
который видят сайты, но доступность важнее - отказ WARP не должен останавливать
клиентов. Сторож проверяется на подставном сервере: тот хранит интерфейсы,
правила маршрутизации и правила iptables так же, как их видит программа через
команды ip, wg, iptables и systemctl. Проверки туннеля подменяются: ни одного
настоящего соединения тесты не открывают.

Запасной протокол WARP, MASQUE, проверяется на том же подставном сервере: служба
usque на нём - это запись о состоянии и интерфейс вида tun с тем же именем.
"""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

from test_one_run_install import NOTHING, WizardCase
from test_standby_exit import InstallerCase, deploy

ROOT = Path(__file__).parents[1]
ROLE = ROOT / "roles" / "exit_warp"
PROGRAM = ROLE / "files" / "kalimera-exit-warp.py"
SPEC = importlib.util.spec_from_file_location("kalimera_exit_warp", PROGRAM)
warp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(warp)

IFACE = "kwarp"
TRANSIT = "awg0"
SUBNET = "10.77.0.0/24"
TABLE = 4100
PRIORITY = 4090
NOTIFY = "/usr/local/sbin/awg-telegram-monitor"
ENDPOINT_HOST = "warp.example.invalid"
ENDPOINT_ADDRESS = "203.0.113.5"
PRIVATE_KEY = base64.b64encode(bytes(range(32))).decode()
PUBLIC_KEY = base64.b64encode(bytes(range(32, 64))).decode()
PROFILE = (
    "[Interface]\n"
    f"PrivateKey = {PRIVATE_KEY}\n"
    "Address = 172.16.0.2/32, 2001:db8::2/128\n"
    "DNS = 192.0.2.53\n"
    "MTU = 1280\n"
    "[Peer]\n"
    f"PublicKey = {PUBLIC_KEY}\n"
    "AllowedIPs = 0.0.0.0/0, ::/0\n"
    f"Endpoint = {ENDPOINT_HOST}:2408\n"
)
TARGETS = [["192.0.2.1", 443], ["198.51.100.1", 443], ["203.0.113.1", 443]]
SYSTEM_RULES = [(0, ["lookup", "local"]), (32766, ["lookup", "main"]), (32767, ["lookup", "default"])]
PERMANENT = [
    (PRIORITY, ["to", SUBNET, "lookup", "main"]),
    (PRIORITY + 1, ["oif", IFACE, "lookup", str(TABLE)]),
]
SWITCH = [
    (PRIORITY + 2, ["iif", TRANSIT, "lookup", str(TABLE)]),
    (PRIORITY + 3, ["uidrange", "109-109", "lookup", str(TABLE)]),
]
# Служебный интерфейс WireGuard: на нём сторож проверяет основной протокол, пока
# трафик идёт через запасной MASQUE. Своя таблица и одно правило для проверок,
# привязанных к интерфейсу; трафик клиентов туда не попадает.
RETURN_IFACE = "kwarp-wg"
RETURN_TABLE = TABLE + 1
RETURN_PORT = 51872
RETURN_RULE = [(PRIORITY + 4, ["oif", RETURN_IFACE, "lookup", str(RETURN_TABLE)])]
# Соединение остаётся на своём пути: правила по отметке conntrack перед
# четырьмя основными. Отметку получают только пакеты из туннеля до ENTRY.
WARP_MARK = "0x100000/0x300000"
DIRECT_MARK = "0x200000/0x300000"
STICKY = [
    (PRIORITY - 2, ["fwmark", WARP_MARK, "lookup", str(TABLE)]),
    (PRIORITY - 1, ["fwmark", DIRECT_MARK, "lookup", "main"]),
]
CLAMP = ["-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", "1240"]
UNMARKED = ["-m", "connmark", "--mark", "0x0/0x300000"]
# Соединения клиентов без отметки забываются один раз (forget_unmarked).
UNMARKED_FLUSH = [
    ["/usr/sbin/conntrack", "-D", "--orig-src", "10.77.0.0/24", "--mark", "0x0/0x300000"],
    ["/usr/sbin/conntrack", "-D", "--orig-src", "10.77.0.2", "--mark", "0x0/0x300000"],
]
FIREWALL = {
    ("nat", "POSTROUTING"): [["-s", SUBNET, "-o", IFACE, "-j", "MASQUERADE"]],
    ("mangle", "FORWARD"): [
        ["-o", IFACE, *CLAMP],
        ["-i", IFACE, *CLAMP],
        ["-i", TRANSIT, "-o", IFACE, *UNMARKED, "-j", "CONNMARK", "--set-xmark", WARP_MARK],
        ["-i", TRANSIT, "!", "-o", IFACE, *UNMARKED, "-j", "CONNMARK", "--set-xmark", DIRECT_MARK],
    ],
    ("mangle", "PREROUTING"): [
        ["-i", TRANSIT, "-j", "CONNMARK", "--restore-mark", "--nfmask", "0x300000", "--ctmask", "0x300000"],
    ],
}
# Прежний межсетевой экран: так он выглядит, когда conntrack не отбирает по отметке.
LEGACY_FIREWALL = {
    ("nat", "POSTROUTING"): [["-s", SUBNET, "-o", IFACE, "-j", "MASQUERADE"]],
    ("mangle", "FORWARD"): [["-o", IFACE, *CLAMP], ["-i", IFACE, *CLAMP]],
}
MASQUE_UNIT = "kalimera-exit-warp-masque.service"
MASQUE_ENDPOINT = "203.0.113.77"
# Мимо WARP: адреса серверов каскада (ENTRY, второй EXIT, FRONT) и соединения
# по списку warp-bypass, которые ENTRY отмечает меткой DSCP 7.
BYPASS_CHAIN = "KALIMERA-WARP-BYPASS"
BYPASS_MARK = "0x300000/0x300000"
SERVICE_ADDRESSES = ["192.0.2.10", "198.51.100.20", "203.0.113.30"]
SERVICE = [(PRIORITY - 4, ["to", address, "lookup", "main"]) for address in SERVICE_ADDRESSES]
BYPASS = [(PRIORITY - 3, ["fwmark", BYPASS_MARK, "lookup", "main"])]
BYPASS_CHAIN_RULES = [
    ["-m", "dscp", "--dscp", "7", "-m", "connmark", "--mark", "0x0/0x300000", "-j", "CONNMARK", "--set-xmark",
     BYPASS_MARK],
    ["-m", "connmark", "--mark", BYPASS_MARK, "-j", "MARK", "--set-xmark", BYPASS_MARK],
    ["-m", "dscp", "--dscp", "7", "-j", "DSCP", "--set-dscp", "0"],
]
BYPASS_FIREWALL = {
    ("mangle", BYPASS_CHAIN): BYPASS_CHAIN_RULES,
    ("mangle", "PREROUTING"): [["-i", TRANSIT, "-j", BYPASS_CHAIN]],
}
BUILTIN_CHAINS = {"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}


class FakeServer:
    """Сеть EXIT глазами программы: интерфейсы, правила, туннель и ответы интернета."""

    def __init__(self) -> None:
        self.now = 0
        self.module = True
        self.interfaces: dict[str, dict] = {}
        self.rules: list[tuple[int, list[str]]] = list(SYSTEM_RULES)
        self.routes: dict[str, list[str]] = {}
        self.firewall: dict[tuple[str, str], list[list[str]]] = {}
        # Что отвечает интернет: возраст рукопожатия, строка warp= проверочной
        # страницы и число проверочных адресов, ответивших через WARP и напрямую.
        self.handshake_age: int | None = 20
        self.trace: str | None = "on"
        self.warp_answers = 3
        self.direct_answers = 3
        # Сколько адресов отвечает через служебный интерфейс WireGuard и когда
        # через него шли проверки.
        self.wireguard_answers = 3
        self.return_probes: list[int] = []
        # Сколько секунд занимает TLS-рукопожатие через WARP: на перегруженном
        # узле Cloudflare TCP-соединение открывается сразу, а данные стоят.
        self.warp_delay = 0.05
        # То же для туннеля MASQUE; None - как у WireGuard.
        self.masque_delay: float | None = None
        self.rule_add_fails = False
        self.detached = False
        self.notify_code = 0
        self.notices: list[str] = []
        # Тайм-аут каждой отправки и что видно в момент отправки (вызов on_notify).
        self.notify_timeouts: list[int] = []
        self.on_notify = None
        # Прежнее забывание всех соединений клиентов (--orig-src) и резолвера.
        self.flushes: list[list[str]] = []
        # Обрывы соединений одного пути: conntrack -D -m ОТМЕТКА.
        self.cuts: list[str] = []
        # Умеет ли conntrack отбирать соединения по отметке (1.4.4 и новее).
        self.conntrack_mark_supported = True
        # Сколько соединений идёт каждым путём: для exit-warp status.
        self.connections = {WARP_MARK: 0, DIRECT_MARK: 0}
        # Время TLS-рукопожатия с каждым адресом через WARP; None - соединение
        # не открылось. Пусто - как задают warp_answers и warp_delay.
        self.tls_outcome: list[float | None] | None = None
        self.masque_restarts = 0
        self.configs: list[tuple[int, str]] = []
        self.calls: list[list[str]] = []
        # Свои цепочки iptables (таблица, цепочка) и нет ли в ядре модуля dscp.
        self.chains: set[tuple[str, str]] = set()
        self.dscp_missing = False
        # Служба туннеля MASQUE: состояние словами systemd; запускается ли usque;
        # проходит ли что-нибудь через её туннель; счётчики её интерфейса.
        self.service = "inactive"
        self.masque_starts = True
        self.masque_works = True
        self.tun_received = 4096
        self.tun_sent = 20480

    # --- команды, которые выполняет программа ---

    def run(self, argv: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        if argv[0] == NOTIFY:
            self.notify_timeouts.append(timeout)
            if self.on_notify is not None:
                self.on_notify(argv[-1])
        done = lambda code=0, out="": subprocess.CompletedProcess(argv, code, out, "")  # noqa: E731
        if argv[0] == "ip":
            return self.ip([word for word in argv[1:] if word not in ("-4", "-o")], done)
        if argv[0] == "wg":
            return self.wg(argv[1:], done)
        if argv[:3] == ["iptables", "-w", "10"]:
            return self.iptables(argv[3:], done)
        if argv[0] == "systemctl":
            return self.systemctl(argv[1:], done)
        if argv[0] == NOTIFY:
            if self.notify_code == 0:
                self.notices.append(argv[-1])
            return done(self.notify_code)
        if Path(argv[0]).name == "conntrack" and "-m" in argv:
            mark = argv[argv.index("-m") + 1]
            if not self.conntrack_mark_supported:
                return done(2)
            if "-D" in argv:
                self.cuts.append(mark)
                return done()
            return done(0, "".join(f"tcp 6 431999 ESTABLISHED mark={index}\n" for index in range(self.connections.get(mark, 0))))
        if Path(argv[0]).name in ("conntrack", "unbound-control"):
            self.flushes.append(list(argv))
        return done()

    def ip(self, args: list[str], done) -> subprocess.CompletedProcess[str]:
        if args[:3] == ["link", "show", "dev"]:
            link = self.interfaces.get(args[3])
            if link is None:
                return done(1)
            flags = "POINTOPOINT,NOARP" + (",UP,LOWER_UP" if link["up"] else "")
            return done(0, f"7: {args[3]}: <{flags}> mtu {link['mtu']} qdisc noqueue state UNKNOWN \n")
        if args[:3] == ["link", "add", "dev"]:
            if not self.module or args[3] in self.interfaces:
                return done(1)
            self.interfaces[args[3]] = {
                "kind": "wireguard",
                "mtu": 1420, "up": False, "addresses": [], "peers": {}, "listen_port": 0, "private": "",
            }
            return done()
        if args[:3] == ["link", "set", "dev"]:
            link = self.interfaces[args[3]]
            link["mtu"] = int(args[args.index("mtu") + 1])
            link["up"] = "up" in args
            return done()
        if args[:3] == ["link", "delete", "dev"]:
            if self.interfaces.get(args[3], {}).get("kind") == "tun" and self.service == "active":
                raise AssertionError("интерфейс работающей службы MASQUE удаляют, не остановив её")
            return done(0 if self.drop_link(args[3]) else 1)
        if args[:3] == ["address", "show", "dev"]:
            link = self.interfaces.get(args[3])
            if link is None:
                return done(1)
            return done(0, "".join(f"7: {args[3]}    inet {item} scope global {args[3]}\n" for item in link["addresses"]))
        if args[:2] == ["address", "replace"]:
            # Как настоящий ip: адрес добавляется, прежние остаются.
            addresses = self.interfaces[args[4]]["addresses"]
            if args[2] not in addresses:
                addresses.append(args[2])
            return done()
        if args[:3] == ["address", "flush", "dev"]:
            self.interfaces[args[3]]["addresses"] = []
            return done()
        if args[:2] == ["address", "del"]:
            addresses = self.interfaces[args[4]]["addresses"]
            if args[2] not in addresses:
                return done(2)
            addresses.remove(args[2])
            if not addresses:
                # Как ядро: без адреса у интерфейса пропадают маршруты через него.
                for table in [table for table, lines in self.routes.items()
                              if f"default dev {args[4]} scope link" in lines]:
                    del self.routes[table]
            return done()
        if args[:3] == ["route", "show", "table"]:
            return done(0, "".join(line + "\n" for line in self.routes.get(args[3], [])))
        if args[:2] == ["route", "replace"]:
            self.routes[args[args.index("table") + 1]] = [f"default dev {args[args.index('dev') + 1]} scope link"]
            return done()
        if args[:3] == ["route", "flush", "table"]:
            self.routes.pop(args[3], None)
            return done()
        if args[:2] == ["rule", "show"]:
            lines = []
            for priority, selector in sorted(self.rules, key=lambda rule: rule[0]):
                words = list(selector)
                if self.detached and "iif" in words:
                    words.insert(words.index("iif") + 2, "[detached]")
                lines.append(f"{priority}:\tfrom all {' '.join(words)}\n")
            return done(0, "".join(lines))
        if args[:3] == ["rule", "add", "priority"]:
            if self.rule_add_fails:
                return done(2)
            self.rules.append((int(args[3]), args[4:]))
            return done()
        if args[:3] == ["rule", "del", "priority"]:
            for rule in self.rules:
                if rule[0] == int(args[3]):
                    self.rules.remove(rule)
                    return done()
            return done(2)
        raise AssertionError(f"неизвестная команда ip: {args}")

    def systemctl(self, args: list[str], done) -> subprocess.CompletedProcess[str]:
        """Служба туннеля MASQUE: usque создаёт интерфейс tun и убирает его, когда останавливается."""
        if args[-1] != MASQUE_UNIT:
            raise AssertionError(f"сторож управляет чужой службой: {args}")
        if args[0] == "is-active":
            return done(0 if self.service == "active" else 3, self.service + "\n")
        if args[:2] == ["start", "--no-block"]:
            if self.masque_starts and IFACE not in self.interfaces:
                self.service = "active"
                self.interfaces[IFACE] = {"kind": "tun", "mtu": 1280, "up": True, "addresses": ["172.16.0.2/32"]}
            else:
                # usque не создала интерфейс и завершилась: systemd запускает её снова.
                self.service = "activating"
            return done()
        if args[0] == "stop":
            self.service = "inactive"
            if self.interfaces.get(IFACE, {}).get("kind") == "tun":
                self.drop_link(IFACE)
            return done()
        if args[:2] == ["restart", "--no-block"]:
            # usque перезапускается: интерфейс создаётся заново, маршрут через
            # прежний исчезает вместе с ним.
            self.masque_restarts += 1
            if self.interfaces.get(IFACE, {}).get("kind") == "tun":
                self.drop_link(IFACE)
            self.service = "active"
            self.interfaces[IFACE] = {"kind": "tun", "mtu": 1280, "up": True, "addresses": ["172.16.0.2/32"]}
            return done()
        raise AssertionError(f"неизвестная команда systemctl: {args}")

    def drop_link(self, name: str) -> bool:
        """Удалить интерфейс; ядро вместе с ним удаляет маршруты через него."""
        if self.interfaces.pop(name, None) is None:
            return False
        for table in [table for table, lines in self.routes.items() if f"default dev {name} scope link" in lines]:
            del self.routes[table]
        return True

    def sysfs(self, interface: str, name: str) -> str | None:
        """Что ядро сообщает об интерфейсе в /sys/class/net."""
        link = self.interfaces.get(interface)
        if link is None:
            return None
        if name == "uevent":
            kind = "DEVTYPE=wireguard\n" if link["kind"] == "wireguard" else ""
            return f"{kind}INTERFACE={interface}\nIFINDEX=7"
        if name == "tun_flags":
            return "0x1001" if link["kind"] == "tun" else None
        if name == "statistics/rx_bytes":
            return str(self.tun_received)
        if name == "statistics/tx_bytes":
            return str(self.tun_sent)
        raise AssertionError(f"неизвестный файл sysfs: {name}")

    def wg(self, args: list[str], done) -> subprocess.CompletedProcess[str]:
        link = self.interfaces.get(args[1])
        if link is None or link["kind"] != "wireguard":
            return done(1)
        if args[0] == "show" and args[2] == "peers":
            return done(0, "".join(key + "\n" for key in link["peers"]))
        if args[0] == "show" and args[2] == "listen-port":
            return done(0, f"{link['listen_port']}\n")
        if args[0] == "show" and args[2] == "latest-handshakes":
            stamp = 0 if self.handshake_age is None else self.now - self.handshake_age
            return done(0, "".join(f"{key}\t{stamp}\n" for key in link["peers"]))
        if args[0] == "show" and args[2] == "endpoints":
            return done(0, "".join(f"{key}\t{peer['endpoint']}\n" for key, peer in link["peers"].items()))
        if args[0] == "show" and args[2] == "transfer":
            # Без рукопожатия сервер Cloudflare не прислал ни байта.
            received = 0 if self.handshake_age is None else 9216
            return done(0, "".join(f"{key}\t{received}\t15540\n" for key in link["peers"]))
        if args[0] == "setconf":
            path = Path(args[2])
            text = path.read_text(encoding="utf-8")
            self.configs.append((stat.S_IMODE(path.stat().st_mode), text))
            values = dict(line.split(" = ", 1) for line in text.splitlines() if " = " in line)
            link["private"] = values["PrivateKey"]
            link["listen_port"] = int(values["ListenPort"])
            link["peers"] = {values["PublicKey"]: {"endpoint": values["Endpoint"], "allowed": values["AllowedIPs"]}}
            return done()
        if args[0] == "set" and args[2] == "peer" and args[4] == "endpoint":
            link["peers"][args[3]]["endpoint"] = args[5]
            return done()
        raise AssertionError(f"неизвестная команда wg: {args}")

    def iptables(self, args: list[str], done) -> subprocess.CompletedProcess[str]:
        table, action, chain, rule = args[1], args[2], args[3], args[4:]
        key = (table, chain)
        known = chain in BUILTIN_CHAINS or key in self.chains
        if action == "-N":
            if known:
                return done(1)
            self.chains.add(key)
            self.firewall.setdefault(key, [])
            return done()
        if action == "-S":
            if not known:
                return done(1)
            head = f"-N {chain}" if key in self.chains else f"-P {chain} ACCEPT"
            return done(0, "".join(f"{line}\n" for line in [head] + [
                f"-A {chain} {' '.join(self.shown(item))}" for item in self.firewall.get(key, [])
            ]))
        if action == "-F":
            if not known:
                return done(1)
            self.firewall[key] = []
            return done()
        if action == "-X":
            if key not in self.chains or self.firewall.get(key):
                return done(1)
            self.chains.discard(key)
            self.firewall.pop(key, None)
            return done()
        if not known:
            # Своей цепочки нет: iptables не находит её ни для -C, ни для -A.
            return done(1)
        target = rule[rule.index("-j") + 1] if "-j" in rule else ""
        if target not in ("", "CONNMARK", "MARK", "DSCP", "MASQUERADE", "TCPMSS") and (table, target) not in self.chains:
            return done(1)
        if self.dscp_missing and "dscp" in rule:
            return done(1 if action == "-C" else 2)
        rules = self.firewall.setdefault(key, [])
        if action == "-C":
            return done(0 if rule in rules else 1)
        if action == "-A":
            rules.append(rule)
            return done()
        if action == "-D":
            if rule not in rules:
                return done(1)
            rules.remove(rule)
            return done()
        raise AssertionError(f"неизвестная команда iptables: {args}")

    @staticmethod
    def shown(rule: list[str]) -> list[str]:
        """Правило так, как его печатает iptables -S: метки DSCP шестнадцатеричные."""
        words = list(rule)
        for index, word in enumerate(words[:-1]):
            if word in ("--dscp", "--set-dscp"):
                words[index + 1] = f"0x{int(words[index + 1]):02x}"
        return words

    # --- что видно снаружи ---

    def own_rules(self) -> list[tuple[int, list[str]]]:
        return sorted(rule for rule in self.rules if rule not in SYSTEM_RULES)

    def endpoint(self) -> str:
        return self.interfaces[IFACE]["peers"][PUBLIC_KEY]["endpoint"]

    def changes(self) -> list[list[str]]:
        """Команды, которые что-то меняют в сети сервера."""
        changing = []
        for argv in self.calls:
            if argv[0] == "ip" and any(word in argv for word in ("add", "del", "replace", "set", "delete", "flush")):
                changing.append(argv)
            elif argv[0] == "wg" and argv[1] in ("set", "setconf"):
                changing.append(argv)
            elif argv[0] == "iptables" and argv[5] in ("-A", "-D", "-N", "-F", "-X"):
                changing.append(argv)
            elif argv[0] == "systemctl" and argv[1] in ("start", "stop"):
                changing.append(argv)
        return changing

    def wireguard_links_created(self) -> int:
        return len([argv for argv in self.calls if argv[:4] == ["ip", "link", "add", "dev"]])


class WarpCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.profile_path = self.dir / "secret" / "profile.conf"
        self.profile_path.parent.mkdir()
        self.profile_path.write_text(PROFILE, encoding="utf-8")
        self.document = {
            "node": "EXIT",
            "server_label": "",
            "interface": IFACE,
            "table": TABLE,
            "rule_priority": PRIORITY,
            "listen_port": 51871,
            "profile_path": str(self.profile_path),
            "transit_interface": TRANSIT,
            "transit_subnet": SUBNET,
            "peer_address": "10.77.0.2",
            "resolver_user": "unbound",
            "probe_targets": TARGETS,
            "probe_quorum": 2,
            "fail_threshold": 2,
            "start_seconds": 60,
            "endpoint_ports": [2408, 500, 1701, 4500],
            "endpoint_rotate_ticks": 2,
            "state_dir": str(self.dir / "run"),
            "data_dir": str(self.dir / "lib"),
            "notify_command": [NOTIFY, "--notify"],
        }
        self.cfg = warp.Config(self.document)
        self.server = FakeServer()
        self.logged: list[str] = []
        # Правила, которые подставной сервер ещё допускает: мимо WARP (ExceptionCase).
        self.extra_rules: list[tuple[int, list[str]]] = []
        self.extra_firewall: dict[tuple[str, str], list[list[str]]] = {}
        server = self.server

        def tcp_connect(interface, host, port, timeout) -> bool:
            index = [target[0] for target in TARGETS].index(host)
            if interface == RETURN_IFACE:
                # Служебный туннель WireGuard: без интерфейса, своего маршрута,
                # правила для привязанных проверок и рукопожатия с Cloudflare
                # через него ничего не уходит.
                link = server.interfaces.get(RETURN_IFACE)
                if (
                    link is None or link["kind"] != "wireguard" or not link["up"]
                    or str(RETURN_TABLE) not in server.routes or RETURN_RULE[0] not in server.rules
                    or server.handshake_age is None or server.handshake_age > 180
                ):
                    return False
                return index < server.wireguard_answers
            if interface != IFACE:
                return index < server.direct_answers
            link = server.interfaces.get(IFACE)
            # Без маршрута в таблице WARP запрос через интерфейс никуда не уходит.
            if link is None or str(TABLE) not in server.routes:
                return False
            if link["kind"] == "tun" and not server.masque_works:
                return False
            return index < server.warp_answers

        def tls_probe(interface, host, port, timeout):
            self.assertIn(interface, (IFACE, RETURN_IFACE), "TLS-проверка идёт только через туннель")
            if not tcp_connect(interface, host, port, timeout):
                return None
            if interface == RETURN_IFACE:
                server.return_probes.append(server.now)
                return min(server.warp_delay, timeout)
            if server.tls_outcome is not None:
                value = server.tls_outcome[[target[0] for target in TARGETS].index(host)]
                return None if value is None else min(value, timeout)
            # Соединение открылось, а данные не успели: настоящая функция
            # возвращает затраченное время, не меньше тайм-аута.
            link = server.interfaces[IFACE]
            delay = server.masque_delay if link["kind"] == "tun" and server.masque_delay is not None else server.warp_delay
            return min(delay, timeout)

        def fetch_trace(interface, host, timeout):
            self.assertIn(interface, (IFACE, RETURN_IFACE))
            return None if server.trace is None else f"fl=0\nh={host}\nwarp={server.trace}\ngateway=off\n"

        tools = {"conntrack": "/usr/sbin/conntrack", "unbound-control": "/usr/sbin/unbound-control"}
        for name, replacement in {
            "run": server.run,
            "tcp_connect": tcp_connect,
            "tls_probe": tls_probe,
            "fetch_trace": fetch_trace,
            "resolve_ipv4": lambda host, timeout=8.0: ENDPOINT_ADDRESS,
            "read_sysfs": server.sysfs,
            "log": self.logged.append,
        }.items():
            patcher = mock.patch.object(warp, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        for patcher in (
            mock.patch.object(warp.shutil, "which", side_effect=tools.get),
            mock.patch.object(warp.pwd, "getpwnam", return_value=mock.Mock(pw_uid=109)),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tick(self, now: int) -> dict:
        self.server.now = now
        state = warp.tick(self.cfg, now)
        self.assert_own_traffic_stays_direct()
        return state

    def ticks(self, start: int, count: int, step: int = 30) -> dict:
        state: dict = {}
        for index in range(count):
            state = self.tick(start + index * step)
        return state

    def bring_up(self, start: int = 1000) -> int:
        """Довести сторожа до режима WARP; возвращает время последней проверки.

        Свежий туннель начинает с оценки 0: семь проверок без задержек раз в 10
        секунд дают оценку 91 и накопленные 70 секунд - больше срока включения.
        """
        state = self.ticks(start, 7, step=10)
        self.assertEqual(state["mode"], "warp")
        return start + 60

    def break_handshake(self) -> None:
        self.server.handshake_age = 900

    def assert_own_traffic_stays_direct(self) -> None:
        """Через WARP идут только пересылаемый трафик клиентов и запросы резолвера.

        Правила по отметке - ровно два: отметка WARP ведёт в таблицу WARP, отметка
        прямого пути - в main. Отметку ставят и восстанавливают только правила с
        -i ТУННЕЛЬ_ДО_ENTRY, цепочку OUTPUT сторож не трогает: трафик самого
        сервера отметки не получает никогда.
        """
        allowed = STICKY + PERMANENT + SWITCH + RETURN_RULE + self.extra_rules
        for rule in self.server.own_rules():
            self.assertIn(rule, allowed)
        for rule in self.server.rules:
            # Правило без отбора увело бы в WARP трафик самого сервера.
            if str(TABLE) in rule[1]:
                self.assertIn(rule[1][0], ("oif", "iif", "uidrange", "fwmark"))
            # В таблицу служебного интерфейса ведёт одно правило: для проверок,
            # привязанных к нему самому.
            if str(RETURN_TABLE) in rule[1]:
                self.assertEqual(rule, RETURN_RULE[0])
            if "fwmark" in rule[1]:
                self.assertIn(rule, STICKY + [item for item in self.extra_rules if "fwmark" in item[1]])
        for (table, chain), rules in self.server.firewall.items():
            self.assertNotEqual(chain, "OUTPUT")
            for rule in rules:
                if rule[-2:] == ["-j", BYPASS_CHAIN]:
                    # В цепочку обхода попадают только пакеты из туннеля до ENTRY.
                    self.assertEqual(rule[:2], ["-i", TRANSIT])
                elif "CONNMARK" in rule and chain != BYPASS_CHAIN:
                    self.assertEqual(rule[:2], ["-i", TRANSIT])
        for table, lines in self.server.routes.items():
            self.assertIn(table, (str(TABLE), str(RETURN_TABLE)), "маршруты меняются только в таблицах WARP")
            if table == str(RETURN_TABLE):
                self.assertEqual(lines, [f"default dev {RETURN_IFACE} scope link"])
            else:
                self.assertEqual(lines, [f"default dev {IFACE} scope link"])
        for argv in self.server.calls:
            if argv[:4] == ["ip", "-4", "route", "replace"]:
                self.assertIn(argv[-4:], (
                    ["dev", IFACE, "table", str(TABLE)], ["dev", RETURN_IFACE, "table", str(RETURN_TABLE)],
                ))
        # Служебный интерфейс есть, только пока трафик идёт через MASQUE, и
        # никогда - рядом с основным туннелем WireGuard: у них один ключ.
        if RETURN_IFACE in self.server.interfaces:
            self.assertEqual(self.server.interfaces.get(IFACE, {}).get("kind"), "tun")
            self.assertEqual(self.server.interfaces[RETURN_IFACE]["listen_port"], RETURN_PORT)
        for key, rules in self.server.firewall.items():
            for rule in rules:
                self.assertIn(rule, FIREWALL.get(key, []) + self.extra_firewall.get(key, []))

    def events(self) -> list[dict]:
        return warp.read_events(self.cfg)


class DecisionTests(WarpCase):
    def test_healthy_tunnel_takes_the_traffic_after_the_start_delay(self) -> None:
        state = self.tick(1000)
        self.assertEqual(state["mode"], "starting")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT, "до подтверждения трафик идёт напрямую")
        state = self.ticks(1010, 5, step=10)
        # Срок включения 60 с уже набран, но оценка свежего туннеля ещё ниже 90.
        self.assertEqual((state["mode"], state["credit"]), ("starting", 60))
        self.assertLess(state["quality"]["wireguard"], 90)
        state = self.tick(1060)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)
        # Первое включение - не восстановление: уведомления нет.
        self.assertEqual(self.server.notices, [])
        self.assertEqual([event["to"] for event in self.events()], ["warp"])
        self.assertIn("зарубежный трафик направлен через WARP", self.logged)

    def test_tunnel_is_built_from_the_profile_without_ipv6(self) -> None:
        self.tick(1000)
        link = self.server.interfaces[IFACE]
        self.assertEqual(link["addresses"], ["172.16.0.2/32"])
        self.assertEqual((link["mtu"], link["up"], link["listen_port"]), (1280, True, 51871))
        self.assertEqual(self.server.routes, {str(TABLE): [f"default dev {IFACE} scope link"]})
        self.assertEqual(self.server.firewall, FIREWALL)
        (mode, text), = self.server.configs
        self.assertEqual(mode, 0o600)
        self.assertIn(f"PrivateKey = {PRIVATE_KEY}\n", text)
        self.assertIn("AllowedIPs = 0.0.0.0/0\n", text)
        self.assertIn(f"Endpoint = {ENDPOINT_ADDRESS}:2408\n", text)
        self.assertIn("PersistentKeepalive = 25\n", text)
        self.assertNotIn("::", text)
        self.assertNotIn("2001:db8", text)
        # Файл с закрытым ключом не остаётся в /run, ключа нет и в состоянии.
        self.assertFalse((self.dir / "run" / "wg.conf").exists())
        self.assertNotIn(PRIVATE_KEY, (self.dir / "run" / "state.json").read_text(encoding="utf-8"))

    def test_tunnel_without_answers_leaves_after_two_checks_and_cuts_warp_connections(self) -> None:
        now = self.bring_up()
        self.break_handshake()
        state = self.tick(now + 10)
        self.assertEqual(state["mode"], "warp", "одна проверка без ответа - ещё не отказ")
        self.assertEqual(self.server.cuts, [])
        state = self.tick(now + 20)
        self.assertEqual(state["mode"], "direct")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT, "переключаемые правила сняты")
        self.assertIn("последнее рукопожатие с Cloudflare было 15 мин назад", state["reason"])
        # Туннель не отвечает: соединения через него мертвы, их обрывают сразу.
        self.assertEqual(self.server.cuts, [WARP_MARK])
        self.assertIsNone(state["drain_until"])
        # Отдельный уход сообщения не вызывает: о перебоях сообщается периодом.
        self.assertEqual(self.server.notices, [])
        self.assertEqual(self.events()[-1]["to"], "direct")

    def test_one_slow_check_is_ridden_through_two_in_a_row_are_not(self) -> None:
        now = self.bring_up()
        self.ticks(now + 10, 6, step=10)
        self.server.warp_delay = SLOW
        state = self.tick(now + 70)
        self.assertEqual(state["mode"], "warp")
        self.assertGreater(state["quality"]["wireguard"], 55)
        self.server.warp_delay = FAST
        self.ticks(now + 80, 2, step=10)
        self.server.warp_delay = SLOW
        state = self.tick(now + 100)
        self.assertEqual(state["mode"], "warp", "между медленными проверками туннель был исправен")
        state = self.tick(now + 110)
        self.assertEqual(state["mode"], "direct", "две медленные проверки подряд")
        # Данные идут с задержкой, туннель жив: соединения через WARP ждут конца перебоя.
        self.assertEqual(self.server.cuts, [])
        self.assertEqual(state["drain_until"], now + 110 + 120)
        self.assertTrue(state["warp_flows"])

    def test_trace_without_warp_is_a_failure(self) -> None:
        now = self.bring_up()
        self.server.trace = "off"
        state = self.ticks(now + 30, 3)
        self.assertEqual(state["mode"], "direct")
        self.assertIn("warp=off", state["reason"])
        self.assertIn("запрос идёт не через WARP", state["reason"])

    def test_silent_trace_page_is_a_failure(self) -> None:
        now = self.bring_up()
        self.server.trace = None
        state = self.ticks(now + 30, 3)
        self.assertEqual(state["mode"], "direct")
        self.assertIn("проверочная страница Cloudflare через туннель не отвечает", state["reason"])

    def test_warp_plus_counts_as_working(self) -> None:
        self.server.trace = "plus"
        self.bring_up()

    def test_outside_addresses_failing_while_cloudflare_answers_is_a_failure(self) -> None:
        # Известный отказ WARP: сама Cloudflare открывается, остальной интернет нет.
        now = self.bring_up()
        self.server.warp_answers = 1
        state = self.ticks(now + 30, 3)
        self.assertEqual(state["mode"], "direct")
        # Проверочную страницу у туннеля, не прошедшего адреса, уже не спрашивают:
        # её тайм-ауты только затянули бы переход на прямой выход.
        self.assertEqual((state["checks"]["trace"], state["checks"]["trace_asked"]), ("", False))
        self.assertIn("через WARP отвечают 1 из 3 проверочных адресов вне сети Cloudflare", state["reason"])
        rows = dict((label, (value, level)) for label, value, level in warp.check_rows(self.cfg, state))
        self.assertEqual(rows["Страница Cloudflare"][1], "INFO")
        self.assertIn("не запрашивалась", rows["Страница Cloudflare"][0])

    def test_good_page_answer_is_trusted_for_the_configured_time(self) -> None:
        now = self.bring_up()
        self.cfg.trace_interval = 60
        asked: list[int] = []
        real = warp.read_trace
        with mock.patch.object(warp, "read_trace", side_effect=lambda cfg, **kwargs: asked.append(1) or real(cfg, **kwargs)):
            # Хороший ответ получен при последней проверке bring_up: минуту ему верят.
            state = self.ticks(now + 10, 5, step=10)
            self.assertEqual(state["mode"], "warp")
            self.assertEqual(len(asked), 0)
            # Через минуту страницу спрашивают снова.
            self.ticks(now + 70, 1)
            self.assertEqual(len(asked), 1)
            # Плохой ответ не запоминается: его переспрашивают при каждой проверке.
            self.server.trace = "off"
            self.ticks(now + 140, 2, step=10)
            self.assertEqual(len(asked), 3)

    def test_one_silent_outside_address_is_within_the_quorum(self) -> None:
        now = self.bring_up()
        self.server.warp_answers = 2
        state = self.ticks(now + 30, 4)
        self.assertEqual(state["mode"], "warp")

    def test_server_without_uplink_does_not_switch_or_notify(self) -> None:
        now = self.bring_up()
        self.break_handshake()
        self.server.trace = None
        self.server.warp_answers = self.server.direct_answers = 0
        before = warp.read_state(self.cfg, now)["quality"]["wireguard"]
        state = self.ticks(now + 30, 10)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual((state["fail"], state["hard_run"]), (0, 0), "без связи у сервера отказ WARP не считается")
        self.assertEqual(state["quality"]["wireguard"], before, "оценка без связи не меняется")
        self.assertIs(state["checks"]["uplink"], False)
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)
        self.assertEqual(self.server.notices, [])
        # Связь вернулась, а WARP нет: с этого момента счёт идёт как обычно.
        self.server.direct_answers = 3
        state = self.ticks(now + 330, 2, step=10)
        self.assertEqual(state["mode"], "direct")

    def test_return_needs_ninety_seconds_of_clean_checks_and_a_good_score(self) -> None:
        now = self.bring_up()
        self.break_handshake()
        state = self.ticks(now + 10, 2, step=10)
        left = now + 20
        self.assertEqual(state["mode"], "direct")
        self.server.handshake_age = 20
        state = self.ticks(left + 10, 8, step=10)
        self.assertEqual((state["mode"], state["credit"]), ("direct", 80), "80 секунд проверок без задержек из 90")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)
        state = self.tick(left + 90)
        self.assertEqual(state["mode"], "warp")
        self.assertGreaterEqual(state["quality"]["wireguard"], 90)
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)
        self.assertEqual(self.events()[-1]["reason"], "туннель снова исправен")
        # Короткий перебой: сообщения нет, при возврате соединения не обрываются;
        # оставшиеся напрямую живут на прямом выходе до своего конца
        # (direct_linger_seconds по умолчанию 0: перевод на WARP не назначается).
        self.assertEqual(self.server.notices, [])
        self.assertEqual(self.server.cuts, [WARP_MARK])
        self.assertIsNone(state["linger_at"])

    def test_slow_check_resets_the_credit_and_one_slow_address_does_not(self) -> None:
        now = self.bring_up()
        self.break_handshake()
        self.ticks(now + 10, 2, step=10)
        self.server.handshake_age = 20
        state = self.ticks(now + 30, 5, step=10)
        self.assertEqual(state["credit"], 50)
        # Один медленный адрес из трёх: два нужных ответа быстрые, проверка чистая, счёт идёт.
        self.server.tls_outcome = [SLOW, FAST, FAST]
        state = self.ticks(now + 80, 3, step=10)
        self.assertEqual((state["mode"], state["credit"]), ("direct", 80))
        # Задержка: накопленное обнуляется.
        self.server.tls_outcome = [SLOW, SLOW, FAST]
        state = self.tick(now + 110)
        self.assertEqual(state["credit"], 0)
        self.server.tls_outcome = None
        state = self.ticks(now + 120, 8, step=10)
        self.assertEqual((state["mode"], state["credit"]), ("direct", 80))

    def depart_and_return(self, moment: int) -> tuple[int, int]:
        """Туннель отказывает в момент moment и потом исправен: время возврата и срок проверки при уходе."""
        self.break_handshake()
        state = self.ticks(moment, 2, step=10)
        self.assertEqual(state["mode"], "direct")
        hold = state["recover_seconds"]
        self.server.handshake_age = 20
        moment += 20
        while state["mode"] != "warp":
            state = self.tick(moment)
            moment += 10
        return moment - 10, hold

    def test_repeated_departures_lengthen_the_hold_and_calm_shortens_it(self) -> None:
        moment = self.bring_up()
        holds = []
        for _ in range(3):
            moment, hold = self.depart_and_return(moment + 300)
            holds.append(hold)
        self.assertEqual(holds[0], 90)
        self.assertLess(holds[0], holds[1])
        self.assertLess(holds[1], holds[2])
        self.assertLessEqual(holds[2], 600)
        # Два часа без перебоев: штраф убыл, срок снова обычный.
        _moment, hold = self.depart_and_return(moment + 7200)
        self.assertEqual(hold, 90)

    def test_state_of_the_previous_program_is_migrated(self) -> None:
        folder = self.dir / "run"
        folder.mkdir()
        now = 100000
        # Прежняя программа: удвоенный срок 1200 с после свежего отказа, туннель исправен 30 с.
        (folder / "state.json").write_text(json.dumps({
            "mode": "direct", "since": now - 600, "fail": 0, "healthy_since": now - 30,
            "recover_seconds": 1200, "last_fallback": now, "degraded": {"wireguard": [now - 900, now], "masque": []},
            "degraded_both": None, "transport": "wireguard",
        }), encoding="utf-8")
        state = warp.read_state(self.cfg, now)
        self.assertEqual(state["logic"], 2)
        self.assertEqual(round(state["penalty"]["wireguard"]), 2000)
        self.assertEqual(state["credit"], 30)
        self.assertEqual(state["departures"]["wireguard"], [now - 900, now])
        self.assertEqual(warp.hold_seconds(self.cfg, state, "wireguard", now), (150, "penalty"))
        self.assertFalse(state["warp_flows"])
        # Тот же срок, но отказ был полчаса назад: штраф за это время убыл вчетверо.
        (folder / "state.json").write_text(json.dumps({
            "mode": "warp", "since": now - 600, "recover_seconds": 1200, "last_fallback": now - 1800,
        }), encoding="utf-8")
        state = warp.read_state(self.cfg, now)
        self.assertEqual(round(state["penalty"]["wireguard"]), 500)
        self.assertEqual((state["quality"]["wireguard"], state["warp_flows"]), (100.0, True))
        # Прежние поля пишутся и дальше: откат версии читает разумное состояние.
        state = self.tick(now + 10)
        saved = json.loads((folder / "state.json").read_text(encoding="utf-8"))
        for key in ("recover_seconds", "healthy_since", "fail", "degraded", "degraded_both", "last_fallback"):
            self.assertIn(key, saved)
        self.assertIsNone(saved["degraded_both"])
        self.assertEqual(saved["logic"], 2)

    def test_connections_of_the_previous_program_are_forgotten_once_at_the_first_switch(self) -> None:
        # Обновление: соединения, открытые прежней программой, отметок не имеют, и
        # их адрес выхода задан NAT прежнего режима. Первая смена режима их
        # забывает (прежняя программа так делала при каждой), дальше - нет.
        now = self.bring_up()
        unmarked = lambda: [argv for argv in self.server.flushes if "--mark" in argv]  # noqa: E731
        self.assertEqual(unmarked(), UNMARKED_FLUSH)
        self.server.flushes.clear()
        (self.dir / "run" / "state.json").write_text(json.dumps({
            "mode": "warp", "since": now - 600, "fail": 0, "transport": "wireguard",
        }), encoding="utf-8")
        state = self.tick(now + 10)
        self.assertEqual((state["mode"], state["unmarked_flows"]), ("warp", True))
        self.assertEqual(unmarked(), [], "пока режим тот же, соединения идут прежним путём")
        self.break_handshake()
        state = self.ticks(now + 20, 2, step=10)
        self.assertEqual((state["mode"], state["unmarked_flows"]), ("direct", False))
        self.assertEqual(unmarked(), UNMARKED_FLUSH)
        self.server.handshake_age = 20
        moment = now + 40
        while state["mode"] != "warp":
            moment += 10
            state = self.tick(moment)
        self.break_handshake()
        state = self.ticks(moment + 10, 2, step=10)
        self.assertEqual(state["mode"], "direct")
        self.assertEqual(unmarked(), UNMARKED_FLUSH, "один раз: дальше соединения держатся своих отметок")

    def test_old_six_hour_pause_becomes_a_masque_backoff(self) -> None:
        now = 100000
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.degradation_file.write_text(
            json.dumps({"masque_reason": "", "degraded_both": now - 600}), encoding="utf-8"
        )
        state = warp.empty_state(self.cfg, now)
        # Пауза ставилась за перебои MASQUE: он отвечал, и молчащий WireGuard его не держит.
        self.assertEqual(state["backoff"]["masque"], {"until": now - 600 + 1200, "len": 2400, "answered": True})
        self.assertIsNone(state["degraded_both"])
        # Пауза старше двух часов просто отбрасывается.
        self.cfg.degradation_file.write_text(
            json.dumps({"masque_reason": "", "degraded_both": now - 3 * 3600}), encoding="utf-8"
        )
        self.assertEqual(warp.empty_state(self.cfg, now)["backoff"]["masque"], {"until": 0, "len": 0, "answered": False})
        # После проверки в /var/lib пауза пустая: прежняя версия после отката её не соблюдает.
        self.tick(now)
        document = json.loads(self.cfg.degradation_file.read_text(encoding="utf-8"))
        self.assertIsNone(document["degraded_both"])

    def test_tunnel_that_never_came_up_is_reported_once_after_ten_minutes(self) -> None:
        self.break_handshake()
        state = self.ticks(1000, 2, step=10)
        self.assertEqual(state["mode"], "direct")
        self.ticks(1020, 58, step=10)
        self.assertEqual(self.server.notices, [], "меньше десяти минут напрямую - без сообщения")
        self.tick(1600)
        self.assertEqual(self.server.notices, [
            "AWG EXIT: выход через WARP не включается: последнее рукопожатие с Cloudflare было 15 мин назад. "
            "Зарубежный трафик выходит с собственного адреса сервера. Сторож продолжает проверки и включит "
            "WARP сам: подробно - exit-warp status."
        ])
        self.ticks(1610, 60, step=10)
        self.assertEqual(len(self.server.notices), 1)

    def test_state_survives_between_checks_and_restarts_after_a_reboot(self) -> None:
        now = self.bring_up()
        saved = json.loads((self.dir / "run" / "state.json").read_text(encoding="utf-8"))
        self.assertEqual((saved["mode"], saved["since"], saved["checked"]), ("warp", now, now))
        # Перезагрузка: /run пуст, интерфейса и правил нет.
        (self.dir / "run" / "state.json").unlink()
        self.server.interfaces.clear()
        self.server.rules = list(SYSTEM_RULES)
        self.server.routes.clear()
        self.server.firewall.clear()
        state = self.tick(now + 600)
        self.assertEqual(state["mode"], "starting")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)
        self.assertEqual(self.server.firewall, FIREWALL)


    def test_damaged_state_file_does_not_stop_the_watchdog(self) -> None:
        folder = self.dir / "run"
        folder.mkdir()
        (folder / "state.json").write_text("{не JSON", encoding="utf-8")
        self.assertEqual(self.tick(1000)["mode"], "starting")
        (folder / "state.json").write_text(
            json.dumps({"mode": "direct", "since": "вчера", "endpoint": 5, "notices": [1, {"text": 2}], "fail": None}),
            encoding="utf-8",
        )
        state = self.tick(1030)
        self.assertEqual((state["mode"], state["since"], state["notices"]), ("direct", 1030, []))
        self.assertEqual(state["endpoint"]["index"], 0)

    def test_error_in_the_decision_sends_the_traffic_direct_once(self) -> None:
        now = self.bring_up()
        with mock.patch.object(warp, "update_scores", side_effect=RuntimeError("сбой")):
            state = self.tick(now + 10)
            self.assertEqual(state["mode"], "direct")
            self.assertEqual(self.server.own_rules(), STICKY + PERMANENT, "трафик напрямую")
            self.assertEqual(state["logic_error"], "RuntimeError: сбой")
            self.assertIn("ошибка в логике выбора пути: RuntimeError: сбой", state["reason"])
            self.assertEqual(len(self.server.notices), 1)
            self.assertIn("ошибка в логике выбора пути", self.server.notices[0])
            # Та же ошибка при следующих проверках: сообщение не повторяется, туннель
            # и правила отметок по-прежнему на месте.
            state = self.ticks(now + 20, 3, step=10)
            self.assertEqual(len(self.server.notices), 1)
            self.assertEqual(self.server.firewall, FIREWALL)
            rows = {label: (value, level) for label, value, level in warp.state_rows(self.cfg, state, now + 40)}
            self.assertEqual(rows["Ошибка сторожа"][1], "FAIL")
        state = self.tick(now + 50)
        self.assertEqual(state["logic_error"], "")
        self.assertIn("решение о пути WARP снова принимается без ошибок", self.logged)
        moment = now + 60
        while state["mode"] != "warp":
            state = self.tick(moment)
            moment += 10
        self.assertLessEqual(moment - now, 200)

    def test_error_after_the_switch_is_recorded_and_the_credit_starts_over(self) -> None:
        # Ошибка в конце решения, уже после включения WARP: переход на прямой
        # выход записан в историю, накопленный срок с нуля - туннель не
        # включается и не выключается на каждой проверке.
        state = self.ticks(1000, 6, step=10)
        self.assertEqual(state["mode"], "starting")
        with mock.patch.object(warp, "update_episode", side_effect=RuntimeError("сбой")):
            state = self.tick(1060)
            self.assertEqual((state["mode"], state["credit"]), ("direct", 0))
            self.assertEqual(self.events()[-1]["to"], "direct")
            self.assertIn("ошибка в логике выбора пути: RuntimeError: сбой", self.events()[-1]["reason"])
            added = len([argv for argv in self.server.calls if argv[:3] == ["ip", "-4", "rule"] and "add" in argv])
            self.ticks(1070, 5, step=10)
            self.assertEqual(
                len([argv for argv in self.server.calls if argv[:3] == ["ip", "-4", "rule"] and "add" in argv]), added,
                "переключаемые правила не создаются и не удаляются при каждой проверке",
            )

    def test_same_error_is_reported_again_after_a_day(self) -> None:
        state = warp.empty_state(self.cfg, 1000)
        warp.logic_failure(self.cfg, state, RuntimeError("сбой"), 1000)
        warp.logic_failure(self.cfg, state, RuntimeError("сбой"), 1010)
        self.assertEqual(len(state["notices"]), 1)
        warp.logic_failure(self.cfg, state, RuntimeError("сбой"), 1000 + 86400)
        self.assertEqual(len(state["notices"]), 2, "та же ошибка через сутки - снова сообщение")
        warp.logic_failure(self.cfg, state, KeyError("другой"), 1000 + 86410)
        self.assertEqual(len(state["notices"]), 3, "новая ошибка - сразу")

    def test_absurd_values_in_the_state_are_clamped(self) -> None:
        folder = self.dir / "run"
        folder.mkdir()
        now = 100000
        (folder / "state.json").write_text(json.dumps({
            "logic": 2, "mode": "direct", "since": now - 60, "quality": {"wireguard": 1e9, "masque": "x"},
            "credit": -5, "penalty": {"wireguard": 1e12, "masque": None, "at": "вчера"},
            "lulls": [[now, 9999], ["x", 1], [now - 10, 40]], "drain_until": now + 10 ** 7,
            "linger_at": True, "redial": {"step": 10 ** 6, "verifying": 99}, "samples": "много",
            "backoff": {"wireguard": {"until": -1, "len": 10 ** 9}}, "episode": {"start": now + 999},
            "hard_run": -3, "departures": {"wireguard": [now, "x", 1]},
        }), encoding="utf-8")
        state = warp.read_state(self.cfg, now)
        self.assertEqual(state["quality"], {"wireguard": 100.0, "masque": 0.0})
        self.assertEqual(state["credit"], 0)
        self.assertEqual(state["penalty"]["wireguard"], warp.PENALTY_MAX)
        self.assertEqual(state["penalty"]["at"], now)
        self.assertEqual(state["lulls"], [[now - 10, 40]])
        self.assertIsNone(state["drain_until"])
        self.assertIsNone(state["linger_at"])
        self.assertEqual((state["redial"]["step"], state["redial"]["verifying"]), (100, 3))
        self.assertEqual(state["samples"], [])
        self.assertEqual(state["backoff"]["wireguard"], {"until": 0, "len": 7200, "answered": False})
        self.assertIsNone(state["episode"])
        self.assertEqual(state["hard_run"], 0)
        self.assertEqual(state["departures"]["wireguard"], [now])
        # Неизвестный режим - как после запуска.
        (folder / "state.json").write_text(json.dumps({"logic": 2, "mode": "chaos"}), encoding="utf-8")
        self.assertEqual(warp.read_state(self.cfg, now)["mode"], "starting")

    def test_settings_of_the_previous_role_are_noted_once(self) -> None:
        self.cfg = warp.Config({**self.document, "recover_seconds": 300, "recover_max_seconds": 3600})
        self.ticks(1000, 3, step=10)
        noted = [line for line in self.logged if "больше не используются" in line]
        self.assertEqual(noted, [
            "настройки recover_seconds, recover_max_seconds больше не используются: срок возврата на WARP "
            "считается по качеству туннеля"
        ])


class RuleTests(WarpCase):
    def test_second_check_changes_nothing(self) -> None:
        now = self.bring_up()
        self.server.calls.clear()
        self.ticks(now + 30, 3)
        self.assertEqual(self.server.changes(), [])
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)
        self.assertEqual(len(self.server.configs), 1, "туннель настраивается один раз")

    def test_direct_mode_is_idempotent_too(self) -> None:
        now = self.bring_up()
        self.break_handshake()
        self.cfg.endpoint_rotate_ticks = 1000
        self.ticks(now + 30, 3)
        self.server.calls.clear()
        self.ticks(now + 120, 3)
        self.assertEqual(self.server.changes(), [])
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)

    def test_lost_rules_are_restored_without_dropping_connections(self) -> None:
        # Правила может удалить перезапуск сетевой службы.
        now = self.bring_up()
        self.server.rules = list(SYSTEM_RULES)
        self.server.flushes.clear()
        state = self.tick(now + 30)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)
        # Соединения держатся своих отметок: сбрасывать их незачем.
        self.assertEqual(self.server.flushes, [["/usr/sbin/unbound-control", "flush_infra", "all"]])
        self.assertEqual(self.server.cuts, [])
        self.assertIn("переключаемые правила маршрутизации WARP восстановлены", self.logged)

    def test_foreign_rule_at_our_priority_is_replaced(self) -> None:
        self.server.rules.append((PRIORITY + 2, ["iif", "eth9", "lookup", "main"]))
        self.server.rules.append((PRIORITY, ["to", "192.0.2.0/24", "lookup", "main"]))
        self.server.rules.append((PRIORITY, ["to", SUBNET, "lookup", "main"]))
        with mock.patch.object(WarpCase, "assert_own_traffic_stays_direct"):
            self.tick(1000)
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)

    def test_detached_transit_rule_is_recognised(self) -> None:
        # Пока интерфейс туннеля до ENTRY перезапускается, ядро помечает правило.
        now = self.bring_up()
        self.server.detached = True
        self.server.calls.clear()
        self.tick(now + 30)
        self.assertEqual(self.server.changes(), [])

    def test_switching_keeps_connections_on_their_path_and_forgets_resolver_state(self) -> None:
        now = self.bring_up()
        resolver = [["/usr/sbin/unbound-control", "flush_infra", "all"]]
        # Первое включение забывает соединения без отметки, открытые до правил отметок.
        self.assertEqual(self.server.flushes, UNMARKED_FLUSH + resolver)
        self.server.flushes.clear()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 2, step=10)
        self.assertEqual(self.server.flushes, resolver)
        self.assertEqual(self.server.cuts, [], "открытые через WARP соединения ждут конца перебоя")

    def test_without_mark_filtering_switches_forget_all_connections_as_before(self) -> None:
        self.server.conntrack_mark_supported = False
        now = self.bring_up()
        expected = [
            ["/usr/sbin/conntrack", "-D", "--orig-src", SUBNET],
            ["/usr/sbin/conntrack", "-D", "--orig-src", "10.77.0.2"],
            ["/usr/sbin/unbound-control", "flush_infra", "all"],
        ]
        self.assertEqual(self.server.flushes, expected)
        self.assertEqual({key: rules for key, rules in self.server.firewall.items() if rules}, LEGACY_FIREWALL)
        self.assertEqual(self.server.own_rules(), PERMANENT + SWITCH)
        self.server.flushes.clear()
        self.break_handshake()
        state = self.ticks(now + 10, 2, step=10)
        self.assertEqual(state["mode"], "direct")
        self.assertEqual(self.server.flushes, expected)
        self.assertEqual(self.server.cuts, [])
        rows = {label: (value, level) for label, value, level in warp.state_rows(self.cfg, state, now + 20)}
        self.assertEqual(rows["Соединения клиентов"], (
            "обрываются при каждом переключении: conntrack не отбирает соединения по отметке "
            "(нужна версия 1.4.4 или новее)", "WARN",
        ))
        self.assertIn("conntrack не отбирает соединения по отметке", " ".join(self.logged))

    def test_server_without_the_resolver_routes_only_client_traffic(self) -> None:
        self.document["resolver_user"] = ""
        self.cfg = warp.Config(self.document)
        self.bring_up()
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH[:1])
        self.assertNotIn(["/usr/sbin/unbound-control", "flush_infra", "all"], self.server.flushes)

    def test_rules_that_cannot_be_created_leave_the_traffic_direct(self) -> None:
        self.ticks(1000, 6, step=10)
        self.server.rule_add_fails = True
        state = self.tick(1060)
        self.assertEqual(state["mode"], "starting")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)
        self.assertEqual(state["problem"], "переключаемые правила маршрутизации WARP не создаются")

    def test_down_removes_everything_and_can_be_repeated(self) -> None:
        self.bring_up()
        self.server.flushes.clear()
        for _ in range(2):
            self.assertEqual(warp.command_down(self.cfg), 0)
            self.assertEqual(self.server.rules, SYSTEM_RULES)
            self.assertEqual(self.server.interfaces, {})
            self.assertEqual(self.server.routes, {})
            self.assertEqual([rules for rules in self.server.firewall.values() if rules], [])
            self.assertFalse((self.dir / "run" / "state.json").exists())
        self.assertIn(["/usr/sbin/conntrack", "-D", "--orig-src", SUBNET], self.server.flushes)

    def test_duplicate_firewall_rules_are_all_removed(self) -> None:
        self.tick(1000)
        self.server.firewall[("nat", "POSTROUTING")].append(["-s", SUBNET, "-o", IFACE, "-j", "MASQUERADE"])
        warp.tear_down(self.cfg)
        self.assertEqual(self.server.firewall[("nat", "POSTROUTING")], [])


class OperatorTests(WarpCase):
    def test_off_moves_the_traffic_to_the_direct_exit_and_keeps_it_there(self) -> None:
        now = self.bring_up()
        warp.write_operator(self.cfg, True)
        state = self.tick(now + 30)
        self.assertEqual(state["mode"], "off")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)
        state = self.ticks(now + 60, 30)
        self.assertEqual(state["mode"], "off", "исправный туннель не включает WARP вопреки оператору")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)
        # Выбор оператора - не отказ: уведомления нет.
        self.assertEqual(self.server.notices, [])
        self.assertEqual(self.events()[-1]["to"], "off")
        self.assertEqual((self.dir / "lib" / "operator").read_text(encoding="utf-8"), "off\n")

    def test_on_returns_the_automatic_choice(self) -> None:
        now = self.bring_up()
        warp.write_operator(self.cfg, True)
        state = self.ticks(now + 30, 4)
        self.assertEqual(self.server.cuts, [WARP_MARK], "выключение обрывает соединения через WARP")
        warp.write_operator(self.cfg, False)
        self.assertFalse((self.dir / "lib" / "operator").exists())
        state = self.tick(now + 150)
        self.assertEqual(state["mode"], "starting")
        state = self.ticks(now + 160, 5, step=10)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual(self.server.notices, [])

    def test_off_survives_a_reboot(self) -> None:
        warp.write_operator(self.cfg, True)
        state = self.ticks(1000, 5)
        self.assertEqual(state["mode"], "off")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)

    def test_commands_report_what_happened(self) -> None:
        out = io.StringIO()
        self.server.now = 1000
        with contextlib.redirect_stdout(out), mock.patch.object(warp.time, "time", return_value=1000):
            warp.command_operator(self.cfg, True)
            warp.command_operator(self.cfg, False)
        text = out.getvalue()
        self.assertIn("Выход через WARP выключен: зарубежный трафик выходит с собственного адреса", text)
        self.assertIn(
            "Автоматика включена; туннель переподключён: трафик перейдёт на WARP после 60 с проверок без "
            "задержек. Состояние: exit-warp status.", text,
        )

    def test_on_while_direct_redials_now_and_forgets_the_penalty(self) -> None:
        moment = self.bring_up()
        for _ in range(2):
            self.break_handshake()
            self.ticks(moment + 300, 2, step=10)
            self.server.handshake_age = 20
            moment += 320
            state = self.tick(moment)
            while state["mode"] != "warp":
                moment += 10
                state = self.tick(moment)
        moment += 300
        self.break_handshake()
        state = self.ticks(moment, 2, step=10)
        self.assertEqual(state["mode"], "direct")
        self.assertGreater(state["penalty"]["wireguard"], 1000)
        self.server.handshake_age = 20
        self.server.now = moment + 20
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(warp.time, "time", return_value=moment + 20):
            warp.command_operator(self.cfg, False)
        self.assertIn("туннель переподключён", out.getvalue())
        state = warp.read_state(self.cfg, moment + 20)
        self.assertEqual(state["mode"], "starting")
        self.assertEqual(state["penalty"]["wireguard"], 0)
        self.assertEqual(state["departures"]["wireguard"], [])
        self.assertEqual(state["redial"]["count"], 1)
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:500")
        self.assertEqual(self.events()[-1]["reason"], "включён командой exit-warp on")
        state = self.ticks(moment + 30, 7, step=10)
        self.assertEqual(state["mode"], "warp", "через 70 секунд проверок без задержек")

    def test_on_while_direct_redials_even_without_a_fresh_handshake(self) -> None:
        # exit-warp on обещает переподключить туннель сейчас: и когда рукопожатие
        # устарело (раньше переподключение молча пропускалось).
        moment = self.bring_up()
        self.break_handshake()
        state = self.ticks(moment + 10, 2, step=10)
        self.assertEqual(state["mode"], "direct")
        self.server.now = moment + 30
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(warp.time, "time", return_value=moment + 30):
            warp.command_operator(self.cfg, False)
        state = warp.read_state(self.cfg, moment + 30)
        self.assertEqual((state["mode"], state["redial"]["count"]), ("starting", 1))
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:500")

    def test_on_while_on_warp_only_forgets_the_penalty(self) -> None:
        now = self.bring_up()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(warp.time, "time", return_value=now + 10):
            self.server.now = now + 10
            warp.command_operator(self.cfg, False)
        self.assertIn("Выход через WARP уже работает", out.getvalue())
        state = warp.read_state(self.cfg, now + 10)
        self.assertEqual((state["mode"], state["redial"]["count"]), ("warp", 0))

class RegistrationTests(WarpCase):
    def test_missing_registration_keeps_the_direct_exit_and_is_reported_once(self) -> None:
        self.profile_path.unlink()
        state = self.ticks(1000, 5)
        self.assertEqual(state["mode"], "unregistered")
        self.assertEqual(self.server.interfaces, {}, "без профиля интерфейс не создаётся")
        self.assertEqual(self.server.own_rules(), [])
        self.assertEqual(len(self.server.notices), 1)
        self.assertIn("сервер не зарегистрирован в Cloudflare WARP", self.server.notices[0])
        self.assertIn("kalimera-deploy --resume на ENTRY", self.server.notices[0])

    def test_missing_registration_is_not_reported_again_after_a_reboot(self) -> None:
        self.profile_path.unlink()
        self.ticks(1000, 2)
        # Перезагрузка стирает /run; отметка о сообщении лежит в /var/lib.
        (self.dir / "run" / "state.json").unlink()
        self.ticks(5000, 3)
        self.assertEqual(len(self.server.notices), 1)
        self.assertEqual(
            (self.dir / "lib" / "reported").read_text(encoding="utf-8"),
            "сервер не зарегистрирован в Cloudflare WARP\n",
        )
        # Регистрация появилась и пропала снова: это новый случай.
        self.profile_path.write_text(PROFILE, encoding="utf-8")
        self.tick(5090)
        self.assertFalse((self.dir / "lib" / "reported").exists())
        self.profile_path.unlink()
        self.tick(5120)
        self.assertEqual(len(self.server.notices), 2)

    def test_missing_module_is_not_reported_again_after_a_reboot(self) -> None:
        self.server.module = False
        self.ticks(1000, 4)
        (self.dir / "run" / "state.json").unlink()
        state = self.ticks(5000, 4)
        self.assertEqual(state["mode"], "direct")
        self.assertEqual(len(self.server.notices), 1)

    def test_registration_that_appears_later_starts_the_tunnel(self) -> None:
        self.profile_path.unlink()
        self.ticks(1000, 2)
        self.profile_path.write_text(PROFILE, encoding="utf-8")
        state = self.tick(1060)
        self.assertEqual(state["mode"], "starting")
        state = self.ticks(1070, 6, step=10)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual([event["to"] for event in self.events()], ["unregistered", "starting", "warp"])

    def test_registration_lost_while_working_returns_the_traffic(self) -> None:
        now = self.bring_up()
        self.profile_path.unlink()
        state = self.tick(now + 30)
        self.assertEqual(state["mode"], "unregistered")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)

    def test_broken_profile_is_named(self) -> None:
        self.profile_path.write_text("[Interface]\nPrivateKey = short\n", encoding="utf-8")
        state = self.tick(1000)
        self.assertEqual(state["mode"], "unregistered")
        self.assertEqual(state["reason"], "профиль WARP не читается: в профиле WARP нет ключей")

    def test_profile_parser_takes_only_what_the_tunnel_needs(self) -> None:
        self.assertEqual(
            warp.parse_profile(PROFILE),
            {"private_key": PRIVATE_KEY, "public_key": PUBLIC_KEY, "address": "172.16.0.2/32",
             "host": ENDPOINT_HOST, "port": 2408},
        )
        for broken, message in (
            (PROFILE.replace("172.16.0.2/32, ", ""), "нет адреса IPv4"),
            (PROFILE.replace(f"{ENDPOINT_HOST}:2408", "[2001:db8::1]:2408"), "не имя и не адрес IPv4"),
            (PROFILE.replace(":2408", ""), "нет адреса сервера Cloudflare"),
        ):
            with self.assertRaisesRegex(ValueError, message):
                warp.parse_profile(broken)

    def test_missing_kernel_module_is_a_named_problem_not_a_crash(self) -> None:
        self.server.module = False
        state = self.ticks(1000, 4)
        self.assertEqual(state["mode"], "direct")
        self.assertIn("модуль ядра wireguard недоступен", state["problem"])
        # Одна причина - одно сообщение.
        self.assertEqual(len(self.server.notices), 1)
        self.assertIn("выход через WARP не работает: интерфейс kwarp не создаётся", self.server.notices[0])
        self.assertEqual(self.server.own_rules(), [])

    def test_unresolved_endpoint_name_is_a_named_problem(self) -> None:
        with mock.patch.object(warp, "resolve_ipv4", lambda host, timeout=8.0: ""):
            state = self.tick(1000)
        self.assertEqual(state["problem"], f"имя сервера Cloudflare {ENDPOINT_HOST} не разрешается")
        # Имя разрешилось: туннель настраивается без вмешательства.
        state = self.tick(1030)
        self.assertEqual(state["problem"], "")
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:2408")


class EndpointAddressTests(WarpCase):
    """Адрес из профиля отвечает не всем сетям: сторож пробует и другие адреса Cloudflare."""

    OTHER = ["198.51.100.7", "198.51.100.8"]

    def setUp(self) -> None:
        super().setUp()
        self.cfg.endpoint_addresses = list(self.OTHER)
        self.cfg.endpoint_rotate_ticks = 1

    def test_all_addresses_are_tried_on_the_profile_port_before_the_next_port(self) -> None:
        self.server.handshake_age = None
        seen = []
        for index in range(5):
            self.tick(1000 + index * 10)
            seen.append(self.server.endpoint())
        self.assertEqual(seen, [
            f"{self.OTHER[0]}:2408", f"{self.OTHER[1]}:2408",
            f"{ENDPOINT_ADDRESS}:500", f"{self.OTHER[0]}:500", f"{self.OTHER[1]}:500",
        ])
        self.assertIn(
            f"рукопожатия с Cloudflare нет: туннель WARP переведён на сервер Cloudflare {self.OTHER[0]}:2408",
            self.logged,
        )

    def test_working_server_is_remembered_and_used_first_after_a_reboot(self) -> None:
        self.server.handshake_age = None
        self.tick(1000)
        self.assertEqual(self.server.endpoint(), f"{self.OTHER[0]}:2408")
        self.server.handshake_age = 20
        state = self.ticks(1010, 8, step=10)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual(self.cfg.endpoint_file.read_text(encoding="utf-8"), f"{self.OTHER[0]}:2408\n")
        # Перезагрузка: состояния в /run и интерфейса больше нет.
        (self.cfg.state_dir / "state.json").unlink()
        self.server.interfaces.clear()
        self.tick(5000)
        self.assertEqual(self.server.endpoint(), f"{self.OTHER[0]}:2408")

    def test_remembered_server_that_stopped_answering_is_left_like_any_other(self) -> None:
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.endpoint_file.write_text(f"{self.OTHER[1]}:2408\n", encoding="utf-8")
        self.server.handshake_age = None
        self.tick(1000)
        # Первая настройка взяла запомненный сервер, проверка той же минуты уже ушла дальше.
        self.assertEqual(self.server.configs[0][1].count(f"Endpoint = {self.OTHER[1]}:2408"), 1)
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:500")

    def test_other_addresses_keep_the_tunnel_possible_when_the_name_does_not_resolve(self) -> None:
        self.server.handshake_age = None
        with mock.patch.object(warp, "resolve_ipv4", lambda host, timeout=8.0: ""):
            state = self.tick(1000)
        self.assertEqual(state["problem"], "")
        self.assertIn(self.server.endpoint().rsplit(":", 1)[0], self.OTHER)

    def test_status_names_the_server_and_says_when_nobody_answers(self) -> None:
        self.server.handshake_age = None
        self.cfg.endpoint_rotate_ticks = 1000
        state = self.tick(1000)
        rows = {label: (value, level) for label, value, level in warp.check_rows(self.cfg, state)}
        self.assertEqual(rows["Сервер Cloudflare"], (
            f"{ENDPOINT_ADDRESS}:2408 · отправлено 15.2 КБ, получено 0 Б: на запросы никто не отвечает", "FAIL",
        ))
        self.server.handshake_age = 20
        state = self.tick(1010)
        rows = {label: (value, level) for label, value, level in warp.check_rows(self.cfg, state)}
        self.assertEqual(rows["Сервер Cloudflare"], (
            f"{ENDPOINT_ADDRESS}:2408 · отправлено 15.2 КБ, получено 9.0 КБ", "INFO",
        ))

    def test_rotation_slows_down_after_every_full_round_without_an_answer(self) -> None:
        self.server.handshake_age = None
        candidates = 3 * 4
        now = 1000
        # Первый круг: шаг при каждой проверке, о каждом шаге строка в журнале.
        for _ in range(candidates):
            state = self.tick(now)
            now += 10
        self.assertEqual(state["endpoint"]["steps"], candidates)
        steps = [line for line in self.logged if "переведён на сервер Cloudflare" in line]
        self.assertEqual(len(steps), candidates)
        self.assertIn(
            "ни один из 12 серверов Cloudflare не ответил на рукопожатие; "
            "перебор продолжается реже, шаг раз в 2 проверок",
            self.logged,
        )
        rows = dict((label, value) for label, value, _level in warp.state_rows(self.cfg, state, now))
        self.assertIn("ни один из 12 не ответил на рукопожатие", rows["Серверы Cloudflare"])
        self.assertIn("UDP-порт 51871", rows["Серверы Cloudflare"])
        # Второй круг: шаг раз в две проверки, журнал о шагах молчит.
        seen = []
        for _ in range(6):
            self.tick(now)
            now += 10
            seen.append(self.server.endpoint())
        self.assertEqual(len(set(seen)), 4)
        self.assertEqual(len([line for line in self.logged if "переведён на сервер Cloudflare" in line]), candidates)

    def test_slowdown_has_a_limit(self) -> None:
        # После сорока кругов без ответа шаг всё ещё делается: раз в 16 проверок.
        self.server.handshake_age = None
        state = self.tick(1000)
        state["endpoint"].update({"steps": 12 * 40, "count": 12, "stale_ticks": 0})
        warp.write_state(self.cfg, state)
        before = self.server.endpoint()
        self.ticks(1010, warp.ROTATE_SLOWDOWN_LIMIT - 1, step=10)
        self.assertEqual(self.server.endpoint(), before)
        self.tick(1010 + 10 * warp.ROTATE_SLOWDOWN_LIMIT)
        self.assertNotEqual(self.server.endpoint(), before)

    def test_an_answer_returns_the_rotation_to_its_usual_pace(self) -> None:
        self.server.handshake_age = None
        now = 1000
        for _ in range(14):
            self.tick(now)
            now += 10
        self.server.handshake_age = 20
        state = self.tick(now)
        self.assertEqual((state["endpoint"]["steps"], state["endpoint"]["stale_ticks"]), (0, 0))
        rows = dict((label, value) for label, value, _level in warp.state_rows(self.cfg, state, now))
        self.assertNotIn("Серверы Cloudflare", rows)

    def test_addresses_must_be_addresses(self) -> None:
        document = {**self.document, "endpoint_addresses": ["engage.example"]}
        with self.assertRaises(ValueError):
            warp.Config(document)


class EndpointTests(WarpCase):
    def test_ports_are_tried_in_turn_while_the_handshake_is_missing(self) -> None:
        self.server.handshake_age = None
        seen = []
        for index in range(10):
            self.tick(1000 + index * 30)
            seen.append(self.server.endpoint().rsplit(":", 1)[1])
        # Шаг раз в две проверки, после последнего порта - снова первый; после
        # полного круга без ответа шаг вдвое реже.
        self.assertEqual(seen, ["2408", "500", "500", "1701", "1701", "4500", "4500", "2408", "2408", "2408"])
        self.assertIn(
            f"рукопожатия с Cloudflare нет: туннель WARP переведён на сервер Cloudflare {ENDPOINT_ADDRESS}:500",
            self.logged,
        )

    def test_working_port_is_kept(self) -> None:
        self.server.handshake_age = None
        self.ticks(1000, 2)
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:500")
        self.server.handshake_age = 20
        state = self.ticks(1060, 8)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:500")

    def test_port_is_not_changed_while_the_tunnel_carries_traffic(self) -> None:
        now = self.bring_up()
        self.break_handshake()
        self.ticks(now + 30, 2)
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:2408")

    def test_profile_port_goes_first_even_when_it_is_not_the_usual_one(self) -> None:
        self.assertEqual(warp.endpoint_ports(self.cfg, {"port": 4500}), [4500, 2408, 500, 1701])


class NoticeTests(WarpCase):
    """Сообщения о перебоях WARP: одно в начале периода перебоев, одно в конце, не больше шести за сутки."""

    def stall(self, start: int, seconds: int, step: int = 10) -> dict:
        """Данные через WARP идут с задержкой seconds секунд; состояние после последней проверки."""
        self.server.warp_delay = SLOW
        state = self.ticks(start, seconds // step, step=step)
        self.server.warp_delay = FAST
        return state

    def until_warp(self, moment: int) -> int:
        state = self.tick(moment)
        while state["mode"] != "warp":
            moment += 10
            state = self.tick(moment)
        return moment

    def test_single_short_stall_sends_nothing(self) -> None:
        now = self.bring_up()
        self.stall(now + 10, 240)
        moment = self.until_warp(now + 250)
        self.ticks(moment + 10, 200, step=10)
        self.assertEqual(self.server.notices, [])
        self.assertIsNone(warp.read_state(self.cfg, moment + 2000)["episode"], "период закрыт без сообщений")

    def test_ten_minutes_direct_open_the_period_with_why_what_now_and_what_next(self) -> None:
        now = self.bring_up()
        self.stall(now + 10, 600)
        self.assertEqual(self.server.notices, [])
        self.stall(now + 610, 20)
        self.assertEqual(self.server.notices, [
            "AWG EXIT: WARP работает с перебоями: данные через туннель идут с задержкой в секунды уже 10 мин. "
            "Пока перебои, новые соединения клиентов выходят с собственного адреса сервера; открытые "
            "соединения не обрываются. На WARP трафик возвращается сам после 90 с проверок без задержек: "
            "подробно - exit-warp status."
        ])
        # Итог - после получаса через WARP без перебоев, один раз.
        moment = self.until_warp(now + 630)
        self.ticks(moment + 10, 179, step=10)
        self.assertEqual(len(self.server.notices), 1)
        self.ticks(moment + 1800, 2, step=10)
        self.assertEqual(len(self.server.notices), 2)
        summary = self.server.notices[1]
        self.assertTrue(summary.startswith("AWG EXIT: перебои WARP закончились. Длились 12 мин: трафик уходил на "
                                           "прямой выход 1 раз, напрямую в сумме 12 мин"), summary)
        self.assertTrue(summary.endswith("Сейчас: через WARP 30 мин без перебоев."), summary)

    def test_third_departure_opens_the_period(self) -> None:
        moment = self.bring_up()
        for _ in range(3):
            self.stall(moment + 10, 30)
            moment = self.until_warp(moment + 40) + 300
            self.ticks(moment - 290, 29, step=10)
        notices = self.server.notices
        self.assertEqual(len(notices), 1)
        self.assertRegex(notices[0], r"^AWG EXIT: WARP работает с перебоями: за \d+ мин данные через туннель 3 раза "
                                     r"шли с задержкой в секунды\.")

    def test_reminder_every_six_hours_while_the_period_lasts(self) -> None:
        now = self.bring_up()
        self.stall(now + 10, 7 * 3600, step=60)
        reminders = [text for text in self.server.notices if text.startswith("AWG EXIT: WARP всё ещё с перебоями")]
        self.assertEqual(len(reminders), 1)
        self.assertIn("трафик уходил на прямой выход 1 раз, напрямую в сумме 6 ч", reminders[0])
        self.assertIn("Сейчас трафик идёт напрямую", reminders[0])

    def test_daily_cap_counts_everything_but_setup_messages(self) -> None:
        state = warp.empty_state(self.cfg, 1000)
        for index in range(7):
            warp.queue_notice(self.cfg, state, f"сообщение {index}", 1000 + index)
        self.assertEqual([item["text"] for item in state["notices"]][-1], "сообщение 5",
                         "в очереди не больше четырёх, но в счёт идут все шесть")
        self.assertEqual(state["notices_day"], {"day": "1970-01-01", "count": 6, "dropped": 1})
        self.assertTrue(warp.queue_notice(self.cfg, state, "не настраивается", 1010, kind="setup"))
        self.assertIn("сообщение в Telegram не отправлено: за сутки их уже 6", self.logged)
        # Новые сутки - новый счёт, и первое сообщение говорит о неотправленных вчера.
        self.assertTrue(warp.queue_notice(self.cfg, state, "завтра", 1000 + 86400))
        self.assertEqual(state["notices_day"]["count"], 1)
        self.assertEqual(state["notices"][-1]["text"], (
            "завтра 1970-01-01 не отправлено сообщений сверх 6 за сутки: 1; история переходов - в exit-warp status."
        ))
        self.assertTrue(warp.queue_notice(self.cfg, state, "ещё", 1000 + 86401))
        self.assertEqual(state["notices"][-1]["text"], "ещё")

    def test_hard_departure_does_not_claim_that_connections_survive(self) -> None:
        # Туннель не отвечал: соединения через WARP оборваны сразу (depart).
        state = warp.empty_state(self.cfg, 5000)
        state["sticky"]["ok"] = True
        episode = {"start": 4000, "departures": 1, "from_warp": True, "hard": True, "reason": "нет рукопожатия"}
        text = warp.episode_open_message(self.cfg, state, episode, 5000)
        self.assertIn("соединения, открытые через WARP, оборваны, и приложения открывают их заново напрямую", text)
        self.assertNotIn("открытые соединения не обрываются", text)
        episode["hard"] = False
        self.assertIn("открытые соединения не обрываются", warp.episode_open_message(self.cfg, state, episode, 5000))

    def test_alerts_go_beyond_the_daily_cap_but_not_without_limit(self) -> None:
        state = warp.empty_state(self.cfg, 1000)
        for index in range(6):
            self.assertTrue(warp.queue_notice(self.cfg, state, f"сообщение {index}", 1000 + index))
        self.assertFalse(warp.queue_notice(self.cfg, state, "сводка", 1010))
        for index in range(warp.ALERT_EXTRA):
            self.assertTrue(warp.queue_notice(self.cfg, state, f"важное {index}", 1020 + index, kind="alert"))
        self.assertFalse(warp.queue_notice(self.cfg, state, "ещё важное", 1030, kind="alert"))
        self.assertEqual(state["notices_day"], {"day": "1970-01-01", "count": 9, "dropped": 2})

    def test_nothing_answers_is_reported_even_after_the_daily_cap(self) -> None:
        # Шесть сообщений за сутки уже ушли (частые периоды перебоев). Сообщение
        # «не отвечает ни один протокол» с советом exit-path prefer всё равно уходит,
        # и отметка о нём ставится только тогда.
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        state = warp.empty_state(self.cfg, 5000)
        state["notices_day"] = {"day": warp.utc_day(5000), "count": 6, "dropped": 0}
        warp.declare_nothing_answers(self.cfg, state, 5000)
        self.assertEqual(len(state["notices"]), 1)
        self.assertIn("ни WireGuard, ни MASQUE не отвечают", state["notices"][0]["text"])
        self.assertEqual(warp.read_word(self.cfg.transport_reported_file), "nothing")

    def test_unqueued_transport_event_leaves_no_mark(self) -> None:
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        state = warp.empty_state(self.cfg, 5000)
        state["notices_day"] = {"day": warp.utc_day(5000), "count": 6 + warp.ALERT_EXTRA, "dropped": 0}
        warp.declare_nothing_answers(self.cfg, state, 5000)
        self.assertEqual(state["notices"], [])
        self.assertEqual(warp.read_word(self.cfg.transport_reported_file), "",
                         "не ушедшее сообщение не помечено отправленным: о следующем таком случае сообщат")

    def test_state_is_written_before_sending_and_one_message_goes_per_check(self) -> None:
        now = self.bring_up()
        seen = []
        self.server.on_notify = lambda text: seen.append(
            json.loads((self.dir / "run" / "state.json").read_text(encoding="utf-8"))["checked"]
        )
        state = warp.read_state(self.cfg, now)
        state["notices"] = [{"text": "первое", "at": now}, {"text": "второе", "at": now}]
        warp.write_state(self.cfg, state)
        self.tick(now + 10)
        self.assertEqual((self.server.notices, seen), (["первое"], [now + 10]))
        self.tick(now + 20)
        self.assertEqual(self.server.notices, ["первое", "второе"])
        self.assertEqual(self.server.notify_timeouts, [10, 10])

    def test_period_survives_a_reboot(self) -> None:
        now = self.bring_up()
        self.stall(now + 10, 620)
        self.assertEqual(len(self.server.notices), 1)
        # Перезагрузка: /run пуст, период перебоев и счёт сообщений лежат в /var/lib.
        (self.dir / "run" / "state.json").unlink()
        state = self.stall(now + 1000, 300)
        self.assertIsNotNone(state["episode"])
        self.assertTrue(state["episode"]["opened"])
        self.assertEqual(len(self.server.notices), 1, "о том же периоде заново не сообщается")
        self.assertEqual(state["notices_day"]["count"], 1)

    def test_two_exits_sign_their_messages(self) -> None:
        self.document["server_label"] = "резервный EXIT"
        self.cfg = warp.Config(self.document)
        now = self.bring_up()
        self.stall(now + 10, 620)
        self.assertTrue(self.server.notices[0].endswith("подробно - exit-warp status. Сервер: резервный EXIT."))
        self.assertTrue(warp.transport_line_message(self.cfg, "masque", 0).endswith("Сервер: резервный EXIT."))

    def test_unconfigured_telegram_is_not_an_error(self) -> None:
        self.server.notify_code = 3
        now = self.bring_up()
        state = self.stall(now + 10, 630)
        self.assertEqual(state["notices"], [], "код 3: Telegram не настроен, повторять нечего")

    def test_undelivered_message_is_sent_again_later(self) -> None:
        now = self.bring_up()
        self.server.notify_code = 1
        state = self.stall(now + 10, 630)
        self.assertEqual(len(state["notices"]), 1)
        self.assertEqual(self.server.notices, [])
        self.server.notify_code = 0
        state = self.tick(now + 700)
        self.assertEqual(state["notices"], [])
        self.assertEqual(len(self.server.notices), 1)

    def test_server_without_telegram_sends_nothing(self) -> None:
        self.document["notify_command"] = []
        self.cfg = warp.Config(self.document)
        now = self.bring_up()
        state = self.stall(now + 10, 630)
        self.assertEqual((state["mode"], state["notices"]), ("direct", []))
        self.assertFalse([argv for argv in self.server.calls if argv[0] == NOTIFY])

    def test_every_switch_is_logged(self) -> None:
        now = self.bring_up()
        self.break_handshake()
        self.ticks(now + 10, 2, step=10)
        self.assertTrue(any(line.startswith("зарубежный трафик переведён на прямой выход: последнее рукопожатие")
                            for line in self.logged))
        self.server.handshake_age = 20
        self.until_warp(now + 30)
        self.assertTrue(any(line.startswith("зарубежный трафик снова идёт через WARP: перерыв длился")
                            for line in self.logged))


class ReportTests(WarpCase):
    def report(self, now: int) -> list[str]:
        return list(warp.report_row(self.cfg, warp.read_state(self.cfg, now), now))

    def test_working_warp_is_ok(self) -> None:
        now = self.bring_up()
        self.tick(now + 7200)
        self.assertEqual(
            self.report(now + 7200), ["OK", "выход в интернет: через WARP", "без перерыва 2 ч", ""]
        )

    def test_direct_exit_after_a_failure_is_a_warning_with_the_reason_and_the_time(self) -> None:
        now = self.bring_up(1764842400)
        self.server.trace = "off"
        self.ticks(now + 30, 3)
        status, label, value, hint = self.report(now + 100)
        self.assertEqual((status, label), ("WARN", "выход в интернет: напрямую, WARP не отвечает"))
        self.assertEqual(
            value,
            "с 12-04 10:02 UTC: проверочная страница Cloudflare отвечает warp=off: запрос идёт не через WARP",
        )
        self.assertEqual(hint, "вернётся само; состояние на этом сервере: exit-warp status")

    def test_operator_choice_is_information(self) -> None:
        warp.write_operator(self.cfg, True)
        self.ticks(1764842400, 2)
        status, label, _value, hint = self.report(1764842460)
        self.assertEqual((status, label), ("INFO", "выход в интернет: напрямую, WARP выключен командой exit-warp off"))
        self.assertEqual(hint, "включить на этом сервере: exit-warp on")

    def test_missing_registration_is_a_warning(self) -> None:
        self.profile_path.unlink()
        self.tick(1000)
        status, label, value, hint = self.report(1010)
        self.assertEqual((status, label), ("WARN", "выход в интернет: напрямую, сервер не зарегистрирован в WARP"))
        self.assertIn("сервер не зарегистрирован в Cloudflare WARP", value)
        self.assertEqual(hint, "повторить регистрацию: kalimera-deploy --resume на ENTRY")

    def test_watchdog_that_does_not_run_is_a_warning(self) -> None:
        status, label, value, hint = self.report(1000)
        self.assertEqual((status, label, value), ("WARN", "выход в интернет: состояние неизвестно",
                                                  "сторож WARP ещё не выполнял проверку"))
        now = self.bring_up()
        status, _label, value, hint = self.report(now + 600)
        self.assertEqual((status, value), ("WARN", "сторож WARP не выполнял проверку последние три минуты и дольше"))
        self.assertIn("kalimera-exit-warp.timer", hint)

    def test_row_goes_out_with_the_unit_separator(self) -> None:
        now = self.bring_up()
        (self.dir / "config.json").write_text(json.dumps(self.document), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(warp.time, "time", return_value=now + 10):
            code = warp.main(["status", "--report"], self.dir / "config.json")
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue(), "OK\x1fвыход в интернет: через WARP\x1fбез перерыва 10 с\x1f\n")


class ScreenTests(WarpCase):
    def state(self, now: int) -> dict:
        return warp.read_state(self.cfg, now)

    def test_plain_status_has_no_control_characters_and_names_the_exit(self) -> None:
        now = self.bring_up()
        lines = warp.status_lines(self.cfg, self.state(now + 5), now + 5)
        text = "\n".join(lines)
        self.assertNotIn("\x1b", text)
        self.assertEqual(lines[0], "Выход в интернет: через WARP · 5 с")
        self.assertIn("Проверка, рукопожатие: 20 с назад", text)
        self.assertIn("Проверка, страница Cloudflare: warp=on", text)
        self.assertIn("Проверка, адреса вне Cloudflare: через WARP отвечают 3 из 3, нужно 2", text)
        self.assertIn("трафик самого сервера - всегда напрямую", text)

    def test_terminal_screen_has_sections_and_the_summary_at_the_bottom(self) -> None:
        now = self.bring_up()
        self.server.warp_answers = 0
        self.ticks(now + 30, 3)
        ui = warp.KalimeraUi(io.StringIO(), fancy=True, width=96)
        lines = warp.status_screen(self.cfg, self.state(now + 100), now + 100, ui)
        plain = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in lines]
        text = "\n".join(plain)
        self.assertTrue(plain[0].startswith("KalimeraWG · выход через WARP"))
        order = [text.index(title) for title in ("▌ СОСТОЯНИЕ", "▌ ПРОВЕРКИ", "▌ ПОСЛЕДНИЕ ПЕРЕКЛЮЧЕНИЯ", "┌")]
        self.assertEqual(order, sorted(order))
        self.assertIn("WARN  exit-warp: выход в интернет: напрямую, WARP не отвечает", text)
        self.assertRegex(text, r"Возврат на WARP +сам, после 90 с проверок без задержек: накоплено 0 с;")
        self.assertRegex(text, r"Срок проверки +90 с: обычный срок; за час уходов с WARP: 1")
        self.assertRegex(text, r"Связь сервера +● напрямую те же адреса отвечают")
        self.assertTrue(plain[-1].startswith("└"))
        for line in plain:
            self.assertLessEqual(len(line), 96, line)

    def test_status_while_direct_explains_the_return_and_the_connections(self) -> None:
        # Строка о переводе прямых соединений есть, только когда перевод включён.
        self.document["direct_linger_seconds"] = 900
        self.cfg = warp.Config(self.document)
        now = self.bring_up()
        self.server.warp_delay = SLOW
        state = self.ticks(now + 10, 2, step=10)
        rows = {label: (value, level) for label, value, level in warp.state_rows(self.cfg, state, now + 20)}
        self.assertTrue(rows["Причина"][0].startswith("через WARP данные идут с задержкой"))
        self.assertEqual(rows["Соединения через WARP"][0], (
            f"остаются до {warp.format_time(now + 140)}, затем обрываются, если перебой продолжается"
        ))
        self.assertRegex(rows["Качество WARP"][0], r"^\d+ из 100 · за минуту быстрые \d+ из \d+ проверок")
        self.assertEqual(rows["Соединения клиентов"], ("каждое остаётся на своём пути при переключении", ""))
        self.assertEqual(rows["Перебои"][1], "WARN")
        self.assertIn("уходов с WARP 1", rows["Перебои"][0])
        # На WARP: порог ухода и время, когда оставшиеся напрямую переходят на WARP.
        self.server.warp_delay = FAST
        moment = now + 30
        while state["mode"] != "warp":
            state = self.tick(moment)
            moment += 10
        rows = {label: (value, level) for label, value, level in warp.state_rows(self.cfg, state, moment)}
        self.assertEqual(rows["Уход с WARP"][0], "если качество упадёт ниже 55 или туннель перестанет отвечать")
        self.assertIn("оставшиеся напрямую переводятся на WARP в", rows["Соединения клиентов"][0])
        # Число соединений по путям - только у root.
        self.server.connections = {WARP_MARK: 3, DIRECT_MARK: 1}
        with mock.patch.object(warp.os, "geteuid", return_value=0):
            counts = warp.connection_counts(self.cfg, state)
        self.assertEqual(counts, {"warp": 3, "direct": 1})
        rows = {label: value for label, value, _level in warp.state_rows(self.cfg, state, moment, counts)}
        self.assertTrue(rows["Соединения клиентов"].startswith("через WARP 3 · напрямую 1: каждое остаётся"))
        with mock.patch.object(warp.os, "geteuid", return_value=1000):
            self.assertIsNone(warp.connection_counts(self.cfg, state))

    def test_screen_differs_from_plain_elements_only_by_colour(self) -> None:
        now = self.bring_up()
        fancy = warp.status_screen(self.cfg, self.state(now), now, warp.KalimeraUi(io.StringIO(), fancy=True, width=90))
        plain = warp.status_screen(self.cfg, self.state(now), now, warp.KalimeraUi(io.StringIO(), fancy=False, width=90))
        self.assertIn("\x1b[", "\n".join(fancy))
        self.assertNotIn("\x1b[", "\n".join(plain))
        self.assertIn("OK  exit-warp: выход в интернет: через WARP", "\n".join(plain))

    def test_setup_problem_replaces_the_checks(self) -> None:
        self.server.module = False
        self.tick(1000)
        rows = warp.check_rows(self.cfg, self.state(1000))
        self.assertEqual(rows, [("Туннель", "интерфейс kwarp не создаётся: модуль ядра wireguard недоступен", "FAIL")])


class CommandLineTests(WarpCase):
    def call(self, *arguments: str, root: bool = True, style: str = "plain") -> tuple[int, str, str]:
        config = self.dir / "config.json"
        config.write_text(json.dumps(self.document), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        self.server.now = 1000
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(warp.os, "geteuid", return_value=0 if root else 1000), \
                mock.patch.object(warp.time, "time", return_value=1000), \
                mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": style}):
            try:
                code = warp.main(list(arguments), config)
            except SystemExit as error:
                code = int(error.code or 0)
        return code, out.getvalue(), err.getvalue()

    def test_status_is_the_default_and_needs_no_root(self) -> None:
        code, text, _ = self.call(root=False)
        self.assertEqual(code, 0)
        self.assertIn("Выход в интернет: напрямую, WARP включается после запуска", text)
        self.assertIn("сторож WARP ещё не выполнял проверку", text)
        code, text, _ = self.call("status", "--json", root=False)
        self.assertEqual(json.loads(text)["operator"], "auto")
        self.assertEqual(json.loads(text)["transport_pin"], "auto")

    def test_changing_commands_need_root(self) -> None:
        for command in (("tick",), ("down",), ("check",), ("on",), ("off",), ("transport", "wireguard")):
            code, _out, err = self.call(*command, root=False)
            self.assertEqual((code, err), (2, "Команда меняет маршрутизацию и требует прав root.\n"), command)
        self.assertEqual(self.server.calls, [])
        self.assertFalse((self.dir / "lib" / "transport-pin").exists())

    def test_transport_command_goes_through_the_command_line(self) -> None:
        code, text, _ = self.call("transport", "wireguard")
        self.assertEqual(code, 0)
        self.assertIn("Протокол WARP закреплён: WireGuard.", text)
        self.assertEqual((self.dir / "lib" / "transport-pin").read_text(encoding="utf-8"), "wireguard\n")
        self.assertEqual(json.loads(self.call("status", "--json")[1])["transport_pin"], "wireguard")
        code, text, _ = self.call("transport", "auto")
        self.assertEqual(code, 0)
        self.assertFalse((self.dir / "lib" / "transport-pin").exists())
        # Без MASQUE на сервере закрепить его нельзя; чужие слова отклоняет argparse.
        self.assertEqual(self.call("transport", "masque")[0], 1)
        for arguments in (("transport",), ("transport", "other"), ("transport", "masque", "auto")):
            self.assertEqual(self.call(*arguments)[0], 2, arguments)

    def test_tick_and_operator_commands_work_through_the_command_line(self) -> None:
        self.assertEqual(self.call("tick")[0], 0)
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)
        code, text, _ = self.call("off")
        self.assertEqual(code, 0)
        self.assertIn("Выход через WARP выключен", text)
        self.assertEqual(json.loads(self.call("status", "--json")[1])["operator"], "off")
        self.assertEqual(self.call("on")[0], 0)
        self.assertEqual(self.call("down")[0], 0)
        self.assertEqual(self.server.rules, SYSTEM_RULES)

    def test_check_prints_every_result_and_changes_nothing(self) -> None:
        self.call("tick")
        self.server.calls.clear()
        code, text, _ = self.call("check")
        self.assertEqual(code, 0)
        self.assertEqual(
            text,
            "OK\tРукопожатие: 20 с назад\n"
            f"INFO\tСервер Cloudflare: {ENDPOINT_ADDRESS}:2408 · отправлено 15.2 КБ, получено 9.0 КБ\n"
            "OK\tАдреса вне Cloudflare: через WARP отвечают 3 из 3, нужно 2 · TLS 0.05 с, 0.05 с, 0.05 с\n"
            "OK\tСтраница Cloudflare: warp=on\n"
            "OK\tКачество проверки: 100 из 100 (быстро, быстро, быстро): без задержки\n"
            "INFO\tКачество WARP: 29 из 100 по проверкам сторожа\n"
            "Туннель WARP исправен.\n",
        )
        self.assertEqual(self.server.changes(), [])
        self.server.trace = "off"
        code, text, _ = self.call("check")
        self.assertEqual(code, 1)
        self.assertIn("FAIL\tСтраница Cloudflare: warp=off\n", text)
        self.assertIn("FAIL\tКачество проверки: 0 из 100 (быстро, быстро, быстро): туннель не отвечает\n", text)
        self.assertIn("OK\tСвязь сервера: напрямую те же адреса отвечают\n", text)
        self.server.trace = "on"
        # Качество - по двум лучшим адресам из трёх: (1 + 0,5) / 2.
        self.server.tls_outcome = [SLOW, 1.5, FAST]
        code, text, _ = self.call("check")
        self.assertIn("OK\tКачество проверки: 75 из 100 (медленно, с задержкой, быстро): без задержки\n", text)
        # Задержка входит в оценку средним весом всех трёх: (0 + 0,5 + 0,5) / 3.
        self.server.tls_outcome = [SLOW, 1.5, 1.5]
        code, text, _ = self.call("check")
        self.assertIn(
            "FAIL\tКачество проверки: 33 из 100 (медленно, с задержкой, с задержкой): считается задержкой\n", text
        )
        code, text, _ = self.call("check", style="fancy")
        self.assertIn("\x1b[", text)
        text = re.sub(r"\x1b\[[0-9;]*m", "", text)
        self.assertIn("▌ ПРОВЕРКИ", text)

    def test_json_keeps_every_old_key_and_adds_the_decision(self) -> None:
        for _ in range(3):
            self.call("tick")
        document = json.loads(self.call("status", "--json", root=False)[1])
        state = document["state"]
        for key in ("mode", "since", "reason", "fail", "healthy_since", "recover_seconds", "last_fallback",
                    "checked", "checks", "transport", "degraded", "degraded_both", "masque_reason", "nothing_answers"):
            self.assertIn(key, state)
        self.assertIsNone(state["degraded_both"])
        self.assertEqual(state["recover_seconds"], 60)
        self.assertEqual((document["logic"], document["hold"], document["hold_reason"]), (2, 60, "start"))
        for key in ("quality", "credit", "penalty", "connections"):
            self.assertIn(key, document)
        self.assertIsNone(document["connections"], "без root соединения не считаются")
        for key in ("quality", "credit", "penalty", "lulls", "samples", "sticky", "episode", "backoff", "redial",
                    "drain_until", "linger_at", "logic_error"):
            self.assertIn(key, state)

    def test_check_without_a_tunnel_says_so(self) -> None:
        code, text, _ = self.call("check")
        self.assertEqual((code, text), (1, "Проверять нечего: интерфейса kwarp нет. Его создаёт очередная проверка сторожа.\n"))
        self.profile_path.unlink()
        code, text, _ = self.call("check")
        self.assertEqual((code, text), (1, "Проверять нечего: сервер не зарегистрирован в Cloudflare WARP.\n"))

    def test_internal_and_unknown_arguments(self) -> None:
        self.assertEqual(self.call("--config", "x")[0], 2)
        self.assertEqual(self.call("status", "--unknown")[0], 2)
        config = self.dir / "config.json"
        config.write_text("{}", encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(warp.main(["status"], config), 2)
        self.assertIn("Настройки сторожа WARP не читаются", err.getvalue())

    def test_bad_settings_are_refused(self) -> None:
        for key, value in (("probe_quorum", 4), ("interface", "bad name"), ("fail_threshold", 0), ("listen_port", 0),
                           ("quality_leave", 90), ("quality_return", 101), ("probe_good", 3), ("hold_base", 0),
                           ("hold_max", 4000), ("redial_schedule", [300, 120]), ("redial_schedule", []),
                           ("rule_priority", 2), ("rule_priority", 4), ("bypass_dscp", 64), ("bypass_dscp", -1),
                           ("service_addresses", ["exit.example.invalid"]),
                           ("lull_factor", 0.5), ("transport_backoff_seconds", 9000),
                           ("notice_daily_cap", 0), ("drain_seconds", -1)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                warp.Config({**self.document, key: value})

class TraceTests(unittest.TestCase):
    def test_only_the_warp_line_counts(self) -> None:
        self.assertEqual(warp.trace_value("HTTP/1.1 200 OK\r\n\r\nfl=1\nwarp=on\ngateway=off\n"), "on")
        self.assertEqual(warp.trace_value("ip=192.0.2.1\nwarp=plus\r\n"), "plus")
        self.assertEqual(warp.trace_value("ip=192.0.2.1\nwarp=off\n"), "off")
        self.assertEqual(warp.trace_value("x-warp=on\n"), "")
        self.assertEqual(warp.trace_value(None), "")

    def test_trace_is_fetched_with_certificate_verification_through_the_interface(self) -> None:
        source = PROGRAM.read_text(encoding="utf-8")
        body = source[source.index("def fetch_trace("):source.index("def trace_value(")]
        self.assertIn("ssl.create_default_context()", body)
        self.assertIn("SO_BINDTODEVICE", body)
        self.assertIn("server_hostname=host", body)
        # Без проверки сертификата - только TLS-проверка задержки: ей важно, что
        # данные прошли, а не кто ответил. Ответ страницы warp=on проверяется всегда.
        probe = source[source.index("def tls_probe("):source.index("def fetch_trace(")]
        rest = source.replace(probe, "")
        for forbidden in ("CERT_NONE", "check_hostname = False", "_create_unverified_context"):
            self.assertNotIn(forbidden, body)
            self.assertNotIn(forbidden, rest)
        self.assertIn("CERT_NONE", probe)
        self.assertIn("SO_BINDTODEVICE", probe)

    def test_endpoint_name_is_resolved_to_ipv4_only(self) -> None:
        self.assertEqual(warp.resolve_ipv4("203.0.113.9"), "203.0.113.9")
        answer = [(warp.socket.AF_INET, warp.socket.SOCK_DGRAM, 17, "", ("203.0.113.7", 0))]
        with mock.patch.object(warp.socket, "getaddrinfo", return_value=answer) as lookup:
            self.assertEqual(warp.resolve_ipv4(ENDPOINT_HOST), "203.0.113.7")
        self.assertEqual(lookup.call_args.args[2], warp.socket.AF_INET)
        with mock.patch.object(warp.socket, "getaddrinfo", side_effect=warp.socket.gaierror("нет имени")):
            self.assertEqual(warp.resolve_ipv4(ENDPOINT_HOST), "")

    def test_unreachable_address_gives_no_answer(self) -> None:
        # Привязка к несуществующему интерфейсу отказывает сразу, без сети.
        self.assertIsNone(warp.fetch_trace("kwarp-none", "192.0.2.1", 0.2))
        self.assertFalse(warp.tcp_connect("kwarp-none", "192.0.2.1", 443, 0.2))
        self.assertIsNone(warp.tls_probe("kwarp-none", "192.0.2.1", 443, 0.2))


# --- Запасной протокол WARP: MASQUE ---


class MasqueCase(WarpCase):
    """EXIT, на котором установлены программа usque, её регистрация и служба.

    Круг WireGuard в этих тестах - 8 проверок: один адрес на четырёх портах, шаг
    раз в две проверки.
    """

    ROUND = 8
    GIVE_UP = 900
    RETRY = 21600

    def setUp(self) -> None:
        super().setUp()
        self.usque = self.dir / "libexec" / "usque"
        self.usque.parent.mkdir()
        self.usque.write_text("#!/bin/false\n", encoding="utf-8")
        self.usque_config = self.profile_path.parent / "usque.json"
        self.usque_config.write_text(
            json.dumps({
                "private_key": "MASQUE-PRIVATE-KEY", "endpoint_v4": MASQUE_ENDPOINT, "endpoint_v6": "2001:db8::77",
                "endpoint_pub_key": "-----BEGIN PUBLIC KEY-----", "license": "MASQUE-LICENSE", "id": "device",
                "access_token": "MASQUE-ACCESS-TOKEN", "ipv4": "172.16.0.2", "ipv6": "2001:db8::2",
            }),
            encoding="utf-8",
        )
        self.unit_dir = self.dir / "units"
        self.unit_dir.mkdir()
        (self.unit_dir / MASQUE_UNIT).write_text("[Service]\n", encoding="utf-8")
        self.document["masque"] = {
            "enabled": True, "binary": str(self.usque), "config": str(self.usque_config),
            "unit": MASQUE_UNIT, "unit_dir": str(self.unit_dir), "port": 443,
            "retry_wireguard_seconds": self.RETRY,
        }
        self.cfg = warp.Config(self.document)

    def run_until(self, start: int, wanted, limit: int = 2000, step: int = 30) -> tuple[int, dict]:
        """Проверять раз в step секунд, пока состояние не станет нужным; время и состояние."""
        moment = start
        for _ in range(limit):
            state = self.tick(moment)
            if wanted(state):
                return moment, state
            moment += step
        raise AssertionError("состояние так и не наступило")

    def silent_wireguard(self, start: int = 1000) -> int:
        """WireGuard не отвечает: сторож переходит на MASQUE. Возвращает время перехода."""
        self.server.handshake_age = None
        moment, _state = self.run_until(start, lambda state: state["transport"] == "masque")
        return moment

    def nothing_answers(self, start: int = 1000) -> int:
        """Не отвечают оба протокола. Возвращает время, когда сторож это установил и вернулся на MASQUE."""
        self.server.masque_works = False
        moment = self.silent_wireguard(start)
        moment, _state = self.run_until(
            moment + 30, lambda state: state["nothing_answers"] and state["transport"] == "masque"
        )
        return moment

    def notices_about(self, phrase: str) -> list[str]:
        return [text for text in self.server.notices if phrase in text]

    def marker(self, name: str) -> str:
        path = self.dir / "lib" / name
        return path.read_text(encoding="utf-8") if path.exists() else ""


class MasqueSwitchTests(MasqueCase):
    def test_silent_wireguard_gives_way_to_masque_after_the_trial_time(self) -> None:
        self.server.handshake_age = None
        state = self.ticks(1000, 2)
        self.assertEqual(state["mode"], "direct")
        state = self.ticks(1060, 9)
        self.assertEqual(state["transport"], "wireguard", "пять минут на прямом выходе ещё не прошли")
        self.assertEqual(self.server.service, "inactive")
        self.assertFalse([argv for argv in self.server.calls if argv[:2] == ["systemctl", "start"]])
        state = self.tick(1330)
        self.assertEqual(state["transport"], "masque")
        self.assertEqual(
            (state["wireguard_silent"], state["masque_silent"], state["nothing_answers"]), (True, False, False)
        )
        self.assertEqual((state["wireguard_tried"], state["masque_reason"]), (1330, "silent"))
        self.assertEqual(state["backoff"]["wireguard"], {"until": 1330 + 1200, "len": 2400, "answered": False})
        # Следующая проверка убирает интерфейс WireGuard и запускает службу.
        self.tick(1360)
        self.assertEqual(self.server.service, "active")
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "tun")
        self.assertIn(["systemctl", "start", "--no-block", MASQUE_UNIT], self.server.calls)
        self.assertEqual(self.notices_about("MASQUE"), [], "о смене протокола сообщает итог периода")

    def test_healthy_masque_takes_the_traffic_with_the_same_rules_and_firewall(self) -> None:
        moment = self.silent_wireguard()
        moment, state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        self.assertEqual(state["transport"], "masque")
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)
        self.assertEqual(self.server.firewall, FIREWALL)
        self.assertEqual(self.server.routes, {str(TABLE): [f"default dev {IFACE} scope link"]})
        self.assertEqual(self.marker("transport"), "masque\n")
        self.assertEqual(
            (state["wireguard_silent"], state["masque_silent"], state["nothing_answers"]), (False, False, False)
        )
        # Свежий туннель другого протокола: обычный срок, без чужого штрафа.
        self.assertEqual(state["recover_seconds"], 90)
        self.assertEqual(state["penalty"]["masque"], 0)

    def test_rules_routes_and_firewall_do_not_depend_on_the_transport(self) -> None:
        def network() -> str:
            return json.dumps(
                [self.server.own_rules(), sorted(self.server.firewall.items()), self.server.routes], sort_keys=True
            )

        now = self.bring_up()
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")
        wireguard = network()
        # WireGuard замолчал: тот же сервер переходит на MASQUE.
        moment = self.silent_wireguard(now + 30)
        self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "tun")
        self.assertEqual(network(), wireguard)

    def test_masque_tunnel_never_carries_the_traffic_of_the_server_itself(self) -> None:
        moment = self.silent_wireguard()
        self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        # assert_own_traffic_stays_direct выполнялась после каждой проверки; здесь
        # то же названо явно для туннеля MASQUE.
        selectors = [rule[1][0] for rule in self.server.own_rules() if str(TABLE) in rule[1]]
        self.assertEqual(selectors, ["fwmark", "oif", "iif", "uidrange"])
        for argv in self.server.calls:
            if "fwmark" in argv:
                self.assertEqual(argv[:4], ["ip", "-4", "rule", "add"])
                self.assertIn((int(argv[5]), argv[6:]), STICKY)
            if argv[:4] == ["ip", "-4", "route", "replace"]:
                self.assertEqual(argv[-2:], ["table", str(TABLE)])

    def stays_on_wireguard(self) -> None:
        self.server.handshake_age = None
        state = self.ticks(1000, self.ROUND * 3)
        self.assertEqual(state["transport"], "wireguard")
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")
        self.assertFalse([argv for argv in self.server.calls if argv[:2] == ["systemctl", "start"]])
        self.assertEqual(self.notices_about("MASQUE"), [])
        # Как и раньше, перебор серверов замедляется, и состояние об этом говорит.
        rows = dict((label, value) for label, value, _level in warp.state_rows(self.cfg, state, 2000))
        self.assertIn("ни один из 4 не ответил на рукопожатие", rows["Серверы Cloudflare"])
        self.assertEqual(rows["Протокол WARP"], "WireGuard")

    def test_wireguard_stays_without_the_program(self) -> None:
        self.usque.unlink()
        self.stays_on_wireguard()

    def test_wireguard_stays_without_the_registration(self) -> None:
        self.usque_config.unlink()
        self.stays_on_wireguard()

    def test_wireguard_stays_without_the_service(self) -> None:
        (self.unit_dir / MASQUE_UNIT).unlink()
        self.stays_on_wireguard()

    def test_wireguard_stays_when_masque_is_turned_off_in_the_settings(self) -> None:
        self.document["masque"]["enabled"] = False
        self.cfg = warp.Config(self.document)
        self.stays_on_wireguard()
        # Служба установлена, но выключена в настройках: сторож только убеждается,
        # что она не работает, и не запускает её.
        self.assertFalse([argv for argv in self.server.calls if argv[:2] == ["systemctl", "start"]])
        self.assertFalse([argv for argv in self.server.calls if argv[:2] == ["systemctl", "stop"]])

    def test_server_without_masque_settings_never_touches_the_service(self) -> None:
        del self.document["masque"]
        self.cfg = warp.Config(self.document)
        self.server.handshake_age = None
        self.ticks(1000, self.ROUND * 2)
        self.assertFalse([argv for argv in self.server.calls if argv[0] == "systemctl"])

    def test_working_transport_is_remembered_across_a_reboot(self) -> None:
        moment = self.silent_wireguard()
        moment, _state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        # Перезагрузка: /run пуст, службы, интерфейса и правил нет.
        (self.dir / "run" / "state.json").unlink()
        self.server.interfaces.clear()
        self.server.service = "inactive"
        self.server.rules = list(SYSTEM_RULES)
        self.server.routes.clear()
        self.server.firewall.clear()
        self.server.calls.clear()
        state = self.tick(moment + 600)
        self.assertEqual((state["mode"], state["transport"]), ("starting", "masque"))
        self.assertEqual(self.server.service, "active")
        self.assertEqual(self.server.wireguard_links_created(), 0, "после перезагрузки WireGuard не пробуют")
        moment, state = self.run_until(moment + 610, lambda state: state["mode"] == "warp", step=10)
        self.assertEqual(state["transport"], "masque")
        self.assertEqual(self.server.wireguard_links_created(), 0)
        self.assertEqual(self.marker("transport"), "masque\n")

    def test_remembered_transport_is_only_the_one_that_carried_traffic(self) -> None:
        # MASQUE включён, но трафик через него не пошёл: запоминать нечего.
        self.server.masque_works = False
        moment = self.silent_wireguard()
        self.ticks(moment + 30, 5)
        self.assertEqual(self.marker("transport"), "")
        (self.dir / "run" / "state.json").unlink()
        self.assertEqual(self.tick(moment + 600)["transport"], "wireguard")

    def test_unknown_word_in_the_transport_file_means_wireguard(self) -> None:
        (self.dir / "lib").mkdir()
        (self.dir / "lib" / "transport").write_text("quic\n", encoding="utf-8")
        self.assertEqual(self.tick(1000)["transport"], "wireguard")

    def test_remembered_masque_that_was_uninstalled_falls_back_to_wireguard(self) -> None:
        (self.dir / "lib").mkdir()
        (self.dir / "lib" / "transport").write_text("masque\n", encoding="utf-8")
        self.usque.unlink()
        state = self.ticks(1000, 7, step=10)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "wireguard"))
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")

    def test_server_without_uplink_does_not_count_a_wireguard_round(self) -> None:
        # Обрыв связи у самого сервера: молчание Cloudflare ничего не значит.
        self.server.handshake_age = None
        self.server.direct_answers = 0
        state = self.ticks(1000, self.ROUND * 3)
        self.assertEqual((state["mode"], state["transport"], state["endpoint"]["steps"]), ("starting", "wireguard", 0))
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:2408")
        self.server.direct_answers = 3
        back = 1000 + 30 * self.ROUND * 3
        moment, state = self.run_until(back, lambda state: state["transport"] == "masque")
        # Связь вернулась: две проверки до прямого выхода, затем пять минут до пробы MASQUE.
        self.assertLessEqual(moment - back, 30 + 300 + 30)

class MasqueGiveUpTests(MasqueCase):
    """MASQUE не отвечает: проба WireGuard; не отвечают оба - MASQUE и редкие попытки WireGuard."""

    def start_on_masque(self) -> None:
        """Сервер, на котором в прошлый раз работал MASQUE."""
        (self.dir / "lib").mkdir(exist_ok=True)
        (self.dir / "lib" / "transport").write_text("masque\n", encoding="utf-8")
        self.server.handshake_age = None
        self.server.masque_works = False

    def test_unhealthy_masque_gives_way_to_wireguard_and_comes_back_after_its_backoff(self) -> None:
        self.start_on_masque()
        state = self.ticks(1000, 11)
        self.assertEqual(state["transport"], "masque", "пять минут на прямом выходе ещё не прошли")
        self.assertEqual(self.server.wireguard_links_created(), 0)
        state = self.tick(1330)
        self.assertEqual((state["transport"], state["masque_silent"]), ("wireguard", True))
        self.assertFalse(state["nothing_answers"], "WireGuard ещё не пробовали")
        # Следующая проверка останавливает службу и заменяет интерфейс usque интерфейсом WireGuard.
        self.tick(1360)
        self.assertEqual(self.server.service, "inactive")
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")
        self.assertIn(["systemctl", "stop", MASQUE_UNIT], self.server.calls)
        # MASQUE отложен на 20 минут; WireGuard тоже молчит - потом снова MASQUE,
        # и тогда уже известно, что не отвечают оба.
        moment, state = self.run_until(1390, lambda state: state["transport"] == "masque")
        self.assertEqual(moment, 1330 + 1200)
        self.assertTrue(state["nothing_answers"])
        self.tick(moment + 30)
        self.assertEqual(self.server.service, "active")

    def test_time_without_uplink_is_not_counted_against_masque(self) -> None:
        self.start_on_masque()
        self.server.direct_answers = 0
        state = self.ticks(1000, 60)
        self.assertEqual((state["mode"], state["transport"], state["masque_silent"]), ("starting", "masque", False))
        self.server.direct_answers = 3
        state = self.ticks(2800, 11)
        self.assertEqual(state["transport"], "masque", "срок считается с возвращения связи")
        moment, _state = self.run_until(3130, lambda state: state["transport"] == "wireguard")
        self.assertLessEqual(moment, 2830 + 300 + 30)

    def test_offline_checks_pause_the_trial_clock(self) -> None:
        self.start_on_masque()
        state = self.ticks(1000, 5)
        self.assertEqual(state["mode"], "direct")
        since = state["attempt_since"]
        self.server.direct_answers = 0
        state = self.ticks(1150, 20)
        self.assertEqual(state["attempt_since"], since + 600, "двадцать проверок без связи - 600 секунд паузы")
        self.server.direct_answers = 3
        moment, _state = self.run_until(1750, lambda state: state["transport"] == "wireguard")
        self.assertEqual(moment, since + 600 + 300)

    def test_healthy_masque_is_not_left_for_a_silent_wireguard(self) -> None:
        # Раньше сторож с исправного MASQUE не уходил никогда. Теперь он
        # проверяет WireGuard в стороне (MasqueReturnTests), но пока тот молчит,
        # трафик и служба MASQUE остаются как были.
        moment = self.silent_wireguard()
        moment, _state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        self.server.calls.clear()
        state = self.ticks(moment + 600, 40, step=600)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "tun")
        for argv in self.server.changes():
            # Меняется только служебный интерфейс проверки, его таблица и правило.
            self.assertTrue(
                RETURN_IFACE in argv or str(RETURN_TABLE) in argv or str(PRIORITY + 4) in argv
                or (argv[0] == "wg" and argv[2] == RETURN_IFACE),
                argv,
            )
        self.assertEqual(self.server.masque_restarts, 0)

    def test_failure_after_days_of_work_gets_the_whole_trial_time(self) -> None:
        moment = self.silent_wireguard()
        moment, _state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        healthy = moment + 3 * 86400
        self.tick(healthy)
        self.server.masque_works = False
        state = self.ticks(healthy + 30, 2)
        self.assertEqual((state["mode"], state["transport"]), ("direct", "masque"))
        left, _state = self.run_until(healthy + 90, lambda state: state["transport"] == "wireguard")
        self.assertEqual(left, healthy + 60 + 300)

    def test_both_silent_is_declared_once_and_wireguard_is_then_tried_rarely(self) -> None:
        declared = self.nothing_answers()
        state = warp.read_state(self.cfg, declared)
        self.assertEqual((state["transport"], state["nothing_answers"]), ("masque", True))
        self.assertEqual(self.notices_about("ни WireGuard, ни MASQUE не отвечают"), [
            "AWG EXIT: ни WireGuard, ни MASQUE не отвечают: зарубежный трафик этого сервера выходит с его "
            "собственного адреса. Сторож продолжает попытки: MASQUE - постоянно, WireGuard - раз в 6 ч."
        ])
        tried = state["wireguard_tried"]
        self.server.calls.clear()
        # До срока сторож остаётся на MASQUE, сколько бы тот ни молчал.
        state = self.ticks(declared + 600, (tried + self.RETRY - declared) // 600 - 1, step=600)
        self.assertEqual(state["transport"], "masque")
        self.assertEqual(self.server.wireguard_links_created(), 0)
        moment, state = self.run_until(tried + self.RETRY, lambda state: state["transport"] == "wireguard")
        self.assertLessEqual(moment - (tried + self.RETRY), 30)
        # WireGuard снова без ответа: обратно на MASQUE, срок отсчитывается заново.
        moment, state = self.run_until(moment + 30, lambda state: state["transport"] == "masque")
        self.assertEqual(state["wireguard_tried"], moment)
        state = self.ticks(moment + 600, 20, step=600)
        self.assertEqual(state["transport"], "masque")
        # Сообщение о том, что не отвечает ничего, было одно.
        self.assertEqual(len(self.notices_about("ни WireGuard, ни MASQUE не отвечают")), 1)
        self.assertEqual(self.marker("transport-reported"), "nothing\n")

    def test_both_silent_starting_from_masque_is_declared_without_the_masque_notice(self) -> None:
        self.start_on_masque()
        self.run_until(1000, lambda state: state["nothing_answers"])
        self.assertEqual(len(self.notices_about("ни WireGuard, ни MASQUE не отвечают")), 1)
        self.assertEqual(self.notices_about("включён второй протокол"), [])

    def test_switching_transports_does_not_repeat_messages(self) -> None:
        declared = self.nothing_answers()
        self.ticks(declared + 600, 80, step=600)
        self.assertEqual(len(self.notices_about("ни WireGuard, ни MASQUE не отвечают")), 1)
        self.assertEqual(len(self.notices_about("выход через WARP не включается")), 1)
        self.assertEqual([event["to"] for event in self.events()], ["direct"])

    def test_nothing_is_reported_again_after_a_reboot(self) -> None:
        declared = self.nothing_answers()
        sent = len(self.server.notices)
        (self.dir / "run" / "state.json").unlink()
        self.server.interfaces.clear()
        self.server.service = "inactive"
        self.server.rules = list(SYSTEM_RULES)
        self.server.routes.clear()
        self.server.firewall.clear()
        moment, state = self.run_until(declared + 3000, lambda state: state["nothing_answers"])
        # Период перебоев продолжается: он лежит в /var/lib, о нём уже сообщено.
        self.assertEqual(len(self.server.notices), sent)

    def test_success_clears_the_flag_and_the_next_case_is_reported_again(self) -> None:
        declared = self.nothing_answers()
        self.server.masque_works = True
        moment, state = self.run_until(declared + 30, lambda state: state["mode"] == "warp")
        self.assertEqual(
            (state["transport"], state["wireguard_silent"], state["masque_silent"], state["nothing_answers"]),
            ("masque", False, False, False),
        )
        self.assertEqual(self.marker("transport"), "masque\n")
        self.assertEqual(self.marker("transport-reported"), "masque\n")
        rows = dict((label, value) for label, value, _level in warp.state_rows(self.cfg, state, moment))
        self.assertEqual(rows["Протокол WARP"], "MASQUE, запасной: WireGuard не отвечает")
        # Оба протокола замолчали снова: это новый случай.
        self.server.masque_works = False
        self.run_until(moment + 30, lambda state: state["nothing_answers"])
        self.assertEqual(len(self.notices_about("ни WireGuard, ни MASQUE не отвечают")), 2)
        self.assertEqual(self.notices_about("включён второй протокол"), [])

    def test_wireguard_that_answers_again_takes_the_traffic_back(self) -> None:
        declared = self.nothing_answers()
        state = warp.read_state(self.cfg, declared)
        moment, _state = self.run_until(
            state["wireguard_tried"] + self.RETRY - 600, lambda state: state["transport"] == "wireguard", step=600
        )
        self.server.handshake_age = 20
        moment, state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        self.assertEqual((state["transport"], state["nothing_answers"]), ("wireguard", False))
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")
        self.assertEqual(self.server.service, "inactive")
        self.assertEqual(self.marker("transport"), "wireguard\n")
        self.assertEqual(self.marker("transport-reported"), "")
        self.assertEqual(warp.report_row(self.cfg, state, moment)[1], "выход в интернет: через WARP")

    def test_operator_off_changes_and_sends_nothing_about_the_transports(self) -> None:
        warp.write_operator(self.cfg, True)
        self.server.masque_works = False
        self.server.handshake_age = None
        state = self.ticks(1000, 100)
        self.assertEqual((state["mode"], state["transport"], state["nothing_answers"]), ("off", "wireguard", False))
        self.assertEqual(self.server.notices, [])
        self.assertEqual(self.marker("transport-reported"), "")
        # Оператор вернул автоматику: сторож узнаёт и сообщает заново.
        warp.write_operator(self.cfg, False)
        moment = 1000 + 30 * 200
        state = self.tick(moment)
        self.assertEqual((state["mode"], state["nothing_answers"]), ("starting", False))
        self.run_until(moment + 30, lambda state: state["nothing_answers"])
        self.assertEqual(len(self.notices_about("ни WireGuard, ни MASQUE не отвечают")), 1)


class MasqueTunnelTests(MasqueCase):
    def test_wireguard_interface_left_behind_is_removed_before_the_service_starts(self) -> None:
        moment = self.silent_wireguard()
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")
        self.server.calls.clear()
        self.tick(moment + 30)
        calls = [argv for argv in self.server.calls if argv[:3] == ["ip", "link", "delete"] or argv[:2] == ["systemctl", "start"]]
        self.assertEqual(calls, [["ip", "link", "delete", "dev", IFACE], ["systemctl", "start", "--no-block", MASQUE_UNIT]])
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "tun")

    def test_masque_interface_left_behind_is_removed_before_wireguard(self) -> None:
        # Служба работает, а протокол сторожа - WireGuard: например, её запустили руками.
        self.server.service = "active"
        self.server.interfaces[IFACE] = {"kind": "tun", "mtu": 1280, "up": True, "addresses": ["172.16.0.2/32"]}
        state = self.tick(1000)
        self.assertEqual(state["transport"], "wireguard")
        self.assertEqual(self.server.service, "inactive")
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")
        self.assertEqual(state["problem"], "")
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:2408")

    def test_leftover_tun_without_a_service_is_deleted(self) -> None:
        # Интерфейс остался, службы уже нет (MASQUE выключили в настройках).
        self.cfg.masque_enabled = False
        self.server.interfaces[IFACE] = {"kind": "tun", "mtu": 1280, "up": True, "addresses": []}
        self.tick(1000)
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")
        self.assertFalse(
            [argv for argv in self.server.calls if argv[0] == "systemctl" and argv[1] != "is-active"]
        )

    def test_restarting_service_is_stopped_while_wireguard_is_used(self) -> None:
        self.server.service = "activating"
        self.tick(1000)
        self.assertEqual(self.server.service, "inactive")

    def test_service_is_started_once_and_not_while_it_restarts_itself(self) -> None:
        moment = self.silent_wireguard()
        self.ticks(moment + 30, 4)
        self.assertEqual(len([argv for argv in self.server.calls if argv[:2] == ["systemctl", "start"]]), 1)
        # usque завершилась, systemd выдерживает паузу перед перезапуском: сторож не мешает.
        self.server.service = "activating"
        del self.server.interfaces[IFACE]
        state = self.ticks(moment + 150, 3)
        self.assertEqual(len([argv for argv in self.server.calls if argv[:2] == ["systemctl", "start"]]), 1)
        self.assertEqual(state["checks"]["reason"], "служба туннеля MASQUE не работает")
        # Служба остановилась совсем: сторож запускает её снова.
        self.server.service = "failed"
        self.tick(moment + 240)
        self.assertEqual(self.server.service, "active")

    def test_route_lost_with_the_interface_is_restored_but_the_traffic_goes_direct(self) -> None:
        moment = self.silent_wireguard()
        moment, _state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        flushed = len(self.server.flushes)
        # usque перезапустилась: интерфейс новый, маршрут в таблице пропал вместе со старым.
        self.server.routes.clear()
        state = self.tick(moment + 30)
        self.assertEqual(self.server.routes, {str(TABLE): [f"default dev {IFACE} scope link"]})
        # Туннель, пропавший под трафиком, - отказ: соединения клиентов уже пошли с
        # другого адреса. Молча продолжать через новый туннель нельзя.
        self.assertEqual(state["mode"], "direct")
        self.assertIn("туннель WARP пропал", state["reason"])
        self.assertGreater(len(self.server.flushes), flushed)
        self.assertEqual([rule for rule in self.server.own_rules() if rule in SWITCH], [])
        self.assertEqual(self.events()[-1]["reason"], state["reason"])

    def test_service_that_dies_after_every_check_never_looks_like_a_working_tunnel(self) -> None:
        moment = self.silent_wireguard()
        moment, _state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        modes, holds = [], []
        for index in range(60):
            # usque падает сразу после проверки и успевает подняться к следующей.
            self.server.routes.clear()
            state = self.tick(moment + 10 * (index + 1))
            modes.append(state["mode"])
            holds.append(state["recover_seconds"])
        self.assertEqual(modes[0], "direct")
        # Каждый такой возврат обрывается при следующей проверке, и каждый уход
        # удлиняет срок проверки: за десять минут не больше трёх возвратов.
        self.assertLessEqual(modes.count("warp"), 3)
        self.assertGreater(max(holds), 90)
        self.assertEqual(len([cut for cut in self.server.cuts if cut == WARP_MARK]), modes.count("warp") + 1)

    def test_service_of_a_switched_off_masque_is_stopped_before_its_interface_is_deleted(self) -> None:
        moment = self.silent_wireguard()
        moment, _state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        # Deploy уже записал настройки без MASQUE, а службу ещё не остановил.
        self.cfg.masque_enabled = False
        state = self.tick(moment + 10)
        self.assertEqual(self.server.service, "inactive")
        self.assertEqual((state["transport"], state["mode"]), ("wireguard", "direct"))
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")

    def test_masque_does_not_overwrite_the_remembered_wireguard_server(self) -> None:
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.endpoint_file.write_text("198.51.100.8:2408\n", encoding="utf-8")
        moment = self.silent_wireguard()
        self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        self.assertEqual(self.cfg.endpoint_file.read_text(encoding="utf-8"), "198.51.100.8:2408\n")

    def test_wireguard_trial_after_masque_ends_even_when_the_handshake_answers(self) -> None:
        self.server.masque_works = False
        moment = self.silent_wireguard()
        started, _state = self.run_until(moment + 30, lambda state: state["transport"] == "wireguard")
        # Теперь WireGuard отвечает на рукопожатие, но трафик через него не идёт.
        # Без срока сторож остался бы на нём навсегда и не узнал бы, что MASQUE ожил.
        self.server.handshake_age = 20
        self.server.warp_answers = 0
        moment, _state = self.run_until(started + 30, lambda state: state["transport"] == "masque", limit=60)
        self.assertLessEqual(moment - started, self.GIVE_UP + 60)

    def test_service_that_cannot_be_started_is_a_named_problem(self) -> None:
        moment = self.silent_wireguard()
        real = self.server.run

        def refuse(argv, timeout=15):
            if argv[:2] == ["systemctl", "start"]:
                self.server.calls.append(list(argv))
                return subprocess.CompletedProcess(argv, 1, "", "")
            return real(argv, timeout)

        with mock.patch.object(warp, "run", refuse):
            state = self.tick(moment + 30)
        self.assertEqual(state["problem"], f"служба туннеля MASQUE {MASQUE_UNIT} не запускается")
        self.assertEqual(warp.check_rows(self.cfg, state), [("Туннель", state["problem"], "FAIL")])

    def test_foreign_interface_with_our_name_is_a_named_problem(self) -> None:
        moment = self.silent_wireguard()
        self.server.interfaces[IFACE] = {"kind": "bridge", "mtu": 1500, "up": True, "addresses": []}
        state = self.tick(moment + 30)
        self.assertEqual(state["problem"], "интерфейс kwarp занят: его создал не сторож WARP")
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "bridge")

    def test_down_stops_the_service_and_removes_everything(self) -> None:
        moment = self.silent_wireguard()
        self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        for _ in range(2):
            self.assertEqual(warp.command_down(self.cfg), 0)
            self.assertEqual(self.server.service, "inactive")
            self.assertEqual(self.server.rules, SYSTEM_RULES)
            self.assertEqual(self.server.interfaces, {})
            self.assertEqual(self.server.routes, {})
            self.assertEqual([rules for rules in self.server.firewall.values() if rules], [])

    def test_only_the_public_address_is_read_from_the_usque_settings(self) -> None:
        moment = self.silent_wireguard()
        _moment, state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        self.assertEqual(state["checks"]["endpoint"], f"{MASQUE_ENDPOINT}:443")
        saved = (self.dir / "run" / "state.json").read_text(encoding="utf-8")
        for secret in ("MASQUE-PRIVATE-KEY", "MASQUE-ACCESS-TOKEN", "MASQUE-LICENSE", "BEGIN PUBLIC KEY"):
            self.assertNotIn(secret, saved)
        for broken in ("{не JSON", json.dumps({"endpoint_v4": "engage.example"}), json.dumps(["x"])):
            self.usque_config.write_text(broken, encoding="utf-8")
            self.assertEqual(warp.masque_endpoint(self.cfg), "")

    def test_bad_masque_settings_are_refused(self) -> None:
        for key, value in (("retry_wireguard_seconds", 0), ("port", 70000),
                           ("unit", "kalimera exit.service"), ("unit", "kalimera-exit-warp-masque.timer")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                warp.Config({**self.document, "masque": {**self.document["masque"], key: value}})
        with self.assertRaises(ValueError):
            warp.Config({**self.document, "masque": ["enabled"]})
        # Срок прежней логики в старом файле настроек не мешает: он просто не используется.
        self.assertEqual(
            warp.Config({**self.document, "masque": {**self.document["masque"], "give_up_seconds": 900}}).obsolete,
            ["masque.give_up_seconds"],
        )

class MasqueReportTests(MasqueCase):
    def on_masque(self) -> tuple[int, dict]:
        moment = self.silent_wireguard()
        return self.run_until(moment + 30, lambda state: state["mode"] == "warp")

    def test_report_row_names_masque_and_keeps_its_format(self) -> None:
        moment, state = self.on_masque()
        # Период перебоев (WARP не включился на WireGuard) ещё открыт: строка говорит и о нём.
        self.assertEqual(
            list(warp.report_row(self.cfg, state, moment)),
            ["OK", "выход в интернет: через WARP (MASQUE)", "без перерыва 0 с · с перебоями с 01-01 00:17 UTC", ""],
        )
        (self.dir / "config.json").write_text(json.dumps(self.document), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(warp.time, "time", return_value=moment + 10):
            self.assertEqual(warp.main(["status", "--report"], self.dir / "config.json"), 0)
        self.assertEqual(
            out.getvalue(),
            "OK\x1fвыход в интернет: через WARP (MASQUE)\x1fбез перерыва 10 с · с перебоями с 01-01 00:17 UTC\x1f\n",
        )
        self.assertEqual(out.getvalue().count("\x1f"), 3)

    def test_json_carries_the_transport_and_the_flag(self) -> None:
        moment, _state = self.on_masque()
        (self.dir / "config.json").write_text(json.dumps(self.document), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(warp.time, "time", return_value=moment + 10):
            self.assertEqual(warp.main(["status", "--json"], self.dir / "config.json"), 0)
        state = json.loads(out.getvalue())["state"]
        self.assertEqual((state["transport"], state["nothing_answers"]), ("masque", False))

    def test_status_shows_the_transport_and_the_service_instead_of_the_handshake(self) -> None:
        moment, state = self.on_masque()
        lines = warp.status_lines(self.cfg, state, moment + 5)
        self.assertEqual(lines[0], "Выход в интернет: через WARP (MASQUE) · 5 с")
        self.assertIn("Протокол WARP: MASQUE, запасной: WireGuard не отвечает", lines)
        self.assertIn("Проверка, служба MASQUE: работает, интерфейс создан", lines)
        self.assertIn(
            f"Проверка, сервер Cloudflare: {MASQUE_ENDPOINT}:443 · отправлено 20.0 КБ, получено 4.0 КБ", lines
        )
        self.assertIn("Проверка, страница Cloudflare: warp=on", lines)
        self.assertFalse([line for line in lines if "укопожатие" in line])
        levels = {label: level for label, _value, level in warp.state_rows(self.cfg, state, moment)}
        self.assertEqual(levels["Протокол WARP"], "INFO")

    def test_wireguard_status_names_its_transport(self) -> None:
        now = self.bring_up()
        state = warp.read_state(self.cfg, now)
        rows = [(label, value, level) for label, value, level in warp.state_rows(self.cfg, state, now)]
        self.assertIn(("Протокол WARP", "WireGuard", ""), rows)
        self.assertEqual(rows[0][1], "через WARP · 0 с")

    def test_unregistered_server_shows_no_transport(self) -> None:
        self.profile_path.unlink()
        state = self.tick(1000)
        self.assertNotIn("Протокол WARP", [label for label, _value, _level in warp.state_rows(self.cfg, state, 1000)])

    def test_nothing_answers_is_a_warning_in_the_status_and_in_the_report(self) -> None:
        declared = self.nothing_answers()
        state = warp.read_state(self.cfg, declared)
        rows = {label: (value, level) for label, value, level in warp.state_rows(self.cfg, state, declared)}
        self.assertEqual(rows["Протокол WARP"], (
            "ни WireGuard, ни MASQUE не отвечают: зарубежный трафик этого сервера выходит с его "
            "собственного адреса", "WARN",
        ))
        wait = warp.format_age(state["wireguard_tried"] + self.RETRY - declared)
        self.assertEqual(rows["Сейчас пробуется"], (f"MASQUE; следующая попытка WireGuard через {wait}", ""))
        status, label, value, hint = warp.report_row(self.cfg, state, declared)
        self.assertEqual((status, label), ("WARN", "выход в интернет: напрямую, WARP не отвечает"))
        self.assertTrue(value.endswith(": ни WireGuard, ни MASQUE не отвечают"), value)
        self.assertEqual(hint, "вернётся само; состояние на этом сервере: exit-warp status")
        ui = warp.KalimeraUi(io.StringIO(), fancy=False, width=96)
        text = "\n".join(warp.status_screen(self.cfg, state, declared, ui))
        self.assertRegex(text, r"Протокол WARP +! ни WireGuard, ни MASQUE не отвечают")

    def test_primary_exit_without_warp_offers_to_prefer_the_standby(self) -> None:
        # Этот сервер WARP получить не может. Если может второй EXIT, серверы стоит
        # поменять ролями: команду называют сообщение, состояние и строка отчёта.
        advice = (
            "Если на резервном EXIT выход через WARP работает, сделайте его предпочитаемым: "
            "на ENTRY выполните exit-path prefer standby. Если на ENTRY включён exit-path warp act, "
            "трафик перейдёт сам"
        )
        self.document["server_label"] = "основной EXIT"
        self.cfg = warp.Config(self.document)
        self.assertEqual(warp.prefer_advice(self.cfg), advice)
        declared = self.nothing_answers()
        self.assertEqual(self.notices_about("ни WireGuard, ни MASQUE не отвечают"), [
            "AWG EXIT: ни WireGuard, ни MASQUE не отвечают: зарубежный трафик этого сервера выходит с его "
            f"собственного адреса. {advice}. Сторож продолжает попытки: MASQUE - постоянно, "
            "WireGuard - раз в 6 ч. Сервер: основной EXIT."
        ])
        state = warp.read_state(self.cfg, declared)
        rows = {label: (value, level) for label, value, level in warp.state_rows(self.cfg, state, declared)}
        self.assertEqual(rows["Протокол WARP"], (
            "ни WireGuard, ни MASQUE не отвечают: зарубежный трафик этого сервера выходит с его "
            f"собственного адреса. {advice}", "WARN",
        ))
        self.assertIn(f"собственного адреса. {advice}", "\n".join(warp.status_lines(self.cfg, state, declared)))
        _status, _label, _value, hint = warp.report_row(self.cfg, state, declared)
        self.assertEqual(hint, f"вернётся само; состояние на этом сервере: exit-warp status. {advice}")

    def test_standby_exit_without_warp_offers_to_prefer_the_primary(self) -> None:
        advice = (
            "Если на основном EXIT выход через WARP работает, сделайте его предпочитаемым: "
            "на ENTRY выполните exit-path prefer primary. Если на ENTRY включён exit-path warp act, "
            "трафик перейдёт сам"
        )
        self.document["server_label"] = "резервный EXIT"
        self.cfg = warp.Config(self.document)
        declared = self.nothing_answers()
        notice = self.notices_about("ни WireGuard, ни MASQUE не отвечают")[0]
        self.assertIn(f"собственного адреса. {advice}. Сторож продолжает попытки", notice)
        self.assertTrue(notice.endswith("Сервер: резервный EXIT."))
        state = warp.read_state(self.cfg, declared)
        self.assertTrue(warp.report_row(self.cfg, state, declared)[3].endswith(f"exit-warp status. {advice}"))

    def test_advice_to_prefer_the_other_exit_needs_two_exits_and_both_protocols_silent(self) -> None:
        # EXIT в каскаде один: менять ролями нечего, тексты прежние.
        self.assertEqual(warp.prefer_advice(self.cfg), "")
        self.document["server_label"] = "основной EXIT"
        self.cfg = warp.Config(self.document)
        # Пока отвечает хотя бы один протокол, совета нет ни в одном тексте.
        self.server.handshake_age = None
        moment, _state = self.run_until(1000, lambda state: state["transport"] == "masque")
        moment, state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        texts = [warp.report_row(self.cfg, state, moment)[3], *self.server.notices]
        texts += [value for _label, value, _level in warp.state_rows(self.cfg, state, moment)]
        self.assertNotIn("exit-path prefer", "\n".join(texts))
        # Обычный отказ туннеля без вывода «не отвечают оба» - тоже без совета.
        direct = dict(state, mode="direct", reason="рукопожатие устарело", nothing_answers=False)
        self.assertEqual(
            warp.report_row(self.cfg, direct, moment)[3],
            "вернётся само; состояние на этом сервере: exit-warp status",
        )

    def test_wireguard_round_after_masque_is_named_in_the_status(self) -> None:
        (self.dir / "lib").mkdir()
        (self.dir / "lib" / "transport").write_text("masque\n", encoding="utf-8")
        self.server.handshake_age = None
        self.server.masque_works = False
        moment, state = self.run_until(1000, lambda state: state["transport"] == "wireguard")
        rows = {label: (value, level) for label, value, level in warp.state_rows(self.cfg, state, moment)}
        self.assertEqual(rows["Протокол WARP"], ("WireGuard, пробуется снова: MASQUE не отвечает", "WARN"))

    def test_text_for_both_silent_takes_an_extra_sentence(self) -> None:
        base = warp.nothing_answers_text()
        self.assertEqual(
            base,
            "ни WireGuard, ни MASQUE не отвечают: зарубежный трафик этого сервера выходит с его "
            "собственного адреса",
        )
        self.assertEqual(warp.nothing_answers_text("  Проверьте сервер. "), base + ". Проверьте сервер")
        self.assertEqual(warp.nothing_answers_text("   "), base)
        self.document["server_label"] = "резервный EXIT"
        cfg = warp.Config(self.document)
        self.assertEqual(
            warp.nothing_message(cfg, "Проверьте сервер"),
            f"AWG EXIT: {base}. Проверьте сервер. Сторож продолжает попытки: MASQUE - постоянно, "
            "WireGuard - раз в 6 ч. Сервер: резервный EXIT.",
        )
        self.assertEqual(
            warp.transport_line_message(cfg, "masque", 3600 * 14 + 240),
            "AWG EXIT: выход через WARP идёт по MASQUE: WireGuard с 14:04 UTC работал с задержками данных. "
            "Сервер: резервный EXIT.",
        )

    def test_unhealthy_masque_checks_name_what_is_wrong(self) -> None:
        self.server.masque_works = False
        moment = self.silent_wireguard()
        state = self.ticks(moment + 30, 3)
        rows = {label: (value, level) for label, value, level in warp.check_rows(self.cfg, state)}
        self.assertEqual(rows["Служба MASQUE"], ("работает, интерфейс создан", "OK"))
        self.assertEqual(rows["Адреса вне Cloudflare"], ("через WARP отвечают 0 из 3, нужно 2 · TLS нет ответа, нет ответа, нет ответа", "FAIL"))
        self.assertEqual(rows["Страница Cloudflare"][1], "INFO")
        self.assertEqual(rows["Связь сервера"], ("напрямую те же адреса отвечают", "OK"))
        self.assertEqual(
            state["checks"]["reason"], "через WARP отвечают 0 из 3 проверочных адресов вне сети Cloudflare"
        )
        self.server.tun_received = 0
        state = self.tick(moment + 150)
        rows = {label: (value, level) for label, value, level in warp.check_rows(self.cfg, state)}
        self.assertEqual(rows["Сервер Cloudflare"], (
            f"{MASQUE_ENDPOINT}:443 · отправлено 20.0 КБ, получено 0 Б: на запросы никто не отвечает", "FAIL",
        ))
        self.server.service = "failed"
        self.server.masque_starts = False
        state = self.tick(moment + 180)
        rows = {label: (value, level) for label, value, level in warp.check_rows(self.cfg, state)}
        self.assertEqual(rows["Служба MASQUE"], ("не работает", "FAIL"))

    def test_trace_page_is_still_required_through_masque(self) -> None:
        moment, _state = self.on_masque()
        self.server.trace = "off"
        state = self.ticks(moment + 30, 3)
        self.assertEqual(state["mode"], "direct")
        self.assertIn("warp=off", state["reason"])
        self.assertEqual(state["transport"], "masque")


class MasqueCommandTests(MasqueCase):
    def call(self, *arguments: str, now: int) -> tuple[int, str]:
        config = self.dir / "config.json"
        config.write_text(json.dumps(self.document), encoding="utf-8")
        out = io.StringIO()
        self.server.now = now
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.object(warp.os, "geteuid", return_value=0), \
                mock.patch.object(warp.time, "time", return_value=now), \
                mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "plain"}):
            code = warp.main(list(arguments), config)
        return code, out.getvalue()

    def test_check_prints_the_masque_checks_and_changes_nothing(self) -> None:
        moment = self.silent_wireguard()
        moment, state = self.run_until(moment + 30, lambda state: state["mode"] == "warp")
        self.server.calls.clear()
        code, text = self.call("check", now=moment + 5)
        self.assertEqual(code, 0)
        score = int(round(state["quality"]["masque"]))
        self.assertEqual(
            text,
            "OK\tСлужба MASQUE: работает, интерфейс создан\n"
            f"INFO\tСервер Cloudflare: {MASQUE_ENDPOINT}:443 · отправлено 20.0 КБ, получено 4.0 КБ\n"
            "OK\tАдреса вне Cloudflare: через WARP отвечают 3 из 3, нужно 2 · TLS 0.05 с, 0.05 с, 0.05 с\n"
            "OK\tСтраница Cloudflare: warp=on\n"
            "OK\tКачество проверки: 100 из 100 (быстро, быстро, быстро): без задержки\n"
            f"INFO\tКачество WARP: {score} из 100 по проверкам сторожа\n"
            "Туннель WARP исправен.\n",
        )
        self.assertEqual(self.server.changes(), [])
        self.server.masque_works = False
        code, text = self.call("check", now=moment + 10)
        self.assertEqual(code, 1)
        self.assertIn("FAIL\tАдреса вне Cloudflare: через WARP отвечают 0 из 3, нужно 2 · TLS нет ответа", text)

    def test_wireguard_check_output_is_unchanged(self) -> None:
        self.call("tick", now=1000)
        code, text = self.call("check", now=1000)
        self.assertEqual(code, 0)
        self.assertTrue(text.startswith("OK\tРукопожатие: 20 с назад\n"))
        self.assertNotIn("MASQUE", text)


# --- Перегруженный узел Cloudflare: туннель жив, данные стоят ---


SLOW = 3.0  # дольше предела 2 с, но меньше тайм-аута 4 с
FAST = 0.05


class SlowTunnelTests(WarpCase):
    """Рукопожатие WireGuard свежее, TCP открывается сразу, а TLS тянется секундами."""

    def test_slow_tls_through_the_tunnel_is_a_failure_with_its_own_reason(self) -> None:
        moment = self.bring_up()
        self.server.warp_delay = SLOW
        state = self.tick(moment + 30)
        self.assertEqual(state["mode"], "warp", "одна неудачная проверка ничего не меняет")
        self.assertEqual(state["checks"]["reason"], (
            "через WARP данные идут с задержкой: TLS-рукопожатие за 2 с завершают 0 из 3 адресов "
            "вне сети Cloudflare, ещё у 3 соединение открывается, а данные идут медленнее"
        ))
        self.assertIs(state["checks"]["degraded"], True)
        self.assertEqual((state["checks"]["stall"], state["checks"]["hard"]), (True, False))
        self.assertEqual(state["checks"]["times"], [SLOW, SLOW, SLOW])
        self.assertEqual(state["checks"]["classes"], ["S2", "S2", "S2"])
        rows = {label: (value, level) for label, value, level in warp.check_rows(self.cfg, state)}
        self.assertEqual(rows["Адреса вне Cloudflare"], (
            "через WARP отвечают 0 из 3, нужно 2 · TLS 3.00 с, 3.00 с, 3.00 с; дольше 2 с не считается",
            "FAIL",
        ))
        state = self.tick(moment + 60)
        self.assertEqual(state["mode"], "direct")
        self.assertEqual(state["departures"]["wireguard"], [moment + 60])
        self.assertIn("данные идут с задержкой", state["reason"])
        self.assertEqual(self.server.notices, [])

    def test_tcp_alone_no_longer_proves_a_working_tunnel(self) -> None:
        # Старая проверка открывала только TCP-соединение и такой туннель считала исправным.
        moment = self.bring_up()
        self.server.warp_delay = 5.0
        state = self.ticks(moment + 30, 3)
        self.assertEqual(state["mode"], "direct")
        self.assertEqual(state["checks"]["times"], [4.0, 4.0, 4.0])
        self.assertIs(state["checks"]["degraded"], True)
        self.assertIn("данные идут с задержкой", state["checks"]["reason"])
        rows = {label: value for label, value, _level in warp.check_rows(self.cfg, state)}
        self.assertIn("TLS нет данных за 4 с, нет данных за 4 с, нет данных за 4 с", rows["Адреса вне Cloudflare"])

    def test_abrupt_outage_with_a_still_fresh_handshake_is_not_degraded(self) -> None:
        # После обрыва рукопожатие остаётся «свежим» до трёх минут: это не перегрузка,
        # а туннель, который ничего не пропускает.
        moment = self.bring_up()
        self.server.warp_answers = 0
        for index in range(2):
            self.server.handshake_age = 40 + 30 * index
            state = self.tick(moment + 30 * (index + 1))
        self.assertEqual(state["mode"], "direct")
        self.assertIs(state["checks"]["degraded"], False)
        self.assertIs(state["checks"]["hard"], True)
        self.assertEqual(self.server.cuts, [WARP_MARK])

    def test_one_slow_address_is_within_the_quorum(self) -> None:
        moment = self.bring_up()

        def probe(interface, host, port, timeout):
            return SLOW if host == TARGETS[0][0] else FAST

        with mock.patch.object(warp, "tls_probe", probe):
            state = self.ticks(moment + 30, 4)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual((state["checks"]["reached"], state["checks"]["slow"]), (2, 1))

    def test_dead_tunnel_is_not_counted_as_degraded(self) -> None:
        moment = self.bring_up()
        self.break_handshake()
        state = self.ticks(moment + 30, 2)
        self.assertEqual(state["mode"], "direct")
        self.assertIs(state["checks"]["degraded"], False)
        self.assertIs(state["checks"]["hard"], True)

    def test_without_masque_degraded_wireguard_keeps_its_transport(self) -> None:
        moment = self.bring_up()
        for _ in range(3):
            self.server.warp_delay = SLOW
            state = self.ticks(moment + 30, 3)
            self.assertEqual(state["mode"], "direct")
            self.server.warp_delay = FAST
            moment = moment + 120
            while state["mode"] != "warp":
                state = self.tick(moment)
                moment += 30
        self.assertEqual(state["transport"], "wireguard")
        self.assertEqual(len(state["degraded"]["wireguard"]), 3)

    def test_slow_limit_must_fit_into_the_timeout(self) -> None:
        for value in (0, -1, 4.5):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    warp.Config(dict(self.document, probe_timeout=4, probe_slow=value))
        self.assertEqual(warp.Config(dict(self.document, probe_timeout=1)).probe_slow, 1.0)

    def test_medium_handshakes_count_half(self) -> None:
        # 1-2 секунды - ещё ответ, но с задержкой: три таких адреса - задержка.
        moment = self.bring_up()
        self.server.warp_delay = 1.5
        state = self.tick(moment + 10)
        self.assertEqual((state["checks"]["q"], state["checks"]["stall"]), (0.5, True))
        self.assertEqual(state["checks"]["reason"], (
            "через WARP данные идут с задержкой: TLS-рукопожатие быстрее 1 с завершают 0 из 3 адресов вне сети "
            "Cloudflare, у 3 оно занимает 1-2 с"
        ))
        state = self.ticks(moment + 20, 6, step=10)
        self.assertEqual(state["mode"], "direct", "ровная задержка 1,5 с уводит трафик")


class TransportTrialTests(MasqueCase):
    """Протокол, на котором трафик не возвращается на WARP, уступает другому; другой откладывается при неудаче."""

    def slow_wireguard(self) -> None:
        self.server.warp_delay = SLOW
        self.server.masque_delay = FAST

    def test_wireguard_that_stays_slow_gives_way_to_masque_after_five_minutes(self) -> None:
        moment = self.bring_up()
        self.slow_wireguard()
        state = self.ticks(moment + 10, 2, step=10)
        left = moment + 20
        self.assertEqual(state["mode"], "direct")
        state = self.ticks(left + 10, 28, step=10)
        self.assertEqual(state["transport"], "wireguard", "290 секунд на прямом выходе")
        state = self.tick(left + 300)
        self.assertEqual((state["transport"], state["masque_reason"]), ("masque", "slow"))
        self.assertEqual(state["backoff"]["wireguard"], {"until": left + 300 + 1200, "len": 2400, "answered": True})
        # Свежий туннель другого протокола: оценка с нуля, свой штраф.
        self.assertEqual((state["quality"]["masque"], state["penalty"]["masque"]), (0.0, 0.0))
        moment, state = self.run_until(left + 310, lambda state: state["mode"] == "warp", step=10)
        self.assertEqual(state["transport"], "masque")
        self.assertLessEqual(moment - (left + 300), 100)
        self.assertEqual(warp.exit_text(state), ("OK", "через WARP (MASQUE)"))
        rows = dict((label, value) for label, value, _level in warp.transport_rows(self.cfg, state, moment))
        self.assertEqual(rows["Протокол WARP"], "MASQUE, запасной: WireGuard работал с перебоями")
        self.assertEqual(self.marker("transport").strip(), "masque")

    def test_silent_trial_transport_gives_way_back_to_the_one_that_answered(self) -> None:
        # MASQUE работал с перебоями и отложен; WireGuard, на который ушёл сторож,
        # не отвечает совсем. Раньше трафик ждал напрямую конца отсрочки MASQUE
        # (20-80 минут); теперь MASQUE пробуется снова через срок пробы.
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        state = warp.empty_state(self.cfg, 1000)
        state.update({"mode": "direct", "since": 1000, "transport": "wireguard", "attempt_since": 1000,
                      "attempt_answered": False, "fail": 3})
        state["backoff"]["masque"] = {"until": 1000 + 4800, "len": 7200, "answered": True}
        self.assertFalse(warp.trial_due(self.cfg, state, "wireguard", 1000 + 290))
        self.assertTrue(warp.trial_due(self.cfg, state, "wireguard", 1000 + 300))
        # MASQUE тоже молчал: отсрочка держит, как раньше.
        state["backoff"]["masque"]["answered"] = False
        self.assertFalse(warp.trial_due(self.cfg, state, "wireguard", 1000 + 300))
        # WireGuard отвечал (с перебоями): отсрочка MASQUE держит.
        state["backoff"]["masque"]["answered"] = True
        state["attempt_answered"] = True
        self.assertFalse(warp.trial_due(self.cfg, state, "wireguard", 1000 + 300))

    def test_choppy_start_departs_and_tries_the_other_transport(self) -> None:
        # Включение (перезагрузка, exit-warp on), WireGuard через проверку с
        # задержкой: двух подряд нет. Раньше включение тянулось часами без пробы
        # MASQUE и без сообщения.
        self.server.masque_delay = FAST
        moment = 1000
        state = self.tick(moment)
        while moment < 1000 + 900 and not (state["mode"] == "warp" and state["transport"] == "masque"):
            moment += 10
            self.server.warp_delay = SLOW if (moment // 10) % 2 else FAST
            state = self.tick(moment)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertLessEqual(moment - 1000, 500)
        self.assertTrue(any(event["to"] == "direct" for event in self.events()))

    def test_second_departure_within_an_hour_tries_masque_after_two_minutes(self) -> None:
        moment = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(moment + 10, 2, step=10)
        self.server.warp_delay = FAST
        moment, _state = self.run_until(moment + 30, lambda state: state["mode"] == "warp", step=10)
        self.slow_wireguard()
        state = self.ticks(moment + 300, 2, step=10)
        left = moment + 310
        self.assertEqual((state["mode"], state["switch_soon"]), ("direct", True))
        state = self.ticks(left + 10, 11, step=10)
        self.assertEqual(state["transport"], "wireguard")
        state = self.tick(left + 120)
        self.assertEqual(state["transport"], "masque")

    def test_no_trial_while_the_current_transport_answers_without_delay(self) -> None:
        moment = self.bring_up()
        self.slow_wireguard()
        self.ticks(moment + 10, 2, step=10)
        # Один адрес из трёх не отвечает через WARP, два нужных отвечают быстро:
        # проба MASQUE не нужна, трафик возвращается на тот же WireGuard.
        self.server.warp_delay = FAST
        self.server.warp_answers = 2
        state = self.ticks(moment + 30, 60, step=10)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "wireguard"))
        self.assertGreaterEqual(state["quality"]["wireguard"], 99)

    def test_backoff_doubles_up_to_two_hours(self) -> None:
        state = warp.empty_state(self.cfg, 1000)
        state["sticky"]["ok"] = True
        lengths = []
        for index in range(5):
            state["transport"] = "wireguard"
            warp.start_trial(self.cfg, state, "wireguard", 1000 + index)
            lengths.append(state["backoff"]["wireguard"]["until"] - (1000 + index))
        self.assertEqual(lengths, [1200, 2400, 4800, 7200, 7200])

    def test_transport_that_carried_traffic_long_before_the_stall_gets_the_base_backoff(self) -> None:
        # Протоколы попадают в перебои по очереди (каждый на 40 минут): тот, что
        # 33 минуты нёс трафик, не ненадёжен. Раньше его отсрочка удваивалась
        # до 80 минут, и трафик ждал напрямую, пока он давно исправен.
        state = warp.empty_state(self.cfg, 1000)
        state["sticky"]["ok"] = True
        state["transport"] = "wireguard"
        state["backoff"]["wireguard"] = {"until": 0, "len": 4800, "answered": True}
        state.update({"warp_span": 2000, "warp_span_transport": "wireguard"})
        warp.start_trial(self.cfg, state, "wireguard", 5000)
        # 4800 с вдвое за каждые 1200 с через WARP: 4800 / 2^(2000/1200) = 1511.
        self.assertEqual(state["backoff"]["wireguard"], {"until": 5000 + 1511, "len": 3022, "answered": False})
        # Тот же перебой, снова неудача: срок удваивается.
        state["transport"] = "wireguard"
        warp.start_trial(self.cfg, state, "wireguard", 6000)
        self.assertEqual(state["backoff"]["wireguard"]["until"], 6000 + 3022)
        # Через WARP 33 минуты: от удвоения почти ничего, обычный срок.
        state.update({"transport": "wireguard", "warp_span": 2000, "warp_span_transport": "wireguard"})
        warp.start_trial(self.cfg, state, "wireguard", 9000)
        self.assertEqual(state["backoff"]["wireguard"]["until"], 9000 + 1903)
        # Чужой отрезок не в счёт: удвоение, как раньше.
        state.update({"transport": "wireguard", "warp_span": 5000, "warp_span_transport": "masque"})
        warp.start_trial(self.cfg, state, "wireguard", 12000)
        self.assertEqual(state["backoff"]["wireguard"]["until"], 12000 + 3806)
        # Уход записывает отрезок.
        state = warp.empty_state(self.cfg, 1000)
        state.update({"mode": "warp", "since": 1000})
        warp.depart(self.cfg, state, "masque", "soft", "перебой", 3000)
        self.assertEqual((state["warp_span"], state["warp_span_transport"]), (2000, "masque"))

    def test_backoffs_are_cleared_after_two_hours_on_warp(self) -> None:
        moment = self.bring_up()
        state = warp.read_state(self.cfg, moment)
        state["backoff"]["masque"] = {"until": moment + 9000, "len": 4800}
        warp.write_state(self.cfg, state)
        state = self.tick(moment + 3600)
        self.assertEqual(state["backoff"]["masque"]["len"], 4800)
        state = self.tick(moment + 7200)
        self.assertEqual(state["backoff"], warp.empty_backoff())
        self.assertEqual(state["backoff"]["masque"], {"until": 0, "len": 0, "answered": False})

    def test_both_transports_slow_alternate_with_backoff_and_never_freeze(self) -> None:
        moment = self.bring_up()
        self.server.warp_delay = SLOW
        changes = []
        state = self.tick(moment + 10)
        transport = state["transport"]
        for offset in range(20, 4 * 3600, 30):
            state = self.tick(moment + offset)
            if state["transport"] != transport:
                changes.append(moment + offset)
                transport = state["transport"]
            self.assertIsNone(state["degraded_both"])
        self.assertGreaterEqual(len(changes), 4)
        gaps = [after - before for before, after in zip(changes, changes[1:])]
        self.assertEqual(gaps, sorted(gaps), "отсрочки растут")
        self.assertLessEqual(max(gaps), 7200 + 300 + 30)

    def test_operator_off_is_never_turned_into_a_transport_change(self) -> None:
        path = self.dir / "run" / "state.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "logic": 2, "mode": "off", "since": 900, "departures": {"wireguard": [950, 980], "masque": []},
            "switch_soon": True, "attempt_since": 100,
        }), encoding="utf-8")
        warp.write_operator(self.cfg, True)
        self.server.warp_delay = SLOW
        state = self.ticks(1000, 30)
        self.assertEqual((state["mode"], state["transport"]), ("off", "wireguard"))
        self.assertEqual(self.server.notices, [])

    def test_pinned_transport_gets_no_trial(self) -> None:
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.transport_pin_file.write_text("wireguard\n", encoding="utf-8")
        moment = self.bring_up()
        self.slow_wireguard()
        state = self.ticks(moment + 10, 120, step=10)
        self.assertEqual((state["mode"], state["transport"]), ("direct", "wireguard"))
        self.assertEqual(state["backoff"]["wireguard"], {"until": 0, "len": 0, "answered": False})
        rows = dict((label, value) for label, value, _level in warp.transport_rows(self.cfg, state, moment + 1200))
        self.assertNotIn("Другой протокол", rows)

    def test_reason_and_backoff_survive_a_reboot(self) -> None:
        moment = self.bring_up()
        self.slow_wireguard()
        moment, state = self.run_until(moment + 10, lambda state: state["transport"] == "masque", step=10)
        (self.dir / "run" / "state.json").unlink()
        state = warp.read_state(self.cfg, moment + 30)
        self.assertEqual((state["transport"], state["masque_reason"]), ("wireguard", "slow"))
        self.assertEqual(state["backoff"]["wireguard"]["until"], moment + 1200)
        rows = dict((label, value) for label, value, _level in warp.transport_rows(self.cfg, state, moment + 30))
        self.assertEqual(rows["Протокол WARP"], "WireGuard")

    def test_transport_change_without_an_opened_period_sends_one_line_a_day(self) -> None:
        moment = self.bring_up()
        self.slow_wireguard()
        moment, state = self.run_until(moment + 10, lambda state: state["mode"] == "warp" and state["transport"] == "masque",
                                       step=10)
        self.assertEqual(self.server.notices, [])
        self.ticks(moment + 1800, 2, step=10)
        self.assertEqual(len(self.server.notices), 1)
        self.assertRegex(self.server.notices[0], r"^AWG EXIT: выход через WARP идёт по MASQUE: WireGuard с "
                                                 r"\d\d:\d\d UTC работал с задержками данных\.$")
        # MASQUE с перебоями, снова WireGuard: о возвращении - своя строка; повтор в те же сутки - нет.
        self.server.masque_delay = SLOW
        self.server.warp_delay = FAST
        moment, state = self.run_until(moment + 1830, lambda state: state["mode"] == "warp"
                                       and state["transport"] == "wireguard", step=10)
        self.ticks(moment + 1800, 2, step=10)
        self.assertEqual(len(self.server.notices), 2)
        self.assertIn("снова идёт по WireGuard", self.server.notices[1])
        self.server.warp_delay = SLOW
        self.server.masque_delay = FAST
        moment, state = self.run_until(moment + 1830, lambda state: state["mode"] == "warp"
                                       and state["transport"] == "masque", step=10, limit=4000)
        self.ticks(moment + 1800, 2, step=10)
        self.assertEqual(len(self.server.notices), 2, "строка о MASQUE уже была в эти сутки")

    def test_degraded_marks_survive_between_checks_and_bad_values_are_dropped(self) -> None:
        path = self.dir / "run" / "state.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "mode": "direct", "since": 900, "degraded": {"wireguard": [1, "x", None], "masque": "bad"},
            "masque_reason": "strange",
        }), encoding="utf-8")
        state = warp.read_state(self.cfg, 1000)
        self.assertEqual(state["degraded"], {"wireguard": [1], "masque": []})
        self.assertEqual(state["masque_reason"], "")


class MasqueReturnTests(MasqueCase):
    """С исправного MASQUE сторож возвращается на WireGuard, когда тот снова отвечает без задержек.

    MASQUE - запасной протокол: его туннель держит программа, а не ядро, и он
    заметно медленнее. WireGuard проверяется на служебном интерфейсе, пока
    трафик идёт через MASQUE: первая проверка через 1800 с, затем раз в 30 с;
    300 с без задержек - и трафик возвращается. Сроки заданы здесь явно: срок
    проверок без задержек по умолчанию втрое длиннее (TemplateTests).
    """

    def setUp(self) -> None:
        super().setUp()
        self.document["masque"].update({
            "return_after_seconds": 1800, "return_hold_seconds": 300, "return_probe_interval_seconds": 30,
            "return_backoff_max_seconds": 21600, "return_quiet_kbps": 1000, "return_wait_seconds": 3600,
        })
        self.cfg = warp.Config(self.document)

    def on_masque(self, start: int = 1000) -> int:
        """WireGuard замолчал, трафик идёт через MASQUE. Возвращает время, с которого он идёт."""
        moment = self.silent_wireguard(start)
        moment, state = self.run_until(moment + 10, lambda state: state["mode"] == "warp", step=10)
        self.assertEqual(state["transport"], "masque")
        return moment

    def run_to(self, start: int, end: int, step: int = 10, before=None) -> dict:
        """Проверки от start до end включительно; before(время) вызывается перед каждой."""
        state: dict = {}
        for moment in range(start, end + 1, step):
            if before is not None:
                before(moment)
            state = self.tick(moment)
        return state

    def return_rows(self, state: dict, now: int) -> dict:
        return dict((label, value) for label, value, _level in warp.transport_rows(self.cfg, state, now))

    def return_configs(self) -> list[str]:
        """Серверы Cloudflare, к которым подключался служебный интерфейс."""
        return [
            line.split(" = ", 1)[1]
            for _mode, text in self.server.configs if f"ListenPort = {RETURN_PORT}" in text
            for line in text.splitlines() if line.startswith("Endpoint = ")
        ]

    def test_wireguard_that_answers_again_takes_the_traffic_back(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        state = self.run_to(since + 10, since + 1790)
        self.assertNotIn(RETURN_IFACE, self.server.interfaces, "первые полчаса на MASQUE WireGuard не проверяется")
        self.assertEqual(self.server.return_probes, [])
        self.assertEqual(self.return_rows(state, since + 1790)["Возврат на WireGuard"],
                         f"проверка WireGuard в {warp.format_time(since + 1800)}")
        # Служебный интерфейс: тот же ключ, свой порт, своя таблица и одно правило.
        state = self.tick(since + 1800)
        self.assertEqual(state["wg_return"]["phase"], "probing")
        link = self.server.interfaces[RETURN_IFACE]
        self.assertEqual((link["kind"], link["mtu"], link["up"], link["listen_port"]), ("wireguard", 1280, True, RETURN_PORT))
        self.assertEqual((link["private"], link["addresses"]), (PRIVATE_KEY, ["172.16.0.2/32"]))
        self.assertEqual(self.server.routes[str(RETURN_TABLE)], [f"default dev {RETURN_IFACE} scope link"])
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH + RETURN_RULE)
        self.assertEqual(self.server.firewall, FIREWALL, "подмены адреса и отметок на служебном интерфейсе нет")
        # Трафик всё это время идёт через MASQUE.
        state = self.run_to(since + 1810, since + 2120)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "tun")
        self.assertEqual(sorted(set(self.server.return_probes)), list(range(since + 1830, since + 2101, 30)))
        self.assertEqual(self.return_rows(state, since + 2120)["Возврат на WireGuard"],
                         "WireGuard проверяется на служебном интерфейсе: без задержек 4 мин из 5 мин")
        self.assertEqual(self.notices_about("снова идёт по WireGuard"), [])
        # Пять минут без задержек, трафика через туннель почти нет: возврат.
        state = self.tick(since + 2130)
        self.assertEqual((state["mode"], state["transport"], state["masque_reason"]), ("starting", "wireguard", ""))
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.assertNotIn(str(RETURN_TABLE), self.server.routes)
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)
        self.assertIn(WARP_MARK, self.server.cuts, "соединения через MASQUE обрываются: у WireGuard другой адрес выхода")
        moment, state = self.run_until(since + 2140, lambda state: state["mode"] == "warp", step=10)
        self.assertLessEqual(moment - (since + 2130), 80)
        self.assertEqual(state["transport"], "wireguard")
        self.assertEqual(self.server.interfaces[IFACE]["kind"], "wireguard")
        self.assertEqual(self.server.service, "inactive")
        self.assertEqual(self.marker("transport"), "wireguard\n")
        # Возврат - не отказ: ни штрафа, ни ухода, одна строка о нём.
        self.assertEqual((state["penalty"]["masque"], state["departures"]["masque"]), (0, []))
        self.assertIn("возврат на WireGuard: основной протокол снова отвечает без задержек",
                      [event["reason"] for event in self.events()])
        self.tick(moment + 10)
        self.assertEqual(self.notices_about("снова идёт по WireGuard"), [
            "AWG EXIT: выход через WARP снова идёт по WireGuard: основной протокол отвечает без задержек, "
            "сторож вернул трафик с запасного MASQUE."
        ])
        self.assertEqual(self.return_rows(state, moment)["Протокол WARP"], "WireGuard")

    def test_silent_wireguard_is_checked_ever_more_rarely_and_masque_keeps_the_traffic(self) -> None:
        since = self.on_masque()
        self.server.calls.clear()
        started = []
        state: dict = {}
        for moment in range(since + 30, since + 30000, 30):
            present = RETURN_IFACE in self.server.interfaces
            state = self.tick(moment)
            if not present and RETURN_IFACE in self.server.interfaces:
                started.append(moment - since)
        # Через 30 минут, затем отсрочка 30 минут, 1, 2 и 4 часа после каждой неудачи.
        self.assertEqual(started, [1800, 3630, 7260, 14490, 28920])
        self.assertEqual(state["wg_return"]["len"], 21600, "дольше 6 часов отсрочка не растёт")
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertEqual(self.server.return_probes, [], "без рукопожатия через WireGuard ничего не уходит")
        # После проверки без рукопожатия следующая идёт к следующему серверу Cloudflare.
        self.assertEqual(self.return_configs(), [
            f"{ENDPOINT_ADDRESS}:{port}" for port in (2408, 500, 1701, 4500, 2408)
        ])
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)
        self.assertEqual(self.server.routes, {str(TABLE): [f"default dev {IFACE} scope link"]})
        self.assertFalse([argv for argv in self.server.calls if argv[0] == "systemctl" and argv[1] != "is-active"])
        self.assertEqual(self.notices_about("WireGuard, ни MASQUE"), [])
        self.assertEqual(
            self.return_rows(state, since + 30000)["Возврат на WireGuard"],
            f"проверка WireGuard в {warp.format_time(since + 28950 + 21600)}; в прошлый раз: рукопожатия "
            "WireGuard с Cloudflare нет",
        )

    def test_slow_wireguard_is_not_returned_to_until_it_is_fast(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        self.server.warp_delay, self.server.masque_delay = SLOW, FAST
        state = self.run_to(since + 10, since + 1830)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.assertEqual((state["wg_return"]["until"], state["wg_return"]["len"]), (since + 1830 + 1800, 1800))
        self.assertIn("через WireGuard данные идут с задержкой", state["wg_return"]["note"])
        # Тот же сервер Cloudflare: рукопожатие было, дело не в нём.
        self.assertEqual(state["wg_return"]["step"], 0)
        self.server.warp_delay = FAST
        # После неудачной проверки WireGuard должен отвечать без задержек вдвое
        # дольше: перебои идут волнами, и обычного срока хватило бы на затишье
        # между ними.
        state = self.run_to(since + 1840, since + 3630 + 330)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertEqual(self.return_rows(state, since + 3630 + 330)["Возврат на WireGuard"],
                         "WireGuard проверяется на служебном интерфейсе: без задержек 5 мин из 10 мин")
        state = self.run_to(since + 3630 + 340, since + 3630 + 620)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        state = self.tick(since + 3630 + 630)
        self.assertEqual((state["mode"], state["transport"]), ("starting", "wireguard"))

    def test_one_slow_answer_during_the_five_minutes_starts_the_wait_again(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        self.server.masque_delay = FAST

        def slow_once(moment: int) -> None:
            self.server.warp_delay = SLOW if moment == since + 1980 else FAST

        state = self.run_to(since + 10, since + 2200, before=slow_once)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertEqual(state["wg_return"]["phase"], "")
        self.assertEqual(state["wg_return"]["until"], since + 1980 + 1800)
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)

    def test_unclean_masque_check_says_nothing_about_wireguard(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        self.server.masque_delay = FAST

        def stumble(moment: int) -> None:
            # Одна проверка самого MASQUE с задержкой: у сервера или у Cloudflare.
            self.server.masque_delay = 1.5 if moment == since + 1860 else FAST

        state = self.run_to(since + 10, since + 1900, before=stumble)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertNotIn(since + 1860, self.server.return_probes)
        self.assertEqual(sorted(set(self.server.return_probes)), [since + 1830, since + 1870, since + 1900])
        self.assertEqual((state["wg_return"]["phase"], state["wg_return"]["clean_since"]), ("probing", since + 1830))

    def test_busy_tunnel_delays_the_return_until_a_quiet_moment(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20

        def traffic(moment: int) -> None:
            # 5 МБ за 10 секунд - 4 Мбит/с: клиенты пользуются туннелем.
            if moment <= since + 2330:
                self.server.tun_received += 5_000_000

        state = self.run_to(since + 10, since + 2130, before=traffic)
        self.assertEqual((state["mode"], state["transport"], state["wg_return"]["phase"]), ("warp", "masque", "ready"))
        self.assertEqual(
            self.return_rows(state, since + 2130)["Возврат на WireGuard"],
            "WireGuard отвечает без задержек; сторож ждёт затишья в трафике (сейчас 4.0 Мбит/с), не позже "
            f"{warp.format_time(since + 2130 + 3600)}",
        )
        state = self.run_to(since + 2140, since + 2360, before=traffic)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"), "три тихие проверки ещё не прошли")
        self.assertIn(RETURN_IFACE, self.server.interfaces)
        state = self.tick(since + 2370)
        self.assertEqual((state["mode"], state["transport"]), ("starting", "wireguard"))

    def test_busy_tunnel_is_left_anyway_after_the_longest_wait(self) -> None:
        self.document["masque"]["return_wait_seconds"] = 600
        self.cfg = warp.Config(self.document)
        since = self.on_masque()
        self.server.handshake_age = 20

        def traffic(_moment: int) -> None:
            self.server.tun_received += 5_000_000

        state = self.run_to(since + 10, since + 2720, before=traffic)
        self.assertEqual((state["mode"], state["transport"], state["wg_return"]["phase"]), ("warp", "masque", "ready"))
        traffic(0)
        state = self.tick(since + 2730)
        self.assertEqual((state["mode"], state["transport"]), ("starting", "wireguard"))

    def test_wireguard_that_fails_right_after_the_return_gives_way_to_masque_at_once(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        state = self.run_to(since + 10, since + 2130)
        self.assertEqual((state["mode"], state["transport"]), ("starting", "wireguard"))
        # WireGuard не взял трафик: назад на MASQUE без пяти минут на прямом выходе.
        self.server.handshake_age = None
        moment, state = self.run_until(since + 2140, lambda state: state["transport"] == "masque", step=10)
        self.assertLessEqual(moment - (since + 2130), 40)
        self.assertEqual(
            (state["wg_return"]["until"], state["wg_return"]["len"], state["wg_return"]["announce"]),
            (moment + 3600, 3600, False),
        )
        again, state = self.run_until(moment + 10, lambda state: state["mode"] == "warp", step=10)
        self.assertEqual(state["transport"], "masque")
        self.assertLessEqual(again - moment, 100)
        self.assertEqual(self.notices_about("снова идёт по WireGuard"), [])
        # Следующая проверка WireGuard - вдвое позже обычной.
        self.server.handshake_age = 20
        state = self.run_to(again + 10, moment + 3590)
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.tick(moment + 3600)
        self.assertIn(RETURN_IFACE, self.server.interfaces)

    def test_wireguard_that_breaks_soon_after_the_return_is_checked_later_next_time(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        self.run_to(since + 10, since + 2130)
        moment, state = self.run_until(since + 2140, lambda state: state["mode"] == "warp", step=10)
        self.assertEqual(state["transport"], "wireguard")
        # Через десять минут WireGuard снова молчит: обычный переход на MASQUE.
        self.run_to(moment + 10, moment + 600)
        self.server.handshake_age = None
        left, state = self.run_until(moment + 610, lambda state: state["transport"] == "masque", step=10)
        self.assertEqual((state["wg_return"]["until"], state["wg_return"]["len"]), (left + 3600, 3600))
        self.assertEqual(state["wg_return"]["note"], "после прошлого возврата WireGuard снова работал с перебоями")

    def test_long_healthy_wireguard_forgets_the_failed_returns(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        self.server.warp_delay, self.server.masque_delay = SLOW, FAST
        state = self.run_to(since + 10, since + 1830)
        self.assertEqual(state["wg_return"]["len"], 1800)
        self.server.warp_delay = FAST
        state = self.run_to(since + 1840, since + 3630 + 630)
        self.assertEqual((state["mode"], state["transport"]), ("starting", "wireguard"))
        moment, state = self.run_until(since + 3630 + 640, lambda state: state["mode"] == "warp", step=10)
        self.assertEqual((state["transport"], state["wg_return"]["len"]), ("wireguard", 1800))
        state = self.run_to(moment + 600, moment + 7200, step=600)
        self.assertEqual(
            (state["wg_return"]["len"], state["wg_return"]["until"], state["wg_return"]["returned_at"]),
            (0, 0, None),
        )

    def test_pinned_masque_is_never_checked_against_wireguard(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        (self.dir / "lib" / "transport-pin").write_text("masque\n", encoding="utf-8")
        state = self.run_to(since + 30, since + 6000, step=30)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertEqual(self.server.return_probes, [])
        self.assertEqual(self.server.wireguard_links_created(), 1, "только первый туннель WireGuard до перехода")
        self.assertNotIn("Возврат на WireGuard", self.return_rows(state, since + 6000))

    def test_return_can_be_switched_off(self) -> None:
        self.document["masque"]["return_enabled"] = False
        self.cfg = warp.Config(self.document)
        since = self.on_masque()
        self.server.handshake_age = 20
        state = self.run_to(since + 30, since + 6000, step=30)
        self.assertEqual((state["mode"], state["transport"]), ("warp", "masque"))
        self.assertEqual(self.server.return_probes, [])
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.assertEqual(self.return_rows(state, since + 6000)["Возврат на WireGuard"],
                         "выключен настройкой; вручную - exit-warp transport wireguard")

    def test_error_in_the_check_never_moves_the_traffic(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        with mock.patch.object(warp, "probe_return_tunnel", side_effect=RuntimeError("сбой проверки")):
            state = self.run_to(since + 10, since + 1830)
        self.assertEqual((state["mode"], state["transport"], state["logic_error"]), ("warp", "masque", ""))
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.assertEqual(state["wg_return"]["until"], since + 1830 + 1800)
        self.assertTrue([line for line in self.logged if "ошибка при проверке возврата на WireGuard" in line])

    def test_masque_failure_during_the_check_ends_it_without_a_penalty(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        state = self.run_to(since + 10, since + 1900)
        self.assertEqual(state["wg_return"]["phase"], "probing")
        self.server.masque_works = False
        _moment, state = self.run_until(since + 1910, lambda state: state["mode"] == "direct", step=10)
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT)
        self.assertEqual((state["wg_return"]["phase"], state["wg_return"]["until"], state["wg_return"]["len"]), ("", 0, 0))

    def test_operator_off_and_down_remove_the_check_interface(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        self.run_to(since + 10, since + 1830)
        self.assertIn(RETURN_IFACE, self.server.interfaces)
        (self.dir / "lib" / "operator").write_text("off\n", encoding="utf-8")
        state = self.tick(since + 1840)
        self.assertEqual(state["mode"], "off")
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.assertNotIn(RETURN_RULE[0], self.server.rules)
        # Команда down снимает и интерфейс, оставшийся без записи в состоянии.
        self.server.run(["ip", "link", "add", "dev", RETURN_IFACE, "type", "wireguard"])
        self.server.rules.append(RETURN_RULE[0])
        self.server.routes[str(RETURN_TABLE)] = [f"default dev {RETURN_IFACE} scope link"]
        warp.command_down(self.cfg)
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.assertNotIn(RETURN_RULE[0], self.server.rules)
        self.assertNotIn(str(RETURN_TABLE), self.server.routes)

    def test_check_interface_left_by_a_lost_state_is_removed(self) -> None:
        since = self.on_masque()
        self.server.handshake_age = 20
        self.run_to(since + 10, since + 1830)
        self.assertIn(RETURN_IFACE, self.server.interfaces)
        (self.dir / "run" / "state.json").unlink()
        self.tick(since + 1840)
        self.assertNotIn(RETURN_IFACE, self.server.interfaces)
        self.assertNotIn(RETURN_RULE[0], self.server.rules)

    def test_saved_return_state_is_cleaned(self) -> None:
        path = self.dir / "run" / "state.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "mode": "warp", "since": 900, "logic": warp.LOGIC_VERSION, "transport": "masque",
            "wg_return": {
                "phase": "strange", "until": "soon", "len": 10 ** 9, "step": -5, "started": 990,
                "clean_since": True, "ready_at": 2000, "note": "x" * 1000, "target": "rm -rf /",
                "bytes": -1, "kbps": "fast", "quiet": 10 ** 9, "announce": 1,
            },
        }), encoding="utf-8")
        state = warp.read_state(self.cfg, 1000)["wg_return"]
        self.assertEqual(
            (state["phase"], state["until"], state["len"], state["step"], state["started"]),
            ("", 0, 21600, 0, 990),
        )
        self.assertEqual((state["clean_since"], state["ready_at"], state["target"]), (None, None, ""))
        self.assertEqual((state["bytes"], state["kbps"], state["quiet"], state["announce"]), (None, None, 1000, False))
        self.assertEqual(len(state["note"]), 300)
        path.write_text(json.dumps({"mode": "warp", "since": 900, "logic": warp.LOGIC_VERSION, "wg_return": "bad"}),
                        encoding="utf-8")
        self.assertEqual(warp.read_state(self.cfg, 1000)["wg_return"], warp.empty_return())

    def test_bad_return_settings_are_refused(self) -> None:
        for key, value in (
            ("return_after_seconds", 0), ("return_hold_seconds", 0), ("return_probe_interval_seconds", 0),
            ("return_backoff_max_seconds", 60), ("return_quiet_kbps", -1), ("return_wait_seconds", -1),
            ("return_interface", IFACE), ("return_interface", TRANSIT), ("return_interface", "Bad name"),
            ("return_table", TABLE), ("return_listen_port", 51871), ("return_listen_port", 0),
        ):
            with self.subTest(key=key, value=value):
                document = json.loads(json.dumps(self.document))
                document["masque"][key] = value
                with self.assertRaises(ValueError):
                    warp.Config(document)


class TransportCommandTests(MasqueCase):
    """exit-warp transport: оператор закрепляет протокол или возвращает автовыбор."""

    def command(self, choice: str, now: int) -> tuple[int, str, str]:
        self.server.now = now
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(warp.time, "time", return_value=now), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = warp.command_transport(self.cfg, choice)
        return code, out.getvalue(), err.getvalue()

    def test_pinning_masque_moves_the_traffic_without_a_penalty_or_a_notice(self) -> None:
        moment = self.bring_up()
        code, text, _err = self.command("masque", moment + 30)
        self.assertEqual(code, 0)
        self.assertIn("Протокол WARP закреплён: MASQUE.", text)
        state = warp.read_state(self.cfg, moment + 30)
        self.assertEqual((state["mode"], state["transport"]), ("starting", "masque"))
        self.assertEqual(state["recover_seconds"], 60)
        self.assertEqual(state["penalty"]["masque"], 0)
        self.assertIsNone(state["last_fallback"])
        self.assertIsNone(state["episode"])
        self.assertEqual(self.server.notices, [])
        self.assertEqual(self.events()[-1]["reason"], "протокол выбран командой exit-warp transport masque")
        self.assertEqual(self.marker("transport-pin").strip(), "masque")
        moment, state = self.run_until(moment + 60, lambda state: state["mode"] == "warp")
        self.assertEqual(state["transport"], "masque")
        rows = dict((label, value) for label, value, _level in warp.transport_rows(self.cfg, state, moment))
        self.assertEqual(rows["Протокол WARP"], "MASQUE, закреплён командой exit-warp transport masque")
        self.assertEqual(rows["Автовыбор протокола"], "exit-warp transport auto")

    def test_pinned_transport_is_never_changed_automatically(self) -> None:
        self.command("wireguard", 1000)
        self.server.handshake_age = None
        state = self.ticks(1000, self.ROUND * 3)
        self.assertEqual(state["transport"], "wireguard")
        self.assertEqual(self.server.service, "inactive")

    def test_pin_survives_a_reboot(self) -> None:
        moment = self.bring_up()
        self.command("masque", moment + 30)
        (self.dir / "run" / "state.json").unlink()
        state = self.tick(moment + 60)
        self.assertEqual(state["transport"], "masque")

    def test_auto_removes_the_pin_and_keeps_the_current_transport(self) -> None:
        moment = self.bring_up()
        self.command("masque", moment + 30)
        code, text, _err = self.command("auto", moment + 60)
        self.assertEqual(code, 0)
        self.assertIn("выбирается автоматически", text)
        self.assertEqual(self.marker("transport-pin"), "")
        state = warp.read_state(self.cfg, moment + 60)
        self.assertEqual(state["transport"], "masque")
        # Не «WireGuard не отвечает»: WireGuard никто не проверял.
        rows = dict((label, value) for label, value, _level in warp.transport_rows(self.cfg, state, moment + 60))
        self.assertTrue(rows["Протокол WARP"].startswith("MASQUE, выбран командой exit-warp transport"))

    def test_pinned_masque_that_comes_back_moves_the_traffic_without_a_penalty(self) -> None:
        moment = self.bring_up()
        self.command("masque", moment + 30)
        moment, state = self.run_until(moment + 60, lambda state: state["mode"] == "warp")
        # MASQUE пропал (например, программа usque удалена): работает WireGuard.
        self.usque.unlink()
        moment, state = self.run_until(
            moment + 30, lambda state: state["mode"] == "warp" and state["transport"] == "wireguard"
        )
        notices = list(self.server.notices)
        penalty = dict(state["penalty"])
        last = state["last_fallback"]
        self.usque.write_text("#!/bin/false\n", encoding="utf-8")
        state = self.tick(moment + 30)
        self.assertEqual((state["mode"], state["transport"]), ("starting", "masque"))
        self.assertEqual(state["last_fallback"], last)
        self.assertLessEqual(state["penalty"]["masque"], penalty["masque"])
        self.assertEqual(self.server.notices, notices)

    def test_same_transport_changes_nothing(self) -> None:
        moment = self.bring_up()
        before = len(self.events())
        code, text, _err = self.command("wireguard", moment + 30)
        self.assertEqual(code, 0)
        self.assertIn("ничего не меняется", text)
        self.assertEqual(warp.read_state(self.cfg, moment + 30)["mode"], "warp")
        self.assertEqual(len(self.events()), before)

    def test_json_names_the_pin(self) -> None:
        self.command("masque", 1000)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            warp.command_status(self.cfg, mock.Mock(json=True, report=False))
        self.assertEqual(json.loads(out.getvalue())["transport_pin"], "masque")


class HoldTests(WarpCase):
    """Оценка проверки, оценка качества, накопленный срок и срок проверки - точные значения."""

    def state(self, now: int = 100000, **values) -> dict:
        state = warp.empty_state(self.cfg, now)
        state["mode"] = "direct"
        state.update(values)
        return state

    def test_each_address_is_weighed(self) -> None:
        classify = lambda *times: warp.classify_times(self.cfg, list(times))  # noqa: E731
        # Качество - средний вес двух лучших адресов из трёх (нужно 2 ответа):
        # один молчащий или медленный адрес его не снижает.
        self.assertEqual(classify(FAST, FAST, FAST), (1.0, ["G", "G", "G"]))
        self.assertEqual(classify(FAST, FAST, 1.5), (1.0, ["G", "G", "S1"]))
        self.assertEqual(classify(FAST, FAST, None), (1.0, ["G", "G", "F"]))
        self.assertEqual(classify(FAST, 1.5, None), (0.75, ["G", "S1", "F"]))
        self.assertEqual(classify(1.5, 1.5, 1.5), (0.5, ["S1", "S1", "S1"]))
        self.assertEqual(classify(FAST, None, None), (0.5, ["G", "F", "F"]))
        self.assertEqual(classify(SLOW, 4.0, None), (0.0, ["S2", "S2", "F"]))
        # Проверка с задержкой входит в оценку средним весом всех адресов.
        self.assertEqual(warp.mean_weight(["G", "F", "F"]), 0.3333)
        # Все три нужны: качество - средний вес всех, как раньше.
        strict = warp.Config(dict(self.document, probe_quorum=3))
        self.assertEqual(warp.classify_times(strict, [FAST, FAST, None])[0], 0.6667)
        # Ровно на границах: 1 с - ещё хорошо, 2 с - ещё наполовину.
        self.assertEqual(classify(1.0, 2.0, 2.01)[1], ["G", "S1", "S2"])

    def test_quality_follows_the_checks(self) -> None:
        state = self.state()
        state["quality"]["wireguard"] = 100.0
        state["last_sample_at"] = 99990
        checks = {"q": 0.0, "stall": True, "hard": False, "classes": ["S2"] * 3, "connected": 3}
        warp.update_scores(self.cfg, state, "wireguard", checks, 100000)
        self.assertAlmostEqual(state["quality"]["wireguard"], 70.711, places=2)
        warp.update_scores(self.cfg, state, "wireguard", checks, 100010)
        self.assertAlmostEqual(state["quality"]["wireguard"], 50.0, places=2)
        # Проверка после пропущенного запуска таймера весит как одна, а не как три.
        warp.update_scores(self.cfg, state, "wireguard", dict(checks, q=1.0, stall=False), 100040)
        self.assertAlmostEqual(state["quality"]["wireguard"], 64.645, places=2)
        # Проверки с качеством 0,67 без задержки (все три адреса нужны, один медленный):
        # оценка сходится к 67 и трафик не уходит.
        state["quality"]["wireguard"] = 100.0
        for index in range(30):
            warp.update_scores(self.cfg, state, "wireguard", dict(checks, q=0.6667, stall=False), 100050 + 10 * index)
        self.assertGreater(state["quality"]["wireguard"], 66)
        self.assertGreater(state["quality"]["wireguard"], self.cfg.quality_leave)

    def test_hold_formula(self) -> None:
        now = 100000
        hold = lambda **values: warp.hold_seconds(self.cfg, self.state(now, **values), "wireguard", now)  # noqa: E731
        penalty = lambda value: {"wireguard": float(value), "masque": 0.0, "at": now}  # noqa: E731
        self.assertEqual(hold(), (90, "base"))
        self.assertEqual(hold(penalty=penalty(1000)), (90, "base"))
        self.assertEqual(hold(penalty=penalty(2000)), (150, "penalty"))
        self.assertEqual(hold(penalty=penalty(20000)), (600, "penalty"))
        self.assertEqual(hold(lulls=[[now - 100, 60], [now - 50, 30]]), (90, "base"))
        self.assertEqual(hold(lulls=[[now - 100, 120]]), (180, "lull"))
        self.assertEqual(hold(lulls=[[now - 100, 179]]), (269, "lull"))
        self.assertEqual(hold(lulls=[[now - 1900, 120]]), (90, "base"), "затишье старше получаса забыто")
        self.assertEqual(hold(lulls=[[now - 100, 120]], penalty=penalty(3000)), (210, "penalty"))
        # Штраф убывает и пока трафик идёт напрямую: через 15 минут срок короче.
        state = self.state(now, penalty={"wireguard": 3000.0, "masque": 0.0, "at": now - 900})
        self.assertEqual(warp.hold_seconds(self.cfg, state, "wireguard", now), (120, "penalty"))
        self.assertEqual(warp.hold_seconds(self.cfg, self.state(now, mode="starting"), "wireguard", now), (60, "start"))

    def test_lulls_are_counted_between_real_stalls_only(self) -> None:
        now = 100000
        state = self.state(now)
        bad = {"q": 0.0, "stall": True, "hard": False, "classes": [], "connected": 3}
        good = {"q": 1.0, "stall": False, "hard": False, "classes": [], "connected": 3}
        # Перебой (две проверки), затишье 60 с с одной медленной проверкой внутри, перебой.
        sequence = [bad, bad] + [good] * 3 + [bad] + [good] * 2 + [bad, bad, bad, good]
        for index, checks in enumerate(sequence):
            warp.update_scores(self.cfg, state, "wireguard", checks, now + 10 * index)
        self.assertEqual(state["lulls"], [[now + 90, 60]])
        self.assertEqual(state["clean_since"], now + 110)
        # Затишье длиннее 180 с не запоминается.
        for index in range(20):
            warp.update_scores(self.cfg, state, "wireguard", good, now + 120 + 10 * index)
        warp.update_scores(self.cfg, state, "wireguard", bad, now + 330)
        warp.update_scores(self.cfg, state, "wireguard", bad, now + 340)
        self.assertEqual(state["lulls"], [[now + 90, 60]])

    def test_owner_chaos_lulls_never_bounce_and_two_minute_lulls_are_learned(self) -> None:
        state = self.state(100000, lulls=[[99900, 60], [99950, 30]])
        self.assertEqual(warp.hold_seconds(self.cfg, state, "wireguard", 100000)[0], 90)
        reason = warp.hold_reason_text(self.cfg, self.state(100000, lulls=[[99900, 120]]), "wireguard", 100000)
        self.assertEqual(reason, "180 с: затишья между перебоями за 30 мин были по 120 с (×1,5)")


class StickyPathTests(WarpCase):
    """Соединение остаётся на пути, которым вышло: переключение меняет путь только новых соединений."""

    def setUp(self) -> None:
        super().setUp()
        # Перевод прямых соединений на WARP после возврата по умолчанию выключен
        # (direct_linger_seconds: 0); здесь проверяется он сам, с прежним сроком.
        self.document["direct_linger_seconds"] = 900
        self.cfg = warp.Config(self.document)

    def test_marks_rules_are_exactly_these_and_are_restored(self) -> None:
        self.bring_up()
        self.assertEqual(self.server.firewall[("mangle", "PREROUTING")], [
            ["-i", TRANSIT, "-j", "CONNMARK", "--restore-mark", "--nfmask", "0x300000", "--ctmask", "0x300000"],
        ])
        self.assertIn(["-i", TRANSIT, "-o", IFACE, *UNMARKED, "-j", "CONNMARK", "--set-xmark", WARP_MARK],
                      self.server.firewall[("mangle", "FORWARD")])
        self.assertIn(["-i", TRANSIT, "!", "-o", IFACE, *UNMARKED, "-j", "CONNMARK", "--set-xmark", DIRECT_MARK],
                      self.server.firewall[("mangle", "FORWARD")])
        for table, chain, rule in warp.sticky_firewall(self.cfg):
            self.assertEqual((table, rule[:2]), ("mangle", ["-i", TRANSIT]))
            self.assertIn(chain, ("PREROUTING", "FORWARD"))
        self.assertEqual(self.server.own_rules()[:2], STICKY)
        # Правила удалены посторонней программой: следующая проверка их восстанавливает.
        self.server.rules = [rule for rule in self.server.rules if rule not in STICKY]
        self.server.firewall[("mangle", "PREROUTING")] = []
        self.tick(1100)
        self.assertEqual(self.server.own_rules()[:2], STICKY)
        self.assertEqual(self.server.firewall, FIREWALL)
        self.assertEqual(self.server.cuts, [])

    def test_rules_the_server_does_not_echo_back_turn_marks_off_instead_of_piling_up(self) -> None:
        real = self.server.iptables

        def forgetful(args, done):
            # iptables этого сервера не узнаёт правило CONNMARK, которое только что добавил.
            if args[2] == "-C" and "CONNMARK" in args:
                return done(1)
            return real(args, done)

        with mock.patch.object(self.server, "iptables", forgetful):
            state = self.ticks(1000, 3, step=10)
        self.assertFalse(state["sticky"]["ok"])
        self.assertEqual(state["sticky"]["reason"], "iptables не узнаёт добавленное правило отметок")
        self.assertEqual([rule for rules in self.server.firewall.values() for rule in rules if "CONNMARK" in rule], [])
        self.assertEqual(self.server.own_rules(), PERMANENT)
        # ip rule показывает правило по-своему: то же решение.
        self.server.rules = list(SYSTEM_RULES)
        (self.dir / "run" / "state.json").unlink()
        real_ip = self.server.ip

        def rewriting(args, done):
            result = real_ip(args, done)
            if args[:2] == ["rule", "show"]:
                return done(0, result.stdout.replace("0x100000/0x300000", "0x100000/0x700000"))
            return result

        with mock.patch.object(self.server, "ip", rewriting):
            state = self.tick(2000)
        self.assertFalse(state["sticky"]["ok"])
        self.assertIn("ip rule показывает правила отметок", state["sticky"]["reason"])
        self.assertEqual([rule for rule in self.server.rules if "fwmark" in rule[1]], [])

    def test_long_stall_cuts_warp_connections_after_two_minutes(self) -> None:
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 2, step=10)
        state = self.ticks(now + 30, 10, step=10)
        self.assertEqual(self.server.cuts, [], "до конца срока ожидания соединения через WARP живы")
        self.assertEqual(state["drain_until"], now + 140)
        state = self.tick(now + 140)
        self.assertEqual(self.server.cuts, [WARP_MARK])
        self.assertEqual((state["warp_flows"], state["drain_until"]), (False, None))
        self.assertIn("перебой WARP длится дольше срока ожидания: соединения клиентов через WARP оборваны",
                      self.logged)

    def test_warp_connections_survive_when_warp_returns_first(self) -> None:
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 6, step=10)
        self.server.warp_delay = FAST
        moment = now + 70
        state = self.tick(moment)
        while state["mode"] != "warp":
            moment += 10
            state = self.tick(moment)
        self.assertEqual(self.server.cuts, [])
        self.assertTrue(state["warp_flows"])

    def test_short_stalls_while_direct_do_not_cut(self) -> None:
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 6, step=10)
        # Затишье 30 с, перебой 100 с, затишье 30 с, перебой 100 с: ни один перебой
        # не длится дольше двух минут от своего начала.
        moment = now + 70
        for kind, seconds in (("fast", 30), ("slow", 100), ("fast", 30), ("slow", 100)):
            self.server.warp_delay = FAST if kind == "fast" else SLOW
            state = self.ticks(moment, seconds // 10, step=10)
            moment += seconds
        self.assertEqual(state["mode"], "direct")
        self.assertEqual(self.server.cuts, [])
        self.assertTrue(state["warp_flows"])

    def test_dead_tunnel_while_direct_cuts_warp_connections_at_once(self) -> None:
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 2, step=10)
        self.server.warp_answers = 0
        state = self.ticks(now + 30, 2, step=10)
        self.assertEqual(self.server.cuts, [WARP_MARK])
        self.assertFalse(state["warp_flows"])

    def test_direct_connections_move_to_warp_fifteen_minutes_after_the_return(self) -> None:
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 2, step=10)
        self.server.warp_delay = FAST
        moment = now + 30
        state = self.tick(moment)
        while state["mode"] != "warp":
            moment += 10
            state = self.tick(moment)
        self.assertEqual(self.server.cuts, [])
        self.ticks(moment + 10, 89, step=10)
        self.assertEqual(self.server.cuts, [])
        state = self.tick(moment + 900)
        self.assertEqual(self.server.cuts, [DIRECT_MARK])
        self.assertIsNone(state["linger_at"])
        self.assertIn("соединения клиентов, оставшиеся на прямом выходе после перебоя, переведены на WARP",
                      self.logged)

    def test_departure_before_the_linger_keeps_direct_connections(self) -> None:
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 2, step=10)
        self.server.warp_delay = FAST
        moment = now + 30
        state = self.tick(moment)
        while state["mode"] != "warp":
            moment += 10
            state = self.tick(moment)
        self.server.warp_delay = SLOW
        state = self.ticks(moment + 300, 2, step=10)
        self.assertIsNone(state["linger_at"])
        # Перебой идёт и после того срока: переводить оставшихся напрямую некуда.
        self.ticks(moment + 320, 70, step=10)
        self.assertEqual(self.server.cuts, [WARP_MARK])

    def test_off_cuts_warp_connections_and_down_removes_the_marks(self) -> None:
        now = self.bring_up()
        warp.write_operator(self.cfg, True)
        self.tick(now + 10)
        self.assertEqual(self.server.cuts, [WARP_MARK])
        warp.command_down(self.cfg)
        self.assertEqual(self.server.rules, SYSTEM_RULES)
        self.assertEqual([rules for rules in self.server.firewall.values() if rules], [])

    def test_upgrade_keeps_existing_connections(self) -> None:
        # Состояние прежней программы с трафиком через WARP: новая ставит правила
        # отметок и ничего не обрывает.
        folder = self.dir / "run"
        folder.mkdir()
        now = 100000
        self.server.now = now
        self.tick(now - 100)
        (folder / "state.json").write_text(json.dumps({"mode": "warp", "since": now - 3600, "checked": now - 10}),
                                           encoding="utf-8")
        self.server.firewall = {key: [rule for rule in rules if "CONNMARK" not in rule]
                                for key, rules in self.server.firewall.items()}
        self.server.rules = [rule for rule in self.server.rules if rule not in STICKY] + SWITCH
        self.server.cuts.clear()
        self.server.flushes.clear()
        state = self.tick(now)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual(self.server.firewall, FIREWALL)
        self.assertEqual((self.server.cuts, self.server.flushes), ([], []))


class RedialTests(WarpCase):
    """Переподключение туннеля, пока трафик идёт напрямую, а перебои продолжаются."""

    def test_wireguard_steps_the_port_on_schedule_and_keeps_its_own_port(self) -> None:
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 2, step=10)
        left = now + 20
        moments, ports = [], []
        endpoint = self.server.endpoint()
        for offset in range(30, 3200, 30):
            self.tick(left + offset - 20)
            if self.server.endpoint() != endpoint:
                endpoint = self.server.endpoint()
                moments.append(left + offset - 20 - left)
                ports.append(endpoint.rsplit(":", 1)[1])
        self.assertEqual(moments[:4], [130, 430, 1330, 3130])
        self.assertEqual(ports[:4], ["500", "1701", "4500", "2408"])
        self.assertEqual(self.server.interfaces[IFACE]["listen_port"], 51871)
        self.assertTrue(any(line.startswith(f"переподключение WARP: сервер Cloudflare {ENDPOINT_ADDRESS}:500 (качество до: ")
                            for line in self.logged))
        self.assertTrue(any(line.startswith("после переподключения WARP качество") for line in self.logged))

    def test_no_redial_while_clean_checks_are_being_collected(self) -> None:
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 2, step=10)
        self.server.warp_answers = 2
        self.server.warp_delay = FAST
        self.ticks(now + 30, 60, step=10)
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:2408")

    def test_wireguard_redial_is_reverted_when_the_tunnel_stops_answering(self) -> None:
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 2, step=10)
        self.ticks(now + 30, 12, step=10)
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:500")
        self.server.warp_answers = 0
        state = self.ticks(now + 150, 3, step=10)
        self.assertEqual(self.server.endpoint(), f"{ENDPOINT_ADDRESS}:2408")
        self.assertEqual(state["redial"]["verifying"], 0)
        self.assertIn(
            f"переподключение WARP не помогло: туннель не отвечал; возвращён сервер Cloudflare {ENDPOINT_ADDRESS}:2408",
            self.logged,
        )

    def test_reverted_ports_are_skipped_by_the_next_redial(self) -> None:
        # Туннель не отвечает: каждый шаг возвращается через три проверки, и
        # следующий пробует уже другой порт, а не снова тот же.
        now = self.bring_up()
        self.server.warp_delay = SLOW
        self.ticks(now + 10, 2, step=10)
        self.server.warp_answers = 0
        tried = []
        endpoint = self.server.endpoint()
        for offset in range(30, 4000, 10):
            self.tick(now + offset)
            if self.server.endpoint() != endpoint:
                endpoint = self.server.endpoint()
                tried.append(endpoint.rsplit(":", 1)[1])
        stepped = [port for port in tried if port != "2408"]
        self.assertEqual(stepped[:3], ["500", "1701", "4500"], tried)

    def test_return_waits_while_the_redial_is_verified(self) -> None:
        state = warp.empty_state(self.cfg, 1000)
        state["redial"]["verifying"] = 2
        state.update({"mode": "direct", "credit": 600})
        state["quality"]["wireguard"] = 100.0
        checks = {"q": 1.0, "stall": False, "hard": False, "ok": True, "classes": ["G"] * 3, "connected": 3,
                  "handshake_age": 20, "endpoint": f"{ENDPOINT_ADDRESS}:500", "uplink": None, "reason": ""}
        profile = warp.parse_profile(PROFILE)
        warp.decide(self.cfg, state, profile, "wireguard", checks, 1010)
        self.assertEqual(state["mode"], "direct")
        warp.decide(self.cfg, state, profile, "wireguard", checks, 1020)
        self.assertEqual(state["mode"], "warp")


class MasqueRedialTests(MasqueCase):
    def on_masque(self) -> int:
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.transport_pin_file.write_text("masque\n", encoding="utf-8")
        moment, _state = self.run_until(1000, lambda state: state["mode"] == "warp", step=10)
        return moment

    def test_masque_restarts_only_when_no_warp_connection_is_left(self) -> None:
        moment = self.on_masque()
        self.server.masque_delay = SLOW
        self.ticks(moment + 10, 2, step=10)
        left = moment + 20
        self.ticks(left + 10, 11, step=10)
        self.assertEqual(self.server.masque_restarts, 0)
        state = self.tick(left + 120)
        # Перебой продлился две минуты: соединения через WARP оборваны, и только
        # потом служба перезапущена.
        self.assertEqual(self.server.cuts, [WARP_MARK])
        self.assertEqual(self.server.masque_restarts, 1)
        self.assertEqual(state["quality"]["masque"], 0.0)
        self.assertTrue(any(line.startswith("переподключение WARP: служба MASQUE перезапущена (качество до: ")
                            for line in self.logged))

    def test_choppy_masque_is_restarted_once_the_drain_time_is_over(self) -> None:
        # Перебои по 90 с с затишьями по 20 с: ни один не длиннее срока ожидания,
        # и соединения через WARP по сроку не обрываются. Туннель, который лечит
        # только перезапуск, их не ждёт без конца: после drain_seconds они
        # обрываются, и служба перезапускается (раньше - никогда, 3 часа напрямую).
        moment = self.on_masque()
        self.server.masque_delay = SLOW
        state = self.ticks(moment + 10, 2, step=10)
        self.assertEqual(state["mode"], "direct")
        left = moment + 20
        first = None
        for index in range(1, 40):
            self.server.masque_delay = FAST if index % 11 in (9, 10) else SLOW
            state = self.tick(left + 10 * index)
            if first is None and self.server.masque_restarts:
                first = left + 10 * index
                self.assertEqual(self.server.cuts, [WARP_MARK])
                self.assertFalse(state["warp_flows"])
        self.assertEqual(first, left + self.cfg.drain_seconds)
        self.assertIn("соединения клиентов через WARP оборваны перед перезапуском MASQUE", self.logged)

    def test_exit_warp_on_restarts_masque_even_with_warp_connections(self) -> None:
        # exit-warp on обещает переподключить туннель сейчас: открытые через WARP
        # соединения его не держат (раньше forced молча сбрасывался).
        state = warp.empty_state(self.cfg, 1000)
        state.update({"mode": "starting", "since": 1000, "warp_flows": True, "transport": "masque"})
        state["redial"]["forced"] = True
        checks = {"service": "active", "stall": False}
        self.assertTrue(warp.redial_due(self.cfg, state, "masque", checks, 1010))
        state["redial"]["forced"] = False
        self.assertFalse(warp.redial_due(self.cfg, state, "masque", checks, 1010))

    def test_short_stalls_right_after_the_departure_keep_warp_connections(self) -> None:
        # Первые drain_seconds после ухода соединения через WARP ждут: перезапуска нет.
        moment = self.on_masque()
        self.server.masque_delay = SLOW
        self.ticks(moment + 10, 2, step=10)
        left = moment + 20
        for index in range(1, 12):
            self.server.masque_delay = FAST if index % 3 == 0 else SLOW
            state = self.tick(left + 10 * index)
        self.assertEqual(state["mode"], "direct")
        self.assertTrue(state["warp_flows"])
        self.assertEqual(self.server.masque_restarts, 0)


class TransportCommandWithoutMasqueTests(WarpCase):
    def test_masque_cannot_be_pinned_where_it_is_not_installed(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = warp.command_transport(self.cfg, "masque")
        self.assertEqual(code, 1)
        self.assertIn("MASQUE на этом сервере не установлен", err.getvalue())
        self.assertFalse((self.dir / "lib" / "transport-pin").exists())

    def test_command_line_knows_the_command_and_its_choices(self) -> None:
        source = PROGRAM.read_text(encoding="utf-8")
        self.assertIn('choices=["wireguard", "masque", "auto"]', source)


# --- Шаблоны роли и её связи с остальными ролями ---


class ExceptionCase(WarpCase):
    """EXIT с правилами мимо WARP: адреса серверов каскада и список warp-bypass."""

    def setUp(self) -> None:
        super().setUp()
        self.document.update(bypass_dscp=7, service_addresses=list(reversed(SERVICE_ADDRESSES)))
        self.cfg = warp.Config(self.document)
        self.extra_rules = SERVICE + BYPASS
        self.extra_firewall = BYPASS_FIREWALL

    def chain(self) -> list[list[str]]:
        return self.server.firewall.get(("mangle", BYPASS_CHAIN), [])

    def jumps(self) -> list[list[str]]:
        return [rule for rule in self.server.firewall.get(("mangle", "PREROUTING"), []) if rule[-1] == BYPASS_CHAIN]


class ExceptionTests(ExceptionCase):
    def test_rules_come_first_on_the_very_first_check_even_without_registration(self) -> None:
        self.profile_path.unlink()
        state = self.tick(1000)
        self.assertEqual(state["mode"], "unregistered")
        self.assertEqual(self.server.own_rules(), SERVICE + BYPASS)
        self.assertEqual(self.chain(), BYPASS_CHAIN_RULES)
        self.assertEqual(self.jumps(), [["-i", TRANSIT, "-j", BYPASS_CHAIN]])
        self.assertEqual(state["exceptions"], {"ok": True, "reason": ""})

    def test_order_of_priorities_puts_them_before_every_rule_of_the_watchdog(self) -> None:
        self.bring_up()
        rules = self.server.own_rules()
        self.assertEqual(rules, SERVICE + BYPASS + STICKY + PERMANENT + SWITCH)
        # Служебные адреса раньше правила отметки WARP: соединение, открытое
        # когда-то через WARP, к серверу каскада тоже уходит напрямую.
        self.assertLess(max(priority for priority, _selector in SERVICE), STICKY[0][0])
        self.assertLess(BYPASS[0][0], STICKY[0][0])
        self.assertEqual((self.cfg.service_priority, self.cfg.bypass_priority), (PRIORITY - 4, PRIORITY - 3))

    def test_second_check_changes_nothing(self) -> None:
        moment = self.bring_up()
        self.tick(moment + 10)
        self.server.calls.clear()
        self.tick(moment + 20)
        self.assertEqual(self.server.changes(), [])
        # -S печатает метку DSCP шестнадцатеричной: сверка от этого не ломается.
        listing = self.server.run(["iptables", "-w", "10", "-t", "mangle", "-S", BYPASS_CHAIN]).stdout
        self.assertIn("--dscp 0x07", listing)

    def test_lost_and_foreign_rules_are_put_right(self) -> None:
        moment = self.bring_up()
        self.server.rules.remove(SERVICE[1])
        self.server.rules.append((PRIORITY - 4, ["to", "192.0.2.99", "lookup", "main"]))
        self.server.rules.remove(BYPASS[0])
        self.extra_rules = SERVICE + BYPASS + [(PRIORITY - 4, ["to", "192.0.2.99", "lookup", "main"])]
        self.tick(moment + 10)
        self.assertEqual([rule for rule in self.server.own_rules() if rule[0] < STICKY[0][0]], SERVICE + BYPASS)

    def test_chain_with_a_missing_or_misplaced_rule_is_rebuilt_in_order(self) -> None:
        moment = self.bring_up()
        del self.chain()[1]
        self.tick(moment + 10)
        self.assertEqual(self.chain(), BYPASS_CHAIN_RULES)
        self.chain().reverse()
        self.tick(moment + 20)
        self.assertEqual(self.chain(), BYPASS_CHAIN_RULES)
        self.server.firewall[("mangle", "PREROUTING")].remove(["-i", TRANSIT, "-j", BYPASS_CHAIN])
        self.tick(moment + 30)
        self.assertEqual(self.jumps(), [["-i", TRANSIT, "-j", BYPASS_CHAIN]])

    def test_failure_is_logged_once_and_does_not_touch_switching(self) -> None:
        self.server.dscp_missing = True
        moment = self.bring_up()
        state = self.tick(moment + 10)
        self.assertEqual(state["mode"], "warp")
        self.assertFalse(state["exceptions"]["ok"])
        self.assertIn("нет модуля dscp", state["exceptions"]["reason"])
        failures = [line for line in self.logged if line.startswith("соединения мимо WARP идут обычным путём")]
        self.assertEqual(len(failures), 1)
        # Половина цепочки соединения не отмечала бы: цепочка остаётся пустой.
        self.assertEqual(self.chain(), [])
        # Служебные адреса от модуля dscp не зависят.
        self.assertEqual([rule for rule in self.server.own_rules() if rule[0] == PRIORITY - 4], SERVICE)
        lines = "\n".join(warp.status_lines(self.cfg, state, moment + 10))
        self.assertIn("Мимо WARP: не действует: правила обхода WARP не создаются", lines)
        self.assertIn("мимо WARP не действует", warp.report_row(self.cfg, state, moment + 10)[2])
        self.server.dscp_missing = False
        state = self.tick(moment + 20)
        self.assertTrue(state["exceptions"]["ok"])
        self.assertEqual(self.chain(), BYPASS_CHAIN_RULES)
        self.assertIn("правила мимо WARP (служебные адреса, список warp-bypass) снова на месте", self.logged)

    def test_rules_stay_in_direct_mode_and_while_the_operator_keeps_warp_off(self) -> None:
        moment = self.bring_up()
        self.break_handshake()
        state = self.ticks(moment + 10, 3, step=10)
        self.assertEqual(state["mode"], "direct")
        self.assertEqual(self.server.own_rules(), SERVICE + BYPASS + STICKY + PERMANENT)
        self.assertEqual(self.chain(), BYPASS_CHAIN_RULES)

    def test_cuts_of_either_path_never_touch_bypass_connections(self) -> None:
        state = self.tick(1000)
        warp.cut_connections(self.cfg, state, "warp")
        warp.cut_connections(self.cfg, state, "direct")
        self.assertNotIn(BYPASS_MARK, self.server.cuts)
        self.assertEqual(sorted(set(self.server.cuts)), sorted({WARP_MARK, DIRECT_MARK}) if self.server.cuts else [])

    def test_down_removes_every_rule_and_the_chain(self) -> None:
        self.bring_up()
        warp.command_down(self.cfg)
        self.assertEqual(self.server.own_rules(), [])
        self.assertNotIn(("mangle", BYPASS_CHAIN), self.server.chains)
        self.assertEqual(self.jumps(), [])

    def test_turning_the_bypass_off_removes_its_rule_and_chain_only(self) -> None:
        moment = self.bring_up()
        self.cfg = warp.Config(dict(self.document, bypass_dscp=0))
        self.tick(moment + 10)
        self.assertEqual(self.server.own_rules(), SERVICE + STICKY + PERMANENT + SWITCH)
        self.assertNotIn(("mangle", BYPASS_CHAIN), self.server.chains)
        self.assertEqual(self.jumps(), [])
        self.cfg = warp.Config(dict(self.document, bypass_dscp=0, service_addresses=[]))
        self.tick(moment + 20)
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)

    def test_without_the_settings_nothing_is_created(self) -> None:
        self.cfg = warp.Config({key: value for key, value in self.document.items()
                                if key not in ("bypass_dscp", "service_addresses")})
        self.assertEqual((self.cfg.bypass_dscp, self.cfg.service_addresses), (0, []))
        self.bring_up()
        self.assertEqual(self.server.own_rules(), STICKY + PERMANENT + SWITCH)
        self.assertEqual(self.server.chains, set())
        changing = [argv for argv in self.server.changes() if argv[0] == "iptables" and BYPASS_CHAIN in argv]
        self.assertEqual(changing, [])

    def test_status_names_the_rules_and_counts_bypass_connections(self) -> None:
        moment = self.bring_up()
        state = self.tick(moment + 10)
        self.server.connections[BYPASS_MARK] = 4
        with mock.patch.object(warp.os, "geteuid", return_value=0):
            counts = warp.connection_counts(self.cfg, state)
        self.assertEqual(counts["bypass"], 4)
        lines = "\n".join(warp.status_lines(self.cfg, state, moment + 10, counts))
        self.assertIn("Серверы каскада: напрямую, мимо WARP: 3 адреса (правило 4086)", lines)
        self.assertIn(
            "Обход WARP: сайты из списка warp-bypass на ENTRY - напрямую, с адреса этого сервера; соединений "
            "сейчас: 4",
            lines,
        )
        self.assertIn(
            "Что идёт через WARP: трафик клиентов каскада и запросы резолвера EXIT, кроме соединений к серверам "
            "каскада и сайтов из списка warp-bypass на ENTRY; трафик самого сервера - всегда напрямую",
            lines,
        )
        # Без обхода строки и ключа в подсчёте нет.
        plain = warp.Config({key: value for key, value in self.document.items()
                             if key not in ("bypass_dscp", "service_addresses")})
        with mock.patch.object(warp.os, "geteuid", return_value=0):
            self.assertNotIn("bypass", warp.connection_counts(plain, state))
        self.assertNotIn("Обход WARP", "\n".join(warp.status_lines(plain, state, moment + 10)))
        self.assertEqual(warp.plural(1, "адрес", "адреса", "адресов"), "адрес")
        self.assertEqual(warp.plural(11, "адрес", "адреса", "адресов"), "адресов")
        self.assertEqual(warp.plural(22, "адрес", "адреса", "адресов"), "адреса")

    def test_state_with_a_broken_record_reads_safely(self) -> None:
        state = self.tick(1000)
        state["exceptions"] = "сломано"
        warp.write_state(self.cfg, state)
        self.assertEqual(warp.read_state(self.cfg, 1010)["exceptions"], {"ok": True, "reason": ""})
        state["exceptions"] = {"ok": False, "reason": "x" * 1000}
        warp.write_state(self.cfg, state)
        self.assertEqual(len(warp.read_state(self.cfg, 1010)["exceptions"]["reason"]), 300)


class MasqueExceptionTests(MasqueCase):
    """Правила мимо WARP от протокола не зависят: интерфейс и таблица у MASQUE те же."""

    def test_masque_tunnel_keeps_the_same_rules(self) -> None:
        self.document.update(bypass_dscp=7, service_addresses=SERVICE_ADDRESSES)
        self.cfg = warp.Config(self.document)
        self.extra_rules = SERVICE + BYPASS
        self.extra_firewall = BYPASS_FIREWALL
        moment = self.silent_wireguard()
        _moment, state = self.run_until(moment, lambda current: current["mode"] == "warp", step=10)
        self.assertEqual(state["transport"], "masque")
        self.assertEqual([rule for rule in self.server.own_rules() if rule[0] < STICKY[0][0]], SERVICE + BYPASS)
        self.assertEqual(self.server.firewall[("mangle", BYPASS_CHAIN)], BYPASS_CHAIN_RULES)


def environment() -> jinja2.Environment:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, trim_blocks=True, keep_trailing_newline=True)
    env.filters["bool"] = lambda value: value is True or str(value).strip().lower() in ("true", "yes", "1", "on")
    env.filters["to_nice_json"] = lambda value, **kwargs: json.dumps(value, indent=4, **kwargs)
    env.filters["to_json"] = lambda value, **kwargs: json.dumps(value, **kwargs)
    env.filters["quote"] = lambda value: "'" + str(value).replace("'", "'\\''") + "'"
    return env


def role_defaults() -> dict:
    return yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))


def render_role(name: str, **variables) -> str:
    env = environment()
    context = {}
    for key, value in role_defaults().items():
        context[key] = env.from_string(value).render(**context) if isinstance(value, str) and "{{" in value else value
    context.update(
        exit_awg_interface=TRANSIT, exit_awg_subnet=SUBNET, awg3_peer_tunnel_address="10.77.0.2",
        inventory_hostname="exit-managed", groups={"exit": ["exit-managed"]},
    )
    context.update(variables)
    return env.from_string((ROLE / "templates" / name).read_text(encoding="utf-8")).render(**context)


class TemplateTests(unittest.TestCase):
    def test_default_settings_load_into_the_program(self) -> None:
        document = json.loads(render_role("config.json.j2"))
        cfg = warp.Config(document)
        self.assertEqual((cfg.interface, cfg.table, cfg.rule_priority, cfg.listen_port), (IFACE, 4100, 4090, 51871))
        self.assertEqual((cfg.mtu, cfg.mss, cfg.keepalive), (1280, 1240, 25))
        self.assertEqual((cfg.trace_interval, cfg.endpoint_rotate_ticks), (60, 4))
        # Другие адреса Cloudflare: адрес из профиля отвечает не всем сетям.
        self.assertEqual(len(cfg.endpoint_addresses), 4)
        self.assertEqual(len(set(cfg.endpoint_addresses)), 4)
        self.assertEqual(cfg.handshake_max_age, 180)
        self.assertEqual(cfg.endpoint_ports, [2408, 500, 1701, 4500])
        self.assertEqual(cfg.trace_hosts, ["1.1.1.1", "1.0.0.1"])
        # TLS-рукопожатие через туннель до 1 с - хорошо, до 2 с - наполовину, тайм-аут - 4 с.
        self.assertEqual((cfg.probe_timeout, cfg.probe_slow, cfg.probe_good), (4.0, 2.0, 1.0))
        # Логика выбора пути: значения в программе по умолчанию те же, что ставит роль.
        defaults = warp.Config({key: document[key] for key in (
            "interface", "table", "rule_priority", "listen_port", "profile_path", "transit_interface",
            "transit_subnet", "probe_targets", "state_dir", "data_dir",
        )})
        for name in ("fail_threshold", "quality_half_life", "quality_leave", "quality_return", "hold_base", "hold_slope",
                     "hold_max", "penalty_step", "penalty_half_life", "lull_factor", "lull_max", "lull_window",
                     "start_seconds", "drain_seconds", "direct_linger_seconds", "redial_schedule",
                     "transport_trial_seconds", "transport_trial_soon_seconds", "transport_backoff_seconds",
                     "transport_backoff_max_seconds", "transport_backoff_reset_seconds", "episode_calm_seconds",
                     "notice_direct_seconds", "notice_departures", "notice_reminder_seconds", "notice_daily_cap",
                     "probe_good"):
            with self.subTest(name=name):
                self.assertEqual(getattr(cfg, name), getattr(defaults, name))
        self.assertEqual((cfg.fail_threshold, cfg.quality_leave, cfg.quality_return, cfg.hold_base, cfg.hold_max),
                         (2, 55, 90, 90, 600))
        self.assertEqual(cfg.redial_schedule, [120, 300, 900, 1800])
        self.assertEqual(cfg.obsolete, [])
        self.assertEqual((cfg.transit_interface, cfg.transit_subnet, cfg.peer_address), (TRANSIT, SUBNET, "10.77.0.2"))
        self.assertEqual(document["profile_path"], "/etc/kalimera-warp/profile.conf")
        self.assertEqual(document["state_dir"], "/run/kalimera-exit-warp")
        self.assertEqual(document["data_dir"], "/var/lib/kalimera-exit-warp")
        # Без резолвера EXIT и без Telegram этих частей нет.
        self.assertEqual((cfg.resolver_user, cfg.notify_command, cfg.server_label), ("", [], ""))
        self.assertNotIn("PrivateKey", json.dumps(document))
        for removed in ("recover_seconds", "recover_max_seconds", "give_up_seconds"):
            self.assertNotIn(removed, json.dumps(document))

    def test_service_addresses_come_from_the_inventory(self) -> None:
        """Мимо WARP - адреса ENTRY, второго EXIT и FRONT; свой адрес и имена - нет."""
        hostvars = {
            "entry-managed": {
                "runtime_secrets_advertise_ipv4": "192.0.2.10", "front_public_ipv4": "203.0.113.30",
                "front_previous_public_ipv4": "203.0.113.31", "front_replacement_state": "active",
            },
            "exit-managed": {"ansible_host": "198.51.100.10", "runtime_secrets_advertise_ipv4": "198.51.100.10"},
            "exit-standby": {"ansible_host": "198.51.100.20"},
            "front-managed": {"ansible_host": "front.example.invalid"},
        }
        groups = {"entry": ["entry-managed"], "exit": ["exit-managed", "exit-standby"], "front": ["front-managed"]}
        common = dict(groups=groups, hostvars=hostvars, security_interserver_peer_ipv4="192.0.2.10")
        primary = json.loads(render_role(
            "config.json.j2", ansible_host="198.51.100.10", runtime_secrets_advertise_ipv4="198.51.100.10", **common
        ))
        self.assertEqual(primary["service_addresses"], ["192.0.2.10", "198.51.100.20", "203.0.113.30"])
        self.assertEqual(primary["bypass_dscp"], 7)
        cfg = warp.Config(primary)
        self.assertEqual((cfg.service_priority, cfg.bypass_priority, cfg.bypass_dscp), (4086, 4087, 7))
        # Резервный EXIT видит основной; свой адрес в список не попадает.
        standby = json.loads(render_role(
            "config.json.j2", inventory_hostname="exit-standby", ansible_host="198.51.100.20", **common
        ))
        self.assertEqual(standby["service_addresses"], ["192.0.2.10", "198.51.100.10", "203.0.113.30"])
        # Пока FRONT заменяется, прежний адрес тоже свой.
        hostvars["entry-managed"]["front_replacement_state"] = "prepared"
        prepared = json.loads(render_role("config.json.j2", ansible_host="198.51.100.10", **common))
        self.assertIn("203.0.113.31", prepared["service_addresses"])
        # Один EXIT без FRONT: только ENTRY. Адрес с ведущим нулём и мусор отбрасываются.
        single = json.loads(render_role(
            "config.json.j2", security_interserver_peer_ipv4="192.0.2.010", ansible_host="198.51.100.10",
        ))
        self.assertEqual(single["service_addresses"], [])
        alone = json.loads(render_role(
            "config.json.j2", security_interserver_peer_ipv4="192.0.2.10", ansible_host="198.51.100.10",
        ))
        self.assertEqual(alone["service_addresses"], ["192.0.2.10"])
        # Обход выключается одной переменной.
        self.assertEqual(json.loads(render_role("config.json.j2", exit_warp_bypass_dscp=0))["bypass_dscp"], 0)

    def test_role_refuses_inconsistent_thresholds(self) -> None:
        tasks = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        for condition in (
            "exit_warp_probe_good_seconds | float < exit_warp_probe_slow_seconds | float",
            "exit_warp_quality_leave | int < exit_warp_quality_return | int",
            "exit_warp_hold_base_seconds | int <= exit_warp_hold_max_seconds | int",
            "exit_warp_lull_factor | float >= 1",
            "exit_warp_drain_seconds | int >= 0",
            "exit_warp_notice_daily_cap | int >= 1",
            "exit_warp_rule_priority | int >= 5",
            "exit_warp_bypass_dscp | int <= 63",
            "(exit_warp_redial_schedule_seconds | map('int') | list) == (exit_warp_redial_schedule_seconds | map('int') | sort)",
        ):
            self.assertIn(f"      - {condition}\n", tasks)
        for removed in ("exit_warp_recover_seconds", "exit_warp_recover_max_seconds", "exit_warp_masque_give_up_seconds"):
            self.assertNotIn(removed, tasks)
            self.assertNotIn(removed, (ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
            self.assertNotIn(removed, (ROOT / "docs" / "exit-warp.md").read_text(encoding="utf-8"))
        # Короткий тайм-аут проверки: порог быстрого рукопожатия не больше него.
        cfg = warp.Config(json.loads(render_role("config.json.j2", exit_warp_probe_timeout_seconds=1)))
        self.assertEqual((cfg.probe_good, cfg.probe_slow), (1.0, 1.0))

    def test_slow_limit_never_exceeds_a_short_timeout(self) -> None:
        # Тайм-аут проверки короче предела: настройки сторожа всё равно читаются.
        cfg = warp.Config(json.loads(render_role("config.json.j2", exit_warp_probe_timeout_seconds=1)))
        self.assertEqual((cfg.probe_timeout, cfg.probe_slow), (1.0, 1.0))

    def test_probe_targets_are_outside_cloudflare(self) -> None:
        cfg = warp.Config(json.loads(render_role("config.json.j2")))
        self.assertGreaterEqual(len(cfg.targets), 3)
        self.assertGreaterEqual(len(cfg.targets), cfg.quorum)
        for host, port in cfg.targets:
            self.assertEqual(port, 443)
            self.assertFalse(host.startswith(("1.1.1.", "1.0.0.", "104.16.", "162.159.")), host)

    def test_resolver_telegram_and_server_label_follow_the_inventory(self) -> None:
        document = json.loads(render_role(
            "config.json.j2", entry_dns_default_via_exit=True, awg_telegram_monitor_enabled=True,
            inventory_hostname="exit-standby-managed", groups={"exit": ["exit-managed", "exit-standby-managed"]},
        ))
        self.assertEqual(document["resolver_user"], "unbound")
        self.assertEqual(document["notify_command"], [NOTIFY, "--notify"])
        self.assertEqual(document["server_label"], "резервный EXIT")
        primary = json.loads(render_role(
            "config.json.j2", groups={"exit": ["exit-managed", "exit-standby-managed"]},
        ))
        self.assertEqual(primary["server_label"], "основной EXIT")

    def test_service_waits_for_the_secret_store_and_runs_one_check(self) -> None:
        unit = render_role("kalimera-exit-warp.service.j2", runtime_secrets_enabled=True)
        # Ожидание открытия хранилища добавляет роль runtime_secrets: на чистом
        # сервере модуля открытия при включении таймера ещё нет.
        self.assertNotIn("Requires=", unit)
        self.assertNotIn("kalimera-secrets-unlock", unit)
        self.assertIn("After=network-online.target ufw.service awg-quick@awg0.service\n", unit)
        self.assertIn("Type=oneshot\nExecStart=/usr/local/sbin/kalimera-exit-warp tick\n", unit)
        for line in ("NoNewPrivileges=true", "ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true",
                     "ReadWritePaths=/run -/var/lib/kalimera-exit-warp",
                     "ConditionPathExists=/etc/kalimera-exit-warp/config.json"):
            self.assertIn(line + "\n", unit)
        plain = render_role("kalimera-exit-warp.service.j2", awg3_transit_enabled=True)
        self.assertNotIn("Requires=", plain)
        self.assertIn("ufw.service awg3-transit.service\n", plain)

    def test_timer_runs_soon_after_boot_and_every_ten_seconds(self) -> None:
        timer = render_role("kalimera-exit-warp.timer.j2")
        self.assertIn("OnBootSec=30s\nOnUnitActiveSec=10s\n", timer)
        self.assertIn("WantedBy=timers.target", timer)


class RoleTests(unittest.TestCase):
    TASKS = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
    REGISTER = (ROLE / "tasks" / "register.yml").read_text(encoding="utf-8")

    def test_feature_is_off_by_default(self) -> None:
        self.assertIs(role_defaults()["exit_warp_enabled"], False)
        example = yaml.safe_load(
            (ROOT / "inventory" / "example" / "group_vars" / "all" / "main.yml").read_text(encoding="utf-8")
        )
        self.assertIs(example["exit_warp_enabled"], False)

    def test_wgcf_is_pinned_by_version_and_checksum(self) -> None:
        defaults = role_defaults()
        self.assertEqual(defaults["exit_warp_wgcf_version"], "2.3.1")
        packages = defaults["exit_warp_wgcf_packages"]
        self.assertEqual(
            {arch: item["checksum"] for arch, item in packages.items()},
            {
                "x86_64": "sha256:4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8",
                "aarch64": "sha256:710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301",
            },
        )
        env = environment()
        urls = {arch: env.from_string(item["url"]).render(**defaults) for arch, item in packages.items()}
        self.assertEqual(urls, {
            "x86_64": "https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_linux_amd64",
            "aarch64": "https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_linux_arm64",
        })
        self.assertIn('checksum: "{{ exit_warp_wgcf_packages[ansible_facts.architecture].checksum }}"', self.REGISTER)
        self.assertEqual(defaults["exit_warp_wgcf_path"], "/usr/local/libexec/kalimera/wgcf")

    def test_every_task_is_limited_to_exit_and_to_the_toggle(self) -> None:
        tasks = yaml.safe_load(self.TASKS)
        self.assertGreater(len(tasks), 20)
        for task in tasks:
            if "ansible.builtin.meta" in task:
                continue
            conditions = task["when"]
            with self.subTest(task=task["name"]):
                self.assertIn("awg_node_role == 'exit'", conditions)
                self.assertTrue(
                    "exit_warp_enabled | bool" in conditions or "not (exit_warp_enabled | bool)" in conditions
                )

    def test_registration_runs_sandboxed_only_when_the_profile_is_missing(self) -> None:
        tasks = yaml.safe_load(self.TASKS)
        include = next(task for task in tasks if task.get("ansible.builtin.include_tasks") == "register.yml")
        self.assertIn("not (exit_warp_registered | bool)", include["when"])
        self.assertEqual(role_defaults()["exit_warp_register_attempts"], 3)
        self.assertIn("exit_warp_registered: \"{{ exit_warp_profile.stat.exists | default(false) }}\"", self.TASKS)
        for line in ("- /usr/bin/systemd-run", "- --wait", "- --collect", "- --pipe",
                     "- --property=DynamicUser=yes", "- --property=NoNewPrivileges=yes",
                     "- --property=ProtectSystem=strict", "- --property=ProtectHome=yes",
                     "- --property=PrivateDevices=yes", "- [register, --accept-tos]"):
            self.assertIn(line + "\n", self.REGISTER)
        self.assertIn('"--property=StateDirectory={{ exit_warp_register_state }}"', self.REGISTER)
        block = yaml.safe_load(self.REGISTER)[0]
        names = [task["name"] for task in block["block"]]
        self.assertLess(names.index("Регистрация устройства WARP и создание профиля WireGuard"),
                        names.index("Перенос учётной записи и профиля WARP в каталог секретов"))
        for task in block["block"]:
            if task["name"].startswith(("Регистрация устройства", "Перенос учётной записи")):
                self.assertIs(task["no_log"], True, task["name"])
        copy = next(task for task in block["block"] if task["name"].startswith("Перенос"))
        self.assertEqual(copy["ansible.builtin.copy"]["mode"], "0600")
        # Неудача регистрации не останавливает deploy, временный каталог удаляется всегда.
        self.assertTrue(block["rescue"])
        self.assertEqual(block["always"][0]["ansible.builtin.file"]["state"], "absent")
        self.assertIn("ВНИМАНИЕ: устройство не зарегистрировано в Cloudflare WARP", self.TASKS)

    def test_disabling_removes_everything_but_the_registration(self) -> None:
        tasks = yaml.safe_load(self.TASKS)
        removal = next(task for task in tasks if task["name"] == "Удаление файлов выключенного выхода через WARP")
        removed = removal["loop"]
        for path in ("/etc/systemd/system/{{ exit_warp_timer_name }}", "/etc/systemd/system/{{ exit_warp_service_name }}",
                     "{{ exit_warp_command_path }}", "{{ exit_warp_script_path }}", "{{ exit_warp_config_dir }}",
                     "{{ exit_warp_state_dir }}", "{{ exit_warp_data_dir }}", "{{ exit_warp_wgcf_path }}",
                     "{{ exit_warp_modules_load_path }}", "{{ exit_warp_networkd_dropin_path }}"):
            self.assertIn(path, removed)
        for kept in ("{{ exit_warp_secret_dir }}", "{{ exit_warp_profile_path }}", "{{ exit_warp_account_path }}"):
            self.assertNotIn(kept, removed)
        names = [task["name"] for task in tasks]
        self.assertLess(names.index("Снятие правил и интерфейса выхода через WARP"), names.index(removal["name"]))
        down = next(task for task in tasks if task["name"] == "Снятие правил и интерфейса выхода через WARP")
        self.assertEqual(down["ansible.builtin.command"]["argv"], ["{{ exit_warp_script_path }}", "down"])
        # Без программы или её настроек снимать нечем: шаг пропускается, а не падает.
        for condition in ("exit_warp_stale.stat.exists", "exit_warp_stale_config.stat.exists"):
            self.assertIn(condition, down["when"])

    def test_first_check_and_missing_module_do_not_fail_the_deploy(self) -> None:
        tasks = {task["name"]: task for task in yaml.safe_load(self.TASKS)}
        # Отказ WARP deploy не останавливает. Останавливает только код 2: сторож не
        # прочитал собственные настройки и не выполнит ни одной команды.
        self.assertEqual(tasks["Первая проверка сторожа WARP"]["failed_when"], "exit_warp_first_tick.rc == 2")
        self.assertIs(tasks["Загрузка модуля wireguard"]["failed_when"], False)
        packages = tasks["Установка инструментов WireGuard и conntrack для выхода через WARP"]["ansible.builtin.apt"]
        self.assertEqual(packages["name"], ["wireguard-tools", "conntrack"])
        self.assertIn("ManageForeignRoutingPolicyRules=no", self.TASKS)

    def test_role_stands_between_the_tunnel_and_operations_in_both_playbooks(self) -> None:
        # В exit.yml роли exit_dns раньше не было, и перед exit_warp стоял туннель:
        # резолвер EXIT этим сценарием не обновлялся. Теперь порядок тот же, что в site.yml.
        for playbook, before in (("site.yml", "exit_dns"), ("exit.yml", "exit_dns")):
            plays = yaml.safe_load((ROOT / "playbooks" / playbook).read_text(encoding="utf-8"))
            play = next(item for item in plays if item.get("hosts") == "exit" and "roles" in item)
            roles = [item["role"] if isinstance(item, dict) else item for item in play["roles"]]
            with self.subTest(playbook=playbook):
                self.assertEqual(roles[roles.index(before) + 1], "exit_warp")
                self.assertLess(roles.index("exit_warp"), roles.index("operations"))
                self.assertLess(roles.index("security"), roles.index("exit_warp"))
                entry = next(item for item in play["roles"] if isinstance(item, dict) and item["role"] == "exit_warp")
                self.assertEqual(entry["when"], "awg_adoption_mode == 'apply'")
        # В plays ENTRY и FRONT роли нет.
        site = (ROOT / "playbooks" / "site.yml").read_text(encoding="utf-8")
        self.assertEqual(site.count("role: exit_warp"), 1)

    def test_secret_directory_is_sealed_with_the_other_secrets(self) -> None:
        from test_runtime_secrets_config import render

        mappings = render()["mappings"]
        self.assertIn({"source": "/etc/kalimera-warp", "target": "warp"}, mappings)
        self.assertEqual(role_defaults()["exit_warp_secret_dir"], "/etc/kalimera-warp")

    def test_firewall_rule_lives_in_the_security_role(self) -> None:
        tasks = yaml.safe_load((ROOT / "roles" / "security" / "tasks" / "main.yml").read_text(encoding="utf-8"))
        names = [task.get("name") for task in tasks]
        allow = next(task for task in tasks if task.get("name") == "Разрешение пересылки из туннеля в интерфейс WARP на EXIT")
        rule = allow["community.general.ufw"]
        self.assertEqual(
            (rule["rule"], rule["route"], rule["interface_in"], rule["interface_out"], rule["from_ip"]),
            ("allow", True, "{{ exit_awg_interface }}", "{{ exit_warp_interface | default('kwarp') }}", "{{ exit_awg_subnet }}"),
        )
        self.assertEqual(allow["when"], ["awg_node_role == 'exit'", "exit_warp_enabled | default(false) | bool"])
        delete = next(task for task in tasks if task.get("name") == "Удаление правила пересылки в интерфейс WARP при выключении")
        self.assertIs(delete["community.general.ufw"]["delete"], True)
        self.assertEqual(delete["when"], ["awg_node_role == 'exit'", "not (exit_warp_enabled | default(false) | bool)"])
        # До снятия правила трафик возвращается на прямой выход: иначе он был бы
        # отброшен, пока роль exit_warp не уберёт сторожа.
        direct = next(task for task in tasks
                      if task.get("name") == "Перевод трафика EXIT на прямой выход перед снятием правила WARP")
        command = direct["ansible.builtin.command"]
        self.assertEqual(command["argv"][1], "off")
        self.assertEqual(command["removes"], command["argv"][0])
        self.assertEqual(direct["when"], delete["when"])
        self.assertEqual(names.index(direct["name"]) + 1, names.index(delete["name"]))
        # Правило стоит до фиксации отпечатка политики UFW.
        self.assertLess(names.index(allow["name"]), names.index("Фиксация отпечатка окончательной политики UFW"))
        # Запреты пересылки в частные сети от исходящего интерфейса не зависят.
        deny = next(task for task in tasks
                    if task.get("name") == "Запрет пересылки из туннеля в metadata и частные сети хостера на EXIT")
        self.assertNotIn("interface_out", deny["community.general.ufw"])

    def test_health_checks_are_deterministic_and_guarded(self) -> None:
        health = (ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2").read_text(encoding="utf-8")
        start = health.index("# Выход через WARP: здесь проверяется только то, что установлено")
        guard = health.rindex("{% if ", 0, start)
        self.assertEqual(health[guard:start].strip(), "{% if exit_warp_enabled | default(false) | bool %}")
        # Внутри раздела есть вложенное условие для MASQUE: раздел кончается перед
        # проверками обратной проверки.
        block = health[start:health.index("{% if exit_reverse_probe_enabled", start)]
        checks = re.findall(r"^check '([^']+)' (\S+)$", block, flags=re.MULTILINE)
        self.assertEqual(checks, [
            ("таймер сторожа WARP", "exit_warp_timer_ready"),
            ("программа и настройки сторожа WARP установлены", "exit_warp_files_present"),
            ("программа и служба туннеля MASQUE установлены", "exit_warp_masque_files_present"),
        ])
        # То, что зависит от Cloudflare, в строгую проверку deploy не входит.
        for outside in ("handshake", "curl", "cdn-cgi", "wg show", "exit-warp check", "ping", "/dev/tcp"):
            self.assertNotIn(outside, block)

    def test_failed_watchdog_run_is_started_again_by_self_heal(self) -> None:
        heal = (ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2").read_text(encoding="utf-8")
        units = heal[heal.index("classify_unit() {"):heal.index("exit_path_uses_standby() {")]
        self.assertRegex(units, r"\|kalimera-exit-warp\.service\|[^\n]+\n +plan_action=\"unit_rerun:\$1\"")
        self.assertIn("'таймер сторожа WARP')\n            plan_action=timer_exit_warp ;;", heal)
        self.assertIn("timer_exit_warp) systemctl enable --now {{ exit_warp_timer_name", heal)

    def test_cascade_check_reads_the_row_of_the_watchdog(self) -> None:
        report = (ROOT / "roles" / "cascade_check" / "templates" / "kalimera-report.sh.j2").read_text(encoding="utf-8")
        self.assertIn('line="$("$exit_warp" status --report 2>/dev/null || true)"', report)
        body = report[report.index("check_exit_warp() {"):report.index("# Перезагрузка после обновления.")]
        self.assertIn('OK|WARN) add "$status" "$label" "$value" "$hint" ;;', body)
        self.assertIn('INFO) add OK "$label" "$value" "$hint" ;;', body)
        self.assertNotIn("FAIL", body, "отказ WARP - замечание: клиенты работают")
        self.assertIn("        EXIT)\n            check_exit_warp\n", report)

    def test_audit_knows_the_secrets_the_port_and_the_programs(self) -> None:
        audit = (ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2").read_text(encoding="utf-8")
        self.assertIn("{{ exit_warp_account_path | default('/etc/kalimera-warp/account.toml') }}\n", audit)
        self.assertIn("{{ exit_warp_profile_path | default('/etc/kalimera-warp/profile.conf') }}\n", audit)
        self.assertIn('known_udp="$known_udp {{ exit_warp_listen_port | default(51871) | int }}"', audit)
        self.assertEqual(role_defaults()["exit_warp_listen_port"], 51871)
        manifest = (ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2").read_text(encoding="utf-8")
        for path in ("{{ exit_warp_script_path | default('/usr/local/sbin/kalimera-exit-warp') }}",
                     "{{ exit_warp_wgcf_path | default('/usr/local/libexec/kalimera/wgcf') }}",
                     "/etc/systemd/system/{{ exit_warp_timer_name | default('kalimera-exit-warp.timer') }}"):
            self.assertIn(path + "\n", manifest)

    def test_gateway_allows_only_the_operator_commands(self) -> None:
        gateway = (ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        branch = gateway[gateway.index("    exit-warp)\n"):gateway.index("    exit-path)\n")]
        self.assertIn(
            "''|'status'|'status --json'|'status --report'|'check'|'on'|'off'"
            "|'transport wireguard'|'transport masque'|'transport auto'"
            "|'account zerotrust'|'account consumer'|'account auto')",
            branch,
        )
        self.assertIn(
            "echo 'Разрешено: exit-warp status, check, on, off, transport wireguard|masque|auto, "
            "account zerotrust|consumer|auto' >&2\n        exit 2",
            branch,
        )
        for internal in ("tick", "down"):
            self.assertNotIn(f"'{internal}'", branch)
        tools = (ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2").read_text(encoding="utf-8")
        self.assertIn('    function exit-warp { _kalimera_admin exit-warp "$@"; }\n', tools)

    def test_gateway_branch_refuses_internal_commands(self) -> None:
        import shutil

        bash = shutil.which("bash")
        if bash is None or sys.platform.startswith("win"):
            self.skipTest("нужен bash на Linux")
        gateway = (ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        branch = gateway[gateway.index("    exit-warp)\n"):gateway.index("    exit-path)\n")]
        with tempfile.TemporaryDirectory() as folder:
            tool = Path(folder) / "exit-warp"
            tool.write_text('#!/bin/sh\necho "run:$*"\n', encoding="utf-8")
            tool.chmod(0o755)
            # Здесь проверяется разбор аргументов ветки. Нужен ли форме пароль sudo,
            # решает общая функция шлюза: её проверяет tests/test_audit_owner_gateway.py.
            script = 'view_or_password() { :; }\ncommand_name=exit-warp\ncase "$command_name" in\n' + branch.replace(
                "/usr/local/sbin/exit-warp", str(tool)) + "esac\n"
            for arguments, code, text in (
                ([], 0, "run:\n"), (["status"], 0, "run:status\n"), (["status", "--report"], 0, "run:status --report\n"),
                (["check"], 0, "run:check\n"), (["off"], 0, "run:off\n"), (["on"], 0, "run:on\n"),
                (["tick"], 2, ""), (["down"], 2, ""), (["status", "--config"], 2, ""), (["on", "off"], 2, ""),
                (["transport", "masque"], 0, "run:transport masque\n"),
                (["transport", "wireguard"], 0, "run:transport wireguard\n"),
                (["transport", "auto"], 0, "run:transport auto\n"),
                (["transport"], 2, ""), (["transport", "masque", "--config"], 2, ""),
                (["transport", "other"], 2, ""),
            ):
                result = subprocess.run([bash, "-c", script, "gateway", *arguments], capture_output=True, text=True)
                with self.subTest(arguments=arguments):
                    self.assertEqual((result.returncode, result.stdout), (code, text))


class MasqueRoleTests(unittest.TestCase):
    """Запасной протокол MASQUE в роли: программа usque, её регистрация и служба."""

    TASKS = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
    REGISTER = (ROLE / "tasks" / "register_masque.yml").read_text(encoding="utf-8")
    ENABLED = ["awg_node_role == 'exit'", "exit_warp_enabled | bool", "exit_warp_masque_enabled | bool"]

    def tasks(self) -> dict[str, dict]:
        return {task["name"]: task for task in yaml.safe_load(self.TASKS) if "name" in task}

    def test_masque_is_part_of_the_warp_exit_and_has_no_flag_of_its_own(self) -> None:
        defaults = role_defaults()
        self.assertIs(defaults["exit_warp_masque_enabled"], True)
        self.assertIs(defaults["exit_warp_enabled"], False)
        self.assertNotIn("exit_warp_masque_give_up_seconds", defaults)
        self.assertEqual(defaults["exit_warp_masque_retry_wireguard_seconds"], 21600)
        installer = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        self.assertNotIn("-masque", installer.lower())
        gateway = (ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        # В шлюзе MASQUE упоминается только как выбор команды exit-warp transport.
        cleaned = gateway.replace("'transport masque'", "").replace("transport wireguard|masque|auto", "")
        self.assertNotIn("masque", cleaned.lower())

    def test_usque_is_pinned_by_version_and_checksum(self) -> None:
        defaults = role_defaults()
        self.assertEqual(defaults["exit_warp_masque_version"], "4.3.0")
        packages = defaults["exit_warp_masque_packages"]
        self.assertEqual(
            {arch: item["checksum"] for arch, item in packages.items()},
            {
                "x86_64": "sha256:e6e106a5dbf65d21c6eb0d041567b51da697ab0f80b53bad1da282692e633a01",
                "aarch64": "sha256:9ab843a33c8ba35b298121a7aa0677a4b46fd03c6b3c442c890719a407743a8c",
            },
        )
        env = environment()
        urls = {arch: env.from_string(item["url"]).render(**defaults) for arch, item in packages.items()}
        self.assertEqual(urls, {
            "x86_64": "https://github.com/Diniboy1123/usque/releases/download/v4.3.0/usque_4.3.0_linux_amd64.zip",
            "aarch64": "https://github.com/Diniboy1123/usque/releases/download/v4.3.0/usque_4.3.0_linux_arm64.zip",
        })
        self.assertEqual(defaults["exit_warp_masque_path"], "/usr/local/libexec/kalimera/usque")
        self.assertIn("exit_warp_masque_packages[ansible_facts.architecture].checksum is match('^sha256:[0-9a-f]{64}$')", self.TASKS)

    def test_usque_is_downloaded_unpacked_without_new_packages_and_installed(self) -> None:
        tasks = self.tasks()
        names = list(tasks)
        order = ["Каталог загруженных выпусков для usque", "Загрузка закреплённого выпуска usque",
                 "Каталог распаковки usque", "Распаковка выпуска usque", "Установка программы usque"]
        self.assertEqual(sorted(order, key=names.index), order)
        for name in order:
            self.assertEqual(tasks[name]["when"], self.ENABLED, name)
        download = tasks["Загрузка закреплённого выпуска usque"]["ansible.builtin.get_url"]
        self.assertEqual(download["checksum"], "{{ exit_warp_masque_packages[ansible_facts.architecture].checksum }}")
        self.assertEqual(download["dest"], "{{ exit_warp_masque_archive_path }}")
        unpack = tasks["Распаковка выпуска usque"]["ansible.builtin.command"]
        self.assertEqual(unpack["argv"], [
            "/usr/bin/python3", "-I", "-m", "zipfile", "-e",
            "{{ exit_warp_masque_archive_path }}", "{{ exit_warp_masque_unpack_dir }}",
        ])
        # Повторный deploy архив заново не распаковывает.
        self.assertEqual(unpack["creates"], "{{ exit_warp_masque_unpack_dir }}/usque")
        self.assertEqual(tasks["Каталог распаковки usque"]["ansible.builtin.file"]["mode"], "0700")
        install = tasks["Установка программы usque"]["ansible.builtin.copy"]
        self.assertEqual(
            (install["src"], install["dest"], install["mode"], install["owner"], install["remote_src"]),
            ("{{ exit_warp_masque_unpack_dir }}/usque", "{{ exit_warp_masque_path }}", "0755", "root", True),
        )
        packages = tasks["Установка инструментов WireGuard и conntrack для выхода через WARP"]["ansible.builtin.apt"]
        self.assertNotIn("unzip", packages["name"])
        # Версия в имени архива и каталога: новая версия ставится заново.
        defaults = role_defaults()
        for key in ("exit_warp_masque_archive_path", "exit_warp_masque_unpack_dir"):
            self.assertIn("{{ exit_warp_masque_version }}", defaults[key])
        # Программа лежит в каталоге, который роль создаёт.
        self.assertIn("{{ exit_warp_masque_path | dirname }}", tasks["Каталоги сторожа WARP"]["loop"])

    def test_registration_runs_sandboxed_once_per_server_and_never_fails_the_deploy(self) -> None:
        tasks = self.tasks()
        self.assertEqual(
            tasks["Поиск настроек MASQUE"]["ansible.builtin.stat"]["path"], "{{ exit_warp_masque_config_path }}"
        )
        self.assertEqual(role_defaults()["exit_warp_masque_config_path"], "{{ exit_warp_secret_dir }}/usque.json")
        # Устройство регистрируется один раз: пока файл настроек есть, usque не запускают.
        self.assertEqual(
            tasks["Состояние регистрации MASQUE"]["ansible.builtin.set_fact"],
            {"exit_warp_masque_registered": "{{ exit_warp_masque_config.stat.exists | default(false) }}"},
        )
        names = list(tasks)
        self.assertLess(names.index("Поиск настроек MASQUE"), names.index("Состояние регистрации MASQUE"))
        self.assertLess(
            names.index("Состояние регистрации MASQUE"), names.index("Регистрация устройства WARP для MASQUE")
        )
        include = tasks["Регистрация устройства WARP для MASQUE"]
        self.assertEqual(include["ansible.builtin.include_tasks"], "register_masque.yml")
        self.assertEqual(include["when"], self.ENABLED + ["not (exit_warp_masque_registered | bool)"])
        self.assertEqual(include["loop"], "{{ range(1, exit_warp_register_attempts | int + 1) | list }}")
        block = yaml.safe_load(self.REGISTER)[0]
        self.assertEqual(block["when"], "not (exit_warp_masque_registered | bool)")
        steps = {task["name"]: task for task in block["block"]}
        run = steps["Регистрация устройства WARP с ключом MASQUE"]
        argv = run["ansible.builtin.command"]["argv"]
        # Та же изоляция, что у регистрации wgcf.
        wgcf = (ROLE / "tasks" / "register.yml").read_text(encoding="utf-8")
        sandbox = re.findall(r"^          - \"?(--property=[A-Za-z]+=[^\"{\n]*)\"?$", wgcf, flags=re.MULTILINE)
        self.assertGreater(len(sandbox), 10)
        for line in sandbox:
            if line.split("=")[1] in ("StateDirectory", "WorkingDirectory", "RuntimeMaxSec"):
                continue
            self.assertIn(line, argv)
        for line in ("/usr/bin/systemd-run", "--wait", "--collect", "--property=DynamicUser=yes",
                     "--property=PrivateDevices=yes", "--property=CapabilityBoundingSet=",
                     "--property=StateDirectory={{ exit_warp_masque_register_state }}"):
            self.assertIn(line, argv)
        self.assertEqual(argv[-5:], [
            "{{ exit_warp_masque_path }}", "register", "--accept-tos", "-c",
            "/var/lib/{{ exit_warp_masque_register_state }}/usque.json",
        ])
        self.assertIs(run["no_log"], True)
        move = steps["Перенос настроек MASQUE в каталог секретов"]
        self.assertEqual(
            (move["ansible.builtin.copy"]["dest"], move["ansible.builtin.copy"]["mode"], move["no_log"]),
            ("{{ exit_warp_masque_config_path }}", "0600", True),
        )
        names = list(steps)
        self.assertLess(names.index(run["name"]), names.index("Проверка файла регистрации MASQUE"))
        self.assertLess(names.index("Проверка файла регистрации MASQUE"), names.index(move["name"]))
        # Неудача не останавливает deploy; временный каталог удаляется всегда.
        self.assertEqual(block["rescue"][0]["ansible.builtin.file"]["path"], "{{ exit_warp_masque_config_path }}")
        self.assertEqual(block["always"][0]["ansible.builtin.file"]["state"], "absent")
        self.assertIn("ВНИМАНИЕ: устройство WARP для запасного протокола MASQUE не", self.TASKS)
        # Временные каталоги двух регистраций разные.
        defaults = role_defaults()
        self.assertNotEqual(defaults["exit_warp_masque_register_state"], defaults["exit_warp_register_state"])
        self.assertNotEqual(defaults["exit_warp_masque_register_unit"], defaults["exit_warp_register_unit"])

    def test_two_registrations_are_separated_by_a_pause(self) -> None:
        tasks = self.tasks()
        names = list(tasks)
        pause = tasks["Пауза между двумя регистрациями в Cloudflare WARP"]
        self.assertLess(names.index("Регистрация устройства в Cloudflare WARP"), names.index(pause["name"]))
        self.assertLess(names.index(pause["name"]), names.index("Регистрация устройства WARP для MASQUE"))
        self.assertEqual(pause["ansible.builtin.wait_for"]["timeout"], "{{ exit_warp_masque_register_pause_seconds | int }}")
        # Пауза нужна, только когда в этом запуске регистрировался и wgcf.
        self.assertEqual(pause["when"], self.ENABLED + [
            "not (exit_warp_masque_registered | bool)", "not (exit_warp_profile.stat.exists | default(false))",
        ])
        self.assertGreaterEqual(role_defaults()["exit_warp_masque_register_pause_seconds"], 5)

    def test_unit_is_installed_but_never_enabled_or_started_by_the_role(self) -> None:
        tasks = self.tasks()
        unit = tasks["Модуль systemd туннеля MASQUE"]
        self.assertEqual(unit["ansible.builtin.template"]["dest"], "/etc/systemd/system/{{ exit_warp_masque_service_name }}")
        self.assertEqual(unit["notify"], "Перечитать модули systemd сторожа WARP")
        self.assertEqual(unit["when"], self.ENABLED)
        names = list(tasks)
        self.assertLess(names.index(unit["name"]), names.index("Включение таймера сторожа WARP"))
        for task in tasks.values():
            service = task.get("ansible.builtin.systemd_service")
            if not service or "masque" not in yaml.safe_dump(task):
                continue
            # Служба MASQUE встречается в роли только там, где её останавливают.
            self.assertEqual(service.get("state"), "stopped", task["name"])
            self.assertIsNot(service.get("enabled"), True, task["name"])
        restart = tasks["Перезапуск работающего туннеля MASQUE после обновления программы или модуля"]
        self.assertEqual(
            restart["ansible.builtin.command"]["argv"],
            ["/usr/bin/systemctl", "try-restart", "{{ exit_warp_masque_service_name }}"],
        )
        self.assertEqual(
            restart["when"], self.ENABLED + ["exit_warp_masque_binary is changed or exit_warp_masque_unit is changed"]
        )

    def test_unit_runs_usque_with_the_interface_of_the_watchdog(self) -> None:
        unit = render_role("kalimera-exit-warp-masque.service.j2", runtime_secrets_enabled=True)
        self.assertIn(
            "ExecStart=/usr/local/libexec/kalimera/usque nativetun -c /etc/kalimera-warp/usque.json "
            "-n kwarp -P 443 -S -m 1280 --always-reconnect\n",
            unit,
        )
        # Порт из настроек доходит до usque: иначе состояние показывало бы порт,
        # которым туннель не пользуется.
        other = render_role(
            "kalimera-exit-warp-masque.service.j2", runtime_secrets_enabled=True, exit_warp_masque_port=4500
        )
        self.assertIn(" -P 4500 ", other)
        self.assertNotIn("Requires=", unit, "ожидание хранилища добавляет роль runtime_secrets")
        for line in ("Type=simple", "Restart=on-failure", "RestartSec=15", "StartLimitIntervalSec=0",
                     "ConditionPathExists=/etc/kalimera-warp/usque.json",
                     "CapabilityBoundingSet=CAP_NET_ADMIN", "DeviceAllow=/dev/net/tun rw",
                     "NoNewPrivileges=true", "ProtectSystem=strict", "ProtectHome=true"):
            self.assertIn(line + "\n", unit)
        # Интерфейс не переживает службу, а служба не включается при запуске сервера.
        command = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
        self.assertNotIn("--persist", command)
        self.assertNotIn("--on-", command)
        self.assertNotIn("[Install]", unit)
        self.assertNotIn("WantedBy", unit)
        # Пауза и отсутствие предела перезапусков стоят в своих разделах.
        head, service = unit.split("[Service]\n")
        self.assertIn("StartLimitIntervalSec=0\n", head)
        self.assertIn("RestartSec=15\n", service)
        plain = render_role("kalimera-exit-warp-masque.service.j2")
        self.assertNotIn("Requires=", plain)

    def test_settings_of_the_watchdog_carry_the_masque_section(self) -> None:
        document = json.loads(render_role("config.json.j2"))
        self.assertEqual(document["masque"], {
            "enabled": True,
            "binary": "/usr/local/libexec/kalimera/usque",
            "config": "/etc/kalimera-warp/usque.json",
            "unit": "kalimera-exit-warp-masque.service",
            "unit_dir": "/etc/systemd/system",
            "port": 443,
            "retry_wireguard_seconds": 21600,
            # Возврат с исправного MASQUE на WireGuard (MasqueReturnTests).
            "return_enabled": True,
            "return_after_seconds": 1800,
            "return_backoff_max_seconds": 21600,
            "return_hold_seconds": 900,
            "return_probe_interval_seconds": 30,
            "return_quiet_kbps": 1000,
            "return_wait_seconds": 3600,
            "return_interface": RETURN_IFACE,
            "return_table": RETURN_TABLE,
            "return_listen_port": RETURN_PORT,
        })
        cfg = warp.Config(document)
        self.assertEqual((cfg.masque_enabled, cfg.masque_retry_wireguard, cfg.obsolete), (True, 21600, []))
        self.assertEqual(cfg.masque_unit, "kalimera-exit-warp-masque.service")
        self.assertEqual(
            (cfg.masque_return_enabled, cfg.masque_return_interface, cfg.masque_return_table, cfg.return_priority),
            (True, RETURN_IFACE, RETURN_TABLE, PRIORITY + 4),
        )
        off = warp.Config(json.loads(render_role("config.json.j2", exit_warp_masque_enabled=False)))
        self.assertIs(off.masque_enabled, False)
        kept = warp.Config(json.loads(render_role("config.json.j2", exit_warp_masque_return_enabled=False)))
        self.assertIs(kept.masque_return_enabled, False)
        # Настройки прежней роли без раздела возврата: значения по умолчанию те же.
        legacy = json.loads(render_role("config.json.j2"))
        for key in [key for key in legacy["masque"] if key.startswith("return_")]:
            del legacy["masque"][key]
        old = warp.Config(legacy)
        self.assertEqual(
            (old.masque_return_enabled, old.masque_return_interface, old.masque_return_table,
             old.masque_return_listen_port, old.masque_return_after, old.masque_return_hold),
            (True, RETURN_IFACE, RETURN_TABLE, RETURN_PORT, 1800, 900),
        )

    def test_role_checks_the_return_settings_and_the_audit_knows_the_port(self) -> None:
        defaults = role_defaults()
        self.assertIs(defaults["exit_warp_masque_return_enabled"], True)
        self.assertEqual(
            (defaults["exit_warp_masque_return_after_seconds"], defaults["exit_warp_masque_return_hold_seconds"],
             defaults["exit_warp_masque_return_wait_seconds"], defaults["exit_warp_masque_return_quiet_kbps"]),
            (1800, 900, 3600, 1000),
        )
        # Срок из настроек роли доходит до сторожа.
        self.assertEqual(warp.Config(json.loads(render_role("config.json.j2"))).masque_return_hold, 900)
        checks = "\n".join(
            str(item) for item in self.tasks()["Проверка параметров выхода через WARP"]["ansible.builtin.assert"]["that"]
        )
        for expected in (
            "exit_warp_rule_priority | int + 4 < 32766",
            "exit_warp_masque_return_interface not in [exit_warp_interface, exit_awg_interface]",
            "exit_warp_masque_return_table | int != exit_warp_table | int",
            "exit_warp_masque_return_backoff_max_seconds | int >= exit_warp_masque_return_after_seconds | int",
        ):
            self.assertIn(expected, checks)
        audit = (ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2").read_text(encoding="utf-8")
        self.assertIn(
            'known_udp="$known_udp {{ exit_warp_masque_return_listen_port | default((exit_warp_listen_port | '
            "default(51871) | int) + 1) | int }}\"",
            audit,
        )
        # Смена имени служебного интерфейса или его таблицы снимает прежние, как смена остальных номеров.
        teardown = str(self.tasks()["Снятие правил WARP, поставленных по прежним номерам"]["when"])
        self.assertIn("return_interface", teardown)
        self.assertIn("return_table", teardown)

    def test_tun_module_is_loaded_for_usque(self) -> None:
        tasks = self.tasks()
        load = tasks["Загрузка модулей wireguard и tun при запуске сервера"]["ansible.builtin.copy"]
        self.assertEqual(load["content"], "wireguard\n{% if exit_warp_masque_enabled | bool %}tun\n{% endif %}")
        probe = tasks["Загрузка модуля tun для туннеля MASQUE"]
        self.assertEqual(probe["ansible.builtin.command"]["argv"], ["/usr/sbin/modprobe", "tun"])
        self.assertIs(probe["failed_when"], False)

    def test_disabling_removes_the_service_and_the_program_but_keeps_the_registration(self) -> None:
        tasks = self.tasks()
        for name in ("Удаление файлов выключенного выхода через WARP", "Удаление файлов выключенного туннеля MASQUE"):
            removed = tasks[name]["loop"]
            for path in ("/etc/systemd/system/{{ exit_warp_masque_service_name }}", "{{ exit_warp_masque_path }}",
                         "{{ exit_warp_masque_archive_path }}", "{{ exit_warp_masque_unpack_dir }}"):
                self.assertIn(path, removed, name)
            for kept in ("{{ exit_warp_masque_config_path }}", "{{ exit_warp_secret_dir }}"):
                self.assertNotIn(kept, removed, name)
        # Сторож останавливается раньше службы MASQUE: иначе он запустил бы её снова.
        stop = tasks["Остановка сторожа выключенного выхода через WARP"]
        self.assertEqual(stop["loop"], [
            "{{ exit_warp_timer_name }}", "{{ exit_warp_service_name }}", "{{ exit_warp_masque_service_name }}",
        ])
        # MASQUE выключен, а выход через WARP включён: снимается только MASQUE.
        only = tasks["Удаление файлов выключенного туннеля MASQUE"]
        self.assertEqual(only["when"], [
            "awg_node_role == 'exit'", "exit_warp_enabled | bool", "not (exit_warp_masque_enabled | bool)",
        ])
        halt = tasks["Остановка выключенного туннеля MASQUE"]
        self.assertEqual(halt["ansible.builtin.systemd_service"]["state"], "stopped")
        self.assertIs(halt["failed_when"], False)

    def test_register_file_writes_only_into_directories_that_exist(self) -> None:
        # Файл настроек переносится в каталог секретов, который создаёт main.yml.
        tasks = self.tasks()
        names = list(tasks)
        self.assertLess(names.index("Каталог секретов WARP"), names.index("Регистрация устройства WARP для MASQUE"))
        self.assertLess(names.index("Установка программы usque"), names.index("Регистрация устройства WARP для MASQUE"))
        self.assertEqual(
            tasks["Каталог секретов WARP"]["ansible.builtin.file"]["path"], "{{ exit_warp_secret_dir }}"
        )

    def test_health_check_is_deterministic_and_classified(self) -> None:
        health = (ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2").read_text(encoding="utf-8")
        start = health.index("exit_warp_masque_files_present() {")
        guard = health.rindex("{% if ", 0, start)
        self.assertEqual(
            health[guard:health.index("%}", guard) + 2], "{% if exit_warp_masque_enabled | default(true) | bool %}"
        )
        body = health[start:health.index("{% endif %}", start)]
        self.assertIn("[[ -x {{ exit_warp_masque_path | default('/usr/local/libexec/kalimera/usque') | quote }} ]]", body)
        self.assertIn("kalimera-exit-warp-masque.service", body)
        self.assertIn("check 'программа и служба туннеля MASQUE установлены' exit_warp_masque_files_present\n", body)
        # Работает ли служба, строгая проверка не смотрит: обычно она остановлена.
        for outside in ("is-active", "is-enabled", "usque.json", "curl", "ping"):
            self.assertNotIn(outside, body)
        heal = (ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2").read_text(encoding="utf-8")
        self.assertIn(
            "        'программа и служба туннеля MASQUE установлены')\n            plan_reason=deploy ;;\n",
            heal,
        )
        # Сбой самой службы: отметка снимается, а запускает её только сторож.
        units = heal[heal.index("classify_unit() {"):heal.index("exit_path_uses_standby() {")]
        self.assertRegex(units, r"kalimera-exit-warp-masque\.service\)\n(?: +#[^\n]*\n)+ +plan_action=\"unit_reset:\$1\"")

    def test_audit_and_integrity_know_the_new_files(self) -> None:
        audit = (ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2").read_text(encoding="utf-8")
        listed = audit[audit.index("sensitive_modes_ok() {"):audit.index("for file in /etc/amnezia/amneziawg/*.conf")]
        self.assertIn("{{ exit_warp_masque_config_path | default('/etc/kalimera-warp/usque.json') }}\n", listed)
        manifest = (ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2").read_text(encoding="utf-8")
        start = manifest.index("{{ exit_warp_script_path | default('/usr/local/sbin/kalimera-exit-warp') }}")
        block = manifest[start:manifest.index("exit_reverse_probe_enabled", start)]
        for path in ("{{ exit_warp_masque_path | default('/usr/local/libexec/kalimera/usque') }}",
                     "/etc/systemd/system/{{ exit_warp_masque_service_name | default('kalimera-exit-warp-masque.service') }}"):
            self.assertIn(path + "\n", block)
        self.assertIn("{% if exit_warp_masque_enabled | default(true) | bool %}", block)
        # Настройки с ключом в список целостности не входят: это секрет, а не управляемый файл.
        self.assertNotIn("usque.json", manifest)

    def test_secret_file_lives_in_the_sealed_directory(self) -> None:
        from test_runtime_secrets_config import render

        self.assertIn({"source": "/etc/kalimera-warp", "target": "warp"}, render()["mappings"])
        self.assertTrue(role_defaults()["exit_warp_masque_config_path"].startswith("{{ exit_warp_secret_dir }}/"))


class MasqueAuditTests(unittest.TestCase):
    """server-audit не принимает сокет usque до Cloudflare за слушателя.

    usque держит UDP-сокет на временном порту, пока туннель идёт через MASQUE.
    Исключение узкое: только EXIT, только включённый выход через WARP, только
    процесс службы туннеля MASQUE и только диапазон временных портов ядра.
    """

    AUDIT = ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2"
    PID = 51515
    KNOWN = "udp UNCONN 0 0 0.0.0.0:443 0.0.0.0:*\nudp UNCONN 0 0 0.0.0.0:51871 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"

    def setUp(self) -> None:
        import shutil

        self.bash = shutil.which("bash")
        self.range = Path("/proc/sys/net/ipv4/ip_local_port_range")
        if self.bash is None or sys.platform.startswith("win") or not self.range.exists():
            self.skipTest("нужен bash на Linux")
        low, high = self.range.read_text().split()
        self.port = (int(low) + int(high)) // 2

    def function(self, **variables) -> str:
        text = self.AUDIT.read_text(encoding="utf-8")
        snippet = text[text.index("unexpected_public_listeners() {"):text.index("unexpected_listeners=''")]
        context = {
            "awg_node_role": "exit", "ssh_listen_port": 22, "ansible_port": 22, "exit_awg_listen_port": 443,
            "exit_warp_enabled": True,
        }
        context.update(variables)
        env = environment()
        # Как в Ansible: имя службы без особых знаков в кавычки не берётся.
        env.filters["quote"] = shlex.quote
        return env.from_string(snippet).render(**context)

    def unexpected(self, sockets: str, **variables) -> set[str]:
        with tempfile.TemporaryDirectory() as folder:
            snapshot = Path(folder) / "ss"
            snapshot.write_text(self.KNOWN + sockets, encoding="utf-8")
            script = (
                "set -Eeuo pipefail\n"
                f"ss() {{ cat {snapshot.as_posix()}; }}\n"
                "systemctl() {\n"
                f'    if [[ " $* " == *" {MASQUE_UNIT} "* ]]; then echo {self.PID}; else echo 0; fi\n'
                "}\n"
                + self.function(**variables)
                + "unexpected_public_listeners\n"
            )
            path = Path(folder) / "check.sh"
            path.write_text(script, encoding="utf-8", newline="\n")
            result = subprocess.run([self.bash, path.as_posix()], capture_output=True, text=True, check=True)
        return set(result.stdout.split())

    def socket(self, port: int, pid: int, name: str = "usque") -> str:
        return f'udp UNCONN 0 0 0.0.0.0:{port} 0.0.0.0:* users:(("{name}",pid={pid},fd=7))\n'

    def test_socket_of_the_masque_service_is_not_a_listener(self) -> None:
        self.assertEqual(self.unexpected(""), set())
        sockets = self.socket(self.port, self.PID) + self.socket(self.port + 3, self.PID)
        self.assertEqual(self.unexpected(sockets), set())

    def test_exception_is_narrow(self) -> None:
        # Постоянный порт, чужой процесс с тем же именем, TCP - всё это по-прежнему замечается.
        self.assertEqual(self.unexpected(self.socket(2053, self.PID)), {"udp/2053"})
        self.assertEqual(self.unexpected(self.socket(self.port, self.PID + 1)), {f"udp/{self.port}"})
        listener = f'tcp LISTEN 0 128 0.0.0.0:{self.port} 0.0.0.0:* users:(("usque",pid={self.PID},fd=8))\n'
        self.assertEqual(self.unexpected(listener), {f"tcp/{self.port}"})

    def test_exception_exists_only_with_the_warp_exit_and_masque_enabled(self) -> None:
        socket = self.socket(self.port, self.PID)
        self.assertEqual(self.unexpected(socket, exit_warp_enabled=False), {f"udp/{self.port}", "udp/51871"})
        self.assertEqual(self.unexpected(socket, exit_warp_masque_enabled=False), {f"udp/{self.port}"})
        for variables in ({"exit_warp_enabled": False}, {"exit_warp_masque_enabled": False}):
            self.assertNotIn(MASQUE_UNIT, self.function(**variables))
        self.assertIn(f"local -a outbound_units=({MASQUE_UNIT})\n", self.function())

    def test_exception_is_absent_on_entry_and_front(self) -> None:
        entry = {
            "entry_awg0_listen_port": 443, "entry_mobile_client_listen_port": 8443,
            "entry_legacy_client_listen_port": 39744, "awg3_transit_listen_port": 39745,
        }
        for role in ("entry", "front"):
            self.assertNotIn(MASQUE_UNIT, self.function(awg_node_role=role, **entry), role)
        text = self.AUDIT.read_text(encoding="utf-8")
        snippet = text[text.index("unexpected_public_listeners() {"):text.index("unexpected_listeners=''")]
        conditions = re.findall(r"{% if ([^%]+) %}\n{% set _ = exit_outbound_units\.append\(exit_warp_masque", snippet)
        self.assertEqual(len(conditions), 1)
        self.assertIn("awg_node_role == 'exit'", conditions[0])
        self.assertIn("exit_warp_enabled | default(false) | bool", conditions[0])
        self.assertIn("exit_warp_masque_enabled | default(true) | bool", conditions[0])

    def test_fallback_transport_keeps_its_own_exception(self) -> None:
        rendered = self.function(transit_tls_enabled=True, transit_tls_port=443)
        self.assertIn(f"local -a outbound_units=(kalimera-transit-tls.service {MASQUE_UNIT})\n", rendered)
        only = self.function(transit_tls_enabled=True, transit_tls_port=443, exit_warp_enabled=False)
        self.assertIn("local -a outbound_units=(kalimera-transit-tls.service)\n", only)

    def test_rendered_function_passes_shellcheck(self) -> None:
        # Цикл по единственной службе ShellCheck считает ошибкой: список задан массивом.
        import shutil

        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("нужен shellcheck")
        for variables in ({}, {"transit_tls_enabled": True, "transit_tls_port": 443},
                          {"transit_tls_enabled": True, "transit_tls_port": 443, "exit_warp_enabled": False}):
            with self.subTest(variables=variables), tempfile.TemporaryDirectory() as folder:
                script = "#!/usr/bin/env bash\n" + self.function(**variables) + "unexpected_public_listeners\n"
                path = Path(folder) / "listeners.sh"
                path.write_text(script, encoding="utf-8", newline="\n")
                result = subprocess.run([shellcheck, "--exclude=SC2317", str(path)], capture_output=True, text=True)
                self.assertEqual((result.returncode, result.stdout), (0, ""))


# --- Установщик ---


class DeployToggleTests(InstallerCase):
    def enabled(self) -> object:
        return deploy.load_yaml(self.all_path).get(deploy.EXIT_WARP_KEY)

    def enable(self, answer: bool | None, terminal: bool = True) -> str:
        out = io.StringIO()
        answers = [] if answer is None else [answer]
        with mock.patch.object(deploy, "stdin_is_terminal", return_value=terminal), \
                mock.patch.object(deploy, "prompt_bool", side_effect=answers) as asked, \
                contextlib.redirect_stdout(out):
            deploy.enable_exit_warp(self.production)
        self.asked = asked
        return out.getvalue()

    def test_consent_enables_the_feature(self) -> None:
        text = self.enable(True)
        self.assertIs(self.enabled(), True)
        self.assertIn("Production inventory обновлён: выход через WARP включён", text)
        # Вопрос один, и ответ по умолчанию - «нет».
        self.assertEqual(self.asked.call_args_list, [mock.call(deploy.EXIT_WARP_QUESTION, False)])

    def test_notice_names_everything_the_owner_must_know(self) -> None:
        text = " ".join(self.enable(True).split())
        for phrase in (
            "WARP - сторонняя бесплатная служба",
            "С каждого EXIT в Cloudflare регистрируется устройство",
            "а для запасного протокола MASQUE - второе",
            "принимаются условия использования Cloudflare",
            "Лицензия WARP личная",
            "может ограничить или прекратить обслуживание без предупреждения",
            "Сайты увидят адреса Cloudflare",
            "«вы не робот»",
            "трафик сам идёт напрямую, с собственного адреса сервера",
            "О затяжных перебоях WARP приходит сообщение в Telegram",
        ):
            self.assertIn(phrase, text)
        # Сообщения о каждом переходе больше нет: не обещать его.
        self.assertNotIn("О каждом таком переходе", text)

    def test_refusal_changes_nothing_and_ends_the_run(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            self.enable(False)
        self.assertEqual(raised.exception.code, 0)
        self.assertIsNone(self.enabled())

    def test_without_a_terminal_the_terms_are_not_accepted_silently(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            self.enable(None, terminal=False)
        self.assertIn("только с согласия владельца", str(raised.exception))
        self.assertIsNone(self.enabled())

    def test_enabled_feature_is_not_asked_about_again(self) -> None:
        self.enable(True)
        text = self.enable(None)
        self.assertIn("Выход через WARP уже включён.", text)
        self.asked.assert_not_called()

    def test_disabling_needs_no_question_and_keeps_the_registration(self) -> None:
        self.enable(True)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertTrue(deploy.set_exit_warp(self.production, False))
            self.assertFalse(deploy.set_exit_warp(self.production, False))
        self.assertIs(self.enabled(), False)
        self.assertIn("Регистрация WARP на серверах остаётся.", out.getvalue())
        self.assertIn("Выход через WARP уже выключен.", out.getvalue())

    def test_summary_names_the_state_and_the_flag(self) -> None:
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn('else "нет · --enable-exit-warp",', source)
        self.assertIn('"VPN-клиент → ENTRY → EXIT → Cloudflare WARP → Интернет"', source)


class DeployWiringTests(unittest.TestCase):
    SOURCE = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
    GATEWAY = (ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2").read_text(encoding="utf-8")

    def run_main(self, *arguments: str) -> object:
        argv = ["deploy", "--repo-root", str(ROOT), *arguments]
        with mock.patch.object(sys, "argv", argv), mock.patch("sys.stderr"), \
                self.assertRaises(SystemExit) as raised:
            deploy.main()
        return raised.exception.code

    def test_flags_are_wired(self) -> None:
        for flag in ("--enable-exit-warp", "--disable-exit-warp"):
            self.assertIn(f'("{flag}", args.{flag[2:].replace("-", "_")}),', self.SOURCE)
            self.assertIn(f"'--resume {flag}'|", self.GATEWAY)
            self.assertIn(f"{flag},", self.GATEWAY)
        self.assertIn("        if args.enable_exit_warp:\n            enable_exit_warp(production)\n", self.SOURCE)
        self.assertIn("        if args.disable_exit_warp:\n            set_exit_warp(production, False)\n", self.SOURCE)
        self.assertIn("        elif args.enable_exit_warp:\n            print(\n", self.SOURCE)
        self.assertIn("        elif args.disable_exit_warp:\n            print(\n", self.SOURCE)
        # Команда не передаёт учётных данных нового сервера: в список таких команд она не входит.
        password = self.GATEWAY[self.GATEWAY.index("'--resume --replace-front'|"):self.GATEWAY.index("password_only \"kalimera-deploy")]
        self.assertNotIn("exit-warp", password)

    def test_flags_need_resume_and_do_not_join_other_kinds_of_runs(self) -> None:
        # С командами других функций флаг объединяется (tests/test_combined_flags.py);
        # с обновлениями, операциями FRONT и заменой EXIT - по-прежнему нет.
        self.assertEqual(self.run_main("--enable-exit-warp"), 2)
        self.assertEqual(self.run_main("--disable-exit-warp"), 2)
        for other in ("--disable-exit-warp", "--update-sing-box", "--enable-front", "--replace-exit"):
            self.assertEqual(self.run_main("--resume", "--enable-exit-warp", other), 2, other)

    def test_catalogue_and_dashboard_know_the_feature(self) -> None:
        status = (ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2").read_text(encoding="utf-8")
        self.assertIn('"exit_warp": {{ \'True\' if (exit_warp_enabled | default(false) | bool) else \'False\' }},', status)
        self.assertIn('("--enable-exit-warp | --disable-…", "выход EXIT в интернет через Cloudflare WARP", entry),', status)
        for command in ("exit-warp status", "exit-warp check", "exit-warp off", "exit-warp on"):
            self.assertIn(f'("{command}", ', status)


class WizardTests(unittest.TestCase):
    def ask(self, answers: list[bool]):
        with mock.patch.object(deploy, "prompt_bool", side_effect=answers) as asked, \
                mock.patch.object(deploy, "ui_panel") as panel, mock.patch("builtins.print"):
            result = deploy.ask_install_resilience("exit.invalid", {22}, set(), True)
        self.asked, self.panel = asked, panel
        return result

    def test_question_is_the_last_one_and_its_default_is_no(self) -> None:
        result = self.ask([False, True, True])
        self.assertIs(result.exit_warp, True)
        self.assertEqual(self.asked.call_args_list[-1], mock.call(deploy.EXIT_WARP_QUESTION, False))
        # Условия показаны до вопроса.
        self.assertEqual(self.panel.call_args_list[-1].args[:2], ("ВЫХОД ЧЕРЕЗ CLOUDFLARE WARP", deploy.EXIT_WARP_NOTICE))

    def test_general_yes_does_not_cover_the_third_party_service(self) -> None:
        result = self.ask([False, True, False])
        self.assertIs(result.exit_warp, False)
        self.assertIs(result.size_masking, True)
        self.assertIs(deploy.InstallResilience(None, None, True, True, False).exit_warp, False)

    def test_summary_and_inventory_follow_the_answer(self) -> None:
        chosen = deploy.InstallResilience(None, None, False, False, False, True, True)
        self.assertEqual(deploy.install_resilience_summary(chosen), "выход через WARP")
        calls: list[tuple] = []
        with mock.patch.object(deploy, "set_exit_warp", side_effect=lambda *args: calls.append(args)):
            deploy.apply_install_resilience(Path("inventory"), Path("vault"), ROOT, chosen)
            deploy.apply_install_resilience(Path("inventory"), Path("vault"), ROOT, chosen._replace(exit_warp=False))
        self.assertEqual(calls, [(Path("inventory"), True)])


class CleanInstallTests(WizardCase):
    """Мастер чистой установки от первого вопроса до сводки."""

    def test_consent_in_the_wizard_enables_the_feature_in_the_same_run(self) -> None:
        self.install(NOTHING[:-1] + ["y"])
        self.assertIs(self.load("group_vars", "all", "main.yml")["exit_warp_enabled"], True)
        self.assertIn("Вместе с каскадом ставится: выход через WARP.", self.printed)
        self.assertIn("на каждом EXIT; пока WARP неисправен, трафик идёт напрямую", self.printed)
        self.assertIn("VPN-клиент → ENTRY → EXIT → Cloudflare WARP → Интернет", self.printed)
        self.assertNotIn("--enable-exit-warp", self.printed)

    def test_default_answer_leaves_the_feature_off_and_names_the_flag(self) -> None:
        self.install(NOTHING[:-1] + [""])
        self.assertIs(self.load("group_vars", "all", "main.yml")["exit_warp_enabled"], False)
        self.assertIn("нет · --enable-exit-warp", self.printed)
        self.assertNotIn("Cloudflare WARP → Интернет", self.printed)
        # Условия показаны и тому, кто отказался.
        self.assertIn("Лицензия WARP личная.", self.printed)


class DocumentationTests(unittest.TestCase):
    def test_feature_is_documented_where_the_owner_looks(self) -> None:
        guide = (ROOT / "docs" / "exit-warp.md").read_text(encoding="utf-8")
        for phrase in ("kalimera-deploy --resume --enable-exit-warp", "kalimera-deploy --resume --disable-exit-warp",
                       "exit-warp status", "exit-warp check", "exit-warp off", "exit-warp on",
                       "Что не проверено на настоящих серверах", "wgcf", "личн"):
            self.assertIn(phrase, guide)
        for name in ("README.md", "README.en.md", "CHANGELOG.md", "docs/operations.md", "docs/operations.en.md",
                     "docs/terminal.md", "docs/interactive-deploy.md"):
            with self.subTest(file=name):
                self.assertIn("--enable-exit-warp", (ROOT / name).read_text(encoding="utf-8"))
        notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        self.assertIn("wgcf", notices)

    def test_masque_is_documented_with_its_cost_and_its_pinned_program(self) -> None:
        guide = (ROOT / "docs" / "exit-warp.md").read_text(encoding="utf-8")
        for phrase in (
            "### Запасной протокол MASQUE", "usque", "UDP на порт", "kalimera-exit-warp-masque.service",
            "второе устройство WARP с каждого EXIT", "сторонняя программа, которая работает постоянно",
            "соединения разгоняются медленнее", "exit_warp_masque_enabled: false",
            "ни WireGuard, ни MASQUE не отвечают", "/etc/kalimera-warp/usque.json",
            "Запасной протокол MASQUE написан по исходному коду usque 4.2.1",
        ):
            self.assertIn(phrase, guide)
        defaults = role_defaults()
        # Раздел называет ту версию usque, которую ставит роль.
        self.assertIn(f"закреплённой версии {defaults['exit_warp_masque_version']}", guide)
        # Сроки в описании те же, что в настройках по умолчанию.
        self.assertEqual(defaults["exit_warp_transport_trial_seconds"], 5 * 60)
        self.assertEqual(defaults["exit_warp_transport_backoff_seconds"], 20 * 60)
        self.assertEqual(defaults["exit_warp_masque_retry_wireguard_seconds"], 6 * 3600)
        self.assertIn("пробует другой протокол через 5 минут", guide)
        self.assertIn("откладывается на 20 минут", guide)
        self.assertIn("пробует WireGuard раз в 6 часов", guide)
        upstream = (ROOT / "docs" / "upstream.md").read_text(encoding="utf-8")
        for package in defaults["exit_warp_masque_packages"].values():
            self.assertIn(package["checksum"].removeprefix("sha256:"), upstream)
        self.assertIn(
            f"https://github.com/Diniboy1123/usque/releases/tag/v{defaults['exit_warp_masque_version']}", upstream
        )
        notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        self.assertIn("## usque", notices)
        self.assertIn("лицензия MIT", notices[notices.index("## usque"):])
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        start = changelog.index("## [3.12.0]")
        unreleased = changelog[start:changelog.index("\n## [", start + 5)]
        self.assertIn("Запасной протокол WARP, MASQUE", unreleased)
        self.assertIn("регистрируется второе бесплатное", unreleased)
        for name in ("docs/operations.md", "docs/operations.en.md"):
            self.assertIn("MASQUE", (ROOT / name).read_text(encoding="utf-8"), name)

    def test_stable_warp_logic_is_documented(self) -> None:
        guide = (ROOT / "docs" / "exit-warp.md").read_text(encoding="utf-8")
        for phrase in (
            "### Соединения при переключении", "### Сообщения о перебоях", "оценка качества", "0x100000",
            "conntrack-tools 1.4.4", "exit_warp_hold_base_seconds", "exit_warp_drain_seconds",
            "exit_warp_redial_schedule_seconds", "exit_warp_notice_daily_cap", "Переподключение",
        ):
            self.assertIn(phrase, guide)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        start = changelog.index("## [4.0.0]")
        unreleased = changelog[start:changelog.index("\n## [", start + 5)]
        self.assertIn("оценке качества", unreleased)
        self.assertIn("соединения клиентов остаются на своём пути", unreleased.lower())

    def test_every_command_in_the_guide_has_its_own_code_block(self) -> None:
        guide = (ROOT / "docs" / "exit-warp.md").read_text(encoding="utf-8")
        blocks = re.findall(r"```bash\n(.*?)```", guide, flags=re.DOTALL)
        self.assertGreater(len(blocks), 5)
        for block in blocks:
            self.assertEqual(len(block.strip().splitlines()), 1, block)


class DirectoryTests(unittest.TestCase):
    """Роль не пишет файл в каталог, которого на сервере может не быть.

    Первый запуск на настоящем EXIT остановился на файле в
    /etc/systemd/networkd.conf.d: такого каталога на свежем сервере нет.
    """

    # Каталоги, которые есть на любом сервере каскада: их создают пакеты Ubuntu.
    PRESENT = {"/etc/systemd/system", "/usr/local/sbin"}
    WRITERS = ("ansible.builtin.copy", "ansible.builtin.template", "ansible.builtin.get_url")

    def environment(self, role: Path) -> tuple[jinja2.Environment, dict]:
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["dirname"] = os.path.dirname
        environment.filters["bool"] = lambda value: str(value).strip().lower() in ("true", "yes", "1", "on")
        values = yaml.safe_load((role / "defaults" / "main.yml").read_text(encoding="utf-8"))
        # Значения по умолчанию ссылаются друг на друга: раскрываются за несколько проходов.
        for _ in range(4):
            for key, value in values.items():
                if isinstance(value, str) and "{{" in value:
                    values[key] = environment.from_string(value).render(**values)
        return environment, values

    def paths(self, environment: jinja2.Environment, values: dict, task: dict, text: str) -> list[str]:
        """Путь задачи для каждого элемента её цикла."""
        loop = task.get("loop")
        if not isinstance(loop, list):
            return [environment.from_string(text).render(**values)]
        found = []
        for item in loop:
            if isinstance(item, str):
                item = environment.from_string(item).render(**values)
            elif isinstance(item, dict):
                item = {
                    key: environment.from_string(value).render(**values) if isinstance(value, str) else value
                    for key, value in item.items()
                }
            found.append(environment.from_string(text).render(item=item, **values))
        return found

    def check_role(self, name: str, files: tuple[str, ...]) -> None:
        role = ROOT / "roles" / name
        environment, values = self.environment(role)
        for file in files:
            created = set(self.PRESENT)
            tasks = yaml.safe_load((role / "tasks" / file).read_text(encoding="utf-8"))
            # Блок регистрации: его задачи идут подряд, как и остальные.
            flat = []
            for task in tasks:
                flat.extend(task.get("block", [task]))
            for task in flat:
                options = task.get("ansible.builtin.file")
                if isinstance(options, dict) and options.get("state") == "directory":
                    created.update(self.paths(environment, values, task, options["path"]))
                for writer in self.WRITERS:
                    options = task.get(writer)
                    if not isinstance(options, dict) or options.get("remote_src"):
                        continue
                    for path in self.paths(environment, values, task, options["dest"]):
                        with self.subTest(role=name, task=task["name"], path=path):
                            self.assertIn(os.path.dirname(path), created)

    def test_every_file_goes_into_a_directory_that_exists_or_is_created_first(self) -> None:
        self.check_role("exit_warp", ("main.yml",))
        self.check_role("exit_reverse_probe", ("main.yml",))

    def test_networkd_settings_directory_is_created_before_the_file(self) -> None:
        tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        names = [task["name"] for task in tasks]
        directory = names.index("Системные каталоги для настроек выхода через WARP")
        self.assertLess(directory, names.index("Запрет systemd-networkd удалять правила маршрутизации сторожа WARP"))
        self.assertIn("{{ exit_warp_networkd_dropin_path | dirname }}", tasks[directory]["loop"])
        self.assertEqual(tasks[directory]["when"], ["awg_node_role == 'exit'", "exit_warp_enabled | bool"])


if __name__ == "__main__":
    unittest.main()
