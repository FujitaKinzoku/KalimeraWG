"""Мимо WARP на настоящем ядре: проверка адреса сервера «из-за рубежа» и список warp-bypass.

Сторож WARP (roles/exit_warp/files/kalimera-exit-warp.py) ставит правила своими
же функциями, но не на подставном сервере, а в сетевых пространствах Linux с
настоящими iptables-nft лаборатории. Каскад в миниатюре:

    entry (tun4 10.9.0.1) ── exit2 (awg0 10.9.0.2, wan0 203.0.113.2, kwarp 172.31.0.2)
                                │                       │
                              router ──────────────── warp (192.0.2.1: подмена адреса,
                                │                         как у Cloudflare)
                              exit1 (198.51.100.1 и 198.51.100.2)

exit1 отвечает отказом на порт проверки адреса (4434) только адресу exit2, как
правило UFW «Проверка адреса сервера», и молчит остальным. Туннель AmneziaWG
заменён парой veth: внутренний заголовок пакета, который видит EXIT после
расшифровки, тот же.

Нужны Linux, непривилегированные пространства (unshare -rn), Python 3.12+ и
KALIMERA_TEST_IPTABLES_TREE - распакованный пакет iptables с xtables-nft-multi.
Без них тесты пропускаются.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
WARP_PROGRAM = ROOT / "roles" / "exit_warp" / "files" / "kalimera-exit-warp.py"
PATH_PROGRAM = ROOT / "roles" / "entry_exit_path" / "files" / "kalimera-exit-path.py"
ROUTING = ROOT / "roles" / "entry_routing" / "templates" / "awg-entry-routing.sh.j2"
TREE = os.environ.get("KALIMERA_TEST_IPTABLES_TREE", "")

EXIT1 = "198.51.100.1"
# Второй адрес exit1 - обычный сайт, не сервер каскада.
SITE = "198.51.100.2"
EXIT2_WAN = "203.0.113.2"
WARP_EGRESS = "192.0.2.1"
LIVENESS_PORT = 4434
TCP_PORT = 4435
UDP_PORT = 5000
# DSCP 7 в байте TOS: 7 << 2.
TOS_BYPASS = 0x1C


def lab_problem() -> str:
    """Почему лабораторию не запустить; пусто, если можно."""
    if not sys.platform.startswith("linux"):
        return "нужен Linux"
    if not hasattr(os, "setns"):
        return "нужен Python 3.12+ (os.setns)"
    if not TREE or not (Path(TREE) / "usr" / "sbin" / "xtables-nft-multi").exists():
        return "не задан KALIMERA_TEST_IPTABLES_TREE с xtables-nft-multi"
    for tool in ("unshare", "ip", "sysctl"):
        if shutil.which(tool) is None:
            return f"нет программы {tool}"
    try:
        probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return "unshare -rn не запускается"
    return "" if probe.returncode == 0 else "непривилегированные пространства недоступны"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- Лаборатория: выполняется внутри unshare -rn ---


class Lab:
    """Сетевые пространства каскада и переходы между ними."""

    NAMES = ("entry", "exit2", "warp", "exit1")

    def __init__(self, workdir: Path) -> None:
        self.workdir = workdir
        self.outer = os.open("/proc/self/ns/net", os.O_RDONLY)
        self.children: dict[str, subprocess.Popen] = {}
        self.fds: dict[str, int] = {}
        bindir = workdir / "bin"
        bindir.mkdir()
        lib = Path(TREE) / "usr" / "lib" / "x86_64-linux-gnu"
        for name in ("iptables", "iptables-restore"):
            wrapper = bindir / name
            wrapper.write_text(
                "#!/bin/sh\n"
                f"export LD_LIBRARY_PATH={lib} XTABLES_LIBDIR={lib / 'xtables'}\n"
                f"exec {Path(TREE) / 'usr' / 'sbin' / 'xtables-nft-multi'} {name} \"$@\"\n",
                encoding="utf-8",
            )
            wrapper.chmod(0o755)
        os.environ["PATH"] = f"{bindir}{os.pathsep}{os.environ['PATH']}"

    def start(self) -> None:
        mine = os.readlink("/proc/self/ns/net")
        for name in self.NAMES:
            self.children[name] = subprocess.Popen(["unshare", "-n", "sleep", "600"])
        for name, child in self.children.items():
            path = f"/proc/{child.pid}/ns/net"
            for _ in range(200):
                try:
                    if os.readlink(path) != mine:
                        break
                except OSError:
                    pass
                time.sleep(0.02)
            self.fds[name] = os.open(path, os.O_RDONLY)

    def stop(self) -> None:
        for child in self.children.values():
            child.kill()
            child.wait()

    def enter(self, name: str) -> None:
        os.setns(self.outer if name == "router" else self.fds[name], os.CLONE_NEWNET)

    def sh(self, name: str, *argv: str) -> str:
        self.enter(name)
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
        finally:
            self.enter("router")
        if result.returncode != 0:
            raise RuntimeError(f"{name}: {' '.join(argv)}: {result.stderr.strip()}")
        return result.stdout

    def link(self, left: str, left_name: str, right: str, right_name: str) -> None:
        """Пара veth между двумя пространствами с заданными именами концов."""
        self.sh("router", "ip", "link", "add", "lab-a", "type", "veth", "peer", "name", "lab-b")
        for end, side, name in (("lab-a", left, left_name), ("lab-b", right, right_name)):
            if side != "router":
                self.sh("router", "ip", "link", "set", "dev", end, "netns", str(self.children[side].pid))
            self.sh(side, "ip", "link", "set", "dev", end, "name", name)
            self.sh(side, "ip", "link", "set", "dev", name, "up")

    def address(self, name: str, interface: str, *cidrs: str) -> None:
        for cidr in cidrs:
            self.sh(name, "ip", "address", "add", cidr, "dev", interface)

    def forwarding(self, name: str) -> None:
        for key in ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"):
            self.sh(name, "sysctl", "-qw", key)

    def build(self) -> None:
        self.link("entry", "tun4", "exit2", "awg0")
        self.link("exit2", "wan0", "router", "r-exit2")
        self.link("exit2", "kwarp", "warp", "kw")
        self.link("warp", "uplink", "router", "r-warp")
        self.link("exit1", "wan0", "router", "r-exit1")
        self.address("entry", "tun4", "10.9.0.1/30")
        self.sh("entry", "ip", "route", "add", "default", "via", "10.9.0.2", "dev", "tun4")
        self.address("exit2", "awg0", "10.9.0.2/30")
        self.address("exit2", "wan0", f"{EXIT2_WAN}/24")
        self.address("exit2", "kwarp", "172.31.0.2/30")
        self.sh("exit2", "ip", "route", "add", "default", "via", "203.0.113.1")
        self.address("warp", "kw", "172.31.0.1/30")
        self.address("warp", "uplink", f"{WARP_EGRESS}/24")
        self.sh("warp", "ip", "route", "add", "default", "via", "192.0.2.254")
        # Маршрут таблицы WARP сторож ставит на интерфейс без шлюза: «Cloudflare»
        # отвечает на ARP за любой адрес.
        self.sh("warp", "sysctl", "-qw", "net.ipv4.conf.kw.proxy_arp=1")
        self.sh("warp", "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "uplink", "-j", "MASQUERADE")
        self.address("router", "r-exit2", "203.0.113.1/24")
        self.address("router", "r-warp", "192.0.2.254/24")
        self.address("router", "r-exit1", "198.51.100.254/24")
        self.address("exit1", "wan0", f"{EXIT1}/24", f"{SITE}/24")
        self.sh("exit1", "ip", "route", "add", "default", "via", "198.51.100.254")
        for name in ("exit2", "warp", "router"):
            self.forwarding(name)
        # Ответ отказом на проверку адреса - только второму EXIT, как правило UFW.
        self.sh("exit1", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(LIVENESS_PORT), "-s", EXIT2_WAN,
                "-j", "REJECT", "--reject-with", "tcp-reset")
        self.sh("exit1", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(LIVENESS_PORT), "-j", "DROP")
        # Обычная подмена адреса EXIT для трафика клиентов на собственном выходе.
        self.sh("exit2", "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", "10.9.0.0/30", "-o", "wan0",
                "-j", "MASQUERADE")


class Listeners:
    """Слушатели на exit1: кто пришёл и с какой меткой TOS."""

    def __init__(self, lab: Lab) -> None:
        lab.enter("exit1")
        try:
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.tcp.bind(("0.0.0.0", TCP_PORT))
            self.tcp.listen(16)
            self.tcp.settimeout(3)
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
            self.udp.bind(("0.0.0.0", UDP_PORT))
            self.udp.settimeout(3)
        finally:
            lab.enter("router")

    def accepted(self) -> tuple[socket.socket, str]:
        connection, peer = self.tcp.accept()
        connection.settimeout(3)
        return connection, peer[0]

    def datagram(self) -> tuple[str, int]:
        _data, ancillary, _flags, peer = self.udp.recvmsg(2048, socket.CMSG_SPACE(1))
        tos = next((item[2][0] for item in ancillary if item[1] == socket.IP_TOS), -1)
        return peer[0], tos


def client(lab: Lab, kind: int, tos: int | None = None) -> socket.socket:
    """Сокет клиента каскада: создаётся на entry и там же остаётся."""
    lab.enter("entry")
    try:
        connection = socket.socket(socket.AF_INET, kind)
        if tos is not None:
            connection.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
        connection.settimeout(3)
        return connection
    finally:
        lab.enter("router")


def tcp_source(lab: Lab, listeners: Listeners, tos: int | None = None, host: str = SITE) -> str:
    with client(lab, socket.SOCK_STREAM, tos) as connection:
        connection.connect((host, TCP_PORT))
        accepted, peer = listeners.accepted()
        accepted.close()
    return peer


def udp_arrival(lab: Lab, listeners: Listeners, tos: int | None = None) -> tuple[str, int]:
    with client(lab, socket.SOCK_DGRAM, tos) as connection:
        connection.sendto(b"warp-bypass", (SITE, UDP_PORT))
        return listeners.datagram()


def run_lab() -> dict:
    warp = load("kalimera_exit_warp_netns", WARP_PROGRAM)
    selector = load("kalimera_exit_path_netns", PATH_PROGRAM)
    report: dict = {}
    with tempfile.TemporaryDirectory() as directory:
        workdir = Path(directory)
        lab = Lab(workdir)
        lab.start()
        try:
            lab.build()
            listeners = Listeners(lab)
            cfg = warp.Config({
                "interface": "kwarp", "table": 4100, "rule_priority": 4090, "listen_port": 51871,
                "profile_path": str(workdir / "profile.conf"), "transit_interface": "awg0",
                "transit_subnet": "10.9.0.0/30", "peer_address": "10.9.0.1",
                "probe_targets": [["192.0.2.200", 443], ["192.0.2.201", 443]],
                "state_dir": str(workdir / "run"), "data_dir": str(workdir / "lib"),
                "masque": {"enabled": False, "unit_dir": str(workdir / "units")},
                "bypass_dscp": 7, "service_addresses": [EXIT1, "192.0.2.77"],
            })
            state = warp.empty_state(cfg, 1000)
            # conntrack в лаборатории нет: отметки соединений ставятся без проверки
            # отбора по отметке - им самим conntrack не нужен.
            warp.sticky_supported = lambda _cfg: ""
            lab.enter("exit2")
            try:
                report["routing"] = warp.ensure_routing(cfg)
                report["switch"] = warp.ensure_rules(warp.switch_rules(cfg))[0]
                warp.ensure_sticky(cfg, state)
                report["sticky"] = state["sticky"]
            finally:
                lab.enter("router")

            def probe_outside() -> str:
                # Та же функция, что у переключателя путей на ENTRY: соединение через
                # туннель второго пути, привязанное к его интерфейсу.
                lab.enter("entry")
                try:
                    return selector.tcp_answer("tun4", EXIT1, LIVENESS_PORT, 1.5)
                finally:
                    lab.enter("router")

            report["before"] = {
                "outside": probe_outside(),
                "site_source": tcp_source(lab, listeners),
                "dscp_source": tcp_source(lab, listeners, TOS_BYPASS),
            }
            # Соединение через WARP, открытое до правил обхода: оно останется на WARP.
            early = client(lab, socket.SOCK_STREAM)
            early.connect((SITE, TCP_PORT))
            early_peer_socket, early_peer = listeners.accepted()

            lab.enter("exit2")
            try:
                warp.ensure_exceptions(cfg, state)
                rules = warp.read_rules() or {}
                report["exceptions"] = state["exceptions"]
                report["rules"] = {str(key): value for key, value in rules.items() if key < 4092}
                report["chain"] = warp.chain_listing(warp.BYPASS_CHAIN)
                report["intact"] = warp.bypass_chain_intact(cfg)
            finally:
                lab.enter("router")

            report["after"] = {
                "outside": probe_outside(),
                "server_source": tcp_source(lab, listeners, host=EXIT1),
                "site_source": tcp_source(lab, listeners),
                "dscp_source": tcp_source(lab, listeners, TOS_BYPASS),
                "udp_plain": udp_arrival(lab, listeners),
                "udp_dscp": udp_arrival(lab, listeners, TOS_BYPASS),
            }
            # Метка, поставленная посреди соединения через WARP, его не переводит.
            early.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, TOS_BYPASS)
            early.sendall(b"still-warp")
            report["early"] = {"peer": early_peer, "data": early_peer_socket.recv(64).decode()}
            early.close()
            early_peer_socket.close()

            # Прямой режим: правил режима WARP нет, метка всё равно стирается.
            lab.enter("exit2")
            try:
                warp.remove_rules(warp.switch_priorities(cfg))
            finally:
                lab.enter("router")
            report["direct"] = {
                "site_source": tcp_source(lab, listeners),
                "udp_dscp": udp_arrival(lab, listeners, TOS_BYPASS),
            }
            lab.enter("exit2")
            try:
                warp.ensure_rules(warp.switch_rules(cfg))
            finally:
                lab.enter("router")

            # ENTRY: цепочка меток из awg-entry-routing. Метку клиента она стирает;
            # набор warp_bypass здесь заменён адресом сайта - ipset в лаборатории нет.
            restore = (
                "*mangle\n:KALIMERA-WARP-MARK - [0:0]\n-F KALIMERA-WARP-MARK\n"
                "-A KALIMERA-WARP-MARK -m dscp --dscp 7 -j DSCP --set-dscp 0\nCOMMIT\n"
            )
            lab.enter("entry")
            try:
                subprocess.run(["iptables-restore", "-w", "10", "--noflush"], input=restore, text=True, check=True)
                subprocess.run(["iptables", "-w", "10", "-t", "mangle", "-A", "POSTROUTING", "-o", "tun4", "-j",
                                "KALIMERA-WARP-MARK"], check=True)
            finally:
                lab.enter("router")
            report["entry_clears"] = udp_arrival(lab, listeners, TOS_BYPASS)
            lab.sh("entry", "iptables", "-w", "10", "-t", "mangle", "-A", "KALIMERA-WARP-MARK", "-d", SITE,
                   "-j", "DSCP", "--set-dscp", "7")
            report["entry_marks"] = udp_arrival(lab, listeners)

            lab.enter("exit2")
            try:
                warp.tear_down(cfg)
                after = warp.read_rules() or {}
                report["down"] = {
                    "rules": sorted(key for key in after if 4080 <= key <= 4100),
                    "chain": warp.chain_listing(warp.BYPASS_CHAIN),
                }
            finally:
                lab.enter("router")
        finally:
            lab.enter("router")
            lab.stop()
    return report


# --- Тесты: выполняются обычным процессом ---


class WarpNetnsTests(unittest.TestCase):
    report: dict = {}

    @classmethod
    def setUpClass(cls) -> None:
        problem = lab_problem()
        if problem:
            raise unittest.SkipTest(problem)
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        result = subprocess.run(
            ["unshare", "-rn", sys.executable, str(Path(__file__).resolve()), "--lab"],
            capture_output=True, text=True, timeout=180, env=env, check=False,
        )
        if result.returncode != 0:
            raise AssertionError(f"лаборатория не отработала:\n{result.stdout}\n{result.stderr}")
        cls.report = json.loads(result.stdout.strip().splitlines()[-1])

    def test_watchdog_rules_are_built_by_its_own_functions(self) -> None:
        self.assertEqual(self.report["routing"], "")
        self.assertTrue(self.report["switch"])
        self.assertTrue(self.report["sticky"]["ok"], self.report["sticky"])
        self.assertEqual(self.report["exceptions"], {"ok": True, "reason": ""})
        self.assertTrue(self.report["intact"], self.report["chain"])

    def test_outside_address_check_was_silent_through_warp_and_answers_after_the_fix(self) -> None:
        # Неисправность с рабочих каскадов: через WARP проверка приходит к EXIT с
        # адреса Cloudflare, и проверяемый сервер молчит.
        self.assertEqual(self.report["before"]["outside"], "silent")
        self.assertEqual(self.report["before"]["site_source"], WARP_EGRESS)
        # После правил служебных адресов - отказ, то есть ответ: адрес источника -
        # собственный адрес второго EXIT.
        self.assertEqual(self.report["after"]["outside"], "refused")
        self.assertEqual(self.report["after"]["server_source"], EXIT2_WAN)

    def test_ordinary_sites_still_go_through_warp(self) -> None:
        self.assertEqual(self.report["after"]["site_source"], WARP_EGRESS)
        self.assertEqual(self.report["after"]["udp_plain"], [WARP_EGRESS, 0])

    def test_dscp_from_entry_sends_a_new_flow_directly_and_is_erased(self) -> None:
        # До правил обхода метка ничего не значит.
        self.assertEqual(self.report["before"]["dscp_source"], WARP_EGRESS)
        self.assertEqual(self.report["after"]["dscp_source"], EXIT2_WAN)
        # Сайт видит адрес EXIT, а метку - уже нулевую.
        self.assertEqual(self.report["after"]["udp_dscp"], [EXIT2_WAN, 0])

    def test_flow_opened_through_warp_stays_there_when_the_mark_appears(self) -> None:
        self.assertEqual(self.report["early"], {"peer": WARP_EGRESS, "data": "still-warp"})

    def test_direct_mode_goes_direct_and_still_erases_the_mark(self) -> None:
        self.assertEqual(self.report["direct"]["site_source"], EXIT2_WAN)
        self.assertEqual(self.report["direct"]["udp_dscp"], [EXIT2_WAN, 0])

    def test_entry_chain_erases_a_client_mark_and_sets_its_own(self) -> None:
        # Метку, поставленную клиентом, ENTRY стирает: сайт идёт через WARP.
        self.assertEqual(self.report["entry_clears"], [WARP_EGRESS, 0])
        # Метка ENTRY к адресу из списка: сайт идёт напрямую, метки на выходе нет.
        self.assertEqual(self.report["entry_marks"], [EXIT2_WAN, 0])
        template = ROUTING.read_text(encoding="utf-8")
        self.assertIn('"-A $WARP_MARK_CHAIN -m dscp --dscp $WARP_BYPASS_DSCP -j DSCP --set-dscp 0"', template)
        self.assertIn(
            '"-A $WARP_MARK_CHAIN -m set --match-set warp_bypass dst -j DSCP --set-dscp $WARP_BYPASS_DSCP"', template
        )

    def test_rules_order_and_tear_down(self) -> None:
        rules = self.report["rules"]
        self.assertEqual(
            sorted(rules["4086"]),
            [["from", "all", "to", "192.0.2.77", "lookup", "main"], ["from", "all", "to", EXIT1, "lookup", "main"]],
        )
        self.assertEqual(rules["4087"], [["from", "all", "fwmark", "0x300000/0x300000", "lookup", "main"]])
        self.assertEqual(self.report["down"], {"rules": [], "chain": None})


if __name__ == "__main__":
    if "--lab" in sys.argv:
        print(json.dumps(run_lab()))
    else:
        unittest.main()
