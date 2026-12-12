"""Обход отказов SOAX: сайт, которому RU-прокси отказывает, идёт напрямую с ENTRY.

Живой случай 2026-12-07: через вход sing-box в SOAX www.gosuslugi.ru и
esia.gosuslugi.ru получили SOCKS5 код 2 «запрещено правилами» за 0.2 с, а
приложение Госуслуг предупреждало о VPN. Владелец просил, чтобы такой сайт сам
шёл обычным путём. Здесь проверяются: проверка сайта через SOAX (поддельный
SOCKS5-шлюз и TLS-сервер), разбор журнала и списка соединений sing-box,
решения службы (предусловия, предохранитель, повторные проверки), rule-set,
сохранённый список, вывод, шаблон sing-box и регистрация в проверках сервера.

С переменной KALIMERA_TEST_SING_BOX (пути к бинарникам sing-box через двоеточие)
дополнительно идут проверки с настоящим sing-box: rule-set compile, sing-box
check шаблона и сквозной сценарий - отказ SOAX, запоминание, перечитывание
rule-set и повтор соединения напрямую, с замером времени.
"""

from __future__ import annotations

import ast
import contextlib
import functools
import importlib.util
import io
import json
import os
import shlex
import shutil
import signal
import socket
import struct
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
ROLE = ROOT / "roles" / "sing_box"
PROGRAM = ROLE / "files" / "kalimera-proxy-refusals.py"
STATS = ROLE / "files" / "kalimera-proxy-stats.py"
TEMPLATE = ROLE / "templates" / "config.json.j2"
TASKS = ROLE / "tasks" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
WATCHDOG = ROOT / "roles" / "entry_watchdog" / "templates" / "awg-ru-proxy-watch.sh.j2"
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
SELF_HEAL = ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2"
INTEGRITY = ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2"
REPORT = ROOT / "roles" / "cascade_check" / "templates" / "kalimera-report.sh.j2"
RU_PROXY = ROOT / "roles" / "operations" / "templates" / "ru-proxy.sh.j2"
TRACKERS = ROOT / "roles" / "operations" / "templates" / "proxy-trackers.sh.j2"
TRACKERS_DATA = ROOT / "roles" / "operations" / "files" / "proxy-trackers.txt"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
STATUS = ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2"
SOAX_CONFIG = ROOT / "roles" / "entry_soax_auto" / "templates" / "config.json.j2"
BASH = shutil.which("bash")
JQ = shutil.which("jq")
LAB_LOGS = Path(__file__).parent / "data" / "proxy-refusals-clash-logs.txt"

# Фиктивные секреты собираются из частей: сканер утечек принимал строку
# присваивания за настоящий ключ.
SECRET = "".join(["0123456789abcdef"] * 4)
PASSWORD = "".join(["pkg", "-", "pass", "-", "7f3a"])
USERNAME = "stateful-" + "kwtest"

SPEC = importlib.util.spec_from_file_location("kalimera_proxy_refusals", PROGRAM)
assert SPEC and SPEC.loader
refusals = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = refusals
SPEC.loader.exec_module(refusals)


def sing_box_binaries() -> list[str]:
    value = os.environ.get("KALIMERA_TEST_SING_BOX", "")
    return [path for path in value.split(":") if path and os.access(path, os.X_OK)]


# --- Поддельный шлюз SOCKS5 и TLS-сервер ---


def read_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


class FakeSocks:
    """SOCKS5-шлюз: поведение по назначению (имя или адрес, порт).

    rules: {назначение: действие}; назначение - "имя", "адрес" или "адрес:порт".
    Действия: "refuse" - код 2; "rep:N" - код N; "silent" - код 0 и тишина;
    "close" - код 0 и обрыв; "relay:ПОРТ" - код 0 и пересылка на
    127.0.0.1:ПОРТ. Без правила - relay туда же, куда просили.
    """

    def __init__(self, rules: dict | None = None, username: str = USERNAME, password: str = PASSWORD,
                 suffix_refuse: tuple[str, ...] = ()) -> None:
        self.rules = dict(rules or {})
        self.username = username.encode()
        self.password = password.encode()
        self.suffix_refuse = suffix_refuse
        self.requests: list[tuple[int, str, int]] = []
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(64)
        self.port = self.server.getsockname()[1]
        self.held: list[socket.socket] = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.server.close()
        for sock in self.held:
            with contextlib.suppress(OSError):
                sock.close()

    def serve(self) -> None:
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def action(self, host: str, port: int) -> str:
        for key in (f"{host}:{port}", host):
            if key in self.rules:
                return self.rules[key]
        if any(host == name or host.endswith("." + name) for name in self.suffix_refuse):
            return "refuse"
        return f"relay:{port}"

    def handle(self, client: socket.socket) -> None:
        try:
            _version, count = read_exact(client, 2)
            methods = read_exact(client, count)
            if 2 in methods:
                client.sendall(b"\x05\x02")
                _v, size = read_exact(client, 2)
                user = read_exact(client, size)
                size = read_exact(client, 1)[0]
                password = read_exact(client, size)
                if user != self.username or password != self.password:
                    client.sendall(b"\x01\x01")
                    client.close()
                    return
                client.sendall(b"\x01\x00")
            elif self.username:
                client.sendall(b"\x05\xff")
                client.close()
                return
            else:
                client.sendall(b"\x05\x00")
            _v, _cmd, _r, kind = read_exact(client, 4)
            if kind == 1:
                host = socket.inet_ntoa(read_exact(client, 4))
            elif kind == 3:
                host = read_exact(client, read_exact(client, 1)[0]).decode()
            else:
                host = socket.inet_ntop(socket.AF_INET6, read_exact(client, 16))
            port = struct.unpack(">H", read_exact(client, 2))[0]
            self.requests.append((kind, host, port))
            action = self.action(host, port)
            if action == "refuse":
                client.sendall(b"\x05\x02\x00\x01" + b"\0" * 6)
                client.close()
                return
            if action.startswith("rep:"):
                client.sendall(b"\x05" + bytes([int(action[4:])]) + b"\x00\x01" + b"\0" * 6)
                client.close()
                return
            client.sendall(b"\x05\x00\x00\x01" + b"\0" * 6)
            if action == "silent":
                self.held.append(client)
                return
            if action == "close":
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                client.close()
                return
            target = socket.create_connection(("127.0.0.1", int(action.split(":", 1)[1])), timeout=5)
            for source, sink in ((client, target), (target, client)):
                threading.Thread(target=pipe, args=(source, sink), daemon=True).start()
        except (OSError, EOFError, ValueError):
            with contextlib.suppress(OSError):
                client.close()


def pipe(source: socket.socket, sink: socket.socket) -> None:
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            sink.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (source, sink):
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)


class AlertServer:
    """Отвечает на TLS ClientHello предупреждением handshake_failure: «сайт ответил»."""

    ALERT = b"\x15\x03\x03\x00\x02\x02\x28"

    def __init__(self, reply: bytes | None = ALERT) -> None:
        self.reply = reply
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(64)
        self.port = self.server.getsockname()[1]
        self.held: list[socket.socket] = []
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client: socket.socket) -> None:
        try:
            client.recv(65536)
            if self.reply is None:
                self.held.append(client)
                return
            client.sendall(self.reply)
            time.sleep(0.2)
        except OSError:
            pass
        finally:
            if self.reply is not None:
                with contextlib.suppress(OSError):
                    client.close()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.server.close()
        for sock in self.held:
            with contextlib.suppress(OSError):
                sock.close()


def closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# --- Настройки и состояние во временном каталоге ---


FAST_TIMINGS = {"PROBE_SPACING_LIVE": 0.0, "PROBE_SPACING_RULES": 0.0, "WATCH_PAUSE": 0.6, "STREAK_PAUSE": 0.3,
                 "RETRY_PAUSE": 0.2}


class Case(unittest.TestCase):
    def setUp(self) -> None:
        # Паузы очереди проверок укорочены: решения те же, тесты быстрее.
        # Тесты пауз задают свои значения.
        for name, value in FAST_TIMINGS.items():
            patcher = mock.patch.object(refusals, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / "run"
        self.awg = self.root / "awg"
        self.policy = self.awg / "domain-policy"
        self.watch = self.root / "watch"
        for directory in (self.awg, self.policy, self.watch):
            directory.mkdir(parents=True)
        (self.policy / "proxy-domain").write_text("", encoding="utf-8")
        (self.root / "secret").write_text(SECRET + "\n", encoding="utf-8")
        self.cfg = self.config()

    def config(self, **extra: object) -> object:
        return refusals.Config(self.config_document(**extra))

    def config_document(self, **extra: object) -> dict:
        document = {
            "api": "127.0.0.1:9", "secret_path": str(self.root / "secret"),
            "singbox_config": str(self.root / "sing-box.json"), "outbound": "ru-socks",
            "direct_outbound": "ru-refused-direct", "state_dir": str(self.state),
            "rule_set": str(self.state / "rule-set.json"), "list_path": str(self.awg / "proxy-refusals.json"),
            "policy_dir": str(self.policy), "disabled_flag": str(self.root / "proxy.disabled"),
            "manual_off_flag": str(self.root / "proxy.manual-off"), "watch_dir": str(self.watch),
            "sing_box_binary": str(self.root / "no-sing-box"),
            "never_learn": ["checker.soax.com", "ipv4-internet.yandex.net", "api.ipify.org", "proxy.soax.com"],
            "recheck_hours": 24, "idle_days": 30, "max_entries": 500, "learn_limit": 10,
            "control_host": "checker.soax.com", "service": "kalimera-proxy-refusals.service",
            "seal": False, "seal_pending": str(self.root / "seal-pending"),
            "secretctl": str(self.root / "secretctl"),
        }
        document.update(extra)
        return document

    def write_login(self, port: int, username: str = USERNAME, password: str = PASSWORD) -> None:
        outbound = {"type": "socks", "tag": "ru-socks", "server": "127.0.0.1", "server_port": port, "version": "5"}
        if username:
            outbound.update(username=username, password=password)
        (self.root / "sing-box.json").write_text(json.dumps({"outbounds": [outbound]}), encoding="utf-8")

    def login(self, port: int) -> dict:
        return {"server": "127.0.0.1", "port": port, "username": USERNAME, "password": PASSWORD}

    def entry(self, name: str, match: str = "suffix", port: int | None = None, **extra: object) -> dict:
        entry = refusals.new_entry(name, match, port, "policy", "clients", int(getattr(self, "now", 1_000_000)),
                                   self.cfg)
        entry.update(extra)
        return entry

    def put_entries(self, *entries: dict, keep: tuple[str, ...] = ()) -> None:
        refusals.mutate(self.cfg, lambda doc: doc.update(entries=list(entries), keep_proxy=list(keep)))

    def entries(self) -> list[dict]:
        return refusals.load_state(self.cfg)["entries"]

    def healthy_watch(self) -> None:
        path = self.watch / "failure.count"
        path.write_text("0\n", encoding="utf-8")
        stamp = getattr(self, "now", None)
        if stamp is not None:
            os.utime(path, (stamp, stamp))


# --- Проверка сайта через SOAX ---


class ProbeTests(Case):
    def setUp(self) -> None:
        super().setUp()
        self.site = AlertServer()
        self.addCleanup(self.site.close)

    def gateway(self, **kwargs: object) -> FakeSocks:
        gateway = FakeSocks(**kwargs)
        self.addCleanup(gateway.close)
        return gateway

    def probe(self, gateway: FakeSocks, host: str, resolver=None, direct=None) -> dict:
        resolver = resolver or (lambda _host: ["127.0.0.1"])
        return refusals.probe_host(self.login(gateway.port), host, self.site.port, resolver=resolver,
                                   direct=direct, timeout=1.0)

    def test_policy_refusal_by_name_answers_without_further_steps(self) -> None:
        gateway = self.gateway(rules={"www.gov.example.org": "refuse"})
        resolved: list[str] = []
        started = time.monotonic()
        result = self.probe(gateway, "www.gov.example.org", resolver=lambda host: resolved.append(host) or [])
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual((result["verdict"], result["reason"], result["name_rep"]), ("refused", "policy", 2))
        self.assertIn("код 2 «запрещено правилами»", result["why"])
        # Только запрос по имени: ни резолвера, ни запроса по адресу, ни прямой проверки.
        self.assertEqual(gateway.requests, [(3, "www.gov.example.org", self.site.port)])
        self.assertEqual(resolved, [])
        self.assertEqual(result["direct_tls"], "skipped")

    def test_policy_refusal_by_address_like_sing_box(self) -> None:
        gateway = self.gateway(rules={"127.0.0.1": "refuse"})
        result = self.probe(gateway, "pay.example.net")
        self.assertEqual((result["verdict"], result["reason"], result["name_rep"], result["ip_rep"]),
                         ("refused", "policy", 0, 2))

    def test_accepted_but_silent_while_direct_answers_is_a_silent_refusal(self) -> None:
        # Живой случай «получено 0 Б, отправлено 39 КБ»: SOAX принял соединение по
        # адресу, а сайт после ClientHello молчит. Напрямую с ENTRY он отвечает.
        gateway = self.gateway(rules={"127.0.0.1": "silent"})
        result = self.probe(gateway, "www.silent.example.org")
        self.assertEqual((result["verdict"], result["reason"]), ("refused", "silent"))
        self.assertEqual((result["ip_rep"], result["proxy_tls"], result["direct_tls"]), (0, "silent", "ok"))

    def test_site_answering_through_the_proxy_is_ok(self) -> None:
        gateway = self.gateway()
        result = self.probe(gateway, "ok.example.org")
        self.assertEqual((result["verdict"], result["proxy_tls"], result["direct_tls"]), ("ok", "ok", "ok"))
        self.assertEqual([kind for kind, _host, _port in gateway.requests], [3, 1])

    def test_site_down_directly_too_is_not_a_refusal(self) -> None:
        gateway = self.gateway(rules={"127.0.0.1": "silent"})
        result = self.probe(gateway, "down.example.org", direct=lambda *_args: "silent")
        self.assertEqual(result["verdict"], "down")
        gateway = self.gateway(rules={"127.0.0.1": "rep:4"})
        result = self.probe(gateway, "down.example.org", direct=lambda *_args: "closed")
        self.assertEqual(result["verdict"], "down")

    def test_gateway_and_login_problems_are_unknown(self) -> None:
        port = closed_port()
        result = refusals.probe_host(self.login(port), "x.example.org", 443, resolver=lambda _h: ["127.0.0.1"])
        self.assertEqual(result["verdict"], "unknown")
        self.assertIn("шлюз SOAX недоступен", result["why"])
        gateway = self.gateway(password="other")
        result = self.probe(gateway, "x.example.org")
        self.assertEqual((result["verdict"], result["why"]), ("unknown", "SOAX не принял имя или пароль"))
        for code in (1, 3, 5, 6):
            with self.subTest(code=code):
                gateway = self.gateway(rules={"127.0.0.1": f"rep:{code}"})
                result = self.probe(gateway, "x.example.org")
                self.assertEqual(result["verdict"], "unknown")
                self.assertIn(f"код {code}", result["why"])
        self.assertEqual(refusals.probe_host(None, "x.example.org")["verdict"], "unknown")

    def test_name_without_address_on_entry(self) -> None:
        gateway = self.gateway(rules={"tracker.example.org": "rep:4"})
        result = self.probe(gateway, "tracker.example.org", resolver=lambda _host: [])
        self.assertEqual(result["verdict"], "no-address")
        gateway = self.gateway(rules={"named.example.org": f"relay:{self.site.port}"})
        result = self.probe(gateway, "named.example.org", resolver=lambda _host: [])
        self.assertEqual((result["verdict"], result["name_tls"]), ("ok", "ok"))

    def test_address_target_skips_the_name_step(self) -> None:
        gateway = self.gateway()
        result = refusals.probe_host(self.login(gateway.port), "127.0.0.1", self.site.port, timeout=1.0)
        self.assertEqual(result["verdict"], "ok")
        self.assertEqual([kind for kind, _host, _port in gateway.requests], [1])

    def test_login_without_auth_like_sing_box(self) -> None:
        gateway = self.gateway(username="", password="")
        login = {"server": "127.0.0.1", "port": gateway.port, "username": "", "password": ""}
        result = refusals.probe_host(login, "ok.example.org", self.site.port, resolver=lambda _h: ["127.0.0.1"],
                                     timeout=1.0)
        self.assertEqual(result["verdict"], "ok")

    def test_password_never_reaches_output_or_errors(self) -> None:
        gateway = self.gateway(rules={"www.gov.example.org": "refuse", "127.0.0.1": "silent"})
        self.write_login(gateway.port)
        prober = functools.partial(refusals.probe_host, resolver=lambda _h: ["127.0.0.1"], timeout=0.5)
        for fmt in ("text", "json", "tsv"):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = refusals.command_probe(self.cfg, ["www.gov.example.org", "x.example.org"], 443, fmt,
                                              prober=prober)
            self.assertEqual(code, 0)
            self.assertNotIn(PASSWORD, out.getvalue() + err.getvalue())
            self.assertNotIn(USERNAME, out.getvalue() + err.getvalue())
        self.assertNotIn(PASSWORD, repr(refusals.read_login(self.cfg)).replace(PASSWORD, "", 1))
        with self.assertRaises(refusals.SocksFailure) as failure:
            refusals.socks_open({"server": "127.0.0.1", "port": closed_port(), "username": USERNAME,
                                 "password": PASSWORD}, "x.example.org", 443)
        self.assertNotIn(PASSWORD, str(failure.exception))

    def test_probe_command_without_login_exits_3(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(refusals.command_probe(self.cfg, ["x.example.org"], 443, "tsv"), 3)
            self.assertEqual(refusals.command_probe(self.cfg, ["bad name"], 443, "tsv"), 2)

    def test_tsv_and_json_formats(self) -> None:
        gateway = self.gateway(rules={"www.gov.example.org": "refuse"})
        self.write_login(gateway.port)
        prober = functools.partial(refusals.probe_host, resolver=lambda _h: ["127.0.0.1"], timeout=0.5)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            refusals.command_probe(self.cfg, ["www.gov.example.org"], 443, "tsv", prober=prober)
        fields = out.getvalue().rstrip("\n").split("\t")
        self.assertEqual(fields[:5], ["www.gov.example.org", "refused", "policy", "skipped", "skipped"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            refusals.command_probe(self.cfg, ["www.gov.example.org"], 443, "json", prober=prober)
        document = json.loads(out.getvalue())
        self.assertEqual(set(document), {"host", "port", "verdict", "reason", "name_rep", "ip_rep", "name_tls",
                                         "proxy_tls", "direct_tls", "why"})

    def test_reset_through_the_proxy_is_not_a_refusal(self) -> None:
        # Обрыв через прокси так же выглядит при сбое узла SOAX: это не отказ сайту.
        gateway = self.gateway(rules={"127.0.0.1": "close"})
        result = self.probe(gateway, "www.reset.example.org")
        self.assertEqual((result["verdict"], result["proxy_tls"], result["direct_tls"]), ("unknown", "closed", "ok"))
        self.assertIn("обрыв", result["why"])

    def test_whole_domain_only_when_the_domain_itself_is_refused(self) -> None:
        def result(host: str, verdict: str) -> dict:
            return {"host": host, "verdict": verdict}

        target = refusals.refusal_target
        self.assertEqual(target("example.org", [result("example.org", "ok"),
                                                result("www.example.org", "refused")])[:2],
                         ("www.example.org", "exact"))
        self.assertEqual(target("example.org", [result("example.org", "refused"),
                                                result("www.example.org", "ok")])[:2], ("example.org", "suffix"))
        self.assertIsNone(target("example.org", [result("example.org", "ok"), result("www.example.org", "unknown")]))

    def test_combine_prefers_a_refusal(self) -> None:
        results = [{"host": "a", "verdict": "ok"}, {"host": "www.a", "verdict": "refused"}]
        self.assertEqual(refusals.combine(results)["host"], "www.a")
        self.assertEqual(refusals.combine([{"host": "a", "verdict": "no-address"},
                                           {"host": "www.a", "verdict": "ok"}])["verdict"], "ok")


def refusing_prober(*refused: str, control: str = "ok", seen: list | None = None):
    """Подставная проверка: имена из refused - отказ по правилам, проверочный
    адрес SOAX - control, остальное работает через прокси."""
    def prober(login, host, port, timeout=None):
        if seen is not None:
            seen.append((host, timeout))
        if host == "checker.soax.com":
            return {"host": host, "port": port, "verdict": control, "reason": "", "why": "проверка SOAX"}
        if host in refused:
            return {"host": host, "port": port, "verdict": "refused", "reason": "policy", "name_rep": 2,
                    "why": "SOAX отказывает по своим правилам"}
        return {"host": host, "port": port, "verdict": "ok", "reason": "", "why": "через прокси сайт отвечает"}

    return prober


# --- Записи, rule-set, сохранённый список ---


class EntryTests(Case):
    def test_entry_is_cleaned(self) -> None:
        good = refusals.clean_entry({"name": "GosUslugi.RU.", "match": "suffix", "port": 443})
        self.assertEqual((good["name"], good["port"]), ("gosuslugi.ru", None))
        for raw in ({"name": "192.0.2.4", "match": "exact"}, {"name": "localhost", "match": "exact"},
                    {"name": "bad name.ru", "match": "exact"}, {"name": "com.ru", "match": "suffix"},
                    {"name": "x.ru", "match": "regex"}, {"name": "x.ru", "match": "exact", "port": 70000},
                    {"name": "x" * 64 + ".ru", "match": "exact"}, {"name": "\x1b[31mx.ru", "match": "exact"}):
            with self.subTest(raw=raw):
                self.assertIsNone(refusals.clean_entry(raw))
        self.assertEqual(refusals.clean_entry({"name": "co.uk.example.net", "match": "suffix"})["name"],
                         "co.uk.example.net")

    def test_add_entry_rules(self) -> None:
        document = refusals.empty_document()
        exact = self.entry("www.gosuslugi.ru", "exact")
        self.assertEqual(refusals.add_entry(self.cfg, document, exact), "added")
        self.assertEqual(refusals.add_entry(self.cfg, document, dict(exact)), "covered")
        # Домен поглощает точные записи под собой с тем же портом.
        port_entry = self.entry("api.gosuslugi.ru", "exact", 5223)
        self.assertEqual(refusals.add_entry(self.cfg, document, port_entry), "added")
        self.assertEqual(refusals.add_entry(self.cfg, document, self.entry("gosuslugi.ru")), "added")
        self.assertEqual([(e["name"], e["port"]) for e in document["entries"]],
                         [("api.gosuslugi.ru", 5223), ("gosuslugi.ru", None)])
        self.assertEqual(refusals.add_entry(self.cfg, document, self.entry("esia.gosuslugi.ru", "exact")), "covered")

    def test_watchdog_and_soax_probe_hosts_never_go_direct(self) -> None:
        # Пошёл бы проверочный адрес сторожа напрямую - сторож считал бы
        # неисправный прокси исправным.
        document = refusals.empty_document()
        for name, match in (("checker.soax.com", "exact"), ("soax.com", "suffix"), ("yandex.net", "suffix"),
                            ("ipv4-internet.yandex.net", "exact"), ("ipify.org", "suffix")):
            with self.subTest(name=name):
                outcome = refusals.add_entry(self.cfg, document, self.entry(name, match))
                self.assertTrue(outcome.startswith("protected:"), outcome)
        self.assertEqual(refusals.add_entry(self.cfg, document, self.entry("mail.yandex.net", "exact")), "added")

    def test_keep_proxy_wins_and_cap_holds(self) -> None:
        document = refusals.empty_document()
        document["keep_proxy"] = ["bank.example.org"]
        self.assertTrue(refusals.add_entry(self.cfg, document, self.entry("www.bank.example.org", "exact"))
                        .startswith("protected:"))
        self.assertTrue(refusals.add_entry(self.cfg, document, self.entry("bank.example.org")).startswith("protected:"))
        # Домен выше имени keep-proxy записывается: rule-set исключает это имя.
        self.assertEqual(refusals.add_entry(self.cfg, document, self.entry("example.org")), "added")
        cfg = self.config(max_entries=2)
        document = refusals.empty_document()
        self.assertEqual(refusals.add_entry(cfg, document, self.entry("a.example.org", "exact")), "added")
        self.assertEqual(refusals.add_entry(cfg, document, self.entry("b.example.org", "exact")), "added")
        self.assertEqual(refusals.add_entry(cfg, document, self.entry("c.example.org", "exact")), "cap")

    def test_rule_set_is_sorted_deduplicated_and_split_by_port(self) -> None:
        entries = [self.entry("b.example.org"), self.entry("pay.example.net", "exact"),
                   self.entry("a.example.org"), self.entry("www.example.net", "exact", 5223),
                   self.entry("chat.example.net", "exact", 5223)]
        self.assertEqual(refusals.rule_set_document(entries), {"version": 3, "rules": [
            {"domain_suffix": ["a.example.org", "b.example.org"]},
            {"domain": ["pay.example.net"]},
            {"domain": ["chat.example.net", "www.example.net"], "port": [5223]},
        ]})
        self.assertEqual(refusals.rule_set_document([]), {"version": 3, "rules": []})

    def test_write_rule_set_validates_and_keeps_the_previous_file(self) -> None:
        refusals.ensure_state_dir(self.cfg)
        seen: list[str] = []

        def accept(_cfg, path):
            seen.append(path.read_text(encoding="utf-8"))
            return True

        self.assertTrue(refusals.write_rule_set(self.cfg, [self.entry("a.example.org")], accept))
        before = self.cfg.rule_set.read_text(encoding="utf-8")
        self.assertEqual(json.loads(seen[0]), json.loads(before))
        self.assertEqual(oct(self.cfg.rule_set.stat().st_mode & 0o777), "0o600")
        self.assertFalse(refusals.write_rule_set(self.cfg, [self.entry("b.example.org")], lambda *_a: False))
        self.assertEqual(self.cfg.rule_set.read_text(encoding="utf-8"), before)
        self.assertEqual(sorted(path.name for path in self.state.iterdir() if path.name.startswith(".")), [])
        # Тот же список - файл не переписывается: sing-box не перечитывает его зря.
        stamp = self.cfg.rule_set.stat().st_mtime_ns
        self.assertTrue(refusals.write_rule_set(self.cfg, [self.entry("a.example.org")], lambda *_a: False))
        self.assertEqual(self.cfg.rule_set.stat().st_mtime_ns, stamp)

    def test_mutate_refuses_a_rule_set_sing_box_would_reject(self) -> None:
        self.put_entries(self.entry("a.example.org"))
        with self.assertRaises(refusals.ProgramError):
            refusals.mutate(self.cfg, lambda doc: doc["entries"].append(self.entry("b.example.org")),
                            lambda *_a: False)
        self.assertEqual([e["name"] for e in self.entries()], ["a.example.org"])

    def test_restore_never_fails(self) -> None:
        cases = {
            "нет файла": None,
            "не JSON": "{",
            "чужой формат": json.dumps({"version": 9, "entries": []}),
            "слишком большой": json.dumps({"version": 1, "entries": [], "pad": "x" * (2 * 1024 * 1024)}),
        }
        for label, text in cases.items():
            with self.subTest(label=label):
                shutil.rmtree(self.state, ignore_errors=True)
                self.cfg.list_path.unlink(missing_ok=True)
                if text is not None:
                    self.cfg.list_path.write_text(text, encoding="utf-8")
                self.assertEqual(refusals.command_restore(self.cfg), 0)
                self.assertEqual(json.loads(self.cfg.rule_set.read_text(encoding="utf-8")),
                                 {"version": 3, "rules": []})
        good = {"version": 1, "entries": [self.entry("gosuslugi.ru")], "keep_proxy": []}
        shutil.rmtree(self.state)
        self.cfg.list_path.write_text(json.dumps(good), encoding="utf-8")
        self.assertEqual(refusals.command_restore(self.cfg), 0)
        self.assertEqual(json.loads(self.cfg.rule_set.read_text(encoding="utf-8"))["rules"],
                         [{"domain_suffix": ["gosuslugi.ru"]}])
        self.assertEqual(oct(self.state.stat().st_mode & 0o777), "0o700")
        # sing-box не принял бы rule-set: пустой rule-set, запуск не останавливается.
        shutil.rmtree(self.state)
        self.assertEqual(refusals.command_restore(self.cfg, lambda *_a: False), 0)
        self.assertEqual(json.loads(self.cfg.rule_set.read_text(encoding="utf-8"))["rules"], [])

    def test_restore_prefers_the_working_list_in_run(self) -> None:
        self.put_entries(self.entry("new.example.org"))
        self.cfg.list_path.write_text(json.dumps({"version": 1, "entries": [self.entry("old.example.org")],
                                                  "keep_proxy": []}), encoding="utf-8")
        refusals.command_restore(self.cfg)
        self.assertEqual([e["name"] for e in self.entries()], ["new.example.org"])

    def test_persist_writes_on_change_and_seals_at_most_every_six_hours(self) -> None:
        cfg = self.config(seal=True)
        calls: list[list[str]] = []
        outcome = {"rc": 1}

        def runner(argv, **_kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, outcome["rc"])

        self.assertEqual(refusals.command_persist(cfg, 1_000_000, runner), 0)
        self.assertFalse(cfg.list_path.exists(), "без рабочего списка копия не создаётся")
        refusals.mutate(cfg, lambda doc: doc["entries"].append(self.entry("gosuslugi.ru", last_hit_at=90000)))
        refusals.command_persist(cfg, 1_000_000, runner)
        saved = json.loads(cfg.list_path.read_text(encoding="utf-8"))
        self.assertEqual([e["name"] for e in saved["entries"]], ["gosuslugi.ru"])
        self.assertEqual(saved["entries"][0]["last_hit_at"], 86400, "с точностью до суток")
        self.assertEqual(oct(cfg.list_path.stat().st_mode & 0o777), "0o600")
        self.assertTrue(cfg.seal_pending.exists(), "отметка остаётся при неудаче")
        self.assertEqual(calls, [[str(cfg.secretctl), "seal"]])
        # Новое изменение через час: копия обновляется, запечатывание - не раньше 6 ч.
        refusals.mutate(cfg, lambda doc: doc["entries"].append(self.entry("tax.example.org")))
        refusals.command_persist(cfg, 1_000_000 + 3600, runner)
        self.assertEqual(len(json.loads(cfg.list_path.read_text(encoding="utf-8"))["entries"]), 2)
        self.assertEqual(len(calls), 1)
        outcome["rc"] = 0
        refusals.command_persist(cfg, 1_000_000 + 6 * 3600, runner)
        self.assertEqual(len(calls), 2)
        self.assertFalse(cfg.seal_pending.exists())
        # Только счёт соединений за тот же день - копия не меняется и не запечатывается.
        stamp = cfg.list_path.stat().st_mtime_ns
        refusals.mutate(cfg, lambda doc: [e.update(last_hit_at=90001) for e in doc["entries"]
                                          if e["name"] == "gosuslugi.ru"])
        refusals.command_persist(cfg, 1_000_000 + 13 * 3600, runner)
        self.assertEqual(cfg.list_path.stat().st_mtime_ns, stamp)
        self.assertEqual(len(calls), 2)

    def test_persist_without_runtime_secrets_never_seals(self) -> None:
        calls: list = []
        self.put_entries(self.entry("gosuslugi.ru"))
        refusals.command_persist(self.cfg, 1000, lambda argv, **_k: calls.append(argv))
        self.assertTrue(self.cfg.list_path.exists())
        self.assertEqual(calls, [])
        self.assertFalse(self.cfg.seal_pending.exists())

    def test_owner_commands(self) -> None:
        self.put_entries(self.entry("gosuslugi.ru"), self.entry("pay.example.net", "exact"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(refusals.command_forget(self.cfg, "gosuslugi.ru"), 0)
        self.assertIn("keep-proxy gosuslugi.ru", out.getvalue())
        self.assertEqual([e["name"] for e in self.entries()], ["pay.example.net"])
        with contextlib.redirect_stdout(io.StringIO()):
            refusals.command_keep(self.cfg, "example.net", True)
        document = refusals.load_state(self.cfg)
        self.assertEqual((document["entries"], document["keep_proxy"]), ([], ["example.net"]))
        self.write_login(1)
        self.healthy_watch()
        prober = refusing_prober("www.example.net", "gosuslugi.ru")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(refusals.command_learn(self.cfg, "www.example.net", "proxy-trackers", "policy", None,
                                                    prober), 1)
            refusals.command_keep(self.cfg, "example.net", False)
            self.assertEqual(refusals.command_learn(self.cfg, "gosuslugi.ru", "proxy-domain", "policy", None,
                                                    prober), 0)
            self.assertEqual(refusals.command_learn(self.cfg, "com.ru", "proxy-domain", "policy", None, prober), 2)
        learned = self.entries()[0]
        self.assertEqual((learned["name"], learned["match"], learned["source"]), ("gosuslugi.ru", "suffix",
                                                                                  "proxy-domain"))

    def test_keep_proxy_inside_a_domain_is_an_exception(self) -> None:
        # keep-proxy на поддомене не убирает запись домена и не мешает записать
        # его снова: rule-set исключает имя keep-proxy из домена.
        self.write_login(1)
        self.put_entries(self.entry("gov.example.org"), self.entry("www.gov.example.org", "exact", 5223))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            refusals.command_keep(self.cfg, "www.gov.example.org", True, refusing_prober())
        document = refusals.load_state(self.cfg)
        self.assertEqual([(e["name"], e["match"]) for e in document["entries"]], [("gov.example.org", "suffix")])
        self.assertEqual(document["keep_proxy"], ["www.gov.example.org"])
        self.assertIn("остальные имена домена идут напрямую, кроме www.gov.example.org", out.getvalue())
        rules = json.loads(self.cfg.rule_set.read_text(encoding="utf-8"))["rules"]
        self.assertEqual(rules, [{"type": "logical", "mode": "and", "rules": [
            {"domain_suffix": ["gov.example.org"]}, {"domain_suffix": ["www.gov.example.org"], "invert": True}]}])
        self.assertIsNone(refusals.document_covers(document, "www.gov.example.org"))
        self.assertIsNone(refusals.document_covers(document, "img.www.gov.example.org"))
        self.assertEqual(refusals.document_covers(document, "esia.gov.example.org")["name"], "gov.example.org")
        with contextlib.redirect_stdout(io.StringIO()):
            refusals.command_forget(self.cfg, "gov.example.org")
        self.assertEqual(refusals.mutate(self.cfg, lambda doc: refusals.add_entry(self.cfg, doc,
                                                                                  self.entry("gov.example.org"))),
                         "added", "домен записывается снова")
        port_rules = refusals.rule_set_document([self.entry("chat.example.net", port=5223)], ["www.chat.example.net"])
        self.assertEqual(port_rules["rules"][0]["rules"][0], {"domain_suffix": ["chat.example.net"], "port": [5223]})
        binaries = sing_box_binaries()
        if binaries:
            path = self.state / "keep.json"
            path.write_text(refusals.rule_set_text(document["entries"], document["keep_proxy"]), encoding="utf-8")
            self.assertTrue(refusals.validate_rule_set(self.config(sing_box_binary=binaries[-1]), path))
            for host, expected in (("esia.gov.example.org", True), ("gov.example.org", True),
                                   ("www.gov.example.org", False), ("a.www.gov.example.org", False)):
                found = subprocess.run([binaries[-1], "rule-set", "match", str(path), host], capture_output=True,
                                       text=True)
                self.assertEqual("match" in found.stdout + found.stderr, expected, host)

    def test_forget_names_the_domain_entry_that_still_applies(self) -> None:
        self.put_entries(self.entry("gov.example.org"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            refusals.command_forget(self.cfg, "www.gov.example.org")
        self.assertIn("Отдельной записи для www.gov.example.org нет: он идёт напрямую по записи "
                      "«gov.example.org и поддомены». Убрать её: ru-proxy refused forget gov.example.org",
                      out.getvalue())
        self.assertNotIn("нет в автоматическом списке", out.getvalue())

    def test_failed_validation_in_restore_keeps_the_saved_list(self) -> None:
        saved = {"version": 1, "entries": [self.entry("gov.example.org")], "keep_proxy": []}
        self.cfg.list_path.write_text(json.dumps(saved), encoding="utf-8")
        self.assertEqual(refusals.command_restore(self.cfg, lambda *_a: False), 0)
        self.assertEqual(json.loads(self.cfg.rule_set.read_text(encoding="utf-8"))["rules"], [],
                         "sing-box запускается с пустым rule-set")
        self.assertFalse(self.cfg.path(refusals.STATE_NAME).exists(), "пустой список не пишется")
        refusals.command_persist(self.cfg, 1000, lambda argv, **_k: subprocess.CompletedProcess(argv, 0))
        self.assertEqual([e["name"] for e in json.loads(self.cfg.list_path.read_text(encoding="utf-8"))["entries"]],
                         ["gov.example.org"], "сохранённая копия цела")
        # Служба догоняет rule-set до списка.
        self.assertTrue(refusals.sync_rule_set(self.cfg, lambda *_a: True))
        self.assertEqual(json.loads(self.cfg.rule_set.read_text(encoding="utf-8"))["rules"],
                         [{"domain_suffix": ["gov.example.org"]}])

    def test_restore_before_the_vault_is_open_does_not_hide_the_saved_list(self) -> None:
        # Хранилище ещё не открыто: копии в /etc/awg нет.
        self.assertEqual(refusals.command_restore(self.cfg), 0)
        self.assertFalse(self.cfg.path(refusals.STATE_NAME).exists())
        # Открылось: restore перед sing-box и первая новая запись видят копию.
        saved = {"version": 1, "entries": [self.entry("gov.example.org")], "keep_proxy": []}
        self.cfg.list_path.write_text(json.dumps(saved), encoding="utf-8")
        refusals.command_restore(self.cfg)
        self.assertEqual(json.loads(self.cfg.rule_set.read_text(encoding="utf-8"))["rules"],
                         [{"domain_suffix": ["gov.example.org"]}])
        refusals.mutate(self.cfg, lambda doc: refusals.add_entry(self.cfg, doc, self.entry("bank.example.net")))
        refusals.command_persist(self.cfg, 1000)
        self.assertEqual(sorted(e["name"] for e in json.loads(self.cfg.list_path.read_text(encoding="utf-8"))
                                ["entries"]), ["bank.example.net", "gov.example.org"])

    def test_persist_does_not_hold_the_list_lock_while_sealing(self) -> None:
        import fcntl  # noqa: PLC0415 - только Linux, как и программа

        cfg = self.config(seal=True)
        refusals.mutate(cfg, lambda doc: doc["entries"].append(self.entry("gov.example.org")))
        observed: list[str] = []

        def runner(argv, **_kwargs):
            descriptor = os.open(cfg.path(refusals.LOCK_NAME), os.O_RDWR)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                observed.append("свободен")
            except OSError:
                observed.append("занят")
            finally:
                os.close(descriptor)
            return subprocess.CompletedProcess(argv, 0)

        refusals.command_persist(cfg, 1_000_000, runner)
        self.assertEqual(observed, ["свободен"], "restore перед sing-box не ждёт kalimera-secretctl seal")
        record = refusals.read_aux(cfg, refusals.PERSIST_NAME)
        self.assertEqual((record["pending_since"], record["sealed_at"], record["last_attempt"]),
                         (0, 1_000_000, 1_000_000))
        self.assertFalse(cfg.seal_pending.exists())

    def test_restore_with_broken_settings_writes_an_empty_rule_set(self) -> None:
        path = self.root / "config.json"
        path.write_text(json.dumps({"api": "192.0.2.1:9097", "rule_set": str(self.state / "rule-set.json")}),
                        encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(refusals.main(["restore"], path), 0)
        self.assertEqual(json.loads((self.state / "rule-set.json").read_text(encoding="utf-8")),
                         {"version": 3, "rules": []})
        shutil.rmtree(self.state)
        self.assertEqual(refusals.main(["restore"], self.root / "missing.json"), 0)
        self.assertFalse(self.state.exists(), "без настроек обход выключен: rule-set не нужен")

    def test_shared_helpers_are_copies_of_the_stats_collector(self) -> None:
        def pieces(path: Path) -> dict[str, str]:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text)
            found = {}
            for node in tree.body:
                if isinstance(node, ast.FunctionDef) and node.name in ("is_address", "clean_host",
                                                                         "registrable_domain"):
                    found[node.name] = ast.get_source_segment(text, node)
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and \
                        node.targets[0].id in ("LOOPBACK_HOSTS", "HOST_PATTERN", "SECOND_LEVEL_SUFFIXES"):
                    found[node.targets[0].id] = ast.get_source_segment(text, node)
            return found

        mine, theirs = pieces(PROGRAM), pieces(STATS)
        self.assertEqual(len(mine), 6)
        self.assertEqual(mine, theirs)


class LearnCommandTests(Case):
    """learn из proxy-domain add --force и proxy-trackers apply: своя проверка и предусловия."""

    def setUp(self) -> None:
        self.now = 1_800_000_000
        super().setUp()
        self.write_login(1)
        self.healthy_watch()

    def learn(self, name: str, prober) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = refusals.command_learn(self.cfg, name, "proxy-trackers", "policy", None, prober, self.now)
        return code, out.getvalue()

    def test_nothing_is_written_while_the_proxy_is_failing(self) -> None:
        prober = refusing_prober("gov.example.org", "www.gov.example.org")
        failure = self.watch / "failure.count"

        def failing_watch() -> None:
            failure.write_text("6\n", encoding="utf-8")
            os.utime(failure, (self.now, self.now))

        cases = {
            "fail-open": (lambda: (self.root / "proxy.disabled").write_text(""), "выключен сторожем (fail-open)"),
            "ручное выключение": (lambda: (self.root / "proxy.manual-off").write_text(""), "выключен вручную"),
            "сторож видит сбои": (failing_watch, "сторож RU-прокси видит сбои"),
            "сторож молчит": (lambda: os.utime(failure, (1, 1)), "давно не проверял"),
            "предохранитель службы": (lambda: (refusals.ensure_state_dir(self.cfg), refusals.write_aux(
                self.cfg, refusals.STATUS_NAME, {"breaker_until": self.now + 60})), "предохранитель"),
        }
        for label, (breaking, phrase) in cases.items():
            with self.subTest(label=label):
                breaking()
                code, out = self.learn("gov.example.org", prober)
                self.assertEqual(code, 1)
                self.assertIn("gov.example.org не записан в автоматический список", out)
                self.assertIn(phrase, out)
                self.assertEqual(self.entries(), [])
                for flag in ("proxy.disabled", "proxy.manual-off"):
                    (self.root / flag).unlink(missing_ok=True)
                self.cfg.path(refusals.STATUS_NAME).unlink(missing_ok=True)
                self.healthy_watch()

    def test_refusal_and_soax_are_checked_again(self) -> None:
        code, out = self.learn("gov.example.org", refusing_prober("gov.example.org", control="unknown"))
        self.assertEqual(code, 1)
        self.assertIn("SOAX не прошёл проверку checker.soax.com", out)
        code, out = self.learn("gov.example.org", refusing_prober())
        self.assertEqual(code, 1)
        self.assertIn("повторная проверка не подтвердила отказ SOAX", out)
        self.assertEqual(self.entries(), [])
        seen: list = []
        code, out = self.learn("gov.example.org", refusing_prober("gov.example.org", seen=seen))
        self.assertEqual(code, 0, out)
        self.assertIn("gov.example.org и поддомены: записан в автоматический список", out)
        self.assertEqual(seen[-1], ("checker.soax.com", None), "SOAX проверяется после сайта")
        self.assertEqual(sorted(seen[:-1]), [("gov.example.org", refusals.CONFIRM_TIMEOUT),
                                             ("www.gov.example.org", refusals.CONFIRM_TIMEOUT)])
        self.assertEqual([(e["name"], e["match"], e["source"]) for e in self.entries()],
                         [("gov.example.org", "suffix", "proxy-trackers")])
        code, out = self.learn("gov.example.org", refusing_prober("gov.example.org"))
        self.assertEqual((code, "уже в автоматическом списке" in out), (0, True))

    def test_only_www_refused_is_an_exact_name(self) -> None:
        code, _out = self.learn("shop.example.org", refusing_prober("www.shop.example.org"))
        self.assertEqual(code, 0)
        self.assertEqual([(e["name"], e["match"]) for e in self.entries()], [("www.shop.example.org", "exact")])

    def test_commands_have_their_own_limit(self) -> None:
        self.cfg = self.config(learn_limit=2)
        prober = refusing_prober("a.example.org", "b.example.org", "c.example.org")
        self.assertEqual(self.learn("a.example.org", prober)[0], 0)
        self.assertEqual(self.learn("b.example.org", prober)[0], 0)
        code, out = self.learn("c.example.org", prober)
        self.assertEqual(code, 1)
        self.assertIn("командами записано 2 сайтов за 10 минут", out)
        self.now += refusals.BREAKER_WINDOW + 1
        self.healthy_watch()
        self.assertEqual(self.learn("c.example.org", prober)[0], 0)

    def test_protected_and_full_are_reported_as_not_written(self) -> None:
        self.put_entries(keep=("bank.example.org",))
        code, out = self.learn("bank.example.org", refusing_prober("bank.example.org"))
        self.assertEqual(code, 1)
        self.assertIn("bank.example.org не записан в автоматический список: bank.example.org в keep-proxy", out)
        self.cfg = self.config(max_entries=1)
        self.put_entries(self.entry("a.example.net"))
        code, out = self.learn("gov.example.org", refusing_prober("gov.example.org"))
        self.assertEqual(code, 1)
        self.assertIn("список заполнен (1)", out)


# --- Журнал и соединения sing-box ---


class LogParserTests(unittest.TestCase):
    def test_real_lines_of_sing_box_1_14_7(self) -> None:
        # Строки из лаборатории: настоящий sing-box 1.14.7, поток /logs clash_api.
        parser = refusals.LogParser("ru-socks")
        events = [parser.feed(json.loads(line)["payload"], 100.0)
                  for line in LAB_LOGS.read_text(encoding="utf-8").splitlines() if line.strip()]
        found = [event for event in events if event]
        self.assertEqual(found, [("policy", "www.gov.example.org", 18081)])

    def test_infra_noname_and_other_outbounds(self) -> None:
        parser = refusals.LogParser("ru-socks")
        refused = "[{id} 2.0s] connection: open connection to 192.0.2.10:443 using outbound/socks[{tag}]: " \
                  "socks5: request rejected, code={code}"
        self.assertEqual(parser.feed(refused.format(id=1, tag="ru-socks", code=2), 0), ("noname", 2))
        for code in (1, 3, 4, 5):
            parser.feed(f"[{code}0 3ms] router: sniffed protocol: tls, domain: a.example.org, client: chromium", 0)
            self.assertEqual(parser.feed(refused.format(id=f"{code}0", tag="ru-socks", code=code), 0),
                             ("infra", code))
        parser.feed("[7 3ms] router: sniffed protocol: tls, domain: a.example.org", 0)
        self.assertIsNone(parser.feed(refused.format(id=7, tag="other", code=2), 0))
        parser.feed("[8 3ms] router: sniffed protocol: tls, domain: b.example.org", 0)
        self.assertEqual(parser.feed(refused.format(id=8, tag="ru-socks", code=2).replace("192.0.2.10:443",
                                                                                          "192.0.2.10:5223"), 1),
                         ("policy", "b.example.org", 5223))

    def test_names_expire_and_are_bounded(self) -> None:
        parser = refusals.LogParser("ru-socks", ttl=60, limit=3)
        parser.feed("[1 1ms] router: sniffed protocol: tls, domain: a.example.org", 0)
        refused = "[1 1s] connection: open connection to 192.0.2.1:443 using outbound/socks[ru-socks]: " \
                  "socks5: request rejected, code=2"
        self.assertEqual(parser.feed(refused, 61), ("noname", 2))
        for index in range(10):
            parser.feed(f"[{index + 10} 1ms] router: sniffed protocol: tls, domain: h{index}.example.org", 100)
        self.assertEqual(len(parser.names), 3)

    def test_garbage_names_are_dropped(self) -> None:
        parser = refusals.LogParser("ru-socks")
        for name in ("\x1b[31mevil.example.org", "198.51.100.4", "localhost", "a" * 300, "x_y.example.org"):
            parser.feed(f"[5 1ms] router: sniffed protocol: tls, domain: {name}", 0)
            refused = "[5 1s] connection: open connection to 192.0.2.1:443 using outbound/socks[ru-socks]: " \
                      "socks5: request rejected, code=2"
            self.assertEqual(parser.feed(refused, 0), ("noname", 2), name)


def connection(identifier: str, host: str, port: int = 443, upload: int = 0, download: int = 0,
               chains: tuple[str, ...] = ("ru-socks",), network: str = "tcp") -> dict:
    return {"id": identifier, "chains": list(chains), "upload": upload, "download": download,
            "metadata": {"host": host, "destinationIP": "192.0.2.7", "destinationPort": str(port),
                         "network": network, "sourceIP": "10.66.0.2", "sourcePort": "50000"}}


class TrackerTests(unittest.TestCase):
    def test_stall_needs_age_upload_and_a_tls_port(self) -> None:
        tracker = refusals.ConnTracker("ru-socks", "ru-refused-direct")
        snapshot = [connection("a-1", "www.gosuslugi.ru", upload=517), connection("a-2", "x.example.org", 80, 517),
                    connection("a-3", "big.example.org", upload=100000), connection("a-4", "fresh.example.org"),
                    connection("a-5", "udp.example.org", upload=517, network="udp")]
        self.assertEqual(tracker.update(snapshot, 0)["stall"], [])
        signals = tracker.update(snapshot, 3)
        self.assertEqual(signals["stall"], [("www.gosuslugi.ru", 443)])
        self.assertEqual(tracker.update(snapshot, 4)["stall"], [], "одно соединение - один сигнал")
        self.assertEqual(tracker.stuck(refusals.clean_entry({"name": "gosuslugi.ru", "match": "suffix"})), ["a-1"])

    def test_closed_silent_healthy_and_direct(self) -> None:
        tracker = refusals.ConnTracker("ru-socks", "ru-refused-direct")
        tracker.update([connection("b-1", "quick.example.org", upload=300),
                        connection("b-2", "fine.example.org", upload=300, download=5000),
                        connection("b-3", "www.gosuslugi.ru", chains=("ru-refused-direct",))], 0)
        signals = tracker.update([connection("b-3", "www.gosuslugi.ru", chains=("ru-refused-direct",)),
                                  connection("b-4", "esia.gosuslugi.ru", chains=("ru-refused-direct",))], 1)
        self.assertEqual(signals["silent_closed"], [("quick.example.org", 443)])
        self.assertEqual(signals["direct"], [("esia.gosuslugi.ru", 443)])
        self.assertEqual(tracker.update([connection("c-1", "fine.example.org", download=1)], 2)["healthy"],
                         {"fine.example.org"})


# --- Решения службы ---


class FakeApi:
    def __init__(self) -> None:
        self.snapshot: list[dict] = []
        self.closed: list[str] = []
        self.fail = False

    def connections(self) -> list[dict]:
        if self.fail:
            raise refusals.ApiError("sing-box не принимает соединения на 127.0.0.1:9")
        return list(self.snapshot)

    def close(self, identifier: str) -> bool:
        self.closed.append(identifier)
        return True


class DetectorCase(Case):
    def setUp(self) -> None:
        self.now = 1_800_000_000.0
        super().setUp()
        self.api = FakeApi()
        self.verdicts: dict[str, dict] = {}
        self.probed: list[str] = []
        self.timeouts: list[float | None] = []
        self.write_login(1)
        self.healthy_watch()
        self.detector = refusals.Detector(self.cfg, api=self.api, prober=self.prober, clock=lambda: self.now,
                                          validate=lambda *_a: True)
        self.addCleanup(self.detector.pool.shutdown, wait=True)
        self.verdicts["checker.soax.com"] = {"verdict": "ok"}
        self.detector.step(self.now)

    def prober(self, login: dict | None, host: str, port: int, timeout: float | None = None) -> dict:
        assert login is not None and login["password"] == PASSWORD
        self.probed.append(host)
        self.timeouts.append(timeout)
        result = {"host": host, "port": port, "verdict": "ok", "reason": "", "name_rep": 0, "ip_rep": 0,
                  "why": ""}
        result.update(self.verdicts.get(host, {}))
        return result

    def settle(self, rounds: int = 6) -> None:
        for _ in range(rounds):
            time.sleep(0.05)
            self.detector.pool.submit(lambda: None).result()
            self.detector.step(self.now)

    def refuse(self, host: str, port: int = 443, identifier: int = 1) -> None:
        self.detector.on_log(f"[{identifier} 3ms] router: sniffed protocol: tls, domain: {host}")
        self.detector.on_log(f"[{identifier} 0.2s] connection: open connection to 192.0.2.7:{port} using "
                             f"outbound/socks[ru-socks]: socks5: request rejected, code=2")


class DetectorTests(DetectorCase):
    def test_policy_refusal_is_learned_and_upgraded_to_the_domain(self) -> None:
        self.verdicts["gosuslugi.ru"] = {"verdict": "refused", "reason": "policy", "name_rep": 2}
        self.api.snapshot = [connection("s-1", "esia.gosuslugi.ru", upload=600)]
        self.refuse("www.gosuslugi.ru")
        self.settle()
        names = [(e["name"], e["match"], e["source"]) for e in self.entries()]
        self.assertEqual(names, [("gosuslugi.ru", "suffix", "clients")])
        self.assertEqual(self.probed[0], "checker.soax.com", "сначала проверка самого SOAX")
        # Расширение до домена: проверка самого домена, затем снова SOAX; www.
        # для расширения не проверяется.
        self.assertEqual(self.probed[1:], ["gosuslugi.ru", "checker.soax.com"])
        # Зависшее соединение к сайту из списка закрыто: приложение повторит его напрямую.
        self.assertIn("s-1", self.api.closed)
        rules = json.loads(self.cfg.rule_set.read_text(encoding="utf-8"))["rules"]
        self.assertEqual(rules, [{"domain_suffix": ["gosuslugi.ru"]}])

    def test_exact_name_stays_when_the_domain_works(self) -> None:
        self.refuse("pay.example.org")
        self.settle()
        self.assertEqual([(e["name"], e["match"]) for e in self.entries()], [("pay.example.org", "exact")])

    def test_port_refusal_is_port_specific(self) -> None:
        self.refuse("chat.example.org", 5223)
        self.settle()
        self.assertEqual([(e["name"], e["port"]) for e in self.entries()], [("chat.example.org", 5223)])

    def test_nothing_is_learned_without_preconditions(self) -> None:
        cases = {
            "fail-open": lambda: (self.root / "proxy.disabled").write_text(""),
            "ручное выключение": lambda: (self.root / "proxy.manual-off").write_text(""),
            "сторож видит сбои": lambda: (self.watch / "failure.count").write_text("2\n"),
            "сторож давно не проверял": lambda: os.utime(self.watch / "failure.count", (1, 1)),
            "SOAX не прошёл проверку": lambda: self.verdicts.update({"checker.soax.com": {"verdict": "unknown"}}),
            "sing-box не отвечает": lambda: setattr(self.api, "fail", True),
        }
        for label, breaking in cases.items():
            with self.subTest(label=label):
                self.setUp()
                self.detector.step(self.now)
                breaking()
                self.detector.control = {"ok": None, "at": 0.0, "why": ""}
                self.refuse("www.gosuslugi.ru")
                self.settle()
                self.assertEqual(self.entries(), [])
                self.assertEqual(self.detector.counts["policy"], 1, "сигнал всё равно посчитан")

    def test_never_learn_and_keep_proxy(self) -> None:
        self.put_entries(keep=("bank.example.org",))
        self.refuse("checker.soax.com", identifier=1)
        self.refuse("www.bank.example.org", identifier=2)
        self.settle()
        self.assertEqual(self.entries(), [])

    def test_breaker_stops_mass_learning(self) -> None:
        cfg = self.config(learn_limit=3)
        self.detector = refusals.Detector(cfg, api=self.api, prober=self.prober, clock=lambda: self.now,
                                          validate=lambda *_a: True)
        self.addCleanup(self.detector.pool.shutdown, wait=True)
        self.detector.step(self.now)
        for index in range(6):
            self.refuse(f"site{index}.example.org", identifier=index + 1)
        self.settle(10)
        self.assertEqual(len(self.entries()), 3)
        self.assertGreater(self.detector.breaker_until, self.now)
        self.assertIn("предохранитель", self.detector.learning_block(self.now))

    def test_silent_needs_two_signals_and_a_refused_probe(self) -> None:
        self.verdicts["www.silent.example.org"] = {"verdict": "refused", "reason": "silent", "name_rep": 0}
        self.api.snapshot = [connection("q-1", "www.silent.example.org", upload=517)]
        self.detector.step(self.now)
        self.now += 3
        self.settle(2)
        self.assertNotIn("www.silent.example.org", self.probed, "одного сигнала мало")
        self.api.snapshot.append(connection("q-2", "www.silent.example.org", upload=517))
        self.detector.step(self.now)
        self.now += 3
        self.settle()
        self.assertEqual(self.probed.count("www.silent.example.org"), 1)
        self.assertEqual(self.entries(), [], "«нет ответа» - только после второй проверки")
        self.now += refusals.CONFIRM_DELAY
        self.healthy_watch()
        self.settle()
        self.assertEqual(self.probed.count("www.silent.example.org"), 2)
        second = [index for index, host in enumerate(self.probed) if host == "www.silent.example.org"][1]
        self.assertEqual((self.timeouts[second], self.probed[second + 1], self.timeouts[second + 1]),
                         (refusals.CONFIRM_TIMEOUT, "checker.soax.com", None), "вторая ждёт дольше, затем SOAX")
        self.assertEqual([(e["name"], e["reason"]) for e in self.entries()], [("www.silent.example.org", "silent")])
        self.assertEqual(sorted(self.api.closed), ["q-1", "q-2"])

    def test_answer_through_the_proxy_vetoes_silence(self) -> None:
        self.verdicts["slow.example.org"] = {"verdict": "refused", "reason": "silent"}
        self.api.snapshot = [connection("v-1", "slow.example.org", download=4000),
                             connection("v-2", "slow.example.org", upload=517),
                             connection("v-3", "slow.example.org", upload=517)]
        self.detector.step(self.now)
        self.now += 4
        self.settle()
        self.assertNotIn("slow.example.org", self.probed)
        self.assertEqual(self.entries(), [])

    def test_unconfirmed_silence_is_not_learned(self) -> None:
        self.verdicts["flaky.example.org"] = {"verdict": "down"}
        self.api.snapshot = [connection("f-1", "flaky.example.org", upload=517),
                             connection("f-2", "flaky.example.org", upload=517)]
        self.detector.step(self.now)
        self.now += 3
        self.settle()
        self.assertIn("flaky.example.org", self.probed)
        self.assertEqual(self.entries(), [])

    def test_rechecks_remove_after_two_ok_and_keep_on_unknown(self) -> None:
        due = self.now - 1
        self.put_entries(self.entry("ok.example.org", next_check_at=due, last_hit_at=int(self.now)),
                         self.entry("odd.example.org", next_check_at=due, last_hit_at=int(self.now)),
                         self.entry("still.example.org", next_check_at=due, last_hit_at=int(self.now)))
        self.verdicts.update({"odd.example.org": {"verdict": "unknown"}, "www.odd.example.org": {"verdict": "unknown"},
                              "still.example.org": {"verdict": "refused", "reason": "policy", "name_rep": 2}})
        self.detector.step(self.now)
        self.detector.housekeeping(self.now)
        self.settle()
        by_name = {e["name"]: e for e in self.entries()}
        self.assertEqual(by_name["ok.example.org"]["ok_streak"], 1)
        self.assertEqual(by_name["odd.example.org"]["ok_streak"], 0)
        self.assertEqual(by_name["still.example.org"]["next_check_at"], int(self.now) + 24 * 3600)
        self.now += 3601
        self.healthy_watch()
        self.detector.housekeeping(self.now)
        self.settle()
        self.assertEqual(sorted(e["name"] for e in self.entries()), ["odd.example.org", "still.example.org"])

    def test_entries_without_connections_expire(self) -> None:
        old = int(self.now) - 31 * 86400
        self.put_entries(self.entry("idle.example.org", learned_at=old, confirmed_at=int(self.now),
                                    next_check_at=int(self.now) + 999),
                         self.entry("used.example.org", learned_at=old, last_hit_at=int(self.now) - 86400,
                                    next_check_at=int(self.now) + 999))
        self.detector.housekeeping(self.now)
        self.assertEqual([e["name"] for e in self.entries()], ["used.example.org"])

    def test_hits_are_counted_and_the_day_is_kept(self) -> None:
        self.put_entries(self.entry("gosuslugi.ru"))
        self.api.snapshot = [connection("d-1", "esia.gosuslugi.ru", chains=("ru-refused-direct",)),
                             connection("d-2", "www.gosuslugi.ru", chains=("ru-refused-direct",))]
        self.detector.step(self.now)
        self.assertEqual(self.detector.hits, {"gosuslugi.ru и поддомены": 2})
        self.assertEqual(self.entries()[0]["last_hit_at"], int(self.now))

    def test_proxy_domain_names_are_checked_before_clients_hit_them(self) -> None:
        (self.policy / "proxy-domain").write_text("ozon.ru\ngosuslugi.ru\napi.ipify.org\n", encoding="utf-8")
        self.verdicts["gosuslugi.ru"] = {"verdict": "refused", "reason": "policy", "name_rep": 2}
        self.verdicts["www.gosuslugi.ru"] = {"verdict": "refused", "reason": "policy", "name_rep": 2}
        self.verdicts["www.ozon.ru"] = {"verdict": "refused", "reason": "policy", "name_rep": 2}
        self.detector.step(self.now)
        self.detector.housekeeping(self.now)
        self.settle()
        # Домен целиком - только если SOAX отказывает самому домену; отказ одному
        # www. - точное имя.
        self.assertEqual([(e["name"], e["match"], e["source"]) for e in self.entries()],
                         [("gosuslugi.ru", "suffix", "list-check"), ("www.ozon.ru", "exact", "list-check")])
        self.assertNotIn("api.ipify.org", self.probed)
        self.assertEqual((self.policy / "proxy-domain").read_text(encoding="utf-8"),
                         "ozon.ru\ngosuslugi.ru\napi.ipify.org\n", "список владельца не меняется")
        probed = list(self.probed)
        self.detector.housekeeping(self.now + 60)
        self.settle()
        self.assertEqual(self.probed, probed, "проверенные имена не проверяются снова неделю")

    def test_soax_failure_during_the_site_probe_is_not_learned(self) -> None:
        # Удачная проверка SOAX годится 10 минут; сбой начался после неё. Своя
        # проверка SOAX после проверки сайта его видит: ничего не запоминается.
        self.verdicts["www.silent.example.org"] = {"verdict": "refused", "reason": "silent"}
        self.api.snapshot = [connection("o-1", "www.silent.example.org", upload=517),
                             connection("o-2", "www.silent.example.org", upload=517)]
        self.detector.control = {"ok": True, "at": self.now, "why": ""}
        self.detector.step(self.now)
        self.verdicts["checker.soax.com"] = {"verdict": "unknown", "why": "шлюз SOAX не ответил вовремя"}
        self.now += 3
        self.settle()
        self.assertIn("www.silent.example.org", self.probed)
        self.now += refusals.CONFIRM_DELAY
        self.settle()
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.probed.count("www.silent.example.org"), 1, "второй проверки нет")
        self.assertEqual(self.detector.delayed, {})

    def test_answer_on_the_second_probe_is_not_learned(self) -> None:
        # Медленный узел SOAX: первая проверка не дождалась ответа, вторая (ждёт
        # дольше) дождалась.
        self.verdicts["slow.example.org"] = {"verdict": "refused", "reason": "silent"}
        self.api.snapshot = [connection("w-1", "slow.example.org", upload=517),
                             connection("w-2", "slow.example.org", upload=517)]
        self.detector.step(self.now)
        self.now += 3
        self.settle()
        self.verdicts["slow.example.org"] = {"verdict": "ok"}
        self.now += refusals.CONFIRM_DELAY
        self.settle()
        self.assertEqual(self.probed.count("slow.example.org"), 2)
        self.assertEqual(self.entries(), [])

    def test_code_2_for_everything_is_not_widened(self) -> None:
        # SOAX отвечает кодом 2 на всё (сбой сессии): точная запись под
        # предохранителем, но домен целиком - нет: проверка SOAX после домена не прошла.
        self.verdicts["example.org"] = {"verdict": "refused", "reason": "policy", "name_rep": 2}
        self.detector.control = {"ok": True, "at": self.now, "why": ""}
        self.verdicts["checker.soax.com"] = {"verdict": "refused", "reason": "policy", "name_rep": 2}
        self.refuse("www.example.org")
        self.settle()
        self.assertIn("example.org", self.probed)
        self.assertEqual([(e["name"], e["match"]) for e in self.entries()], [("www.example.org", "exact")])

    def test_rechecks_wait_while_the_proxy_is_failing(self) -> None:
        due = self.now - 1
        self.put_entries(self.entry("still.example.org", next_check_at=due, last_hit_at=int(self.now)))
        self.verdicts["still.example.org"] = {"verdict": "refused", "reason": "silent"}
        failure = self.watch / "failure.count"
        for label, breaking in (("fail-open", lambda: (self.root / "proxy.disabled").write_text("")),
                                ("сторож видит сбои", lambda: (failure.write_text("3\n"),
                                                               os.utime(failure, (self.now, self.now))))):
            with self.subTest(label=label):
                breaking()
                self.detector.housekeeping(self.now)
                self.settle()
                self.assertNotIn("still.example.org", self.probed)
                (self.root / "proxy.disabled").unlink(missing_ok=True)
                self.healthy_watch()
        # SOAX не прошёл проверку после сайта: «отказ» не продлевает запись на сутки.
        self.verdicts["checker.soax.com"] = {"verdict": "unknown"}
        self.detector.housekeeping(self.now)
        self.settle()
        self.assertIn("still.example.org", self.probed)
        entry = self.entries()[0]
        self.assertEqual(entry["next_check_at"], int(self.now) + refusals.OK_RETRY_SECONDS)
        self.assertEqual(entry["confirmed_at"], int(self.now))

    def test_breaker_brings_rechecks_of_recent_entries_forward(self) -> None:
        cfg = self.config(learn_limit=2)
        self.detector = refusals.Detector(cfg, api=self.api, prober=self.prober, clock=lambda: self.now,
                                          validate=lambda *_a: True)
        self.addCleanup(self.detector.pool.shutdown, wait=True)
        self.detector.step(self.now)
        for index in range(3):
            self.refuse(f"site{index}.example.org", identifier=index + 1)
        self.settle(10)
        entries = self.entries()
        self.assertEqual(len(entries), 2)
        for entry in entries:
            self.assertLessEqual(entry["next_check_at"], int(self.now) + refusals.BREAKER_SECONDS)

    def test_memory_of_host_names_is_pruned(self) -> None:
        self.detector.veto = {"old.example.org": self.now - 1, "new.example.org": self.now + 100}
        self.detector.cooldown = dict(self.detector.veto)
        self.detector.silent = {"old.example.org": refusals.collections.deque([self.now - 500]),
                                "new.example.org": refusals.collections.deque([self.now])}
        self.detector.hits = {"gone.example.org": 3}
        self.detector.housekeeping(self.now)
        self.assertEqual(list(self.detector.veto), ["new.example.org"])
        self.assertEqual(list(self.detector.cooldown), ["new.example.org"])
        self.assertEqual(list(self.detector.silent), ["new.example.org"])
        self.assertEqual(self.detector.hits, {})

    def test_the_list_is_read_again_only_after_a_change(self) -> None:
        self.put_entries(self.entry("gov.example.org"))
        with mock.patch.object(refusals, "load_state", wraps=refusals.load_state) as spy:
            for _ in range(50):
                self.assertTrue(self.detector.covered("esia.gov.example.org", None))
            self.assertLessEqual(spy.call_count, 1)
            self.put_entries(self.entry("tax.example.org"))
            self.assertTrue(self.detector.covered("www.tax.example.org", None))
            self.assertFalse(self.detector.covered("esia.gov.example.org", None))

    def test_log_stream_is_retried_within_five_seconds(self) -> None:
        class DeadApi(FakeApi):
            def stream_logs(self, stop, deliver, opened=None):
                raise refusals.ApiError("sing-box не принимает соединения на 127.0.0.1:9")

        class Stop:
            def __init__(self) -> None:
                self.waits: list[float] = []

            def is_set(self) -> bool:
                return len(self.waits) >= 8

            def wait(self, delay: float) -> bool:
                self.waits.append(delay)
                return False

        detector = refusals.Detector(self.cfg, api=DeadApi(), prober=self.prober, clock=lambda: self.now)
        self.addCleanup(detector.pool.shutdown, wait=True)
        stop = Stop()
        detector.stream_loop(stop)
        self.assertEqual(max(stop.waits), 5.0)
        self.assertEqual(detector.stream_state["reconnects"], 8)
        self.assertFalse(detector.stream_state["connected"])

    def test_status_has_counts_but_no_client_addresses(self) -> None:
        self.api.snapshot = [connection("z-1", "a.example.org", upload=10)]
        self.detector.on_log("[9 1s] connection: open connection to 192.0.2.1:443 using outbound/socks[ru-socks]: "
                             "socks5: request rejected, code=4")
        self.detector.step(self.now)
        self.detector.write_status(self.now)
        text = (self.state / "status.json").read_text(encoding="utf-8")
        status = json.loads(text)
        self.assertEqual(status["infra_last_hour"], {"4": 1})
        self.assertNotIn("10.66.0.2", text)
        self.assertNotIn("192.0.2", text)


# --- Вывод ---


class OutputTests(Case):
    def info(self, state: str = "active", **status: object) -> None:
        refusals.ensure_state_dir(self.cfg)
        document = {"updated_at": 1_000_000, "learning": "", "hits": {"gosuslugi.ru и поддомены": 4}}
        document.update(status)
        refusals.write_aux(self.cfg, refusals.STATUS_NAME, document)
        self.state_word = state

    def run_list(self, style: str) -> str:
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": style}), \
                mock.patch.object(refusals, "service_state", return_value=self.state_word), \
                contextlib.redirect_stdout(out):
            refusals.command_list(self.cfg, 1_000_010)
        return out.getvalue()

    def test_list_plain_and_fancy(self) -> None:
        self.put_entries(self.entry("gosuslugi.ru", confirmed_at=1_000_000 - 7200))
        (self.policy / "proxy-domain").write_text("gosuslugi.ru\n", encoding="utf-8")
        self.info(infra_last_hour={"4": 2})
        plain = self.run_list("plain")
        self.assertIn("Отказы SOAX: 1 сайт напрямую с ENTRY", plain)
        self.assertIn("gosuslugi.ru (в proxy-domain)", plain)
        self.assertIn("SOAX запрещает правилами", plain)
        self.assertIn("proxy-domain del gosuslugi.ru", plain)
        self.assertIn("код 4 «узел недоступен»: 2", plain)
        self.assertNotIn("\x1b", plain)
        fancy = self.run_list("fancy")
        self.assertIn("\x1b", fancy)
        self.assertIn("ru-proxy refused: служба работает; 1 сайт напрямую", fancy)

    def test_report_lines(self) -> None:
        self.put_entries(self.entry("gosuslugi.ru"), self.entry("tax.example.org"))
        self.info()
        cases = {
            "active": ("OK", "отказы SOAX: 2 сайта напрямую"),
            "inactive": ("WARN", "отказы SOAX: служба не работает (inactive): отказы SOAX не обходятся"),
        }
        for state, (level, label) in cases.items():
            with self.subTest(state=state):
                out = io.StringIO()
                with mock.patch.object(refusals, "service_state", return_value=state), \
                        contextlib.redirect_stdout(out):
                    refusals.command_report(self.cfg, 1_000_010)
                fields = out.getvalue().rstrip("\n").split("\x1f")
                self.assertEqual(fields[:2], [level, label])
        self.info(breaker_until=2_000_000)
        out = io.StringIO()
        with mock.patch.object(refusals, "service_state", return_value="active"), contextlib.redirect_stdout(out):
            refusals.command_report(self.cfg, 1_000_010)
        self.assertIn("похоже на сбой SOAX", out.getvalue())

    def test_status_line(self) -> None:
        self.put_entries(self.entry("gosuslugi.ru"))
        self.info()
        out = io.StringIO()
        with mock.patch.object(refusals, "service_state", return_value="active"), contextlib.redirect_stdout(out):
            refusals.command_status(self.cfg, True, False, 1_000_010)
        self.assertEqual(out.getvalue(), "Отказы SOAX: 1 сайт напрямую с ENTRY (ru-proxy refused)\n")

    def test_lost_log_stream_or_disabled_log_is_a_warning(self) -> None:
        # Без потока журнала sing-box отказы по правилам не видны: это не «OK».
        self.info(stream={"connected": False, "error": "sing-box не принимает соединения", "since": 1_000_010 - 600})
        info = refusals.overview(self.cfg, 1_000_010, "active")
        self.assertEqual(info["level"], "WARN")
        self.assertIn("нет потока журнала sing-box (sing-box не принимает соединения)", info["phrase"])
        self.info(stream={"connected": False, "error": "x", "since": 1_000_010 - 30})
        self.assertEqual(refusals.overview(self.cfg, 1_000_010, "active")["level"], "OK", "короткий обрыв - не беда")
        self.info(stream={"connected": True, "since": 1_000_010 - 600})
        self.assertEqual(refusals.overview(self.cfg, 1_000_010, "active")["level"], "OK")
        # Откат к настройкам sing-box без журнала.
        (self.root / "sing-box.json").write_text(json.dumps({"log": {"disabled": True}}), encoding="utf-8")
        info = refusals.overview(self.cfg, 1_000_010, "active")
        self.assertEqual((info["level"], info["action"]), ("WARN", "kalimera-deploy --resume"))
        self.assertIn("журнал sing-box выключен", info["phrase"])
        (self.root / "sing-box.json").write_text(json.dumps({"log": {"level": "debug", "output": "/dev/null"}}),
                                                 encoding="utf-8")
        self.assertEqual(refusals.overview(self.cfg, 1_000_010, "active")["level"], "OK")

    def test_unsaved_list_warns_after_a_day(self) -> None:
        cfg = self.config(seal=True)
        refusals.ensure_state_dir(cfg)
        cfg.seal_pending.write_text("", encoding="utf-8")
        refusals.write_aux(cfg, refusals.PERSIST_NAME, {"pending_since": 1_000_000 - 2 * 86400})
        refusals.write_aux(cfg, refusals.STATUS_NAME, {"updated_at": 1_000_000})
        info = refusals.overview(cfg, 1_000_010, "active")
        self.assertEqual(info["level"], "WARN")
        self.assertIn("не сохранён в зашифрованном пакете", info["phrase"])


# --- Шаблон sing-box ---


def template_variables(**extra: object) -> dict:
    variables = {
        "entry_ru_proxy_interface": "sb-ru", "entry_ru_tun_address": "172.19.0.1/30", "entry_ru_tun_mtu": 1380,
        "entry_ru_tun_stack": "gvisor", "entry_ru_endpoint_independent_nat": True, "entry_dns_ru_port": 5354,
        "entry_dns_default_port": 5353, "entry_dns_doh_server": "77.88.8.8", "entry_dns_doh_path": "/dns-query",
        "entry_dns_doh_tls_name": "common.dot.dns.yandex.net", "entry_proxy_server": "proxy.example.net",
        "entry_proxy_port": 1080, "vault_proxy_username": "rules-user", "vault_proxy_password": "package-pass",
        "vault_soax_auto_password": "session-pass", "entry_wan_interface": "eth0",
        "sing_box_clash_api_secret": SECRET,
    }
    variables.update(extra)
    return variables


def environment() -> jinja2.Environment:
    env = jinja2.Environment(trim_blocks=True, keep_trailing_newline=True, undefined=jinja2.StrictUndefined)  # noqa: S701
    env.filters["bool"] = lambda value: value if isinstance(value, bool) else str(value).lower() in ("true", "yes", "1")
    env.filters["to_json"] = lambda value: json.dumps(value)
    env.filters["quote"] = lambda value: shlex.quote(str(value))
    env.filters["basename"] = lambda value: str(value).rstrip("/").rsplit("/", 1)[-1]
    env.filters["to_nice_json"] = lambda value, **kwargs: json.dumps(value, indent=4, **kwargs)
    env.filters["regex_replace"] = lambda value, pattern, replacement: __import__("re").sub(pattern, replacement, value)
    env.filters["unique"] = lambda value: list(dict.fromkeys(value))
    return env


def render_config(**extra: object) -> dict:
    text = environment().from_string(TEMPLATE.read_text(encoding="utf-8")).render(**template_variables(**extra))
    return json.loads(text)


def reality(root: Path, private_key: str = "x") -> dict:
    return {
        "reality_fallback_enabled": True, "front_backend_enabled": False, "reality_fallback_port": 443,
        "reality_fallback_client_uuid": "00000000-0000-4000-8000-000000000001", "reality_fallback_dest": "yandex.ru",
        "reality_fallback_dest_port": 443, "reality_fallback_private_key": private_key, "reality_fallback_short_id": "01",
        "entry_exit_mark": "0x1", "reality_fallback_ru_rule_set_path": str(root / "ru.json"),
        "reality_fallback_ru_zone_rule_set_path": str(root / "zone.json"),
        "reality_fallback_se_rule_set_path": str(root / "se.json"),
        "reality_fallback_entry_rule_set_path": str(root / "entry.json"),
    }


class TemplateTests(unittest.TestCase):
    def test_strict_health_accepts_both_rendered_logs_and_nothing_else(self) -> None:
        # Живой deploy: обход отказов включил журнал sing-box (debug в /dev/null),
        # а строгая проверка awg-health требовала log.disabled и остановила deploy.
        if JQ is None:
            self.skipTest("нужен jq")
        health = (ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2").read_text(encoding="utf-8")
        body = health.split("sing_box_no_logs_policy_is_active() {", 1)[1].split("\n}", 1)[0]
        expression = re.search(r"jq -e '(.*?)'", body, re.S).group(1)

        def passes(config: dict) -> bool:
            return subprocess.run([JQ, "-e", expression], input=json.dumps(config), capture_output=True,
                                  text=True, check=False).returncode == 0

        off = render_config()
        on = render_config(entry_proxy_refusal_fallback_enabled=True)
        self.assertTrue(passes(off))
        self.assertTrue(passes(on))
        for log in ({"level": "debug", "output": "/var/log/sing-box.log"}, {"level": "info"},
                    {"disabled": False, "output": "/var/log/x"}, {}):
            with self.subTest(log=log):
                self.assertFalse(passes({**on, "log": log}))
        self.assertFalse(passes({**on, "dns": {**on.get("dns", {}), "disable_cache": False}}))

    def test_off_keeps_the_previous_configuration(self) -> None:
        config = render_config()
        self.assertEqual(config["log"], {"disabled": True})
        text = json.dumps(config)
        self.assertNotIn("ru-refused-direct", text)
        self.assertNotIn("ru-proxy-refused", text)
        self.assertNotIn("rule_set", config["route"])
        self.assertEqual(config, render_config(entry_proxy_refusal_fallback_enabled=False))

    def test_on_adds_log_stream_outbound_rule_set_and_rule(self) -> None:
        config = render_config(entry_proxy_refusal_fallback_enabled=True)
        self.assertEqual(config["log"], {"level": "debug", "output": "/dev/null", "timestamp": False})
        outbound = next(item for item in config["outbounds"] if item["tag"] == "ru-refused-direct")
        self.assertEqual(outbound["type"], "direct")
        self.assertNotIn("routing_mark", outbound)
        self.assertEqual(config["route"]["rule_set"], [{"type": "local", "tag": "ru-proxy-refused", "format": "source",
                                                        "path": "/run/kalimera-proxy-refusals/rule-set.json"}])
        rules = config["route"]["rules"]
        self.assertEqual(rules[0], {"inbound": ["ru-tun"], "action": "sniff"})
        self.assertEqual(rules[1]["action"], "hijack-dns")
        self.assertEqual(rules[2], {"rule_set": ["ru-proxy-refused"], "outbound": "ru-refused-direct"})
        self.assertEqual(config["route"]["final"], "ru-socks")

    def test_reality_order_and_watchdog_rewrite_leave_the_rule_alone(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = render_config(entry_proxy_refusal_fallback_enabled=True, **reality(Path(directory)))
        rules = config["route"]["rules"]
        tun_rule = {"inbound": ["ru-tun"], "rule_set": ["ru-proxy-refused"], "outbound": "ru-refused-direct"}
        index = rules.index(tun_rule)
        logical = rules[index + 1]
        # REALITY: напрямую только то, что иначе ушло бы в SOAX; зарубежные
        # адреса сайта из списка идут через EXIT, как раньше.
        self.assertEqual(logical, {"type": "logical", "mode": "and", "outbound": "ru-refused-direct", "rules": [
            {"inbound": ["reality-in"], "rule_set": ["ru-proxy-refused"]},
            {"type": "logical", "mode": "or", "rules": [
                {"domain_suffix": [".ru", ".xn--p1ai"]}, {"rule_set": ["reality-ru-domains"]},
                {"rule_set": ["reality-ru-zone"]}]}]})
        self.assertNotIn({"rule_set": ["ru-proxy-refused"], "outbound": "ru-refused-direct"}, rules,
                         "правила без inbound в режиме REALITY нет")
        se_rule = next(i for i, rule in enumerate(rules) if rule.get("rule_set") == ["reality-se-domains"])
        first_ru = next(i for i, rule in enumerate(rules) if rule.get("domain_suffix") == [".ru", ".xn--p1ai"])
        self.assertLess(se_rule, index)
        self.assertLess(index + 1, first_ru)
        self.assertEqual(config["route"]["rule_set"][0]["tag"], "ru-proxy-refused")
        script = WATCHDOG.read_text(encoding="utf-8")
        start = script.index("        jq --arg outbound \"$reality_target_outbound\" '") + len(
            "        jq --arg outbound \"$reality_target_outbound\" '")
        expression = script[start:script.index("' \"$REALITY_CONFIG\" >\"$reality_tmp\"", start)]
        current = script[script.index("reality_current_outbound=\"$(jq -r '") + len(
            "reality_current_outbound=\"$(jq -r '"):script.index("' \"$REALITY_CONFIG\")\" || true")]
        condition = 'if ((.inbound? // []) | index("reality-in")) and (.rule_set? or .domain_suffix?)'
        self.assertIn(condition, expression)
        if JQ is None:
            # Без jq - то же условие на Python: правила обхода сторож не трогает.
            touched = [rule for rule in rules
                       if "reality-in" in (rule.get("inbound") or []) and (rule.get("rule_set") or
                                                                         rule.get("domain_suffix"))]
            self.assertNotIn(tun_rule, touched)
            self.assertNotIn(logical, touched)
            return
        rewritten = json.loads(subprocess.run([JQ, "--arg", "outbound", "direct-entry", expression],
                                              input=json.dumps(config), capture_output=True, text=True,
                                              check=True).stdout)
        self.assertIn(tun_rule, rewritten["route"]["rules"])
        self.assertIn(logical, rewritten["route"]["rules"])
        found = subprocess.run([JQ, "-r", current], input=json.dumps(config), capture_output=True, text=True,
                               check=True).stdout.strip()
        self.assertNotEqual(found, "ru-refused-direct")

    def test_watchdog_sees_no_drift_and_keeps_se_domain_on_exit(self) -> None:
        # Сторож брал состояние REALITY по первому правилу с rule_set, а это правило
        # se-domain с выходом direct-exit. На исправной конфигурации он видел
        # расхождение, переписывал все правила вместе с se-domain на ru-socks
        # (в fail-open - на direct-entry) и перезапускал sing-box после каждого deploy.
        script = WATCHDOG.read_text(encoding="utf-8")
        start = script.index("        jq --arg outbound \"$reality_target_outbound\" '") + len(
            "        jq --arg outbound \"$reality_target_outbound\" '")
        rewrite = script[start:script.index("' \"$REALITY_CONFIG\" >\"$reality_tmp\"", start)]
        current = script[script.index("reality_current_outbound=\"$(jq -r '") + len(
            "reality_current_outbound=\"$(jq -r '"):script.index("' \"$REALITY_CONFIG\")\" || true")]
        # То же правило, по которому судит awg-health: российские подсети.
        self.assertIn('select((.rule_set? // []) | index("reality-ru-zone"))', current)
        self.assertIn('and (.outbound == "ru-socks" or .outbound == "direct-entry")', rewrite)

        def detector(config: dict) -> str:
            if JQ is not None:
                return subprocess.run([JQ, "-r", current], input=json.dumps(config), capture_output=True,
                                      text=True, check=True).stdout.strip()
            return next((rule.get("outbound", "") for rule in config["route"]["rules"]
                         if "reality-ru-zone" in (rule.get("rule_set") or [])), "")

        def rewritten(config: dict, outbound: str) -> dict:
            if JQ is not None:
                return json.loads(subprocess.run([JQ, "--arg", "outbound", outbound, rewrite],
                                                 input=json.dumps(config), capture_output=True, text=True,
                                                 check=True).stdout)
            result = json.loads(json.dumps(config))
            for rule in result["route"]["rules"]:
                if ("reality-in" in (rule.get("inbound") or []) and (rule.get("rule_set") or rule.get("domain_suffix"))
                        and rule.get("outbound") in ("ru-socks", "direct-entry")):
                    rule["outbound"] = outbound
            return result

        se_rule = {"inbound": ["reality-in"], "rule_set": ["reality-se-domains"], "outbound": "direct-exit"}
        for refusals in (False, True):
            with self.subTest(refusals=refusals), tempfile.TemporaryDirectory() as directory:
                config = render_config(entry_proxy_refusal_fallback_enabled=refusals, **reality(Path(directory)))
                self.assertIn(se_rule, config["route"]["rules"])
                self.assertEqual(detector(config), "ru-socks", "свежая конфигурация - без расхождения")
                failopen = rewritten(config, "direct-entry")
                self.assertIn(se_rule, failopen["route"]["rules"], "se-domain по-прежнему через EXIT")
                self.assertEqual(detector(failopen), "direct-entry")
                ru = [rule for rule in failopen["route"]["rules"]
                      if rule.get("domain_suffix") == [".ru", ".xn--p1ai"] or
                      rule.get("rule_set") in (["reality-ru-domains"], ["reality-ru-zone"])]
                self.assertEqual({rule["outbound"] for rule in ru}, {"direct-entry"})
                self.assertEqual(rewritten(failopen, "ru-socks"), config, "возврат даёт исходную конфигурацию")

    def test_real_sing_box_accepts_every_variant(self) -> None:
        binaries = sing_box_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("ru.json", "zone.json", "se.json", "entry.json"):
                (root / name).write_text('{"version": 1, "rules": []}\n', encoding="utf-8")
            rule_set = root / "rule-set.json"
            rule_set.write_text(json.dumps({"version": 3, "rules": [{"domain_suffix": ["gosuslugi.ru"]},
                                                                    {"domain": ["chat.example.net"],
                                                                     "port": [5223]}]}), encoding="utf-8")
            variants = {
                "off": {}, "on": {"entry_proxy_refusals_rule_set_path": str(rule_set)},
                "on-reality": {"entry_proxy_refusals_rule_set_path": str(rule_set), **reality(root)},
            }
            for binary in binaries:
                keypair = subprocess.run([binary, "generate", "reality-keypair"], capture_output=True, text=True,
                                         check=True).stdout
                private_key = next(line.split(":", 1)[1].strip() for line in keypair.splitlines()
                                   if line.startswith("PrivateKey:"))
                variants["on-reality"].update(reality(root, private_key))
                for name, extra in variants.items():
                    with self.subTest(binary=binary, variant=name):
                        on = name != "off"
                        path = root / f"{name}.json"
                        path.write_text(json.dumps(render_config(entry_proxy_refusal_fallback_enabled=on, **extra)),
                                        encoding="utf-8")
                        result = subprocess.run([binary, "check", "-c", str(path)], capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stderr)


class RealRuleSetTests(Case):
    def test_compile_validates_like_sing_box(self) -> None:
        binaries = sing_box_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        cfg = self.config(sing_box_binary=binaries[-1])
        refusals.ensure_state_dir(cfg)
        good = self.state / "good.json"
        good.write_text(refusals.rule_set_text([self.entry("gosuslugi.ru"), self.entry("x.example.net", "exact",
                                                                                        5223)]), encoding="utf-8")
        self.assertTrue(refusals.validate_rule_set(cfg, good))
        bad = self.state / "bad.json"
        bad.write_text('{"version": 3, "rules": [{"domain_suffx": ["x"]}]}', encoding="utf-8")
        self.assertFalse(refusals.validate_rule_set(cfg, bad))
        matched = subprocess.run([binaries[-1], "rule-set", "match", str(good), "esia.gosuslugi.ru"],
                                 capture_output=True, text=True)
        self.assertIn("domain_suffix=gosuslugi.ru", matched.stdout + matched.stderr)
        other = subprocess.run([binaries[-1], "rule-set", "match", str(good), "notgosuslugi.ru"],
                               capture_output=True, text=True)
        self.assertNotIn("match", other.stdout + other.stderr)


# --- Роль, модули systemd, регистрация ---


class RoleTests(unittest.TestCase):
    def test_defaults(self) -> None:
        defaults = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
        self.assertIs(defaults["entry_proxy_refusal_fallback_enabled"], True)
        self.assertEqual(defaults["entry_proxy_refusals_state_dir"], "/run/kalimera-proxy-refusals")
        self.assertEqual(defaults["entry_proxy_refusals_list_path"], "/etc/awg/proxy-refusals.json")
        self.assertEqual(defaults["entry_proxy_refusals_learn_limit"], 10)
        # Значения по умолчанию в шаблонах других ролей совпадают с ролью.
        sources = "".join(path.read_text(encoding="utf-8") for path in (
            HEALTH, SELF_HEAL, INTEGRITY, REPORT, RU_PROXY, TRACKERS, SOAX_CONFIG, STATUS, TEMPLATE,
            ROOT / "roles" / "operations" / "templates" / "domain-admin.sh.j2"))
        found = __import__("re").findall(r"(entry_proxy_refusals?_[a-z_]+) \| default\(['\"]([^'\"]+)['\"]\)",
                                         sources)
        self.assertGreaterEqual(len(found), 10)
        for name, literal in found:
            with self.subTest(name=name):
                value = str(defaults[name]).replace("{{ entry_proxy_refusals_state_dir }}",
                                                    defaults["entry_proxy_refusals_state_dir"])
                self.assertEqual(value, literal)

    def tasks(self) -> list[dict]:
        return yaml.safe_load(TASKS.read_text(encoding="utf-8"))

    def test_rule_set_exists_before_the_config_is_checked(self) -> None:
        tasks = self.tasks()
        names = [task["name"] for task in tasks]
        restore = names.index("Обход отказов SOAX: rule-set из сохранённого списка")
        render = next(index for index, task in enumerate(tasks) if task.get("block") and any(
            step.get("ansible.builtin.template", {}).get("src") == "config.json.j2" for step in task["block"]))
        self.assertLess(names.index("Обход отказов SOAX: программа"), restore)
        self.assertLess(restore, render)
        self.assertLess(names.index("Установка: прокси sing-box - этап 5"), restore, "restore проверяет sing-box")
        dropin = names.index("Обход отказов SOAX: rule-set перед каждым запуском sing-box")
        self.assertLess(dropin, names.index("Применение: прокси sing-box - этап 17"))
        self.assertLess(dropin, names.index("Перезагрузка systemd после изменения связи sing-box"))

    def test_disabling_keeps_the_saved_list(self) -> None:
        task = next(task for task in self.tasks() if task["name"] == "Обход отказов SOAX: удаление выключенного обхода")
        self.assertNotIn("{{ entry_proxy_refusals_list_path }}", task["loop"])
        self.assertIn("{{ entry_proxy_refusals_script_path }}", task["loop"])

    def render(self, name: str, **extra: object) -> str:
        defaults = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
        defaults["entry_proxy_refusals_rule_set_path"] = "/run/kalimera-proxy-refusals/rule-set.json"
        variables = {**defaults, "sing_box_service_name": "sing-box.service", "sing_box_clash_api_listen": "127.0.0.1",
                     "sing_box_clash_api_port": 9097, "sing_box_clash_api_secret_path": "/etc/sing-box/clash-api.secret",
                     "sing_box_config_path": "/etc/sing-box/config.json",
                     "entry_ru_proxy_manual_disabled_flag": "/var/lib/awg-routing/ru-proxy.manual-off", **extra}
        return environment().from_string((ROLE / "templates" / name).read_text(encoding="utf-8")).render(**variables)

    def test_units(self) -> None:
        dropin = self.render("60-proxy-refusals.conf.j2")
        self.assertIn("ExecStartPre=-+/usr/local/sbin/kalimera-proxy-refusals restore\n", dropin)
        service = self.render("kalimera-proxy-refusals.service.j2", runtime_secrets_enabled=True)
        for line in ("ExecStartPre=+/usr/local/sbin/kalimera-proxy-refusals restore",
                     "ExecStart=/usr/local/sbin/kalimera-proxy-refusals run", "Restart=always", "CapabilityBoundingSet=",
                     "NoNewPrivileges=true", "ProtectSystem=strict", "ReadWritePaths=/run/kalimera-proxy-refusals",
                     "MemoryMax=128M", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX"):
            self.assertIn(line + "\n", service)
        self.assertIn("After=network-online.target sing-box.service\n", service)
        # Без открытого хранилища служба не запускается: restore не прочитает
        # пустой список вместо сохранённого. Зависимость добавляет роль
        # runtime_secrets: на чистом сервере модуля открытия при запуске службы
        # ещё нет, и Requires= в модуле отменял запуск (test_install_reliability).
        self.assertNotIn("Requires=", service)
        self.assertNotIn("Requires=", self.render("kalimera-proxy-refusals.service.j2", runtime_secrets_enabled=False))
        self.assertNotIn("IPAddressDeny", service, "проверки идут к шлюзу SOAX и к сайтам")
        path = self.render("kalimera-proxy-refusals-persist.path.j2")
        self.assertIn("PathChanged=/run/kalimera-proxy-refusals/state.json\n", path)
        self.assertIn("Unit=kalimera-proxy-refusals-persist.service\n", path)
        persist = self.render("kalimera-proxy-refusals-persist.service.j2")
        self.assertIn("ExecStart=/usr/local/sbin/kalimera-proxy-refusals persist\n", persist)
        self.assertNotIn("ProtectSystem", persist)
        tmpfiles = self.render("kalimera-proxy-refusals.tmpfiles.j2")
        self.assertIn("d /run/kalimera-proxy-refusals 0700 root root -\n", tmpfiles)

    def test_config_template(self) -> None:
        document = json.loads(self.render(
            "kalimera-proxy-refusals.json.j2", entry_ru_proxy_probe_url="https://api.ipify.org",
            entry_ru_proxy_probe_fallback_urls=["https://ipv4-internet.yandex.net/api/v0/ip",
                                                "https://checkip.amazonaws.com"],
            entry_soax_auto_proxy_server="proxy.soax.com", runtime_secrets_enabled=True))
        self.assertEqual(document["never_learn"], [
            "api.ipify.org",
            "ipv4-internet.yandex.net",
            "checkip.amazonaws.com",
            "checker.soax.com",
            "proxy.soax.com",
        ])
        self.assertEqual(document["api"], "127.0.0.1:9097")
        self.assertIs(document["seal"], True)
        cfg = refusals.Config(document)
        self.assertEqual(cfg.rule_set, Path("/run/kalimera-proxy-refusals/rule-set.json"))
        self.assertNotIn(SECRET, json.dumps(document))

    def test_health_self_heal_integrity_report_registration(self) -> None:
        health = HEALTH.read_text(encoding="utf-8")
        self.assertIn("check 'служба обхода отказов SOAX' proxy_refusals_ready\n", health)
        self.assertIn("        'служба обхода отказов SOAX')\n            hint='sudo systemctl restart", health)
        heal = SELF_HEAL.read_text(encoding="utf-8")
        self.assertIn("        'служба обхода отказов SOAX')\n", heal)
        self.assertIn("kalimera-proxy-refusals.service|kalimera-proxy-refusals-persist.service)\n", heal)
        integrity = INTEGRITY.read_text(encoding="utf-8")
        for path in ("kalimera-proxy-refusals') }}", "60-proxy-refusals.conf"):
            self.assertIn(path, integrity)
        report = REPORT.read_text(encoding="utf-8")
        self.assertIn("            check_ru_proxy\n            check_proxy_refusals\n", report)

    def test_gateway_and_help(self) -> None:
        gateway = GATEWAY.read_text(encoding="utf-8")
        for flag in ("--enable-proxy-refusal-fallback", "--disable-proxy-refusal-fallback"):
            self.assertEqual(gateway.count(flag), 3, flag)
        self.assertIn("apply) trackers_flags=' --banks --heavy --dry-run --no-check ' ;;", gateway)
        status = STATUS.read_text(encoding="utf-8")
        self.assertIn('("proxy-refusal-fallback", "Обход отказов SOAX", "m", "proxy_refusal_fallback", "proxy"', status)
        self.assertIn('("ru-proxy refused", ', status)
        self.assertIn('("proxy-trackers check [--banks] [--heavy]", ', status)

    def test_soax_auto_config_names_the_program(self) -> None:
        text = SOAX_CONFIG.read_text(encoding="utf-8")
        self.assertIn("'refusals_command': (entry_proxy_refusals_script_path | default('/usr/local/sbin/"
                      "kalimera-proxy-refusals'))", text)


# --- Команды оболочки: ru-proxy refused, proxy-domain add, proxy-trackers ---


FAKE_PROGRAM = """#!/usr/bin/env bash
# Подставная программа обхода отказов: ответы проверки по файлу verdicts.
state={state}
printf '%s\\n' "$*" >>"$state/refusals.log"
case "$1" in
    probe)
        shift
        [[ ! -e "$state/probe-fails" ]] || exit 3
        # Долгая проверка: тест прерывает её сигналом.
        if [[ -e "$state/probe-sleep" ]]; then
            sleep "$(cat "$state/probe-sleep")"
        fi
        sites=false
        skip=false
        hosts=()
        for host in "$@"; do
            case "$host" in
                --tsv|--progress) continue ;;
                --sites) sites=true; continue ;;
                --skip-checked) skip=true; continue ;;
            esac
            hosts+=("$host")
            if [[ "$sites" == true && "$host" != www.* ]]; then
                hosts+=("www.$host")
            fi
        done
        for host in "${{hosts[@]}}"; do
            site="${{host#www.}}"
            if [[ "$skip" == true ]] && grep -Fxq -- "$site" "$state/recent" 2>/dev/null; then
                printf '%s\\tskipped\\trecent\\tskipped\\tskipped\\tпроверен службой или командой 2 дн назад\\n' "$host"
                continue
            fi
            if [[ "$skip" == true ]] && grep -Fxq -- "$site" "$state/listed" 2>/dev/null; then
                printf '%s\\tskipped\\tlisted\\tskipped\\tskipped\\tуже в автоматическом списке\\n' "$host"
                continue
            fi
            line="$(awk -F'\\t' -v h="$host" '$1 == h {{print; exit}}' "$state/verdicts" 2>/dev/null || true)"
            if [[ -n "$line" ]]; then
                printf '%s\\n' "$line"
            else
                printf '%s\\tok\\t-\\tok\\tok\\tчерез прокси сайт отвечает\\n' "$host"
            fi
        done
        ;;
    entries) cat "$state/entries" 2>/dev/null || true ;;
    overlap) cat "$state/overlap" 2>/dev/null || true ;;
    learn)
        # Долгая повторная проверка learn: тест прерывает её сигналом.
        if [[ -e "$state/learn-sleep" ]]; then
            sleep "$(cat "$state/learn-sleep")"
        fi
        if [[ -e "$state/learn-refuse" ]]; then
            echo "$2 не записан в автоматический список: $(cat "$state/learn-refuse")."
            exit 1
        fi
        echo "$2 и поддомены: записан в автоматический список, идёт напрямую с ENTRY, пока SOAX отказывает (ru-proxy refused)."
        ;;
    status) echo 'Отказы SOAX: 1 сайт напрямую с ENTRY (ru-proxy refused)' ;;
    *) echo "program $*" ;;
esac
"""


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class ShellCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.program = self.dir / "kalimera-proxy-refusals"
        self.program.write_text(FAKE_PROGRAM.format(state=shlex.quote(str(self.dir))), encoding="utf-8")
        self.program.chmod(0o755)
        (self.dir / "refusals.log").write_text("", encoding="utf-8")

    def verdicts(self, *lines: tuple[str, ...]) -> None:
        (self.dir / "verdicts").write_text("".join("\t".join(line) + "\n" for line in lines), encoding="utf-8")

    def calls(self) -> list[str]:
        return (self.dir / "refusals.log").read_text(encoding="utf-8").splitlines()


REFUSED_GOV = ("gosuslugi.ru", "refused", "policy", "skipped", "skipped",
               "SOAX отказывает по своим правилам (SOCKS5 код 2 «запрещено правилами»)")


class RuProxyRefusedTests(ShellCase):
    def script(self, enabled: bool = True, fallback: bool = True) -> Path:
        variables = {
            "entry_ru_proxy_disabled_flag": "/run/x", "entry_ru_proxy_manual_disabled_flag": "/var/x",
            "entry_routing_script_path": "/bin/true", "entry_ru_proxy_capability_path": "/bin/true",
            "entry_ru_proxy_watch_state_dir": "/run/w", "entry_ru_proxy_probe_url": "https://api.ipify.org",
            "entry_ru_proxy_interface": "sb-ru", "entry_ru_proxy_connect_timeout": 7,
            "entry_ru_proxy_max_probe_time": 15, "entry_ru_proxy_enabled": enabled,
            "entry_ru_proxy_watch_timer_name": "w.timer", "entry_ru_proxy_watch_service_name": "w.service",
            "sing_box_runtime_override_path": "/etc/x", "sing_box_config_path": "/etc/sing-box/config.json",
            "entry_ru_proxy_udp_mode_path": "/var/u", "awg_dns_policy_path": "/bin/true",
            "entry_proxy_refusals_script_path": str(self.program), "entry_proxy_refusal_fallback_enabled": fallback,
        }
        env = jinja2.Environment(trim_blocks=True, keep_trailing_newline=True)  # noqa: S701
        env.filters["quote"] = lambda value: shlex.quote(str(value))
        env.filters["bool"] = lambda value: value if isinstance(value, bool) else str(value).lower() in ("true", "1")
        env.filters["unique"] = lambda value: list(dict.fromkeys(value))
        text = env.from_string(RU_PROXY.read_text(encoding="utf-8")).render(**variables)
        text = text.replace("[[ $EUID -eq 0 ]] ||", "true ||", 1)
        path = self.dir / "ru-proxy"
        path.write_text(text, encoding="utf-8")
        return path

    def run_script(self, *arguments: str, **kwargs: bool) -> subprocess.CompletedProcess[str]:
        return subprocess.run([BASH, str(self.script(**kwargs)), *arguments], capture_output=True, text=True,
                              timeout=30)

    def test_subcommands_are_passed_through(self) -> None:
        for arguments in (("refused",), ("refused", "list"), ("refused", "check", "gosuslugi.ru", "Example.ORG"),
                          ("refused", "check", "--lists"),
                          ("refused", "forget", "gosuslugi.ru"), ("refused", "keep-proxy", "bank.example.org"),
                          ("refused", "unkeep", "bank.example.org")):
            with self.subTest(arguments=arguments):
                result = self.run_script(*arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["list", "list", "check gosuslugi.ru Example.ORG", "check --lists",
                                        "forget gosuslugi.ru", "keep-proxy bank.example.org",
                                        "unkeep bank.example.org"])

    def test_bad_arguments_and_disabled_feature(self) -> None:
        for arguments in (("refused", "forget"), ("refused", "forget", "bad name"), ("refused", "run"),
                          ("refused", "list", "x"), ("refused", "check", "a;b"), ("refused", "learn", "x.ru"),
                          ("refused", "check", "--lists", "x.ru"), ("refused", "check", "x.ru", "--lists")):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.run_script(*arguments).returncode, 2)
        self.assertEqual(self.calls(), [])
        result = self.run_script("refused", fallback=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("--enable-proxy-refusal-fallback", result.stdout)
        self.assertIn("refused [list|check [ДОМЕН...|--lists]|forget ДОМЕН|keep-proxy ДОМЕН|unkeep ДОМЕН]",
                      self.run_script("--help").stdout)

    def test_status_shows_the_refusals_row(self) -> None:
        result = self.run_script("status")
        self.assertIn("Отказы SOAX: 1 сайт напрямую с ENTRY (ru-proxy refused)", result.stdout)
        self.assertNotIn("Отказы SOAX", self.run_script("status", fallback=False).stdout)


class ProxyDomainProbeTests(ShellCase):
    def setUp(self) -> None:
        super().setUp()
        sys.path.insert(0, str(Path(__file__).parent))
        import test_selective_proxy as selective  # noqa: PLC0415

        self.selective = selective
        self.shell = selective.ProxyDomainTests("test_domain_belongs_to_one_list_only")
        self.shell.setUp()
        self.addCleanup(self.shell.tearDown)

    def domain_admin(self) -> None:
        shell = self.shell
        shell.dnsmasq = shell.dir / "dnsmasq.d"
        shell.dnsmasq.mkdir(exist_ok=True)
        text = self.selective.render(
            self.selective.DOMAIN_ADMIN, awg_domain_policy_dir=str(shell.policy),
            entry_ru_proxy_disabled_flag=str(shell.dir / "proxy.disabled"),
            entry_ru_proxy_manual_disabled_flag=str(shell.dir / "proxy.manual-off"), entry_ru_proxy_enabled=True,
            entry_ru_proxy_scope="selected", sing_box_service_name="sing-box.service", entry_dns_default_port=5353,
            entry_dns_ru_port=5354, reality_fallback_enabled=False, runtime_secrets_enabled=False,
            entry_proxy_refusals_script_path=str(self.program),
        ).replace("/etc/dnsmasq.d/", f"{shell.dnsmasq}/")
        script = shell.install("awg-domain-admin", text)
        for name in ("ru-domain", "proxy-domain"):
            (shell.dir / name).symlink_to(script)

    def run_command(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return self.shell.execute(self.shell.dir / arguments[0], *arguments[1:])

    def listed(self) -> str:
        return (self.shell.policy / "proxy-domain").read_text(encoding="utf-8")

    def test_refused_domain_is_not_added_without_force(self) -> None:
        self.domain_admin()
        self.verdicts(REFUSED_GOV)
        result = self.run_command("proxy-domain", "add", "gosuslugi.ru")
        self.assertEqual(result.returncode, 1)
        self.assertIn("SOAX отказывает gosuslugi.ru", result.stderr)
        self.assertIn("proxy-domain add gosuslugi.ru --force", result.stderr)
        self.assertEqual(self.listed(), "")
        self.assertEqual(self.calls(), ["probe --tsv --sites --progress gosuslugi.ru"])

    def test_force_adds_and_records_the_entry(self) -> None:
        self.domain_admin()
        self.verdicts(REFUSED_GOV)
        result = self.run_command("proxy-domain", "add", "gosuslugi.ru", "--force")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.listed(), "gosuslugi.ru\n")
        self.assertIn("learn gosuslugi.ru --source proxy-domain --reason policy", self.calls())
        self.assertIn("gosuslugi.ru и поддомены: записан в автоматический список, идёт напрямую с ENTRY", result.stdout)

    def test_force_reports_when_nothing_was_recorded(self) -> None:
        # learn не подтвердил отказ (сбой SOAX, keep-proxy, список полон): команда
        # не говорит «идёт напрямую», а объясняет, что делать.
        self.domain_admin()
        self.verdicts(REFUSED_GOV)
        (self.dir / "learn-refuse").write_text("SOAX не прошёл проверку checker.soax.com\n", encoding="utf-8")
        result = self.run_command("proxy-domain", "add", "gosuslugi.ru", "--force")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("gosuslugi.ru не записан в автоматический список: SOAX не прошёл проверку", result.stdout)
        self.assertIn("через прокси gosuslugi.ru не откроется. Напрямую с ENTRY: proxy-domain del gosuslugi.ru",
                      result.stdout)
        self.assertNotIn("идёт напрямую с ENTRY по автоматическому", result.stdout)

    def test_unknown_adds_with_a_warning_and_flags_skip_the_check(self) -> None:
        self.domain_admin()
        (self.dir / "probe-fails").write_text("", encoding="utf-8")
        result = self.run_command("proxy-domain", "add", "ozon.ru")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Проверить ozon.ru через SOAX не удалось", result.stderr)
        before = len(self.calls())
        for arguments in (("add", "vk.com", "--no-check"), ("add", "ya.ru", "--defer"),
                          ("add", "mail.ru", "--no-check", "--defer")):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.run_command("proxy-domain", *arguments).returncode, 0)
        self.assertEqual(self.run_command("ru-domain", "add", "rutube.ru").returncode, 0)
        self.assertEqual(len(self.calls()), before, "другие списки и флаги проверку не вызывают")
        self.assertEqual(self.run_command("ru-domain", "add", "x.ru", "--force").returncode, 2)

    def restarts(self) -> int:
        return len(self.shell.call_lines("systemctl restart dnsmasq"))

    def test_several_domains_one_probe_one_restart(self) -> None:
        self.domain_admin()
        self.verdicts(REFUSED_GOV)
        result = self.run_command("proxy-domain", "add", "a.ru", "gosuslugi.ru", "b.ru")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.calls(), ["probe --tsv --sites --progress a.ru gosuslugi.ru b.ru"])
        self.assertEqual(self.listed(), "a.ru\nb.ru\n")
        self.assertEqual(self.restarts(), 1)
        self.assertIn("SOAX отказывает gosuslugi.ru", result.stderr)
        self.assertIn("proxy-domain add gosuslugi.ru --force", result.stderr)
        self.assertIn("a.ru добавлен в proxy-domain.\nb.ru добавлен в proxy-domain.\n"
                      "Итог: добавлено 2, перенесено 0, уже были 0, пропущено (SOAX отказывает) 1.\n", result.stdout)
        self.assertEqual(result.stdout.count("после нового DNS-запроса имени"), 1)

    def test_several_domains_with_force_and_moves(self) -> None:
        self.domain_admin()
        self.verdicts(REFUSED_GOV)
        self.assertEqual(self.run_command("ru-domain", "add", "b.ru").returncode, 0)
        restarts = self.restarts()
        result = self.run_command("proxy-domain", "add", "a.ru", "gosuslugi.ru", "B.ru.", "--force")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.listed(), "a.ru\nb.ru\ngosuslugi.ru\n")
        self.assertEqual(self.restarts(), restarts + 1)
        self.assertIn("b.ru перенесён из ru-domain в proxy-domain.", result.stdout)
        self.assertIn("Итог: добавлено 2, перенесено 1, уже были 0, пропущено (SOAX отказывает) 0.", result.stdout)
        self.assertIn("learn gosuslugi.ru --source proxy-domain --reason policy", self.calls())
        self.assertEqual(self.run_command("ru-domain", "list").stdout, "")

    def test_one_bad_domain_changes_nothing(self) -> None:
        self.domain_admin()
        result = self.run_command("proxy-domain", "add", "a.ru", "не домен", "b.ru")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Некорректный домен ASCII/IDNA: не домен; ни один домен не изменён", result.stderr)
        listed = self.shell.policy / "proxy-domain"
        self.assertEqual(listed.read_text(encoding="utf-8") if listed.exists() else "", "")
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.restarts(), 0)

    def test_several_removals_and_other_lists(self) -> None:
        self.domain_admin()
        self.assertEqual(self.run_command("ru-domain", "add", "x.ru", "y.ru").returncode, 0)
        self.assertEqual(self.calls(), [], "ru-domain через SOAX не проверяется")
        self.assertEqual(self.restarts(), 1)
        result = self.run_command("ru-domain", "del", "x.ru", "y.ru", "z.ru")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.restarts(), 2)
        self.assertEqual(result.stdout, "x.ru удалён из ru-domain.\ny.ru удалён из ru-domain.\nz.ru не найден в "
                                        "ru-domain.\nИтог: удалено 2, не найдено 1.\n")

    def test_ctrl_c_during_the_probe_leaves_the_list(self) -> None:
        self.domain_admin()
        (self.dir / "probe-sleep").write_text("10", encoding="utf-8")
        env = {**os.environ, "PATH": f"{self.shell.fakebin}{os.pathsep}{os.environ['PATH']}"}
        process = subprocess.Popen([self.shell.bash, str(self.shell.dir / "proxy-domain"), "add", "a.ru", "b.ru"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                                   start_new_session=True)
        time.sleep(1.0)
        os.killpg(process.pid, signal.SIGINT)
        out, err = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 130, out + err)
        self.assertIn("Прервано: proxy-domain не изменён.", err)
        self.assertEqual(self.listed(), "")
        self.assertEqual(self.restarts(), 0)

    def test_ctrl_c_during_learn_after_force_stops_it(self) -> None:
        # Списки уже применены: Ctrl+C прерывает только повторную проверку learn
        # (раньше она шла с игнорируемым SIGINT, и нажатие ничего не делало).
        self.domain_admin()
        self.verdicts(REFUSED_GOV)
        (self.dir / "learn-sleep").write_text("20", encoding="utf-8")
        env = {**os.environ, "PATH": f"{self.shell.fakebin}{os.pathsep}{os.environ['PATH']}"}
        process = subprocess.Popen([self.shell.bash, str(self.shell.dir / "proxy-domain"), "add", "gosuslugi.ru",
                                    "a.ru", "--force"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                                   start_new_session=True)
        self.addCleanup(lambda: process.poll() is not None or os.killpg(process.pid, signal.SIGKILL))
        deadline = time.monotonic() + 15
        while not any(call.startswith("learn ") for call in self.calls()):
            self.assertLess(time.monotonic(), deadline, "learn не запустился")
            self.assertIsNone(process.poll(), "команда завершилась раньше learn")
            time.sleep(0.05)
        time.sleep(0.3)
        started = time.monotonic()
        os.killpg(process.pid, signal.SIGINT)
        out, err = process.communicate(timeout=10)
        self.assertLess(time.monotonic() - started, 5, "Ctrl+C во время learn должен прерывать его сразу")
        self.assertEqual(process.returncode, 130, out + err)
        self.assertIn("Прервано: proxy-domain изменён; запись отказов SOAX прервана.", err)
        self.assertNotIn("записан в автоматический список", out)
        self.assertEqual(self.listed(), "a.ru\ngosuslugi.ru\n")
        self.assertEqual(self.restarts(), 1)


class ProxyTrackersProbeTests(ShellCase):
    LISTS = ("ru-domain", "se-domain", "entry-domain", "proxy-domain")

    def setUp(self) -> None:
        super().setUp()
        self.lists = self.dir / "domain-policy"
        self.lists.mkdir()
        for name in self.LISTS:
            (self.lists / name).write_text("", encoding="utf-8")
        self.fake = self.dir / "proxy-domain"
        self.fake.write_text(
            "#!/usr/bin/env bash\n"
            f"dir={shlex.quote(str(self.lists))}\n"
            f"printf 'proxy-domain %s\\n' \"$*\" >>{shlex.quote(str(self.dir / 'refusals.log'))}\n"
            "case \"$1\" in\n"
            "  add) printf '%s\\n' \"$2\" >>\"$dir/proxy-domain\" ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        self.fake.chmod(0o755)
        self.data = self.dir / "proxy-trackers.txt"
        self.data.write_text("[ip-check]\n# x\n2ip.io\n[telemetry]\n# x\nmc.yandex.ru\n[max]\n# x\nmax.ru\n"
                             "[apps]\n# x\ngosuslugi.ru\nozon.ru\n[banks]\n# x\nvtb.ru\n[heavy]\n# x\nrutube.ru\n",
                             encoding="utf-8")

    def script(self, fallback: bool = True) -> Path:
        env = jinja2.Environment(trim_blocks=True, keep_trailing_newline=True, undefined=jinja2.StrictUndefined)  # noqa: S701
        env.filters["quote"] = lambda value: shlex.quote(str(value))
        env.filters["bool"] = lambda value: value if isinstance(value, bool) else str(value).lower() in ("true", "1")
        text = env.from_string(TRACKERS.read_text(encoding="utf-8")).render(
            awg_proxy_trackers_data_path=str(self.data), awg_domain_policy_dir=str(self.lists),
            entry_ru_proxy_disabled_flag=str(self.dir / "d"), entry_ru_proxy_manual_disabled_flag=str(self.dir / "m"),
            entry_ru_proxy_enabled=True, entry_ru_proxy_scope="selected",
            entry_proxy_refusals_script_path=str(self.program), entry_proxy_refusal_fallback_enabled=fallback)
        text = text.replace("[[ $EUID -eq 0 ]]", "true").replace("/usr/local/sbin/proxy-domain", str(self.fake))
        text = text.replace("/run/kalimera-proxy-trackers.lock", str(self.dir / "lock"))
        path = self.dir / "proxy-trackers"
        path.write_text(text, encoding="utf-8")
        return path

    def run_script(self, *arguments: str, fallback: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run([BASH, str(self.script(fallback)), *arguments], capture_output=True, text=True,
                              timeout=60, env={**os.environ, "LC_ALL": "C.UTF-8"})

    def proxied(self) -> list[str]:
        return (self.lists / "proxy-domain").read_text(encoding="utf-8").split()

    def test_apply_skips_refused_domains_with_the_reason(self) -> None:
        self.verdicts(REFUSED_GOV, ("www.ozon.ru", "refused", "silent", "silent", "ok", "нет ответа"))
        (self.lists / "proxy-domain").write_text("2ip.io\n", encoding="utf-8")
        result = self.run_script("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("gosuslugi.ru", self.proxied())
        self.assertNotIn("ozon.ru", self.proxied())
        self.assertIn("mc.yandex.ru", self.proxied())
        self.assertIn("  пропущен gosuslugi.ru: SOAX отказывает ему по своим правилам (SOCKS5 код 2 «запрещено "
                      "правилами»); через прокси сайт не откроется, без proxy-domain он идёт напрямую с ENTRY. "
                      "Проверить снова: proxy-trackers check", result.stdout)
        self.assertIn("  пропущен ozon.ru: через прокси соединение принимается, но сайт не отвечает; напрямую с "
                      "ENTRY отвечает. Проверить снова: proxy-trackers check", result.stdout)
        self.assertRegex(result.stdout, r"уже были там 1, пропущено 2\.")
        probes = [call for call in self.calls() if call.startswith("probe")]
        self.assertEqual(len(probes), 2)
        self.assertTrue(probes[0].startswith("probe --tsv --sites --progress "), probes[0])
        self.assertIn(" gosuslugi.ru ", probes[0] + " ")
        # Уже стоящие в proxy-domain тоже проверяются, кроме проверенных за неделю.
        self.assertEqual(probes[1], "probe --tsv --sites --progress --skip-checked 2ip.io")

    def test_already_listed_refused_domain_is_recorded(self) -> None:
        self.verdicts(REFUSED_GOV)
        (self.lists / "proxy-domain").write_text("gosuslugi.ru\n", encoding="utf-8")
        dry = self.run_script("apply", "--dry-run")
        self.assertIn("gosuslugi.ru: уже в proxy-domain, но SOAX отказывает: apply проверит его ещё раз и запишет "
                      "в автоматический список обхода (ru-proxy refused)", dry.stdout)
        self.assertNotIn("идёт напрямую", dry.stdout, "пробный запуск ничего не записывает и этого не обещает")
        self.assertFalse([call for call in self.calls() if call.startswith("learn")], "пробный запуск не пишет")
        result = self.run_script("apply")
        self.assertIn("learn gosuslugi.ru --source proxy-trackers --reason policy", self.calls())
        self.assertIn("  gosuslugi.ru: уже в proxy-domain, но SOAX отказывает\n  gosuslugi.ru и поддомены: записан в "
                      "автоматический список", result.stdout)
        (self.dir / "learn-refuse").write_text("RU-прокси выключен сторожем (fail-open)\n", encoding="utf-8")
        result = self.run_script("apply")
        self.assertIn("  gosuslugi.ru не записан в автоматический список: RU-прокси выключен сторожем (fail-open).\n"
                      "  пока SOAX отказывает, через прокси gosuslugi.ru не откроется; напрямую с ENTRY: "
                      "proxy-domain del gosuslugi.ru", result.stdout)

    def test_unknown_moves_with_one_note_and_no_check_skips(self) -> None:
        (self.dir / "probe-fails").write_text("", encoding="utf-8")
        result = self.run_script("apply", "--dry-run")
        self.assertIn("gosuslugi.ru: добавлен", result.stdout)
        self.assertIn("проверить через прокси не удалось для доменов: 5 (настройки входа sing-box в SOAX не "
                      "читаются)", result.stdout)
        before = len(self.calls())
        result = self.run_script("apply", "--no-check", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.calls()), before)
        self.assertEqual(self.run_script("remove", "--no-check").returncode, 2)

    def test_without_the_program_apply_works_as_before(self) -> None:
        self.verdicts(REFUSED_GOV)
        result = self.run_script("apply", fallback=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("gosuslugi.ru", self.proxied())
        self.assertEqual(self.calls(), [call for call in self.calls() if call.startswith("proxy-domain")])

    def test_check_shows_verdicts_and_overlaps(self) -> None:
        self.verdicts(REFUSED_GOV)
        (self.dir / "overlap").write_text("mc.yandex.ru\tyastatic.net\t192.0.2.44\n", encoding="utf-8")
        result = self.run_script("check", "--banks")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        row = next(line for line in lines if line.startswith("gosuslugi.ru "))
        self.assertEqual(row.split(None, 2)[1], "apps")
        self.assertIn("SOAX запрещает правилами", row)
        header = next(line for line in lines if line.startswith("ДОМЕН"))
        self.assertEqual(header.index("НАПРЯМУЮ"), row.index(row.split()[-1]))
        self.assertTrue(any(line.startswith("vtb.ru ") for line in lines), "--banks проверяет банки")
        self.assertIn("  mc.yandex.ru: адрес 192.0.2.44 общий с yastatic.net", result.stdout)
        self.assertEqual(self.proxied(), [], "check ничего не меняет")

    def test_list_marks_refused_domains(self) -> None:
        (self.dir / "entries").write_text("gosuslugi.ru\tsuffix\t\tpolicy\n", encoding="utf-8")
        (self.lists / "proxy-domain").write_text("gosuslugi.ru\n", encoding="utf-8")
        result = self.run_script("list")
        row = next(line for line in result.stdout.splitlines() if line.startswith("gosuslugi.ru "))
        self.assertIn("proxy-domain · SOAX отказывает: напрямую с ENTRY", row)
        self.assertIn("SOAX отказывает доменам: 1.", result.stdout)

    def both(self, domain: str, *fields: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
        return (domain, *fields), ("www." + domain, *fields)

    def test_check_summary_separates_refusal_no_answer_and_unchecked(self) -> None:
        # Живой случай 2026-12-08: все неудачи печатались одним «SOAX не ответил на проверку».
        stopped = "RU-прокси выключен (fail-open сторожа): проверка остановлена"
        self.verdicts(REFUSED_GOV, ("www.ozon.ru", "refused", "silent", "silent", "ok", "нет ответа"),
                      *self.both("max.ru", "unknown", "no-answer", "-", "-", "шлюз SOAX не ответил вовремя"),
                      *self.both("mc.yandex.ru", "unknown", "stopped", "-", "-", stopped),
                      *self.both("2ip.io", "down", "-", "silent", "silent", "сайт не отвечает"))
        result = self.run_script("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = {line.split()[0]: line for line in result.stdout.splitlines() if line and line.split()[0] in
                ("gosuslugi.ru", "ozon.ru", "max.ru", "mc.yandex.ru", "2ip.io")}
        self.assertIn("SOAX запрещает правилами", rows["gosuslugi.ru"])
        self.assertIn("нет ответа через прокси", rows["ozon.ru"])
        self.assertIn("SOAX не ответил", rows["max.ru"])
        self.assertIn("не проверено", rows["mc.yandex.ru"])
        self.assertIn("сайт не отвечает", rows["2ip.io"])
        self.assertIn("Итог проверки: работает через SOAX 0; SOAX отказывает 2 (правилами 1, нет ответа 1); SOAX не "
                      "ответил 1; не проверено 1; сайт не отвечает 1; имя не разрешается 0.", result.stdout)
        self.assertIn("SOAX не ответил на проверку доменов: 1 (после повтора). Повторите позже: proxy-trackers check",
                      result.stdout)
        self.assertIn(f"Не проверено: 1 ({stopped}). Повторите позже: proxy-trackers check", result.stdout)
        self.assertEqual([call for call in self.calls() if call.startswith("probe")],
                         ["probe --tsv --sites --progress 2ip.io mc.yandex.ru max.ru gosuslugi.ru ozon.ru"])

    def test_apply_does_not_probe_again_what_was_checked_or_listed(self) -> None:
        (self.lists / "proxy-domain").write_text("2ip.io\nozon.ru\n", encoding="utf-8")
        (self.dir / "recent").write_text("2ip.io\n", encoding="utf-8")
        (self.dir / "listed").write_text("ozon.ru\n", encoding="utf-8")
        self.verdicts(*self.both("max.ru", "unknown", "no-answer", "-", "-", "шлюз SOAX не ответил вовремя"))
        result = self.run_script("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("  ozon.ru: уже в proxy-domain, SOAX отказывает: уже идёт напрямую (ru-proxy refused)",
                      result.stdout)
        self.assertFalse([call for call in self.calls() if call.startswith("learn")])
        self.assertIn("Итог проверки: работает через SOAX 2; SOAX отказывает 0 (правилами 0, нет ответа 0); SOAX не "
                      "ответил 1; не проверено 0; сайт не отвечает 0; имя не разрешается 0; не проверялись снова "
                      "(проверены за неделю или уже в автоматическом списке) 2.", result.stdout)
        self.assertIn("  SOAX не ответил на проверку доменов: 1 (после повтора); если SOAX откажет, сайт сам пойдёт "
                      "напрямую (ru-proxy refused)", result.stdout)
        self.assertIn("max.ru", self.proxied(), "без ответа домен переносится, как раньше")

    def start(self, *arguments: str) -> subprocess.Popen:
        return subprocess.Popen([BASH, str(self.script()), *arguments], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, start_new_session=True,
                                env={**os.environ, "LC_ALL": "C.UTF-8"})

    def test_ctrl_c_during_the_probe_changes_nothing(self) -> None:
        (self.dir / "probe-sleep").write_text("10", encoding="utf-8")
        process = self.start("apply")
        time.sleep(1.0)
        os.killpg(process.pid, signal.SIGINT)
        out, err = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 130, out + err)
        self.assertIn("Прервано: списки не изменены.", err)
        self.assertEqual(self.proxied(), [])
        self.assertFalse([call for call in self.calls() if call.startswith("proxy-domain")])

    def test_ctrl_c_during_the_write_does_not_interrupt_it(self) -> None:
        self.fake.write_text(
            "#!/usr/bin/env bash\n"
            f"dir={shlex.quote(str(self.lists))}\n"
            f"log={shlex.quote(str(self.dir / 'refusals.log'))}\n"
            "printf 'proxy-domain %s\\n' \"$*\" >>\"$log\"\n"
            "case \"$1\" in\n"
            "  add) printf '%s\\n' \"$2\" >>\"$dir/proxy-domain\" ;;\n"
            "  sync) sleep 1.5; printf 'sync-done\\n' >>\"$log\" ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        process = self.start("apply", "--no-check")
        deadline = time.monotonic() + 10
        while "proxy-domain sync" not in self.calls() and time.monotonic() < deadline:
            time.sleep(0.05)
        os.killpg(process.pid, signal.SIGINT)
        out, err = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 0, out + err)
        self.assertIn("sync-done", self.calls(), "применение доведено до конца")
        self.assertIn("mc.yandex.ru", self.proxied())


# --- Содержимое списка трекеров ---


class TrackerListContentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = TRACKERS_DATA.read_text(encoding="utf-8")
        self.entries: list[tuple[str, str]] = []
        group = ""
        for raw in self.text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if line.startswith("["):
                group = line.strip("[]")
            elif line:
                self.entries.append((group, line))

    def test_gosuslugi_is_out_of_every_group_with_the_reason(self) -> None:
        self.assertNotIn("gosuslugi.ru", [domain for _group, domain in self.entries])
        apps = self.text[self.text.index("[apps]"):self.text.index("[banks]")]
        self.assertIn("gosuslugi.ru здесь нет: SOAX отказывает ему по своим правилам", apps)
        self.assertIn("2026-12-07", apps)

    def test_header_and_banks_explain_the_probe(self) -> None:
        header = self.text[:self.text.index("[ip-check]")]
        self.assertIn("proxy-trackers apply проверяет каждый домен через прокси", header)
        self.assertIn("DESTINATION_BLOCKED", header)
        banks = self.text[self.text.index("[banks]"):self.text.index("[heavy]")]
        self.assertIn("SOAX по умолчанию отказывает финансовым сервисам", banks)

    def test_new_telemetry_names(self) -> None:
        telemetry = [domain for group, domain in self.entries if group == "telemetry"]
        for name in ("metrika.yandex.net", "mc.yandex.net", "clck.yandex.net", "report.ap.yandex-net.ru",
                     "yandex-metrica.ru", "yandexmetrica.com", "webvisor.com", "webvisor.org", "admetrica.ru",
                     "adfox.ru", "yandexadexchange.net", "vk-analytics.ru", "mradx.net", "vk-portal.net"):
            self.assertIn(name, telemetry)
        domains = [domain for _group, domain in self.entries]
        self.assertEqual(len(domains), len(set(domains)))
        self.assertIn("r.mradx.net отдаёт и картинки, и видео рекламы VK", self.text)


# --- Сквозные проверки с настоящим sing-box ---


class HttpSite:
    """Простой HTTP-сервер: ответ 200 на любой запрос."""

    def __init__(self) -> None:
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(64)
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    @staticmethod
    def handle(client: socket.socket) -> None:
        with contextlib.suppress(OSError):
            client.settimeout(5)
            client.recv(65536)
            client.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            client.close()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.server.close()


def free_port() -> int:
    return closed_port()


def client_request(inbound: int, target_port: int, host: str, timeout: float = 5.0) -> bytes:
    """Клиент как приложение: через вход sing-box (mixed, тег ru-tun) запрос с Host."""
    sock = socket.create_connection(("127.0.0.1", inbound), timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        read_exact(sock, 2)
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", target_port))
        head = read_exact(sock, 4)
        if head[1] != 0:
            return b""
        read_exact(sock, 6)
        sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        with contextlib.suppress(OSError, socket.timeout):
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        return data
    except (OSError, EOFError):
        return b""
    finally:
        sock.close()


class RealSingBoxTests(Case):
    """Отказ SOAX -> запомнено -> sing-box перечитал rule-set -> повтор идёт напрямую."""

    def setUp(self) -> None:
        binaries = sing_box_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        super().setUp()
        self.binary = binaries[-1]
        self.site = HttpSite()
        self.addCleanup(self.site.close)
        self.alert = AlertServer()
        self.addCleanup(self.alert.close)
        self.gateway = FakeSocks(rules={f"127.0.0.1:{self.site.port}": "refuse"},
                                 suffix_refuse=("example.net",))
        self.addCleanup(self.gateway.close)
        self.inbound = free_port()
        self.api_port = free_port()
        self.cfg = self.config(api=f"127.0.0.1:{self.api_port}", sing_box_binary=self.binary,
                               control_host="127.0.0.1", control_port=self.alert.port)
        refusals.command_restore(self.cfg)
        self.healthy_watch()
        config = {
            "log": {"level": "debug", "output": "/dev/null", "timestamp": False},
            "inbounds": [{"type": "mixed", "tag": "ru-tun", "listen": "127.0.0.1", "listen_port": self.inbound}],
            "outbounds": [
                {"type": "socks", "tag": "ru-socks", "server": "127.0.0.1", "server_port": self.gateway.port,
                 "version": "5", "username": USERNAME, "password": PASSWORD},
                {"type": "direct", "tag": "ru-refused-direct"},
            ],
            "route": {"final": "ru-socks",
                      "rule_set": [{"type": "local", "tag": "ru-proxy-refused", "format": "source",
                                    "path": str(self.cfg.rule_set)}],
                      "rules": [{"inbound": ["ru-tun"], "action": "sniff"},
                                {"rule_set": ["ru-proxy-refused"], "outbound": "ru-refused-direct"}]},
            "experimental": {"clash_api": {"external_controller": self.cfg.api, "secret": SECRET}},
        }
        path = self.root / "sing-box.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        self.process = subprocess.Popen([self.binary, "run", "-c", str(path)], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop_process)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", self.api_port), timeout=0.2).close()
                break
            time.sleep(0.1)
        self.stop = threading.Event()

    def stop_process(self) -> None:
        self.process.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.process.wait(timeout=5)

    def run_service(self, prober) -> threading.Thread:
        detector = refusals.Detector(self.cfg, prober=prober)
        self.detector = detector
        thread = threading.Thread(target=refusals.command_run, args=(self.cfg, self.stop, detector, 0.5),
                                  daemon=True)
        with mock.patch("os.geteuid", return_value=0):
            thread.start()
            time.sleep(0.3)
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.stop.set)
        return thread

    def test_policy_refusal_goes_direct_on_retry(self) -> None:
        prober = functools.partial(refusals.probe_host, resolver=lambda _host: ["127.0.0.1"], timeout=1.0)
        self.run_service(prober)
        # Служба подключилась к потоку журнала.
        deadline = time.monotonic() + 5
        while not self.detector.stream_state["connected"] and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(0.5)
        first = client_request(self.inbound, self.site.port, "www.example.net")
        self.assertNotIn(b"200 OK", first, "первая попытка идёт в SOAX и получает отказ")
        failed_at = time.monotonic()
        answer = b""
        attempts = 0
        while time.monotonic() - failed_at < 10:
            attempts += 1
            answer = client_request(self.inbound, self.site.port, "www.example.net", timeout=2)
            if b"200 OK" in answer:
                break
            time.sleep(0.05)
        reaction = time.monotonic() - failed_at
        self.assertIn(b"200 OK", answer, "повтор пошёл напрямую")
        print(f"\n[замер] отказ SOAX -> повтор напрямую: {reaction:.2f} с, попыток: {attempts}", file=sys.stderr)
        self.assertLess(reaction, 5.0)
        # Домен целиком: по имени SOAX отказывает и example.net.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            names = [(e["name"], e["match"]) for e in self.entries()]
            if ("example.net", "suffix") in names:
                break
            time.sleep(0.1)
        self.assertEqual([(e["name"], e["match"]) for e in self.entries()], [("example.net", "suffix")])
        self.assertIn(b"200 OK", client_request(self.inbound, self.site.port, "chat.example.net"))
        # Другие сайты по-прежнему идут в прокси.
        self.assertNotIn(b"200 OK", client_request(self.inbound, self.site.port, "other.example.org"))

    def test_stuck_connection_is_closed_after_learning(self) -> None:
        # «Нет ответа»: SOAX принимает соединение и молчит. Служба видит его в
        # /connections, две проверки (здесь подставные; вторая через
        # CONFIRM_DELAY) и проверка SOAX после них подтверждают отказ, запись
        # попадает в rule-set, а зависшее соединение закрывается.
        silent_port = free_port()
        self.gateway.rules[f"127.0.0.1:{silent_port}"] = "silent"
        refusals.TLS_PORTS = frozenset({443, 8443, silent_port})
        self.addCleanup(setattr, refusals, "TLS_PORTS", frozenset({443, 8443}))
        verdicts = {"www.silent.example.org": {"verdict": "refused", "reason": "silent", "name_rep": 0,
                                               "ip_rep": 0, "proxy_tls": "silent", "direct_tls": "ok"}}

        def prober(login, host, port, timeout=None):  # noqa: ARG001
            if host == "127.0.0.1":
                return refusals.probe_host(login, host, port, timeout=1.0)
            result = {"host": host, "port": port, "verdict": "ok", "reason": "", "why": ""}
            result.update(verdicts.get(host, {}))
            return result

        self.run_service(prober)
        started = time.monotonic()
        results: list[tuple[float, bytes]] = []

        def hold() -> None:
            data = client_request(self.inbound, silent_port, "www.silent.example.org", timeout=25)
            results.append((time.monotonic() - started, data))

        threads = [threading.Thread(target=hold, daemon=True) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(len(results), 2)
        released = max(stamp for stamp, _data in results)
        print(f"\n[замер] «нет ответа» -> соединения закрыты: {released:.2f} с", file=sys.stderr)
        self.assertLess(released, 15, "клиент не ждал своих 25 с")
        self.assertEqual([(e["name"], e["reason"]) for e in self.entries()], [("www.silent.example.org", "silent")])
        # Клиент освобождается в ту же секунду, когда служба закрывает его соединение,
        # а счётчик она записывает после того, как закрыла все: читать его сразу -
        # значит читать раньше записи.
        deadline = time.monotonic() + 3
        while self.detector.counts["closed"] < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.detector.counts["closed"], 2, "служба закрыла оба зависших соединения")


class RealSingBoxRealityTests(unittest.TestCase):
    """REALITY: сайт из списка с российским адресом - напрямую с ENTRY, с зарубежным - через EXIT.

    Правила маршрута берутся из шаблона как есть; входы - mixed с тегами
    reality-in и ru-tun, «EXIT» - выход direct-exit.
    """

    def test_template_rules_route_refused_names_like_before_for_foreign_addresses(self) -> None:
        binaries = sing_box_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        port = free_port()
        servers = []
        for address in ("127.0.0.1", "127.0.0.2"):
            server = socket.socket()
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((address, port))
            server.listen(16)
            servers.append(server)
            self.addCleanup(server.close)

            def serve(server=server) -> None:
                while True:
                    try:
                        client, _ = server.accept()
                    except OSError:
                        return
                    threading.Thread(target=HttpSite.handle, args=(client,), daemon=True).start()

            threading.Thread(target=serve, daemon=True).start()
        documents = {"refused.json": {"version": 3, "rules": [{"domain_suffix": ["gov.example.org"]}]},
                     "ru.json": {"version": 1, "rules": []},
                     "zone.json": {"version": 1, "rules": [{"ip_cidr": ["127.0.0.1/32"]}]},
                     "se.json": {"version": 1, "rules": []},
                     "entry.json": {"version": 1, "rules": []}}
        for name, document in documents.items():
            (root / name).write_text(json.dumps(document), encoding="utf-8")
        rendered = render_config(entry_proxy_refusal_fallback_enabled=True,
                                 entry_proxy_refusals_rule_set_path=str(root / "refused.json"), **reality(root))
        rules = [rule for rule in rendered["route"]["rules"] if rule.get("inbound") != ["dns-in"]]
        reality_in, ru_tun, log = free_port(), free_port(), root / "sing-box.log"
        config = {
            "log": {"level": "debug", "output": str(log), "timestamp": False},
            "inbounds": [{"type": "mixed", "tag": "reality-in", "listen": "127.0.0.1", "listen_port": reality_in},
                         {"type": "mixed", "tag": "ru-tun", "listen": "127.0.0.1", "listen_port": ru_tun}],
            "outbounds": [{"type": "socks", "tag": "ru-socks", "server": "127.0.0.1", "server_port": closed_port(),
                           "version": "5"},
                          {"type": "direct", "tag": "ru-refused-direct"}, {"type": "direct", "tag": "direct-exit"},
                          {"type": "direct", "tag": "entry-list-direct"}],
            "route": {"final": "ru-socks", "rule_set": rendered["route"]["rule_set"], "rules": rules},
        }
        path = root / "config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        process = subprocess.Popen([binaries[-1], "run", "-c", str(path)], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait, 5)
        self.addCleanup(process.terminate)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", ru_tun), timeout=0.2).close()
                break
            time.sleep(0.1)

        def outbound(inbound: int, address: str, host: str) -> str:
            before = log.read_text(encoding="utf-8") if log.exists() else ""
            sock = socket.create_connection(("127.0.0.1", inbound), timeout=5)
            with contextlib.suppress(OSError, EOFError):
                sock.sendall(b"\x05\x01\x00")
                read_exact(sock, 2)
                sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(address) + struct.pack(">H", port))
                if read_exact(sock, 4)[1] == 0:
                    read_exact(sock, 6)
                    sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                    sock.recv(1000)
            sock.close()
            time.sleep(0.3)
            fresh = log.read_text(encoding="utf-8")[len(before):]
            found = {line.split("outbound/", 1)[1].split("]", 1)[0] + "]" for line in fresh.splitlines()
                     if "outbound/" in line}
            return ",".join(sorted(found))

        self.assertEqual(outbound(reality_in, "127.0.0.1", "www.gov.example.org"), "direct[ru-refused-direct]")
        self.assertEqual(outbound(reality_in, "127.0.0.2", "www.gov.example.org"), "direct[direct-exit]",
                         "зарубежный адрес сайта из списка идёт через EXIT, как раньше")
        self.assertEqual(outbound(reality_in, "127.0.0.1", "other.example.net"), "socks[ru-socks]")
        self.assertEqual(outbound(reality_in, "127.0.0.2", "other.example.net"), "direct[direct-exit]")
        self.assertEqual(outbound(ru_tun, "127.0.0.1", "www.gov.example.org"), "direct[ru-refused-direct]")
        self.assertEqual(outbound(ru_tun, "127.0.0.2", "other.example.net"), "socks[ru-socks]")


if __name__ == "__main__":
    unittest.main()
