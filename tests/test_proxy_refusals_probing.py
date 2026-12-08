"""Проверки доменов через SOAX не мешают живой сессии клиентов.

Живой случай 2026-12-08 (каскад YA): proxy-trackers apply проверял 84 домена
(около 170 имён) по восемь сразу через вход sing-box - постоянную сессию SOAX,
то есть один домашний узел, через который шли все клиенты. 57 доменов получили
«SOAX не ответил на проверку», сторож RU-прокси насчитал четыре сбоя подряд,
soax-auto сменил адрес и расширил правила до второго уровня. Потом
proxy-trackers check долго молчал и остановился только третьим Ctrl+C.

Здесь поддельный шлюз SOAX BusySocks считает одновременные сессии по имени
входа и «захлёбывается», как перегруженный домашний узел, когда у сессии
клиентов их больше предела. Проверяется: отдельный вход без сессии, общая
очередь проверок (не больше двух через SOAX, входом клиентов - одна),
уступка сторожу RU-прокси, самоограничение, повтор без ответа, Ctrl+C, ход
проверки, вывод и решения службы о входе. С KALIMERA_TEST_SING_BOX - то же
рядом с соединениями клиентов через настоящий sing-box.
"""

from __future__ import annotations

import collections
import contextlib
import fcntl
import functools
import io
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import test_proxy_refusals as base

refusals = base.refusals
USERNAME = base.USERNAME
PASSWORD = base.PASSWORD
RULES_USER = "country-ru-network-mob"
read_exact = base.read_exact


class BusySocks:
    """Шлюз SOAX, который захлёбывается, как перегруженный домашний узел.

    Принимает несколько имён входа с одним паролем (как пакет SOAX): session -
    постоянная сессия клиентов, остальные - входы без сессии. Считает
    одновременные сессии по имени (от CONNECT до закрытия сокета). Если у
    session их больше limit, новое соединение не получает ответа на CONNECT, как
    у перегруженного узла. Правила по назначению - как у FakeSocks: refuse,
    rep:N, silent, close, relay:ПОРТ; user_rules - свои правила для имени.
    stall_all - шлюз не отвечает ни на что; stall_first - первый CONNECT к
    этому имени не получает ответа, следующие - как обычно. reply_delay -
    ответ на CONNECT через столько секунд: сессия длится дольше GRACE, и
    одновременные проверки видны, даже если сайт отвечает мгновенно.

    Сессии одновременны, если перекрываются дольше GRACE: закрытое клиентом
    соединение шлюз замечает не мгновенно, а такое перекрытие - не нагрузка.
    """

    GRACE = 0.05

    def __init__(self, users=(USERNAME, RULES_USER), session: str = USERNAME, limit: int = 1,
                 rules: dict | None = None, user_rules: dict | None = None, stall_all: bool = False,
                 stall_first: tuple[str, ...] = (), reply_delay: float = 0.0) -> None:
        self.users = set(users)
        self.reply_delay = reply_delay
        self.session = session
        self.limit = limit
        self.rules = dict(rules or {})
        self.user_rules = dict(user_rules or {})
        self.stall_all = stall_all
        self.stall_first = set(stall_first)
        self.seen_first: set[str] = set()
        self.lock = threading.Lock()
        self.active: collections.Counter = collections.Counter()
        self.total = 0
        self.sessions: list[list] = []
        self.connects: list[tuple[float, str, str, int]] = []
        self.auth: list[tuple[str, bool]] = []
        self.accepted = 0
        self.stalls = 0
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(128)
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.server.close()

    def serve(self) -> None:
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    @staticmethod
    def hold(client: socket.socket) -> None:
        """Молчать, пока клиент не закроет соединение."""
        client.settimeout(30)
        with contextlib.suppress(OSError):
            while client.recv(65536):
                pass

    def peak(self, user: str | None = None) -> int:
        """Наибольшее число одновременных сессий имени (или всех)."""
        with self.lock:
            sessions = [list(item) for item in self.sessions if user is None or item[0] == user]
        now = time.monotonic()
        events = []
        for _name, start, end in sessions:
            end = now if end is None else end
            events += [(start, 1), (max(start, end - self.GRACE), -1)]
        peak = current = 0
        # При равном времени начало раньше конца: короткая сессия считается хотя бы одна.
        for _stamp, step in sorted(events, key=lambda item: (item[0], -item[1])):
            current += step
            peak = max(peak, current)
        return peak

    @property
    def max_active(self) -> collections.Counter:
        with self.lock:
            users = {item[0] for item in self.sessions}
        return collections.Counter({user: self.peak(user) for user in users})

    @property
    def max_total(self) -> int:
        return self.peak()

    def action(self, user: str, host: str, port: int) -> str:
        for rules in (self.user_rules.get(user, {}), self.rules):
            for key in (f"{host}:{port}", host):
                if key in rules:
                    return rules[key]
        return f"relay:{port}"

    def handle(self, client: socket.socket) -> None:
        counted = None
        target = None
        try:
            with self.lock:
                self.accepted += 1
            if self.stall_all:
                self.hold(client)
                return
            _version, count = read_exact(client, 2)
            read_exact(client, count)
            client.sendall(b"\x05\x02")
            _v, size = read_exact(client, 2)
            user = read_exact(client, size).decode()
            password = read_exact(client, read_exact(client, 1)[0]).decode()
            accepted = user in self.users and password == PASSWORD
            with self.lock:
                self.auth.append((user, accepted))
            if not accepted:
                client.sendall(b"\x01\x01")
                return
            client.sendall(b"\x01\x00")
            _v, _cmd, _r, kind = read_exact(client, 4)
            if kind == 1:
                host = socket.inet_ntoa(read_exact(client, 4))
            else:
                host = read_exact(client, read_exact(client, 1)[0]).decode()
            port = struct.unpack(">H", read_exact(client, 2))[0]
            with self.lock:
                self.connects.append((time.monotonic(), user, host, port))
                self.active[user] += 1
                self.total += 1
                counted = [user, time.monotonic(), None]
                self.sessions.append(counted)
                overloaded = user == self.session and self.active[user] > self.limit
                once = host in self.stall_first and host not in self.seen_first
                if once:
                    self.seen_first.add(host)
            if overloaded:
                # Закрытие прежней сессии могло ещё не дойти: перегрузка - если она держится.
                time.sleep(self.GRACE)
                with self.lock:
                    overloaded = self.active[user] > self.limit
                    if overloaded:
                        self.stalls += 1
            if overloaded or once:
                self.hold(client)
                return
            action = self.action(user, host, port)
            if self.reply_delay:
                time.sleep(self.reply_delay)
            if action == "refuse":
                client.sendall(b"\x05\x02\x00\x01" + b"\0" * 6)
                return
            if action.startswith("rep:"):
                client.sendall(b"\x05" + bytes([int(action[4:])]) + b"\x00\x01" + b"\0" * 6)
                return
            client.sendall(b"\x05\x00\x00\x01" + b"\0" * 6)
            if action == "silent":
                self.hold(client)
                return
            if action == "close":
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            target = socket.create_connection(("127.0.0.1", int(action.split(":", 1)[1])), timeout=5)
            # Сессия кончается, когда клиент закрыл соединение: ответ сайта
            # пересылает отдельный поток, данные клиента - этот.
            threading.Thread(target=base.pipe, args=(target, client), daemon=True).start()
            base.pipe(client, target)
        except (OSError, EOFError, ValueError, UnicodeDecodeError):
            pass
        finally:
            if counted:
                with self.lock:
                    counted[2] = time.monotonic()
                    self.active[counted[0]] -= 1
                    self.total -= 1
            for sock in (target, client):
                if sock is not None:
                    with contextlib.suppress(OSError):
                        sock.close()

    def hosts_of(self, user: str) -> set[str]:
        return {host for _stamp, name, host, _port in self.connects if name == user}


class FakeTty(io.StringIO):
    def isatty(self) -> bool:
        return True


def sites_of(results: list[dict]) -> dict[str, dict]:
    """Итог по сайту (имя и www.) из результатов проверки."""
    groups: dict[str, list[dict]] = {}
    for result in results:
        groups.setdefault(result["host"].removeprefix("www."), []).append(result)
    return {site: refusals.combine(items) for site, items in groups.items()}


class ProbingCase(base.Case):
    def setUp(self) -> None:
        super().setUp()
        self.site = base.AlertServer()
        self.addCleanup(self.site.close)
        self.silent_hosts: set[str] = set()

    def busy(self, **kwargs: object) -> BusySocks:
        gateway = BusySocks(**kwargs)
        self.addCleanup(gateway.close)
        return gateway

    def resolve(self, host: str, timeout: float = 5.0) -> list[str]:  # noqa: ARG002
        return ["127.0.0.2"] if host in self.silent_hosts else ["127.0.0.1"]

    def prober(self, timeout: float = 0.5):
        return functools.partial(refusals.probe_host, resolver=self.resolve, direct=lambda *_args: "ok",
                                 timeout=timeout)

    def rules_config(self, **extra: object):
        return self.config(probe_rules=RULES_USER, soax_servers=["127.0.0.1"], control_host="127.0.0.1",
                           control_port=self.site.port, **extra)

    def run_sites(self, names: list[str], prober=None, **kwargs: object) -> tuple[list[dict], object]:
        hosts, groups = refusals.plan_sites(names)
        run = refusals.ProbeRun(self.cfg, hosts, self.site.port, prober or self.prober(), groups=groups, **kwargs)
        return run.run(), run


# --- Отдельный вход и общая очередь ---


SITES = [f"ok{index}.example.org" for index in range(7)] + [f"refused{index}.example.org" for index in range(3)] + \
    ["silent0.example.org"]
EXPECTED = {**{f"ok{index}.example.org": ("ok", "") for index in range(7)},
            **{f"refused{index}.example.org": ("refused", "policy") for index in range(3)},
            "silent0.example.org": ("refused", "silent")}
REFUSE_RULES = {**{f"refused{index}.example.org": "refuse" for index in range(3)},
                **{f"www.refused{index}.example.org": "refuse" for index in range(3)}, "127.0.0.2": "silent"}


class LoginAndQueueTests(ProbingCase):
    def setUp(self) -> None:
        super().setUp()
        self.silent_hosts = {"silent0.example.org", "www.silent0.example.org"}

    def verdicts(self, results: list[dict]) -> dict[str, tuple[str, str]]:
        return {site: (result["verdict"], result.get("reason") if result["verdict"] == "refused" else "")
                for site, result in sites_of(results).items()}

    def test_client_login_alone_never_puts_two_probes_on_the_node(self) -> None:
        # Отдельного входа нет: проверки идут входом клиентов, по одной и с паузой.
        gateway = self.busy(limit=1, rules=REFUSE_RULES)
        self.write_login(gateway.port)
        with mock.patch.object(refusals, "PROBE_SPACING_LIVE", 0.1):
            results, run = self.run_sites(SITES)
        self.assertEqual(self.verdicts(results), EXPECTED)
        self.assertEqual(run.kind, "live")
        self.assertEqual(gateway.max_active[USERNAME], 1)
        self.assertEqual(gateway.stalls, 0)
        self.assertEqual(gateway.hosts_of(RULES_USER), set())
        # Пауза между проверками на месте очереди входа клиентов.
        firsts: dict[str, float] = {}
        for stamp, _user, host, _port in gateway.connects:
            firsts.setdefault(host, stamp)
        starts = sorted(stamp for host, stamp in firsts.items() if not host.startswith("127."))
        self.assertGreaterEqual(min(b - a for a, b in zip(starts, starts[1:])), 0.09)

    def test_separate_login_never_touches_the_client_node_except_to_confirm_silence(self) -> None:
        gateway = self.busy(limit=1, rules=REFUSE_RULES)
        self.write_login(gateway.port)
        self.cfg = self.rules_config()
        results, run = self.run_sites(SITES)
        self.assertEqual(self.verdicts(results), EXPECTED)
        self.assertEqual(run.kind, "rules")
        # Входом клиентов - только подтверждение «нет ответа через прокси».
        self.assertEqual(gateway.hosts_of(USERNAME), {"silent0.example.org", "www.silent0.example.org", "127.0.0.2"})
        self.assertLessEqual(gateway.max_total, 2)
        self.assertEqual(gateway.max_active[USERNAME], 1)
        self.assertEqual(gateway.stalls, 0)
        cached = json.loads(self.cfg.path(refusals.PROBE_LOGIN_NAME).read_text(encoding="utf-8"))
        self.assertEqual((cached["ok"], cached["ttl"]), (True, refusals.RULES_LOGIN_TTL))
        self.assertNotIn(PASSWORD, json.dumps(cached))
        silent = [result for result in results if result["host"] == "www.silent0.example.org"][0]
        self.assertEqual(silent["login"], "live")

    def test_rejected_separate_login_falls_back_and_is_remembered(self) -> None:
        gateway = self.busy(users=(USERNAME,), limit=1)
        self.write_login(gateway.port)
        self.cfg = self.rules_config()
        results, run = self.run_sites(["a.example.org", "b.example.org"])
        self.assertEqual({result["verdict"] for result in results}, {"ok"})
        self.assertEqual(run.kind, "live")
        self.assertIn("SOAX не принял отдельный вход", run.plan["why"])
        self.assertEqual(gateway.max_active[USERNAME], 1)
        cached = json.loads(self.cfg.path(refusals.PROBE_LOGIN_NAME).read_text(encoding="utf-8"))
        self.assertEqual((cached["ok"], cached["ttl"]), (False, refusals.RULES_BAD_TTL))
        attempts = [user for user, _ok in gateway.auth if user == RULES_USER]
        self.assertEqual(len(attempts), 1)
        self.run_sites(["c.example.org"])
        self.assertEqual(len([user for user, _ok in gateway.auth if user == RULES_USER]), 1, "в пределах часа не повторяется")
        later = time.time() + refusals.RULES_BAD_TTL + 10
        self.run_sites(["d.example.org"], clock=lambda: later)
        self.assertEqual(len([user for user, _ok in gateway.auth if user == RULES_USER]), 2, "через час - снова")

    def test_separate_login_without_a_node_falls_back(self) -> None:
        # Вход принят, но узла по его правилам нет (код SOCKS5 не 0 на проверочном адресе).
        gateway = self.busy(limit=1, user_rules={RULES_USER: {"127.0.0.1": "rep:1"}})
        self.write_login(gateway.port)
        self.cfg = self.rules_config()
        results, run = self.run_sites(["a.example.org"])
        self.assertEqual(run.kind, "live")
        self.assertIn("не прошёл проверку 127.0.0.1", run.plan["why"])
        self.assertEqual({result["verdict"] for result in results}, {"ok"})
        cached = json.loads(self.cfg.path(refusals.PROBE_LOGIN_NAME).read_text(encoding="utf-8"))
        self.assertEqual((cached["ok"], cached["ttl"]), (False, refusals.RULES_BAD_TTL))

    def test_separate_login_rejected_mid_run_switches_to_the_client_login(self) -> None:
        # Проверка входа прошла раньше (запомнена), а теперь SOAX его не принимает.
        gateway = self.busy(users=(USERNAME,), limit=1)
        self.write_login(gateway.port)
        self.cfg = self.rules_config()
        rules = dict(refusals.read_login(self.cfg), username=RULES_USER)
        refusals.remember_rules_login(self.cfg, rules, True, "", refusals.RULES_LOGIN_TTL, time.time())
        results, run = self.run_sites(["a.example.org", "b.example.org", "c.example.org"])
        self.assertEqual({result["verdict"] for result in results}, {"ok"})
        self.assertEqual(run.kind, "live")
        self.assertEqual(gateway.max_active[USERNAME], 1)
        cached = json.loads(self.cfg.path(refusals.PROBE_LOGIN_NAME).read_text(encoding="utf-8"))
        self.assertFalse(cached["ok"])

    def test_two_processes_share_the_queue(self) -> None:
        # Команда в отдельном процессе (отдельным входом) и служба (обоими входами)
        # одновременно: через SOAX не больше двух соединений, на узле клиентов - одно.
        # Ответ на CONNECT через 0.1 с: каждая проверка держит соединение заметно
        # дольше GRACE, так что лишнее место очереди стало бы видно.
        gateway = self.busy(limit=1, reply_delay=0.1)
        self.write_login(gateway.port)
        document = self.config_document(probe_rules=RULES_USER, soax_servers=["127.0.0.1"],
                                        control_host="127.0.0.1", control_port=self.site.port)
        config_path = self.root / "config.json"
        config_path.write_text(json.dumps(document), encoding="utf-8")
        self.cfg = refusals.Config(document)
        code = (
            "import importlib.util, os, sys\n"
            "from pathlib import Path\n"
            f"spec = importlib.util.spec_from_file_location('r', {str(base.PROGRAM)!r})\n"
            "m = importlib.util.module_from_spec(spec); sys.modules['r'] = m; spec.loader.exec_module(m)\n"
            "m.system_resolve = lambda host, timeout=5.0: ['127.0.0.1']\n"
            "m.direct_tls = lambda *args, **kwargs: 'ok'\n"
            "m.PROBE_SPACING_LIVE = m.PROBE_SPACING_RULES = 0.02\n"
            "os.geteuid = lambda: 0\n"
            f"sys.exit(m.main(['probe', '--tsv', '--sites', '--port', '{self.site.port}'] + sys.argv[1:], "
            f"config_path=Path({str(config_path)!r})))\n"
        )
        names = [f"cli{index}.example.org" for index in range(8)]
        process = subprocess.Popen([sys.executable, "-c", code, *names], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        detector = refusals.Detector(self.cfg, api=base.FakeApi(), prober=self.prober())
        self.addCleanup(detector.pool.shutdown, wait=True)
        spacing = mock.patch.multiple(refusals, PROBE_SPACING_LIVE=0.02, PROBE_SPACING_RULES=0.02)
        spacing.start()
        self.addCleanup(spacing.stop)
        for index in range(6):
            detector.submit_group(("list", f"d{index}"), [f"d{index}.example.org", f"www.d{index}.example.org"],
                                  self.site.port, kind="live" if index % 2 else "rules")
        events = [detector.events.get(timeout=60) for _index in range(6)]
        out, err = process.communicate(timeout=60)
        self.assertEqual(process.returncode, 0, err)
        self.assertEqual(len(out.splitlines()), 16)
        self.assertTrue(all(line.split("\t")[1] == "ok" for line in out.splitlines()), out)
        self.assertTrue(all(result["verdict"] == "ok" for event in events for result in event[2]), events)
        self.assertEqual(gateway.max_total, 2, "оба места очереди заняты, третьего соединения нет")
        self.assertEqual(gateway.max_active[USERNAME], 1)
        self.assertEqual(gateway.stalls, 0)


class LoginCheckTests(ProbingCase):
    """Проверка отдельного входа на checker.soax.com: что запоминается и на сколько."""

    def cached(self) -> dict:
        return json.loads(self.cfg.path(refusals.PROBE_LOGIN_NAME).read_text(encoding="utf-8"))

    def test_transient_node_failure_is_remembered_for_minutes_not_an_hour(self) -> None:
        # Случайный узел пула промолчал или оборвал TLS - это не ответ о входе:
        # 5 минут, а не час. Код 2 и другой код SOCKS5 - ответ: час.
        for action, ttl in (("silent", refusals.RULES_SHAKY_TTL), ("close", refusals.RULES_SHAKY_TTL),
                            ("refuse", refusals.RULES_BAD_TTL), ("rep:1", refusals.RULES_BAD_TTL)):
            with self.subTest(action=action):
                self.cfg.path(refusals.PROBE_LOGIN_NAME).unlink(missing_ok=True)
                gateway = self.busy(limit=1, user_rules={RULES_USER: {"127.0.0.1": action}})
                self.write_login(gateway.port)
                self.cfg = self.rules_config()
                results, run = self.run_sites(["a.example.org"])
                self.assertEqual(run.kind, "live")
                self.assertEqual({result["verdict"] for result in results}, {"ok"})
                cached = self.cached()
                self.assertEqual((cached["ok"], cached["ttl"]), (False, ttl), cached)
                if ttl == refusals.RULES_SHAKY_TTL:
                    self.assertIn("шлюз SOAX не ответил на проверку отдельного входа", cached["why"])

    def test_busy_queue_is_not_remembered(self) -> None:
        # Служба не дождалась места в очереди: проверки не было, запоминать нечего.
        gateway = self.busy(limit=1)
        self.write_login(gateway.port)
        self.cfg = self.rules_config()
        refusals.ensure_state_dir(self.cfg)
        held = []
        for index in range(refusals.PROBE_SLOTS):
            descriptor = os.open(self.cfg.path(f"probe-slot.{index}"), os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(descriptor)
        candidate = dict(refusals.read_login(self.cfg), username=RULES_USER)
        try:
            gate = refusals.ProbeGate(self.cfg, wait_limit=0.2)
            ok, why = refusals.rules_login_state(self.cfg, candidate, self.prober(), gate)
        finally:
            for descriptor in held:
                os.close(descriptor)
        self.assertFalse(ok)
        self.assertIn("очередь проверок SOAX занята", why)
        self.assertFalse(self.cfg.path(refusals.PROBE_LOGIN_NAME).exists())
        self.assertEqual(gateway.accepted, 0)
        # Место освободилось - вход проверяется и принимается.
        ok, _why = refusals.rules_login_state(self.cfg, candidate, self.prober(), refusals.ProbeGate(self.cfg, 1))
        self.assertTrue(ok)

    def test_interrupt_during_the_login_check_is_not_swallowed(self) -> None:
        self.write_login(1)
        self.cfg = self.rules_config()
        calls: list[str] = []

        def prober(login, host, port, timeout=None):  # noqa: ARG001
            calls.append(host)
            raise refusals.ProbeInterrupted(signal.SIGHUP)

        hosts, groups = refusals.plan_sites(["a.example.org"])
        run = refusals.ProbeRun(self.cfg, hosts, 443, prober, groups=groups)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(refusals.ProbeInterrupted) as caught:
            run.run()
        self.assertEqual(caught.exception.signum, signal.SIGHUP)
        self.assertEqual(calls, ["127.0.0.1"], "после сигнала - ни одной проверки сайта")
        self.assertFalse(self.cfg.path(refusals.PROBE_LOGIN_NAME).exists())

    def test_sighup_or_sigterm_during_the_login_check_ends_the_command(self) -> None:
        # Живой путь: SSH оборвался (SIGHUP) или процесс останавливают (SIGTERM),
        # пока идёт проверка отдельного входа. Команда завершается этим сигналом,
        # не продолжает проверку входом клиентов и не запоминает вход как «не принят».
        for signum in (signal.SIGHUP, signal.SIGTERM):
            with self.subTest(signal=signum.name):
                self.cfg.path(refusals.PROBE_LOGIN_NAME).unlink(missing_ok=True)
                gateway = self.busy(limit=1, user_rules={RULES_USER: {"127.0.0.1": "silent"}})
                self.write_login(gateway.port)
                document = self.config_document(probe_rules=RULES_USER, soax_servers=["127.0.0.1"],
                                                control_host="127.0.0.1", control_port=self.site.port)
                config_path = self.root / "config.json"
                config_path.write_text(json.dumps(document), encoding="utf-8")
                self.cfg = refusals.Config(document)
                code = (
                    "import importlib.util, os, sys\n"
                    "from pathlib import Path\n"
                    f"spec = importlib.util.spec_from_file_location('r', {str(base.PROGRAM)!r})\n"
                    "m = importlib.util.module_from_spec(spec); sys.modules['r'] = m; spec.loader.exec_module(m)\n"
                    "m.system_resolve = lambda host, timeout=5.0: ['127.0.0.1']\n"
                    "m.direct_tls = lambda *args, **kwargs: 'ok'\n"
                    "os.geteuid = lambda: 0\n"
                    f"sys.exit(m.main(['probe', '--tsv', '--sites', '--port', '{self.site.port}'] + sys.argv[1:], "
                    f"config_path=Path({str(config_path)!r})))\n"
                )
                process = subprocess.Popen([sys.executable, "-c", code, "a.example.org", "b.example.org"],
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                self.addCleanup(lambda process=process: process.poll() is not None or process.kill())
                deadline = time.monotonic() + 15
                while "127.0.0.1" not in gateway.hosts_of(RULES_USER):
                    self.assertLess(time.monotonic(), deadline, "проверка отдельного входа не началась")
                    self.assertIsNone(process.poll(), "команда завершилась раньше проверки входа")
                    time.sleep(0.02)
                time.sleep(0.2)
                process.send_signal(signum)
                stopped = time.monotonic()
                out, err = process.communicate(timeout=10)
                self.assertLess(time.monotonic() - stopped, 1.5)
                self.assertEqual(process.returncode, -signum, err)
                self.assertEqual(out, "")
                self.assertNotIn("Traceback", err)
                self.assertEqual(gateway.hosts_of(USERNAME), set(), "вход клиентов не тронут")
                self.assertFalse(self.cfg.path(refusals.PROBE_LOGIN_NAME).exists(), "отдельный вход не помечен")

    def test_unconfirmed_silence_from_the_separate_login_is_not_a_refusal(self) -> None:
        # «Через прокси сайт молчит» случайного узла подтверждается входом клиентов.
        # Если команда остановилась до подтверждения, это не отказ.
        self.silent_hosts = {"silent0.example.org", "www.silent0.example.org"}
        gateway = self.busy(limit=1, rules=REFUSE_RULES)
        self.write_login(gateway.port)
        self.cfg = self.rules_config()
        inner = self.prober()
        done: list[str] = []

        def prober(login, host, port, gate=None, kind="live", **extra):
            result = inner(login, host, port, gate=gate, kind=kind, **extra)
            if host != "127.0.0.1":
                done.append(host)
                if len(done) == 4:
                    # Основной проход кончился: RU-прокси выключили до подтверждения.
                    (self.root / "proxy.manual-off").write_text("", encoding="utf-8")
            return result

        results, run = self.run_sites(["ok0.example.org", "silent0.example.org"], prober=prober)
        self.assertIn("выключен вручную", run.stopped)
        by_host = {result["host"]: result for result in results}
        for host in ("silent0.example.org", "www.silent0.example.org"):
            with self.subTest(host=host):
                self.assertEqual((by_host[host]["verdict"], by_host[host]["reason"]), ("unknown", "no-answer"))
                self.assertIn("входом клиентов не проверен", by_host[host]["why"])
        self.assertEqual(by_host["ok0.example.org"]["verdict"], "ok")
        self.assertEqual(gateway.hosts_of(USERNAME), set(), "узел клиентов не тронут")


class DerivationTests(base.Case):
    def derive(self, username: str, server: str = "proxy.soax.com", **extra: object) -> str:
        cfg = self.config(**extra)
        return refusals.derive_rules_username(cfg, username, server)[0]

    def test_rules_only_username_of_the_same_package(self) -> None:
        self.assertEqual(self.derive("stateful-kw1", probe_rules=RULES_USER), RULES_USER)
        self.assertEqual(self.derive("stateful-kw1"), "")
        self.assertEqual(self.derive("country-ru-region-moscow-session-ab12-rotate-timed_5m-onerror-replace-"
                                     "prefer-lookalike"), "country-ru-region-moscow")
        self.assertEqual(self.derive("country-ru-bind-node-session-a1"), "country-ru")
        self.assertEqual(self.derive("country-ru-network-mob"), "country-ru-network-mob", "уже без сессии")
        # Прежняя платформа SOAX.
        self.assertEqual(self.derive("package-1-country-ru-sessionid-abc-sessionlength-300"), "package-1-country-ru")
        for username in ("country-ru-weird-x", "country-ru-region", "region-moscow", "", "Country-RU",
                         "country-ru-country-us", "user123"):
            with self.subTest(username=username):
                self.assertEqual(self.derive(username), "")
        self.assertEqual(self.derive("country-ru", server="gw.example.net"), "", "не шлюз SOAX")

    def test_settings(self) -> None:
        self.assertEqual(self.config(probe_rules="country-ru-network-mob").probe_rules, "country-ru-network-mob")
        for bad in ("country ru", "x" * 129, "Country-RU", "-x", 5):
            with self.subTest(bad=bad):
                self.assertEqual(self.config(probe_rules=bad).probe_rules, "")
        self.assertEqual(self.config(probe_login="session").probe_login, "session")
        self.assertEqual(self.config(probe_login="other").probe_login, "auto")
        self.assertEqual(self.config().soax_servers, ("proxy.soax.com",))
        self.assertEqual(self.config(soax_servers=["Proxy.SOAX.com.", "bad name"]).soax_servers, ("proxy.soax.com",))

    def test_session_switch_keeps_the_client_login(self) -> None:
        self.write_login(1)
        cfg = self.config(probe_rules=RULES_USER, soax_servers=["127.0.0.1"], probe_login="session")
        plan = refusals.probe_logins(cfg, prober=lambda *_args, **_kwargs: self.fail("проверки входа нет"))
        self.assertIsNone(plan["rules"])
        self.assertIn("session", plan["why"])


# --- Сторож, самоограничение, повтор ---


def counting_prober(calls: list, hook=None, delay: float = 0.02):
    def prober(login, host, port, timeout=None):  # noqa: ARG001
        calls.append((time.monotonic(), host))
        if hook is not None:
            hook(len(calls))
        time.sleep(delay)
        return {"host": host, "port": port, "verdict": "ok", "reason": "", "why": "через прокси сайт отвечает"}

    return prober


class WatchdogGateTests(ProbingCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_login(1)
        self.failure = self.watch / "failure.count"
        self.names = [f"s{index}.example.org" for index in range(5)]

    def failing(self, count: str = "1") -> None:
        self.failure.write_text(count + "\n", encoding="utf-8")

    def test_short_failure_pauses_and_continues(self) -> None:
        calls: list = []

        def hook(count: int) -> None:
            if count == 3:
                self.failing()
                threading.Timer(0.3, lambda: self.failing("0")).start()

        results, run = self.run_sites(self.names, prober=counting_prober(calls, hook))
        self.assertEqual({result["verdict"] for result in results}, {"ok"})
        self.assertEqual(run.stopped, "")
        self.assertEqual(len(calls), 10)
        gap = calls[3][0] - calls[2][0]
        self.assertGreaterEqual(gap, 0.2, "пауза, пока сторож видит сбои")

    def test_long_failure_stops_without_further_connections(self) -> None:
        calls: list = []
        results, run = self.run_sites(self.names, prober=counting_prober(calls, lambda count: count == 3 and
                                                                           self.failing("4")))
        self.assertEqual(len(calls), 3)
        self.assertIn("сторож RU-прокси видит сбои: проверка остановлена, чтобы не мешать клиентам", run.stopped)
        stopped = [result for result in results if result["verdict"] == "unknown"]
        self.assertEqual(len(stopped), 7)
        self.assertEqual({result["reason"] for result in stopped}, {"stopped"})

    def test_proxy_off_means_no_connections_at_all(self) -> None:
        for flag, phrase in (("proxy.disabled", "fail-open"), ("proxy.manual-off", "выключен вручную")):
            with self.subTest(flag=flag):
                (self.root / flag).write_text("", encoding="utf-8")
                calls: list = []
                results, run = self.run_sites(self.names, prober=counting_prober(calls))
                self.assertEqual(calls, [])
                self.assertIn(phrase, run.stopped)
                self.assertEqual({(result["verdict"], result["reason"]) for result in results}, {("unknown", "stopped")})
                (self.root / flag).unlink()

    def test_stale_watchdog_file_does_not_block(self) -> None:
        self.failing("5")
        os.utime(self.failure, (1, 1))
        calls: list = []
        results, _run = self.run_sites(self.names, prober=counting_prober(calls))
        self.assertEqual(len(calls), 10)


class SelfThrottleTests(ProbingCase):
    def test_silent_gateway_gets_at_most_six_connections(self) -> None:
        gateway = self.busy(stall_all=True)
        self.write_login(gateway.port)
        names = [f"s{index}.example.org" for index in range(10)]
        started = time.monotonic()
        with mock.patch.object(refusals, "SOCKS_TIMEOUT", 0.2):
            results, run = self.run_sites(names)
        self.assertLessEqual(gateway.accepted, 6)
        self.assertEqual(run.stopped, "SOAX перестал отвечать: проверка остановлена")
        self.assertEqual({result["verdict"] for result in results}, {"unknown"})
        self.assertEqual({result["reason"] for result in results}, {"no-answer", "stopped"})
        self.assertLess(time.monotonic() - started, 10)
        time.sleep(0.3)
        self.assertLessEqual(gateway.accepted, 6, "после остановки - ни одного соединения")

    def test_no_answer_is_retried_once_after_a_pause(self) -> None:
        gateway = self.busy(stall_first=("flaky.example.org",))
        self.write_login(gateway.port)
        with mock.patch.object(refusals, "SOCKS_TIMEOUT", 0.2):
            results, run = self.run_sites(["flaky.example.org", "fine.example.org"])
        by_host = {result["host"]: result for result in results}
        self.assertEqual(by_host["flaky.example.org"]["verdict"], "ok")
        stamps = [stamp for stamp, _user, host, _port in gateway.connects if host == "flaky.example.org"]
        self.assertEqual(len(stamps), 2)
        self.assertGreaterEqual(stamps[1] - stamps[0], refusals.RETRY_PAUSE + 0.2)
        self.assertEqual(run.notes, [])

    def test_too_many_no_answers_are_not_retried(self) -> None:
        gateway = self.busy(stall_first=("a.example.org", "b.example.org"))
        self.write_login(gateway.port)
        with mock.patch.object(refusals, "SOCKS_TIMEOUT", 0.2), mock.patch.object(refusals, "RETRY_MAX", 1):
            results, run = self.run_sites(["a.example.org", "b.example.org"])
        by_host = {result["host"]: result for result in results}
        self.assertEqual((by_host["a.example.org"]["verdict"], by_host["a.example.org"]["reason"]),
                         ("unknown", "no-answer"))
        self.assertIn("повтор не делался", run.notes[0])
        self.assertEqual(len([1 for _s, _u, host, _p in gateway.connects if host == "a.example.org"]), 1)

    def test_rejected_client_login_stops_after_one_connection(self) -> None:
        gateway = self.busy(users=("someone-else",))
        self.write_login(gateway.port)
        results, run = self.run_sites(["a.example.org", "b.example.org", "c.example.org"])
        self.assertEqual(len(gateway.auth), 1)
        self.assertEqual({(result["verdict"], result["reason"]) for result in results}, {("unknown", "login")})
        self.assertIn("SOAX не принял имя или пароль", run.stopped)


# --- Ctrl+C, ход проверки, вывод ---


class InterruptTests(ProbingCase):
    def test_first_ctrl_c_stops_at_once_and_leaves_nothing_behind(self) -> None:
        gateway = self.busy(rules={"127.0.0.1": "silent"}, limit=5)
        self.write_login(gateway.port)
        config_path = self.root / "config.json"
        config_path.write_text(json.dumps(self.config_document()), encoding="utf-8")
        code = (
            "import importlib.util, os, sys\n"
            "from pathlib import Path\n"
            f"spec = importlib.util.spec_from_file_location('r', {str(base.PROGRAM)!r})\n"
            "m = importlib.util.module_from_spec(spec); sys.modules['r'] = m; spec.loader.exec_module(m)\n"
            "m.system_resolve = lambda host, timeout=5.0: ['127.0.0.1']\n"
            "m.direct_tls = lambda *args, **kwargs: 'ok'\n"
            "os.geteuid = lambda: 0\n"
            f"sys.exit(m.main(['probe', '--tsv', '--sites', '--progress'] + sys.argv[1:], "
            f"config_path=Path({str(config_path)!r})))\n"
        )
        names = [f"s{index}.example.org" for index in range(20)]
        process = subprocess.Popen([sys.executable, "-c", code, *names], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        time.sleep(1.5)
        process.send_signal(signal.SIGINT)
        stopped = time.monotonic()
        out, err = process.communicate(timeout=10)
        self.assertLess(time.monotonic() - stopped, 1.5)
        self.assertEqual(process.returncode, -signal.SIGINT, err)
        self.assertEqual(out, "")
        self.assertRegex(err, r"Проверка прервана: проверено \d+ из 20\.")
        self.assertNotIn("Traceback", err)
        deadline = time.monotonic() + 2
        while gateway.total and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(gateway.total, 0, "все соединения закрыты")
        for index in range(refusals.PROBE_SLOTS):
            descriptor = os.open(self.cfg.path(f"probe-slot.{index}"), os.O_RDWR | os.O_CREAT)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(descriptor)

    def test_interrupt_inside_the_run_raises_probe_interrupted(self) -> None:
        self.write_login(1)
        hosts, groups = refusals.plan_sites(["a.example.org"])
        run = refusals.ProbeRun(self.cfg, hosts, 443, None, groups=groups)
        run.execute = lambda: (_ for _ in ()).throw(KeyboardInterrupt)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(refusals.ProbeInterrupted) as caught:
            run.run()
        self.assertEqual(caught.exception.signum, signal.SIGINT)
        self.assertTrue(run.gate.stop.is_set())
        self.assertIn("Проверка прервана: проверено 0 из 1.", err.getvalue())


class ProgressAndOutputTests(ProbingCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_login(1)

    def test_progress_only_on_a_terminal(self) -> None:
        names = [f"s{index}.example.org" for index in range(5)]
        stream = FakeTty()
        calls: list = []
        results, _run = self.run_sites(names, prober=counting_prober(calls, delay=0.15), stream=stream,
                                       progress=True)
        text = stream.getvalue()
        self.assertRegex(text, r"проверено [0-5] из 5")
        self.assertIn("Проверка идёт входом клиентов: по одной, с паузами", text)
        self.assertTrue(text.endswith("\r\033[K"), repr(text[-20:]))
        plain = io.StringIO()
        self.run_sites(names, prober=counting_prober([], delay=0.0), stream=plain, progress=True)
        self.assertEqual(plain.getvalue(), "")
        self.assertEqual(len(results), 10)

    def test_tsv_reason_column_names_the_unknown_cause(self) -> None:
        answers = {
            "a.example.org": {"verdict": "unknown", "reason": "no-answer", "why": "шлюз SOAX не ответил вовремя"},
            "b.example.org": {"verdict": "unknown", "reason": "", "why": "проверка не выполнена: OSError"},
            "c.example.org": {"verdict": "refused", "reason": "policy", "why": "SOAX отказывает"},
        }

        def prober(login, host, port, timeout=None):  # noqa: ARG001
            result = {"host": host, "port": port, "verdict": "ok", "reason": "", "why": "работает",
                      "proxy_tls": "ok", "direct_tls": "ok"}
            result.update(answers.get(host, {}))
            return result

        out = io.StringIO()
        with mock.patch.object(refusals, "RETRY_PAUSE", 0.0), contextlib.redirect_stdout(out):
            code = refusals.command_probe(self.cfg, ["a.example.org", "b.example.org", "c.example.org"], 443, "tsv",
                                          prober=prober, sites=True)
        self.assertEqual(code, 0)
        rows = [line.split("\t") for line in out.getvalue().splitlines()]
        self.assertTrue(all(len(row) == 6 for row in rows))
        by_host = {row[0]: row for row in rows}
        self.assertEqual(by_host["a.example.org"][1:3], ["unknown", "no-answer"])
        self.assertEqual(by_host["b.example.org"][1:3], ["unknown", "error"])
        self.assertEqual(by_host["c.example.org"][1:3], ["refused", "policy"])
        self.assertNotIn("skipped", out.getvalue())

    def test_text_output_ends_with_a_summary(self) -> None:
        answers = {"down.example.org": "down", "gone.example.org": "no-address", "bad.example.org": "refused"}

        def prober(login, host, port, timeout=None):  # noqa: ARG001
            verdict = answers.get(host.removeprefix("www."), "ok")
            return {"host": host, "port": port, "verdict": verdict,
                    "reason": "policy" if verdict == "refused" else "", "why": ""}

        out = io.StringIO()
        with mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "plain"}), contextlib.redirect_stdout(out):
            refusals.command_check(self.cfg, ["ok.example.org", "down.example.org", "gone.example.org",
                                              "bad.example.org"], False, prober=prober)
        self.assertIn("Итог: работает через SOAX 1 · SOAX отказывает 1 (правилами 1, нет ответа 0) · SOAX не "
                      "ответил 0 · не проверено 0 · сайт не отвечает 1 · имя не разрешается 1", out.getvalue())

    def test_checks_are_recorded_merged_and_skipped(self) -> None:
        answers = {"bad.example.org": "refused", "down.example.org": "down"}

        def prober(login, host, port, timeout=None):  # noqa: ARG001
            verdict = answers.get(host.removeprefix("www."), "ok")
            return {"host": host, "port": port, "verdict": verdict,
                    "reason": "policy" if verdict == "refused" else "", "why": ""}

        now = 1_800_000_000
        refusals.ensure_state_dir(self.cfg)
        refusals.write_aux(self.cfg, refusals.CHECKS_NAME, {"old.example.org": now - 10})
        with contextlib.redirect_stdout(io.StringIO()):
            refusals.command_probe(self.cfg, ["ok.example.org", "bad.example.org", "down.example.org"], 443, "tsv",
                                   prober=prober, sites=True, now=now)
        checks = refusals.read_checks(self.cfg)
        self.assertEqual(checks, {"old.example.org": now - 10, "ok.example.org": now, "down.example.org": now},
                         "отказ не записывается: его служба должна найти сама")
        # Служба дописывает, а не затирает записи команды.
        detector = refusals.Detector(self.cfg, api=base.FakeApi(), prober=prober, clock=lambda: now + 5)
        self.addCleanup(detector.pool.shutdown, wait=True)
        detector.finish_list_check(("list", "new.example.org"), [{"host": "new.example.org", "verdict": "ok"}], now + 5)
        self.assertEqual(refusals.read_checks(self.cfg)["ok.example.org"], now)
        self.assertEqual(refusals.read_checks(self.cfg)["new.example.org"], now + 5)
        # --skip-checked: проверенный за неделю и уже записанный сайты не проверяются.
        self.put_entries(self.entry("listed.example.org"))
        seen: list = []
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            refusals.command_probe(self.cfg, ["ok.example.org", "listed.example.org", "fresh.example.org"], 443,
                                   "tsv", prober=lambda *args, **kwargs: seen.append(args[1]) or prober(*args),
                                   sites=True, skip_checked=True, now=now + 60)
        rows = {line.split("\t")[0]: line.split("\t") for line in out.getvalue().splitlines()}
        self.assertEqual(rows["ok.example.org"][1:3], ["skipped", "recent"])
        self.assertEqual(rows["www.listed.example.org"][1:3], ["skipped", "listed"])
        self.assertEqual(sorted(seen), ["fresh.example.org", "www.fresh.example.org"])

    def test_skip_checked_needs_sites(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as failure:
            refusals.main(["probe", "--skip-checked", "a.example.org"], config_path=self.root / "none.json")
        self.assertEqual(failure.exception.code, 2)


# --- Решения службы о входе ---


class DetectorLoginTests(base.DetectorCase):
    def setUp(self) -> None:
        super().setUp()
        self.cfg = self.config(probe_rules=RULES_USER, soax_servers=["127.0.0.1"])
        self.logins: list[tuple[str, str]] = []
        self.detector = refusals.Detector(self.cfg, api=self.api, prober=self.prober, clock=lambda: self.now,
                                          validate=lambda *_a: True)
        self.addCleanup(self.detector.pool.shutdown, wait=True)
        self.detector.step(self.now)

    def prober(self, login, host, port, timeout=None):
        self.logins.append((host, login["username"]))
        return super().prober(login, host, port, timeout)

    def used(self, host: str) -> set[str]:
        return {user for name, user in self.logins if name == host}

    def test_rules_questions_use_the_separate_login(self) -> None:
        (self.policy / "proxy-domain").write_text("ozon.ru\n", encoding="utf-8")
        self.detector.housekeeping(self.now)
        self.settle()
        self.assertEqual(self.used("ozon.ru"), {RULES_USER})
        self.assertEqual(self.used("www.ozon.ru"), {RULES_USER})
        # Отказ по правилам от клиентов: проверка SOAX - входом клиентов, домен целиком - отдельным.
        self.verdicts["gosuslugi.ru"] = {"verdict": "refused", "reason": "policy", "name_rep": 2}
        self.refuse("www.gosuslugi.ru")
        self.settle()
        self.assertEqual(self.used("gosuslugi.ru"), {RULES_USER})
        self.assertEqual([(e["name"], e["match"]) for e in self.entries()],
                         [("gosuslugi.ru", "suffix")])

    def test_rechecks_use_the_login_that_matches_the_reason(self) -> None:
        due = self.now - 1
        self.put_entries(self.entry("policy.example.org", next_check_at=due, last_hit_at=int(self.now)),
                         self.entry("quiet.example.org", match="exact", next_check_at=due, last_hit_at=int(self.now),
                                    reason="silent"))
        self.detector.housekeeping(self.now)
        self.settle()
        self.assertEqual(self.used("policy.example.org"), {RULES_USER})
        self.assertEqual(self.used("quiet.example.org"), {USERNAME})

    def test_client_node_questions_use_the_client_login(self) -> None:
        self.verdicts["www.silent.example.org"] = {"verdict": "refused", "reason": "silent", "name_rep": 0}
        self.api.snapshot = [base.connection("q-1", "www.silent.example.org", upload=517),
                             base.connection("q-2", "www.silent.example.org", upload=517)]
        self.detector.step(self.now)
        self.now += 3
        self.settle()
        self.now += refusals.CONFIRM_DELAY
        self.healthy_watch()
        self.settle()
        self.assertEqual(self.used("www.silent.example.org"), {USERNAME})
        self.assertEqual([(e["name"], e["reason"]) for e in self.entries()], [("www.silent.example.org", "silent")])

    def test_separate_login_check_does_not_vouch_for_the_client_login(self) -> None:
        # Проверка SOAX после проверки списка отдельным входом прошла, а вход
        # клиентов checker.soax.com не проходит: сигнал клиента с кодом 2 не
        # запоминается сразу - его разрешает только проверка входом клиентов.
        def prober(login, host, port, timeout=None):
            if host == self.cfg.control_host and login["username"] == USERNAME:
                self.logins.append((host, login["username"]))
                return {"host": host, "port": port, "verdict": "unknown", "reason": "no-answer", "name_rep": None,
                        "ip_rep": None, "why": "шлюз SOAX не ответил вовремя"}
            return self.prober(login, host, port, timeout)

        self.detector.prober = prober
        self.detector.control = {"ok": None, "at": 0.0, "why": ""}
        (self.policy / "proxy-domain").write_text("ozon.ru\n", encoding="utf-8")
        self.detector.housekeeping(self.now)
        self.settle()
        self.assertEqual(self.used("ozon.ru"), {RULES_USER})
        self.assertIn((self.cfg.control_host, RULES_USER), self.logins)
        self.assertIsNot(self.detector.control["ok"], True, "проверка отдельным входом - не о входе клиентов")
        self.refuse("pay.example.org")
        self.settle()
        self.assertEqual(self.entries(), [])
        self.assertIn((self.cfg.control_host, USERNAME), self.logins, "проверка SOAX входом клиентов")
        self.assertIs(self.detector.control["ok"], False)

    def test_failing_watchdog_stops_the_rest_of_a_group(self) -> None:
        failure = self.watch / "failure.count"

        def prober(login, host, port, timeout=None):  # noqa: ARG001
            self.logins.append((host, login["username"]))
            failure.write_text("3\n", encoding="utf-8")
            os.utime(failure, (self.now, self.now))
            return {"host": host, "port": port, "verdict": "ok", "reason": "", "why": ""}

        self.detector.prober = prober
        self.detector.submit_group(("list", "x"), ["a.example.org", "b.example.org", "c.example.org"], 443,
                                   control=True)
        _kind, _job, results, checked, _login = self.detector.events.get(timeout=10)
        self.assertEqual([host for host, _user in self.logins], ["a.example.org"])
        self.assertEqual([result["reason"] for result in results[1:]], ["stopped", "stopped"])
        self.assertEqual(checked["reason"], "stopped")


# --- Настройки службы ---


class ProbeLoginTemplateTests(unittest.TestCase):
    def render(self, **extra: object) -> dict:
        role = base.RoleTests("test_defaults")
        return json.loads(role.render("kalimera-proxy-refusals.json.j2", entry_soax_auto_proxy_server="proxy.soax.com",
                                      **extra))

    def test_rules_for_the_session_login_come_from_soax_auto(self) -> None:
        self.assertEqual(self.render()["probe_rules"], "", "без soax-auto имя выводит служба")
        self.assertEqual(self.render()["probe_login"], "auto")
        for network, token in (("mobile", "mob"), ("wifi", "res"), ("any", "any")):
            with self.subTest(network=network):
                document = self.render(entry_soax_auto_enabled=True, entry_soax_auto_country="RU",
                                       entry_soax_auto_network=network)
                self.assertEqual(document["probe_rules"], f"country-ru-network-{token}")
                cfg = refusals.Config(document)
                self.assertEqual(cfg.probe_rules, f"country-ru-network-{token}")
        session = self.render(entry_soax_auto_enabled=True, entry_proxy_refusals_probe_login="session")
        self.assertEqual((session["probe_rules"], session["probe_login"]), ("", "session"))
        self.assertEqual(self.render(entry_soax_server="gw.soax.example")["soax_servers"],
                         ["proxy.soax.com", "gw.soax.example"])


# --- Настоящий sing-box: клиенты и проверка одновременно ---


class RealSingBoxBusyTests(ProbingCase):
    def test_clients_keep_working_while_the_cli_probes(self) -> None:
        binaries = base.sing_box_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        http = base.HttpSite()
        self.addCleanup(http.close)
        gateway = self.busy(limit=2)
        refusals.command_restore(self.cfg)
        inbound = base.free_port()
        config = {
            "log": {"level": "warn", "output": "/dev/null", "timestamp": False},
            "inbounds": [{"type": "mixed", "tag": "ru-tun", "listen": "127.0.0.1", "listen_port": inbound}],
            "outbounds": [{"type": "socks", "tag": "ru-socks", "server": "127.0.0.1", "server_port": gateway.port,
                           "version": "5", "username": USERNAME, "password": PASSWORD},
                          {"type": "direct", "tag": "ru-refused-direct"}],
            "route": {"final": "ru-socks",
                      "rule_set": [{"type": "local", "tag": "ru-proxy-refused", "format": "source",
                                    "path": str(self.cfg.rule_set)}],
                      "rules": [{"inbound": ["ru-tun"], "action": "sniff"},
                                {"rule_set": ["ru-proxy-refused"], "outbound": "ru-refused-direct"}]},
        }
        path = self.root / "sing-box.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        process = subprocess.Popen([binaries[-1], "run", "-c", str(path)], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait, 5)
        self.addCleanup(process.terminate)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", inbound), timeout=0.2).close()
                break
            time.sleep(0.1)
        self.cfg = self.rules_config()
        names = [f"s{index}.example.org" for index in range(30)]
        outcome: list = []
        prober_thread = threading.Thread(target=lambda: outcome.append(self.run_sites(names)[0]), daemon=True)
        with mock.patch.object(refusals, "PROBE_SPACING_RULES", 0.05):
            prober_thread.start()
            answers = []
            for _index in range(10):
                answers.append(base.client_request(inbound, http.port, "www.client.example.org"))
                time.sleep(0.1)
            prober_thread.join(120)
        self.assertTrue(all(b"200 OK" in answer for answer in answers), answers)
        self.assertEqual(len(outcome[0]), 60)
        self.assertEqual({result["verdict"] for result in outcome[0]}, {"ok"})
        self.assertEqual(gateway.stalls, 0)
        self.assertLessEqual(gateway.max_active[USERNAME], 2)
        # Входом клиентов шли только сами клиенты: проверки - отдельным входом.
        self.assertEqual(gateway.hosts_of(USERNAME), {"127.0.0.1"})
        self.assertEqual({port for _s, user, _h, port in gateway.connects if user == USERNAME}, {http.port})


if __name__ == "__main__":
    unittest.main()
