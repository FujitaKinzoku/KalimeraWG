"""Датчик молчащих доменов: какой домен CDN перестал работать у телефонов и почему.

Из облака мобильную сеть не видно, а телефон с профилем -AUTO сам опрашивает каждый
домен каскада. nginx на FRONT различает домены по Referer и сообщает приёмнику о
первом пакете каждой сессии; vless-user domains называет молчащий домен; ENTRY
проверяет его сам и из-за рубежа и сообщает причину (kalimera-domains).

Проверяется: приёмник (разбор, присутствие телефонов, запись), карта Referer на
настоящем nginx, отметка запросов -AUTO и неизменность остальных профилей, состояния
доменов, решения ENTRY и их подтверждение, сообщения, команды, строка cascade-check,
роль и её условия.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import socket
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

sys.path.insert(0, str(Path(__file__).parent))
import test_front_site as site  # noqa: E402
import test_front_xhttp_uplink as uplink  # noqa: E402
import test_spare_cdn as spare  # noqa: E402
import test_vless_client_direct as direct  # noqa: E402
import test_vless_subscription as sub  # noqa: E402
import test_xray_pair as pair  # noqa: E402

ROOT = Path(__file__).parents[1]
TEMPLATES = ROOT / "roles" / "front" / "templates"
WATCH = ROOT / "roles" / "domain_watch"
PROGRAM = WATCH / "files" / "kalimera-domains.py"
MAIN, SPARE = spare.MAIN, spare.SPARE
ROOT_USER = hasattr(os, "geteuid") and os.geteuid() == 0


def receiver(directory: str = "/run/kalimera-front-domain-sensor") -> dict:
    text = uplink.render(TEMPLATES / "kalimera-front-domain-sensor.py.j2",
                         {"front_domain_sensor_dir": directory, "front_domain_sensor_online_gap_seconds": 180})
    namespace: dict = {"__name__": "domain_sensor_under_test"}
    exec(compile(text, "kalimera-front-domain-sensor", "exec"), namespace)
    return namespace


def line(name: str, kind: str) -> bytes:
    return f"<190>Dec 29 12:00:00 kalimera_domain: {name} {kind}".encode("ascii")


class ReceiverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ns = receiver()
        self.directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.directory, True)

    def test_only_messages_of_our_nginx_are_understood(self) -> None:
        parse = self.ns["parse"]
        self.assertEqual(parse(line(MAIN, "auto")), (MAIN, "auto"))
        self.assertEqual(parse(line(MAIN, "single")), (MAIN, "single"))
        self.assertEqual(parse(line(MAIN, "probe")), (MAIN, "probe"))
        self.assertEqual(parse(line("-", "none")), ("-", "none"))
        self.assertEqual(parse(line("-", "other")), ("-", "other"))
        for bad in (b"", b"\xff\xfe", b"auto", line(MAIN, "none"), line("-", "auto"), line(MAIN, "bogus"),
                    line("a b", "auto"), line("../etc", "auto"), line(MAIN, "auto extra"),
                    b"kalimera_domain: " + MAIN.encode() + b" auto",
                    b"<190>Dec 29 12:00:00 kalimera_seen: " + MAIN.encode() + b" auto"):
            with self.subTest(datagram=bad):
                self.assertIsNone(parse(bad))

    def test_presence_of_phones_starts_again_after_a_break(self) -> None:
        note, state = self.ns["note"], self.ns["empty"]()
        note(state, MAIN, "auto", 1000)
        note(state, SPARE, "auto", 1100)
        self.assertEqual(state["auto"], {"since": 1000, "last": 1100})
        # Профиль одного домена и проверка FRONT присутствия -AUTO не доказывают.
        note(state, MAIN, "single", 1200)
        note(state, MAIN, "probe", 1250)
        self.assertEqual(state["auto"], {"since": 1000, "last": 1100})
        note(state, MAIN, "auto", 1280)
        self.assertEqual(state["auto"], {"since": 1000, "last": 1280})
        note(state, MAIN, "auto", 1461)
        self.assertEqual(state["auto"], {"since": 1461, "last": 1461})
        self.assertEqual(state["domains"], {MAIN: {"auto": 1461, "single": 1200, "probe": 1250}, SPARE: {"auto": 1100}})
        note(state, "-", "none", 1500)
        self.assertEqual(state["nameless"], {"none": 1500})

    def test_number_of_domains_is_limited(self) -> None:
        note, state = self.ns["note"], self.ns["empty"]()
        for index in range(40):
            note(state, f"d{index}.example", "auto", 10)
        self.assertEqual(len(state["domains"]), self.ns["MAX_DOMAINS"])

    def test_marks_survive_a_restart_and_a_damaged_file_does_not_stop_the_receiver(self) -> None:
        path = self.directory / "state.json"
        state = self.ns["empty"]()
        self.ns["note"](state, MAIN, "auto", 100)
        self.ns["note"](state, "-", "other", 110)
        self.assertTrue(self.ns["save"](state, path))
        self.assertEqual(self.ns["load"](path, 200), state)
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        # Отметка «из будущего» осталась бы навсегда: такая не читается.
        self.assertEqual(self.ns["load"](path, 50)["domains"], {MAIN: {}})
        for text in ("", "[]", "{", '{"schema": 2}', '{"schema": 1, "auto": 5, "nameless": [], "domains": {"x y": {}}}'):
            path.write_text(text, encoding="ascii")
            with self.subTest(text=text):
                self.assertEqual(self.ns["load"](path, 200), self.ns["empty"]())
        self.assertFalse(self.ns["save"](state, self.directory / "absent" / "state.json"))

    def test_receiver_writes_what_it_heard_and_exits_when_idle(self) -> None:
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        for datagram in (line(MAIN, "auto"), b"junk", line(SPARE, "single")):
            left.send(datagram)
        started = time.monotonic()
        self.assertEqual(self.ns["serve"](right, 0.3, self.directory, 0.05), 0)
        self.assertLess(time.monotonic() - started, 5)
        state = json.loads((self.directory / "state.json").read_text(encoding="ascii"))
        self.assertEqual(sorted(state["domains"]), [MAIN, SPARE])
        self.assertEqual(sorted(path.name for path in self.directory.iterdir()), ["state.json"])
        # Адресов, имён устройств и ссылок в файле нет: только домены, виды и время.
        self.assertEqual(set(state), {"schema", "auto", "nameless", "domains"})

    @unittest.skipIf(os.name == "nt", "сигналы и сокет systemd")
    def test_program_takes_the_socket_of_systemd_and_saves_on_stop(self) -> None:
        text = uplink.render(TEMPLATES / "kalimera-front-domain-sensor.py.j2",
                             {"front_domain_sensor_dir": str(self.directory)})
        program = self.directory / "receiver.py"
        program.write_text(text, encoding="utf-8")
        self.assertEqual(subprocess.run([sys.executable, str(program)], capture_output=True, check=False).returncode, 2)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        address = str(self.directory / "s.sock")
        listener.bind(address)
        starter = ("import os, sys\nos.dup2(int(sys.argv[1]), 3)\nos.environ.update(LISTEN_PID=str(os.getpid()), "
                   "LISTEN_FDS='1')\nos.execv(sys.executable, [sys.executable, sys.argv[2]])\n")
        process = subprocess.Popen([sys.executable, "-c", starter, str(listener.fileno()), str(program)],
                                   pass_fds=[listener.fileno()])
        self.addCleanup(process.kill)
        listener.close()
        client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.sendto(line(MAIN, "auto"), address)
        state = self.directory / "state.json"
        deadline = time.monotonic() + 10
        while not state.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        # Второе сообщение ждёт записи; остановка записывает его сразу.
        client.sendto(line(SPARE, "auto"), address)
        time.sleep(0.4)
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(10), 0)
        self.assertEqual(sorted(json.loads(state.read_text(encoding="ascii"))["domains"]), [MAIN, SPARE])


class NginxTests(site.RealNginxTests):
    """Что получает приёмник от настоящего nginx."""

    test_probe_sees_a_working_site = None
    test_xhttp_path_still_reaches_the_backend = None
    test_without_the_site_the_answer_is_the_old_404 = None
    test_alpn_offers_http2 = None

    def open_front(self, domains: list) -> int:
        self.socket_path = Path(tempfile.mkdtemp(dir="/tmp")) / "domains.sock"
        self.addCleanup(shutil.rmtree, self.socket_path.parent, True)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.listener.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o666)
        self.addCleanup(self.listener.close)
        values = {"front_domain_sensor_active": True, "front_domain_sensor_domains": domains,
                  "front_domain_sensor_socket": str(self.socket_path)}
        original = site.nginx_config
        with mock.patch.object(site, "nginx_config", lambda with_site, **rest: original(with_site, **values, **rest)):
            return self.start(site=False)[0]

    def received(self) -> list:
        found = []
        self.listener.settimeout(0.5)
        while True:
            try:
                found.append(self.listener.recv(2048))
            except socket.timeout:
                return found

    def test_domain_and_kind_come_from_the_referer(self) -> None:
        # Имя длиной с ограничение DNS: строковая карта с ним nginx не приняла бы.
        long_name = ".".join(["a" * 60] * 3 + ["example.invalid"])
        port = self.open_front([MAIN, SPARE, long_name])
        parse = receiver()["parse"]
        path = site.XHTTP_PATH
        cases = {
            f"https://{MAIN}/": (MAIN, "single"),
            f"https://{MAIN}{path}": (MAIN, "auto"),
            f"https://{SPARE}{path}": (SPARE, "auto"),
            f"https://{SPARE}{path.rstrip('/')}/0123456789abcdef": (SPARE, "probe"),
            f"https://{long_name}{path}": (long_name, "auto"),
            None: ("-", "none"),
            f"https://{MAIN.replace('.', 'x')}/": ("-", "other"),
            f"https://evil.invalid/?https://{MAIN}/": ("-", "other"),
            f"https://{MAIN}/ auto": ("-", "other"),
        }
        for referer, expected in cases.items():
            headers = {} if referer is None else {"Referer": referer}
            with self.subTest(referer=referer):
                status, _headers, _body = self.fetch(port, f"{path}/session?chunk=0", headers=headers)
                self.assertEqual(status, 200)
                datagrams = self.received()
                self.assertEqual(len(datagrams), 1, datagrams)
                self.assertEqual(parse(datagrams[0]), expected)
                self.assertNotIn(b"127.0.0.1", datagrams[0])

    def test_only_the_first_packet_of_a_session_is_reported(self) -> None:
        port = self.open_front([MAIN, SPARE])
        headers = {"Referer": f"https://{MAIN}{site.XHTTP_PATH}"}
        for query in ("?chunk=1", "?chunk=17", "", "?chunk=00"):
            self.fetch(port, f"{site.XHTTP_PATH}/session{query}", headers=headers)
        # Сайт и остальные адреса сервера о телефонах не говорят.
        self.fetch(port, "/?chunk=0", headers=headers)
        self.assertEqual(self.received(), [])

    def test_without_the_receiver_vless_works_as_before(self) -> None:
        port = self.open_front([MAIN, SPARE])
        self.listener.close()
        self.socket_path.unlink()
        for _attempt in range(3):
            status, _headers, _body = self.fetch(port, f"{site.XHTTP_PATH}/session?chunk=0")
            self.assertEqual(status, 200)

    def test_configuration_is_unchanged_without_the_sensor(self) -> None:
        text = site.nginx_config(True)
        self.assertEqual(text, site.nginx_config(True, front_domain_sensor_active=False))
        self.assertNotIn("kalimera_domain", text)


class ProfileTests(spare.SpareCase):
    """Запросы -AUTO отличаются от запросов остальных профилей."""

    def subscription_with(self, active: bool) -> list:
        self.ns["DOMAIN_SENSOR"] = active
        return self.subscription(reserves=True)[1]

    @staticmethod
    def referers(profile: dict) -> dict:
        found = {}
        for outbound in profile["outbounds"]:
            xhttp = (outbound.get("streamSettings") or {}).get("xhttpSettings")
            if xhttp:
                values = {xhttp["extra"]["headers"].get("Referer")}
                if "headers" in xhttp:
                    values.add(xhttp["headers"].get("Referer"))
                assert len(values) == 1, values
                found[outbound["tag"]] = values.pop()
        return found

    def test_only_own_domains_of_auto_are_marked(self) -> None:
        plain = self.subscription_with(False)
        marked = self.subscription_with(True)
        path = marked[0]["outbounds"][0]["streamSettings"]["xhttpSettings"]["path"]
        before, after = self.referers(plain[0]), self.referers(marked[0])
        self.assertEqual(before["kalimera-main"], f"https://{MAIN}/")
        self.assertEqual(after["kalimera-main"], f"https://{MAIN}{path}")
        self.assertEqual(after["kalimera-spare-1"], f"https://{SPARE}{path}")
        # Резервный каскад - чужой FRONT: его запросы остаются прежними.
        self.assertEqual(after["kalimera-reserve-1"], before["kalimera-reserve-1"])
        # Остальные профили подписки не меняются совсем.
        self.assertEqual(marked[1:], plain[1:])
        # Кроме Referer, в -AUTO не меняется ничего.
        text = json.dumps(marked[0], sort_keys=True)
        for name in (MAIN, SPARE):
            text = text.replace(f'"Referer": "https://{name}{path}"', f'"Referer": "https://{name}/"')
        self.assertEqual(text, json.dumps(plain[0], sort_keys=True))

    def test_own_referer_of_the_owner_is_kept(self) -> None:
        outbound = {"tag": "kalimera-main", "settings": {"address": MAIN}, "streamSettings": {"xhttpSettings": {
            "path": "/x", "headers": {"Referer": "https://other.invalid/"}, "extra": {"headers": {}}}}}
        self.ns["mark_auto_domains"]([outbound])
        self.assertEqual(outbound["streamSettings"]["xhttpSettings"]["headers"]["Referer"], "https://other.invalid/")
        self.assertEqual(outbound["streamSettings"]["xhttpSettings"]["extra"]["headers"], {})

    # --- vless-user domains ---

    def document(self, state: dict | None, now: int = 10_000) -> dict:
        self.ns["DOMAIN_SENSOR"] = True
        path = self.root / "domain-state.json"
        path.unlink(missing_ok=True)
        if state is not None:
            path.write_text(json.dumps({"schema": 1, "auto": None, "nameless": {}, "domains": {}, **state}), encoding="ascii")
        self.ns["DOMAIN_SENSOR_STATE"] = path
        with mock.patch.object(self.ns["time"], "monotonic", lambda: float(now)):
            return self.ns["domains_document"](self.settings)

    def states(self, state: dict | None) -> dict:
        return {item["name"]: item["state"] for item in self.document(state)["domains"]}

    def test_states_of_the_domains(self) -> None:
        online = {"since": 5000, "last": 9990}
        cases = {
            "нет отметок": (None, ("unseen", "unseen")),
            "все живы": ({"auto": online, "domains": {MAIN: {"auto": 9990}, SPARE: {"auto": 9985}}}, ("working", "working")),
            "основной молчит": ({"auto": online, "domains": {MAIN: {"auto": 9000}, SPARE: {"auto": 9990}}},
                                ("silent", "working")),
            "молчит меньше срока": ({"auto": online, "domains": {MAIN: {"auto": 9500}, SPARE: {"auto": 9990}}},
                                    ("working", "working")),
            # Телефоны вернулись в сеть недавно: домен не проверял никто.
            "присутствие короче срока": ({"auto": {"since": 9700, "last": 9990},
                                          "domains": {MAIN: {"auto": 9000}, SPARE: {"auto": 9990}}}, ("idle", "working")),
            "телефонов с AUTO нет": ({"auto": {"since": 5000, "last": 9000},
                                      "domains": {MAIN: {"auto": 8000}, SPARE: {"single": 9990}}}, ("idle", "working")),
            # Через домен ходил только профиль одного домена: -AUTO через него не приходил
            # никогда, и молчание ничего не значит.
            "домен без AUTO": ({"auto": online, "domains": {MAIN: {"single": 9000}, SPARE: {"auto": 9990}}},
                               ("idle", "working")),
            "проверка FRONT - не телефон": ({"auto": online, "domains": {MAIN: {"auto": 9000, "probe": 9995},
                                                                       SPARE: {"auto": 9990}}}, ("silent", "working")),
            "CDN не передаёт Referer": ({"nameless": {"none": 9995}}, ("blind", "blind")),
            # Старый профиль без Referer не прячет молчащий домен: проба через него дошла.
            "Referer передаётся, есть старый профиль": (
                {"auto": online, "nameless": {"none": 9995},
                 "domains": {MAIN: {"auto": 9000, "probe": 9400}, SPARE: {"auto": 9990}}}, ("silent", "working")),
            "проба через домен давняя": (
                {"auto": online, "nameless": {"none": 9995},
                 "domains": {MAIN: {"auto": 9000, "probe": 8000}, SPARE: {"auto": 9990}}}, ("blind", "working")),
            "Referer не передаёт один CDN": ({"auto": online, "nameless": {"none": 9995},
                                              "domains": {MAIN: {"auto": 9000}, SPARE: {"auto": 9990}}}, ("blind", "working")),
        }
        for title, (state, expected) in cases.items():
            with self.subTest(case=title):
                self.assertEqual(self.states(state), dict(zip((MAIN, SPARE), expected)))

    def test_silence_is_counted_from_the_last_arrival_or_from_the_presence(self) -> None:
        document = self.document({"auto": {"since": 5000, "last": 9990},
                                  "domains": {MAIN: {"auto": 9000, "probe": 9900}, SPARE: {"auto": 9990}}})
        self.assertEqual(document["auto_age"], 10)
        self.assertEqual(document["domains"][0], {"name": MAIN, "role": "main", "state": "silent", "silent": 1000,
                                                  "client_age": 1000, "probe_age": 100})
        self.assertEqual(document["domains"][1]["role"], "spare")
        document = self.document({"auto": {"since": 9300, "last": 9990}, "domains": {MAIN: {"auto": 100}, SPARE: {"auto": 9990}}})
        self.assertEqual(document["domains"][0]["silent"], 700)

    def test_damaged_marks_are_not_marks(self) -> None:
        for state in ({"auto": {"since": 1}}, {"domains": []}, {"domains": {MAIN: {"auto": "9990"}}},
                      {"domains": {MAIN: {"auto": True}}}, {"domains": {MAIN: {"auto": 99_999}}}):
            with self.subTest(state=state):
                self.assertEqual(self.states(state), {MAIN: "unseen", SPARE: "unseen"})
        (self.root / "domain-state.json").write_text("{", encoding="ascii")
        self.assertIsNone(self.ns["domain_marks"]())

    def test_command_output(self) -> None:
        state = {"auto": {"since": 5000, "last": 9990}, "domains": {MAIN: {"auto": 9000}, SPARE: {"auto": 9990}}}
        document = self.document(state)
        ui = self.ns["KalimeraUi"]()
        text = " ".join("\n".join(self.ns["domains_screen"](ui, document)).split())
        self.assertIn(f"телефоны не приходят через {MAIN}", text)
        self.assertIn("молчит 16 мин", text)
        self.assertIn("kalimera-domains", text)
        blind = self.document({"nameless": {"none": 9995}})
        self.assertIn("CDN обязан передавать источнику заголовок Referer",
                      " ".join("\n".join(self.ns["domains_screen"](ui, blind)).split()))
        self.ns["DOMAIN_SENSOR"] = False
        off = self.ns["domains_document"](self.settings)
        self.assertEqual((off["active"], off["domains"]), (False, []))
        self.assertIn("датчика нет", "\n".join(self.ns["domains_screen"](ui, off)))


class Relay:
    """Домен CDN на стенде: пересылает соединения на nginx, пока его не «закрыли»."""

    def __init__(self, port: int) -> None:
        self.target = port
        self.links: list = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self) -> None:
        while True:
            try:
                client, _address = self.listener.accept()
                server = socket.create_connection(("127.0.0.1", self.target), timeout=5)
            except OSError:
                return
            server.settimeout(None)
            self.links += [client, server]
            for source, target in ((client, server), (server, client)):
                threading.Thread(target=self.copy, args=(source, target), daemon=True).start()

    @staticmethod
    def copy(source: socket.socket, target: socket.socket) -> None:
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                target.sendall(data)
        except OSError:
            pass
        for end in (source, target):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self) -> None:
        # shutdown будит поток в accept: одним close порт не закрыть.
        for end in (self.listener, *self.links):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            end.close()


class RealClientTests(pair.MainPathTests):
    """Настоящие Xray и nginx: телефон с -AUTO, два домена, один из них закрывают."""

    test_data_passes_both_ways_between_the_versions = None
    test_whole_chain_from_the_profile_to_entry = None

    def setUp(self) -> None:
        values = {"front_spare_cdn_domains": [SPARE], "front_spare_cdn_auto": True}
        with mock.patch.object(direct, "manager", lambda: spare.manager(**values)):
            super().setUp()
        self.settings = sub.settings(front_vless_encryption=self.encryption, **values)
        self.ns["DOMAIN_SENSOR"] = True

    def open_front(self) -> int:
        """Xray FRONT, nginx роли с датчиком и приёмник; возвращает порт nginx."""
        xray_port, tls_port, subscription_port = pair.free_port(), pair.free_port(), pair.free_port()
        address = self.root / "domains.sock"
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.listener.bind(str(address))
        os.chmod(address, 0o666)
        self.addCleanup(self.listener.close)
        marks = self.root / "marks"
        marks.mkdir()
        self.ns["DOMAIN_SENSOR_STATE"] = marks / "state.json"
        # Приёмник выходит после тишины, и systemd запускает его снова на следующее
        # сообщение. Телефон проверяет домены в случайные моменты и молчит дольше
        # восьми секунд: без повторного запуска отметки прекращались бы.
        finished, serve = threading.Event(), receiver()["serve"]

        def receive() -> None:
            while not finished.is_set():
                serve(self.listener, 2, marks, 0.2)

        worker = threading.Thread(target=receive, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 15)
        self.addCleanup(finished.set)
        self.start_xray(self.binaries[0], self.server_config(pair.xray_version(self.binaries[0]), xray_port, subscription_port),
                        "server", xray_port)
        values = {"front_domain_sensor_active": True, "front_domain_sensor_domains": [MAIN, SPARE],
                  "front_domain_sensor_socket": str(address)}
        original = site.nginx_config
        with mock.patch.object(site, "nginx_config", lambda with_site, **rest: original(with_site, **values, **rest)):
            self.start_nginx(xray_port, tls_port, subscription_port)
        return tls_port

    def phone(self, profile: dict, ports: dict, name: str) -> None:
        for outbound in profile["outbounds"]:
            address = (outbound.get("settings") or {}).get("address")
            if address in ports:
                outbound["settings"].update(address="127.0.0.1", port=ports[address])
                outbound["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] = self.fingerprint
        if "burstObservatory" in profile:
            # Адрес проверки на стенде - сайт стенда. Чаще, чем раз в 10 секунд, Xray не проверяет.
            profile["burstObservatory"]["pingConfig"].update(
                destination=f"http://127.0.0.1:{self.site.port}/echo/0", timeout="2s")
        for inbound in profile["inbounds"]:
            inbound["port"] = pair.free_port()
        self.socks = profile["inbounds"][0]["port"]
        self.start_xray(self.binaries[0], profile, name, self.socks)

    def use_phone(self) -> None:
        """Одно соединение человека через телефон; пока путь меняется, оно может не пройти."""
        try:
            with pair.through_socks(self.socks, "127.0.0.1", self.site.port, 2) as sock:
                pair.exchange(sock, "GET", "/echo/1")
        except OSError:
            pass

    def wait_for(self, expected: dict, seconds: float) -> dict:
        deadline = time.monotonic() + seconds
        while True:
            self.use_phone()
            document = self.ns["domains_document"](self.settings)
            found = {item["name"]: item["state"] for item in document["domains"]}
            if found == expected or time.monotonic() > deadline:
                self.assertEqual(found, expected, self.log("server", "nginx", "client"))
                return document
            time.sleep(0.2)

    def test_closed_domain_is_noticed_by_the_arrivals_of_a_phone(self) -> None:
        # Сроки сжаты: на сервере это 10 и 3 минуты. Сам телефон проверяет каждый домен
        # трижды за 30 секунд в случайные моменты, поэтому на стенде им ещё и пользуются.
        self.ns.update(DOMAIN_SILENT_SECONDS=6, DOMAIN_ONLINE_GAP=5)
        tls_port = self.open_front()
        main, second = Relay(tls_port), Relay(tls_port)
        self.addCleanup(main.close)
        self.addCleanup(second.close)
        self.phone(self.ns["auto_config"](sub.PHONE, self.settings, []), {MAIN: main.port, SPARE: second.port}, "client")
        # Телефоном ещё никто не пользовался: оба домена он проверил сам.
        path, deadline, marks = self.ns["DOMAIN_SENSOR_STATE"], time.monotonic() + 40, {"domains": {}}
        while len(marks["domains"]) < 2 and time.monotonic() < deadline:
            time.sleep(0.2)
            marks = json.loads(path.read_text(encoding="ascii")) if path.exists() else marks
        self.assertEqual({name: sorted(kinds) for name, kinds in marks["domains"].items()}, {MAIN: ["auto"], SPARE: ["auto"]})
        self.assertEqual(marks["nameless"], {})
        main.close()
        document = self.wait_for({MAIN: "silent", SPARE: "working"}, 50)
        self.assertGreaterEqual(document["domains"][0]["silent"], 6)

    def test_profile_of_one_domain_is_not_taken_for_auto(self) -> None:
        tls_port = self.open_front()
        profile = self.ns["finished_profile"](self.ns["client_config"](sub.PHONE, self.settings), [], self.settings)
        self.phone(profile, {MAIN: tls_port}, "client")
        self.assert_short_requests(self.socks, self.site.port, 3, ("server", "nginx", "client"))
        self.wait_for({MAIN: "working", SPARE: "unseen"}, 10)
        marks = json.loads(self.ns["DOMAIN_SENSOR_STATE"].read_text(encoding="ascii"))
        self.assertEqual((marks["auto"], sorted(marks["domains"][MAIN])), (None, ["single"]))


# --- ENTRY ---


def load_program():
    spec = importlib.util.spec_from_file_location("kalimera_domains_test", PROGRAM)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def answer(*states: tuple, active: bool = True, auto_age: int | None = 5) -> dict:
    """Ответ FRONT: (домен, состояние[, молчит секунд])."""
    return {"schema": 1, "active": active, "silent_after": 600, "auto_age": auto_age, "domains": [
        {"name": item[0], "role": "main" if index == 0 else "spare", "state": item[1],
         "silent": item[2] if len(item) > 2 else None, "client_age": item[2] if len(item) > 2 else 3, "probe_age": 60}
        for index, item in enumerate(states)]}


SILENT = answer((MAIN, "silent", 700), (SPARE, "working"))
ALIVE = answer((MAIN, "working"), (SPARE, "working"))


@unittest.skipIf(os.name == "nt", "программа ENTRY пользуется fcntl")
class WatchCase(unittest.TestCase):
    NOW = 1_800_000_000

    def setUp(self) -> None:
        self.module = load_program()
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.cfg = self.module.Config({
            "front_command": ["remote", "call"], "replace_command": ["remote", "replace"], "table": 100, "interfaces": ["awg3", "awg4"],
            "state_dir": str(self.root / "state"), "hold_file": str(self.root / "deploy"),
            "works_mark": str(self.root / "works"), "notify_command": ["telegram", "--notify"], "interval_seconds": 300})
        self.cfg.state_dir.mkdir()
        self.now = self.NOW
        self.front: object = SILENT
        # Что отвечает curl: (домен, туннель или "") -> код возврата curl и код HTTP.
        self.web: dict = {}
        self.route = "default dev awg3 scope link\nblackhole default metric 100\n"
        self.owners: dict = {}
        self.sent: list = []
        self.asked: list = []
        self.telegram = 0
        # Команды замены на FRONT и что они делают: функция меняет self.front или называет ошибку.
        self.replaced: list = []
        self.on_replace = self.front_replaces
        self.module.run = self.run_command
        self.module.shutil = mock.Mock(which=lambda _name: None)

    def run_command(self, argv: list, timeout: int) -> subprocess.CompletedProcess:
        def done(code: int = 0, out: str = "", err: str = "") -> subprocess.CompletedProcess:
            return subprocess.CompletedProcess(argv, code, out, err)

        if argv == ["remote", "call"]:
            return done(0, json.dumps(self.front)) if isinstance(self.front, dict) else done(1, "", str(self.front))
        if argv[:2] == ["remote", "replace"]:
            self.replaced.append(argv[2:])
            problem = self.on_replace(argv[2])
            return done(1, "", f"{problem}\n") if problem else done(0, "", "Подписки пересобраны.\nЗаписать замену.\n")
        if argv[0] == "ip":
            self.assertEqual(argv, ["ip", "-4", "route", "show", "table", "100"])
            return done(0, self.route)
        if argv[0] == "curl":
            self.assertIn("-4", argv)
            place = argv[argv.index("--interface") + 1] if "--interface" in argv else ""
            name = argv[-1].removeprefix("https://").removesuffix("/")
            self.asked.append((name, place))
            code, http = self.web.get((name, place), (0, "404"))
            return done(code, http)
        if argv[0] == "telegram":
            self.sent.append(argv[-1])
            return done(self.telegram)
        raise AssertionError(argv)

    def front_replaces(self, name: str) -> str:
        """FRONT ставит первый готовый домен вместо названного (vless-user domains replace)."""
        successor, *queue = self.front["queue"]
        self.front = dict(
            self.front, queue=queue, retired=[*self.front.get("retired", []), name],
            domains=[item for item in self.front["domains"] if item["name"] != name]
            + [{"name": successor, "role": "spare", "state": "unseen", "silent": None, "client_age": None}])
        return ""

    def tick(self, front: object = None, passed: int = 300) -> None:
        if front is not None:
            self.front = front
        self.now += passed
        with mock.patch.object(self.module, "provider", lambda name: self.owners.get(name, "")):
            self.module.tick(self.cfg, self.now)

    def state(self) -> dict:
        return self.module.read_state(self.cfg)

    def cause(self, name: str = MAIN) -> str | None:
        return self.state()["domains"][name]["cause"]


class DecisionTests(WatchCase):
    def test_nothing_is_asked_while_all_domains_work(self) -> None:
        self.tick(ALIVE)
        self.assertEqual((self.asked, self.sent), ([], []))
        self.assertEqual(self.state()["checked"], self.now)

    def test_domain_closed_for_subscribers_is_named_after_two_equal_checks(self) -> None:
        self.tick(SILENT)
        self.assertEqual((self.cause(), self.sent), (None, []))
        self.tick(answer((MAIN, "silent", 1000), (SPARE, "working")))
        self.assertEqual(self.cause(), "subscribers")
        self.assertEqual(len(self.sent), 1)
        self.assertIn(MAIN, self.sent[0])
        self.assertIn("закрыт у абонентов", self.sent[0])
        self.assertIn(f"через {SPARE} приходят", self.sent[0])
        self.assertIn("готового домена нет, сначала kalimera-deploy --domains add", self.sent[0])
        # Дальше - тишина, пока причина та же.
        self.tick()
        self.tick()
        self.assertEqual(len(self.sent), 1)
        self.tick(ALIVE)
        self.assertEqual(self.cause(), None)
        self.assertEqual(self.sent[1:], [f"Домен CDN {MAIN}: телефоны снова приходят через него."])

    def test_country_and_broken_differ_by_the_answer_from_abroad(self) -> None:
        self.web = {(MAIN, ""): (28, "000")}
        self.tick(SILENT)
        self.tick()
        self.assertEqual(self.cause(), "country")
        self.assertIn("нет ответа", self.sent[-1])
        self.assertEqual(sorted(set(self.asked)), sorted([(MAIN, ""), (SPARE, ""), (MAIN, "awg3"), (SPARE, "awg3")]))
        self.web[(MAIN, "awg3")] = (60, "000")
        self.tick()
        # Одна новая проверка прежнего вывода не меняет.
        self.assertEqual(self.cause(), "country")
        self.tick()
        self.assertEqual(self.cause(), "broken")
        self.assertIn("не блокировка", self.sent[-1])
        self.assertIn("сертификат не принят", self.sent[-1])
        self.assertNotIn("Замена", self.sent[-1])

    def test_no_verdict_when_the_place_of_the_check_is_broken(self) -> None:
        cases = {
            "нет сети у ENTRY": ({(MAIN, ""): (28, "000"), (SPARE, ""): (28, "000")}, self.route),
            "из-за рубежа не отвечает и живой домен": (
                {(MAIN, ""): (28, "000"), (MAIN, "awg3"): (28, "000"), (SPARE, "awg3"): (28, "000")}, self.route),
            "туннеля нет": ({(MAIN, ""): (28, "000")}, "blackhole default metric 100\n"),
            "чужой интерфейс": ({(MAIN, ""): (28, "000")}, "default via 192.0.2.1 dev eth0\n"),
        }
        for title, (web, route) in cases.items():
            with self.subTest(case=title):
                self.web, self.route = web, route
                self.tick(SILENT)
                self.tick()
                self.assertEqual((self.cause(), self.sent), (None, []))
                self.assertTrue(self.state()["domains"][MAIN]["found"])
                self.tick(ALIVE)

    def test_long_failure_of_the_check_is_reported_but_never_replaces_a_verdict(self) -> None:
        self.web = {(MAIN, ""): (28, "000"), (SPARE, ""): (28, "000")}
        for _check in range(self.module.UNCLEAR_CHECKS):
            self.assertEqual(self.sent, [])
            row = self.module.report_row(self.cfg, self.now)
            self.tick(SILENT)
        self.assertEqual(row[0], "WARN")
        self.assertIn("причина проверяется", row[2])
        self.assertEqual((self.cause(), len(self.sent)), ("unclear", 1))
        self.assertIn(f"не отвечает и {SPARE}", self.sent[0])
        self.assertNotIn("Замена", self.sent[0])
        # Проверка снова удаётся: причина названа.
        self.web = {}
        self.tick()
        self.tick()
        self.assertEqual((self.cause(), len(self.sent)), ("subscribers", 2))
        self.web = {(MAIN, ""): (28, "000"), (SPARE, ""): (28, "000")}
        for _check in range(self.module.UNCLEAR_CHECKS + 1):
            self.tick()
        self.assertEqual((self.cause(), len(self.sent)), ("subscribers", 2))
        self.assertEqual(self.state()["domains"][MAIN]["reason"], "")

    def test_check_goes_through_the_tunnel_that_carries_the_traffic(self) -> None:
        self.route = "default dev awg4 scope link\n"
        self.web = {(MAIN, ""): (28, "000")}
        self.tick(SILENT)
        self.assertIn((MAIN, "awg4"), self.asked)

    def test_any_http_answer_except_a_server_error_is_an_answer(self) -> None:
        for code, answered in (("200", True), ("301", True), ("404", True), ("403", True), ("502", False), ("000", False)):
            with self.subTest(code=code):
                self.web = {(MAIN, ""): (0, code)}
                self.assertEqual(self.module.probe(MAIN, "")[0], answered)

    def test_silence_of_all_domains_of_one_cdn_is_the_cdn(self) -> None:
        third = "third.example.invalid"
        front = answer((MAIN, "silent", 700), (SPARE, "silent", 700), (third, "working"))
        self.owners = {MAIN: "cdn-one.test", SPARE: "cdn-one.test", third: "cdn-two.test"}
        self.tick(front)
        self.tick()
        self.assertEqual((self.cause(MAIN), self.cause(SPARE)), ("cdn", "cdn"))
        self.assertIn("все домены того же CDN", self.sent[0])
        self.assertEqual(self.asked, [])
        # У того же CDN есть живой домен - дело не в CDN.
        self.owners[third] = "cdn-one.test"
        self.assertEqual(self.module.shared_silence(front["domains"], self.owners.get), set())
        # Чей CDN, не видно: каждый домен проверяется сам.
        self.assertEqual(self.module.shared_silence(front["domains"], lambda _name: ""), set())
        # Один молчащий домен имён не спрашивает.
        self.assertEqual(self.module.shared_silence(SILENT["domains"], self.fail), set())

    def test_silence_on_every_domain_is_not_a_verdict(self) -> None:
        self.tick(answer((MAIN, "idle"), (SPARE, "idle"), auto_age=5000))
        self.tick(answer((MAIN, "silent", 700), (SPARE, "silent", 700)))
        self.tick()
        self.assertEqual((self.cause(), self.asked, self.sent), (None, [], []))

    def test_verdict_stays_while_there_is_nobody_to_compare_with(self) -> None:
        self.tick(SILENT)
        self.tick()
        for state in ("idle", "unseen", "blind"):
            self.tick(answer((MAIN, state), (SPARE, "working")))
            self.assertEqual(self.cause(), "subscribers", state)
        self.assertEqual(len(self.sent), 1)
        self.tick(ALIVE)
        self.assertEqual(self.cause(), None)

    def test_checks_that_are_not_in_a_row_do_not_confirm(self) -> None:
        self.tick(SILENT)
        self.tick(answer((MAIN, "idle"), (SPARE, "working")))
        self.tick(SILENT)
        self.assertEqual(self.cause(), None)
        self.web = {(MAIN, ""): (28, "000")}
        self.tick()
        self.assertEqual(self.cause(), None)

    def test_flapping_domain_does_not_flood_the_owner(self) -> None:
        for _round in range(4):
            self.tick(SILENT)
            self.tick()
            self.tick(ALIVE)
        # Одно сообщение о причине и одно о возврате: дальше в течение шести часов - тишина.
        self.assertEqual(len(self.sent), 2)
        self.tick(SILENT, passed=self.module.NOTICE_SECONDS)
        self.tick()
        self.assertEqual(len(self.sent), 3)

    def test_state_is_written_before_the_message(self) -> None:
        self.tick(SILENT)
        self.telegram = 1
        self.tick()
        self.assertEqual(self.cause(), "subscribers")
        self.tick()
        self.assertEqual(len(self.sent), 1)

    def test_pause_during_deploy_and_works(self) -> None:
        self.cfg.hold_file.touch()
        os.utime(self.cfg.hold_file, (self.now, self.now))
        self.tick(SILENT)
        self.assertFalse(self.cfg.state_file.exists())
        # Забытая отметка deploy действует три часа.
        self.tick(passed=3 * 3600)
        self.assertTrue(self.cfg.state_file.exists())
        self.cfg.works_mark.write_text(f"{self.now + 3600}\nпричина\n", encoding="utf-8")
        self.assertEqual(self.module.paused(self.cfg, self.now), "идут плановые работы")
        for text in (f"{self.now - 1}\n", f"{self.now + 90_000}\n", "мусор\n", ""):
            self.cfg.works_mark.write_text(text, encoding="utf-8")
            self.assertEqual(self.module.paused(self.cfg, self.now), "", text)

    def test_unanswering_front_keeps_the_verdict_and_becomes_a_remark(self) -> None:
        self.tick(SILENT)
        self.tick()
        for _miss in range(3):
            self.tick("FRONT только что не ответил по SSH")
        self.assertEqual(self.cause(), "subscribers")
        row = self.module.report_row(self.cfg, self.now)
        self.assertEqual(row[0], "WARN")
        self.assertIn("не ответил по SSH", row[2])
        self.tick(SILENT)
        self.assertEqual(self.state()["misses"], 0)

    def test_domain_that_nobody_reached_is_a_remark_after_a_day(self) -> None:
        # Замена поставила домен, который у абонентов тоже закрыт: приходов нет с самого начала.
        self.front = answer((MAIN, "working"), (SPARE, "unseen"))
        for _ in range(24 * 12):
            self.tick()
        self.assertEqual((self.sent, self.module.report_row(self.cfg, self.now)[0]), ([], "OK"))
        self.tick()
        self.assertEqual(len(self.sent), 1)
        self.assertIn(f"{SPARE} стоит в профилях, но за 24 ч через него не пришёл ни один телефон", self.sent[0])
        row = self.module.report_row(self.cfg, self.now)
        self.assertEqual(row[0], "WARN")
        self.assertIn(f"ни разу не пришли через {SPARE}", row[2])
        # Замена без владельца по этому признаку не делается: телефоны могут домена не знать.
        self.assertEqual(self.module.ripe(self.state(), self.now + 10 * 86400), [])
        for _ in range(24 * 12):
            self.tick()
        self.assertEqual(len(self.sent), 1)
        self.tick(ALIVE)
        self.assertEqual(self.module.report_row(self.cfg, self.now)[0], "OK")

    def test_absence_is_not_counted_while_no_phone_compares_the_domains(self) -> None:
        nobody = dict(answer((MAIN, "working"), (SPARE, "unseen")), auto_age=None)
        for _ in range(30 * 12):
            self.tick(nobody)
        self.assertEqual((self.sent, self.state()["domains"][SPARE]["absent_since"]), ([], 0))
        # Телефон только что вошёл в сеть и домен ещё не опросил.
        self.tick(answer((MAIN, "working"), (SPARE, "unseen")))
        self.tick(nobody, passed=30 * 3600)
        for _ in range(5):
            self.tick(answer((MAIN, "working"), (SPARE, "unseen")))
        self.assertEqual(self.sent, [])
        self.tick()
        self.assertEqual(len(self.sent), 1)

    def test_text_of_front_cannot_control_the_terminal(self) -> None:
        self.front = "первая строка\n\x1b]0;hacked\x07\x1b[2J\x1b[HFRONT\x9b31m не ответил\x08\r"
        self.assertEqual(self.module.ask_front(self.cfg), (None, "FRONT 31m не ответил"))
        self.tick()
        self.assertNotRegex(self.cfg.state_file.read_text(encoding="utf-8"), r"\\u001b|\x1b")
        self.on_replace = lambda _name: "\x1b[31mне заменён\x1b[0m."
        self.front = SILENT
        self.assertEqual(self.module.replace_domain(self.cfg, MAIN, {"domains": []}), ("", "не заменён"))

    def test_strange_answer_of_front_is_refused_whole(self) -> None:
        bad = [{}, {"schema": 2, "domains": []}, {"schema": 1, "domains": {}},
               answer(("-oProxyCommand=x", "silent", 700)), answer(("a b", "working")), answer((MAIN, "bogus")),
               answer((MAIN, "silent"))]
        for front in bad:
            with self.subTest(front=front):
                self.front = front
                self.assertIsNone(self.module.ask_front(self.cfg)[0])
        self.front = SILENT
        self.assertEqual(self.module.ask_front(self.cfg)[1], "")

    def test_damaged_state_starts_from_the_beginning(self) -> None:
        for text in ("{", "[]", '{"schema": 1, "domains": {"a b": {}, "x.example": 5}, "checked": "1"}'):
            self.cfg.state_file.write_text(text, encoding="utf-8")
            with self.subTest(text=text):
                self.assertEqual(self.state(), self.module.empty_state())


READY = ["one.example.net", "two.example.net"]


class ActTests(WatchCase):
    """Режим «действует»: закрытый домен заменяет сама программа."""

    def setUp(self) -> None:
        super().setUp()
        self.front = dict(SILENT, queue=list(READY), retired=[])
        self.mode("act")

    def mode(self, name: str) -> str:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.module.command_mode(self.cfg, name), 0)
        if not self.cfg.state_file.exists():
            self.appeared(1)
        return out.getvalue()

    def appeared(self, moment: int, *names: str) -> None:
        """Когда ENTRY впервые увидел домены в профилях."""
        state = self.state()
        for name in names or (MAIN, SPARE, "third.example.net"):
            state["domains"][name] = {**self.module.clean_entry({}), "appeared": moment}
        self.module.write_state(self.cfg, state)

    def hours(self, count: float) -> None:
        for _ in range(int(count * 12)):
            self.tick()

    def test_domain_that_is_new_in_the_profiles_is_not_written_off(self) -> None:
        # Телефон с прежним набором нового домена не знает: он приходит через остальные, и
        # исправный домен выглядит молчащим.
        self.appeared(self.now, MAIN)
        started = self.now
        self.hours(5)
        self.assertEqual((self.replaced, self.journal()), ([], [(MAIN, "kept")]))
        self.assertEqual(len(self.sent), 2)
        self.assertIn("ещё не взяли новый набор. Не спешите с заменой", self.sent[0])
        self.assertNotIn("заменит его сам", self.sent[0])
        self.assertIn("в профилях меньше 3 суток", self.sent[1])
        self.assertIn("Позже он сделает это сам", self.sent[1])
        while not self.replaced:
            self.tick()
        self.assertEqual(self.now - started, 3 * 24 * 3600)

    def test_returned_domain_is_new_again(self) -> None:
        self.tick(dict(ALIVE, queue=list(READY), retired=[]))
        self.assertEqual(self.state()["domains"][MAIN]["appeared"], 1)
        self.tick(dict(answer((SPARE, "working")), queue=list(READY), retired=[MAIN]))
        self.tick(dict(SILENT, queue=list(READY), retired=[]))
        self.assertEqual(self.state()["domains"][MAIN]["appeared"], self.now)

    def test_successor_of_the_same_cdn_is_named(self) -> None:
        self.owners = {MAIN: "cdn-one.example", READY[0]: "cdn-one.example", READY[1]: "cdn-one.example"}
        self.hours(2)
        self.assertEqual(self.replaced, [[MAIN]])
        self.assertIn(f"У {READY[0]} тот же CDN (cdn-one.example): если закрыт весь CDN, замена не поможет", self.sent[-1])

    def test_advice_names_the_domain_that_front_would_take(self) -> None:
        self.mode("advise")
        self.owners = {MAIN: "cdn-one.example", READY[0]: "cdn-one.example", READY[1]: "cdn-two.example"}
        self.hours(2)
        self.assertEqual(self.module.read_journal(self.cfg)[0]["text"], f"заменил бы на {READY[1]}")

    def journal(self) -> list:
        return [(item["name"], item["result"]) for item in self.module.read_journal(self.cfg)]

    def test_closed_domain_is_replaced_after_an_hour_of_silence(self) -> None:
        self.tick()
        self.tick()
        self.assertIn("каскад заменит его сам примерно через час", self.sent[0])
        while self.now - self.state()["domains"][MAIN]["since"] < 3300:
            self.tick()
            self.assertEqual(self.replaced, [])
        self.tick()
        self.assertEqual(self.replaced, [[MAIN]])
        self.assertEqual(self.journal(), [(MAIN, "replaced")])
        self.assertEqual(len(self.sent), 2)
        for part in (f"вместо него {READY[0]}", "Готовых доменов осталось: 1", "kalimera-deploy --resume",
                     f"vless-user domains restore {MAIN}"):
            self.assertIn(part, self.sent[1])
        self.hours(2)
        self.assertEqual((len(self.replaced), len(self.sent)), (1, 2))
        row = self.module.report_row(self.cfg, self.now)
        self.assertEqual((row[0], row[3]), ("WARN", "записать замену в inventory: kalimera-deploy --resume"))

    def test_advice_changes_nothing_and_is_written_to_the_journal_once(self) -> None:
        self.assertIn("советует", self.mode("advise"))
        self.assertFalse(self.cfg.mode_file.exists())
        self.hours(30)
        self.assertEqual((self.replaced, self.journal()), ([], [(MAIN, "advised")]))
        self.assertNotIn("заменит его сам", "".join(self.sent))
        self.assertEqual(self.module.read_journal(self.cfg)[0]["text"], f"заменил бы на {READY[0]}")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.module.command_status(self.cfg, self.now)
        self.assertIn("Наблюдение: включено, советует", out.getvalue())
        self.assertIn(f"назад: {MAIN} - заменил бы на {READY[0]}", out.getvalue())

    def test_only_a_closed_domain_is_replaced(self) -> None:
        # Закрыт внутри страны: заменяется, как и закрытый у абонентов.
        self.web = {(MAIN, ""): (28, "000")}
        self.hours(2)
        self.assertEqual(len(self.replaced), 1)
        # Сломан везде; сломано место проверки: замена не поможет или не доказана.
        for web in ({(MAIN, ""): (28, "000"), (MAIN, "awg3"): (28, "000")},
                    {(MAIN, ""): (28, "000"), (SPARE, ""): (28, "000")}):
            with self.subTest(web=web):
                shutil.rmtree(self.cfg.state_dir)
                self.cfg.state_dir.mkdir()
                self.mode("act")
                self.replaced.clear()
                self.front, self.web = dict(SILENT, queue=list(READY), retired=[]), web
                self.hours(3)
                self.assertEqual((self.replaced, self.journal()), ([], []))

    def test_last_ready_domain_is_left_to_the_owner(self) -> None:
        for queue, words in ((READY[:1], f"остался один ({READY[0]})"), ([], "готовых доменов в запасе нет")):
            with self.subTest(queue=queue):
                shutil.rmtree(self.cfg.state_dir)
                self.cfg.state_dir.mkdir()
                self.assertIn("Сейчас замены не будет", self.mode("act"))
                self.sent.clear()
                self.tick(dict(SILENT, queue=queue, retired=[]))
                self.hours(5)
                self.assertEqual((self.replaced, self.journal()), ([], [(MAIN, "kept")]))
                self.assertEqual(len(self.sent), 2)
                self.assertNotIn("заменит его сам", self.sent[0])
                self.assertIn(words, self.sent[1])

    def test_one_replacement_a_day(self) -> None:
        self.hours(2)
        self.assertEqual(len(self.replaced), 1)
        # Через два часа закрыт и второй домен, а в запасе снова два готовых.
        working, silent = SILENT["domains"][1], SILENT["domains"][0]
        self.front = dict(SILENT, queue=["three.example.net", "four.example.net"], retired=[MAIN], domains=[
            {**silent, "name": SPARE}, {**working, "name": READY[0]}])
        first = self.module.read_journal(self.cfg)[-1]["at"]
        self.hours(3)
        self.assertEqual(len(self.replaced), 1)
        self.assertIn(f"за последние сутки уже заменён {MAIN}. Позже он сделает это сам", self.sent[-1])
        while len(self.replaced) < 2:
            self.tick()
        self.assertEqual(self.replaced[-1], [SPARE])
        self.assertLessEqual(self.now - first, 24 * 3600 + 300)
        self.assertGreaterEqual(self.now - first, 24 * 3600)

    def test_failed_replacement_is_repeated_in_six_hours(self) -> None:
        self.on_replace = lambda _name: "main.example не заменён: ни один домен из очереди не прошёл проверку."
        self.hours(2)
        self.assertEqual((len(self.replaced), self.journal()), (1, [(MAIN, "failed")]))
        self.assertIn("не прошёл проверку. Следующая попытка через шесть часов", self.sent[-1])
        self.hours(4.5)
        self.assertEqual(len(self.replaced), 1)
        self.on_replace = self.front_replaces
        self.hours(1.5)
        self.assertEqual((len(self.replaced), self.journal()[-1]), (2, (MAIN, "replaced")))

    def test_answer_of_front_decides_when_the_channel_breaks_after_the_command(self) -> None:
        def broken(name: str) -> str:
            self.front_replaces(name)
            return "Соединение оборвалось."

        self.on_replace = broken
        self.hours(2)
        self.assertEqual(self.journal(), [(MAIN, "replaced")])
        self.assertIn(f"вместо него {READY[0]}", self.sent[-1])

    def test_replacement_that_front_finished_later_is_told_and_counted(self) -> None:
        self.on_replace = lambda _name: "FRONT не закончил команду за 250 с: связь закрыта."
        self.hours(2)
        self.assertIn("не закончил команду", self.sent[-1])
        self.front_replaces(MAIN)
        self.tick()
        self.assertEqual(self.journal(), [(MAIN, "failed"), (MAIN, "replaced")])
        self.assertIn(f"{MAIN} всё же заменён", self.sent[-1])
        told = len(self.sent)
        self.hours(1)
        self.assertEqual((len(self.replaced), len(self.sent)), (1, told))

    def test_program_waits_longer_than_the_channel_and_the_unit_longer_than_both(self) -> None:
        remote = (ROOT / "roles/cascade_check/templates/kalimera-remote.py.j2").read_text(encoding="utf-8")
        channel = sum(int(re.search(rf"^{name} = (\d+)$", remote, re.M).group(1))
                      for name in ("CONNECT_TIMEOUT", "DEFAULT_TIMEOUT"))
        unit = (ROOT / "roles/domain_watch/templates/kalimera-domains.service.j2").read_text(encoding="utf-8")
        limit = int(re.search(r"^TimeoutStartSec=(\d+)$", unit, re.M).group(1))
        self.assertLess(channel, self.module.REPLACE_SECONDS)
        # Два запроса FRONT, замена и три сообщения.
        self.assertGreater(limit, 2 * 90 + self.module.REPLACE_SECONDS + 3 * 45)

    def test_interrupted_replacement_is_not_repeated_at_once(self) -> None:
        def killed(_name: str) -> str:
            raise KeyboardInterrupt

        self.on_replace = killed
        with self.assertRaises(KeyboardInterrupt):
            self.hours(2)
        self.assertEqual(self.journal(), [(MAIN, "failed")])
        self.on_replace = self.front_replaces
        self.hours(5)
        self.assertEqual(len(self.replaced), 1)

    def test_several_silent_domains_of_an_unknown_cdn_are_left_to_the_owner(self) -> None:
        third = {**SILENT["domains"][0], "name": "third.example.net", "role": "spare"}
        self.front = dict(SILENT, queue=list(READY), retired=[], domains=[*SILENT["domains"], third])
        self.hours(3)
        self.assertEqual(self.replaced, [])
        self.assertIn("чей у них CDN, не видно", self.sent[-1])
        # Видно, что CDN у них разные: закрыты сами домены, и первый заменяется.
        self.owners = {MAIN: "cdn-one.example", SPARE: "cdn-two.example", "third.example.net": "cdn-three.example"}
        self.tick()
        self.assertEqual(self.replaced, [[MAIN]])

    def test_deploy_and_works_postpone_the_replacement(self) -> None:
        self.hours(0.5)
        for name in ("deploy", "works"):
            mark = self.root / name
            for _ in range(24):
                mark.write_text(str(self.now + 3600) + "\n", encoding="ascii")
                os.utime(mark, (self.now, self.now))
                self.tick()
            mark.unlink()
            self.assertEqual(self.replaced, [], name)
        self.tick()
        self.assertEqual(self.replaced, [[MAIN]])

    def test_domain_that_came_back_starts_the_count_again(self) -> None:
        self.hours(0.5)
        self.tick(dict(ALIVE, queue=list(READY), retired=[]))
        self.tick(dict(SILENT, queue=list(READY), retired=[]))
        since = self.state()["domains"][MAIN]["since"]
        while not self.replaced:
            self.tick()
        self.assertGreaterEqual(self.now - since, 3600)

    def test_choice_and_journal_survive_off_and_on(self) -> None:
        self.hours(2)
        for on in (False, True):
            with contextlib.redirect_stdout(io.StringIO()):
                self.module.command_switch(self.cfg, on)
        self.assertEqual((self.module.read_mode(self.cfg), self.journal()), ("act", [(MAIN, "replaced")]))
        self.cfg.mode_file.write_text("bogus", encoding="ascii")
        self.assertEqual(self.module.read_mode(self.cfg), "advise")
        for text in ("{", '{"a": 1}', '[1, {"at": -1}, {"at": 5, "name": "a b", "result": "replaced", "text": ""}]'):
            self.cfg.journal_file.write_text(text, encoding="ascii")
            self.assertEqual(self.module.read_journal(self.cfg), [])


class ScreenTests(WatchCase):
    def output(self, call, *arguments: object) -> tuple:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(self.module, "provider", lambda _name: ""):
            code = call(*arguments)
        return code, out.getvalue()

    def test_status_reads_the_last_check_only(self) -> None:
        code, text = self.output(self.module.command_status, self.cfg, self.now)
        self.assertIn("Проверок ещё не было", text)
        self.tick(SILENT)
        self.tick()
        asked = len(self.asked)
        code, text = self.output(self.module.command_status, self.cfg, self.now + 60)
        self.assertEqual((code, len(self.asked)), (0, asked))
        self.assertIn("Наблюдение: включено", text)
        self.assertIn("закрыт у абонентов", text)
        self.assertIn(f"Итог: молчит {MAIN}", text)

    def test_check_shows_the_reason_now_and_writes_nothing(self) -> None:
        self.web = {(MAIN, ""): (6, "000")}
        self.front = SILENT
        code, text = self.output(self.module.command_check, self.cfg)
        self.assertEqual(code, 1)
        self.assertIn("закрыт внутри страны: имя не находится в DNS", text)
        self.assertFalse(self.cfg.state_file.exists())
        self.front = ALIVE
        code, text = self.output(self.module.command_check, self.cfg)
        self.assertEqual(code, 0)
        self.assertIn("Итог: телефоны приходят через все домены (2)", text)
        self.front = answer(active=False)
        self.assertIn("сравнивать домены не с чем", self.output(self.module.command_check, self.cfg)[1])

    def test_status_text_is_laid_out_by_the_common_renderer(self) -> None:
        import test_status_screen as status
        self.tick(SILENT)
        self.tick()
        _code, text = self.output(self.module.command_status, self.cfg, self.now)
        namespace = status.render_namespace("entry")
        screen = "\n".join(namespace["render_text"](namespace["KalimeraUi"](), "домены CDN у телефонов", text.splitlines()))
        self.assertIn("Последний приход", screen)
        self.assertIn("Наблюдение", screen)
        self.assertIn(f"молчит {MAIN}", " ".join(screen.split()))

    def test_report_row(self) -> None:
        self.assertIsNone(self.module.report_row(self.cfg, self.now))
        self.tick(ALIVE)
        self.assertEqual(self.module.report_row(self.cfg, self.now)[0], "OK")
        self.assertEqual(self.module.report_row(self.cfg, self.now + 7200)[0], "WARN")
        self.tick(answer((MAIN, "blind"), (SPARE, "blind")))
        self.assertIn("Referer", self.module.report_row(self.cfg, self.now)[2])
        self.tick(SILENT)
        self.tick()
        row = self.module.report_row(self.cfg, self.now)
        self.assertEqual(row[0], "WARN")
        self.assertIn(f"{MAIN} закрыт у абонентов", row[2])
        self.tick(answer(active=False))
        self.assertIsNone(self.module.report_row(self.cfg, self.now))
        self.output(self.module.command_switch, self.cfg, False)
        self.assertIsNone(self.module.report_row(self.cfg, self.now))

    def test_replacement_is_offered_when_a_domain_is_ready(self) -> None:
        ready = dict(SILENT, queue=["queue.example.net", "bad name", 7], retired=[])
        self.tick(ready)
        self.tick()
        command = f"vless-user domains replace {MAIN}"
        self.assertIn(f"Заменить его, на ENTRY: {command}.", self.sent[0])
        self.assertIn(command, self.module.report_row(self.cfg, self.now)[3])
        for text in (self.output(self.module.command_status, self.cfg, self.now)[1],
                     self.output(self.module.command_check, self.cfg)[1]):
            self.assertIn("Готовы на замену: queue.example.net\n", text)
            self.assertIn(command, text)
        # Замена сделана на FRONT, но в inventory её ещё нет.
        self.tick(dict(ALIVE, queue=[], retired=[MAIN]))
        row = self.module.report_row(self.cfg, self.now)
        self.assertEqual((row[0], row[3]), ("WARN", "записать замену в inventory: kalimera-deploy --resume"))
        self.assertIn(f"Заменены: {MAIN}", self.output(self.module.command_status, self.cfg, self.now)[1])
        self.tick(ALIVE)
        self.assertEqual(self.module.report_row(self.cfg, self.now)[0], "OK")

    def test_off_stops_the_watch_until_on(self) -> None:
        self.tick(SILENT)
        self.output(self.module.command_switch, self.cfg, False)
        self.assertFalse(self.cfg.state_file.exists())
        self.tick()
        self.assertFalse(self.cfg.state_file.exists())
        self.assertIn("выключено", self.output(self.module.command_status, self.cfg, self.now)[1])
        self.output(self.module.command_switch, self.cfg, True)
        self.tick()
        self.assertTrue(self.cfg.state_file.exists())

    def test_on_mentions_the_three_days_only_when_it_starts_afresh(self) -> None:
        self.cfg.mode_file.write_text("act\n", encoding="ascii")
        self.tick(ALIVE)
        # Наблюдение и не выключали: домены программа помнит.
        self.assertNotIn("трое суток", self.output(self.module.command_switch, self.cfg, True)[1])
        self.output(self.module.command_switch, self.cfg, False)
        self.assertIn("через трое суток", self.output(self.module.command_switch, self.cfg, True)[1])

    @unittest.skipUnless(ROOT_USER, "программа выполняется от root")
    def test_command_line(self) -> None:
        config = self.root / "config.json"
        config.write_text(render_config({"domain_watch_state_dir": str(self.root / "cli")}), encoding="utf-8")
        environment = {**os.environ, "KALIMERA_DOMAINS_CONFIG": str(config)}

        def call(*arguments: str) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, str(PROGRAM), *arguments], env=environment, capture_output=True,
                                  text=True, check=False)

        self.assertEqual(call("bogus").returncode, 2)
        self.assertEqual(call("status", "extra").returncode, 2)
        self.assertEqual(call("--report").stdout, "")
        self.assertIn("выключено", call("off").stdout)
        self.assertIn("Наблюдение: выключено", call().stdout)
        self.assertEqual(call("tick").returncode, 0)
        self.assertIn("включено", call("on").stdout)
        self.assertIn("Не больше одной замены в сутки", call("act").stdout)
        self.assertIn("действует", call().stdout)
        self.assertIn("советует", call("advise").stdout)
        self.assertEqual((self.root / "cli").stat().st_mode & 0o777, 0o700)


# --- Роль ---


def ansible_environment() -> jinja2.Environment:
    result = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True)
    result.filters["bool"] = lambda value: value is True or str(value).strip().lower() in ("true", "yes", "1", "on")
    result.filters["to_nice_json"] = lambda value, indent=4, ensure_ascii=True: json.dumps(
        value, indent=indent, sort_keys=True, ensure_ascii=ensure_ascii)
    return result


def render_config(changes: dict | None = None) -> str:
    defaults = yaml.safe_load((WATCH / "defaults" / "main.yml").read_text(encoding="utf-8"))
    values = {**defaults, "entry_exit_table": 100, "entry_exit_interface": "awg3", **(changes or {})}
    return ansible_environment().from_string((WATCH / "templates" / "config.json.j2").read_text(encoding="utf-8")).render(**values)


class RoleTests(unittest.TestCase):
    DEFAULTS = yaml.safe_load((WATCH / "defaults" / "main.yml").read_text(encoding="utf-8"))

    def active(self, front: dict | None, **values: object) -> bool:
        hosts = {} if front is None else {"front-managed": front}
        template = ansible_environment().from_string(self.DEFAULTS["domain_watch_active"])
        context = {"domain_watch_enabled": True, "awg_node_role": "entry", "hostvars": hosts,
                   "domain_watch_front": "" if front is None else "front-managed", **values}
        return template.render(**context).strip() == "True"

    def test_role_is_on_only_where_there_is_something_to_compare(self) -> None:
        front = {"front_access_modes": ["cdn"], "front_spare_cdn_domains": [SPARE]}
        self.assertTrue(self.active(front))
        self.assertFalse(self.active(None))
        self.assertFalse(self.active(front, domain_watch_enabled=False))
        self.assertFalse(self.active(front, awg_node_role="exit"))
        self.assertFalse(self.active(front, cascade_check_remote_enabled=False))
        for change in ({"front_spare_cdn_domains": []}, {"front_spare_cdn_auto": False}, {"front_access_modes": ["direct"]},
                       {"front_domain_sensor_enabled": False}):
            with self.subTest(change=change):
                self.assertFalse(self.active({**front, **change}))

    def test_configuration_of_the_program(self) -> None:
        document = json.loads(render_config())
        self.assertEqual(document["front_command"], ["/usr/local/libexec/kalimera-remote", "call", "--tier", "open", "--",
                                                     "front", "vless-user", "domains", "--json"])
        # Замену выполняет служба от root: пароль sudo спрошен, когда владелец включал режим.
        self.assertEqual(document["replace_command"], ["/usr/local/libexec/kalimera-remote", "call", "--tier", "password",
                                                       "--", "front", "vless-user", "domains", "replace"])
        self.assertEqual((document["interfaces"], document["notify_command"], document["table"]), (["awg3"], [], 100))
        document = json.loads(render_config({"entry_standby_exit_enabled": True, "entry_third_exit_enabled": True,
                                             "awg_telegram_monitor_enabled": True}))
        self.assertEqual(document["interfaces"], ["awg3", "awg4", "awg5"])
        self.assertEqual(document["notify_command"], ["/usr/local/sbin/awg-telegram-monitor", "--notify"])
        load_program().Config(document) if os.name != "nt" else None

    def test_role_runs_after_the_channel_to_front_is_set_up(self) -> None:
        for name in ("site.yml", "entry.yml"):
            plays = yaml.safe_load((ROOT / "playbooks" / name).read_text(encoding="utf-8"))
            holders = [play for play in plays if "domain_watch" in [
                item.get("role") if isinstance(item, dict) else item for item in play.get("roles", [])]]
            with self.subTest(playbook=name):
                self.assertEqual([play["hosts"] for play in holders], ["entry"])
                order = [item["role"] if isinstance(item, dict) else item for item in holders[0]["roles"]]
                self.assertLess(order.index("cascade_check"), order.index("domain_watch"))
                self.assertLess(order.index("domain_watch"), order.index("settings"))

    def test_every_file_of_the_role_is_removed_when_it_is_off(self) -> None:
        tasks = yaml.safe_load((WATCH / "tasks" / "main.yml").read_text(encoding="utf-8"))
        removed = next(task for task in tasks if task["name"].startswith("Удаление файлов"))
        self.assertEqual(sorted(removed["loop"]), sorted([
            "/etc/systemd/system/{{ domain_watch_timer_name }}", "/etc/systemd/system/{{ domain_watch_service_name }}",
            "{{ domain_watch_command_path }}", "{{ domain_watch_config_dir }}", "{{ domain_watch_state_dir }}"]))
        for task in tasks:
            if "ansible.builtin.meta" not in task:
                with self.subTest(task=task["name"]):
                    self.assertIn("awg_node_role == 'entry'", task["when"])

    def test_unit_lets_the_channel_write_its_refusal_mark(self) -> None:
        # Без этой отметки отвергнутый ключ повторялся бы раз в пять минут.
        unit = (WATCH / "templates" / "kalimera-domains.service.j2").read_text(encoding="utf-8")
        remote = (ROOT / "roles/cascade_check/templates/kalimera-remote.py.j2").read_text(encoding="utf-8")
        writable = re.search(r"^ReadWritePaths=(.+)$", unit, re.M).group(1)
        folder = re.search(r"^READY_DIR = Path\(\{\{ (cascade_check_remote_ready_dir \| default\('[^']+'\)) \| to_json",
                           remote, re.M).group(1)
        self.assertIn("-{{ " + folder + " }}", writable)

    def test_silence_threshold_is_the_same_everywhere(self) -> None:
        front = yaml.safe_load((ROOT / "roles/front/defaults/main.yml").read_text(encoding="utf-8"))
        manager = (TEMPLATES / "vless-user.py.j2").read_text(encoding="utf-8")
        for name in ("front_domain_sensor_silent_seconds", "front_domain_sensor_online_gap_seconds"):
            fallback = re.search(name + r" \| default\((\d+)\)", manager).group(1)
            self.assertEqual(int(fallback), front[name])
        condition = front["front_domain_sensor_active"]
        for part in ("front_spare_cdn_auto", "front_spare_cdn_domains", "packet-up", "front_xhttp_client_headers"):
            self.assertIn(part, condition)


class UpdatesTests(unittest.TestCase):
    def test_spare_domains_are_watched_for_registration_and_certificate(self) -> None:
        text = (ROOT / "roles/operations/templates/kalimera-updates.sh.j2").read_text(encoding="utf-8")
        self.assertIn('for name in "$ORIGIN_DOMAIN" "$CDN_DOMAIN" $SPARE_CDN_DOMAINS; do', text)
        self.assertIn('check_certificate "запасного CDN-домена $name" "$name" "$name"', text)


# Тесты запасного CDN, сайта и пары Xray запускают их собственные модули.
def load_tests(loader: unittest.TestLoader, _tests: object, _pattern: object) -> unittest.TestSuite:
    suite = unittest.TestSuite()
    for case in (ReceiverTests, NginxTests, ProfileTests, RealClientTests, DecisionTests,
                 ActTests, ScreenTests, RoleTests, UpdatesTests):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()
