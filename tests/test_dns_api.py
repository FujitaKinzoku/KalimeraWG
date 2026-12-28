"""A-записи имён каскада через API провайдера DNS.

Когда новый сервер занимает место прежнего, имя, по которому к нему ходят,
должно указать на новый адрес. Раньше запись менял владелец в панели провайдера,
и восстановление ждало его. С ключом API установщик меняет запись сам.

Здесь проверяются: вызовы провайдера (модуль scripts/lib/dns_api.py) на стенде в
памяти с теми же путями и формой ответов, что у Cloudflare API v4, и настоящим
HTTP на локальном сервере; хранение ключа на контроллере; команда kalimera-deploy
--dns-api; смена записи при восстановлении FRONT и замене EXIT и возврат прежнего
значения, если команда не дошла до записи inventory.
"""

from __future__ import annotations

import http.server
import io
import json
import re
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

import test_replace_exit
from test_front_restore import NEW, OLD, ORIGIN, RestoreCase, state_archive
from test_standby_exit import deploy

NEW_EXIT = test_replace_exit.NEW
OLD_EXIT = test_replace_exit.OLD

ROOT = Path(__file__).parents[1]
dns_api = deploy.dns_api
ZONE = "0123456789abcdef0123456789abcdef"
OTHER_ZONE = "fedcba9876543210fedcba9876543210"
# Значение собрано из частей: это не ключ, и искатель секретов не должен принять его за ключ.
TOKEN = "cfut_" + "Example" * 4
TLS_NAME = "st-4k7m2x.example.com"


class FakeCloudflare:
    """Провайдер DNS в памяти: пути и форма ответов Cloudflare API v4."""

    def __init__(self) -> None:
        self.zones = {"example.com": ZONE}
        self.records: dict[str, dict] = {}
        self.calls: list[tuple[str, str, dict | None]] = []
        self.token = TOKEN
        self.zone_read = True
        self.dns_write = True
        self.down = False
        self.status = "active"
        self.expires_on = "2027-06-01T00:00:00Z"
        self.user_token = True
        self.identical_refused = False
        # Запись применена, а ответ до установщика не дошёл (один раз).
        self.lose_answer = False
        # Провайдер отвечает на запись этим кодом и ничего не меняет.
        self.write_status = 0
        self.serial = 0

    def add(self, name: str, content: str, ttl: int = 1, proxied: bool = False, zone: str = ZONE) -> str:
        self.serial += 1
        identifier = f"{self.serial:032x}"
        self.records[identifier] = {"id": identifier, "zone": zone, "type": "A", "name": name,
                                    "content": content, "ttl": ttl, "proxied": proxied}
        return identifier

    def content(self, name: str) -> list[str]:
        return [record["content"] for record in self.records.values() if record["name"] == name]

    def writes(self) -> list[tuple[str, str, dict | None]]:
        return [call for call in self.calls if call[0] in ("POST", "PATCH")]

    @staticmethod
    def answer(status: int, result: object = None, error: tuple[int, str] | None = None) -> tuple[int, bytes]:
        document = {"success": error is None, "errors": [], "messages": [], "result": result}
        if error is not None:
            document["errors"] = [{"code": error[0], "message": error[1]}]
        return status, json.dumps(document).encode("utf-8")

    def public(self, record: dict) -> dict:
        return {key: value for key, value in record.items() if key != "zone"}

    def transport(self, method: str, url: str, token: str, body: dict | None) -> tuple[int, bytes]:
        self.calls.append((method, url, body))
        if self.down:
            raise dns_api.DnsApiError("нет связи с API провайдера DNS (TimeoutError)")
        parsed = urllib.parse.urlsplit(url)
        assert (parsed.scheme, parsed.netloc) == ("https", "api.cloudflare.com"), url
        path = parsed.path.removeprefix("/client/v4")
        query = {key: values[0] for key, values in urllib.parse.parse_qs(parsed.query).items()}
        if token != self.token:
            return self.answer(403, error=(9109, "Invalid access token"))
        if path == "/user/tokens/verify":
            if not self.user_token:
                return self.answer(401, error=(1000, "Invalid API Token"))
            return self.answer(200, {"id": "f" * 32, "status": self.status, "expires_on": self.expires_on})
        if path == "/zones" and method == "GET":
            if not self.zone_read:
                return self.answer(403, error=(9109, "Unauthorized to access requested resource"))
            name = query.get("name", "")
            found = [{"id": self.zones[name], "name": name, "status": "active"}] if name in self.zones else []
            return self.answer(200, found)
        match = re.fullmatch(r"/zones/([0-9a-f]{32})/dns_records(?:/([0-9a-f]{32}))?", path)
        if not match:
            return self.answer(404, error=(7003, "No route for the URI"))
        zone, identifier = match.groups()
        if zone not in self.zones.values():
            return self.answer(403, error=(10000, "Authentication error"))
        if method == "GET" and identifier is None:
            found = [self.public(record) for record in self.records.values()
                     if record["zone"] == zone and record["type"] == query.get("type", record["type"])
                     and record["name"] == query.get("name", record["name"])]
            return self.answer(200, found)
        if not self.dns_write:
            return self.answer(403, error=(10000, "Authentication error"))
        if self.write_status:
            return self.answer(self.write_status, error=(1000, "Upstream error"))
        if method == "POST" and identifier is None:
            created = self.add(body["name"], body["content"], body["ttl"], body["proxied"], zone)
            return self.lost() or self.answer(200, self.public(self.records[created]))
        if method == "PATCH" and identifier in self.records:
            record = self.records[identifier]
            if self.identical_refused and all(record[key] == body.get(key, record[key])
                                              for key in ("name", "content", "ttl", "proxied")):
                return self.answer(400, error=(81058, "A record with those settings already exists."))
            self.records[identifier].update(
                {key: body[key] for key in ("name", "content", "ttl", "proxied") if key in body})
            return self.lost() or self.answer(200, self.public(self.records[identifier]))
        return self.answer(404, error=(81044, "Record does not exist."))

    def lost(self) -> None:
        if self.lose_answer:
            self.lose_answer = False
            raise dns_api.DnsApiError("нет связи с API провайдера DNS (TimeoutError)")

    def client(self, token: str = TOKEN) -> object:
        return dns_api.Cloudflare(token, self.transport)


class ClientTests(unittest.TestCase):
    """Вызовы провайдера: что отправляется и как читается ответ."""

    def setUp(self) -> None:
        self.cloud = FakeCloudflare()
        self.client = self.cloud.client()

    def refused(self, action: object, *arguments: object) -> str:
        with self.assertRaises(dns_api.DnsApiError) as stopped:
            action(*arguments)
        self.assertNotIn(TOKEN, str(stopped.exception))
        return str(stopped.exception)

    def test_zone_is_found_from_the_name_towards_the_root(self) -> None:
        self.assertEqual(self.client.zone_of("front.example.com"), (ZONE, "example.com"))
        asked = [urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["name"][0]
                 for _method, url, _body in self.cloud.calls]
        # Корневой домен верхнего уровня не спрашивается.
        self.assertEqual(asked, ["front.example.com", "example.com"])
        self.cloud.zones["eu.example.com"] = OTHER_ZONE
        self.assertEqual(self.client.zone_of("st-1.eu.example.com"), (OTHER_ZONE, "eu.example.com"))
        self.assertIsNone(self.client.zone_of("front.example.org"))

    def test_existing_record_is_changed_in_place(self) -> None:
        identifier = self.cloud.add("front.example.com", OLD, ttl=120)
        self.cloud.add("other.example.com", "198.51.100.99")
        previous, current = self.client.point(ZONE, "Front.Example.com.", NEW)
        self.assertEqual((previous.content, previous.ttl), (OLD, 120))
        self.assertEqual((current.id, current.content, current.ttl, current.proxied), (identifier, NEW, 120, False))
        self.assertEqual(self.cloud.content("front.example.com"), [NEW])
        self.assertEqual(self.cloud.content("other.example.com"), ["198.51.100.99"])
        method, url, body = self.cloud.writes()[0]
        self.assertEqual((method, url), ("PATCH", f"{dns_api.API_ROOT}/zones/{ZONE}/dns_records/{identifier}"))
        # Запись отправляется целиком: так её вид не зависит от того, какие поля
        # провайдер считает обязательными.
        self.assertEqual(body, {"type": "A", "name": "front.example.com", "content": NEW, "ttl": 120,
                                "proxied": False})
        # Запись, которая уже указывает на адрес, не переписывается.
        self.cloud.calls.clear()
        previous, current = self.client.point(ZONE, "front.example.com", NEW)
        self.assertEqual(previous, current)
        self.assertEqual(self.cloud.writes(), [])

    def test_long_ttl_is_lowered_and_short_one_is_kept(self) -> None:
        for ttl, expected in ((3600, 60), (1, 1), (300, 300), (60, 60)):
            with self.subTest(ttl=ttl):
                cloud = FakeCloudflare()
                cloud.add("front.example.com", OLD, ttl=ttl)
                _previous, current = cloud.client().point(ZONE, "front.example.com", NEW)
                self.assertEqual(current.ttl, expected)
        # «Авто» провайдера - это пять минут.
        self.assertEqual(dns_api.Record("a" * 32, "x.example.com", OLD, 1, False).seconds, 300)
        # Долгий срок снижается и тогда, когда адрес уже верный.
        cloud = FakeCloudflare()
        cloud.add("front.example.com", NEW, ttl=3600)
        _previous, current = cloud.client().point(ZONE, "front.example.com", NEW)
        self.assertEqual((current.content, current.ttl), (NEW, 60))

    def test_missing_record_is_created(self) -> None:
        previous, current = self.client.point(ZONE, "front.example.com", NEW)
        self.assertIsNone(previous)
        self.assertEqual((current.content, current.ttl, current.proxied), (NEW, 60, False))
        method, url, body = self.cloud.writes()[0]
        self.assertEqual((method, url), ("POST", f"{dns_api.API_ROOT}/zones/{ZONE}/dns_records"))
        self.assertEqual(body["type"], "A")

    def test_record_the_installer_must_not_guess_about_is_refused(self) -> None:
        self.cloud.add("front.example.com", OLD)
        self.cloud.add("front.example.com", "198.51.100.44")
        self.assertIn("несколько A-записей", self.refused(self.client.point, ZONE, "front.example.com", NEW))
        cloud = FakeCloudflare()
        cloud.add("front.example.com", OLD, proxied=True)
        self.assertIn("проксируется", self.refused(cloud.client().point, ZONE, "front.example.com", NEW))
        self.assertEqual(cloud.content("front.example.com"), [OLD])
        self.assertIn("не адрес IPv4", self.refused(self.client.point, ZONE, "front.example.com", "2001:db8::1"))
        self.assertIn("не похоже на доменное", self.refused(self.client.point, ZONE, "front example", NEW))
        self.assertIn("32 шестнадцатеричных", self.refused(self.client.a_records, "../zones", "front.example.com"))
        self.assertEqual(self.cloud.writes(), [])

    def test_previous_value_is_put_back(self) -> None:
        self.cloud.add("front.example.com", OLD, ttl=3600)
        previous, _current = self.client.point(ZONE, "front.example.com", NEW)
        self.client.put_back(ZONE, previous)
        record = next(iter(self.cloud.records.values()))
        self.assertEqual((record["content"], record["ttl"]), (OLD, 3600))

    def test_refusals_are_told_in_words_without_the_key(self) -> None:
        self.cloud.add("front.example.com", OLD)
        message = self.refused(self.cloud.client(TOKEN[::-1]).a_records, ZONE, "front.example.com")
        self.assertIn("HTTP 403: 9109 Invalid access token", message)
        self.assertIn("право изменять DNS этой зоны, срок действия и разрешённые адреса", message)
        self.cloud.dns_write = False
        self.assertIn("отклонил запрос", self.refused(self.client.point, ZONE, "front.example.com", NEW))
        self.cloud.down = True
        self.assertIn("нет связи", self.refused(self.client.a_records, ZONE, "front.example.com"))
        for token in ("", "two words", "line\nbreak"):
            self.assertIn("ключ API пуст или содержит", self.refused(dns_api.Cloudflare, token))

    def test_unexpected_answers_are_not_trusted(self) -> None:
        def client(status: int, raw: bytes) -> object:
            return dns_api.Cloudflare(TOKEN, lambda *_arguments: (status, raw))

        self.assertIn("не разбирается (HTTP 200)", self.refused(client(200, b"<html>").a_records, ZONE, "a.example.com"))
        self.assertIn("ограничил число запросов", self.refused(client(429, b"{}").a_records, ZONE, "a.example.com"))
        # Успешный код без success: true успехом не считается.
        self.assertIn("ответил отказом (HTTP 200)",
                      self.refused(client(200, b'{"success": false, "result": []}').a_records, ZONE, "a.example.com"))
        # Сообщение провайдера печатается одной строкой без управляющих знаков.
        noisy = json.dumps({"success": False, "errors": [{"code": 1, "message": "bad\x1b[31m\nthing" + "x" * 500}]})
        message = self.refused(client(500, noisy.encode()).a_records, ZONE, "a.example.com")
        self.assertNotIn("\x1b", message)
        self.assertNotIn("\n", message)
        self.assertLess(len(message), 260)
        # Чужие записи в ответе не принимаются за записи имени.
        foreign = json.dumps({"success": True, "result": [
            {"id": "a" * 32, "type": "A", "name": "evil.example.com", "content": OLD, "ttl": 1},
            {"id": "b" * 32, "type": "CNAME", "name": "a.example.com", "content": "x.example.net", "ttl": 1},
            {"id": "not-an-id", "type": "A", "name": "a.example.com", "content": OLD, "ttl": 1},
        ]})
        self.assertEqual(client(200, foreign.encode()).a_records(ZONE, "a.example.com"), [])
        # Провайдер ответил успехом, но записал не то.
        wrong = json.dumps({"success": True, "result": {"id": "a" * 32, "type": "A", "name": "a.example.com",
                                                        "content": OLD, "ttl": 60}})
        record = dns_api.Record("a" * 32, "a.example.com", NEW, 60, False)
        self.assertIn("не подтвердил запись", self.refused(client(200, wrong.encode()).put_back, ZONE, record))

    def test_write_without_an_answer_is_told_apart_from_a_refusal(self) -> None:
        # Явный отказ: запись не тронута. Обрыв связи и ответ 5xx этого не говорят.
        self.cloud.add("front.example.com", OLD)
        self.cloud.dns_write = False
        with self.assertRaises(dns_api.DnsApiError) as stopped:
            self.client.point(ZONE, "front.example.com", NEW)
        self.assertNotIsInstance(stopped.exception, dns_api.DnsWriteUnconfirmed)
        self.assertTrue(stopped.exception.denied)
        self.cloud.dns_write = True
        for prepare in (lambda: setattr(self.cloud, "lose_answer", True),
                        lambda: setattr(self.cloud, "write_status", 502)):
            prepare()
            with self.assertRaises(dns_api.DnsWriteUnconfirmed) as stopped:
                self.client.point(ZONE, "front.example.com", NEW)
            self.assertEqual((stopped.exception.previous.content, stopped.exception.wanted.content), (OLD, NEW))
            self.client.put_back(ZONE, stopped.exception.previous) if not self.cloud.write_status else None
            self.cloud.write_status = 0
        self.assertEqual(self.cloud.content("front.example.com"), [OLD])

    def test_anything_the_transport_throws_is_one_kind_of_failure(self) -> None:
        import http.client

        for error in (http.client.IncompleteRead(b""), RuntimeError("x"), TimeoutError()):
            def broken(*_arguments: object, error: Exception = error) -> tuple[int, bytes]:
                raise error

            message = self.refused(dns_api.Cloudflare(TOKEN, broken).a_records, ZONE, "a.example.com")
            self.assertIn(f"нет связи с API провайдера DNS ({type(error).__name__})", message)

    def test_record_fields_are_taken_only_in_their_expected_shape(self) -> None:
        # Имя и адрес записи попадают на экран: чужой текст в них не принимается.
        def client(result: object) -> object:
            raw = json.dumps({"success": True, "result": result}).encode()
            return dns_api.Cloudflare(TOKEN, lambda *_arguments: (200, raw))

        base = {"id": "a" * 32, "type": "A", "name": "a.example.com", "content": OLD, "ttl": 60}
        for field, value in (("content", OLD + "\x1b[31m"), ("content", "not-an-address"),
                             ("name", "a.example.com\x1b]0;x\x07")):
            with self.subTest(field=field):
                message = self.refused(client([dict(base, **{field: value})]).a_records, ZONE, "a.example.com")
                self.assertIn("A-запись неожиданного вида", message)
                self.assertNotIn("\x1b", message)
        # Срок хранения, который не число, не роняет разбор.
        raw = json.dumps({"success": True, "result": [dict(base, ttl=1e400)]}).encode()
        records = dns_api.Cloudflare(TOKEN, lambda *_arguments: (200, raw)).a_records(ZONE, "a.example.com")
        self.assertEqual(records[0].ttl, 1)
        # Ответ на запись с другим именем подтверждением не считается.
        record = dns_api.Record("a" * 32, "a.example.com", NEW, 60, False)
        other = dict(base, name="b.example.com", content=NEW)
        self.assertIn("не подтвердил запись", self.refused(client(other).put_back, ZONE, record))

    def test_token_state_is_information_only(self) -> None:
        self.assertEqual(self.client.token_state(), {"status": "active", "expires_on": "2027-06-01T00:00:00Z"})
        # Ключ учётной записи этим вызовом не проверяется: это не отказ.
        self.cloud.user_token = False
        self.assertIsNone(self.client.token_state())


class Handler(http.server.BaseHTTPRequestHandler):
    seen: list[dict] = []

    def answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        Handler.seen.append({"method": self.command, "path": self.path, "body": self.rfile.read(length),
                             "authorization": self.headers.get("Authorization"),
                             "agent": self.headers.get("User-Agent")})
        if self.path.startswith("/client/v4/moved"):
            # Перенаправление на другой адрес: по нему ключ уйти не должен.
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/client/v4/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        refused = self.path.startswith("/client/v4/refused")
        payload = json.dumps({"success": not refused, "errors": [{"code": 10000, "message": "Authentication error"}]
                              if refused else [], "result": [] if not refused else None}).encode()
        self.send_response(403 if refused else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_PATCH = do_POST = answer

    def log_message(self, *_arguments: object) -> None:
        pass


class HttpTests(unittest.TestCase):
    """Настоящий HTTP-запрос к локальному серверу: заголовки, тело, отказ и обрыв связи."""

    def setUp(self) -> None:
        Handler.seen = []
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.shutdown)
        root = f"http://127.0.0.1:{self.server.server_address[1]}/client/v4"
        patcher = mock.patch.object(dns_api, "API_ROOT", root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_request_carries_the_key_only_in_the_header(self) -> None:
        client = dns_api.Cloudflare(TOKEN)
        self.assertEqual(client.a_records(ZONE, "front.example.com"), [])
        request = Handler.seen[0]
        self.assertEqual(request["authorization"], f"Bearer {TOKEN}")
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["path"],
                         f"/client/v4/zones/{ZONE}/dns_records?type=A&name=front.example.com&per_page=100")
        self.assertNotIn(TOKEN, request["path"])
        # Имя проекта и адрес владельца в запросе не называются.
        self.assertEqual(request["agent"], "dns-record-client")
        status, raw = dns_api.send("PATCH", f"{dns_api.API_ROOT}/zones/{ZONE}/dns_records/{'a' * 32}", TOKEN,
                                   {"content": NEW})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(Handler.seen[1]["body"]), {"content": NEW})
        self.assertTrue(json.loads(raw)["success"])

    def test_redirect_is_an_answer_and_the_key_does_not_follow_it(self) -> None:
        client = dns_api.Cloudflare(TOKEN)
        with self.assertRaises(dns_api.DnsApiError) as stopped:
            client.call("GET", "/moved")
        self.assertIn("HTTP 302", str(stopped.exception))
        self.assertEqual([request["path"] for request in Handler.seen], ["/client/v4/moved"])

    def test_refusal_and_lost_connection_become_reasons(self) -> None:
        client = dns_api.Cloudflare(TOKEN)
        with self.assertRaises(dns_api.DnsApiError) as stopped:
            client.call("GET", "/refused")
        self.assertIn("HTTP 403: 10000 Authentication error", str(stopped.exception))
        self.server.shutdown()
        self.server.server_close()
        with mock.patch.object(dns_api, "TIMEOUT_SECONDS", 2), self.assertRaises(dns_api.DnsApiError) as stopped:
            client.call("GET", "/zones")
        self.assertIn("нет связи с API провайдера DNS", str(stopped.exception))
        self.assertNotIn(TOKEN, str(stopped.exception))


class KeyCase(RestoreCase):
    """Каскад с FRONT, копией его состояния и стендом провайдера DNS."""

    def setUp(self) -> None:
        super().setUp()
        self.copy(state_archive())
        self.cloud = FakeCloudflare()
        self.cloud.add(ORIGIN, OLD)
        patcher = mock.patch.object(deploy, "dns_client", side_effect=self.cloud.client)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(deploy.DNS_CHANGES.clear)

    def set_key(self, token: str = TOKEN, answers: tuple[str, ...] = (), decisions: tuple[bool, ...] = ()) -> str:
        typed = iter(answers)
        decided = iter(decisions)
        output = io.StringIO()
        with mock.patch.object(deploy.getpass, "getpass", return_value=token), \
                mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(typed)) as asked, \
                mock.patch.object(deploy, "prompt_bool", side_effect=lambda *_a, **_k: next(decided)) as confirmed, \
                mock.patch.object(deploy, "ui_panel") as panel, mock.patch("sys.stdout", output):
            self.asked = asked
            self.confirmed = confirmed
            self.panel = panel
            deploy.dns_api_set(self.production, self.vault_password, self.state_root)
        return output.getvalue()

    def check(self, quiet: bool = False) -> tuple[bool | None, str]:
        output = io.StringIO()
        with mock.patch("sys.stdout", output):
            result = deploy.dns_api_check(self.production, self.vault_password, self.state_root, quiet)
        return result, output.getvalue()

    def report(self) -> list[str]:
        return (self.report_dir / "dns-api").read_text(encoding="utf-8").rstrip("\n").split("\t")


class KeyTests(KeyCase):
    def test_key_is_checked_stored_encrypted_and_never_shown(self) -> None:
        before = deploy.cascade_state.inventory_digest(self.production)
        output = self.set_key()
        token_path, status_path = deploy.dns_api_location(self.state_root)
        self.assertTrue(token_path.read_text(encoding="ascii").startswith("$ANSIBLE_VAULT;"))
        for text in (token_path.read_text(encoding="ascii"), status_path.read_text(encoding="utf-8"), output,
                     (self.report_dir / "dns-api").read_text(encoding="utf-8")):
            self.assertNotIn(TOKEN, text)
        self.assertEqual(deploy.load_dns_token(self.state_root, self.vault_password), TOKEN)
        status = deploy.dns_api_status(self.state_root)
        self.assertEqual((status["provider"], status["zones"], status["names"], status["expires_on"]),
                         ("cloudflare", {"example.com": ZONE}, {ORIGIN: ZONE}, "2027-06-01T00:00:00Z"))
        self.assertIn(f"{ORIGIN} (origin-домен FRONT): указывает на {OLD}, срок хранения 300 с", output)
        self.assertIn(f"Право изменять записи проверено на {ORIGIN}: запись переписана теми же значениями.", output)
        self.assertIn("установщик меняет записи 1 из 1 имён каскада. Срок действия ключа: до 2027-06-01", output)
        # Проверка права записи ничего не изменила.
        self.assertEqual(self.cloud.content(ORIGIN), [OLD])
        self.assertEqual([call[0] for call in self.cloud.writes()], ["PATCH"])
        # Ключ лежит вне inventory: ревизия конфигурации от него не зависит.
        self.assertEqual(deploy.cascade_state.inventory_digest(self.production), before)
        self.assertNotIn(self.production, token_path.parents)
        self.assertEqual(self.report()[2:5], ["ok", "1", "1"])
        text = " ".join(self.panel.call_args.args[1])
        self.assertIn("шаблон «Edit zone DNS»", text)
        self.assertIn("Client IP Address Filtering", text)
        self.assertIn("На остальные серверы он не попадает", text)

    def test_key_that_cannot_do_the_job_is_not_saved(self) -> None:
        for prepare, reason in (
            (lambda: setattr(self.cloud, "dns_write", False), "читает записи, но не может их изменять"),
            (lambda: setattr(self.cloud, "status", "expired"), "ключ не действует (expired)"),
            (lambda: self.cloud.zones.clear(), "не даёт доступа ни к одному имени каскада"),
        ):
            with self.subTest(reason=reason):
                self.cloud.__init__()
                self.cloud.add(ORIGIN, OLD)
                prepare()
                with self.assertRaises(SystemExit) as stopped:
                    self.set_key(answers=("",))
                self.assertIn(reason, str(stopped.exception))
                self.assertIn("Ничего не сохранено", str(stopped.exception))
                self.assertIsNone(deploy.dns_api_status(self.state_root))
        with self.assertRaises(SystemExit) as stopped:
            self.set_key(token="two words")
        self.assertIn("Ключ API не принят", str(stopped.exception))
        self.assertNotIn("two words", str(stopped.exception))

    def test_refusal_that_is_not_about_rights_does_not_reject_a_good_key(self) -> None:
        # Провайдер мог бы не принять запись без изменений: о правах ключа это не говорит.
        self.cloud.identical_refused = True
        output = self.set_key()
        self.assertIn("Право изменять записи не проверено: провайдер DNS отклонил запрос (HTTP 400: 81058", output)
        self.assertIsNotNone(deploy.dns_api_status(self.state_root))
        # Настоящая замена запись меняет: значения другие.
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertTrue(deploy.dns_point(self.state_root, self.vault_password, ORIGIN, NEW, "Origin-домен"))
        self.assertEqual(self.cloud.content(ORIGIN), [NEW])

    def test_key_without_the_right_to_list_zones_takes_the_zone_id(self) -> None:
        # Ключу с одним правом на DNS зоны провайдер может не показать список зон.
        self.cloud.zone_read = False
        output = self.set_key(answers=(ZONE,))
        self.assertIn(f"Зона имени {ORIGIN} по имени не найдена", output)
        self.assertIn("Zone ID зоны, в которой лежит", self.asked.call_args.args[0])
        self.assertEqual(deploy.dns_api_status(self.state_root)["names"], {ORIGIN: ZONE})
        with self.assertRaises(SystemExit) as stopped:
            self.set_key(answers=("example.com",))
        self.assertIn("Zone ID состоит из 32 шестнадцатеричных знаков", str(stopped.exception))

    def test_long_ttl_is_lowered_ahead_of_an_accident_with_consent(self) -> None:
        record = next(iter(self.cloud.records.values()))
        record["ttl"] = 3600
        output = self.set_key(decisions=(False,))
        self.assertEqual(record["ttl"], 3600)
        self.assertIn("больше пяти минут. Снизить до 60 секунд сейчас", self.confirmed.call_args.args[0])
        output = self.set_key(decisions=(True,))
        self.assertEqual((record["ttl"], record["content"]), (60, OLD))
        self.assertIn(f"Срок хранения {ORIGIN}: 60 с.", output)

    def test_cascade_without_names_needs_no_key(self) -> None:
        deploy.yaml_write(self.front_path, {"awg_node_role": "front"})
        with self.assertRaises(SystemExit) as stopped:
            self.set_key()
        self.assertIn("Ключ API не нужен", str(stopped.exception))

    def test_check_changes_nothing_and_reports_for_cascade_check(self) -> None:
        self.assertEqual(self.check()[0], None)
        self.set_key()
        self.cloud.calls.clear()
        result, output = self.check()
        self.assertIs(result, True)
        self.assertIn("действует: записи 1 из 1 имён каскада установщик может менять", output)
        self.assertEqual(self.cloud.writes(), [])
        fields = self.report()
        self.assertEqual(len(fields), 7)
        self.assertEqual(fields[2:6], ["ok", "1", "1", "2027-06-01T00:00:00Z"])
        # Запись указывает не на сервер из inventory: ключ годен, но имя не сходится.
        next(iter(self.cloud.records.values()))["content"] = "198.51.100.99"
        result, output = self.check()
        self.assertIs(result, True)
        self.assertIn(f"указывает на 198.51.100.99, а сервер - {OLD}", output)
        self.assertEqual(self.report()[2:5], ["ok", "0", "1"])
        # Ключ отозван у провайдера.
        self.cloud.token = TOKEN[::-1]
        result, output = self.check(quiet=True)
        self.assertIs(result, False)
        self.assertIn("не прошёл проверку", output)
        self.assertEqual(self.report()[2], "fail")
        self.assertIn("HTTP 403", self.report()[6])
        self.assertNotIn(TOKEN, "\t".join(self.report()))

    def test_key_is_removed_with_a_note_about_old_copies(self) -> None:
        self.set_key()
        output = io.StringIO()
        with mock.patch("sys.stdout", output):
            deploy.dns_api_remove(self.state_root)
            deploy.dns_api_remove(self.state_root)
        self.assertIsNone(deploy.dns_api_status(self.state_root))
        self.assertFalse((self.state_root / "dns-api").exists())
        self.assertFalse((self.report_dir / "dns-api").exists())
        self.assertIn("отзовите ключ у провайдера", output.getvalue())
        self.assertIn("не был сохранён", output.getvalue())

    def test_status_screen_names_what_the_installer_changes(self) -> None:
        with mock.patch.object(deploy, "ui_panel") as panel:
            deploy.dns_api_show(self.production, self.state_root)
        self.assertIn("не сохранён", " ".join(panel.call_args.args[1]))
        self.set_key()
        with mock.patch.object(deploy, "ui_panel") as panel:
            deploy.dns_api_show(self.production, self.state_root)
        text = " ".join(panel.call_args.args[1])
        self.assertIn(f"{ORIGIN} (origin-домен FRONT): меняет установщик", text)
        self.assertNotIn(TOKEN, text)

    def test_daily_run_checks_the_key_together_with_the_copies(self) -> None:
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        body = source[source.index("def run_controller_backup("):source.index("def show_controller_backup_key(")]
        self.assertIn("dns_api_check(production, vault_password, controller_state, quiet=True)", body)
        self.assertLess(body.index("dns_api_check("), body.index("if not local_controller(hosts_document):"))
        # Ни архив с сервера, ни ответ провайдера не отменяют копию контроллера.
        self.assertEqual(body.count("except (Exception, SystemExit) as"), 2)

    def test_answer_without_the_record_does_not_break_the_check(self) -> None:
        self.set_key()
        with mock.patch.object(deploy, "dns_client", side_effect=lambda token: dns_api.Cloudflare(
                token, lambda *_arguments: (200, b'{"success": true, "result": [{"id": 5}]}'))):
            result, output = self.check(quiet=True)
        self.assertIs(result, True)
        self.assertEqual(self.report()[2:5], ["ok", "0", "1"])


class RestoreFrontTests(KeyCase):
    """Восстановление FRONT: запись origin-домена меняет установщик."""

    def test_record_is_changed_without_the_owner(self) -> None:
        self.set_key()
        self.assertTrue(self.restore(resolved=(OLD,)))
        self.assertEqual(self.cloud.content(ORIGIN), [NEW])
        self.assertEqual(self.front()["ansible_host"], NEW)
        shown = " ".join(str(call.args[0]) for call in self.printed.call_args_list if call.args)
        self.assertIn(f"A-запись {ORIGIN} изменена через API провайдера DNS ({OLD} → {NEW}", shown)
        # Адрес и пользователь нового сервера - единственные вопросы.
        self.assertEqual(self.asked.call_count, 2)
        # Команда записала inventory: запись остаётся за новым сервером.
        self.assertEqual(deploy.DNS_CHANGES, [])

    def test_provider_refusal_leaves_the_record_to_the_owner(self) -> None:
        self.set_key()
        self.cloud.down = True
        self.assertTrue(self.restore(resolved=(OLD, NEW), retry=("",)))
        shown = " ".join(str(call.args[0]) for call in self.printed.call_args_list if call.args)
        self.assertIn("через API провайдера DNS не изменена: нет связи", shown)
        self.assertIn(f"Смените A-запись на {NEW}", shown)
        self.assertEqual(self.cloud.content(ORIGIN), [OLD])

    def test_record_that_already_points_at_the_new_server_is_left_alone(self) -> None:
        self.set_key()
        self.cloud.calls.clear()
        self.assertTrue(self.restore(resolved=(NEW,)))
        self.assertEqual(self.cloud.calls, [])

    def test_command_that_stopped_before_the_inventory_puts_the_record_back(self) -> None:
        self.set_key()
        before = self.snapshot()
        with mock.patch.object(deploy, "read_production_vault", side_effect=SystemExit("Vault не открылся")), \
                self.assertRaises(SystemExit):
            self.restore(resolved=(OLD,))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.cloud.content(ORIGIN), [OLD])
        shown = " ".join(str(call.args[0]) for call in self.printed.call_args_list if call.args)
        self.assertIn(f"A-запись {ORIGIN} возвращена к прежнему значению ({OLD})", shown)

    def test_record_stays_with_the_new_server_once_the_inventory_is_being_written(self) -> None:
        # Запись Vault и inventory началась и оборвалась: каскад уже описан с новым
        # сервером, и вернуть A-запись прежнему значило бы разойтись с inventory.
        self.set_key()
        with mock.patch.object(deploy, "yaml_write", side_effect=OSError("диск переполнен")), \
                self.assertRaises(OSError):
            self.restore(resolved=(OLD,))
        self.assertEqual(self.cloud.content(ORIGIN), [NEW])
        shown = " ".join(str(call.args[0]) for call in self.printed.call_args_list if call.args)
        self.assertNotIn("возвращена к прежнему значению", shown)
        self.assertEqual(deploy.DNS_CHANGES, [])

    def test_write_the_provider_did_not_confirm_is_still_put_back(self) -> None:
        # Запись дошла до провайдера, а ответ потерялся: установщик не знает,
        # изменилась ли она, и при остановке команды возвращает прежнее значение.
        self.set_key()
        self.cloud.lose_answer = True
        output = io.StringIO()
        with mock.patch("sys.stdout", output), self.assertRaises(SystemExit):
            with deploy.dns_changes_follow_the_command():
                self.assertFalse(deploy.dns_point(self.state_root, self.vault_password, ORIGIN, NEW, "Origin-домен"))
                self.assertEqual(self.cloud.content(ORIGIN), [NEW])
                raise SystemExit("остановлено")
        self.assertIn("провайдер DNS не подтвердил изменение записи", output.getvalue())
        self.assertIn("Изменилась ли запись, неизвестно", output.getvalue())
        self.assertIn(f"A-запись {ORIGIN} возвращена к прежнему значению ({OLD})", output.getvalue())
        self.assertEqual(self.cloud.content(ORIGIN), [OLD])
        # Явный отказ провайдера: запись не тронута, возвращать нечего.
        self.cloud.dns_write = False
        with mock.patch("sys.stdout", io.StringIO()):
            with deploy.dns_changes_follow_the_command():
                self.assertFalse(deploy.dns_point(self.state_root, self.vault_password, ORIGIN, NEW, "Origin-домен"))
                self.assertEqual(deploy.DNS_CHANGES, [])

    def test_record_that_cannot_be_put_back_is_named(self) -> None:
        self.set_key()
        output = io.StringIO()
        with mock.patch("sys.stdout", output), self.assertRaises(SystemExit):
            with deploy.dns_changes_follow_the_command():
                self.assertTrue(deploy.dns_point(self.state_root, self.vault_password, ORIGIN, NEW, "Origin-домен"))
                self.cloud.down = True
                raise SystemExit("остановлено")
        self.assertIn(f"A-запись {ORIGIN} НЕ возвращена к {OLD}", output.getvalue())
        self.assertIn("Верните её у провайдера DNS вручную", output.getvalue())
        # Запись, созданную командой, установщик не удаляет: он называет её.
        self.cloud.down = False
        output = io.StringIO()
        with mock.patch("sys.stdout", output), self.assertRaises(SystemExit):
            with deploy.dns_changes_follow_the_command():
                deploy.dns_point(self.state_root, self.vault_password, "new.example.com", NEW, "Имя")
                raise SystemExit("остановлено")
        self.assertIn("A-запись new.example.com создана этой командой и оставлена", output.getvalue())

    def test_without_a_key_nothing_is_asked_of_the_provider(self) -> None:
        self.assertFalse(deploy.dns_point(self.state_root, self.vault_password, ORIGIN, NEW, "Origin-домен"))
        self.assertFalse(deploy.dns_point(None, self.vault_password, ORIGIN, NEW, "Origin-домен"))
        self.assertEqual(self.cloud.calls, [])

    def test_name_of_a_zone_the_key_does_not_see_stays_manual(self) -> None:
        self.set_key()
        output = io.StringIO()
        with mock.patch("sys.stdout", output):
            self.assertFalse(deploy.dns_point(self.state_root, self.vault_password, "front.example.org", NEW, "Имя"))
        self.assertIn("зона имени front.example.org ключу API провайдера DNS не видна", output.getvalue())


class ReplaceExitTests(test_replace_exit.ReplaceWithFallbackTransportTests):
    """Замена EXIT: имя запасного транспорта переводит на новый адрес установщик.

    Тесты родительского класса идут здесь же, со стендом провайдера и без ключа:
    прежнее поведение замены от появления ключа API не зависит.
    """

    def setUp(self) -> None:
        super().setUp()
        self.state_root = Path(self.tmp.name) / "state"
        self.state_root.mkdir()
        self.report_dir = Path(self.tmp.name) / "controller-backup"
        self.cloud = FakeCloudflare()
        self.cloud.add(TLS_NAME, OLD_EXIT, ttl=300)
        for patcher in (mock.patch.object(deploy, "dns_client", side_effect=self.cloud.client),
                        mock.patch.object(deploy, "CONTROLLER_BACKUP_DIR", self.report_dir)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(deploy.DNS_CHANGES.clear)
        self.dns = {TLS_NAME: OLD_EXIT}

    def set_key(self) -> None:
        answers = iter(("", ""))
        with mock.patch.object(deploy.getpass, "getpass", return_value=TOKEN), \
                mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(answers)), \
                mock.patch.object(deploy, "prompt_bool", return_value=False), \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            deploy.dns_api_set(self.production, self.vault_password, self.state_root)

    def test_key_covers_the_names_of_the_fallback_transport(self) -> None:
        names = deploy.cascade_dns_names(self.production)
        self.assertEqual([(name, address) for name, _what, address in names],
                         [(TLS_NAME, OLD_EXIT), ("lm-9vu8g1.example.com", "198.51.100.7")])
        self.assertIn("основной EXIT", names[0][1])
        self.set_key()
        # Записи резервного EXIT у провайдера ещё нет: её создаст замена.
        self.assertEqual(deploy.dns_api_status(self.state_root)["names"],
                         {TLS_NAME: ZONE, "lm-9vu8g1.example.com": ZONE})

    def test_name_is_moved_to_the_new_server_after_every_check(self) -> None:
        self.set_key()
        self.assertTrue(self.replace(tls_name=TLS_NAME, state_root=self.state_root))
        self.assertEqual(self.cloud.content(TLS_NAME), [NEW_EXIT])
        self.assertEqual(self.primary()["ansible_host"], NEW_EXIT)
        shown = [str(call.args[0]) for call in self.printed.call_args_list if call.args]
        announced = next(index for index, line in enumerate(shown) if "будет изменена через API" in line)
        changed = next(index for index, line in enumerate(shown) if "изменена через API провайдера DNS (" in line)
        self.assertLess(announced, changed)
        # Запись меняется после входа на новый сервер, а не до него.
        self.assertIn("bootstrap", self.events)

    def test_failed_login_leaves_the_record_alone(self) -> None:
        self.set_key()
        before = self.snapshot()
        with self.assertRaises(SystemExit):
            self.replace(tls_name=TLS_NAME, state_root=self.state_root, bootstrap=SystemExit("пароль не принят"))
        self.assertEqual(self.cloud.content(TLS_NAME), [OLD_EXIT])
        self.assertEqual(self.snapshot(), before)

    def test_provider_refusal_stops_the_replacement_before_any_change(self) -> None:
        self.set_key()
        self.cloud.dns_write = False
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(tls_name=TLS_NAME, state_root=self.state_root)
        self.assertIn(f"Имя {TLS_NAME} не указывает на адрес нового EXIT ({NEW_EXIT})", str(stopped.exception))
        self.assertIn("Исправьте A-запись", str(stopped.exception))
        self.assertEqual(self.snapshot(), before)

    def test_without_a_key_the_owner_changes_the_record_as_before(self) -> None:
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace(tls_name=TLS_NAME, state_root=self.state_root)
        self.assertIn(f"указывает на {OLD_EXIT}, а адрес нового EXIT - {NEW_EXIT}", str(stopped.exception))
        self.assertNotIn("bootstrap", self.events)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.cloud.calls, [])


class ReportRowTests(unittest.TestCase):
    """Строка cascade-check о ключе: настоящий bash на сформированном шаблоне."""

    def setUp(self) -> None:
        import test_controller_backup

        self.helpers = test_controller_backup
        self.bash = test_controller_backup.bash_path()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)

    def row(self, line: str | None, **variables: object) -> str:
        values = {
            "awg_node_role": "entry", "runtime_secrets_enabled": True,
            "runtime_secrets_controller_vault_password_path": "/root/.config/awg-iac/production-vault.pass",
            "awg_controller_backup_dir": str(self.dir), **variables,
        }
        if line is not None:
            (self.dir / "dns-api").write_text(line + "\n", encoding="utf-8")
        script = self.dir / "kalimera-report"
        script.write_text(self.helpers.render(self.helpers.REPORT, **values), encoding="utf-8")
        result = subprocess.run([self.bash, "-c", f"source {script}\ncheck_dns_api\n"],
                                capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    @staticmethod
    def line(state: str = "ok", matched: object = 2, total: object = 2, expires_in_days: float | None = 200,
             note: str = "-", age_days: float = 0) -> str:
        now = time.time()
        expires = "-" if expires_in_days is None else time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + expires_in_days * 86400))
        return "\t".join((str(int(now - age_days * 86400)), "2026-12-21 06:41 UTC", state, str(matched),
                          str(total), expires, note))

    def test_working_key_is_one_ok_row(self) -> None:
        expected = "ENTRY\tOK\tключ API провайдера DNS действует\t2026-12-21 06:41 UTC: имён каскада 2\t\t\n"
        self.assertEqual(self.row(self.line()), expected)
        # Ключ без срока действия.
        self.assertEqual(self.row(self.line(expires_in_days=None)), expected)

    def test_no_row_until_a_key_is_saved(self) -> None:
        self.assertEqual(self.row(None), "")
        self.assertEqual(self.row(self.line(), runtime_secrets_controller_vault_password_path=""), "")

    def test_each_trouble_is_a_warning_with_its_command(self) -> None:
        output = self.row(self.line(state="fail", matched=0, note="провайдер DNS отклонил запрос (HTTP 403)"))
        self.assertIn("\tWARN\tключ API провайдера DNS не прошёл проверку\t2026-12-21 06:41 UTC: провайдер DNS "
                      "отклонил запрос (HTTP 403)\t", output)
        self.assertIn("kalimera-deploy --dns-api check", output)
        self.assertIn("kalimera-deploy --dns-api set", output)
        self.assertIn("причина не названа", self.row(self.line(state="fail")))
        output = self.row(self.line(expires_in_days=5))
        day = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 5 * 86400))
        self.assertIn(f"\tWARN\tключ API провайдера DNS истекает\t{day}\t", output)
        self.assertIn("\tWARN\tпроверка ключа API провайдера DNS устарела\t", self.row(self.line(age_days=4)))
        output = self.row(self.line(state="partial", matched=1, note="st-1.example.org"))
        self.assertIn("\tWARN\tключ API провайдера DNS не видит часть имён каскада\tst-1.example.org\t", output)
        output = self.row(self.line(matched=1))
        self.assertIn("\tWARN\tимя каскада указывает не на свой сервер\t2026-12-21 06:41 UTC: сходится 1 из 2\t",
                      output)

    def test_text_of_the_status_file_is_never_executed(self) -> None:
        # Пояснение - текст из ответа провайдера: он только печатается.
        marker = self.dir / "executed"
        hostile = f"$(touch {marker}); `touch {marker}`"
        output = self.row(self.line(state="fail", note=hostile))
        self.assertIn(hostile, output)
        self.assertFalse(marker.exists())
        # Числа и срок действия - тоже чужой текст: арифметика над ними не выполняется.
        for line in (self.line(matched=f"a[$(touch {marker})]"), self.line(total=f"x=$(touch {marker})")):
            self.assertEqual(self.row(line), "")
        fields = self.line().split("\t")
        fields[5] = f"$(touch {marker})"
        self.assertIn("\tOK\t", self.row("\t".join(fields)))
        fields[0] = f"a[$(touch {marker})]"
        self.assertEqual(self.row("\t".join(fields)), "")
        self.assertFalse(marker.exists())


class WiringTests(unittest.TestCase):
    def test_commands_reach_the_installer_and_the_key_needs_the_sudo_password(self) -> None:
        gateway = (ROOT / "roles/security/templates/kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'--dns-api set'|'--dns-api remove')\n                password_only \"kalimera-deploy $*\" ;;",
                      gateway)
        self.assertIn("'--dns-api'|'--dns-api check') ;;", gateway)
        shell = (ROOT / "roles/terminal/templates/kalimera-shell-tools.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'--dns-api set'|'--dns-api remove')\n"
                      "                _kalimera_admin_password kalimera-deploy \"$@\" ;;", shell)
        menu = (ROOT / "roles/terminal/files/kalimera-menu.py").read_text(encoding="utf-8")
        for command in ("kalimera-deploy --dns-api", "kalimera-deploy --dns-api set", "kalimera-deploy --dns-api check"):
            self.assertIn(f'"{command}"', menu)
        # Меню знает, какие из команд спросят пароль sudo.
        self.assertIn('if argv[:2] == ["kalimera-deploy", "--dns-api"]:\n'
                      '        return argv[2:3] in (["set"], ["remove"])', menu)
        source = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn('choices=("show", "set", "check", "remove")', source)
        # Команда не объединяется с deploy и не ждёт его: ключ лежит вне inventory.
        self.assertIn("        bool(args.dns_api),\n        args.domains is not None,\n        args.spares is not None,\n    ]", source)

    def test_both_recovery_commands_undo_the_record_if_they_stop(self) -> None:
        source = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        for name in ("replace_exit", "restore_front"):
            self.assertIn(f"@undoing_dns_changes\ndef {name}(", source)
        # Запись меняется последним шагом перед записью inventory.
        for name, marker in (("replace_exit", "# До этой строки inventory и Vault не менялись"),
                             ("restore_front", "# До этой строки inventory и Vault не менялись")):
            body = source[source.index(f"def {name}("):]
            self.assertLess(body.index("dns_point("), body.index(marker), name)
            self.assertLess(body.index("new_server_login("), body.index("dns_point("), name)

    def test_cascade_check_reports_the_key(self) -> None:
        report = (ROOT / "roles/cascade_check/templates/kalimera-report.sh.j2").read_text(encoding="utf-8")
        self.assertIn("            check_front_copy\n            check_dns_api\n", report)
        body = report[report.index("check_dns_api() {"):]
        body = body[:body.index("\n}\n")]
        for text in ("ключ API провайдера DNS не прошёл проверку", "ключ API провайдера DNS истекает",
                     "ключ API провайдера DNS действует", "kalimera-deploy --dns-api check"):
            self.assertIn(text, body)


if __name__ == "__main__":
    unittest.main()
