"""Zero Trust для WireGuard выхода через WARP (docs/exit-warp.md, «Zero Trust»).

Требование владельца: выбор между Zero Trust, обычным WireGuard и MASQUE; если
Zero Trust не работает, трафик переходит на MASQUE. Здесь проверяются:

* программа регистрации - против подставного Cloudflare на настоящем HTTPS
  (сертификат проверяется, перенаправление не выполняется, ключ WireGuard
  настоящий и создаётся на месте);
* сторож WARP - на подставном сервере из test_exit_warp: какой профиль несёт
  WireGuard, что бывает при смене учётной записи и при пропавшей регистрации;
* задачи роли - настоящим Ansible;
* установщик - с настоящим Vault.
"""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import yaml

import test_exit_warp as base
from test_exit_warp import IFACE, MasqueCase, WarpCase, warp
from test_standby_exit import InstallerCase, deploy, read_vault
from test_tunnel_management import ANSIBLE_PLAYBOOK, ansible_environment

ROOT = Path(__file__).parents[1]
ROLE = ROOT / "roles" / "exit_warp"
REGISTER = ROLE / "files" / "kalimera-warp-zero-trust.py"
OPENSSL = shutil.which("openssl") or ""

TEAM = "example-team"
CLIENT_ID = "0123456789abcdef0123456789abcdef.access"
SECRET = "s3cr3t-value-0123456789abcdef0123456789abcdef0123456789"
ACCOUNT = "fedcba9876543210fedcba9876543210"
ZT_PEER = base64.b64encode(bytes(range(64, 96))).decode()
ZT_PRIVATE = base64.b64encode(bytes(range(96, 128))).decode()
ZT_ADDRESS = "100.96.0.17"
ZT_ENDPOINT = "162.159.193.5"
ZT_PROFILE = (
    "[Interface]\n"
    f"PrivateKey = {ZT_PRIVATE}\n"
    f"Address = {ZT_ADDRESS}/32\n"
    "[Peer]\n"
    f"PublicKey = {ZT_PEER}\n"
    "AllowedIPs = 0.0.0.0/0\n"
    f"Endpoint = {ZT_ENDPOINT}:2408\n"
)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


JWT = ".".join((
    b64url(b'{"alg":"RS256"}'),
    b64url(json.dumps({"account_id": ACCOUNT, "warp": True}).encode()),
    b64url(b"signature"),
))


def public_of(private: str) -> str:
    """Открытый ключ X25519 по закрытому - настоящим openssl."""
    der = bytes.fromhex("302e020100300506032b656e04220420") + base64.b64decode(private)
    result = subprocess.run([OPENSSL, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=der,
                            capture_output=True, check=True, timeout=30)
    return base64.b64encode(result.stdout[-32:]).decode()


class FakeCloudflare:
    """Cloudflare Access и API устройств на 127.0.0.1 с настоящим TLS."""

    def __init__(self, directory: Path) -> None:
        self.cert = directory / "cert.pem"
        key = directory / "key.pem"
        subprocess.run(
            [OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", str(key), "-out", str(self.cert), "-days", "2", "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1"],
            capture_output=True, check=True, timeout=60,
        )
        self.access = "ok"
        self.registration = "ok"
        self.requests: list[tuple[str, str, dict, bytes]] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                pass

            def answer(self, status: int, body: bytes = b"", headers: dict | None = None) -> None:
                self.send_response(status)
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802 - имя задано http.server
                fake.requests.append(("GET", self.path, dict(self.headers.items()), b""))
                if self.path != "/warp":
                    return self.answer(404)
                good = (self.headers.get("CF-Access-Client-Id") == CLIENT_ID
                        and self.headers.get("CF-Access-Client-Secret") == SECRET)
                if fake.access == "403" or not good:
                    return self.answer(403, b"forbidden")
                if fake.access == "html":
                    return self.answer(200, b"<html>login</html>")
                if fake.access == "page":
                    # Страница со ссылкой в приложение вместо перенаправления.
                    link = f"com.cloudflare.warp://{TEAM}.cloudflareaccess.com/auth?token={JWT}&amp;x=1"
                    return self.answer(200, f'<html><a href="{link}">open</a></html>'.encode())
                if fake.access == "307":
                    return self.answer(307, headers={
                        "Location": f"com.cloudflare.warp://{TEAM}.cloudflareaccess.com/auth?token={JWT}"})
                token = {"notoken": "", "badtoken": "not-a-jwt"}.get(fake.access, JWT)
                self.answer(302, headers={"Location": f"com.cloudflare.warp://{TEAM}.cloudflareaccess.com/auth?token={token}"})

            def do_POST(self) -> None:  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.requests.append(("POST", self.path, dict(self.headers.items()), body))
                if self.path != "/v0/reg" or self.headers.get("Cf-Access-Jwt-Assertion") != JWT:
                    return self.answer(401, b'{"success":false,"errors":[{"code":2016,"message":"unauthorized"}]}')
                request = json.loads(body)
                if fake.registration in ("error", "refused"):
                    # refused - тот же отказ с HTTP 200: смотреть надо на success.
                    return self.answer(400 if fake.registration == "error" else 200, json.dumps({
                        "success": False, "errors": [{"code": 2004, "message": "bad device request"}]}).encode())
                key = request["key"] if fake.registration != "wrongkey" else ZT_PEER
                result = {
                    "id": "t.00000000-0000-4000-8000-000000000001", "key": key, "name": request.get("name", ""),
                    "account": {"id": ACCOUNT, "account_type": "team", "organization": TEAM},
                    "config": {
                        "interface": {"addresses": {"v4": ZT_ADDRESS, "v6": "2606:4700:cf1:1000::11"}},
                        "peers": [{"public_key": ZT_PEER, "endpoint": {
                            "v4": f"{ZT_ENDPOINT}:0", "v6": "[2606:4700:100::a29f:c105]:0",
                            "host": "engage.cloudflareclient.com:2408", "ports": [2408, 500, 1701, 4500]}}],
                    },
                    "token": "device-api-token-0123456789",
                }
                if fake.registration == "noendpoint":
                    del result["config"]["peers"][0]["endpoint"]
                self.answer(200, json.dumps({"result": result, "success": True, "errors": [], "messages": []}).encode())

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.cert), str(key))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.base = f"https://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@unittest.skipUnless(OPENSSL, "нужен openssl")
class RegistrationProgramTests(unittest.TestCase):
    """Программа регистрации против подставного Cloudflare на настоящем HTTPS."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.output = self.dir / "out"
        self.output.mkdir()
        self.cloudflare = FakeCloudflare(self.dir)
        self.addCleanup(self.cloudflare.close)

    def register(self, request: dict | None = None, path: str | None = None,
                 trust: bool = True) -> subprocess.CompletedProcess[str]:
        document = {"team": TEAM, "client_id": CLIENT_ID, "client_secret": SECRET, "name": "exit-managed",
                    "model": "KalimeraWG EXIT", "os_version": "Ubuntu 24.04"}
        document.update(request or {})
        environment = {"PATH": path if path is not None else os.environ.get("PATH", ""),
                       "SSL_CERT_FILE": str(self.cloudflare.cert if trust else self.dir / "absent.pem")}
        result = subprocess.run(
            [sys.executable, str(REGISTER), "--output", str(self.output),
             "--access-base", self.cloudflare.base, "--api-base", self.cloudflare.base, "--timeout", "10"],
            input=json.dumps(document), capture_output=True, text=True, timeout=120, env=environment, check=False,
        )
        for secret in (SECRET, JWT, "device-api-token-0123456789"):
            self.assertNotIn(secret, result.stdout + result.stderr, "секрет в выводе программы")
        return result

    def test_device_is_registered_and_the_profile_works_for_the_watchdog(self) -> None:
        result = self.register()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            f"Устройство зарегистрировано в Zero Trust: организация {TEAM}, сервер Cloudflare {ZT_ENDPOINT}:2408.\n",
        )
        conf, record = self.output / "zerotrust.conf", self.output / "zerotrust.json"
        for path in (conf, record):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600, path.name)
        profile = warp.parse_profile(conf.read_text(encoding="utf-8"))
        self.assertEqual(
            {key: profile[key] for key in ("public_key", "address", "host", "port")},
            {"public_key": ZT_PEER, "address": f"{ZT_ADDRESS}/32", "host": ZT_ENDPOINT, "port": 2408},
        )
        saved = json.loads(record.read_text(encoding="utf-8"))
        self.assertEqual(
            {key: saved[key] for key in ("version", "team", "account", "id", "token", "name", "ports")},
            {"version": 1, "team": TEAM, "account": ACCOUNT, "id": "t.00000000-0000-4000-8000-000000000001",
             "token": "device-api-token-0123456789", "name": "exit-managed", "ports": [2408, 500, 1701, 4500]},
        )
        # Запросы: сначала обмен сервисного токена, потом регистрация открытого ключа.
        (get, path_get, headers_get, _), (post, path_post, headers_post, body) = self.cloudflare.requests
        self.assertEqual((get, path_get, post, path_post), ("GET", "/warp", "POST", "/v0/reg"))
        self.assertEqual(headers_get["CF-Access-Client-Id"], CLIENT_ID)
        self.assertEqual(headers_post["Cf-Access-Jwt-Assertion"], JWT)
        self.assertEqual(headers_post["Content-Type"], "application/json")
        sent = json.loads(body)
        self.assertEqual(set(sent), {"type", "key", "name", "model", "os_version"}, "ни tos, ни лишних полей")
        self.assertEqual(sent["type"], "linux")
        # Ключ настоящий: открытый ключ из запроса - пара закрытому из профиля.
        self.assertEqual(sent["key"], public_of(profile["private_key"]))
        self.assertNotIn(profile["private_key"], body.decode())

    def test_refused_service_token_names_the_service_auth_rule(self) -> None:
        self.cloudflare.access = "403"
        result = self.register()
        self.assertEqual(result.returncode, 3)
        self.assertIn("отклонил сервисный токен (HTTP 403)", result.stderr)
        self.assertIn("Service Auth", result.stderr)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual([item[0] for item in self.cloudflare.requests], ["GET"], "регистрации без токена нет")

    def test_login_page_or_redirect_without_token_is_not_a_token(self) -> None:
        for mode, phrase in (("html", "HTTP 200 без ссылки регистрации"), ("notoken", "не выдал токен"),
                             ("badtoken", "не выдал токен")):
            with self.subTest(mode=mode):
                self.cloudflare.access = mode
                result = self.register()
                self.assertEqual(result.returncode, 4)
                self.assertIn(phrase, result.stderr)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_other_redirect_or_a_page_with_the_link_also_give_the_token(self) -> None:
        for mode in ("307", "page"):
            with self.subTest(mode=mode):
                self.cloudflare.access = mode
                result = self.register()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.cloudflare.requests[-1][2]["Cf-Access-Jwt-Assertion"], JWT)
        self.assertEqual(self.cloudflare.requests[0][2]["User-Agent"], "kalimera-warp-zero-trust/1")

    def test_refused_or_odd_registration_writes_nothing(self) -> None:
        for mode, phrase in (
            ("error", "2004: bad device request"),
            ("refused", "2004: bad device request"),
            ("wrongkey", "регистрацию чужого ключа"),
            ("noendpoint", "ответ регистрации неполный"),
        ):
            with self.subTest(mode=mode):
                self.cloudflare.registration = mode
                result = self.register()
                self.assertEqual(result.returncode, 5)
                self.assertIn(phrase, result.stderr)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_wrong_input_stops_before_any_request(self) -> None:
        for change, phrase in (
            ({"team": "bad.team"}, "имя организации Zero Trust задано неверно"),
            ({"client_id": "0123"}, "Client ID сервисного токена задан неверно"),
            ({"client_secret": ""}, "Client Secret сервисного токена пуст"),
            ({"client_secret": "a\nb"}, "Client Secret сервисного токена пуст"),
        ):
            with self.subTest(change=change):
                result = self.register(change)
                self.assertEqual(result.returncode, 2)
                self.assertIn(phrase, result.stderr)
        self.assertEqual(self.cloudflare.requests, [])

    def test_pasted_header_names_are_stripped(self) -> None:
        result = self.register({"client_id": f"CF-Access-Client-Id: {CLIENT_ID}",
                                "client_secret": f"CF-Access-Client-Secret: {SECRET}"})
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_certificate_is_checked(self) -> None:
        result = self.register(trust=False)
        self.assertEqual(result.returncode, 6)
        self.assertIn("не отвечает", result.stderr)
        self.assertEqual(self.cloudflare.requests, [])

    def test_wg_is_used_when_present(self) -> None:
        # На EXIT ключ создаёт wg из wireguard-tools: закрытый ключ на вход wg pubkey.
        tools = self.dir / "bin"
        tools.mkdir()
        private = base64.b64encode(bytes(range(128, 160))).decode()
        public = public_of(private)
        (tools / "wg").write_text(
            "#!/bin/sh\n"
            f"case \"$1\" in genkey) echo {private} ;; pubkey) read key; [ \"$key\" = {private} ] && echo {public} ;; esac\n",
            encoding="utf-8",
        )
        (tools / "wg").chmod(0o755)
        result = self.register(path=f"{tools}:/usr/bin:/bin")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"PrivateKey = {private}\n", (self.output / "zerotrust.conf").read_text(encoding="utf-8"))
        self.assertEqual(json.loads(self.cloudflare.requests[1][3])["key"], public)


class ZeroTrustCase(WarpCase):
    """EXIT с регистрацией Zero Trust рядом с обычной."""

    def setUp(self) -> None:
        super().setUp()
        self.zt_path = self.profile_path.parent / "zerotrust.conf"
        self.zt_path.write_text(ZT_PROFILE, encoding="utf-8")
        self.document.update({
            "wireguard_account": "zerotrust", "zerotrust_profile_path": str(self.zt_path), "zerotrust_team": TEAM,
            "endpoint_addresses": ["188.114.97.1"], "zerotrust_endpoint_addresses": ["162.159.193.1"],
        })
        self.cfg = warp.Config(self.document)
        # Адрес из профиля Zero Trust - уже адрес: имя разрешается только у обычного профиля.
        resolver = mock.patch.object(
            warp, "resolve_ipv4",
            side_effect=lambda host, timeout=8.0: host if host[0].isdigit() else base.ENDPOINT_ADDRESS,
        )
        resolver.start()
        self.addCleanup(resolver.stop)

    def peer(self) -> str:
        return next(iter(self.server.interfaces[IFACE]["peers"]))


class ZeroTrustWatchdogTests(ZeroTrustCase):
    def test_wireguard_runs_on_the_zero_trust_device(self) -> None:
        moment = self.bring_up()
        state = self.tick(moment + 10)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual(state["account"], "zerotrust")
        self.assertEqual(self.peer(), ZT_PEER)
        self.assertEqual(self.server.interfaces[IFACE]["peers"][ZT_PEER]["endpoint"], f"{ZT_ENDPOINT}:2408")
        self.assertEqual(self.server.interfaces[IFACE]["addresses"], [f"{ZT_ADDRESS}/32"])
        self.assertEqual(state["account_note"], "")
        lines = "\n".join(warp.status_lines(self.cfg, state, moment + 10))
        self.assertIn(f"Учётная запись WireGuard: Zero Trust (организация {TEAM})", lines)
        # Здесь MASQUE не установлен: так и сказано.
        self.assertIn("Запасной протокол: MASQUE на этом сервере не установлен: если Zero Trust не отвечает, "
                      "трафик идёт напрямую", lines)
        self.assertEqual(warp.status_document(self.cfg, state, moment + 10, None)["account"], "zerotrust")
        # Сервер, на котором туннель работает, запоминается в своём файле.
        self.assertEqual((self.dir / "lib" / "endpoint-zerotrust").read_text(encoding="utf-8"), f"{ZT_ENDPOINT}:2408\n")
        self.assertFalse((self.dir / "lib" / "endpoint").exists())

    def test_gateway_value_of_the_trace_page_is_shown(self) -> None:
        with mock.patch.object(warp, "fetch_trace",
                               side_effect=lambda interface, host, timeout: f"h={host}\nwarp=on\ngateway=on\n"):
            moment = self.bring_up()
            state = self.tick(moment + 70)
        self.assertEqual(state["trace"]["gateway"], "on")
        self.assertIn("Шлюз Zero Trust: проверочная страница Cloudflare: gateway=on",
                      "\n".join(warp.status_lines(self.cfg, state, moment + 70)))

    def test_endpoints_of_the_zero_trust_network_are_tried(self) -> None:
        profile, _problem = warp.read_profile(self.cfg)
        state = warp.empty_state(self.cfg, 1000)
        self.assertEqual(warp.endpoint_candidates(self.cfg, profile, state), [
            f"{address}:{port}" for port in (2408, 500, 1701, 4500) for address in (ZT_ENDPOINT, "162.159.193.1")])
        consumer, _problem = warp.load_profile(self.profile_path, "consumer", "")
        self.assertEqual(warp.endpoint_candidates(self.cfg, consumer, state)[:2],
                         [f"{base.ENDPOINT_ADDRESS}:2408", "188.114.97.1:2408"])

    def test_missing_zero_trust_registration_falls_back_to_the_free_one_and_says_so_once(self) -> None:
        self.zt_path.unlink()
        moment = self.bring_up()
        state = self.ticks(moment + 10, 5)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual(state["account"], "consumer")
        self.assertEqual(self.peer(), base.PUBLIC_KEY)
        self.assertIn("Zero Trust не используется: устройство не зарегистрировано в Zero Trust", state["account_note"])
        notices = [text for text in self.server.notices if "Zero Trust" in text]
        self.assertEqual(len(notices), 1, self.server.notices)
        self.assertIn("Выход через WARP работает", notices[0])
        lines = "\n".join(warp.status_lines(self.cfg, state, moment + 200))
        self.assertIn("WARN", "\n".join(row[2] for row in warp.account_rows(self.cfg, state)))
        self.assertIn("Учётная запись WireGuard: Zero Trust не используется", lines)
        self.assertIn("WireGuard на обычной регистрации WARP вместо Zero Trust",
                      warp.report_row(self.cfg, state, moment + 200)[2])
        # Регистрация появилась (следующий deploy): WireGuard переходит на неё как
        # при смене протокола командой - на время смены напрямую, без штрафа.
        self.zt_path.write_text(ZT_PROFILE, encoding="utf-8")
        state = self.tick(moment + 200)
        self.assertEqual((state["mode"], state["account"], state["account_note"]), ("starting", "zerotrust", ""))
        self.assertIn("WireGuard переходит на учётную запись: Zero Trust", state["reason"])
        self.assertEqual(state["episode"], None)
        self.assertFalse((self.dir / "lib" / "account-reported").exists())
        state = self.ticks(moment + 210, 8, step=10)
        self.assertEqual(state["mode"], "warp")
        self.assertEqual(self.peer(), ZT_PEER)
        # Прежний адрес обычной регистрации убран: иначе ядро подставляло бы его.
        self.assertEqual(self.server.interfaces[IFACE]["addresses"], [f"{ZT_ADDRESS}/32"])

    def at(self, moment: int):
        """Команда сама вызывает цикл сторожа с текущим временем: оно подставляется."""
        self.server.now = moment
        return mock.patch.object(warp.time, "time", return_value=moment)

    def test_operator_chooses_the_account_on_the_server(self) -> None:
        moment = self.bring_up()
        with self.at(moment + 30), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(warp.command_account(self.cfg, "consumer"), 0)
        self.assertEqual((self.dir / "lib" / "account").read_text(encoding="utf-8"), "consumer\n")
        self.assertIn("Учётная запись WireGuard: обычная регистрация WARP", out.getvalue())
        state = warp.read_state(self.cfg, moment + 30)
        self.assertEqual((state["mode"], state["account"]), ("starting", "consumer"))
        self.assertEqual(self.peer(), base.PUBLIC_KEY)
        rows = dict((label, value) for label, value, _level in warp.account_rows(self.cfg, state))
        self.assertEqual(rows["Учётная запись WireGuard"],
                         "обычная регистрация WARP, выбрана командой exit-warp account")
        # auto - снова по настройкам deploy.
        with self.at(moment + 60), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(warp.command_account(self.cfg, "auto"), 0)
        self.assertFalse((self.dir / "lib" / "account").exists())
        self.assertEqual(warp.read_state(self.cfg, moment + 60)["account"], "zerotrust")

    def test_zero_trust_cannot_be_chosen_without_a_registration(self) -> None:
        self.zt_path.unlink()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(warp.command_account(self.cfg, "zerotrust"), 1)
        self.assertIn("Zero Trust выбрать нельзя: устройство не зарегистрировано", err.getvalue())
        self.assertIn("--enable-warp-zero-trust", err.getvalue())
        self.assertFalse((self.dir / "lib" / "account").exists())

    def test_new_registration_of_the_same_account_is_a_switch_too(self) -> None:
        # Повторная регистрация (другая организация, удалённое устройство): другой ключ.
        moment = self.bring_up()
        state = self.tick(moment + 10)
        first = state["profile_id"]
        self.zt_path.write_text(ZT_PROFILE.replace(ZT_PRIVATE, base64.b64encode(bytes(range(160, 192))).decode()),
                                encoding="utf-8")
        state = self.tick(moment + 20)
        self.assertEqual((state["mode"], state["account"]), ("starting", "zerotrust"))
        self.assertIn("у WireGuard новая регистрация", state["reason"])
        self.assertNotEqual(state["profile_id"], first)
        # Без новой регистрации - ничего: одно сравнение, не смена на каждой проверке.
        state = self.ticks(moment + 30, 8, step=10)
        self.assertEqual(state["mode"], "warp")

    def test_first_check_of_this_version_changes_nothing(self) -> None:
        moment = self.bring_up()
        saved = json.loads((self.dir / "run" / "state.json").read_text(encoding="utf-8"))
        saved.pop("profile_id")
        (self.dir / "run" / "state.json").write_text(json.dumps(saved), encoding="utf-8")
        state = self.tick(moment + 10)
        self.assertEqual(state["mode"], "warp")
        self.assertRegex(state["profile_id"], "^[0-9a-f]{16}$")

    def test_status_works_without_root_access_to_the_registrations(self) -> None:
        # Каталог регистраций закрыт: exit-warp status без root о нём не спрашивает.
        state = self.tick(1000)
        with mock.patch.object(warp.Path, "exists", side_effect=PermissionError("закрыто")):
            rows = warp.account_rows(self.cfg, state)
        self.assertTrue(rows)

    def test_account_warning_is_shown_with_a_pinned_protocol_too(self) -> None:
        self.zt_path.unlink()
        (self.dir / "lib").mkdir(exist_ok=True)
        (self.dir / "lib" / "transport-pin").write_text("wireguard\n", encoding="utf-8")
        state = self.tick(1000)
        text = "\n".join(warp.status_lines(self.cfg, state, 1000))
        self.assertIn("закреплён командой exit-warp transport wireguard", text)
        self.assertIn("Учётная запись WireGuard: Zero Trust не используется", text)

    def test_account_survives_the_state_file_and_bad_values_are_replaced(self) -> None:
        self.tick(1000)
        saved = json.loads((self.dir / "run" / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["account"], "zerotrust")
        saved.update({"account": "enterprise", "account_note": "x" * 1000})
        (self.dir / "run" / "state.json").write_text(json.dumps(saved), encoding="utf-8")
        state = warp.read_state(self.cfg, 1010)
        self.assertEqual(state["account"], "consumer")
        self.assertEqual(len(state["account_note"]), 300)

    def test_settings_are_checked(self) -> None:
        for change in ({"wireguard_account": "enterprise"}, {"zerotrust_team": "bad.team"},
                       {"zerotrust_endpoint_addresses": ["not-an-address"]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                warp.Config({**self.document, **change})


class FreeAccountTests(WarpCase):
    """Без Zero Trust всё как раньше: тот же отпечаток туннеля и тот же вывод."""

    def test_digest_of_the_free_profile_is_unchanged(self) -> None:
        profile, _problem = warp.read_profile(self.cfg)
        self.assertEqual(profile["account"], "consumer")
        core = {key: value for key, value in profile.items() if key not in ("account", "note")}
        before = json.dumps([core, self.cfg.listen_port, self.cfg.keepalive], sort_keys=True)
        import hashlib
        self.assertEqual(warp.profile_digest(self.cfg, profile), hashlib.sha256(before.encode()).hexdigest())

    def test_status_without_root_does_not_touch_the_closed_directory(self) -> None:
        # Каталог регистраций закрыт для всех, кроме root: обращение к нему без
        # root - ошибка, а exit-warp status работает и без root.
        state = self.tick(1000)
        with mock.patch.object(warp.Path, "exists", side_effect=PermissionError("закрыто")):
            self.assertEqual(warp.account_rows(self.cfg, state), [])
            self.assertTrue(warp.status_lines(self.cfg, state, 1000))

    def test_status_has_no_account_rows(self) -> None:
        moment = self.bring_up()
        state = self.tick(moment + 10)
        self.assertEqual(warp.account_rows(self.cfg, state), [])
        text = "\n".join(warp.status_lines(self.cfg, state, moment + 10))
        self.assertNotIn("Учётная запись", text)
        self.assertNotIn("Zero Trust", text)
        self.assertEqual((self.dir / "lib" / "endpoint").read_text(encoding="utf-8"), f"{base.ENDPOINT_ADDRESS}:2408\n")


class ZeroTrustMasqueTests(MasqueCase):
    """Zero Trust не отвечает - трафик на MASQUE; смена учётной записи MASQUE не трогает."""

    def setUp(self) -> None:
        super().setUp()
        self.zt_path = self.profile_path.parent / "zerotrust.conf"
        self.zt_path.write_text(ZT_PROFILE, encoding="utf-8")
        self.document.update({"wireguard_account": "zerotrust", "zerotrust_profile_path": str(self.zt_path)})
        self.cfg = warp.Config(self.document)

    def test_silent_zero_trust_gives_way_to_masque(self) -> None:
        moment = self.silent_wireguard()
        state = self.tick(moment + 30)
        self.assertEqual(state["transport"], "masque")
        self.assertEqual(state["account"], "zerotrust")

    def test_account_change_on_masque_keeps_the_traffic_and_tries_the_new_one_at_once(self) -> None:
        moment = self.silent_wireguard()
        moment, state = self.run_until(moment + 30, lambda current: current["mode"] == "warp")
        self.assertEqual(state["transport"], "masque")
        # Отсрочка - от прежней регистрации.
        self.assertGreater(int(state["backoff"]["wireguard"]["until"]), moment)
        (self.dir / "lib" / "account").write_text("consumer\n", encoding="utf-8")
        self.server.handshake_age = 20
        state = self.tick(moment + 30)
        self.assertEqual((state["mode"], state["transport"], state["account"]), ("warp", "masque", "consumer"))
        self.assertFalse(state["wireguard_silent"])
        self.assertEqual(state["backoff"]["wireguard"]["until"], 0)
        # Новую регистрацию проверяют сразу, на служебном интерфейсе с её ключом.
        self.assertEqual(state["wg_return"]["phase"], "probing")
        self.assertEqual(list(self.server.interfaces[base.RETURN_IFACE]["peers"]), [base.PUBLIC_KEY])

    def test_status_names_masque_as_the_fallback_when_it_is_there(self) -> None:
        state = self.tick(1000)
        rows = {label: value for label, value, _level in warp.account_rows(self.cfg, state)}
        self.assertEqual(rows["Запасной протокол"], "MASQUE на обычной регистрации WARP: если Zero Trust не отвечает")


def role_task(relative: str, name: str) -> dict:
    found: list = []

    def walk(items: list) -> None:
        for item in items:
            if isinstance(item, dict):
                if item.get("name") == name:
                    found.append(item)
                for key in ("block", "rescue", "always"):
                    walk(item.get(key) or [])

    walk(yaml.safe_load((ROOT / relative).read_text(encoding="utf-8")))
    assert len(found) == 1, (name, len(found))
    return found[0]


@unittest.skipUnless(ANSIBLE_PLAYBOOK, "нужен ansible-playbook")
class RoleAnsibleTests(unittest.TestCase):
    """Задачи и шаблон роли настоящим Ansible: значения по умолчанию роли - с их старшинством."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def play(self, tasks: list, variables: dict) -> tuple[int, dict]:
        stub = self.work / "roles" / "exit_warp"
        (stub / "defaults").mkdir(parents=True, exist_ok=True)
        (stub / "meta").mkdir(exist_ok=True)
        (stub / "meta" / "main.yml").write_text("---\ndependencies: []\n", encoding="utf-8")
        shutil.copy(ROLE / "defaults" / "main.yml", stub / "defaults" / "main.yml")
        out = self.work / "out"
        out.mkdir(exist_ok=True)
        # Сведения о сервере Ansible держит отдельно от inventory: оттуда значение
        # ansible_facts не читается, поэтому стенд задаёт их переменной play.
        variables = dict(variables)
        facts = variables.pop("ansible_facts", {})
        inventory = {"all": {"hosts": {"exit-managed": {
            "ansible_connection": "local", "ansible_python_interpreter": sys.executable, **variables}}}}
        (self.work / "hosts.yml").write_text(yaml.safe_dump(inventory), encoding="utf-8")
        book = [{"name": "Проверка", "hosts": "all", "gather_facts": False, "vars": {"ansible_facts": facts},
                 "roles": ["exit_warp"], "tasks": tasks}]
        (self.work / "play.yml").write_text(yaml.safe_dump(book, allow_unicode=True, sort_keys=False), encoding="utf-8")
        result = subprocess.run(
            [ANSIBLE_PLAYBOOK, "-i", str(self.work / "hosts.yml"), str(self.work / "play.yml"), "-e", f"out={out}"],
            capture_output=True, text=True, timeout=300, cwd=self.work, check=False,
            env=ansible_environment(
                self.work, ANSIBLE_BECOME="False", ANSIBLE_ROLES_PATH=str(self.work / "roles"),
                # Свой ANSIBLE_HOME стенда прячет коллекции пользователя (ansible.utils).
                ANSIBLE_COLLECTIONS_PATH=os.environ.get(
                    "ANSIBLE_COLLECTIONS_PATH", str(Path.home() / ".ansible" / "collections")),
            ))
        self.log = result.stdout + result.stderr
        found = {item.stem: json.loads(item.read_text(encoding="utf-8")) for item in out.glob("*.json")}
        return result.returncode, found

    def test_registration_state_follows_the_team_of_the_saved_device(self) -> None:
        secret_dir = self.work / "secret"
        secret_dir.mkdir()
        names = ("Поиск регистрации в Zero Trust", "Чтение записи об устройстве Zero Trust",
                 "Состояние регистрации в Zero Trust", "Данные для регистрации в Zero Trust",
                 "Предупреждение о несостоявшейся регистрации в Zero Trust")
        tasks = [role_task("roles/exit_warp/tasks/main.yml", name) for name in names]
        save = {"name": "Итог", "ansible.builtin.copy": {"dest": "{{ out }}/facts.json", "content": (
            "{{ {'registered': exit_warp_zero_trust_registered | bool, 'ready': exit_warp_zero_trust_ready | bool,"
            " 'account': exit_warp_wireguard_account} | to_json }}")}}
        variables = {"awg_node_role": "exit", "exit_warp_enabled": True, "exit_warp_zero_trust_enabled": True,
                     "exit_warp_secret_dir": str(secret_dir), "exit_warp_zero_trust_team": "Example-Team",
                     "vault_exit_warp_zero_trust_client_id": CLIENT_ID,
                     "vault_exit_warp_zero_trust_client_secret": SECRET}

        def facts(**changes) -> dict:
            code, found = self.play([*tasks, save], {**variables, **changes})
            self.assertEqual(code, 0, self.log[-3000:])
            self.assertNotIn(SECRET, self.log, "сервисный токен в выводе Ansible")
            return found["facts"]

        self.assertEqual(facts(), {"registered": False, "ready": True, "account": "zerotrust"})
        self.assertIn("ВНИМАНИЕ: устройство не зарегистрировано в Zero Trust после 3 попыток", self.log)
        (secret_dir / "zerotrust.conf").write_text(ZT_PROFILE, encoding="utf-8")
        (secret_dir / "zerotrust.json").write_text(json.dumps({"team": TEAM, "token": "device-api-token"}),
                                                   encoding="utf-8")
        self.assertEqual(facts()["registered"], True, "имя организации сравнивается без учёта регистра")
        self.assertNotIn("device-api-token", self.log)
        self.assertEqual(facts(exit_warp_zero_trust_team="other-team")["registered"], False)
        # Регистрация другой организации на месте: неудачная попытка её не удаляет.
        rescue = role_task("roles/exit_warp/tasks/register_zerotrust.yml", "Удаление неполной регистрации Zero Trust")
        self.assertEqual(rescue["when"], "exit_warp_zero_trust_moving | default(false) | bool")
        # Без токена в Vault регистрироваться нечем: deploy не останавливается.
        result = facts(exit_warp_zero_trust_team="other-team", vault_exit_warp_zero_trust_client_secret="")
        self.assertEqual(result["ready"], False)
        self.assertIn("в inventory и Vault нет имени организации или сервисного токена", self.log)

    def test_service_token_goes_to_the_program_on_stdin_only(self) -> None:
        task = role_task("roles/exit_warp/tasks/register_zerotrust.yml", "Регистрация устройства в организации Zero Trust")
        argv = task["ansible.builtin.command"]["argv"]
        self.assertTrue(task["no_log"])
        self.assertFalse(any("client" in str(item) or "secret" in str(item) for item in argv))
        for wanted in ("--property=DynamicUser=yes", "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
                       "--property=CapabilityBoundingSet=", "--pipe"):
            self.assertIn(wanted, argv)
        save = {"name": "Итог", "ansible.builtin.copy": {
            "dest": "{{ out }}/stdin.json", "content": task["ansible.builtin.command"]["stdin"]}}
        code, found = self.play([save], {
            "exit_warp_zero_trust_team": TEAM, "vault_exit_warp_zero_trust_client_id": CLIENT_ID,
            "vault_exit_warp_zero_trust_client_secret": SECRET, "ansible_facts": {
                "distribution": "Ubuntu", "distribution_version": "24.04"}})
        self.assertEqual(code, 0, self.log[-3000:])
        self.assertEqual(found["stdin"], {"team": TEAM, "client_id": CLIENT_ID, "client_secret": SECRET,
                                          "name": "exit-managed", "model": "KalimeraWG EXIT",
                                          "os_version": "Ubuntu 24.04"})

    def test_disabled_zero_trust_removes_the_choice_of_the_account(self) -> None:
        data = self.work / "data"
        data.mkdir()
        (data / "account").write_text("zerotrust\n", encoding="utf-8")
        program = self.work / "register"
        program.write_text("#!/bin/false\n", encoding="utf-8")
        task = role_task("roles/exit_warp/tasks/main.yml",
                         "Удаление программы регистрации и выбора учётной записи выключенного Zero Trust")
        code, _found = self.play([task], {"awg_node_role": "exit", "exit_warp_enabled": True,
                                          "exit_warp_data_dir": str(data),
                                          "exit_warp_zero_trust_register_path": str(program)})
        self.assertEqual(code, 0, self.log[-3000:])
        self.assertFalse((data / "account").exists())
        self.assertFalse(program.exists())

    def test_values_the_watchdog_rejects_stop_the_deploy_first(self) -> None:
        task = role_task("roles/exit_warp/tasks/main.yml", "Проверка параметров выхода через WARP")
        common = {"awg_node_role": "exit", "exit_warp_enabled": True, "exit_awg_interface": "awg0",
                  "exit_awg_subnet": "10.77.0.0/24", "exit_awg_listen_port": 443, "ansible_facts": {"architecture": "x86_64"}}
        code, _found = self.play([task], {**common, "exit_warp_zero_trust_enabled": True,
                                          "exit_warp_zero_trust_team": TEAM})
        self.assertEqual(code, 0, self.log[-3000:])
        for bad in ({"exit_warp_zero_trust_enabled": True, "exit_warp_zero_trust_team": "my.team"},
                    {"exit_warp_zero_trust_endpoint_addresses": ["not-an-address"]},
                    {"exit_warp_wireguard_account": "enterprise"}):
            with self.subTest(bad=bad):
                code, _found = self.play([task], {**common, **bad})
                self.assertNotEqual(code, 0)

    def test_watchdog_settings_carry_the_account(self) -> None:
        template = ROLE / "templates" / "config.json.j2"
        (self.work / "config.json.j2").write_text(template.read_text(encoding="utf-8"), encoding="utf-8")
        render = {"name": "Шаблон", "ansible.builtin.template": {
            "src": str(self.work / "config.json.j2"), "dest": "{{ out }}/config.json"}}
        common = {"exit_awg_interface": "awg0", "exit_awg_subnet": "10.77.0.0/24", "awg_node_role": "exit"}
        code, found = self.play([render], {**common, "exit_warp_zero_trust_enabled": True,
                                           "exit_warp_zero_trust_team": TEAM})
        self.assertEqual(code, 0, self.log[-3000:])
        config = found["config"]
        self.assertEqual(config["wireguard_account"], "zerotrust")
        self.assertEqual(config["zerotrust_team"], TEAM)
        self.assertEqual(config["zerotrust_profile_path"], "/etc/kalimera-warp/zerotrust.conf")
        self.assertEqual(config["zerotrust_endpoint_addresses"], ["162.159.193.1", "162.159.193.5", "162.159.193.10"])
        warp.Config({**config, "probe_targets": config["probe_targets"]})
        code, found = self.play([render], {**common, "exit_warp_zero_trust_team": TEAM})
        self.assertEqual(code, 0, self.log[-3000:])
        self.assertEqual((found["config"]["wireguard_account"], found["config"]["zerotrust_team"]), ("consumer", ""))
        self.assertNotIn("client", json.dumps(found["config"]))


class InstallerTests(InstallerCase):
    """Включение и выключение на ENTRY: условия, токен в Vault, имя организации в inventory."""

    def setUp(self) -> None:
        super().setUp()
        values = deploy.load_yaml(self.all_path)
        values[deploy.EXIT_WARP_KEY] = True
        deploy.yaml_write(self.all_path, values)

    def enable(self, answers: list[str], hidden: list[str], consent: bool | None = True,
               terminal: bool = True) -> str:
        out = io.StringIO()
        with mock.patch.object(deploy, "stdin_is_terminal", return_value=terminal), \
                mock.patch.object(deploy, "prompt", side_effect=answers), \
                mock.patch.object(deploy.getpass, "getpass", side_effect=hidden), \
                mock.patch.object(deploy, "prompt_bool", side_effect=[] if consent is None else [consent]) as asked, \
                mock.patch.object(deploy, "ui_panel") as panel, contextlib.redirect_stdout(out):
            deploy.enable_warp_zero_trust(self.production, self.vault_password)
        self.asked, self.panel = asked, panel
        return out.getvalue()

    def test_enabling_writes_the_team_to_inventory_and_the_token_to_vault(self) -> None:
        text = self.enable([TEAM, CLIENT_ID], [SECRET])
        values = deploy.load_yaml(self.all_path)
        self.assertEqual((values[deploy.ZERO_TRUST_KEY], values[deploy.ZERO_TRUST_TEAM_KEY]), (True, TEAM))
        self.assertNotIn(SECRET, self.all_path.read_text(encoding="utf-8"))
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_exit_warp_zero_trust_client_id"], CLIENT_ID)
        self.assertEqual(vault["vault_exit_warp_zero_trust_client_secret"], SECRET)
        self.assertNotIn(SECRET, text)
        self.assertEqual(self.asked.call_args_list, [mock.call(deploy.ZERO_TRUST_QUESTION, False)])
        notice = " ".join(" ".join(self.panel.call_args.args[1]).split())
        for phrase in ("MASQUE остаётся на обычной регистрации", "п. 2.2.1(j)", "привязана к вашей почте и карте",
                       "записывает DNS, соединения и HTTP", "Service Auth", "Service Tokens"):
            self.assertIn(phrase, notice)

    def test_pasted_header_name_is_accepted(self) -> None:
        self.enable([TEAM, f"CF-Access-Client-Id: {CLIENT_ID}"], [f"CF-Access-Client-Secret: {SECRET}"])
        vault = read_vault(self.vault_path)
        self.assertEqual((vault["vault_exit_warp_zero_trust_client_id"],
                          vault["vault_exit_warp_zero_trust_client_secret"]), (CLIENT_ID, SECRET))

    def test_wrong_values_stop_before_anything_is_written(self) -> None:
        before = (self.all_path.read_bytes(), self.vault_path.read_bytes())
        for answers, hidden, phrase in (
            (["bad.team", CLIENT_ID], [SECRET], "латинские буквы, цифры и дефис"),
            ([TEAM, "0123"], [SECRET], "32 шестнадцатеричных знака"),
            ([TEAM, CLIENT_ID], ["has space"], "пуст или содержит пробелы"),
        ):
            with self.subTest(answers=answers), self.assertRaises(SystemExit) as stop:
                self.enable(answers, hidden)
            self.assertIn(phrase, str(stop.exception))
        self.assertEqual((self.all_path.read_bytes(), self.vault_path.read_bytes()), before)

    def test_without_warp_or_terminal_or_consent_nothing_changes(self) -> None:
        before = (self.all_path.read_bytes(), self.vault_path.read_bytes())
        with self.assertRaises(SystemExit) as stop:
            self.enable([], [], consent=None, terminal=False)
        self.assertIn("только в терминале", str(stop.exception))
        with self.assertRaises(SystemExit) as stop:
            self.enable([], [], consent=False)
        self.assertEqual(stop.exception.code, 0)
        self.assertEqual((self.all_path.read_bytes(), self.vault_path.read_bytes()), before)
        values = deploy.load_yaml(self.all_path)
        values[deploy.EXIT_WARP_KEY] = False
        deploy.yaml_write(self.all_path, values)
        with self.assertRaises(SystemExit) as stop:
            self.enable([], [], consent=None)
        self.assertIn("--enable-exit-warp --enable-warp-zero-trust", str(stop.exception))

    def test_enabled_again_replaces_the_token_without_the_question(self) -> None:
        self.enable([TEAM, CLIENT_ID], [SECRET])
        text = self.enable(["other-team", CLIENT_ID], ["new-secret-value"], consent=None)
        self.assertIn("Zero Trust уже включён", text)
        self.asked.assert_not_called()
        self.assertEqual(deploy.load_yaml(self.all_path)[deploy.ZERO_TRUST_TEAM_KEY], "other-team")
        self.assertEqual(read_vault(self.vault_path)["vault_exit_warp_zero_trust_client_secret"], "new-secret-value")

    def test_zero_trust_needs_masque(self) -> None:
        values = deploy.load_yaml(self.all_path)
        values["exit_warp_masque_enabled"] = False
        deploy.yaml_write(self.all_path, values)
        with self.assertRaises(SystemExit) as stop:
            self.enable([], [], consent=None)
        self.assertIn("exit_warp_masque_enabled: false", str(stop.exception))

    def test_disabling_removes_the_token_and_the_team(self) -> None:
        self.enable([TEAM, CLIENT_ID], [SECRET])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertTrue(deploy.disable_warp_zero_trust(self.production, self.vault_password))
            self.assertFalse(deploy.disable_warp_zero_trust(self.production, self.vault_password))
        values = deploy.load_yaml(self.all_path)
        self.assertIs(values[deploy.ZERO_TRUST_KEY], False)
        self.assertNotIn(deploy.ZERO_TRUST_TEAM_KEY, values)
        vault = read_vault(self.vault_path)
        self.assertFalse(set(deploy.ZERO_TRUST_VAULT_KEYS) & set(vault))
        self.assertIn("Team & Resources > Devices", out.getvalue())
        self.assertIn("Zero Trust уже выключен.", out.getvalue())

    def test_warp_and_zero_trust_in_one_run(self) -> None:
        # Одна запись в inventory и один deploy: Zero Trust видит выход через WARP,
        # включённый этим же запуском.
        values = deploy.load_yaml(self.all_path)
        values[deploy.EXIT_WARP_KEY] = False
        deploy.yaml_write(self.all_path, values)
        state_root = self.root / "state"
        state_root.mkdir()
        with mock.patch.object(deploy, "stdin_is_terminal", return_value=True), \
                mock.patch.object(deploy, "prompt", side_effect=[TEAM, CLIENT_ID]), \
                mock.patch.object(deploy.getpass, "getpass", return_value=SECRET), \
                mock.patch.object(deploy, "prompt_bool", return_value=True), \
                mock.patch.object(deploy, "ui_panel"), contextlib.redirect_stdout(io.StringIO()):
            switches = deploy.apply_feature_switches(
                self.production, self.vault_password, state_root,
                ["--enable-warp-zero-trust", "--enable-exit-warp"],
            )
        self.assertEqual({switch.flag for switch in switches}, {"--enable-exit-warp", "--enable-warp-zero-trust"})
        values = deploy.load_yaml(self.all_path)
        self.assertEqual((values[deploy.EXIT_WARP_KEY], values[deploy.ZERO_TRUST_KEY]), (True, True))
        self.assertEqual(read_vault(self.vault_path)["vault_exit_warp_zero_trust_client_secret"], SECRET)

    def test_combined_runs_and_gateway(self) -> None:
        order = [switch.flag for switch in deploy.FEATURE_SWITCHES]
        self.assertLess(order.index("--enable-exit-warp"), order.index("--enable-warp-zero-trust"))
        self.assertIn("нельзя указывать вместе",
                      deploy.feature_switch_conflict(["--disable-exit-warp", "--enable-warp-zero-trust"]))
        self.assertEqual(deploy.feature_switch_conflict(["--enable-exit-warp", "--enable-warp-zero-trust"]), "")
        gateway = (ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        for flag in ("--enable-warp-zero-trust", "--disable-warp-zero-trust"):
            self.assertIn(f"'--resume {flag}'", gateway)
            self.assertIn(f"|{flag}|", gateway)
        self.assertIn("'account zerotrust'|'account consumer'|'account auto'", gateway)
        remote = (ROOT / "roles" / "cascade_check" / "templates" / "kalimera-remote.py.j2").read_text(encoding="utf-8")
        self.assertIn('("account", "zerotrust"), ("account", "consumer"), ("account", "auto")', remote)


if __name__ == "__main__":
    unittest.main()
