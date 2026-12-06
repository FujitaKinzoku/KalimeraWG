"""Отдельный пакет SOAX для каскада: установщик с разовым ключом администратора.

Установщик проверяется с подставным API SOAX (FakeSoax из test_soax_auto,
расширенный здесь): создание пакета принимает только поля PackageCreateRequest
(лишнее - 422, как additionalProperties: false в описании API), список пакетов
отдаётся постранично, новый ключ - только с подмножеством прав и пакетов
выпускающего, путь /api-keys без косой черты отвечает 307. Ключи различаются
по заголовку Authorization. К настоящему API тесты не обращаются: что не
проверено на живом аккаунте, перечислено в docs/soax-package.md.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import signal
import time
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest import mock

import yaml

import test_soax_auto as base

soax = base.soax
deploy = base.deploy
read_vault = base.read_vault
standby = base.standby
BASE = base.BASE
KEY = base.KEY
PACKAGE = base.PACKAGE
OTHER_PACKAGE = base.OTHER_PACKAGE
PACKAGE_PASSWORD = base.PACKAGE_PASSWORD

ROOT = Path(__file__).parents[1]
# Фиктивные ключи собираются из частей, чтобы Gitleaks не принимал их за настоящие.
ADMIN_KEY = "s_live_" + "FAKEADMINKEYONLYFORTESTS00"
ADMIN_SCOPES = [
    "proxy:packages:read", "proxy:packages:write", "api-keys:write", "proxy:analytics:read", "account:read",
]
# Поля PackageCreateRequest из docs SOAX (openapi.json): всё прочее - 422.
CREATE_FIELDS = {
    "name", "types", "tiers", "allowed_countries", "allowed_users", "tcp_allowed_ports", "udp_allowed_ports",
    "ports_mode", "tcp_blocked_ports", "udp_blocked_ports", "dns_resolver", "traffic_limit", "allowed_ips",
    "http_allowed", "https_allowed", "socks5_tcp_allowed", "socks5_udp_allowed", "auth_method",
    "allowed_targets", "blocked_targets", "targets_mode", "allowed_target_types",
}
LABEL = "Test1"
SLUG = "test1"
OLD_SESSION = "kwoldsession"
# Пакет-образец: полный ответ GET, в том числе поля только для чтения.
SOURCE_DETAIL = {
    "id": PACKAGE, "name": "mobile-ru", "status": "active", "status_reason": None,
    "created_at": "2026-01-01T00:00:00Z", "types": ["mix"], "tiers": [1, 2], "allowed_countries": ["ru"],
    "allowed_users": None, "allowed_ips": [], "tcp_available_ports": [80, 443], "udp_available_ports": [53],
    "tcp_allowed_ports": [443], "udp_allowed_ports": [], "ports_mode": "inherit", "tcp_blocked_ports": [25],
    "udp_blocked_ports": [], "dns_resolver": "node", "auth_method": "pwd", "http_allowed": True,
    "https_allowed": True, "socks5_tcp_allowed": True, "socks5_udp_allowed": True,
    "allowed_targets": ["example.com"], "blocked_targets": [], "targets_mode": "inherit",
    "allowed_target_types": ["hostname", "ipv4", "ipv6"], "special_allowed_targets": ["special.example"],
    "max_connections": 4000, "traffic_limit": 5 * 1024**3, "traffic_spent": 1, "traffic_left": 2,
    "password": PACKAGE_PASSWORD,
}


class FakeAdmin(base.FakeSoax):
    """FakeSoax с пакетами и ключами: ключ берётся из заголовка запроса."""

    def __init__(self) -> None:
        super().__init__()
        self.keys: dict[str, dict] = {
            ADMIN_KEY: {"id": "0000aaaa-0000-4000-8000-00000000ad01", "scopes": list(ADMIN_SCOPES),
                        "package_ids": None, "revoked": False},
        }
        self.details: dict[str, dict] = {PACKAGE: dict(SOURCE_DETAIL)}
        self.page_size = 1
        self.created: list[dict] = []
        self.minted: list[dict] = []
        self.revoked: list[str] = []
        # Ответы вместо обычных: имя действия -> (код, тело) | "offline" | "lost".
        self.fail: dict[str, object] = {}
        self.created_password = True
        self.get_password = True
        # Списки мест нового пакета: same - как у образца, empty - пусто, 403 - отказ.
        self.new_locations = "same"
        self.tamper = None
        self.auth_log: list[tuple[str, str, str]] = []
        self.current: dict = {}

    def record(self, key: str) -> dict | None:
        if key == KEY:
            return {"id": "0000bbbb-0000-4000-8000-0000000000k1", "scopes": list(self.scopes),
                    "package_ids": self.key_packages, "revoked": False}
        return self.keys.get(key)

    def secrets(self) -> list[str]:
        return [KEY, *self.keys]

    def transport(self, method: str, url: str, headers: dict, data: bytes | None, timeout: float):
        assert url.startswith(BASE + "/"), url
        for secret in self.secrets():
            assert secret not in url, "ключ не должен попасть в адрес"
        authorization = headers.get("Authorization", "")
        assert authorization.startswith("Bearer "), "ключ должен идти только в заголовке"
        key = authorization[len("Bearer "):]
        if self.offline:
            raise urllib.error.URLError(OSError("network unreachable"))
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path[len("/v1"):]
        query = {name: values[-1] for name, values in urllib.parse.parse_qs(parsed.query).items()}
        body = json.loads(data.decode("utf-8")) if data else None
        self.requests.append((method, path, query, body))
        self.auth_log.append((key, method, path))
        record = self.record(key)
        if record is None or record["revoked"]:
            return 401, {}, b'{"detail":"Invalid API key"}'
        self.current = record
        status, answer = self.route(method, path, query, body)
        if status in ("offline", "lost"):
            raise urllib.error.URLError(OSError("connection reset"))
        payload = b"" if answer is None else json.dumps(answer).encode("utf-8")
        return status, {"x-request-id": "req-1"}, payload

    def allowed(self, package_id: str) -> bool:
        restriction = self.current.get("package_ids")
        return restriction is None or package_id in restriction

    def has(self, scope: str) -> bool:
        return scope in self.current.get("scopes", [])

    def failure(self, action: str):
        answer = self.fail.get(action)
        if answer in ("offline",):
            return "offline", None
        if isinstance(answer, tuple):
            return answer
        return None

    def route(self, method: str, path: str, query: dict, body: object):
        if method == "GET" and path == "/api-keys/me":
            restriction = self.current["package_ids"]
            return 200, {"id": self.current["id"], "scopes": list(self.current["scopes"]),
                         "package_ids": list(restriction) if restriction is not None else None,
                         "org_id": "org-1", "rate_limit": {"configured_limit": "5/second", "remaining_quota": 4}}
        if path == "/api-keys":
            return 307, None
        if method == "POST" and path == "/api-keys/":
            return self.mint(body)
        if method == "GET" and path == "/api-keys/":
            # Список ключей аккаунта (ApiKeySummaryResponse): без секретов.
            if self.failure("keys"):
                return self.failure("keys")
            if not self.has("api-keys:write"):
                return 403, {"detail": "Missing required scope: api-keys:write"}
            return 200, [
                {"id": record["id"], "name": record.get("name", ""), "scopes": list(record["scopes"]),
                 "package_ids": record["package_ids"], "status": "revoked" if record["revoked"] else "active",
                 "created_at": "2026-12-01T10:00:00Z", "updated_at": "2026-12-01T10:00:00Z", "last_used_at": None}
                for record in self.keys.values()
            ]
        match = re.fullmatch(r"/api-keys/([^/]+)", path)
        if method == "DELETE" and match:
            if not self.has("api-keys:write"):
                return 403, {"detail": "Missing required scope: api-keys:write"}
            if self.failure("revoke"):
                return self.failure("revoke")
            for record in self.keys.values():
                if record["id"] == match.group(1):
                    record["revoked"] = True
                    self.revoked.append(record["id"])
                    return 204, None
            return 404, {"detail": "API key not found"}
        if method == "GET" and path == "/proxy/packages":
            if self.failure("list"):
                return self.failure("list")
            visible = [item for item in self.packages if self.allowed(item["id"])]
            start = int(query.get("cursor") or 0)
            assert query.get("limit") == "100"
            end = start + self.page_size
            more = end < len(visible)
            return 200, {"data": visible[start:end], "has_more": more, "next_cursor": str(end) if more else None}
        if method == "POST" and path == "/proxy/packages":
            return self.create_package(body)
        match = re.fullmatch(r"/proxy/packages/([0-9a-f-]+)(/rotate-password)?", path)
        if match:
            package_id = match.group(1)
            if not self.allowed(package_id) or package_id not in self.details:
                return 404, {"detail": "Package not found"}
            if match.group(2) and method == "POST":
                if self.failure("rotate"):
                    return self.failure("rotate")
                password = f"Rotated{len(self.revoked)}{package_id[-4:]}"
                self.details[package_id]["password"] = password
                return 200, {"password": password}
            if method == "GET":
                if self.failure("detail") and package_id != PACKAGE:
                    return self.failure("detail")
                answer = dict(self.details[package_id])
                if package_id != PACKAGE and not self.get_password:
                    answer["password"] = None
                return 200, answer
        match = re.fullmatch(r"/proxy/packages/([0-9a-f-]+)/locations/countries/ru/(\w+)", path)
        if match:
            package_id = match.group(1)
            if not self.allowed(package_id) or package_id not in self.details:
                return 404, {"detail": "Package not found"}
            if package_id != PACKAGE and self.new_locations == "empty":
                return 200, {"data": []}
            if package_id != PACKAGE and self.new_locations == "403":
                return 403, {"detail": "Locations are not available yet"}
            return 200, {"data": self.location_list(match.group(2), query)}
        match = re.fullmatch(r"/proxy/packages/([0-9a-f-]+)/stateful-sessions", path)
        if match and match.group(1) != PACKAGE and method == "GET":
            return 200, {"data": [], "has_more": False, "next_cursor": None}
        if path.startswith("/proxy/packages/") and not self.allowed(path.split("/")[3]):
            return 404, {"detail": "Package not found"}
        return super().route(method, path, query, body)

    def create_package(self, body: dict):
        if not self.has("proxy:packages:write"):
            return 403, {"detail": "Missing required scope: proxy:packages:write"}
        if self.failure("create"):
            return self.failure("create")
        extra = sorted(set(body) - CREATE_FIELDS)
        if extra:
            return 422, {"detail": [{"loc": ["body", field], "msg": "Extra inputs are not permitted"} for field in extra]}
        if len(body.get("name", "")) > 50 or not body.get("name"):
            return 422, {"detail": [{"loc": ["body", "name"], "msg": "String should have at most 50 characters"}]}
        if any(kind not in ("wifi", "mobile") for kind in body.get("types", ["wifi"])):
            return 422, {"detail": [{"loc": ["body", "types", 0], "msg": "Input should be 'wifi' or 'mobile'"}]}
        number = len(self.created) + 1
        package_id = f"aaaaaaaa-bbbb-4ccc-8ddd-{number:012d}"
        detail = {**{field: None for field in CREATE_FIELDS}, **body, "id": package_id, "status": "active",
                  "password": f"NewPkgPass{number}", "max_connections": 4000, "traffic_spent": 0}
        self.details[package_id] = detail
        self.packages.append({"id": package_id, "name": body["name"], "status": "active",
                              "types": body.get("types", ["wifi", "mobile"])})
        self.created.append(body)
        if self.fail.get("create") == "lost":
            return "lost", None
        answer = dict(detail)
        if not self.created_password:
            answer["password"] = None
        return 201, answer

    def mint(self, body: dict):
        if not self.has("api-keys:write"):
            return 403, {"detail": "Missing required scope: api-keys:write"}
        if self.failure("mint"):
            return self.failure("mint")
        assert set(body) <= {"name", "scopes", "package_ids"}, body
        if not set(body["scopes"]) <= set(self.current["scopes"]):
            return 403, {"detail": "New key scopes must be a subset of the caller's scopes"}
        restriction = self.current["package_ids"]
        wanted = body.get("package_ids")
        if restriction is not None and (wanted is None or not set(wanted) <= set(restriction)):
            return 403, {"detail": "New key package restriction must be a subset of the caller's"}
        number = len(self.minted) + 1
        secret = "s_live_" + f"MINTEDFAKEKEY{number:04d}abcdef"
        key_id = f"00000000-0000-4000-9000-{number:012d}"
        record = {"id": key_id, "name": body["name"], "scopes": list(body["scopes"]),
                  "package_ids": list(wanted) if wanted is not None else None, "revoked": False}
        if self.tamper:
            self.tamper(record)
        self.keys[secret] = record
        self.minted.append({"secret": secret, "id": key_id, "body": body})
        return 201, {"id": key_id, "name": body["name"], "scopes": list(body["scopes"]),
                     "package_ids": wanted, "secret": secret, "created_at": "2026-12-06T10:00:00Z"}


class PackageCase(standby.InstallerCase):
    """Production inventory с RU-прокси SOAX и подставным API SOAX с ключом администратора."""

    def setUp(self) -> None:
        super().setUp()
        entry_vars = deploy.load_yaml(self.entry_path)
        entry_vars.update({
            "entry_ru_proxy_enabled": True,
            "entry_proxy_server": "proxy.soax.com",
            "entry_proxy_port": 1337,
            "entry_ru_proxy_expected_ip": "198.51.100.200",
        })
        deploy.yaml_write(self.entry_path, entry_vars)
        all_vars = deploy.load_yaml(self.all_path)
        all_vars["awg_telegram_label"] = LABEL
        deploy.yaml_write(self.all_path, all_vars)
        deploy.update_production_vault(
            self.production, self.vault_password,
            {"vault_proxy_username": "country-ru-network-mob", "vault_proxy_password": "OldProxyPass"},
        )
        self.fake = FakeAdmin()
        self.clients: list[soax.SoaxApi] = []
        self.name_file = self.root / "session-name"
        self.override_file = self.root / "ru-proxy-override.json"
        self.probes: list[dict] = []
        self.probe_result: dict = {"ok": True, "ip": "198.51.100.9", "country": "ru"}
        for patcher in (
            mock.patch.object(deploy, "SOAX_SESSION_NAME_FILE", self.name_file),
            mock.patch.object(deploy, "RU_PROXY_OVERRIDE_FILE", self.override_file),
            # Настоящая проверка входа ходила бы к шлюзу SOAX по сети.
            mock.patch.object(soax, "probe_session", side_effect=self.fake_probe),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def fake_probe(self, login: dict, *_args, **_kwargs) -> dict:
        self.probes.append(dict(login))
        return dict(self.probe_result)

    client = base.InstallerTests.client

    def run_enable(self, answers: list[str], key: str = KEY,
                   hidden: list[str] | None = None, call=None) -> tuple[bool | None, str, BaseException | None]:
        """Как InstallerTests.run_enable, но вопросы (текст input) собираются в self.asked.

        call - что запустить вместо deploy.enable_soax_auto (например, общий запуск).
        """
        self.asked: list[str] = []
        out = io.StringIO()
        typed = iter(answers)
        secret = iter(hidden if hidden is not None else [key])
        stopped: BaseException | None = None
        result = None

        def answer(text: str = "") -> str:
            self.asked.append(text)
            try:
                return next(typed)
            except StopIteration:
                # Ответы кончились - как input() без терминала.
                raise EOFError from None

        with mock.patch.object(deploy, "soax_program", return_value=soax),                 mock.patch.object(deploy, "soax_api_client", side_effect=self.client),                 mock.patch("builtins.input", side_effect=answer),                 mock.patch.object(deploy.getpass, "getpass", side_effect=lambda _text="": next(secret)),                 contextlib.redirect_stdout(out):
            try:
                result = (call or deploy.enable_soax_auto)(self.production, self.vault_password)
            except (SystemExit, KeyboardInterrupt, EOFError) as error:
                # Ctrl+C, обрыв SSH и EOF установщик поднимает дальше: тест
                # получает их так же, как остановку, вместе с напечатанным.
                stopped = error
        return result, out.getvalue(), stopped

    def questions(self) -> str:
        return re.sub(r"\x1b\[[0-9;]*m", "", " ".join(self.asked))

    def admin(self, answers: list[str], hidden: list[str] | None = None):
        return self.run_enable(answers, hidden=hidden if hidden is not None else [ADMIN_KEY])

    def set_entry(self, **values: object) -> None:
        entry_vars = deploy.load_yaml(self.entry_path)
        entry_vars.update(values)
        deploy.yaml_write(self.entry_path, entry_vars)

    def set_all(self, **values: object) -> None:
        all_vars = deploy.load_yaml(self.all_path)
        all_vars.update(values)
        deploy.yaml_write(self.all_path, all_vars)

    def set_vault(self, **values: object) -> None:
        deploy.update_production_vault(self.production, self.vault_password, values)

    def snapshot(self) -> tuple[bytes, bytes]:
        return self.entry_path.read_bytes(), self.vault_path.read_bytes()

    def previous_cascade(self) -> None:
        """Каскад уже на пакете-образце со своей сессией и прежним ключом."""
        self.set_entry(entry_soax_auto_enabled=True, entry_soax_auto_package_id=PACKAGE,
                       entry_soax_auto_session_name=OLD_SESSION, entry_soax_auto_network="mobile")
        self.set_vault(vault_soax_api_key=KEY, vault_soax_auto_password=PACKAGE_PASSWORD)

    def assert_admin_key_nowhere(self, text: str) -> None:
        self.assertNotIn(ADMIN_KEY, text)
        self.assertNotIn(ADMIN_KEY, self.entry_path.read_text(encoding="utf-8"))
        self.assertNotIn(ADMIN_KEY, self.all_path.read_text(encoding="utf-8"))
        self.assertNotIn(ADMIN_KEY, yaml.safe_dump(read_vault(self.vault_path)))

    def made(self, method: str, path: str) -> list[tuple]:
        return [item for item in self.fake.requests if item[0] == method and item[1] == path]


# Ответы обычного пути с новым пакетом: вариант 1, без ограничения трафика,
# создать - да; мобильные, регион 1 (msk), любой город, любой оператор.
CREATE_ANSWERS = ["1", "", "", "1", "1", "", ""]
PLACES = ["1", "1", "", ""]


class CreatePackageTests(PackageCase):
    def test_happy_path_creates_a_package_and_a_restricted_key(self) -> None:
        self.previous_cascade()
        result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        self.assertTrue(result)
        self.assertIn("КЛЮЧ АДМИНИСТРАТОРА", text)
        self.assertEqual(len(self.fake.created), 1)
        body = self.fake.created[0]
        self.assertLessEqual(set(body), CREATE_FIELDS)
        self.assertRegex(body["name"], rf"^kalimera-{SLUG}-kw[a-z0-9]{{10}}$")
        self.assertLessEqual(len(body["name"]), 50)
        self.assertEqual(body["types"], ["wifi", "mobile"], "mix - это wifi и mobile")
        self.assertEqual((body["tiers"], body["allowed_countries"], body["auth_method"], body["dns_resolver"]),
                         ([1, 2], ["ru"], "pwd", "node"))
        for field in ("tcp_allowed_ports", "tcp_blocked_ports", "allowed_targets", "blocked_targets",
                      "allowed_target_types", "traffic_limit", "allowed_users"):
            self.assertNotIn(field, body, field)
        self.assertEqual((body["ports_mode"], body["targets_mode"]), ("inherit", "inherit"))
        new_id = next(item for item in self.fake.packages if item["name"] == body["name"])["id"]
        # Ключ каскада: подмножество прав, только новый пакет, выпущен последним.
        self.assertEqual(len(self.fake.minted), 1)
        minted = self.fake.minted[0]
        self.assertEqual(minted["body"]["package_ids"], [new_id])
        self.assertEqual(minted["body"]["name"], body["name"])
        self.assertEqual(set(minted["body"]["scopes"]), {
            "proxy:packages:read", "proxy:packages:write", "proxy:analytics:read", "account:read"})
        self.assertNotIn("api-keys:write", minted["body"]["scopes"])
        mint_index = self.fake.requests.index(self.made("POST", "/api-keys/")[0])
        self.assertTrue(all(item[1] in ("/api-keys/me", f"/proxy/packages/{new_id}")
                            for item in self.fake.requests[mint_index + 1:]), "после ключа - только его проверка")
        # Проверка ключа - его же запросами.
        self.assertIn((minted["secret"], "GET", "/api-keys/me"), self.fake.auth_log)
        self.assertIn((minted["secret"], "GET", f"/proxy/packages/{new_id}"), self.fake.auth_log)
        self.assertEqual(self.fake.revoked, [])
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_soax_api_key"], minted["secret"])
        self.assertEqual(vault["vault_soax_auto_password"], "NewPkgPass1")
        self.assertEqual(vault["vault_proxy_password"], "OldProxyPass")
        entry_vars = deploy.load_yaml(self.entry_path)
        session = body["name"].rsplit("-", 1)[1]
        self.assertEqual(entry_vars["entry_soax_auto_package_id"], new_id)
        self.assertEqual(entry_vars["entry_soax_auto_package_name"], body["name"])
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], minted["id"])
        self.assertEqual(entry_vars["entry_soax_auto_session_name"], session)
        self.assertNotEqual(session, OLD_SESSION, "новое имя: прежняя сессия остаётся запасной")
        self.assertIs(entry_vars["entry_soax_auto_enabled"], True)
        self.assertEqual(entry_vars["entry_ru_proxy_expected_ip"], "")
        self.assertNotIn("entry_soax_auto_balance_notify", entry_vars, "Telegram выключен - вопроса нет")
        # Ключ администратора и секреты - нигде.
        self.assert_admin_key_nowhere(text)
        for secret in (minted["secret"], "NewPkgPass1", PACKAGE_PASSWORD):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, self.entry_path.read_text(encoding="utf-8"))
        # Списки мест - нового пакета, ключом администратора.
        locations = [item for item in self.fake.auth_log if "/locations/" in item[2]]
        self.assertTrue(locations)
        self.assertTrue(all(new_id in path and key == ADMIN_KEY for key, _method, path in locations))
        flat = " ".join(text.split())
        self.assertIn(f"Пакет создан: «{body['name']}»", flat)
        self.assertIn(f"Пакет каскада: «{body['name']}»", flat)
        self.assertIn("ключ администратора не сохранён", flat)
        self.assertIn(f"Прежняя сессия stateful-{OLD_SESSION} в пакете «mobile-ru» оставлена", flat)
        self.assertIn("Stateful sessions", flat)
        self.assertIn("Прежний ключ API этого каскада (из Vault)", flat)
        self.assertIn("НОВЫЙ ПАКЕТ", text)
        self.assertNotIn("sudo", text)

    def test_traffic_limit_is_converted_to_gibibytes(self) -> None:
        _result, text, stopped = self.admin(["1", "abc", "-1", "1,5", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertEqual(self.fake.created[0]["traffic_limit"], int(1.5 * 1024**3))
        self.assertIn("Введите число больше нуля", text)
        self.assertIn("1.5 ГБ", text)

    def test_owner_may_refuse_the_creation(self) -> None:
        before = self.snapshot()
        _result, text, stopped = self.admin(["1", "", "n"])
        self.assertIsInstance(stopped, SystemExit)
        self.assertEqual(stopped.code, 0)
        self.assertIn("Ничего не создано", text)
        self.assertEqual(self.fake.created, [])
        self.assertEqual(self.fake.minted, [])
        self.assertEqual(self.snapshot(), before)

    def test_slug_comes_from_the_label_or_is_asked(self) -> None:
        self.assertEqual(deploy.soax_cascade_slug("My-Cascade_2!"), "mycascade2")
        self.assertEqual(deploy.soax_cascade_slug("x" * 30), "x" * 16)
        self.assertEqual(deploy.soax_cascade_slug("Каскад"), "")
        self.assertEqual(deploy.soax_cascade_slug(None), "")
        self.set_all(awg_telegram_label="Каскад")
        _result, text, stopped = self.admin(["1", "Bad Slug!", "x" * 17, "abc", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertIn("Только строчные латинские буквы и цифры", text)
        self.assertRegex(self.fake.created[0]["name"], r"^kalimera-abc-kw[a-z0-9]{10}$")

    def test_domain_like_label_is_asked_and_the_panel_names_the_slug(self) -> None:
        # Проба 11: метка «example.org» молча дала бы пакет kalimera-exampleorg-....
        # Проверка V1: подсказки нет вовсе - Enter и общее слово cascade спрашивают снова.
        self.set_all(awg_telegram_label="example.org")
        _result, text, stopped = self.admin(["1", "", "cascade", "ya", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        flat = " ".join(re.sub(r"\x1b\[[0-9;]*m", "", text).split())
        self.assertIn("похожа на домен или адрес сервера", flat)
        self.assertIn("ответа по умолчанию нет", flat)
        self.assertIn("Метка каскада для названия пакета SOAX", self.questions())
        self.assertNotIn("[cascade]", self.questions(), "общей подсказки нет")
        self.assertNotIn("[", self.questions().split("Метка каскада для названия пакета SOAX")[1].split(":")[0])
        self.assertIn("Введите метку: подсказки нет", flat)
        self.assertIn("«cascade» - общее слово", flat)
        name = self.fake.created[0]["name"]
        self.assertRegex(name, r"^kalimera-ya-kw[a-z0-9]{10}$")
        self.assertNotIn("exampleorg", json.dumps(self.fake.requests))
        self.assertIn("Метка каскада: ya (введена вручную) - её видит SOAX", flat)

    def test_domain_like_label_without_an_answer_creates_nothing(self) -> None:
        # Без терминала Enter не выбирает ничего: EOF на вопросе о метке.
        self.set_all(awg_telegram_label="example.org")
        before = self.snapshot()
        _result, _text, stopped = self.admin(["1", "", ""])
        self.assertIsInstance(stopped, EOFError)
        self.assertEqual(self.fake.created, [])
        self.assertEqual(self.fake.minted, [])
        self.assertEqual(self.snapshot(), before)

    def test_previous_slug_of_this_cascade_is_named_but_not_taken(self) -> None:
        self.set_all(awg_telegram_label="example.org")
        self.set_entry(entry_soax_auto_package_name="kalimera-ya-kwaaaaaaaaaa")
        _result, text, stopped = self.admin(["1", "", "ya", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertIn("Прошлый запуск этого каскада взял метку «ya»", " ".join(text.split()))
        self.assertNotIn("[ya]", self.questions())

    def test_label_with_other_signs_is_confirmed(self) -> None:
        self.set_all(awg_telegram_label="Test-1")
        _result, text, stopped = self.admin(["1", "", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertIn("[test1]", self.questions())
        self.assertRegex(self.fake.created[0]["name"], r"^kalimera-test1-kw[a-z0-9]{10}$")

    def test_clean_label_is_taken_and_shown(self) -> None:
        _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        self.assertNotIn("Метка каскада для названия пакета", self.questions())
        flat = " ".join(re.sub(r"\x1b\[[0-9;]*m", "", text).split())
        self.assertIn(f"Метка каскада: {SLUG} (из awg_telegram_label) - её видит SOAX", flat)

    def test_new_package_locations_fall_back_to_the_source(self) -> None:
        for mode in ("empty", "403"):
            with self.subTest(mode=mode):
                self.setUp()
                self.fake.new_locations = mode
                _result, text, stopped = self.admin(CREATE_ANSWERS)
                self.assertIsNone(stopped, text)
                self.assertIn("Списки мест взяты у пакета «mobile-ru»", text)
                self.assertEqual(text.count("Списки мест взяты"), 1)
                regions = [item[1] for item in self.fake.requests if item[1].endswith("/regions")]
                self.assertEqual(len(regions), 2)
                self.assertNotIn(PACKAGE, regions[0])
                self.assertIn(PACKAGE, regions[1])
                self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_region"], "msk")


class CreateFailureTests(PackageCase):
    def assert_nothing_written(self, before: tuple[bytes, bytes]) -> None:
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn("vault_soax_api_key", read_vault(self.vault_path))

    def test_refused_creation_writes_nothing(self) -> None:
        self.fake.fail["create"] = (422, {"detail": [{"loc": ["body", "tiers"], "msg": "Tier 3 is not available"}]})
        before = self.snapshot()
        _result, text, stopped = self.admin(["1", "", ""])
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("Пакет не создан", str(stopped.code))
        self.assertIn("tiers: Tier 3 is not available", str(stopped.code))
        self.assertIn("Inventory и Vault не изменены", str(stopped.code))
        self.assertEqual(self.fake.minted, [])
        self.assert_nothing_written(before)
        self.assert_admin_key_nowhere(text + str(stopped.code))

    def test_lost_answer_on_creation_and_the_rerun_takes_the_package(self) -> None:
        self.fake.fail["create"] = "lost"
        before = self.snapshot()
        _result, text, stopped = self.admin(["1", "", ""])
        self.assertIsInstance(stopped, SystemExit)
        message = " ".join(str(stopped.code).split())
        self.assertIn("пакет мог создаться", message)
        self.assertIn("не создаст второй", message)
        self.assert_nothing_written(before)
        self.assertEqual(len(self.fake.created), 1, "пакет у SOAX создан, ответ потерян")
        name = self.fake.created[0]["name"]
        # Название записано до запроса создания - в файл 0600 каталога состояния.
        pending = deploy.soax_pending_path()
        self.assertEqual(json.loads(pending.read_text(encoding="utf-8"))["names"], [name])
        self.assertEqual(pending.stat().st_mode & 0o777, 0o600)
        # Повтор: пакет найден по названию, второго нет.
        del self.fake.fail["create"]
        # Два пакета: образец - номер 1; найденный пакет - свой (запись), взять по умолчанию.
        _result, text, stopped = self.admin(["1", "1", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertIn(f"Найден пакет «{name}» - его отправил на создание прошлый запуск", self.questions())
        self.assertNotIn("НАЙДЕН ПАКЕТ С ТАКОЙ ЖЕ МЕТКОЙ", text)
        self.assertFalse(pending.exists(), "пакет в inventory - запись не нужна")
        self.assertEqual(len(self.fake.created), 1)
        self.assertEqual(len(self.made("POST", "/proxy/packages")), 1)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_package_name"], name)
        self.assertEqual(entry_vars["entry_soax_auto_session_name"], name.rsplit("-", 1)[1])
        # Пароль - из GET пакета.
        self.assertEqual(read_vault(self.vault_path)["vault_soax_auto_password"], "NewPkgPass1")

    def test_network_failure_and_server_error_on_creation(self) -> None:
        for failure in ("offline", (502, {"detail": "Bad gateway"})):
            with self.subTest(failure=failure):
                self.fake.fail["create"] = failure
                before = self.snapshot()
                _result, _text, stopped = self.admin(["1", "", ""])
                self.assertIsInstance(stopped, SystemExit)
                self.assertIn("пакет мог создаться", str(stopped.code))
                self.assert_nothing_written(before)

    def test_answer_without_an_id(self) -> None:
        original = self.fake.create_package

        def create(body):
            status, answer = original(body)
            return status, {key: value for key, value in answer.items() if key != "id"}

        self.fake.create_package = create
        _result, _text, stopped = self.admin(["1", "", ""])
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("не вернул идентификатор нового пакета", str(stopped.code))
        self.assertEqual(self.fake.minted, [])

    def test_refused_key_writes_nothing_and_the_rerun_reuses_the_package(self) -> None:
        self.fake.fail["mint"] = (422, {"detail": "Key limit reached"})
        before = self.snapshot()
        _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, SystemExit)
        message = " ".join(str(stopped.code).split())
        self.assertIn("есть, но ключ для него не выпущен", message)
        self.assertIn("Key limit reached", message)
        self.assertIn("второй не создаст", message)
        self.assertNotIn("всё же появился", message)
        self.assert_nothing_written(before)
        del self.fake.fail["mint"]
        _result, text, stopped = self.admin(["1", "1", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertEqual(len(self.made("POST", "/proxy/packages")), 1, "второй пакет не создан")
        self.assertEqual(len(self.fake.minted), 1)
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], self.fake.minted[0]["secret"])

    def test_lost_answer_on_the_key_says_how_to_clean_up(self) -> None:
        self.fake.fail["mint"] = "offline"
        _result, _text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("всё же появился в кабинете SOAX", str(stopped.code))

    def test_minted_key_that_fails_the_check_is_revoked(self) -> None:
        # Ключ без ограничения по пакетам, ключ к чужому пакету, ключ без права записи.
        for tamper, words in (
            (lambda record: record.update(package_ids=None), "не ограничен одним пакетом"),
            (lambda record: record.update(package_ids=[PACKAGE]), "не ограничен одним пакетом"),
            (lambda record: record.update(scopes=["proxy:packages:read"]), "нет прав proxy:packages:write"),
        ):
            with self.subTest(words=words):
                self.setUp()
                self.fake.tamper = tamper
                before = self.snapshot()
                _result, text, stopped = self.admin(CREATE_ANSWERS)
                self.assertIsInstance(stopped, SystemExit)
                self.assertIn("не прошёл проверку", str(stopped.code))
                self.assertIn(words, str(stopped.code))
                self.assertIn("и отозван", str(stopped.code))
                self.assertEqual(self.fake.revoked, [self.fake.minted[0]["id"]])
                self.assertEqual(self.made("DELETE", f"/api-keys/{self.fake.minted[0]['id']}")[0][0], "DELETE")
                self.assert_nothing_written(before)
                self.assertNotIn(self.fake.minted[0]["secret"], text + str(stopped.code))

    def test_minted_key_with_extra_scopes_is_revoked(self) -> None:
        # Проба I1: SOAX выдал ключу больше прав, чем запрошено.
        for extra in ("api-keys:write", "account:write", "proxy:packages:delete"):
            with self.subTest(extra=extra):
                self.setUp()
                self.previous_cascade()
                self.fake.tamper = lambda record, extra=extra: record["scopes"].append(extra)
                before = self.snapshot()
                _result, text, stopped = self.admin(CREATE_ANSWERS)
                self.assertIsInstance(stopped, SystemExit)
                message = " ".join(str(stopped.code).split())
                self.assertIn("не прошёл проверку", message)
                self.assertIn(f"лишние права {extra}", message)
                self.assertIn("и отозван", message)
                self.assertIn("Inventory и Vault не изменены", message)
                self.assertEqual(self.fake.revoked, [self.fake.minted[0]["id"]])
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], KEY)
                self.assertNotIn(self.fake.minted[0]["secret"], text + message)

    def test_minted_key_without_reported_scopes_is_refused_as_before(self) -> None:
        self.fake.tamper = lambda record: record.update(scopes=[])
        _result, _text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("нет прав proxy:packages:read", str(stopped.code))
        self.assertEqual(self.fake.revoked, [self.fake.minted[0]["id"]])

    def test_failed_revocation_is_said(self) -> None:
        self.fake.tamper = lambda record: record.update(package_ids=None)
        self.fake.fail["revoke"] = (500, {"detail": "boom"})
        _result, _text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIn("отозвать его не удалось", str(stopped.code))
        self.assertIn("Settings → API keys", str(stopped.code))

    def test_password_comes_from_rotation_when_the_api_hides_it(self) -> None:
        self.fake.created_password = False
        self.fake.get_password = False
        _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        new_id = self.fake.minted[0]["body"]["package_ids"][0]
        self.assertEqual(len(self.made("POST", f"/proxy/packages/{new_id}/rotate-password")), 1)
        password = read_vault(self.vault_path)["vault_soax_auto_password"]
        self.assertEqual(password, self.fake.details[new_id]["password"])
        self.assertTrue(password.startswith("Rotated"))
        self.assertNotIn(password, text)

    def test_no_password_at_all_stops_with_a_rerun_hint(self) -> None:
        self.fake.created_password = False
        self.fake.get_password = False
        self.fake.fail["rotate"] = (403, {"detail": "Missing required scope"})
        before = self.snapshot()
        _result, _text, stopped = self.admin(["1", "", ""])
        self.assertIsInstance(stopped, SystemExit)
        message = " ".join(str(stopped.code).split())
        self.assertIn("Пароль нового пакета не получен", message)
        self.assertIn("возьмёт уже созданный пакет", message)
        self.assertEqual(self.fake.minted, [])
        self.assert_nothing_written(before)

    def add_leftovers(self) -> list[str]:
        """Два пакета kalimera-<метка>-..., оставшихся от прошлых запусков; их идентификаторы."""
        ids = []
        for number, name in enumerate(("kwaaaaaaaaaa", "kwbbbbbbbbbb"), start=1):
            package_id = f"cccccccc-0000-4000-8000-{number:012d}"
            self.fake.packages.append({"id": package_id, "name": f"kalimera-{SLUG}-{name}", "status": "active",
                                       "created_at": f"2026-12-0{number}T10:00:00Z"})
            self.fake.details[package_id] = dict(SOURCE_DETAIL, id=package_id, name=f"kalimera-{SLUG}-{name}",
                                                 password=f"Leftover{number}")
            ids.append(package_id)
        return ids

    def test_several_own_packages_are_listed_and_one_is_taken(self) -> None:
        # Проба I4: два остатка больше не останавливают вариант 1.
        self.previous_cascade()
        ids = self.add_leftovers()
        # Три пакета: образец - номер 1; неверный ответ и Enter спрашивают снова; 2 - второй остаток.
        _result, text, stopped = self.admin(["1", "1", "9", "", "2", *PLACES])
        self.assertIsNone(stopped, text)
        flat = " ".join(re.sub(r"\x1b\[[0-9;]*m", "", text).split())
        self.assertIn("ПАКЕТЫ С МЕТКОЙ ЭТОГО КАСКАДА", flat)
        self.assertIn("возможно, их создал другой каскад на этом же аккаунте SOAX", flat)
        self.assertIn(f"1 · kalimera-{SLUG}-kwaaaaaaaaaa · id {ids[0]} · создан 2026-12-01 · active", flat)
        self.assertIn(f"2 · kalimera-{SLUG}-kwbbbbbbbbbb · id {ids[1]} · создан 2026-12-02", flat)
        self.assertIn("0 · создать новый пакет", flat)
        self.assertEqual(flat.count("Введите номер от 1 до 2 или 0"), 2)
        self.assertEqual(self.fake.created, [], "взят остаток - новый пакет не создан")
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_package_id"], ids[1])
        self.assertEqual(entry_vars["entry_soax_auto_package_name"], f"kalimera-{SLUG}-kwbbbbbbbbbb")
        self.assertEqual(entry_vars["entry_soax_auto_session_name"], "kwbbbbbbbbbb")
        self.assertEqual(self.fake.minted[0]["body"]["package_ids"], [ids[1]])
        self.assertEqual(read_vault(self.vault_path)["vault_soax_auto_password"], "Leftover2")

    def test_several_own_packages_and_a_new_one_on_zero(self) -> None:
        self.previous_cascade()
        self.add_leftovers()
        _result, text, stopped = self.admin(["1", "1", "0", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertEqual(len(self.fake.created), 1)
        name = self.fake.created[0]["name"]
        self.assertRegex(name, rf"^kalimera-{SLUG}-kw[a-z0-9]{{10}}$")
        self.assertNotIn(name, (f"kalimera-{SLUG}-kwaaaaaaaaaa", f"kalimera-{SLUG}-kwbbbbbbbbbb"))

    def test_several_own_packages_without_an_answer_change_nothing(self) -> None:
        # Без терминала (EOF на вопросе о пакете) - ни нового пакета, ни выбора наугад.
        self.add_leftovers()
        before = self.snapshot()
        _result, _text, stopped = self.admin(["1", "1"])
        self.assertIsInstance(stopped, EOFError)
        self.assertIn("Номер пакета, который взять, или 0", self.questions())
        self.assertEqual(self.fake.created, [])
        self.assertEqual(self.fake.minted, [])
        self.assert_nothing_written(before)

    def single_leftover(self) -> str:
        package_id = self.add_leftovers()[0]
        self.fake.packages = [item for item in self.fake.packages if not item["name"].endswith("kwbbbbbbbbbb")]
        return package_id

    def test_single_foreign_leftover_is_not_taken_by_default(self) -> None:
        # Проверка V1: пакет только с той же меткой может быть пакетом другого каскада
        # на этом же аккаунте - Enter его не берёт, а создаёт новый (после подтверждения).
        self.previous_cascade()
        package_id = self.single_leftover()
        _result, text, stopped = self.admin(["1", "1", "", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        flat = " ".join(re.sub(r"\x1b\[[0-9;]*m", "", text).split())
        self.assertIn("НАЙДЕН ПАКЕТ С ТАКОЙ ЖЕ МЕТКОЙ", flat)
        self.assertIn("возможно, его создал другой каскад на этом же аккаунте SOAX", flat)
        self.assertIn("хотя он может быть пакетом другого каскада [y/N]", self.questions())
        self.assertIn("НОВЫЙ ПАКЕТ", text, "новый пакет - после обычного подтверждения")
        self.assertEqual(len(self.fake.created), 1)
        new_id = self.fake.minted[0]["body"]["package_ids"][0]
        self.assertNotEqual(new_id, package_id)
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_package_id"], new_id)

    def test_single_foreign_leftover_is_taken_only_with_yes(self) -> None:
        self.previous_cascade()
        package_id = self.single_leftover()
        _result, text, stopped = self.admin(["1", "1", "y", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertEqual(self.fake.created, [], "явное «да» - остаток взят, новый не создан")
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_package_id"], package_id)

    def test_two_cascades_with_the_same_slug_do_not_share_a_package(self) -> None:
        # Проверка V1: каскад B уже работает в пакете kalimera-vk-kwothercasc1 со своим
        # ключом; у каскада A метка-домен, владелец вводит ту же метку и жмёт Enter везде.
        other = "dddddddd-0000-4000-8000-000000000001"
        name = "kalimera-vk-kwothercasc1"
        self.fake.packages.append({"id": other, "name": name, "status": "active"})
        self.fake.details[other] = dict(SOURCE_DETAIL, id=other, name=name, password="OtherCascadePass")
        self.fake.keys["s_live_" + "OTHERCASCADEKEY0001"] = {
            "id": "eeeeeeee-0000-4000-8000-000000000001", "name": name, "scopes": ["proxy:packages:read"],
            "package_ids": [other], "revoked": False}
        self.set_all(awg_telegram_label="example.org")
        _result, text, stopped = self.admin(["1", "1", "", "vk", "", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        flat = " ".join(re.sub(r"\x1b\[[0-9;]*m", "", text).split())
        self.assertIn(
            f"Пакетом уже пользуется другой ключ: «{name}» (id eeeeeeee-0000-4000-8000-000000000001)", flat)
        self.assertEqual(len(self.fake.created), 1)
        self.assertNotEqual(self.fake.minted[0]["body"]["package_ids"], [other])
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertNotEqual(entry_vars["entry_soax_auto_package_id"], other)
        self.assertNotEqual(entry_vars["entry_soax_auto_session_name"], "kwothercasc1")
        self.assertNotEqual(read_vault(self.vault_path)["vault_soax_auto_password"], "OtherCascadePass")

    def test_own_key_of_a_leftover_is_not_another_cascade(self) -> None:
        package_id = self.single_leftover()
        own_key = "eeeeeeee-0000-4000-8000-0000000000aa"
        self.fake.keys["s_live_" + "OWNCASCADEKEY00001"] = {
            "id": own_key, "name": "x", "scopes": [], "package_ids": [package_id], "revoked": False}
        self.fake.keys["s_live_" + "REVOKEDKEY0000001"] = {
            "id": "eeeeeeee-0000-4000-8000-0000000000bb", "name": "y", "scopes": [], "package_ids": [package_id],
            "revoked": True}
        self.set_entry(entry_soax_auto_key_id=own_key)
        _result, text, _stopped = self.admin(["1", "1", "n", "", "", *PLACES])
        self.assertNotIn("Пакетом уже пользуется другой ключ", text)
        self.assertNotIn("Список ключей SOAX не получен", text)

    def test_key_list_that_cannot_be_read_is_said(self) -> None:
        self.single_leftover()
        self.fake.fail["keys"] = (403, {"detail": "Missing required scope: api-keys:read"})
        _result, text, stopped = self.admin(["1", "1", "", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        flat = " ".join(re.sub(r"\x1b\[[0-9;]*m", "", text).split())
        self.assertIn("Список ключей SOAX не получен", flat)
        self.assertIn("api-keys:read", flat)
        self.assertEqual(len(self.fake.created), 1)

    def test_pending_record_marks_the_package_as_own_after_an_interrupt_before_the_key(self) -> None:
        # Проба V5: прерывание после создания пакета, до выпуска ключа.
        with mock.patch.object(deploy, "soax_choose_places", side_effect=KeyboardInterrupt):
            _result, _text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        name = self.fake.created[0]["name"]
        _result, text, stopped = self.admin(["1", "1", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertIn(f"Найден пакет «{name}» - его отправил на создание прошлый запуск", self.questions())
        self.assertEqual(len(self.made("POST", "/proxy/packages")), 1)
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_package_name"], name)

    def test_refused_creation_forgets_the_pending_name(self) -> None:
        self.fake.fail["create"] = (422, {"detail": "Tier 3 is not available"})
        self.admin(["1", "", ""])
        self.assertFalse(deploy.soax_pending_path().exists())

    def test_pending_helpers(self) -> None:
        self.assertEqual(deploy.soax_pending_packages(), [])
        for number in range(deploy.SOAX_PENDING_LIMIT + 2):
            deploy.soax_remember_pending(f"kalimera-a-kw{number:010d}")
        names = deploy.soax_pending_packages()
        self.assertEqual(len(names), deploy.SOAX_PENDING_LIMIT)
        self.assertEqual(names[-1], f"kalimera-a-kw{deploy.SOAX_PENDING_LIMIT + 1:010d}")
        deploy.soax_forget_pending(names[-1])
        self.assertNotIn(names[-1], deploy.soax_pending_packages())
        deploy.soax_pending_path().write_text("{broken", encoding="utf-8")
        self.assertEqual(deploy.soax_pending_packages(), [])

    def test_vault_failure_revokes_the_key(self) -> None:
        before = self.snapshot()
        real = deploy.update_production_vault

        def broken(production, vault_password, updates=None, remove=()):
            if updates and "vault_soax_api_key" in updates:
                raise OSError("No space left on device")
            return real(production, vault_password, updates, remove)

        with mock.patch.object(deploy, "update_production_vault", side_effect=broken):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, SystemExit)
        message = " ".join(str(stopped.code).split())
        self.assertIn("Vault не записан", message)
        self.assertIn("Выпущенный ключ отозван", message)
        self.assertIn("повторный запуск возьмёт его", message)
        self.assertEqual(self.fake.revoked, [self.fake.minted[0]["id"]])
        self.assert_nothing_written(before)

    def test_failed_chmod_after_the_vault_replace_keeps_the_key(self) -> None:
        # Проверка P5: файл Vault уже заменён - ключ в нём, его нельзя отзывать.
        real_chmod = Path.chmod

        def chmod(path, mode, *args, **kwargs):
            if path.name == "vault.yml":
                raise PermissionError(1, "Operation not permitted")
            return real_chmod(path, mode, *args, **kwargs)

        with mock.patch.object(Path, "chmod", chmod):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        self.assertEqual(self.fake.revoked, [])
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], self.fake.minted[0]["secret"])
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_key_id"], self.fake.minted[0]["id"])
        self.assertIn("Vault записан, но права 0600", " ".join(text.split()))

    def test_failed_chmod_warning_without_a_terminal_keeps_the_key(self) -> None:
        # Проверка 4 второго круга: печать предупреждения о правах после обрыва SSH
        # (терминала нет - OSError) не должна выглядеть как незаписанный Vault.
        real_chmod = Path.chmod
        real_print = print

        def chmod(path, mode, *args, **kwargs):
            if path.name == "vault.yml":
                raise PermissionError(1, "Operation not permitted")
            return real_chmod(path, mode, *args, **kwargs)

        def broken_print(*args, **kwargs):
            if args and str(args[0]).startswith("Vault записан, но права"):
                raise OSError(5, "Input/output error")
            return real_print(*args, **kwargs)

        with mock.patch.object(Path, "chmod", chmod), mock.patch("builtins.print", side_effect=broken_print):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        self.assertEqual(self.fake.revoked, [])
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], self.fake.minted[0]["secret"])
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_key_id"], self.fake.minted[0]["id"])

    def test_error_after_the_vault_replace_does_not_revoke_the_key_in_it(self) -> None:
        # Проверка 4 второго круга: ошибка после замены файла Vault - ключ уже в нём.
        # Установщик перечитывает Vault, ключ не отзывает и пишет inventory дальше.
        self.previous_cascade()
        real = deploy.update_production_vault

        def written_then_failed(production, vault_password, updates=None, remove=()):
            result = real(production, vault_password, updates, remove)
            if updates and "vault_soax_api_key" in updates:
                raise OSError(5, "Input/output error")
            return result

        with mock.patch.object(deploy, "update_production_vault", side_effect=written_then_failed):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        minted = self.fake.minted[0]
        self.assertEqual(self.fake.revoked, [])
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], minted["secret"])
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], minted["id"])
        self.assertEqual(entry_vars["entry_soax_auto_package_id"], minted["body"]["package_ids"][0])
        flat = " ".join(text.split())
        self.assertIn("Vault записан, хотя запись закончилась ошибкой", flat)
        self.assertIn("ключ каскада не отзывается", flat)
        self.assertNotIn("Vault не записан", flat)
        self.assertNotIn(minted["secret"], text)

    def test_inventory_failure_after_the_vault_says_what_to_do(self) -> None:
        with mock.patch.object(deploy, "yaml_write", side_effect=OSError("No space left on device")):
            _result, _text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("Inventory не записан", str(stopped.code))
        self.assertIn("на вопросе о ключе - Enter", str(stopped.code))
        self.assertIn("sing-box остаётся на рабочем входе", str(stopped.code))
        self.assertEqual(self.fake.revoked, [], "в Vault уже новый ключ: он не отзывается")
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], self.fake.minted[0]["secret"])

    def test_source_package_the_admin_key_cannot_open(self) -> None:
        original = self.fake.route

        def route(method, path, query, body):
            if method == "GET" and path == f"/proxy/packages/{PACKAGE}":
                return 404, {"detail": "Package not found"}
            return original(method, path, query, body)

        self.fake.route = route
        _result, _text, stopped = self.admin(["1"])
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("не открывается ключом администратора", str(stopped.code))
        self.assertIn("Package not found", str(stopped.code))


class InterruptTests(PackageCase):
    """Ctrl+C, обрыв SSH (SIGHUP) и EOF между выпуском ключа и записью inventory."""

    def flat(self, text: str) -> str:
        return " ".join(re.sub(r"\x1b\[[0-9;]*m", "", text).split())

    def test_interrupt_after_the_mint_revokes_the_key(self) -> None:
        # Проба I2: Ctrl+C во время проверки ключа оставлял ключ живым у SOAX.
        self.previous_cascade()
        before = self.snapshot()
        handler = signal.getsignal(signal.SIGHUP) if hasattr(signal, "SIGHUP") else None
        for interrupt in (KeyboardInterrupt, EOFError):
            with self.subTest(interrupt=interrupt.__name__):
                self.fake.revoked.clear()
                with mock.patch.object(deploy, "soax_verify_minted", side_effect=interrupt):
                    _result, text, stopped = self.admin(CREATE_ANSWERS)
                self.assertIsInstance(stopped, interrupt, "причина поднимается дальше")
                minted = self.fake.minted[-1]
                self.assertEqual(self.fake.revoked, [minted["id"]])
                flat = self.flat(text)
                self.assertIn("Прервано: выпущенный ключ отозван", flat)
                self.assertIn("Inventory и Vault не изменены", flat)
                self.assertIn("kalimera-deploy --resume --enable-soax-auto с ключом администратора", flat)
                self.assertIn("второй не создаст", flat)
                self.assertNotIn(minted["secret"], text)
                self.assertEqual(self.snapshot(), before)
        if handler is not None:
            self.assertIs(signal.getsignal(signal.SIGHUP), handler, "обработчик SIGHUP возвращён")

    def test_failed_revocation_after_an_interrupt_names_the_key(self) -> None:
        self.fake.fail["revoke"] = (500, {"detail": "boom"})
        with mock.patch.object(deploy, "soax_verify_minted", side_effect=KeyboardInterrupt):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        flat = self.flat(text)
        self.assertIn("отозвать не удалось - отзовите ключ «kalimera-", flat)
        self.assertIn("Settings → API keys", flat)

    def test_revocation_after_an_interrupt_waits_briefly(self) -> None:
        timeouts: list[float] = []
        original = self.fake.transport

        def transport(method, url, headers, data, timeout):
            if method == "DELETE":
                timeouts.append(timeout)
            return original(method, url, headers, data, timeout)

        self.fake.transport = transport
        with mock.patch.object(deploy, "soax_verify_minted", side_effect=KeyboardInterrupt):
            self.admin(CREATE_ANSWERS)
        self.assertTrue(timeouts)
        self.assertLessEqual(max(timeouts), deploy.SOAX_REVOKE_TIMEOUT)

    @unittest.skipUnless(hasattr(signal, "SIGHUP"), "SIGHUP есть только в POSIX")
    def test_ssh_drop_after_the_mint_revokes_the_key(self) -> None:
        handler = signal.getsignal(signal.SIGHUP)

        def hang_up(*_args, **_kwargs):
            self.assertIs(signal.getsignal(signal.SIGHUP), deploy._raise_keyboard_interrupt)
            os.kill(os.getpid(), signal.SIGHUP)
            for _ in range(200):
                time.sleep(0.005)
            return ""

        with mock.patch.object(deploy, "soax_verify_minted", side_effect=hang_up):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertEqual(self.fake.revoked, [self.fake.minted[0]["id"]])
        self.assertIn("Прервано: выпущенный ключ отозван", self.flat(text))
        self.assertIs(signal.getsignal(signal.SIGHUP), handler)

    def test_interrupt_during_the_mint_request_says_how_to_clean_up(self) -> None:
        before = self.snapshot()
        with mock.patch.object(deploy, "soax_mint_key", side_effect=KeyboardInterrupt):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        flat = self.flat(text)
        self.assertIn("Прервано при выпуске ключа каскада", flat)
        self.assertIn("всё же появился в кабинете SOAX", flat)
        self.assertEqual(self.snapshot(), before)

    def interrupted_inventory(self, finish: bool = True):
        """Первая запись inventory прерывается (Ctrl+C); следующие идут как обычно
        (finish) или не удаются - кончилось место на диске."""
        real_write = deploy.yaml_write
        calls = [0]
        self.handlers_in_write: list[object] = []

        def write(path, data):
            if path == self.entry_path:
                self.handlers_in_write.append(signal.getsignal(signal.SIGINT))
                calls[0] += 1
                if calls[0] == 1:
                    raise KeyboardInterrupt
                if not finish:
                    raise OSError(28, "No space left on device")
            return real_write(path, data)
        return mock.patch.object(deploy, "yaml_write", side_effect=write)

    def test_interrupt_between_the_vault_and_the_inventory_finishes_the_write(self) -> None:
        # Проба I3 и проверка V2: Vault уже с новым ключом - установщик сам дописывает inventory.
        self.previous_cascade()
        with self.interrupted_inventory():
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, KeyboardInterrupt, "причина поднимается дальше")
        minted = self.fake.minted[0]
        new_id = minted["body"]["package_ids"][0]
        self.assertEqual(self.fake.revoked, [], "ключ уже в Vault: не отзывается")
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], minted["secret"])
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_package_id"], new_id)
        self.assertEqual(entry_vars["entry_soax_auto_package_name"], self.fake.created[0]["name"])
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], minted["id"])
        self.assertIs(self.handlers_in_write[-1], signal.SIG_IGN, "Ctrl+C не прерывает дозапись")
        flat = self.flat(text)
        self.assertIn("Прервано после записи Vault; inventory дописан: переход на пакет «kalimera-", flat)
        self.assertIn("Следующий kalimera-deploy --resume применит его", flat)
        self.assertIn("только после проверки входа", flat)
        self.assertIn("Прежний ключ API этого каскада (из Vault) больше не используется", flat)
        self.assertNotIn(minted["secret"], text)

    def test_failed_inventory_after_an_interrupt_and_the_saved_key_recovery(self) -> None:
        # Проверки V2 и V3: дозапись не удалась; повтор с сохранённым ключом (Enter)
        # берёт пакет ключа, его название и идентификатор ключа и называет прежний ключ.
        self.previous_cascade()
        _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        k1 = self.fake.minted[0]
        with self.interrupted_inventory(finish=False):
            _result, text, stopped = self.admin(["1", "", "n", "", "", *PLACES])
        self.assertIsInstance(stopped, KeyboardInterrupt)
        k2 = self.fake.minted[1]
        second = self.fake.created[1]["name"]
        flat = self.flat(text)
        self.assertIn("Прервано после записи Vault; inventory дописать не удалось", flat)
        self.assertIn("sing-box остаётся на рабочем входе", flat)
        self.assertIn("на вопросе о ключе - Enter", flat)
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_key_id"], k1["id"])
        # Восстановление, как сказано: Enter - сохранённый ключ.
        _result, text, stopped = self.run_enable(PLACES, hidden=[""])
        self.assertIsNone(stopped, text)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_package_id"], k2["body"]["package_ids"][0])
        self.assertEqual(entry_vars["entry_soax_auto_package_name"], second)
        self.assertEqual(entry_vars["entry_soax_auto_session_name"], second.rsplit("-", 1)[1])
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], k2["id"])
        flat = self.flat(text)
        self.assertIn(f"Сохранённый ключ открывает только пакет «{second}»", flat)
        self.assertIn(f"Прежний ключ API этого каскада ({k1['id']}) больше не используется", flat)
        # Следующий запуск с ключом администратора узнаёт пакет по inventory и называет K2.
        _result, text, stopped = self.admin(["1", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertIn(f"Пакет этого каскада уже создан: «{second}»", self.questions())
        self.assertIn(f"Прежний ключ API этого каскада ({k2['id']})", " ".join(text.split()))
        self.assertEqual(len(self.made("POST", "/proxy/packages")), 2)

    def test_saved_key_of_the_inventory_package_changes_nothing(self) -> None:
        # Обычный повтор: пакет ключа - тот же, что в inventory.
        self.admin(CREATE_ANSWERS)
        before = deploy.load_yaml(self.entry_path)
        _result, text, stopped = self.run_enable(PLACES, hidden=[""])
        self.assertIsNone(stopped, text)
        after = deploy.load_yaml(self.entry_path)
        for name in ("entry_soax_auto_package_name", "entry_soax_auto_key_id", "entry_soax_auto_session_name"):
            self.assertEqual(after[name], before[name], name)
        self.assertNotIn("Сохранённый ключ открывает только пакет", text)
        self.assertNotIn("Прежний ключ", text)

    def test_interrupt_after_the_inventory_write_is_silent(self) -> None:
        real_write = deploy.yaml_write

        def written_then_interrupted(path, data):
            real_write(path, data)
            if path == self.entry_path:
                raise KeyboardInterrupt

        with mock.patch.object(deploy, "yaml_write", side_effect=written_then_interrupted):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertNotIn("Прервано", text, "переход уже записан целиком, прежнего ключа нет")
        self.assertEqual(self.fake.revoked, [])

    def test_interrupt_after_the_full_inventory_write_names_the_previous_key(self) -> None:
        # Проверка C2 второго круга: inventory записан целиком, и Ctrl+C сразу после
        # записи не должен потерять подсказку о прежнем ключе каскада.
        self.previous_cascade()
        old_id = "aaaaaaaa-0000-4000-8000-0000000000c1"
        self.set_entry(entry_soax_auto_key_id=old_id)
        real_write = deploy.yaml_write

        def written_then_interrupted(path, data):
            real_write(path, data)
            if path == self.entry_path:
                raise KeyboardInterrupt

        with mock.patch.object(deploy, "yaml_write", side_effect=written_then_interrupted):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertEqual(self.fake.revoked, [])
        minted = self.fake.minted[0]
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_key_id"], minted["id"])
        flat = self.flat(text)
        self.assertIn("Прервано после записи inventory: переход на пакет «kalimera-", flat)
        self.assertIn(f"Прежний ключ API этого каскада ({old_id}) больше не используется", flat)
        self.assertEqual(deploy.soax_pending_packages(), [], "пакет в inventory: запись о нём убрана")
        self.assertNotIn(minted["secret"], text)

    def second_interrupt_in_the_handler(self, stage: str, second):
        """Первое прерывание - на стадии stage (vault: до записи Vault; inventory: до
        записи inventory); второе (second) - пока обработчик читает Vault."""
        real_vault = deploy.update_production_vault
        real_read = deploy.read_production_vault
        real_write = deploy.yaml_write
        fired = [False]
        armed = [False]
        self.signals_in_read: list[tuple[object, object]] = []

        def vault(production, vault_password, updates=None, remove=()):
            if stage == "vault" and updates and "vault_soax_api_key" in updates and not fired[0]:
                fired[0] = armed[0] = True
                raise KeyboardInterrupt
            return real_vault(production, vault_password, updates, remove)

        def write(path, data):
            if stage == "inventory" and path == self.entry_path and not fired[0]:
                fired[0] = armed[0] = True
                raise KeyboardInterrupt
            return real_write(path, data)

        def read(production, vault_password):
            if armed[0]:
                armed[0] = False
                self.signals_in_read.append((
                    signal.getsignal(signal.SIGINT),
                    signal.getsignal(signal.SIGHUP) if hasattr(signal, "SIGHUP") else signal.SIG_IGN,
                ))
                second()
            return real_read(production, vault_password)

        return (
            mock.patch.object(deploy, "update_production_vault", side_effect=vault),
            mock.patch.object(deploy, "yaml_write", side_effect=write),
            mock.patch.object(deploy, "read_production_vault", side_effect=read),
        )

    def run_with_second_interrupt(self, stage: str, second):
        sigint = signal.getsignal(signal.SIGINT)
        sighup = signal.getsignal(signal.SIGHUP) if hasattr(signal, "SIGHUP") else None
        patches = self.second_interrupt_in_the_handler(stage, second)
        with patches[0], patches[1], patches[2]:
            result = self.admin(CREATE_ANSWERS)
        self.assertEqual(self.signals_in_read, [(signal.SIG_IGN, signal.SIG_IGN)],
                         "обработчик прерывания работает без Ctrl+C и SIGHUP")
        self.assertIs(signal.getsignal(signal.SIGINT), sigint, "обработчик Ctrl+C возвращён")
        if sighup is not None:
            self.assertIs(signal.getsignal(signal.SIGHUP), sighup, "обработчик SIGHUP возвращён")
        return result

    def test_second_ctrl_c_during_the_handlers_vault_read_keeps_the_hint(self) -> None:
        # Проверка 2 второго круга: второй Ctrl+C, пока обработчик читает Vault, не
        # оставляет выпущенный ключ без отзыва или подсказки.
        def second():
            raise KeyboardInterrupt

        self.previous_cascade()
        before = self.snapshot()
        _result, text, stopped = self.run_with_second_interrupt("vault", second)
        self.assertIsInstance(stopped, KeyboardInterrupt, "первая причина поднимается дальше")
        minted = self.fake.minted[0]
        flat = self.flat(text)
        self.assertIn("проверить, записан ли он, не удалось", flat)
        self.assertIn(f"отзовите ключ «{minted['body']['name']}»", flat)
        self.assertEqual(self.snapshot(), before)

        self.setUp()
        self.previous_cascade()
        _result, text, stopped = self.run_with_second_interrupt("inventory", second)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        minted = self.fake.minted[0]
        self.assertEqual(self.fake.revoked, [], "ключ уже в Vault")
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], minted["secret"])
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_key_id"], minted["id"])
        self.assertIn("Прервано после записи Vault; inventory дописан", self.flat(text))

    @unittest.skipUnless(hasattr(signal, "SIGHUP"), "SIGHUP есть только в POSIX")
    def test_second_sighup_during_the_handler_is_ignored(self) -> None:
        def second():
            os.kill(os.getpid(), signal.SIGHUP)
            for _ in range(100):
                time.sleep(0.002)

        self.previous_cascade()
        _result, text, stopped = self.run_with_second_interrupt("vault", second)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertEqual(self.fake.revoked, [self.fake.minted[0]["id"]])
        self.assertIn("Прервано: выпущенный ключ отозван", self.flat(text))

        self.setUp()
        self.previous_cascade()
        _result, text, stopped = self.run_with_second_interrupt("inventory", second)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertEqual(self.fake.revoked, [])
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_key_id"], self.fake.minted[0]["id"])
        self.assertIn("Прервано после записи Vault; inventory дописан", self.flat(text))

    def test_saved_key_recovery_does_not_take_another_cascades_session(self) -> None:
        # Проверка T5 второго круга: каскад B вариантом 2 выбрал пакет каскада A
        # (kalimera-ex-kw...), запись inventory не удалась, и восстановление по Enter
        # не должно взять имя сессии из названия чужого пакета.
        self.set_all(awg_telegram_label="example.org")
        before = self.snapshot()
        _result, text, stopped = self.admin(["1", "ex", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        cascade_a = deploy.load_yaml(self.entry_path)
        self.assertRegex(cascade_a["entry_soax_auto_package_name"], r"^kalimera-ex-kw[a-z0-9]{10}$")
        # Каскад B на том же аккаунте: свои inventory и Vault, прежний ключ к пакету-образцу.
        self.entry_path.write_bytes(before[0])
        self.vault_path.write_bytes(before[1])
        self.set_all(awg_telegram_label="example.net")
        self.previous_cascade()
        with self.interrupted_inventory(finish=False):
            _result, text, stopped = self.admin(["2", "2", *PLACES])
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertIn("inventory дописать не удалось", self.flat(text))
        minted = self.fake.minted[-1]
        self.assertEqual(minted["body"]["package_ids"], [cascade_a["entry_soax_auto_package_id"]])
        # Восстановление, как сказано: Enter - сохранённый ключ.
        _result, text, stopped = self.run_enable(PLACES, hidden=[""])
        self.assertIsNone(stopped, text)
        cascade_b = deploy.load_yaml(self.entry_path)
        self.assertEqual(cascade_b["entry_soax_auto_package_id"], cascade_a["entry_soax_auto_package_id"])
        self.assertRegex(cascade_b["entry_soax_auto_session_name"], r"^kw[a-z0-9]{10}$")
        self.assertNotEqual(cascade_b["entry_soax_auto_session_name"], cascade_a["entry_soax_auto_session_name"])
        self.assertNotEqual(cascade_b["entry_soax_auto_session_name"], OLD_SESSION)
        self.assertFalse(cascade_b.get("entry_soax_auto_package_name"), "чужое название не записывается")
        self.assertEqual(cascade_b["entry_soax_auto_key_id"], minted["id"])
        self.assertIn("- с идентификатором ключа из SOAX.", self.flat(text))
        self.assertNotIn("с названием пакета", self.flat(text))

    def test_interrupt_in_a_combined_run_revokes_the_key(self) -> None:
        # В общем запуске Vault и inventory - во временной копии, которая удаляется.
        real_write = deploy.yaml_write

        def interrupted(path, data):
            if path == self.entry_path:
                raise KeyboardInterrupt
            return real_write(path, data)

        with mock.patch.object(deploy, "STAGED_RUN", object()),                 mock.patch.object(deploy, "yaml_write", side_effect=interrupted):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertEqual(self.fake.revoked, [self.fake.minted[0]["id"]])
        self.assertIn("Прервано: выпущенный ключ отозван", self.flat(text))


class LegacyOrderTests(PackageCase):
    """Проверка V3b: пароль нового пакета для прежнего входа - только после inventory."""

    def flat(self, text: str) -> str:
        return " ".join(re.sub(r"\x1b\[[0-9;]*m", "", text).split())

    def off_the_entry_with_a_movable_login(self) -> None:
        # Первое включение, установщик не на ENTRY: перевод прежнего входа без проверки входа.
        hosts = deploy.load_yaml(self.hosts_path)
        hosts["all"]["children"]["entry"]["hosts"]["entry-managed"]["ansible_connection"] = "ssh"
        deploy.yaml_write(self.hosts_path, hosts)
        self.set_vault(vault_proxy_username="country-ru-network-mob", vault_proxy_password=PACKAGE_PASSWORD)

    interrupted_inventory = InterruptTests.interrupted_inventory

    def test_legacy_password_is_written_after_the_inventory(self) -> None:
        self.off_the_entry_with_a_movable_login()
        order: list[str] = []
        real_write, real_vault = deploy.yaml_write, deploy.update_production_vault

        def write(path, data):
            if path == self.entry_path:
                order.append("inventory")
            return real_write(path, data)

        def vault(production, vault_password, updates=None, remove=()):
            order.append("legacy" if updates and "vault_proxy_password" in updates else "vault")
            if updates and "vault_proxy_password" in updates:
                self.assertIs(deploy.load_yaml(self.entry_path).get("entry_soax_auto_enabled"), True)
            return real_vault(production, vault_password, updates, remove)

        with mock.patch.object(deploy, "yaml_write", side_effect=write), \
                mock.patch.object(deploy, "update_production_vault", side_effect=vault):
            _result, text, stopped = self.admin([*CREATE_ANSWERS, "y"])
        self.assertIsNone(stopped, text)
        self.assertEqual(order[-3:], ["vault", "inventory", "legacy"])
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], "NewPkgPass1")

    def test_interrupt_before_the_inventory_never_leaves_an_unchecked_legacy_login(self) -> None:
        # Дозапись не удалась: автонастройка в inventory выключена, и прежний вход
        # остаётся прежним - deploy не поставит в sing-box непроверенный пароль.
        self.off_the_entry_with_a_movable_login()
        with self.interrupted_inventory(finish=False):
            _result, text, stopped = self.admin([*CREATE_ANSWERS, "y"])
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertEqual(self.probes, [])
        self.assertIsNone(deploy.load_yaml(self.entry_path).get("entry_soax_auto_enabled"))
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_proxy_password"], PACKAGE_PASSWORD)
        self.assertEqual(vault["vault_soax_api_key"], self.fake.minted[0]["secret"])
        flat = self.flat(text)
        self.assertIn("прежний вход RU-прокси не менялся, sing-box остаётся на рабочем входе", flat)
        self.assertIn(
            "Перевод прежнего входа RU-прокси на новый пакет не записан: он остаётся на пакете «mobile-ru»", flat)

    def test_interrupt_before_the_inventory_with_a_finished_write_moves_the_login_after_it(self) -> None:
        self.off_the_entry_with_a_movable_login()
        with self.interrupted_inventory():
            _result, text, stopped = self.admin([*CREATE_ANSWERS, "y"])
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertIs(deploy.load_yaml(self.entry_path)["entry_soax_auto_enabled"], True)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], "NewPkgPass1")
        flat = self.flat(text)
        self.assertIn("inventory дописан: переход на пакет", flat)
        self.assertIn("Прежний вход RU-прокси переведён на новый пакет", flat)

    def test_interrupt_at_the_legacy_write_is_finished_once(self) -> None:
        self.off_the_entry_with_a_movable_login()
        real_vault = deploy.update_production_vault
        calls = [0]

        def vault(production, vault_password, updates=None, remove=()):
            if updates and "vault_proxy_password" in updates:
                calls[0] += 1
                if calls[0] == 1:
                    raise KeyboardInterrupt
            return real_vault(production, vault_password, updates, remove)

        with mock.patch.object(deploy, "update_production_vault", side_effect=vault):
            _result, text, stopped = self.admin([*CREATE_ANSWERS, "y"])
        self.assertIsInstance(stopped, KeyboardInterrupt)
        self.assertEqual(calls[0], 2)
        self.assertEqual(self.fake.revoked, [])
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], "NewPkgPass1")
        flat = self.flat(text)
        self.assertIn("Прервано после записи inventory: переход на пакет", flat)
        self.assertIn("Прежний вход RU-прокси переведён на новый пакет", flat)

    def test_failed_legacy_write_keeps_the_switch(self) -> None:
        self.off_the_entry_with_a_movable_login()
        real_vault = deploy.update_production_vault

        def vault(production, vault_password, updates=None, remove=()):
            if updates and "vault_proxy_password" in updates:
                raise OSError("No space left on device")
            return real_vault(production, vault_password, updates, remove)

        with mock.patch.object(deploy, "update_production_vault", side_effect=vault):
            _result, text, stopped = self.admin([*CREATE_ANSWERS, "y"])
        self.assertIsNone(stopped, text)
        self.assertEqual(self.fake.revoked, [])
        self.assertIs(deploy.load_yaml(self.entry_path)["entry_soax_auto_enabled"], True)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], PACKAGE_PASSWORD)
        self.assertIn("он остаётся на пакете «mobile-ru»", self.flat(text))


class CombinedRunTests(PackageCase):
    """Проверка P4: ключ SOAX выпущен, а общий запуск остановлен на другой функции."""

    def test_stop_at_a_later_feature_names_the_minted_key(self) -> None:
        def refuse(_production, _vault):
            raise SystemExit("Отказ на следующей функции.")

        switches = (
            deploy.FeatureSwitch("--enable-soax-auto", deploy.enable_soax_auto),
            deploy.FeatureSwitch("--enable-loss-switch", refuse),
        )
        state_root = self.root / "state"
        before = self.snapshot()
        with mock.patch.object(deploy, "FEATURE_SWITCHES", switches):
            _result, text, stopped = self.run_enable(
                CREATE_ANSWERS, hidden=[ADMIN_KEY],
                call=lambda production, vault: deploy.apply_feature_switches(
                    production, vault, state_root, ["--enable-soax-auto", "--enable-loss-switch"]),
            )
        self.assertIsInstance(stopped, SystemExit)
        message = " ".join(str(stopped.code).split())
        minted = self.fake.minted[0]
        name = self.fake.created[0]["name"]
        self.assertIn("Запуск остановлен до записи", message)
        self.assertIn(f"ключ SOAX «{name}» (id {minted['id']}) для пакета «{name}»", message)
        self.assertIn("отзовите в кабинете SOAX → Settings → API keys", message)
        self.assertEqual(self.fake.revoked, [], "ключ администратора не хранится для отзыва")
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn(minted["secret"], message + text)
        self.assert_admin_key_nowhere(message + text)
        # Пакет у SOAX остался: запись о нём позволит повтору взять его по умолчанию.
        self.assertIn(name, deploy.soax_pending_packages())

    def test_stop_note_without_keys_is_unchanged(self) -> None:
        run = deploy.StagedRun()
        self.assertEqual(run.stop_note("Запуск остановлен."), "Запуск остановлен.")
        self.assertEqual(run.stop_note(""), "")


class RerunTests(PackageCase):
    def test_rerun_with_the_name_in_the_inventory_reuses_the_package(self) -> None:
        self.previous_cascade()
        _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        first = deploy.load_yaml(self.entry_path)
        first_key = self.fake.minted[0]
        # Повтор с ключом администратора: два пакета, образец по умолчанию - пакет каскада.
        _result, text, stopped = self.admin(["1", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertIn(f"Пакет этого каскада уже создан: «{first['entry_soax_auto_package_name']}»", self.questions())
        self.assertEqual(len(self.made("POST", "/proxy/packages")), 1)
        entry_vars = deploy.load_yaml(self.entry_path)
        for name in ("entry_soax_auto_package_id", "entry_soax_auto_package_name", "entry_soax_auto_session_name"):
            self.assertEqual(entry_vars[name], first[name], name)
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], self.fake.minted[1]["id"])
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], self.fake.minted[1]["secret"])
        flat = " ".join(text.split())
        self.assertIn(f"Прежний ключ API этого каскада ({first_key['id']})", flat)
        self.assertNotIn("Прежняя сессия", flat, "сессия та же")
        self.assert_admin_key_nowhere(text)

    def test_owner_may_create_another_package_instead(self) -> None:
        self.previous_cascade()
        self.admin(CREATE_ANSWERS)
        _result, text, stopped = self.admin(["1", "", "n", "", "", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertEqual(len(self.made("POST", "/proxy/packages")), 2)

    def test_enter_with_the_minted_key_is_the_ordinary_flow(self) -> None:
        self.admin(CREATE_ANSWERS)
        before = len(self.fake.minted)
        _result, text, stopped = self.run_enable(PLACES, hidden=[""])
        self.assertIsNone(stopped, text)
        self.assertNotIn("КЛЮЧ АДМИНИСТРАТОРА", text)
        self.assertEqual(len(self.fake.minted), before)
        self.assertNotIn("нет права account:read", text)


class OtherOptionsTests(PackageCase):
    def test_option_two_mints_a_key_for_an_existing_package(self) -> None:
        self.previous_cascade()
        self.set_vault(vault_soax_auto_password="")
        _result, text, stopped = self.admin(["2", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertEqual(self.made("POST", "/proxy/packages"), [])
        minted = self.fake.minted[0]
        self.assertEqual(minted["body"]["package_ids"], [PACKAGE])
        self.assertEqual(minted["body"]["name"], f"kalimera-{SLUG}-{OLD_SESSION}")
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_package_id"], PACKAGE)
        self.assertEqual(entry_vars["entry_soax_auto_package_name"], "")
        self.assertEqual(entry_vars["entry_soax_auto_session_name"], OLD_SESSION)
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], minted["id"])
        vault = read_vault(self.vault_path)
        self.assertEqual((vault["vault_soax_api_key"], vault["vault_soax_auto_password"]),
                         (minted["secret"], PACKAGE_PASSWORD))
        self.assertIn("открывает только пакет «mobile-ru»", " ".join(text.split()))
        self.assertNotIn("Прежняя сессия", text)
        self.assert_admin_key_nowhere(text)

    def test_option_two_with_another_package_gets_a_new_session_name(self) -> None:
        self.previous_cascade()
        self.fake.packages.append({"id": OTHER_PACKAGE, "name": "resi", "status": "active", "types": ["wifi"]})
        self.fake.details[OTHER_PACKAGE] = {**SOURCE_DETAIL, "id": OTHER_PACKAGE, "name": "resi",
                                            "password": "OtherPkgPass1"}
        original = self.fake.route

        def route(method, path, query, body):
            # Места другого пакета - те же, что у пакета-образца.
            return original(method, path.replace(OTHER_PACKAGE + "/locations", PACKAGE + "/locations"), query, body)

        self.fake.route = route
        _result, text, stopped = self.admin(["2", "2", *PLACES])
        self.assertIsNone(stopped, text)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_package_id"], OTHER_PACKAGE)
        self.assertRegex(entry_vars["entry_soax_auto_session_name"], r"^kw[a-z0-9]{10}$")
        self.assertNotEqual(entry_vars["entry_soax_auto_session_name"], OLD_SESSION)
        self.assertEqual(read_vault(self.vault_path)["vault_soax_auto_password"], "OtherPkgPass1")
        self.assertIn(f"Прежняя сессия stateful-{OLD_SESSION} в пакете «mobile-ru»", " ".join(text.split()))

    def test_option_three_keeps_the_admin_key_with_a_warning(self) -> None:
        _result, text, stopped = self.admin(["3", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertIn("Ключ сохраняется как есть", text)
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], ADMIN_KEY)
        self.assertEqual(self.fake.minted, [])
        self.assertEqual(self.made("POST", "/proxy/packages"), [])

    def test_saved_admin_key_on_enter_defaults_to_option_three(self) -> None:
        self.set_vault(vault_soax_api_key=ADMIN_KEY)
        _result, text, stopped = self.run_enable(["", *PLACES], hidden=[""])
        self.assertIsNone(stopped, text)
        self.assertIn("КЛЮЧ АДМИНИСТРАТОРА", text)
        self.assertIn("Ключ сохраняется как есть", text)
        self.assertEqual(self.fake.minted, [])
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], ADMIN_KEY)

    def test_invalid_choice_is_asked_again(self) -> None:
        _result, text, stopped = self.admin(["7", "3", *PLACES])
        self.assertIsNone(stopped, text)
        self.assertIn("Выберите 1, 2 или 3.", text)

    def test_ordinary_key_gets_no_new_question(self) -> None:
        _result, text, stopped = self.run_enable(PLACES, hidden=[KEY])
        self.assertIsNone(stopped, text)
        self.assertNotIn("КЛЮЧ АДМИНИСТРАТОРА", text)
        self.assertIn("нет права account:read", text)
        self.assertIn("docs/soax-package.md", text)
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], KEY)

    def test_admin_key_restricted_to_packages_is_ordinary(self) -> None:
        self.fake.keys[ADMIN_KEY]["package_ids"] = [PACKAGE]
        _result, text, stopped = self.admin(PLACES)
        self.assertIsNone(stopped, text)
        self.assertNotIn("КЛЮЧ АДМИНИСТРАТОРА", text)
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], ADMIN_KEY)
        # Проверка P6: лишнее право называется, поведение то же.
        flat = " ".join(text.split())
        self.assertIn("права, которые автонастройке не нужны: api-keys:write", flat)
        self.assertIn("Лучше ключ без них", flat)

    def test_ordinary_key_without_extra_rights_gets_no_warning(self) -> None:
        _result, text, stopped = self.run_enable(PLACES, hidden=[KEY])
        self.assertIsNone(stopped, text)
        self.assertNotIn("автонастройке не нужны", text)

    def test_admin_capability(self) -> None:
        capable = deploy.soax_admin_capable
        self.assertTrue(capable({"scopes": ADMIN_SCOPES, "package_ids": None}))
        self.assertTrue(capable({"scopes": " ".join(deploy.SOAX_ADMIN_SCOPES), "package_ids": None}))
        self.assertFalse(capable({"scopes": ADMIN_SCOPES, "package_ids": [PACKAGE]}))
        self.assertFalse(capable({"scopes": ADMIN_SCOPES}), "без поля package_ids - не узнать")
        self.assertFalse(capable({"scopes": ["proxy:packages:read", "proxy:packages:write"], "package_ids": None}))
        self.assertFalse(capable({"scopes": None, "package_ids": None}))
        self.assertFalse(capable(None))


class LegacyLoginTests(PackageCase):
    """Прежний вход RU-прокси при новом пакете (docs/soax-package.md)."""

    def legacy(self, username: str, password: str = PACKAGE_PASSWORD) -> None:
        self.set_vault(vault_proxy_username=username, vault_proxy_password=password)

    def test_rules_only_login_is_offered_and_no_is_the_default(self) -> None:
        self.legacy("country-ru-network-mob")
        _result, text, stopped = self.admin([*CREATE_ANSWERS, ""])
        self.assertIsNone(stopped, text)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], PACKAGE_PASSWORD)
        flat = " ".join(text.split())
        self.assertIn("пакет определяется паролем", flat)
        self.assertIn("Нет (по умолчанию): запасной вход останется на пакете «mobile-ru»", flat)
        # Проверка входа с паролем нового пакета - до вопроса (установщик на ENTRY).
        self.assertEqual(len(self.probes), 1)
        self.assertEqual((self.probes[0]["username"], self.probes[0]["password"], self.probes[0]["port"]),
                         ("country-ru-network-mob", "NewPkgPass1", 1337))

    def test_yes_moves_the_login_to_the_new_package(self) -> None:
        self.legacy("country-ru-network-mob")
        _result, text, stopped = self.admin([*CREATE_ANSWERS, "y"])
        self.assertIsNone(stopped, text)
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_proxy_password"], "NewPkgPass1")
        self.assertEqual(vault["vault_proxy_username"], "country-ru-network-mob", "имя не меняется")
        self.assertNotIn("NewPkgPass1", text)

    def test_login_with_a_package_or_subaccount_token_is_not_offered(self) -> None:
        for username in (f"package-{PACKAGE}-country-ru", "sa-12345-country-ru", "country-ru-subaccount-7"):
            with self.subTest(username=username):
                self.setUp()
                self.legacy(username)
                _result, text, stopped = self.admin(CREATE_ANSWERS)
                self.assertIsNone(stopped, text)
                self.assertIn("идентификатор пакета или субаккаунта", text)
                self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], PACKAGE_PASSWORD)
                self.assertEqual(self.probes, [])

    def test_login_of_an_unknown_package_is_left_alone(self) -> None:
        self.legacy("country-ru-network-mob", "SomeOtherPass")
        _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        self.assertIn("Не понять, к какому пакету относится прежний вход", text)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], "SomeOtherPass")

    def test_another_provider_is_silent(self) -> None:
        self.set_entry(entry_proxy_server="socks.example.net")
        self.legacy("country-ru-network-mob")
        _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        self.assertNotIn("Прежний вход RU-прокси", text)
        self.assertNotIn("Не понять", text)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], PACKAGE_PASSWORD)

    def test_soax_override_on_the_entry_is_mentioned(self) -> None:
        self.legacy("country-ru-network-mob")
        self.override_file.write_text(json.dumps({"server": "proxy.soax.com", "server_port": 5000}), encoding="utf-8")
        _result, text, stopped = self.admin([*CREATE_ANSWERS, ""])
        self.assertIsNone(stopped, text)
        self.assertIn("переопределение ru-proxy-set", " ".join(text.split()))

    def test_rejected_probe_is_not_offered(self) -> None:
        self.legacy("country-ru-network-mob")
        self.probe_result = {"ok": False, "kind": "auth", "why": "SOAX не принял имя или пароль"}
        _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        self.assertIn("Шлюз SOAX не принял прежнее имя с паролем нового пакета", text)
        self.assertNotIn("Перевести прежний вход", self.questions())
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], PACKAGE_PASSWORD)

    def test_node_failure_still_asks(self) -> None:
        self.legacy("country-ru-network-mob")
        self.probe_result = {"ok": False, "kind": "node", "why": "сайт не открылся"}
        _result, text, stopped = self.admin([*CREATE_ANSWERS, "y"])
        self.assertIsNone(stopped, text)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], "NewPkgPass1")

    def test_off_the_entry_there_is_no_probe(self) -> None:
        hosts = deploy.load_yaml(self.hosts_path)
        hosts["all"]["children"]["entry"]["hosts"]["entry-managed"]["ansible_connection"] = "ssh"
        deploy.yaml_write(self.hosts_path, hosts)
        self.legacy("country-ru-network-mob")
        _result, text, stopped = self.admin([*CREATE_ANSWERS, ""])
        self.assertIsNone(stopped, text)
        self.assertEqual(self.probes, [])
        self.assertIn("Перевести прежний вход", self.questions())


class BalanceQuestionTests(PackageCase):
    def test_asked_with_telegram_and_account_read(self) -> None:
        self.set_all(awg_telegram_monitor_enabled=True)
        _result, text, stopped = self.admin([*CREATE_ANSWERS, "n"])
        self.assertIsNone(stopped, text)
        self.assertIs(deploy.load_yaml(self.entry_path)["entry_soax_auto_balance_notify"], False)
        self.assertNotIn("awg_telegram_label) не задана", text)

    def test_label_hint_when_the_label_is_empty(self) -> None:
        self.set_all(awg_telegram_monitor_enabled=True, awg_telegram_label="")
        _result, text, stopped = self.admin(["1", "abc", "", "", *PLACES, ""])
        self.assertIsNone(stopped, text)
        self.assertIn("awg_telegram_label) не задана", text)
        self.assertIs(deploy.load_yaml(self.entry_path)["entry_soax_auto_balance_notify"], True)

    def test_not_asked_without_account_read(self) -> None:
        self.set_all(awg_telegram_monitor_enabled=True)
        self.fake.keys[ADMIN_KEY]["scopes"] = [scope for scope in ADMIN_SCOPES if scope != "account:read"]
        _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        self.assertNotIn("entry_soax_auto_balance_notify", deploy.load_yaml(self.entry_path))
        self.assertIn("Ключ администратора без права account:read", text)
        self.assertNotIn("account:read", self.fake.minted[0]["body"]["scopes"])

    def test_ordinary_flow_asks_too(self) -> None:
        self.set_all(awg_telegram_monitor_enabled=True)
        self.fake.scopes = [*self.fake.scopes, "account:read"]
        _result, text, stopped = self.run_enable([*PLACES, ""], hidden=[KEY])
        self.assertIsNone(stopped, text)
        self.assertIs(deploy.load_yaml(self.entry_path)["entry_soax_auto_balance_notify"], True)
        # Без account:read у обычного ключа - не спрашивается.
        self.fake.scopes = [scope for scope in self.fake.scopes if scope != "account:read"]
        self.set_entry(entry_soax_auto_balance_notify=False)
        _result, text, stopped = self.run_enable(PLACES, hidden=[KEY])
        self.assertIsNone(stopped, text)
        self.assertIs(deploy.load_yaml(self.entry_path)["entry_soax_auto_balance_notify"], False)


class InventoryLeftoverTests(PackageCase):
    """Название пакета и идентификатор ключа прошлого запуска не переживают смену пакета или ключа."""

    OWN_NAME = f"kalimera-{SLUG}-kwownsession1"
    KEY_ID = "00000000-0000-4000-9000-000000000099"

    def test_ordinary_flow_on_another_package_clears_both(self) -> None:
        self.set_entry(entry_soax_auto_enabled=True, entry_soax_auto_package_id=OTHER_PACKAGE,
                       entry_soax_auto_package_name=self.OWN_NAME, entry_soax_auto_key_id=self.KEY_ID)
        _result, text, stopped = self.run_enable(PLACES, hidden=[KEY])
        self.assertIsNone(stopped, text)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_package_id"], PACKAGE)
        self.assertEqual(entry_vars["entry_soax_auto_package_name"], "")
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], "")

    def test_ordinary_flow_with_the_saved_key_and_package_keeps_both(self) -> None:
        self.set_entry(entry_soax_auto_enabled=True, entry_soax_auto_package_id=PACKAGE,
                       entry_soax_auto_package_name=self.OWN_NAME, entry_soax_auto_key_id=self.KEY_ID)
        self.set_vault(vault_soax_api_key=KEY)
        _result, text, stopped = self.run_enable(PLACES, hidden=[""])
        self.assertIsNone(stopped, text)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_package_name"], self.OWN_NAME)
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], self.KEY_ID)

    def test_ordinary_flow_without_leftovers_adds_nothing(self) -> None:
        _result, text, stopped = self.run_enable(PLACES, hidden=[KEY])
        self.assertIsNone(stopped, text)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertNotIn("entry_soax_auto_package_name", entry_vars)
        self.assertNotIn("entry_soax_auto_key_id", entry_vars)

    def test_option_two_on_the_inventory_package_keeps_its_name(self) -> None:
        self.previous_cascade()
        self.set_entry(entry_soax_auto_package_name=self.OWN_NAME)
        _result, text, stopped = self.admin(["2", *PLACES])
        self.assertIsNone(stopped, text)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_package_name"], self.OWN_NAME)
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], self.fake.minted[0]["id"])

    def test_key_id_that_is_not_a_uuid_stays_out_of_the_inventory(self) -> None:
        # Роль принимает только UUID (как путь DELETE /v1/api-keys/{key_id}):
        # иное значение остановило бы deploy уже после выпуска ключа.
        original = deploy.soax_mint_key

        def mint(*args, **kwargs):
            secret, key_id = original(*args, **kwargs)
            return secret, "key_" + key_id

        with mock.patch.object(deploy, "soax_mint_key", side_effect=mint):
            _result, text, stopped = self.admin(CREATE_ANSWERS)
        self.assertIsNone(stopped, text)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_key_id"], "")
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], self.fake.minted[0]["secret"])


class HelperTests(unittest.TestCase):
    def test_copy_body_takes_only_create_fields(self) -> None:
        detail = {**SOURCE_DETAIL, "unknown_field": 1, "types": ["mobile", "mix", "wifi"],
                  "ports_mode": "allowlist", "targets_mode": "blocklist", "blocked_targets": ["bad.example"],
                  "allowed_target_types": ["hostname"], "allowed_users": ["u1"], "http_allowed": "yes",
                  "dns_resolver": "weird"}
        body = deploy.soax_package_copy_body(detail, "kalimera-x-kwabc", 10)
        self.assertLessEqual(set(body), CREATE_FIELDS)
        self.assertEqual(body["types"], ["mobile", "wifi"])
        self.assertEqual((body["tcp_allowed_ports"], body["tcp_blocked_ports"], body["udp_allowed_ports"]),
                         ([443], [25], []))
        self.assertEqual((body["allowed_targets"], body["blocked_targets"]), (["example.com"], ["bad.example"]))
        self.assertEqual(body["allowed_target_types"], ["hostname"])
        self.assertEqual(body["allowed_users"], ["u1"])
        self.assertEqual(body["traffic_limit"], 10)
        self.assertNotIn("http_allowed", body, "значение не того типа не копируется")
        self.assertNotIn("dns_resolver", body)
        for field in ("id", "status", "password", "max_connections", "special_allowed_targets",
                      "tcp_available_ports", "traffic_spent", "traffic_left", "created_at", "unknown_field"):
            self.assertNotIn(field, body)

    def test_copy_body_with_ip_login_uses_a_password(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            body = deploy.soax_package_copy_body({"auth_method": "ip", "types": []}, "n", None)
        self.assertEqual(body, {"name": "n", "auth_method": "pwd"})
        self.assertIn("вход по адресу", out.getvalue())

    def test_package_list_follows_the_cursor_and_drops_deleted(self) -> None:
        fake = FakeAdmin()
        fake.packages += [
            {"id": OTHER_PACKAGE, "name": "resi", "status": "active"},
            {"id": "dddddddd-0000-4000-8000-000000000001", "name": "gone", "status": "deleted"},
        ]
        api = soax.SoaxApi(BASE, ADMIN_KEY, transport=fake.transport, sleep=lambda _s: None, max_calls=50)
        packages = deploy.soax_admin_packages(api)
        self.assertEqual([item["id"] for item in packages], [PACKAGE, OTHER_PACKAGE])
        self.assertEqual(len([item for item in fake.requests if item[1] == "/proxy/packages"]), 3)

    def test_own_package_search(self) -> None:
        find = deploy.soax_find_own_package
        packages = [{"id": PACKAGE, "name": "kalimera-a-kwsource00000"},
                    {"id": OTHER_PACKAGE, "name": "kalimera-a-kwxxxxxxxxxx"}]
        self.assertEqual(find(packages, "a", "", PACKAGE), (packages[1], "leftover"))
        self.assertEqual(find(packages, "a", "kalimera-a-kwsource00000", PACKAGE), (packages[0], "inventory"))
        self.assertEqual(find(packages, "b", "", PACKAGE), (None, ""))
        self.assertEqual(find(packages[:1], "a", "", PACKAGE), (None, ""), "образец - не остаток")
        several = [*packages, {"id": "dddddddd-0000-4000-8000-000000000009", "name": "kalimera-a-kwyyyyyyyyyy"}]
        self.assertEqual(find(several, "a", "", PACKAGE), (None, "several"))
        self.assertEqual(find(several, "a", "kalimera-a-kwyyyyyyyyyy", PACKAGE), (several[2], "inventory"))
        self.assertEqual(deploy.soax_leftover_packages(several, "a", PACKAGE), several[1:])
        # Название из записи прошлого запуска - свой пакет, при любой метке.
        self.assertEqual(find(several, "b", "", PACKAGE, ["kalimera-a-kwyyyyyyyyyy"]), (several[2], "pending"))
        self.assertEqual(find(several, "a", "", PACKAGE, ["kalimera-a-kwxxxxxxxxxx"]), (several[1], "pending"))
        self.assertEqual(find(several, "a", "", PACKAGE, ["kalimera-a-kwsource00000"]), (None, "several"),
                         "образец своим по записи не считается")
        self.assertEqual(find(several, "a", "kalimera-a-kwsource00000", PACKAGE, ["kalimera-a-kwyyyyyyyyyy"]),
                         (several[0], "inventory"))

    def test_key_users_of_a_package(self) -> None:
        keys = [
            {"id": "k-own", "package_ids": [OTHER_PACKAGE], "status": "active"},
            {"id": "k-other", "name": "n", "package_ids": [OTHER_PACKAGE], "status": "active"},
            {"id": "k-dead", "package_ids": [OTHER_PACKAGE], "status": "revoked"},
            {"id": "k-admin", "package_ids": None, "status": "active"},
            {"id": "k-else", "package_ids": [PACKAGE], "status": "active"},
        ]
        users = deploy.soax_package_key_users(keys, OTHER_PACKAGE, "K-OWN")
        self.assertEqual([item["id"] for item in users], ["k-other"])
        self.assertEqual(deploy.soax_package_key_users(None, OTHER_PACKAGE, ""), [])

    def test_slug_is_taken_silently_only_when_clean(self) -> None:
        # Проба 11: метка, похожая на домен, не уходит в SOAX молча.
        self.assertEqual(deploy.soax_label_slug("Test1"), "test1")
        for label in ("example.org", "Test-1", "x" * 17, "Каскад", "", None, "2001:db8::1", "192.0.2.1"):
            self.assertEqual(deploy.soax_label_slug(label), "", label)
        # Проверка V1: ни домена, ни общей подсказки cascade - у двух каскадов она совпала бы.
        self.assertEqual(deploy.soax_slug_default("example.org"), "", "домен не подсказывается")
        self.assertEqual(deploy.soax_slug_default("192.0.2.1"), "")
        self.assertEqual(deploy.soax_slug_default("Test-1"), "test1")
        self.assertEqual(deploy.soax_slug_default("Каскад"), "")
        self.assertEqual(deploy.soax_slug_default(""), "")
        self.assertEqual(deploy.soax_inventory_slug("kalimera-ya-kwaaaaaaaaaa"), "ya")
        self.assertEqual(deploy.soax_inventory_slug("mobile-ru"), "")
        self.assertEqual(deploy.soax_own_session_suffix("kalimera-ya-kwaaaaaaaaaa"), "kwaaaaaaaaaa")
        self.assertEqual(deploy.soax_own_session_suffix("kalimera-ya-kwshort"), "")

    def test_too_strong_scopes(self) -> None:
        for scope in ("api-keys:write", "api-keys:read", "account:write"):
            self.assertTrue(deploy.soax_scope_too_strong(scope), scope)
        for scope in ("account:read", "proxy:packages:write", "proxy:analytics:read"):
            self.assertFalse(deploy.soax_scope_too_strong(scope), scope)

    def test_api_key_path_without_the_slash_is_a_redirect(self) -> None:
        fake = FakeAdmin()
        api = soax.SoaxApi(BASE, ADMIN_KEY, transport=fake.transport, sleep=lambda _s: None)
        with self.assertRaises(soax.ApiError) as caught:
            api.request("POST", "/api-keys", body={"name": "x", "scopes": ["proxy:packages:read"]})
        self.assertEqual(caught.exception.status, 307)


class DocsTests(unittest.TestCase):
    def test_package_docs(self) -> None:
        text = (ROOT / "docs" / "soax-package.md").read_text(encoding="utf-8")
        for words in ("api-keys:write", "не сохраняется", "Stateful sessions", "account:read",
                      "kalimera-deploy --resume --enable-soax-auto", "Что не проверено на живом аккаунте"):
            self.assertIn(words, text)
        self.assertNotIn("sudo", text)
        self.assertNotRegex(text, r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    def test_interactive_deploy_mentions_the_separate_package(self) -> None:
        text = (ROOT / "docs" / "interactive-deploy.md").read_text(encoding="utf-8")
        row = next(line for line in text.splitlines() if line.startswith("| `kalimera-deploy --resume --enable-soax-auto`"))
        self.assertIn("отдельный пакет SOAX", row)
        self.assertIn("soax-package.md", row)


if __name__ == "__main__":
    unittest.main()
