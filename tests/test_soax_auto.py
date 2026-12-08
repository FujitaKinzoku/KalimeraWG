"""Автонастройка сессии SOAX: программа soax-auto, роль entry_soax_auto, установщик.

Программа проверяется с подставным API SOAX внутри процесса: настоящий клиент
(SoaxApi) отправляет запросы подставной функции транспорта, а та ведёт себя по
документации SOAX (developers.soax.com): создание сессии отвечает 503, когда
узла под правила нет; изменение региона без города очищает город и оператора,
изменение города - оператора; 429 приходит с Retry-After. К настоящему API
тесты не обращаются: что не проверено на живом пакете, перечислено в
docs/soax-auto.md.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
ROLE = ROOT / "roles" / "entry_soax_auto"
PROGRAM = ROLE / "files" / "kalimera-soax-auto.py"
SPEC = importlib.util.spec_from_file_location("kalimera_soax_auto_test", PROGRAM)
soax = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(soax)

BASE = "https://api.platform.soax.com/v1"
KEY = "s_live_FAKEKEYFORTESTSONLY0000"
PACKAGE = "0f1e2d3c-4b5a-4968-8776-655443322110"
OTHER_PACKAGE = "11111111-2222-4333-8444-555555555555"
PACKAGE_PASSWORD = "PkgPassFake1"
ROTATION_TOKEN = "rotationtokenfake123"
NAME = "kwtest123"
POLICY_FIELDS = ("rotation_trigger", "error_handling", "lookalike")

# Цепочка из настроек ниже: 8 уровней.
LEVELS = [
    ("msk", "moscow", "mts"), ("msk", "moscow", "beeline"), ("msk", "moscow", None),
    ("msk", "zelenograd", "mts"), ("msk", "zelenograd", "beeline"), ("msk", "zelenograd", None),
    ("msk", None, None), (None, None, None),
]


class FakeSoax:
    """API SOAX по документации, в памяти процесса."""

    def __init__(self) -> None:
        self.sessions: dict[str, dict] = {}
        self.requests: list[tuple[str, str, dict, object]] = []
        # Уровни (регион, город, оператор), под которые сейчас нет узлов.
        self.no_nodes: set[tuple] = set()
        self.node_country = "ru"
        self.throttle = 0
        self.retry_after = "3"
        self.fail_rotate: int | None = None
        self.enable_fails = False
        self.counter = 10
        self.packages = [
            {"id": PACKAGE, "name": "mobile-ru", "status": "active", "types": ["mobile"]},
        ]
        self.offline = False
        # Ключ: права и пакеты, к которым он допущен (None - все).
        self.scopes = ["proxy:packages:read", "proxy:packages:write", "proxy:analytics:read"]
        self.key_packages: list[str] | None = None
        self.package_status = "active"
        self.traffic_left: int | None = 5 * 10**9
        # Уровни, которые SOAX не принимает: место не подходит родителю.
        self.invalid: set[tuple] = set()
        # Ответы на ближайшие создания и изменения сессии: (код, текст).
        self.create_errors: list[tuple[int, str]] = []
        self.patch_errors: list[tuple[int, str]] = []

    # Транспорт, который получает настоящий клиент.

    def transport(self, method: str, url: str, headers: dict, data: bytes | None, timeout: float):
        assert url.startswith(BASE + "/"), url
        assert KEY not in url
        assert headers.get("Authorization") == f"Bearer {KEY}", "ключ должен идти только в заголовке"
        if self.offline:
            raise urllib.error.URLError(OSError("network unreachable"))
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path[len("/v1"):]
        query = {key: values[-1] for key, values in urllib.parse.parse_qs(parsed.query).items()}
        body = json.loads(data.decode("utf-8")) if data else None
        self.requests.append((method, path, query, body))
        if self.throttle:
            self.throttle -= 1
            return 429, {"retry-after": self.retry_after}, b'{"error":"Rate limit exceeded: 5 per 1 second"}'
        status, answer = self.route(method, path, query, body)
        payload = b"" if answer is None else json.dumps(answer).encode("utf-8")
        return status, {"x-request-id": "req-1"}, payload

    def route(self, method: str, path: str, query: dict, body: object):
        prefix = f"/proxy/packages/{PACKAGE}"
        if method == "GET" and path == "/api-keys/me":
            return 200, {"id": "key-1", "scopes": list(self.scopes), "package_ids": self.key_packages,
                         "org_id": "org-1", "rate_limit": {"configured_limit": "5/second", "remaining_quota": 4}}
        if method == "GET" and path == "/proxy/packages":
            return 200, {"data": self.packages, "has_more": False, "next_cursor": None}
        if method == "GET" and path in (f"/proxy/packages/{p['id']}" for p in self.packages):
            return 200, {"id": path.rsplit("/", 1)[1], "password": PACKAGE_PASSWORD, "status": self.package_status,
                         "traffic_left": self.traffic_left, "status_reason": None}
        if method == "POST" and path == "/proxy/analytics/summary":
            assert body["package_ids"] == [PACKAGE]
            return 200, {"selected_period": {"traffic_gb": 1.25, "credits_burned": 3}, "previous_period": {}}
        if path.startswith(prefix + "/locations/countries/ru/"):
            return 200, {"data": self.location_list(path.rsplit("/", 1)[1], query)}
        if path == prefix + "/stateful-sessions":
            if method == "GET":
                found = [s for s in self.sessions.values() if query.get("search", "") in s["name"]]
                return 200, {"data": [self.public(s) for s in found], "has_more": False, "next_cursor": None}
            if method == "POST":
                return self.create(body)
        match = re.fullmatch(re.escape(prefix) + r"/stateful-sessions/([0-9a-f-]+)(/rotate)?", path)
        if match:
            session = self.sessions.get(match.group(1))
            if session is None:
                return 404, {"detail": "Stateful session not found"}
            if match.group(2) and method == "POST":
                return self.rotate(session)
            if method == "PATCH":
                return self.patch(session, body)
        return 404, {"detail": f"нет такого пути: {method} {path}"}

    def location_list(self, kind: str, query: dict) -> list[dict]:
        if kind == "regions":
            return [
                {"code": "spb", "name": "Санкт-Петербург", "rank": 2, "volume_level": 4},
                {"code": "msk", "name": "Москва", "rank": 1, "volume_level": 5},
            ]
        if kind == "cities":
            assert query.get("region") == "msk", query
            return [
                {"code": "moscow", "name": "Москва", "rank": 1, "volume_level": 5},
                {"code": "zelenograd", "name": "Зеленоград", "rank": 2, "volume_level": 2},
            ]
        if query.get("city") == "zelenograd":
            return [
                {"code": "mts", "name": "МТС", "rank": 1, "volume_level": 3},
                {"code": "tele2", "name": "Tele2", "rank": 2, "volume_level": 2},
            ]
        return [
            {"code": "mts", "name": "МТС", "rank": 1, "volume_level": 5},
            {"code": "beeline", "name": "Билайн", "rank": 2, "volume_level": 4},
            {"code": "megafon", "name": "МегаФон", "rank": 3, "volume_level": 4},
        ]

    # Сессии.

    @staticmethod
    def geo(ruleset: dict) -> tuple:
        return tuple(ruleset.get(field) or None for field in ("region", "city", "isp"))

    def bind(self, session: dict) -> bool:
        ruleset = session["ruleset"]
        if self.geo(ruleset) in self.no_nodes:
            session.update({"exit_ip": None, "region": None, "city": None, "isp": None})
            return False
        self.counter += 1
        session.update({
            "exit_ip": f"198.51.100.{self.counter}",
            "country": self.node_country,
            "region": ruleset.get("region") or "spb",
            "city": ruleset.get("city") or "petersburg",
            "isp": ruleset.get("isp") or "megafon",
            "bound_since": f"2026-12-06T10:{self.counter % 60:02d}:00Z",
        })
        return True

    def public(self, session: dict) -> dict:
        """Ответ API: с паролем пакета и ссылкой смены адреса, как у настоящего."""
        answer = json.loads(json.dumps(session))
        answer["connection_string"] = {
            "uri": f"stateful-{session['name']}:{PACKAGE_PASSWORD}@proxy.soax.com:1337",
            "username": f"stateful-{session['name']}", "password": PACKAGE_PASSWORD,
            "host": "proxy.soax.com", "port": 1337,
        }
        answer["rotation_url"] = f"{BASE}/proxy/packages/{PACKAGE}/stateful-sessions/{session['id']}/rotate?token={ROTATION_TOKEN}"
        return answer

    def create(self, body: dict):
        assert body["placement_region"] in ("eu", "na", "se")
        assert re.fullmatch(r"[a-z0-9]{1,16}", body["name"])
        ruleset = dict(body["ruleset"])
        for field in POLICY_FIELDS:
            assert field in ruleset
        if self.create_errors:
            status, detail = self.create_errors.pop(0)
            return status, {"detail": detail}
        if self.geo(ruleset) in self.invalid:
            return 400, {"detail": "Isp is not available for this city"}
        if self.geo(ruleset) in self.no_nodes:
            return 503, {"detail": "No session could be bound to a node"}
        session_id = f"00000000-0000-4000-8000-{len(self.sessions) + 1:012d}"
        session = {"id": session_id, "name": body["name"], "status": "enabled",
                   "placement_region": body["placement_region"], "ruleset": ruleset,
                   "network_type": ruleset.get("network_type")}
        self.bind(session)
        self.sessions[session_id] = session
        return 201, {"data": [self.public(session)], "failed": 0, "reason": None}

    def patch(self, session: dict, body: dict):
        if "placement_region" in body:
            return 422, {"detail": [{"loc": ["body", "placement_region"], "msg": "extra fields not permitted"}]}
        if self.patch_errors:
            status, detail = self.patch_errors.pop(0)
            return status, {"detail": detail}
        if body.get("ruleset") and self.geo(body["ruleset"]) in self.invalid:
            return 400, {"detail": "Isp is not available for this city"}
        old = session["ruleset"]
        new = body.get("ruleset")
        rebind = False
        if new is not None:
            for field in POLICY_FIELDS:
                if field in new and new[field] is None:
                    return 422, {"detail": [{"loc": ["body", "ruleset", field], "msg": "null not allowed"}]}
            ruleset = dict(old)
            # Правила SOAX: смена страны очищает регион и ниже, региона - город и
            # оператора, города - оператора, если их не передать в том же запросе.
            cleared: list[str] = []
            if "country" in new and new["country"] != old.get("country"):
                cleared += ["region", "city", "isp"]
            if "region" in new and new["region"] != old.get("region"):
                cleared += ["city", "isp"]
            if "city" in new and new["city"] != old.get("city"):
                cleared += ["isp"]
            for field in cleared:
                if field not in new:
                    ruleset[field] = None
            ruleset.update(new)
            rebind = self.geo(ruleset) != self.geo(old)
            session["ruleset"] = ruleset
        if body.get("status") == "enabled" and session["status"] != "enabled":
            if self.enable_fails or self.geo(session["ruleset"]) in self.no_nodes:
                return 502, {"detail": "Could not bind the session to a node"}
            session["status"] = "enabled"
            rebind = True
        if rebind:
            self.bind(session)
        return 200, self.public(session)

    def rotate(self, session: dict):
        if self.fail_rotate:
            return self.fail_rotate, {"detail": "rotation failed"}
        self.bind(session)
        return 200, self.public(session)

    # Помощники тестов.

    def only(self) -> dict:
        self.assertion(len(self.sessions) == 1)
        return next(iter(self.sessions.values()))

    @staticmethod
    def assertion(value: bool) -> None:
        assert value

    def made(self, method: str, suffix: str = "") -> list[tuple]:
        return [item for item in self.requests if item[0] == method and item[1].endswith(suffix)]


def config_document(directory: Path, **overrides: object) -> dict:
    document = {
        "api_base": BASE,
        "package_id": PACKAGE,
        "key_path": str(directory / "secret" / "api-key"),
        "password_path": str(directory / "secret" / "session-password"),
        "session_name": NAME,
        "session_server": "proxy.soax.com",
        "session_port": 1337,
        "placement_region": "eu",
        "country": "ru",
        "network": "mobile",
        "region": "msk",
        "cities": ["moscow", "zelenograd"],
        "isps": ["mts", "beeline"],
        "labels": {"msk": "Москва", "moscow": "Москва", "zelenograd": "Зеленоград", "mts": "МТС", "beeline": "Билайн"},
        "interval": 30,
        "upgrade_after": 21600,
        "settle_seconds": 25,
        "watch_failures": 2,
        "rotate_cooldown": 300,
        "max_api_calls": 10,
        "analytics_interval": 3600,
        "state_dir": str(directory / "run"),
        "data_dir": str(directory / "lib"),
        "watch_state_dir": str(directory / "watch"),
        "manual_off_flag": str(directory / "manual-off"),
        "timer_name": "kalimera-soax-auto.timer",
        "singbox_config": str(directory / "sing-box.json"),
        "singbox_service": "sing-box.service",
        "proxy_interface": "sb-ru",
        "secrets_unit": "",
        "net_dir": str(directory / "net"),
    }
    document.update(overrides)
    return document


OK_WATCH = {"state": "ok", "failures": 0, "mtime": None, "why": ""}


class SoaxCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        (self.dir / "secret").mkdir()
        key = self.dir / "secret" / "api-key"
        key.write_text(KEY + "\n", encoding="utf-8")
        key.chmod(0o600)
        password = self.dir / "secret" / "session-password"
        password.write_text(PACKAGE_PASSWORD + "\n", encoding="utf-8")
        password.chmod(0o600)
        self.fake = FakeSoax()
        self.sleeps: list[float] = []
        self.logs: list[str] = []
        patcher = mock.patch.object(soax, "log", side_effect=self.logs.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cfg = self.config()
        self.now = 1_800_000_000
        # Своя проверка сессии через SOAX: по умолчанию узел сессии не открыл
        # сайт, то есть неисправность у SOAX, и программа идёт по шагам.
        self.probe_result: dict | None = {"ok": False, "kind": "node", "why": "узел сессии не соединил"}
        self.probe_calls = 0

    def config(self, **overrides: object) -> soax.Config:
        document = config_document(self.dir, **overrides)
        self.config_path = self.dir / "config.json"
        self.config_path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
        return soax.Config(document)

    def api(self, max_calls: int = 10) -> soax.SoaxApi:
        return soax.SoaxApi(BASE, KEY, PACKAGE, transport=self.fake.transport,
                            sleep=self.sleeps.append, max_calls=max_calls)

    def probe(self, _cfg: soax.Config) -> dict | None:
        self.probe_calls += 1
        return self.probe_result

    def cycle(self, at: int, watch: dict | None = None, action: str = "", max_calls: int = 10) -> dict:
        return soax.run_cycle(self.cfg, self.api(max_calls), now=at, watch=watch or OK_WATCH, action=action,
                              probe=self.probe)

    @staticmethod
    def failing(at: int) -> dict:
        """Сторож проверил прокси после действия и снова не прошёл."""
        return {"state": "failing", "failures": 3, "mtime": at - 1, "why": ""}

    def level_of_fake(self) -> int:
        session = self.fake.only()
        return LEVELS.index(self.fake.geo(session["ruleset"]))

    def run_main(self, argv: list[str], style: str = "plain", euid: int = 1000) -> str:
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": style}), \
                mock.patch.object(soax.os, "geteuid", return_value=euid), \
                contextlib.redirect_stdout(out):
            soax.main(argv, config_path=self.config_path, api_factory=lambda _cfg: self.api())
        return out.getvalue()

    def state_text(self) -> str:
        return (self.dir / "run" / "state.json").read_text(encoding="utf-8")


class ChainTests(SoaxCase):
    def test_cities_then_operators_then_region_then_country(self) -> None:
        chain = soax.build_chain(self.cfg)
        self.assertEqual([tuple(level[f] for f in ("region", "city", "isp")) for level in chain], LEVELS)

    def test_empty_lists_shorten_the_chain(self) -> None:
        only_region = soax.build_chain(self.config(cities=[], isps=[]))
        self.assertEqual(only_region, [{"region": "msk", "city": None, "isp": None},
                                       {"region": None, "city": None, "isp": None}])
        operators = soax.build_chain(self.config(cities=[], isps=["mts", "beeline"]))
        self.assertEqual([level["isp"] for level in operators], ["mts", "beeline", None, None])
        self.assertEqual([level["region"] for level in operators], ["msk", "msk", "msk", None])
        nothing = soax.build_chain(self.config(region="", cities=[], isps=[]))
        self.assertEqual(nothing, [{"region": None, "city": None, "isp": None}])

    def test_cities_need_a_region(self) -> None:
        with self.assertRaises(soax.ConfigError):
            self.config(region="")

    def test_bad_codes_and_names_are_refused(self) -> None:
        for overrides in ({"cities": ["mos cow"]}, {"isps": "mts"}, {"session_name": "Bad_Name"},
                          {"package_id": PACKAGE.upper()}, {"network": "lte"}, {"placement_region": "ru"},
                          {"api_base": "http://api.platform.soax.com/v1"}):
            with self.subTest(overrides=overrides), self.assertRaises(soax.ConfigError):
                self.config(**overrides)

    def test_ruleset_of_a_level(self) -> None:
        chain = soax.build_chain(self.cfg)
        created = soax.level_ruleset(self.cfg, chain[2])
        self.assertEqual(created, {"network_type": "mobile", "country": "ru", "region": "msk",
                                   "city": "moscow", "rotation_trigger": "on-error",
                                   "error_handling": "replace", "lookalike": True})
        patched = soax.level_ruleset(self.cfg, chain[7], clear=True)
        self.assertEqual((patched["region"], patched["city"], patched["isp"]), (None, None, None))

    def test_levels_in_words(self) -> None:
        chain = soax.build_chain(self.cfg)
        self.assertEqual(soax.describe_level(self.cfg, chain[0]),
                         "регион Москва (msk), город Москва (moscow), оператор МТС (mts)")
        self.assertEqual(soax.describe_level(self.cfg, chain[6]), "регион Москва (msk), любой город, любой оператор")
        self.assertEqual(soax.describe_level(self.cfg, chain[7]), "любой адрес в стране RU")


class CreateTests(SoaxCase):
    def test_missing_session_is_created_at_level_zero(self) -> None:
        state = self.cycle(self.now)
        session = self.fake.only()
        self.assertEqual(session["name"], NAME)
        self.assertEqual(self.fake.geo(session["ruleset"]), LEVELS[0])
        (_method, _path, _query, body) = self.fake.made("POST", "/stateful-sessions")[0]
        self.assertEqual(body["placement_region"], "eu")
        self.assertEqual(body["ruleset"]["network_type"], "mobile")
        self.assertNotIn(None, body["ruleset"].values(), "при создании пустые поля не передаются")
        self.assertEqual(state["level"], 0)
        self.assertEqual(state["last_action"]["kind"], "create")
        self.assertTrue(state["api_ok"])
        self.assertEqual(state["session"]["exit_ip"], session["exit_ip"])
        # Поиск сессии - по имени, с отбором search.
        self.assertEqual(self.fake.requests[0][2]["search"], NAME)

    def test_no_node_moves_to_the_next_level_in_the_same_run(self) -> None:
        self.fake.no_nodes = {LEVELS[0], LEVELS[1]}
        state = self.cycle(self.now)
        self.assertEqual(len(self.fake.made("POST", "/stateful-sessions")), 3)
        self.assertEqual(self.level_of_fake(), 2)
        self.assertEqual(state["level"], 2)
        self.assertIn("на уровнях 1, 2 нет узлов", state["last_action"]["reason"])

    def test_creation_stops_at_the_call_limit_and_resumes_next_time(self) -> None:
        self.fake.no_nodes = set(LEVELS[:6])
        state = self.cycle(self.now, max_calls=4)
        self.assertEqual(self.fake.sessions, {})
        self.assertTrue(state["api_ok"])
        self.assertIn("лимит обращений", state["note"])
        self.assertEqual(state["create_next"], 3)
        self.fake.requests.clear()
        state = self.cycle(self.now + 30, max_calls=10)
        first = self.fake.made("POST", "/stateful-sessions")[0][3]["ruleset"]
        self.assertEqual(self.fake.geo(first), LEVELS[3])
        self.assertEqual(state["level"], 6)

    def test_no_node_anywhere_is_an_error_not_a_crash(self) -> None:
        self.fake.no_nodes = set(LEVELS)
        state = self.cycle(self.now)
        # API ответил: узла нет, но ключ и связь в порядке.
        self.assertTrue(state["api_ok"])
        self.assertEqual(state["error_kind"], "no_node")
        self.assertIn("ни на одном уровне", state["last_error"]["text"])


class RepairTests(SoaxCase):
    def setUp(self) -> None:
        super().setUp()
        self.cycle(self.now)
        self.t = self.now

    def step(self, watch_failing: bool = True, seconds: int = 30) -> dict:
        self.t += seconds
        return self.cycle(self.t, self.failing(self.t) if watch_failing else OK_WATCH)

    def test_watchdog_failure_rotates_first_then_broadens(self) -> None:
        first_ip = self.fake.only()["exit_ip"]
        state = self.step()
        self.assertEqual(state["last_action"]["kind"], "rotate")
        self.assertEqual(len(self.fake.made("POST", "/rotate")), 1)
        self.assertNotEqual(self.fake.only()["exit_ip"], first_ip)
        self.assertEqual(self.level_of_fake(), 0)
        state = self.step()
        self.assertEqual(state["last_action"]["kind"], "broaden")
        self.assertEqual(self.level_of_fake(), 1)
        self.assertEqual(state["level"], 1)
        # На новом уровне снова сначала новый адрес, потом следующий уровень.
        self.assertEqual(self.step()["last_action"]["kind"], "rotate")
        self.assertEqual(self.step()["last_action"]["kind"], "broaden")
        self.assertEqual(self.level_of_fake(), 2)

    def test_healthy_proxy_is_left_alone(self) -> None:
        before = len(self.fake.requests)
        state = self.step(watch_failing=False)
        self.assertTrue(state["health"]["ok"])
        self.assertEqual(state["last_action"]["kind"], "create")
        writes = [item for item in self.fake.requests[before:] if item[0] in ("PATCH",) or item[1].endswith("/rotate")]
        self.assertEqual(writes, [])

    def test_a_fixed_proxy_starts_the_steps_again(self) -> None:
        self.step()  # новый адрес
        self.step(watch_failing=False)  # помогло
        self.assertEqual(self.step()["last_action"]["kind"], "rotate")
        self.assertEqual(self.level_of_fake(), 0)

    def test_judgement_waits_for_the_watchdog_after_an_action(self) -> None:
        self.step()
        rotated_at = self.t
        # Проверка раньше срока: действий нет.
        state = self.cycle(rotated_at + 10, self.failing(rotated_at + 10))
        self.assertIn("ждём результата", state["note"])
        # Сторож после действия ещё не проверял прокси: действий нет.
        stale = {"state": "failing", "failures": 6, "mtime": rotated_at - 5, "why": ""}
        state = self.cycle(rotated_at + 40, stale)
        self.assertIn("сторож ещё не проверил", state["note"])
        self.assertEqual(self.level_of_fake(), 0)

    def test_broadening_sends_region_and_city_with_the_operator(self) -> None:
        self.step()
        self.step()
        method, _path, _query, body = self.fake.made("PATCH")[-1]
        ruleset = body["ruleset"]
        self.assertEqual((ruleset["region"], ruleset["city"], ruleset["isp"]), ("msk", "moscow", "beeline"))
        for field in POLICY_FIELDS:
            self.assertIn(field, ruleset)
        # Переход на следующий город: оператор передан тем же запросом, иначе
        # SOAX очистил бы его вместе со сменой города.
        for _ in range(4):
            self.step()
        _m, _p, _q, body = self.fake.made("PATCH")[-1]
        self.assertEqual(self.fake.geo(body["ruleset"]), LEVELS[3])
        self.assertEqual(self.level_of_fake(), 3)
        # Любой город региона: город и оператор очищаются явным null.
        for _ in range(6):
            self.step()
        _m, _p, _q, body = self.fake.made("PATCH")[-1]
        self.assertEqual((body["ruleset"]["city"], body["ruleset"]["isp"]), (None, None))
        self.assertEqual(self.level_of_fake(), 6)

    def test_country_mismatch_rotates(self) -> None:
        self.fake.node_country = "kz"
        self.fake.bind(self.fake.only())
        self.fake.node_country = "ru"
        state = self.step(watch_failing=False)
        self.assertEqual(state["last_action"]["kind"], "rotate")
        self.assertIn("в стране KZ, а не RU", state["last_action"]["reason"])

    def test_session_without_an_address_rotates_then_broadens(self) -> None:
        self.fake.only()["exit_ip"] = None
        self.assertEqual(self.step(watch_failing=False)["last_action"]["kind"], "rotate")
        self.fake.only()["exit_ip"] = None
        self.assertEqual(self.step(watch_failing=False)["last_action"]["kind"], "broaden")

    def test_refused_rotation_still_counts_as_a_step(self) -> None:
        self.fake.fail_rotate = 400
        state = self.step()
        self.assertEqual(state["last_action"], {**state["last_action"], "kind": "rotate", "ok": False})
        self.assertTrue(state["api_ok"])
        self.assertEqual(self.step()["last_action"]["kind"], "broaden")

    def test_disabled_session_is_enabled_or_broadened(self) -> None:
        self.fake.only()["status"] = "disabled"
        state = self.step(watch_failing=False)
        self.assertEqual(state["last_action"]["kind"], "enable")
        self.assertEqual(self.fake.only()["status"], "enabled")
        self.fake.only()["status"] = "disabled"
        self.fake.no_nodes = {LEVELS[0]}
        state = self.step(watch_failing=False)
        self.assertEqual(state["last_action"]["kind"], "broaden")
        self.assertEqual(self.fake.only()["status"], "enabled")
        self.assertEqual(self.level_of_fake(), 1)

    def test_broadest_level_rotates_at_most_once_per_cooldown(self) -> None:
        self.fake.only()["ruleset"].update({"region": None, "city": None, "isp": None})
        state = self.step()
        self.assertEqual((state["level"], state["last_action"]["kind"]), (7, "rotate"))
        rotations = len(self.fake.made("POST", "/rotate"))
        state = self.step()
        self.assertTrue(state["exhausted"])
        self.assertIn("все уровни перепробованы", state["note"])
        self.assertEqual(len(self.fake.made("POST", "/rotate")), rotations)
        state = self.step(seconds=300)
        self.assertEqual(len(self.fake.made("POST", "/rotate")), rotations + 1)
        self.assertIn("все уровни перепробованы", state["last_action"]["reason"])
        level, check, _value, _hint = soax.summary(self.cfg, state, self.t)
        self.assertEqual(level, "WARN")
        self.assertIn("прокси неисправен", check)

    def test_rotate_command_keeps_the_level(self) -> None:
        before = self.fake.only()["exit_ip"]
        state = self.cycle(self.t + 5, OK_WATCH, action="rotate")
        self.assertEqual(state["last_action"]["kind"], "rotate")
        self.assertEqual(state["last_action"]["reason"], "по команде владельца")
        self.assertNotEqual(self.fake.only()["exit_ip"], before)
        self.assertEqual(self.level_of_fake(), 0)

    def test_changed_settings_bring_the_session_to_the_new_first_level(self) -> None:
        self.cfg = self.config(cities=["zelenograd"], isps=["beeline"])
        state = self.step(watch_failing=False)
        self.assertEqual(state["last_action"]["kind"], "fix")
        self.assertEqual(self.fake.geo(self.fake.only()["ruleset"]), ("msk", "zelenograd", "beeline"))
        self.assertEqual(state["level"], 0)

    def test_rules_echoed_differently_do_not_cause_a_loop(self) -> None:
        self.cfg = self.config(cities=["zelenograd"], isps=["beeline"])
        self.step(watch_failing=False)
        # SOAX вернул правила в другом виде (например, полным названием).
        self.fake.only()["ruleset"]["city"] = "Zelenograd City"
        patches = len(self.fake.made("PATCH"))
        state = self.step(watch_failing=False)
        self.assertEqual(len(self.fake.made("PATCH")), patches)
        self.assertIn("не в том виде", state["warning"])

    def test_lost_api_is_reported_and_changes_nothing(self) -> None:
        self.fake.offline = True
        state = self.step()
        self.assertFalse(state["api_ok"])
        self.assertIn("нет связи с API SOAX", state["last_error"]["text"])
        self.assertEqual(state["last_action"]["kind"], "create")
        level, check, _value, hint = soax.summary(self.cfg, state, self.t)
        self.assertEqual(level, "WARN")
        self.assertIn("API SOAX недоступен", check)


class UpgradeTests(SoaxCase):
    def setUp(self) -> None:
        super().setUp()
        self.cfg = self.config(upgrade_after=3600)
        self.fake.no_nodes = {LEVELS[0], LEVELS[1]}
        self.cycle(self.now)
        self.assertEqual(self.level_of_fake(), 2)
        self.fake.no_nodes = set()

    def test_returns_to_level_zero_after_the_configured_time(self) -> None:
        state = self.cycle(self.now + 1800)
        self.assertEqual(self.level_of_fake(), 2, "раньше срока возврата нет")
        state = self.cycle(self.now + 3600)
        self.assertEqual(state["last_action"]["kind"], "upgrade")
        self.assertEqual(self.level_of_fake(), 0)
        self.assertEqual(state["level"], 0)
        self.assertEqual(state["upgrade"]["from"], 2)
        body = self.fake.made("PATCH")[-1][3]["ruleset"]
        self.assertEqual(self.fake.geo(body), LEVELS[0])

    def test_failed_upgrade_goes_back_at_once(self) -> None:
        self.cycle(self.now + 3600)
        state = self.cycle(self.now + 3630, self.failing(self.now + 3630))
        self.assertEqual(state["last_action"]["kind"], "downgrade")
        self.assertEqual(self.level_of_fake(), 2)
        self.assertEqual(len(self.fake.made("POST", "/rotate")), 0, "после неудачного возврата - сразу назад")

    def test_level_zero_without_an_address_goes_back_in_the_same_run(self) -> None:
        self.fake.no_nodes = {LEVELS[0]}
        state = self.cycle(self.now + 3600)
        self.assertEqual(state["last_action"]["kind"], "downgrade")
        self.assertEqual(self.level_of_fake(), 2)
        writes = [item[0] for item in self.fake.requests if not item[1].endswith("/analytics/summary")]
        self.assertEqual(writes[-2:], ["PATCH", "PATCH"])

    def test_upgrade_is_tried_at_most_once_per_period(self) -> None:
        self.fake.no_nodes = {LEVELS[0]}
        self.cycle(self.now + 3600)
        self.fake.no_nodes = set()
        patches = len(self.fake.made("PATCH"))
        self.cycle(self.now + 3600 + 1800)
        self.assertEqual(len(self.fake.made("PATCH")), patches)
        state = self.cycle(self.now + 3600 * 2 + 1)
        self.assertEqual(state["last_action"]["kind"], "upgrade")

    def test_zero_disables_the_upgrade(self) -> None:
        self.cfg = self.config(upgrade_after=0)
        self.cycle(self.now + 10**6)
        self.assertEqual(self.level_of_fake(), 2)

    def test_time_on_the_level_survives_a_reboot(self) -> None:
        self.cycle(self.now + 60)
        (self.dir / "run" / "state.json").unlink()
        state = self.cycle(self.now + 3600)
        self.assertEqual(state["last_action"]["kind"], "upgrade")


class ApiTests(SoaxCase):
    def test_rate_limit_waits_for_retry_after_and_retries_once(self) -> None:
        self.fake.throttle = 1
        api = self.api()
        self.assertIsNone(api.find_session(NAME))
        self.assertEqual(self.sleeps, [3.0])
        self.assertEqual(api.calls, 2)

    def test_second_rate_limit_is_an_error(self) -> None:
        self.fake.throttle = 2
        with self.assertRaises(soax.ApiError) as raised:
            self.api().find_session(NAME)
        self.assertEqual(raised.exception.status, 429)
        self.assertEqual(self.sleeps, [3.0])

    def test_redirects_are_not_followed(self) -> None:
        api = soax.SoaxApi(BASE, KEY, PACKAGE, transport=lambda *_a: (307, {"location": "https://elsewhere.invalid/"}, b""))
        with self.assertRaises(soax.ApiError) as raised:
            api.find_session(NAME)
        self.assertEqual(raised.exception.status, 307)
        self.assertEqual(api.calls, 1)
        # Настоящий транспорт тоже не идёт по перенаправлению: локальный сервер
        # отвечает 307 на другой путь, второго запроса быть не должно.
        import http.server
        import threading

        seen: list[tuple[str, str]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                seen.append((self.path, self.headers.get("Authorization", "")))
                self.send_response(307)
                self.send_header("Location", "/moved")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}/first"
        status, _headers, _body = soax.urllib_transport("GET", url, {"Authorization": f"Bearer {KEY}"}, None, 5)
        self.assertEqual(status, 307)
        self.assertEqual([path for path, _auth in seen], ["/first"])

    def test_long_retry_after_is_capped(self) -> None:
        self.fake.throttle = 1
        self.fake.retry_after = "120"
        self.api().find_session(NAME)
        self.assertEqual(self.sleeps, [10.0])

    def test_call_limit(self) -> None:
        api = self.api(max_calls=3)
        for _ in range(3):
            api.find_session(NAME)
        with self.assertRaises(soax.ApiBudgetError):
            api.find_session(NAME)

    def test_error_bodies_of_three_shapes(self) -> None:
        self.assertEqual(soax.error_detail(b'{"detail":"Invalid API key"}'), "Invalid API key")
        self.assertEqual(soax.error_detail(b'{"error":"Rate limit exceeded"}'), "Rate limit exceeded")
        self.assertEqual(
            soax.error_detail(b'{"detail":[{"loc":["body","ruleset","city"],"msg":"bad","type":"x"}]}'),
            "ruleset.city: bad",
        )
        self.assertEqual(soax.error_detail(b"<html>"), "ответ не в формате JSON")

    def test_locations_are_sorted_and_retry_without_an_unknown_network(self) -> None:
        calls: list[dict] = []

        def transport(method, url, headers, data, timeout):
            query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
            calls.append(query)
            if query.get("network"):
                return 400, {}, b'{"detail":"Network \'mobile\' is not available for this package. Available networks: mob"}'
            return 200, {}, json.dumps({"data": [
                {"code": "b", "name": "B", "rank": 2, "volume_level": 1},
                {"code": "a", "name": "A", "rank": 1, "volume_level": 5},
            ]}).encode()

        api = soax.SoaxApi(BASE, KEY, PACKAGE, transport=transport)
        items = api.locations("regions", "ru", "mobile")
        self.assertEqual([item["code"] for item in items], ["a", "b"])
        self.assertEqual(calls, [{"network": "mobile"}, {}])
        self.assertEqual(soax.LOCATION_NETWORK.get("wifi"), "residential")
        self.assertEqual(soax.LOCATION_NETWORK.get("any", ""), "")

    def test_analytics_once_an_hour(self) -> None:
        state = self.cycle(self.now)
        self.assertEqual(state["analytics"]["traffic_gb"], 1.25)
        body = self.fake.made("POST", "/analytics/summary")[0][3]
        self.assertTrue(body["from_date"].endswith("T00:00:00Z"))
        self.cycle(self.now + 600)
        self.assertEqual(len(self.fake.made("POST", "/analytics/summary")), 1)
        self.cycle(self.now + 3600)
        self.assertEqual(len(self.fake.made("POST", "/analytics/summary")), 2)

    def test_analytics_without_the_scope(self) -> None:
        original = self.fake.route

        def route(method, path, query, body):
            if path.endswith("/analytics/summary"):
                return 403, {"detail": "Missing required scope: proxy:analytics:read"}
            return original(method, path, query, body)

        self.fake.route = route
        state = self.cycle(self.now)
        self.assertTrue(state["api_ok"])
        self.assertEqual(state["analytics"]["error"], "у ключа нет права proxy:analytics:read")


class SecretTests(SoaxCase):
    SECRETS = (KEY, PACKAGE_PASSWORD, ROTATION_TOKEN)

    def assert_clean(self, text: str, where: str) -> None:
        for secret in self.SECRETS:
            self.assertNotIn(secret, text, where)

    def test_secrets_never_reach_state_output_or_logs(self) -> None:
        self.cycle(self.now)
        self.cycle(self.now + 30, self.failing(self.now + 30))
        self.cycle(self.now + 60, self.failing(self.now + 60))
        self.assert_clean(self.state_text(), "state.json")
        self.assert_clean((self.dir / "lib" / "last-good.json").read_text(encoding="utf-8") if (self.dir / "lib" / "last-good.json").exists() else "", "last-good")
        self.assert_clean("\n".join(self.logs), "журнал")
        state = soax.read_state(self.cfg)
        self.assertNotIn("connection_string", json.dumps(state))
        self.assertNotIn("rotation_url", json.dumps(state))
        for style in ("plain", "fancy"):
            with self.subTest(style=style):
                self.assert_clean(self.run_main(["status"], style), style)
        self.assert_clean(self.run_main(["status", "--json"]), "json")
        self.assert_clean(self.run_main(["status", "--report"]), "report")
        self.assertNotIn(KEY, repr(self.api()))

    def test_key_errors_do_not_name_the_key(self) -> None:
        (self.dir / "secret" / "api-key").write_text(KEY + " extra\n", encoding="utf-8")
        with self.assertRaises(soax.ConfigError) as raised:
            soax.read_key(self.cfg.key_path)
        self.assertNotIn(KEY, str(raised.exception))

    def test_tick_without_a_key_records_the_error(self) -> None:
        (self.dir / "secret" / "api-key").unlink()
        with mock.patch.object(soax.os, "geteuid", return_value=0):
            code = soax.main(["tick"], config_path=self.config_path)
        self.assertEqual(code, 0)
        state = soax.read_state(self.cfg)
        self.assertFalse(state["api_ok"])
        self.assertIn("ключ API SOAX не читается", state["last_error"]["text"])


class StateAndStatusTests(SoaxCase):
    def test_state_file_content_and_mode(self) -> None:
        self.cycle(self.now)
        # Исправный уровень записывается после проверки, а не при создании сессии.
        self.assertFalse((self.dir / "lib" / "last-good.json").exists())
        self.cycle(self.now + 30)
        path = self.dir / "run" / "state.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        state = json.loads(path.read_text(encoding="utf-8"))
        for key in ("level", "levels", "session", "last_action", "api_ok", "checked", "health", "history"):
            self.assertIn(key, state)
        self.assertEqual(state["levels"], 8)
        self.assertEqual(set(state["session"]), set(soax.SESSION_FIELDS) | {"ruleset"})
        self.assertEqual(state["session"]["ruleset"]["city"], "moscow")
        good = json.loads((self.dir / "lib" / "last-good.json").read_text(encoding="utf-8"))
        self.assertEqual(good["rules"], {"region": "msk", "city": "moscow", "isp": "mts"})
        self.assertEqual(list(self.dir.joinpath("run").glob(".*.tmp")), [])

    def test_plain_status_screen(self) -> None:
        with mock.patch.object(soax.time, "time", return_value=self.now):
            self.cycle(self.now)
            text = self.run_main(["status"])
        self.assertNotIn("\x1b", text)
        self.assertIn("Сессия: stateful-kwtest123; у SOAX: включена", text)
        self.assertIn("Уровень: 1 из 8: регион Москва (msk), город Москва (moscow), оператор МТС (mts)", text)
        self.assertIn("Адрес выхода: 198.51.100.", text)
        self.assertIn("Последнее действие: 0 с назад: сессия создана (уровень 1). Почему: сессии у SOAX не было", text)
        self.assertIn("API SOAX: доступен", text)
        self.assertIn("Трафик за сегодня: 1.250 ГБ", text)
        self.assertIn("Уровень 8: любой адрес в стране RU", text)
        self.assertIn("Уровень 1: регион Москва (msk), город Москва (moscow), оператор МТС (mts) (сейчас)", text)
        self.assertTrue(text.rstrip().splitlines()[-1].startswith("Итог: OK soax-auto: исправен, уровень 1 из 8"))

    def test_fancy_status_screen_has_sections_and_a_box(self) -> None:
        with mock.patch.object(soax.time, "time", return_value=self.now):
            self.cycle(self.now)
            text = re.sub(r"\x1b\[[0-9;]*m", "", self.run_main(["status"], "fancy"))
        for section in ("СЕССИЯ", "ИЗМЕНЕНИЯ", "API И ТРАФИК", "УРОВНИ"):
            self.assertIn(section, text)
        self.assertIn("OK  soax-auto: исправен, уровень 1 из 8", text)
        self.assertIn("← сейчас", text)

    def test_report_line_for_cascade_check(self) -> None:
        with mock.patch.object(soax.time, "time", return_value=self.now):
            self.assertEqual(self.run_main(["status", "--report"]).split("\x1f")[0], "WARN")  # ещё не было проверки
            self.cycle(self.now)
            fields = self.run_main(["status", "--report"]).rstrip("\n").split("\x1f")
        self.assertEqual(len(fields), 4)
        self.assertEqual(fields[0], "OK")
        state = soax.read_state(self.cfg)
        state["level"] = 6
        self.assertEqual(soax.summary(self.cfg, state, self.now)[0], "INFO")
        self.assertEqual(soax.summary(self.cfg, state, self.now + 10_000)[0], "WARN")

    def test_only_status_works_without_root(self) -> None:
        for command in (["run"], ["rotate"], ["locations"], ["tick"]):
            with self.subTest(command=command):
                err = io.StringIO()
                with mock.patch.object(soax.os, "geteuid", return_value=1000), contextlib.redirect_stderr(err):
                    code = soax.main(command, config_path=self.config_path, api_factory=lambda _cfg: self.api())
                self.assertEqual(code, 2)
                self.assertIn("от root", err.getvalue())
        self.assertEqual(self.fake.requests, [])

    def test_run_command_prints_the_result(self) -> None:
        text = self.run_main(["run"], euid=0)
        self.assertIn("Последнее действие:", text)
        self.assertEqual(len(self.fake.sessions), 1)

    def test_locations_arguments(self) -> None:
        for argv in (["locations", "--city", "moscow"], ["locations", "--region", "m s k"],
                     ["locations", "--region", "msk", "--city", "a;b"], ["locations", "--config", "/tmp/x"],
                     ["--config", "/tmp/x", "status"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as raised:
                soax.main(argv, config_path=self.config_path, api_factory=lambda _cfg: self.api())
            self.assertEqual(raised.exception.code, 2)
        text = self.run_main(["locations"], euid=0)
        self.assertIn("msk", text)
        self.assertIn("Москва", text)
        text = self.run_main(["locations", "--region", "msk"], euid=0)
        self.assertIn("zelenograd", text)
        self.assertIn("megafon", text, "вместе с городами показываются операторы региона")
        text = self.run_main(["locations", "--region", "msk", "--city", "moscow"], euid=0)
        self.assertIn("beeline", text)
        cities = [item for item in self.fake.requests if item[1].endswith("/cities")]
        self.assertEqual(cities[0][2], {"network": "mobile", "region": "msk"})


def live_config(directory: Path, username: str = f"stateful-{NAME}", password: str = PACKAGE_PASSWORD) -> Path:
    """Действующие настройки sing-box на ENTRY: выход ru-socks с входом в SOAX."""
    path = directory / "sing-box.json"
    path.write_text(json.dumps({"outbounds": [
        {"type": "socks", "tag": "ru-socks", "server": "proxy.soax.com", "server_port": 1337,
         "version": "5", "username": username, "password": password},
    ]}), encoding="utf-8")
    path.chmod(0o600)
    return path


class WatchTests(SoaxCase):
    def setUp(self) -> None:
        super().setUp()
        self.active = {"sing-box.service": True, "kalimera-secrets-unlock.service": True}
        patcher = mock.patch.object(soax, "unit_active", side_effect=lambda name: self.active.get(name, False))
        patcher.start()
        self.addCleanup(patcher.stop)
        (self.dir / "net" / "sb-ru").mkdir(parents=True)
        live_config(self.dir)
        self.counter = self.dir / "watch" / "failure.count"
        self.counter.parent.mkdir()

    def failures(self, count: int, age: int = 5) -> None:
        self.counter.write_text(f"{count}\n", encoding="utf-8")
        os.utime(self.counter, (self.now - age, self.now - age))

    def test_watchdog_state_from_its_files(self) -> None:
        self.counter.parent.rename(self.dir / "watch-gone")
        self.assertEqual(soax.read_watch(self.cfg, self.now)["state"], "unknown")
        (self.dir / "watch-gone").rename(self.counter.parent)
        self.failures(3)
        self.assertEqual(soax.read_watch(self.cfg, self.now)["state"], "failing")
        self.failures(1)
        self.assertEqual(soax.read_watch(self.cfg, self.now)["state"], "ok")
        self.failures(1, age=600)
        self.assertEqual(soax.read_watch(self.cfg, self.now)["state"], "unknown")
        self.failures(3)
        (self.dir / "manual-off").write_text("", encoding="utf-8")
        self.assertEqual(soax.read_watch(self.cfg, self.now)["why"], "RU-прокси выключен вручную")

    def test_local_failures_are_not_judged_as_soax_failures(self) -> None:
        # Сторож считает отказом и остановленный sing-box, и отсутствие TUN:
        # такие отказы ничего не говорят о сессии SOAX.
        self.failures(6)
        self.active["sing-box.service"] = False
        watch = soax.read_watch(self.cfg, self.now)
        self.assertEqual((watch["state"], watch["why"]), ("unknown", "sing-box не работает"))
        self.active["sing-box.service"] = True
        (self.dir / "net" / "sb-ru").rmdir()
        self.assertEqual(soax.read_watch(self.cfg, self.now)["why"], "нет интерфейса sb-ru")
        (self.dir / "net" / "sb-ru").mkdir()
        self.cfg = self.config(secrets_unit="kalimera-secrets-unlock.service")
        self.active["kalimera-secrets-unlock.service"] = False
        self.assertEqual(soax.read_watch(self.cfg, self.now)["why"], "хранилище секретов ENTRY ещё не открыто")
        self.active["kalimera-secrets-unlock.service"] = True
        self.assertEqual(soax.read_watch(self.cfg, self.now)["state"], "failing")

    def test_watchdog_is_ignored_while_sing_box_uses_another_login(self) -> None:
        # sing-box ещё под строкой правил (сессия не подтверждена при deploy):
        # проверки сторожа - о другом входе, сессию по ним не трогают.
        self.failures(6)
        live_config(self.dir, username="country-ru-network-mob")
        watch = soax.read_watch(self.cfg, self.now)
        self.assertEqual(watch["state"], "unknown")
        self.assertIn("не под именем сессии", watch["why"])

    def test_sing_box_down_does_not_walk_the_chain(self) -> None:
        self.cycle(self.now)
        self.failures(6)
        self.active["sing-box.service"] = False
        for step in range(1, 12):
            os.utime(self.counter, (self.now + 30 * step - 1,) * 2)
            soax.run_cycle(self.cfg, self.api(), now=self.now + 30 * step, probe=self.probe)
        self.assertEqual(self.level_of_fake(), 0)
        self.assertEqual(self.fake.made("POST", "/rotate"), [])
        self.assertEqual(self.fake.made("PATCH"), [])


class ErrorClassTests(SoaxCase):
    def test_which_answers_mean_no_node(self) -> None:
        cases = [
            (503, "No session could be bound to a node", True),
            (502, "Could not bind the session to a node", True),
            (400, "City 'x' is not valid for region 'msk'", True),
            (400, "Isp is not available for this city", True),
            (400, "Location not valid for this parent", True),
            (400, "Stateful sessions limit reached", False),
            (400, "Package is suspended", False),
            (400, "Country code 'ru' is not available for this package.", False),
            (401, "Invalid API key", False),
            (403, "Missing required scope: proxy:packages:write", False),
            (404, "Stateful session not found", False),
            (422, "ruleset.city: bad", False),
            (429, "Rate limit exceeded", False),
            (500, "Internal error", False),
            (0, "нет связи с API SOAX", False),
        ]
        for status, detail, expected in cases:
            with self.subTest(status=status, detail=detail):
                self.assertIs(soax.is_no_node(soax.ApiError(status, detail)), expected)
        self.assertIs(soax.is_no_node(soax.ApiBudgetError()), False)

    def test_creation_falls_to_the_next_level_when_the_place_does_not_fit(self) -> None:
        # Оператора нет в первом городе: SOAX отвечает 400 о месте.
        self.fake.invalid = {LEVELS[0]}
        state = self.cycle(self.now)
        self.assertEqual(self.level_of_fake(), 1)
        self.assertEqual(state["level"], 1)
        self.assertIn("на уровнях 1 нет узлов", state["last_action"]["reason"])

    def test_creation_stops_on_answers_a_level_cannot_fix(self) -> None:
        cases = [
            (400, "Stateful sessions limit reached", "package", True),
            (400, "Package is suspended", "package", True),
            (401, "Invalid API key", "key", False),
            (403, "Missing required scope: proxy:packages:write", "key", False),
            (422, "ruleset.city: bad", "api", False),
            (500, "Internal error", "api", False),
            (429, "Rate limit exceeded", "api", False),
        ]
        for status, detail, kind, api_ok in cases:
            with self.subTest(status=status, detail=detail):
                self.fake = FakeSoax()
                for path in self.dir.joinpath("run").glob("*.json"):
                    path.unlink()
                self.fake.create_errors = [(status, detail)] * 10
                state = self.cycle(self.now)
                posts = self.fake.made("POST", "/stateful-sessions")
                # 429 повторяется один раз по Retry-After, остальное - сразу стоп.
                self.assertEqual(len(posts), 2 if status == 429 else 1)
                self.assertTrue(all(self.fake.geo(item[3]["ruleset"]) == LEVELS[0] for item in posts))
                self.assertEqual(self.fake.sessions, {})
                self.assertEqual(state["error_kind"], kind)
                self.assertIs(state["api_ok"], api_ok)


class MoveTests(SoaxCase):
    def setUp(self) -> None:
        super().setUp()
        self.cycle(self.now)
        self.t = self.now
        self.step()  # новый адрес на уровне 1
        self.assertEqual(self.fake.made("POST", "/rotate").__len__(), 1)

    def step(self, seconds: int = 30) -> dict:
        self.t += seconds
        return self.cycle(self.t, self.failing(self.t))

    def test_rate_limit_does_not_skip_a_level(self) -> None:
        self.fake.patch_errors = [(429, "Rate limit exceeded")] * 2
        state = self.step()
        self.assertEqual(len(self.fake.made("PATCH")), 2)
        self.assertEqual(self.level_of_fake(), 0)
        self.assertFalse(state["api_ok"])
        state = self.step()
        self.assertEqual(state["last_action"]["kind"], "broaden")
        self.assertEqual(self.level_of_fake(), 1, "следующий уровень, а не через один")

    def test_missing_write_scope_stops_the_walk(self) -> None:
        self.fake.patch_errors = [(403, "Missing required scope: proxy:packages:write")] * 10
        state = self.step()
        self.assertEqual(len(self.fake.made("PATCH")), 1)
        self.assertEqual(self.level_of_fake(), 0)
        self.assertEqual(state["error_kind"], "key")

    def test_no_node_on_change_tries_the_next_level(self) -> None:
        self.fake.patch_errors = [(503, "No node")]
        state = self.step()
        self.assertEqual(self.level_of_fake(), 2)
        self.assertEqual(state["level"], 2)

    def test_deleted_session_is_created_again_at_the_target_level(self) -> None:
        original = self.fake.route

        def route(method, path, query, body):
            if method == "PATCH":
                self.fake.sessions.clear()
                return 404, {"detail": "Stateful session not found"}
            return original(method, path, query, body)

        self.fake.route = route
        state = self.step()
        self.fake.route = original
        self.assertEqual(self.level_of_fake(), 1)
        self.assertEqual(state["level"], 1)
        self.assertEqual(state["last_action"]["kind"], "create")
        self.assertIn("сессия пропала у SOAX", state["last_action"]["reason"])
        self.assertTrue(state["api_ok"])


class RepairGateTests(SoaxCase):
    """Новый адрес и другие уровни - только если неисправность у SOAX."""

    def setUp(self) -> None:
        super().setUp()
        self.cycle(self.now)
        self.t = self.now

    def step(self, seconds: int = 30) -> dict:
        self.t += seconds
        return self.cycle(self.t, self.failing(self.t))

    def assert_untouched(self) -> None:
        self.assertEqual(self.fake.made("POST", "/rotate"), [])
        self.assertEqual(self.fake.made("PATCH"), [])
        self.assertEqual(self.level_of_fake(), 0)

    def test_own_probe_through_the_session_points_at_entry(self) -> None:
        self.probe_result = {"ok": True, "ip": "198.51.100.77", "country": "ru"}
        for _ in range(5):
            state = self.step()
        self.assert_untouched()
        self.assertEqual(state["blocked"]["kind"], "local")
        level, check, value, hint = soax.summary(self.cfg, state, self.t)
        self.assertEqual(level, "WARN")
        self.assertIn("неисправность на ENTRY", check)
        self.assertIn("198.51.100.77", value)
        self.assertNotIn("sudo", hint)

    def test_rejected_login_is_an_account_problem(self) -> None:
        self.probe_result = {"ok": False, "kind": "auth", "why": "SOAX не принял имя сессии или пароль пакета"}
        for _ in range(4):
            state = self.step()
        self.assert_untouched()
        self.assertEqual(state["blocked"]["kind"], "account")
        self.assertIn("не принимает вход", soax.summary(self.cfg, state, self.t)[1])

    def test_unreachable_gateway_does_not_broaden(self) -> None:
        self.probe_result = {"ok": False, "kind": "gateway", "why": "шлюз SOAX недоступен: TimeoutError"}
        for _ in range(4):
            state = self.step()
        self.assert_untouched()
        self.assertIn("шлюз SOAX недоступен", soax.summary(self.cfg, state, self.t)[1])

    def test_probe_from_another_country_is_a_session_problem(self) -> None:
        self.probe_result = {"ok": True, "ip": "203.0.113.5", "country": "kz"}
        self.assertEqual(self.step()["last_action"]["kind"], "rotate")

    def test_suspended_package_or_no_traffic_changes_nothing(self) -> None:
        for status, left, words in (("suspended", 10, "в состоянии suspended"), ("active", 0, "кончился трафик")):
            with self.subTest(status=status, left=left):
                self.fake.package_status, self.fake.traffic_left = status, left
                state = self.step(seconds=200)
                self.assert_untouched()
                self.assertEqual(state["blocked"]["kind"], "package")
                level, check, value, _hint = soax.summary(self.cfg, state, self.t)
                self.assertIn("ограничение пакета", check)
                self.assertIn(words, value)
        self.assertEqual(self.probe_calls, 0, "пакет проверяется раньше своей проверки")
        self.fake.package_status, self.fake.traffic_left = "active", 10
        self.assertEqual(self.step(seconds=200)["last_action"]["kind"], "rotate")

    def test_probe_and_package_answers_are_kept_for_a_while(self) -> None:
        self.probe_result = {"ok": True, "ip": "198.51.100.77", "country": "ru"}
        self.step()
        self.step()
        packages = [item for item in self.fake.requests if item[0] == "GET" and item[1] == f"/proxy/packages/{PACKAGE}"]
        self.assertEqual((self.probe_calls, len(packages)), (1, 1))
        self.step(seconds=100)
        packages = [item for item in self.fake.requests if item[0] == "GET" and item[1] == f"/proxy/packages/{PACKAGE}"]
        self.assertEqual((self.probe_calls, len(packages)), (2, 2))

    def test_without_an_own_probe_the_steps_go_on(self) -> None:
        # sing-box не под именем сессии - своей проверки нет, решает сторож.
        self.probe_result = None
        self.assertEqual(self.step()["last_action"]["kind"], "rotate")


class SocksServer:
    """Шлюз SOCKS5 на 127.0.0.1 с заданным поведением."""

    def __init__(self, test: unittest.TestCase, method: bytes = b"\x05\x02", auth: bytes = b"\x01\x00",
                 connect: int = 0, after: bytes = b"") -> None:
        import socket
        import threading

        self.seen: list[bytes] = []
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]

        def serve() -> None:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    self.seen.append(conn.recv(3))
                    conn.sendall(method)
                    if method not in (b"\x05\x02", b"\x05\x00"):
                        return
                    if method == b"\x05\x02":
                        self.seen.append(conn.recv(600))
                        conn.sendall(auth)
                        if auth[1] != 0:
                            return
                    self.seen.append(conn.recv(600))
                    conn.sendall(bytes([5, connect, 0, 1, 127, 0, 0, 1, 0, 80]))
                    if connect == 0 and after:
                        conn.sendall(after)
                        conn.recv(600)
                except OSError:
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        test.addCleanup(self.server.close)

    def login(self) -> dict:
        return {"server": "127.0.0.1", "port": self.port, "username": f"stateful-{NAME}", "password": PACKAGE_PASSWORD}


class ProbeSessionTests(unittest.TestCase):
    def probe(self, server: SocksServer) -> dict:
        result = soax.probe_session(server.login(), "checker.soax.com", 3)
        self.assertNotIn(PACKAGE_PASSWORD, json.dumps(result))
        return result

    def test_rejected_password_is_reported_as_auth(self) -> None:
        server = SocksServer(self, auth=b"\x01\x01")
        result = self.probe(server)
        self.assertEqual((result["ok"], result["kind"]), (False, "auth"))
        # Вход - имя stateful-<имя> и пароль пакета по RFC 1929.
        name = f"stateful-{NAME}".encode()
        self.assertEqual(server.seen[1], b"\x01" + bytes([len(name)]) + name + bytes([12]) + PACKAGE_PASSWORD.encode())

    def test_gateway_without_password_login_is_auth(self) -> None:
        self.assertEqual(self.probe(SocksServer(self, method=b"\x05\xff"))["kind"], "auth")

    def test_login_without_credentials_offers_only_no_auth(self) -> None:
        # Re-review 4, случай B: прокси пускает ENTRY по адресу; sing-box без имени
        # предлагает только метод 0x00 - так же и проверка.
        server = SocksServer(self, method=b"\x05\x00", connect=4)
        login = {**server.login(), "username": "", "password": ""}
        result = soax.probe_session(login, "checker.soax.com", 3)
        self.assertEqual((result["ok"], result["kind"]), (False, "node"), "вход принят, узел не соединил")
        self.assertEqual(server.seen[0], b"\x05\x01\x00")
        self.assertIn(b"checker.soax.com", server.seen[1])
        # Прокси требует имя и пароль - вход без них не принят.
        refused = SocksServer(self, method=b"\x05\x02")
        result = soax.probe_session({**refused.login(), "username": "", "password": ""}, "checker.soax.com", 3)
        self.assertEqual(result["kind"], "auth")
        self.assertIn("без имени и пароля", result["why"])
        # Половина входа - ошибка настройки, к шлюзу не подключается.
        for half in ({"username": "u", "password": ""}, {"username": "", "password": "p"}):
            self.assertEqual(soax.probe_session({**server.login(), **half}, "checker.soax.com", 3)["kind"], "auth")

    def test_refused_connect_is_a_node_problem(self) -> None:
        server = SocksServer(self, connect=4)
        result = self.probe(server)
        self.assertEqual(result["kind"], "node")
        self.assertIn("узел недоступен", result["why"])
        self.assertIn(b"checker.soax.com", server.seen[2])

    def test_broken_tls_is_a_node_problem(self) -> None:
        self.assertEqual(self.probe(SocksServer(self, after=b"not tls at all\r\n"))["kind"], "node")

    def test_closed_gateway_is_reported_as_gateway(self) -> None:
        import socket

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        result = soax.probe_session({"server": "127.0.0.1", "port": port, "username": "stateful-x", "password": "p"},
                                    "checker.soax.com", 2)
        self.assertEqual(result["kind"], "gateway")

    def test_live_login_comes_from_the_sing_box_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            cfg = soax.Config(config_document(directory))
            self.assertIsNone(soax.live_proxy_login(cfg))
            live_config(directory)
            login = soax.live_proxy_login(cfg)
            self.assertEqual((login["server"], login["port"], login["username"]),
                             ("proxy.soax.com", 1337, f"stateful-{NAME}"))
            self.assertTrue(soax.uses_session(cfg, login))
            live_config(directory, username="country-ru")
            self.assertFalse(soax.uses_session(cfg, soax.live_proxy_login(cfg)))


class ReadyBase(SoaxCase):
    """Решение deploy о входе sing-box: подставная проверка входа."""

    OK_PROBE = {"ok": True, "ip": "198.51.100.40", "country": "ru"}

    def setUp(self) -> None:
        super().setUp()
        self.probed: list[dict] = []
        self.answer: dict = dict(self.OK_PROBE)

    def fake_probe(self, login: dict) -> dict:
        self.probed.append(dict(login))
        return dict(self.answer)

    def deploy_ready(self, at: int) -> dict:
        """То, что делает deploy: soax-auto ready."""
        return soax.command_ready_work(self.cfg, self.api(), now=at, probe=self.fake_probe)

    def fingerprints(self, live: dict | None) -> tuple[str, str]:
        return soax.login_fingerprints(self.cfg, live)

    def ready(self, at: int, login: dict | None = None) -> tuple[bool, str]:
        return soax.session_ready(self.cfg, soax.read_state(self.cfg), at, login, self.fingerprints(login))

    def choose_main(self, document: dict, euid: int = 0, argv: tuple[str, ...] = ()) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(soax.os, "geteuid", return_value=euid), \
                mock.patch.object(soax.sys, "stdin", io.StringIO(json.dumps(document))), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = soax.main(["choose-login", *argv], config_path=self.config_path,
                             api_factory=lambda _cfg: self.api())
        return code, out.getvalue(), err.getvalue()


class ReadyTests(ReadyBase):
    """Переход sing-box на сессию: сессию подтвердил API и вход в неё проверен."""

    def test_confirmed_session_is_ready_only_after_a_checked_login(self) -> None:
        self.cycle(self.now)
        # Раньше хватало подтверждения API: вход с неверным паролем тоже давал ready.
        self.assertEqual(soax.session_confirmed(self.cfg, soax.read_state(self.cfg), self.now),
                         (True, "сессия подтверждена API SOAX"))
        ready, why = self.ready(self.now)
        self.assertFalse(ready)
        self.assertIn("ещё не проверен", why)
        answer = self.deploy_ready(self.now + 5)
        self.assertIs(answer["ready"], True, answer)
        self.assertIn("вход в сессию проверен, адрес 198.51.100.40", answer["ready_reason"])
        # Проверяется ровно тот вход, который получит sing-box.
        self.assertEqual(self.probed, [{"server": "proxy.soax.com", "port": 1337,
                                        "username": f"stateful-{NAME}", "password": PACKAGE_PASSWORD}])
        state_text = self.state_text()
        self.assertNotIn(PACKAGE_PASSWORD, state_text)
        self.assertNotIn(KEY, state_text)
        self.assertEqual(soax.read_state(self.cfg)["login"]["source"], "deploy")

    def test_rejected_password_keeps_the_previous_login(self) -> None:
        # Повод: пароль пакета в Vault не тот. Прежде ready было True, и sing-box
        # уходил на stateful-<имя> с паролем, который SOAX отклонял.
        self.cycle(self.now)
        self.answer = {"ok": False, "kind": "auth", "why": "SOAX не принял имя сессии или пароль пакета"}
        answer = self.deploy_ready(self.now + 5)
        self.assertIs(answer["ready"], False)
        self.assertIn("SOAX не принял имя сессии или пароль пакета", answer["ready_reason"])
        # И следующий deploy без исправления пароля - тоже нет, хотя сессия есть.
        self.cycle(self.now + 60)
        self.assertFalse(self.ready(self.now + 60)[0])
        self.assertIs(self.deploy_ready(self.now + 70)["ready"], False)
        # Даже если sing-box уже входит в сессию с этим паролем.
        live = soax.target_login(self.cfg)
        self.assertFalse(self.ready(self.now + 70, live)[0])
        level, check, value, hint = soax.summary(self.cfg, soax.read_state(self.cfg), self.now + 70)
        self.assertEqual(level, "WARN")
        self.assertIn("не принимает вход", check)
        self.assertIn("--enable-soax-auto", hint)
        self.assertNotIn("sudo", hint)
        self.assertIn("Вход в сессию: не прошла", "\n".join(
            soax.status_lines(self.cfg, soax.read_state(self.cfg), self.now + 70)))
        # Пароль исправлен - вход проверен - можно.
        self.answer = dict(self.OK_PROBE)
        self.assertIs(self.deploy_ready(self.now + 80)["ready"], True)

    def test_unreachable_gateway_is_not_ready(self) -> None:
        self.cycle(self.now)
        self.answer = {"ok": False, "kind": "gateway", "why": "шлюз SOAX недоступен: TimeoutError"}
        answer = self.deploy_ready(self.now + 5)
        self.assertIs(answer["ready"], False)
        self.assertIn("шлюз SOAX недоступен", answer["ready_reason"])

    def test_real_socks_probe_with_the_exact_login(self) -> None:
        # Настоящий SOCKS5 (RFC 1929) к шлюзу из настроек роли: шлюз отклоняет пароль.
        server = SocksServer(self, auth=b"\x01\x01")
        self.cfg = self.config(session_server="127.0.0.1", session_port=server.port)
        self.cycle(self.now)
        answer = soax.command_ready_work(self.cfg, self.api(), now=self.now + 5)
        self.assertIs(answer["ready"], False)
        name = f"stateful-{NAME}".encode()
        self.assertEqual(server.seen[1], b"\x01" + bytes([len(name)]) + name
                         + bytes([len(PACKAGE_PASSWORD)]) + PACKAGE_PASSWORD.encode())
        self.assertEqual(soax.read_state(self.cfg)["login"]["kind"], "auth")

    def test_node_failure_blocks_only_the_first_switch(self) -> None:
        self.cycle(self.now)
        self.answer = {"ok": False, "kind": "node", "why": "узел сессии не соединил: узел недоступен"}
        answer = self.deploy_ready(self.now + 5)
        self.assertIs(answer["ready"], False, "первый переход - только с прошедшей проверкой")
        # sing-box уже в сессии с этим же паролем: вход работает, узел чинит soax-auto.
        live_config(self.dir)
        answer = self.deploy_ready(self.now + 10)
        self.assertIs(answer["ready"], True, answer)
        self.assertIn("SOAX вход принимает", answer["ready_reason"])
        # Пароль в Vault сменили: прежний вход sing-box уже не тот - нужна прошедшая проверка.
        (self.dir / "secret" / "session-password").write_text("NewPkgPass9\n", encoding="utf-8")
        self.assertIs(self.deploy_ready(self.now + 15)["ready"], False)

    def test_probe_from_another_country_or_an_old_probe_is_not_enough(self) -> None:
        self.cycle(self.now)
        self.answer = {"ok": True, "ip": "203.0.113.5", "country": "kz"}
        answer = self.deploy_ready(self.now + 5)
        self.assertIs(answer["ready"], False)
        self.assertIn("KZ", answer["ready_reason"])
        self.answer = dict(self.OK_PROBE)
        self.deploy_ready(self.now + 10)
        later = self.now + 10 + soax.LOGIN_FRESH_SECONDS + 1
        self.cycle(later)
        ready, why = self.ready(later)
        self.assertFalse(ready)
        self.assertIn("устарела", why)

    def test_login_check_of_another_session_or_password_does_not_count(self) -> None:
        self.cycle(self.now)
        self.deploy_ready(self.now + 5)
        self.assertTrue(self.ready(self.now + 5)[0])
        state = soax.read_state(self.cfg)
        state["session"]["id"] = "00000000-0000-4000-8000-000000000777"
        self.assertFalse(soax.session_ready(self.cfg, state, self.now + 5, None, self.fingerprints(None))[0])
        (self.dir / "secret" / "session-password").write_text("NewPkgPass9\n", encoding="utf-8")
        self.assertFalse(self.ready(self.now + 5)[0])

    def test_missing_password_is_not_ready(self) -> None:
        self.cycle(self.now)
        (self.dir / "secret" / "session-password").unlink()
        answer = self.deploy_ready(self.now + 5)
        self.assertIs(answer["ready"], False)
        self.assertIn("пароль пакета для входа в сессию не читается", answer["ready_reason"])
        self.assertIn("--enable-soax-auto", answer["ready_reason"])
        self.assertEqual(self.probed, [])
        self.assertEqual(soax.session_ready(self.cfg, soax.read_state(self.cfg), self.now + 5)[0], False)

    def test_session_that_could_not_be_created_is_not_ready(self) -> None:
        for errors, words in (([(403, "Missing required scope: proxy:packages:write")], "Missing required scope"),
                              ([(400, "Stateful sessions limit reached")], "limit reached")):
            with self.subTest(words=words):
                for path in self.dir.joinpath("run").glob("*.json"):
                    path.unlink()
                self.fake = FakeSoax()
                self.fake.create_errors = errors
                self.cycle(self.now)
                answer = self.deploy_ready(self.now)
                self.assertFalse(answer["ready"])
                self.assertIn(words, answer["ready_reason"])
        self.assertEqual(self.probed, [], "без сессии вход не проверяется")
        for path in self.dir.joinpath("run").glob("*.json"):
            path.unlink()
        self.fake = FakeSoax()
        self.fake.no_nodes = set(LEVELS)
        self.cycle(self.now)
        self.assertFalse(self.deploy_ready(self.now)["ready"])

    def test_disabled_session_or_no_address_is_not_ready(self) -> None:
        self.cycle(self.now)
        self.deploy_ready(self.now)
        state = soax.read_state(self.cfg)
        prints = self.fingerprints(None)
        self.assertTrue(soax.session_ready(self.cfg, state, self.now, None, prints)[0])
        state["session"]["status"] = "disabled"
        self.assertEqual(soax.session_ready(self.cfg, state, self.now, None, prints), (False, "сессия выключена у SOAX"))
        state["session"]["status"] = "enabled"
        state["session"]["exit_ip"] = None
        self.assertFalse(soax.session_ready(self.cfg, state, self.now, None, prints)[0])
        state["session"]["exit_ip"] = "198.51.100.9"
        state["session"]["country"] = "kz"
        self.assertFalse(soax.session_ready(self.cfg, state, self.now, None, prints)[0])

    def test_lost_api_keeps_a_session_that_sing_box_already_uses(self) -> None:
        self.cycle(self.now)
        live_config(self.dir)
        self.deploy_ready(self.now + 5)
        self.fake.offline = True
        self.cycle(self.now + 30)
        live = soax.live_proxy_login(self.cfg)
        answer = self.deploy_ready(self.now + 30)
        self.assertIs(answer["ready"], True, answer)
        self.assertIn("API SOAX сейчас не ответил", answer["ready_reason"])
        # API недоступен и SOAX не принял вход - не остаётся.
        self.answer = {"ok": False, "kind": "auth", "why": "SOAX не принял имя сессии или пароль пакета"}
        self.assertIs(self.deploy_ready(self.now + 35)["ready"], False)
        self.answer = dict(self.OK_PROBE)
        self.deploy_ready(self.now + 40)
        other = dict(live, username="country-ru")
        ready, why = self.ready(self.now + 40, other)
        self.assertFalse(ready)
        self.assertIn("нет связи с API SOAX", why)
        self.assertFalse(self.ready(self.now + 10_000, live)[0], "давняя проверка ничего не подтверждает")

    def test_check_through_the_session_records_the_login(self) -> None:
        # Своя проверка soax-auto при неисправности идёт с входом sing-box; если он
        # совпадает со входом для сессии, её результат - и о самом входе.
        self.cycle(self.now)
        self.deploy_ready(self.now + 5)
        live_config(self.dir)
        self.probe_result = {"ok": False, "kind": "auth", "why": "SOAX не принял имя сессии или пароль пакета"}
        state = self.cycle(self.now + 60, self.failing(self.now + 60))
        self.assertEqual(state["blocked"]["kind"], "account")
        self.assertEqual((state["login"]["kind"], state["login"]["source"]), ("auth", "check"))
        live = soax.live_proxy_login(self.cfg)
        ready, why = self.ready(self.now + 60, live)
        self.assertFalse(ready)
        self.assertIn("SOAX не принял", why)

    def test_status_json_tells_deploy_whether_the_session_is_ready(self) -> None:
        live_config(self.dir)
        with mock.patch.object(soax.time, "time", return_value=self.now):
            self.cycle(self.now)
            document = json.loads(self.run_main(["status", "--json"], euid=0))
            self.assertIs(document["ready"], False, "вход ещё не проверен")
            self.deploy_ready(self.now)
            text = self.run_main(["status", "--json"], euid=0)
        document = json.loads(text)
        self.assertIs(document["ready"], True)
        self.assertIs(document["uses_session"], True)
        self.assertNotIn(PACKAGE_PASSWORD, text)
        with mock.patch.object(soax.time, "time", return_value=self.now):
            document = json.loads(self.run_main(["status", "--json"], euid=1000))
        self.assertIs(document["uses_session"], False, "без root вход sing-box не читается")
        self.assertIs(document["ready"], False, "без root пароль и ключ не читаются")

    def test_choose_login_command_is_for_root_and_prints_json_without_secrets(self) -> None:
        self.cycle(self.now)
        legacy = {"server": "proxy.soax.com", "port": 5000, "username": f"package-{PACKAGE}-country-ru",
                  "password": "LegacyPass7"}
        with mock.patch.object(soax, "probe_session", return_value=dict(self.OK_PROBE)) as probe, \
                mock.patch.object(soax.time, "time", return_value=self.now + 5):
            code, text, _err = self.choose_main({"legacy": legacy})
        self.assertEqual(code, 0)
        document = json.loads(text)
        self.assertEqual((document["ready"], document["login"]), (True, "session"), document)
        login = probe.call_args.args[0]
        self.assertEqual((login["username"], login["password"]), (f"stateful-{NAME}", PACKAGE_PASSWORD))
        for secret in (PACKAGE_PASSWORD, KEY, "LegacyPass7"):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, self.state_text())
            self.assertFalse([line for line in self.logs if secret in line])
        code, text, err = self.choose_main({"legacy": legacy}, euid=1000)
        self.assertEqual((code, text), (2, ""))
        self.assertIn("от root", err)
        # Пароль - только в stdin: аргументов с паролем у команды нет.
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            soax.main(["choose-login", "--password", "x"], config_path=self.config_path)
        broken_out, broken_err = io.StringIO(), io.StringIO()
        with mock.patch.object(soax.os, "geteuid", return_value=0), \
                mock.patch.object(soax.sys, "stdin", io.StringIO("not json")), \
                contextlib.redirect_stdout(broken_out), contextlib.redirect_stderr(broken_err):
            self.assertEqual(soax.main(["choose-login"], config_path=self.config_path), 2)
        self.assertEqual(broken_out.getvalue(), "")

    def test_choose_login_disable_works_without_settings(self) -> None:
        # При выключении настроек soax-auto на ENTRY может уже не быть: нужен только stdin.
        self.config_path = self.dir / "missing.json"
        legacy = {"server": "proxy.soax.com", "port": 5000, "username": "package-1-country-ru", "password": "Old1"}
        live = {"server": "proxy.soax.com", "server_port": 1337, "username": f"stateful-{NAME}",
                "password": PACKAGE_PASSWORD}

        def probe(login, _host, _timeout):
            if login["password"] == PACKAGE_PASSWORD:
                return dict(self.OK_PROBE)
            return {"ok": False, "kind": "auth", "why": "SOAX не принял имя сессии или пароль пакета"}

        with mock.patch.object(soax, "probe_session", side_effect=probe):
            code, text, _err = self.choose_main({"legacy": legacy, "live": live}, argv=("--disable",))
        self.assertEqual(code, 0)
        document = json.loads(text)
        self.assertEqual(document["login"], "refuse")
        for secret in (PACKAGE_PASSWORD, "Old1"):
            self.assertNotIn(secret, text)


class StickySessionTests(ReadyBase):
    """sing-box уже в сессии с тем же паролем: deploy не уводит его без отказа SOAX (re-review 3, дефект 2)."""

    def on_session(self) -> None:
        self.cycle(self.now)
        live_config(self.dir)
        self.assertIs(self.deploy_ready(self.now + 5)["ready"], True)

    def reboot(self) -> None:
        shutil.rmtree(self.dir / "run", ignore_errors=True)

    def test_reboot_with_the_api_down_keeps_the_session(self) -> None:
        self.on_session()
        self.reboot()
        self.fake.offline = True
        self.cycle(self.now + 7200)
        self.probed.clear()
        answer = self.deploy_ready(self.now + 7205)
        self.assertIs(answer["ready"], True, answer)
        self.assertIn("вход не меняется", answer["ready_reason"])
        # Проверен ровно нынешний вход sing-box.
        self.assertEqual(self.probed, [soax.live_proxy_login(self.cfg)])
        self.assertTrue([line for line in self.logs if "вход sing-box не меняется" in line])

    def test_api_down_without_a_check_at_all_keeps_the_session(self) -> None:
        # После перезагрузки проверок ещё не было: состояние пустое (is_stale).
        self.on_session()
        self.reboot()
        answer = self.deploy_ready(self.now + 9000)
        self.assertIs(answer["ready"], True, answer)

    def test_session_without_an_exit_address_keeps_the_session(self) -> None:
        self.on_session()
        self.cycle(self.now + 60)
        state = soax.read_state(self.cfg)
        state["session"]["exit_ip"] = None
        soax.write_state(self.cfg, state)
        self.assertEqual(soax.session_confirmed(self.cfg, state, self.now + 61)[0], False)
        self.assertIs(self.deploy_ready(self.now + 61)["ready"], True)

    def test_gateway_or_node_failure_keeps_the_session(self) -> None:
        self.on_session()
        for kind in ("gateway", "node"):
            with self.subTest(kind=kind):
                self.answer = {"ok": False, "kind": kind, "why": f"сбой {kind}"}
                answer = self.deploy_ready(self.now + 30)
                self.assertIs(answer["ready"], True, answer)

    def test_session_deleted_at_soax_is_created_again_by_the_timer_tick(self) -> None:
        # Re-review 4, п. 5: сбой узла держит sing-box в сессии (так задумано), а
        # удалённую у SOAX сессию следующая проверка таймера создаёт заново с тем же именем.
        self.on_session()
        self.fake.sessions.clear()
        self.answer = {"ok": False, "kind": "node", "why": "узел сессии не соединил"}
        self.assertIs(self.deploy_ready(self.now + 20)["ready"], True, "sing-box ждёт в сессии")
        state = self.cycle(self.now + 30)
        self.assertEqual(state["last_action"]["kind"], "create")
        self.assertEqual(self.fake.only()["name"], NAME)
        self.answer = dict(self.OK_PROBE)
        self.assertIs(self.deploy_ready(self.now + 35)["ready"], True)

    def test_only_a_rejected_login_leaves_the_session(self) -> None:
        self.on_session()
        self.fake.offline = True
        self.reboot()
        self.answer = {"ok": False, "kind": "auth", "why": "SOAX не принял имя сессии или пароль пакета"}
        answer = self.deploy_ready(self.now + 60)
        self.assertIs(answer["ready"], False)
        self.assertIn("SOAX не принял", answer["ready_reason"])

    def test_another_password_is_not_sticky(self) -> None:
        # Пароль для сессии в Vault сменился: вход sing-box уже не тот, нужен первый переход.
        self.on_session()
        (self.dir / "secret" / "session-password").write_text("NewPkgPass9\n", encoding="utf-8")
        self.fake.offline = True
        self.cycle(self.now + 60)
        # Узел не открыл сайт: нынешнему входу этого хватило бы, первому переходу - нет.
        self.answer = {"ok": False, "kind": "node", "why": "узел сессии не соединил"}
        self.assertIs(self.deploy_ready(self.now + 61)["ready"], False)
        # Новый пароль прошёл настоящую проверку - переход разрешён.
        self.answer = dict(self.OK_PROBE)
        self.assertIs(self.deploy_ready(self.now + 62)["ready"], True)

    def test_busy_lock_waits_longer_and_then_gives_up_without_an_answer(self) -> None:
        self.assertGreaterEqual(soax.deploy_lock_wait(self.cfg), soax.TICK_TIMEOUT + 30)
        self.assertEqual(soax.deploy_lock_wait(self.cfg), int(10 * soax.API_TIMEOUT + 4 * 8) + 30)
        self.cfg.state_dir.mkdir(parents=True, exist_ok=True)
        holder = open(self.cfg.state_dir / "lock", "w", encoding="utf-8")
        self.addCleanup(holder.close)
        import fcntl

        fcntl.flock(holder, fcntl.LOCK_EX)
        clock = iter(range(0, 10**6, 30))
        sleeps: list[float] = []
        with mock.patch.object(soax.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(soax.time, "sleep", side_effect=sleeps.append):
            code, text, err = self.choose_main({"legacy": {}})
        self.assertEqual((code, text), (1, ""))
        self.assertIn("Идёт другая проверка", err)
        # Ждал не 60 секунд, а срок проверки таймера с запасом.
        self.assertGreaterEqual(len(sleeps) * 30, soax.deploy_lock_wait(self.cfg) - 30)


class ChooseLoginTests(unittest.TestCase):
    """Какой вход получает sing-box: никогда не непроверенный вместо работающего (re-review 3)."""

    SESSION = {"server": "proxy.soax.com", "port": 1337, "username": f"stateful-{NAME}", "password": "P2"}
    LEGACY = {"server": "proxy.soax.com", "port": 5000, "username": f"package-{PACKAGE}-country-ru", "password": "P1"}
    TARGET = {"server": "proxy.soax.com", "port": 1337, "username": f"stateful-{NAME}", "password": "P3"}
    RESULTS = {
        "ok": {"ok": True, "ip": "198.51.100.7", "country": "ru"},
        "elsewhere": {"ok": True, "ip": "198.51.100.8", "country": "de"},
        "node": {"ok": False, "kind": "node", "why": "узел не соединил"},
        "auth": {"ok": False, "kind": "auth", "why": "SOAX не принял имя или пароль"},
        "gateway": {"ok": False, "kind": "gateway", "why": "шлюз SOAX недоступен"},
    }

    def choose(self, legacy_result: str | list[str], live_result: str, legacy: dict | None = None,
               live: dict | None = None, target_result: str = "", **kwargs) -> tuple[dict, list[str]]:
        calls: list[str] = []
        legacy_results = iter([legacy_result] if isinstance(legacy_result, str) else legacy_result)
        last = {"legacy": ""}

        def probe(login: dict) -> dict:
            which = {"P2": "live", "P3": "target"}.get(login["password"], "legacy")
            calls.append(which)
            if which == "legacy":
                last["legacy"] = next(legacy_results, last["legacy"])
                return dict(self.RESULTS[last["legacy"]])
            return dict(self.RESULTS[live_result if which == "live" else target_result])

        if target_result:
            kwargs.setdefault("target", self.TARGET)
            kwargs.setdefault("country", "ru")
        with mock.patch.object(soax, "log"), mock.patch.object(soax.time, "sleep") as sleep:
            answer = soax.choose_login(self.LEGACY if legacy is None else legacy,
                                       self.SESSION if live is None else live, probe, **kwargs)
        self.sleeps = sleep.call_count
        text = json.dumps(answer, ensure_ascii=False)
        for secret in ("P1", "P2", "P3"):
            self.assertNotIn(f'"{secret}"', text)
        return answer, calls

    def test_ready_session_is_taken_without_more_checks(self) -> None:
        answer, calls = self.choose("auth", "auth", ready=True)
        self.assertEqual((answer["login"], calls), ("session", []))

    def test_sing_box_not_on_a_session_with_the_same_login_takes_it_unchecked(self) -> None:
        # Нынешний вход и есть прежний (или его нет - первая установка): вход не меняется.
        answer, calls = self.choose("auth", "auth", live=dict(self.LEGACY))
        self.assertEqual((answer["login"], calls), ("legacy", []))
        with mock.patch.object(soax, "log"):
            self.assertEqual(soax.choose_login(self.LEGACY, None, lambda _l: {})["login"], "legacy")

    def test_new_legacy_password_outside_a_session_is_checked_before_use(self) -> None:
        # re-review 5, S6: в Vault новый пароль прежнего входа, sing-box работает на
        # старом (не в сессии). Непроверенный пароль не ставится вместо рабочего.
        live = {**self.LEGACY, "password": "P2"}
        cases = {
            # прежний вход (обе попытки), нынешний -> решение, проверки
            (("ok",), "ok"): ("legacy", ["legacy"]),
            (("node",), "auth"): ("legacy", ["legacy"]),
            (("auth", "ok"), "ok"): ("legacy", ["legacy", "legacy"]),
            (("auth", "auth"), "ok"): ("keep", ["legacy", "legacy", "live"]),
            (("gateway", "gateway"), "ok"): ("keep", ["legacy", "legacy", "live"]),
            (("auth", "auth"), "auth"): ("keep", ["legacy", "legacy", "live"]),
        }
        for (legacy_results, live_result), (login, calls_expected) in cases.items():
            with self.subTest(legacy=legacy_results, live=live_result):
                answer, calls = self.choose(list(legacy_results), live_result, live=live)
                self.assertEqual((answer["login"], calls), (login, calls_expected))
        answer, _calls = self.choose(["auth", "auth"], "ok", live=live, override=True)
        self.assertIn("ru-proxy-set reset", answer["login_reason"])

    def test_broken_legacy_outside_a_session_keeps_the_live_login(self) -> None:
        live = {**self.LEGACY, "password": "P2"}
        answer, calls = self.choose("ok", "ok", legacy={**self.LEGACY, "password": ""}, live=live)
        self.assertEqual((answer["login"], calls), ("keep", ["live"]))
        with mock.patch.object(soax, "log"):
            self.assertEqual(soax.choose_login(None, live, lambda _l: dict(self.RESULTS["ok"]))["login"], "keep")

    def test_disable_outside_a_session_checks_a_new_legacy_password(self) -> None:
        # Round-3: выключение, sing-box не в сессии, а в Vault пароль нового пакета,
        # которого никто не проверял. Раньше - legacy без проверки.
        live = {**self.LEGACY, "password": "P2"}
        cases = {
            (("ok",), "ok"): ("legacy", ["legacy"]),
            (("node",), "auth"): ("legacy", ["legacy"]),
            (("auth", "auth"), "ok"): ("keep", ["legacy", "legacy", "live"]),
            (("auth", "auth"), "auth"): ("keep", ["legacy", "legacy", "live"]),
        }
        for (legacy_results, live_result), (login, calls_expected) in cases.items():
            with self.subTest(legacy=legacy_results, live=live_result):
                answer, calls = self.choose(list(legacy_results), live_result, live=live, disable=True)
                self.assertEqual((answer["login"], calls), (login, calls_expected))
        # Тот же вход или нынешнего нет - legacy без проверки, как прежде.
        answer, calls = self.choose("auth", "auth", live=dict(self.LEGACY), disable=True)
        self.assertEqual((answer["login"], calls), ("legacy", []))
        with mock.patch.object(soax, "log"):
            self.assertEqual(soax.choose_login(self.LEGACY, None, lambda _l: {}, disable=True)["login"], "legacy")

    def test_not_ready_on_a_session(self) -> None:
        # Лучший ранг; при равенстве - нынешний вход без изменений (keep).
        cases = {
            # прежний вход, нынешний -> решение
            ("ok", "ok"): "keep", ("ok", "auth"): "legacy", ("ok", "node"): "legacy",
            ("auth", "ok"): "keep", ("auth", "node"): "keep", ("auth", "auth"): "keep",
            ("gateway", "gateway"): "keep", ("node", "ok"): "keep", ("node", "node"): "keep",
            ("node", "auth"): "legacy", ("node", "gateway"): "legacy",
        }
        for (old, current), expected in cases.items():
            with self.subTest(legacy=old, live=current):
                answer, calls = self.choose(old, current)
                self.assertEqual(answer["login"], expected, answer)
                self.assertEqual(calls, ["legacy", "live"])
                self.assertEqual(self.sleeps, 0, "при включении проверка не повторяется")

    def test_candidate_session_login_is_weighed_too(self) -> None:
        # Re-review 4, случай A: новый вход в сессию (пароль пакета из Vault)
        # проверяется, если нынешний вход не прошёл проверку целиком.
        cases = {
            # прежний вход, нынешний, новый вход в сессию -> решение
            ("auth", "auth", "ok"): "session",
            ("auth", "auth", "node"): "session",  # пароль принят - лучше отклонённого
            ("auth", "gateway", "node"): "session",
            ("auth", "node", "node"): "keep",  # равенство - без изменений
            ("auth", "node", "ok"): "session",
            ("ok", "auth", "ok"): "session",  # равенство - сессия раньше прежнего входа
            ("ok", "auth", "node"): "legacy",
            ("node", "auth", "node"): "session",
            ("node", "node", "ok"): "session",
            ("auth", "auth", "auth"): "keep",  # ничего не работает - без изменений
            ("gateway", "gateway", "gateway"): "keep",
            ("auth", "auth", "elsewhere"): "session",  # адрес не в той стране - ранг 1
            ("auth", "node", "elsewhere"): "keep",
            ("ok", "node", "elsewhere"): "legacy",
        }
        for (old, current, fresh), expected in cases.items():
            with self.subTest(legacy=old, live=current, target=fresh):
                answer, calls = self.choose(old, current, target_result=fresh)
                self.assertEqual(answer["login"], expected, answer)
                self.assertEqual(calls, ["legacy", "live", "target"])
                self.assertIn("session_check", answer)
        # Нынешний вход прошёл - новый не проверяется.
        answer, calls = self.choose("auth", "ok", target_result="ok")
        self.assertEqual((answer["login"], calls), ("keep", ["legacy", "live"]))
        # Новый вход совпадает с нынешним - второй раз не проверяется.
        answer, calls = self.choose("auth", "auth", target_result="ok", target=self.SESSION)
        self.assertEqual((answer["login"], calls), ("keep", ["legacy", "live"]))
        # При выключении сессии в выборе нет.
        answer, calls = self.choose("auth", "auth", target_result="ok", disable=True)
        self.assertEqual(answer["login"], "keep")
        self.assertNotIn("target", calls)

    def test_never_a_rejected_login_over_a_better_one(self) -> None:
        names = ("ok", "node", "auth", "gateway")
        for old in names:
            for current in names:
                for fresh in names:
                    with self.subTest(legacy=old, live=current, target=fresh):
                        answer, _calls = self.choose(old, current, target_result=fresh)
                        ranks = {"legacy": soax.login_rank(self.RESULTS[old]),
                                 "keep": soax.login_rank(self.RESULTS[current]),
                                 "session": soax.login_rank(self.RESULTS[fresh]) if current != "ok" else -1}
                        self.assertEqual(ranks[answer["login"]], max(ranks.values()), answer)

    def test_disable(self) -> None:
        cases = {
            ("ok", "ok"): "legacy", ("ok", "auth"): "legacy",
            ("auth", "ok"): "refuse", ("auth", "node"): "refuse", ("gateway", "ok"): "refuse",
            # Ранг 1 (SOAX вход принял, узел не соединил) - прежний вход годится.
            ("node", "ok"): "legacy", ("node", "auth"): "legacy",
            ("auth", "auth"): "keep", ("gateway", "auth"): "keep", ("auth", "gateway"): "keep",
        }
        for (old, current), expected in cases.items():
            with self.subTest(legacy=old, live=current):
                answer, _calls = self.choose(old, current, disable=True)
                self.assertEqual(answer["login"], expected, answer)
        # ready при выключении ничего не значит.
        self.assertEqual(self.choose("auth", "ok", disable=True, ready=True)[0]["login"], "refuse")

    def test_disable_retries_a_failed_check_of_the_previous_login_once(self) -> None:
        # Re-review 4, случай 3b: один миг сбоя шлюза не останавливает deploy.
        answer, calls = self.choose(["gateway", "ok"], "ok", disable=True)
        self.assertEqual((answer["login"], calls, self.sleeps), ("legacy", ["legacy", "legacy"], 1))
        answer, calls = self.choose(["auth", "auth"], "ok", disable=True)
        self.assertEqual((answer["login"], calls, self.sleeps), ("refuse", ["legacy", "legacy", "live"], 1))
        answer, calls = self.choose("ok", "ok", disable=True)
        self.assertEqual((calls, self.sleeps), (["legacy"], 0))

    def test_disable_with_the_previous_login_identical_to_the_live_one(self) -> None:
        # Re-review 4, случай 3a: вход не меняется - проверять нечего.
        same = dict(self.SESSION, port="1337")
        answer, calls = self.choose("auth", "node", legacy=same, disable=True)
        self.assertEqual((answer["login"], calls), ("legacy", []))
        # Отличается хоть пароль - проверяется.
        answer, calls = self.choose("auth", "node", legacy=dict(self.SESSION, password="P9"), disable=True)
        self.assertEqual(answer["login"], "refuse")

    def test_override_changes_the_advice(self) -> None:
        answer, _calls = self.choose("auth", "ok", override=True)
        self.assertIn("ru-proxy-set reset", answer["login_reason"])
        self.assertNotIn("--enable-ru-proxy", answer["login_reason"])
        answer, _calls = self.choose("auth", "ok")
        self.assertIn("--enable-ru-proxy", answer["login_reason"])
        answer, _calls = self.choose("auth", "ok", disable=True, override=True)
        self.assertIn("из локального переопределения ru-proxy-set", answer["login_reason"])

    def test_blank_or_broken_legacy_is_checked_as_the_template_renders_it(self) -> None:
        # Без имени шаблон не пишет ни имени, ни пароля: sing-box входит без
        # проверки (метод 0x00) - так же проверяется и прежний вход (случай B).
        for legacy in ({**self.LEGACY, "username": "", "password": ""}, {**self.LEGACY, "username": ""}):
            with self.subTest(legacy=legacy):
                seen: list[dict] = []

                def probe(login: dict) -> dict:
                    seen.append(dict(login))
                    return dict(self.RESULTS["auth" if login["username"] else "ok"])

                with mock.patch.object(soax, "log"):
                    answer = soax.choose_login(legacy, self.SESSION, probe, disable=True)
                self.assertEqual(answer["login"], "legacy")
                self.assertEqual(seen, [{**self.LEGACY, "username": "", "password": ""}])
        # Имя без пароля шаблон подставил бы с пустым паролем - не проверяется, ранг 0.
        for legacy in ({**self.LEGACY, "password": ""}, None):
            with self.subTest(legacy=legacy):
                calls: list[str] = []

                def probe(login: dict) -> dict:
                    calls.append(login["username"])
                    return dict(self.RESULTS["ok"])

                with mock.patch.object(soax, "log"):
                    answer = soax.choose_login(legacy, self.SESSION, probe)
                self.assertEqual(answer["login"], "keep")
                self.assertEqual(calls, [self.SESSION["username"]], "проверяется только нынешний вход")
                self.assertEqual(answer["legacy_check"]["kind"], "auth")

    def test_login_from_deploy_input(self) -> None:
        self.assertEqual(soax.login_from({"server": "proxy.soax.com", "port": "5000", "username": "u", "password": "p"}),
                         {"server": "proxy.soax.com", "port": 5000, "username": "u", "password": "p"})
        self.assertEqual(soax.login_from({"server": "gw", "server_port": 1337})["port"], 1337)
        for broken in (None, [], {"server": "", "port": 1}, {"server": "a b", "port": 1}, {"server": "gw", "port": 0},
                       {"server": "gw", "port": "x"}, {"server": "gw"}):
            with self.subTest(broken=broken):
                self.assertIsNone(soax.login_from(broken))


class PasswordGateway:
    """Шлюз SOCKS5 на 127.0.0.1: принимает вход (RFC 1929) только с нынешним паролем пакета.

    Вход принят - CONNECT отклоняется, и настоящая probe_session отвечает kind
    node: значит, SOAX вход принял. Соединений сколько угодно.

    noauth - ENTRY в списке разрешённых адресов: вход без проверки (метод 0x00)
    тоже принимается, если клиент его предлагает. reject_next - столько
    следующих входов отклонить и с верным паролем (миг сбоя у SOAX). logins -
    имена всех попыток входа ("" - без проверки).
    """

    def __init__(self, test: unittest.TestCase, password: str, noauth: bool = False) -> None:
        import socket
        import threading

        self.password = password
        self.noauth = noauth
        self.reject_next = 0
        self.logins: list[str] = []
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(8)
        self.port = self.server.getsockname()[1]
        test.addCleanup(self.server.close)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self) -> None:
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(3)
                try:
                    greeting = conn.recv(3)
                    if self.noauth and 0 in greeting[2:2 + greeting[1]]:
                        self.logins.append("")
                        conn.sendall(b"\x05\x00")
                        conn.recv(600)
                        conn.sendall(bytes([5, 4, 0, 1, 127, 0, 0, 1, 0, 80]))
                        continue
                    conn.sendall(b"\x05\x02")
                    data = conn.recv(600)
                    size = data[1]
                    self.logins.append(data[2:2 + size].decode())
                    password = data[3 + size:3 + size + data[2 + size]].decode()
                    if password != self.password or self.reject_next > 0:
                        self.reject_next = max(0, self.reject_next - 1)
                        conn.sendall(b"\x01\x01")
                        continue
                    conn.sendall(b"\x01\x00")
                    conn.recv(600)
                    conn.sendall(bytes([5, 4, 0, 1, 127, 0, 0, 1, 0, 80]))
                except (OSError, IndexError):
                    pass


class RotationScenarioTests(SoaxCase):
    """Re-review 3: пароль пакета сменили, автонастройку включили заново - sing-box не теряет рабочий вход.

    Всё настоящее, кроме SOAX: программа soax-auto (choose-login), выражения
    роли entry_soax_auto, шаблон sing-box, функция установщика и SOCKS5-проверка
    против шлюза, который принимает только нынешний пароль пакета.
    """

    P1, P2 = "OldPkgPass1", "NewPkgPass2"

    def setUp(self) -> None:
        super().setUp()
        import test_proxy_traffic_stats as render_harness

        self.render_harness = render_harness
        self.role = RoleTests("test_tasks")
        self.gateway = PasswordGateway(self, self.P1)
        self.cfg = self.config(session_server="127.0.0.1", session_port=self.gateway.port)
        self.vault = {
            "entry_proxy_server": "127.0.0.1", "entry_proxy_port": self.gateway.port,
            "vault_proxy_username": f"package-{PACKAGE}-country-ru", "vault_proxy_password": self.P1,
            "vault_soax_auto_password": self.P1,
        }
        # Пароль для сессии на ENTRY - тот же, что в Vault (его кладёт роль).
        (self.dir / "secret" / "session-password").write_text(self.P1 + "\n", encoding="utf-8")
        # Локальное переопределение ru-proxy-set на ENTRY (None - его нет).
        self.override: dict | None = None
        self.original_probe = soax.probe_session
        self.sleeps: list[float] = []

    def checked(self, login: dict, _host: str = "", _timeout: float = 0) -> dict:
        """Настоящая проверка входа; проход через узел дальше шлюза изображается успехом."""
        result = self.original_probe(login, "checker.soax.com", 2)
        return {"ok": True, "ip": "198.51.100.40", "country": "ru"} if result.get("kind") == "node" else result

    def accepted(self, login: dict) -> bool:
        return self.checked(login).get("ok") is True

    def render(self, **facts: object) -> dict:
        if self.override is not None:
            facts.setdefault("sing_box_runtime_proxy_override", self.override)
        outbound = self.render_harness.socks(self.render_harness.render_config(
            **self.vault, entry_soax_auto_proxy_server="127.0.0.1", entry_soax_auto_proxy_port=self.gateway.port,
            entry_soax_auto_session_name=NAME, **facts))
        return {"server": outbound["server"], "port": outbound["server_port"],
                "username": outbound.get("username", ""), "password": outbound.get("password", "")}

    def install(self, login: dict) -> None:
        """sing-box получил этот вход: так выглядят его действующие настройки."""
        live_config(self.dir, username=login["username"], password=login["password"])
        document = json.loads(self.cfg.singbox_config.read_text(encoding="utf-8"))
        document["outbounds"][0].update(server=login["server"], server_port=login["port"])
        self.cfg.singbox_config.write_text(json.dumps(document), encoding="utf-8")

    def live_fact(self) -> dict:
        return self.role.live_login_script(self.cfg.singbox_config)

    def override_vars(self) -> dict:
        """Регистры роли о переопределении ru-proxy-set, как их заполнят stat и slurp."""
        content = __import__("base64").b64encode(json.dumps(self.override or {}).encode()).decode()
        return {"entry_soax_auto_override_file": {"stat": {"exists": self.override is not None}},
                "entry_soax_auto_override_content": {"content": content}}

    def legacy_fact(self) -> dict:
        variables = dict(self.vault, **self.override_vars())
        variables.update(self.role.facts("Прежний вход RU-прокси, как его подставит sing-box", variables))
        return self.role.facts("Значения прежнего входа RU-прокси для проверки", variables)[
            "entry_soax_auto_legacy_login"]

    def stdin(self, enabled: bool, live: dict) -> str:
        """Ровно то, что роль передаёт программе в stdin (выражение задачи роли)."""
        name = "Выбор входа sing-box в SOAX" if enabled else "Проверка прежнего входа RU-прокси перед выключением SOAX"
        task = next(task for task in self.role.tasks() if task["name"] == name)
        return self.role.env().from_string(task["ansible.builtin.command"]["stdin"]).render(
            entry_soax_auto_legacy_login=self.legacy_fact(), entry_soax_auto_live_login=live,
            **self.override_vars()).strip()

    def deploy(self, at: int, enabled: bool = True, real: bool = False) -> dict:
        """Один deploy: choose-login, решение роли, шаблон sing-box. Возвращает вход, который получил sing-box.

        real - проверка входа как есть: узел шлюза не соединяет (kind node, ранг 1).
        """
        live = self.live_fact()
        document = json.loads(self.stdin(enabled, live))
        out = io.StringIO()
        argv = ["choose-login"] if enabled else ["choose-login", "--disable"]
        checker = (lambda login, *_args: self.original_probe(login, "checker.soax.com", 2)) if real else self.checked
        with mock.patch.object(soax, "probe_session", side_effect=checker), \
                mock.patch.object(soax.time, "time", return_value=at), \
                mock.patch.object(soax.time, "sleep", side_effect=self.sleeps.append), \
                mock.patch.object(soax.os, "geteuid", return_value=0), \
                mock.patch.object(soax.sys, "stdin", io.StringIO(json.dumps(document))), \
                contextlib.redirect_stdout(out):
            code = soax.main(argv, config_path=self.config_path, api_factory=lambda _cfg: self.api())
        self.assertEqual(code, 0)
        text = out.getvalue()
        for secret in (self.P1, self.P2, PACKAGE_PASSWORD):
            self.assertNotIn(secret, text)
        live_facts = self.live_facts(live)
        answer = json.loads(text)
        self.answer = answer
        if enabled:
            facts = self.role.facts("Решение о входе sing-box в сессию SOAX",
                                    {"entry_soax_auto_choice_answer": answer, **live_facts})
        else:
            facts = self.role.facts("Вход sing-box после выключения SOAX", {
                "entry_soax_auto_choice_answer": answer,
                "entry_soax_auto_live_present": live_facts["entry_soax_auto_live_present"],
                "entry_soax_auto_stale": {"stat": {"exists": True}}})
        self.decision = facts["entry_soax_auto_login_choice"]
        if self.decision == "refuse":
            return {}
        login = self.render(entry_soax_auto_enabled=enabled, entry_soax_auto_login_choice=self.decision,
                            entry_soax_auto_session_ready=facts.get("entry_soax_auto_session_ready", False),
                            entry_soax_auto_live_login=live)
        self.install(login)
        return login

    def live_facts(self, live: dict) -> dict:
        """Факты роли о действующем входе sing-box (в сессии ли он, есть ли он вообще)."""
        return self.role.facts("Входит ли sing-box сейчас в постоянную сессию SOAX",
                               {"entry_soax_auto_live_login": live})

    def rotate_and_reenable(self) -> None:
        installer = deploy
        self.gateway.password = self.P2
        with mock.patch.object(installer, "prompt_bool", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()):
            password = installer.soax_session_password(self.P2, dict(self.vault), "proxy.soax.com")
        self.assertEqual(password, self.P2)
        self.vault["vault_soax_auto_password"] = password
        (self.dir / "secret" / "session-password").write_text(password + "\n", encoding="utf-8")

    def test_reboot_with_the_api_down_keeps_a_working_login(self) -> None:
        legacy = self.render()
        self.assertTrue(self.accepted(legacy), "до смены пароля прежний вход работает")
        self.install(legacy)
        self.rotate_and_reenable()
        self.assertFalse(self.accepted(legacy), "прежний вход с P1 SOAX больше не принимает")
        # Deploy A: сессия подтверждена, вход с P2 проверен.
        self.cycle(self.now)
        login = self.deploy(self.now + 5)
        self.assertEqual((self.decision, login["username"]), ("session", f"stateful-{NAME}"))
        self.assertTrue(self.accepted(login))
        # Deploy B: ENTRY перезагружен (/run пуст), API SOAX недоступен.
        shutil.rmtree(self.dir / "run", ignore_errors=True)
        self.fake.offline = True
        self.cycle(self.now + 7200)
        login = self.deploy(self.now + 7205)
        self.assertEqual(self.decision, "session")
        self.assertTrue(self.accepted(login), "раньше здесь был прежний вход с P1: REJECTED(auth)")
        # У сессии на миг нет адреса выхода (API отвечает).
        self.fake.offline = False
        self.cycle(self.now + 9000)
        state = soax.read_state(self.cfg)
        state["session"]["exit_ip"] = None
        soax.write_state(self.cfg, state)
        login = self.deploy(self.now + 9001)
        self.assertEqual(self.decision, "session")
        self.assertTrue(self.accepted(login))

    def test_unready_session_with_a_stale_legacy_login_is_kept(self) -> None:
        self.rotate_and_reenable()
        self.cycle(self.now)
        self.deploy(self.now + 5)
        # В Vault для сессии записали неверный пароль: вход в сессию не подтверждён,
        # а прежний вход с P1 SOAX не принимает - sing-box остаётся на нынешнем входе.
        self.vault["vault_soax_auto_password"] = "TypoPass3"
        (self.dir / "secret" / "session-password").write_text("TypoPass3\n", encoding="utf-8")
        before = self.live_fact()
        login = self.deploy(self.now + 60)
        self.assertEqual(self.decision, "keep")
        self.assertEqual((login["username"], login["password"]), (before["username"], before["password"]))
        self.assertTrue(self.accepted(login))

    def test_lock_held_by_a_tick_keeps_the_session(self) -> None:
        self.rotate_and_reenable()
        self.cycle(self.now)
        self.deploy(self.now + 5)
        live = self.live_fact()
        # Программа не ответила (замок занят дольше срока): решение роли - keep.
        facts = self.role.facts("Решение о входе sing-box в сессию SOAX", {
            "entry_soax_auto_choice_answer": {}, **self.live_facts(live)})
        self.assertEqual(facts["entry_soax_auto_login_choice"], "keep")
        login = self.render(entry_soax_auto_enabled=True, entry_soax_auto_login_choice="keep",
                            entry_soax_auto_session_ready=False, entry_soax_auto_live_login=live)
        self.assertTrue(self.accepted(login))

    def test_unanswered_choice_never_puts_an_unchecked_vault_login(self) -> None:
        # Round-2 P5: sing-box на прежнем входе (не в сессии). Установщик вне ENTRY
        # выпустил новый пакет, и в Vault теперь его пароль - его никто не проверял.
        legacy = self.render()
        self.install(legacy)
        self.assertTrue(self.accepted(legacy))
        self.vault["vault_proxy_password"] = "Unchecked" + "Pkg7"
        self.assertFalse(self.accepted(self.render()), "новый пароль шлюз не принимает")
        live = self.live_fact()
        facts = self.live_facts(live)
        self.assertEqual((facts["entry_soax_auto_live_on_session"], facts["entry_soax_auto_live_present"]),
                         (False, True))
        for broken in ({"rc": 2, "stdout": ""}, {"rc": 0, "stdout": "Traceback"}, {}):
            with self.subTest(result=broken):
                answer = self.role.facts("Ответ soax-auto о входе sing-box",
                                         {"entry_soax_auto_choice_json": broken})["entry_soax_auto_choice_answer"]
                decision = self.role.facts("Решение о входе sing-box в сессию SOAX", {
                    "entry_soax_auto_choice_answer": answer, **facts})
                self.assertEqual(decision["entry_soax_auto_login_choice"], "keep")
                login = self.render(entry_soax_auto_enabled=True, entry_soax_auto_login_choice="keep",
                                    entry_soax_auto_session_ready=False, entry_soax_auto_live_login=live)
                self.assertEqual(login, legacy, "ровно нынешний вход sing-box")
                self.assertTrue(self.accepted(login))
        # Первая установка: настроек sing-box ещё нет - прежний вход, как в PR #89.
        self.cfg.singbox_config.unlink()
        facts = self.live_facts(self.live_fact())
        self.assertIs(facts["entry_soax_auto_live_present"], False)
        decision = self.role.facts("Решение о входе sing-box в сессию SOAX", {
            "entry_soax_auto_choice_answer": {}, **facts})
        self.assertEqual(decision["entry_soax_auto_login_choice"], "legacy")

    def test_disable_with_a_stale_legacy_login_is_refused_before_sing_box_changes(self) -> None:
        self.rotate_and_reenable()
        self.cycle(self.now)
        self.deploy(self.now + 5)
        before = self.cfg.singbox_config.read_bytes()
        self.assertEqual(self.deploy(self.now + 60, enabled=False), {})
        self.assertEqual(self.decision, "refuse")
        self.assertEqual(self.cfg.singbox_config.read_bytes(), before)

    def test_disable_with_a_working_legacy_login_proceeds(self) -> None:
        self.rotate_and_reenable()
        self.cycle(self.now)
        self.deploy(self.now + 5)
        # Владелец ввёл нынешний пароль для прежнего входа (--enable-ru-proxy или предложение установщика).
        self.vault["vault_proxy_password"] = self.P2
        login = self.deploy(self.now + 60, enabled=False)
        self.assertEqual(self.decision, "legacy")
        self.assertEqual(login["username"], f"package-{PACKAGE}-country-ru")
        self.assertTrue(self.accepted(login))

    def test_disable_when_nothing_works_changes_nothing(self) -> None:
        self.rotate_and_reenable()
        self.cycle(self.now)
        before = self.deploy(self.now + 5)
        self.gateway.password = "SomethingElse9"
        login = self.deploy(self.now + 60, enabled=False)
        self.assertEqual(self.decision, "keep")
        self.assertEqual(login, before)

    def test_disable_outside_a_session_never_puts_an_unchecked_vault_login(self) -> None:
        # Round-3: sing-box на прежнем входе (не в сессии), в Vault - пароль нового
        # пакета, которого никто не проверял. --disable-soax-auto раньше ставил его
        # без проверки; теперь вход sing-box не меняется.
        legacy = self.render()
        self.install(legacy)
        self.assertTrue(self.accepted(legacy))
        self.vault["vault_proxy_password"] = "Unchecked" + "Pkg7"
        login = self.deploy(self.now + 60, enabled=False)
        self.assertEqual(self.decision, "keep")
        self.assertEqual(login, legacy, "ровно нынешний вход sing-box")
        self.assertTrue(self.accepted(login))
        # Новый пароль SOAX принимает - прежний вход с ним и ставится.
        self.gateway.password = self.vault["vault_proxy_password"]
        login = self.deploy(self.now + 120, enabled=False)
        self.assertEqual(self.decision, "legacy")
        self.assertTrue(self.accepted(login))

    def test_blank_legacy_login_does_not_stop_the_deploy(self) -> None:
        # Первый общий запуск --enable-ru-proxy --enable-soax-auto с пустым прежним входом,
        # сессия ещё не подтверждена (нет адреса): sing-box без входа, deploy идёт дальше.
        self.vault.update(vault_proxy_username="", vault_proxy_password="")
        self.fake.no_nodes = set(LEVELS)
        self.cycle(self.now)
        login = self.deploy(self.now + 5)
        self.assertEqual((self.decision, login["username"]), ("legacy", ""))


    # --- Re-review 4: случаи A, B, 3a, 3b, 4 ---

    def on_session_then_rotated(self) -> None:
        """sing-box в сессии с P1; SOAX сменил пароль на P2; автонастройку включили заново (P2 для сессии)."""
        self.cycle(self.now)
        login = self.deploy(self.now + 5)
        self.assertEqual((self.decision, login["password"]), ("session", self.P1))
        self.rotate_and_reenable()
        self.assertFalse(self.accepted(login), "вход sing-box с P1 SOAX больше не принимает")

    def on_new_session(self) -> None:
        """То же, и следующий deploy с подтверждённой сессией перевёл sing-box на вход с P2."""
        self.on_session_then_rotated()
        self.cycle(self.now + 30)
        login = self.deploy(self.now + 35)
        self.assertEqual((self.decision, login["password"]), ("session", self.P2))

    def assert_on_new_session(self, login: dict) -> None:
        self.assertEqual(self.decision, "session", self.answer)
        self.assertEqual((login["username"], login["password"]), (f"stateful-{NAME}", self.P2))
        self.assertTrue(self.accepted(login))
        self.assertIs(self.answer["ready"], True)
        self.assertEqual(self.answer["session_check"]["ok"], True)

    def test_a_candidate_session_login_is_tried_after_a_reboot_with_the_api_down(self) -> None:
        # Случай A: прежний вход остался с P1 (предложение установщика отклонено),
        # ENTRY перезагружен, API недоступен. Раньше - keep: вход с P1, REJECTED(auth).
        self.on_session_then_rotated()
        shutil.rmtree(self.dir / "run", ignore_errors=True)
        self.fake.offline = True
        self.cycle(self.now + 7200)
        self.assert_on_new_session(self.deploy(self.now + 7205))

    def test_a_candidate_session_login_is_tried_when_the_session_has_no_exit_address(self) -> None:
        self.on_session_then_rotated()
        self.cycle(self.now + 600)
        state = soax.read_state(self.cfg)
        state["session"]["exit_ip"] = None
        soax.write_state(self.cfg, state)
        self.assert_on_new_session(self.deploy(self.now + 601))

    def test_a_candidate_session_login_is_tried_when_the_legacy_login_is_an_override(self) -> None:
        # Прежний вход - переопределение ru-proxy-set с P1: предложение установщика
        # записало P2 в Vault, но переопределение выше Vault.
        self.override = {"server": "127.0.0.1", "server_port": self.gateway.port,
                         "username": f"package-{PACKAGE}-country-ru", "password": self.P1}
        self.on_session_then_rotated()
        self.vault["vault_proxy_password"] = self.P2
        self.assertFalse(self.accepted(self.render(entry_soax_auto_login_choice="legacy")))
        shutil.rmtree(self.dir / "run", ignore_errors=True)
        self.fake.offline = True
        self.cycle(self.now + 7200)
        self.assert_on_new_session(self.deploy(self.now + 7205))

    def test_a_working_unconfirmed_session_login_is_not_replaced(self) -> None:
        # N1: нынешний вход работает - новый вход в сессию даже не проверяется.
        self.on_session_then_rotated()
        self.gateway.password = self.P1
        self.fake.offline = True
        shutil.rmtree(self.dir / "run", ignore_errors=True)
        self.cycle(self.now + 7200)
        before = self.live_fact()
        login = self.deploy(self.now + 7205)
        self.assertEqual((self.decision, login["password"]), ("keep", before["password"]))
        self.assertNotIn("session_check", self.answer)

    def noauth_gateway(self) -> None:
        """Прокси пускает ENTRY по адресу: прежний вход без имени и пароля."""
        self.gateway.server.close()
        self.gateway = PasswordGateway(self, self.P1, noauth=True)
        self.cfg = self.config(session_server="127.0.0.1", session_port=self.gateway.port)
        self.vault.update(entry_proxy_port=self.gateway.port, vault_proxy_username="", vault_proxy_password="")

    def test_b_previous_login_without_credentials_lets_the_disable_proceed(self) -> None:
        # Случай B: раньше прежний вход без имени и пароля считался неработающим,
        # и выключение отказывало навсегда.
        self.noauth_gateway()
        self.cycle(self.now)
        self.assertEqual(self.deploy(self.now + 5)["username"], f"stateful-{NAME}")
        self.gateway.logins.clear()
        login = self.deploy(self.now + 60, enabled=False)
        self.assertEqual(self.decision, "legacy", self.answer)
        self.assertEqual((login["username"], login["password"]), ("", ""))
        self.assertEqual(self.gateway.logins, [""], "проверен вход без проверки, как у sing-box")
        self.assertIs(self.answer["legacy_check"]["ok"], True)

    def test_b_previous_login_without_credentials_replaces_a_rejected_session(self) -> None:
        self.noauth_gateway()
        self.cycle(self.now)
        self.deploy(self.now + 5)
        self.gateway.password = self.P2  # SOAX сменил пароль: вход в сессию с P1 отклоняется
        login = self.deploy(self.now + 120)
        self.assertEqual((self.decision, login["username"]), ("legacy", ""), self.answer)
        self.install(self.render(entry_soax_auto_login_choice="session"))
        self.deploy(self.now + 180, enabled=False)
        self.assertEqual(self.decision, "legacy")

    def test_b_half_blank_previous_login_is_checked_as_the_template_renders_it(self) -> None:
        self.noauth_gateway()
        self.cycle(self.now)
        self.deploy(self.now + 5)
        # Пароль без имени: шаблон не пишет ни имени, ни пароля - sing-box входит без проверки.
        self.vault["vault_proxy_password"] = "StrayPass7"
        rendered = self.render(entry_soax_auto_login_choice="legacy")
        self.assertEqual((rendered["username"], rendered["password"]), ("", ""))
        self.gateway.logins.clear()
        self.assertEqual(self.deploy(self.now + 60, enabled=False)["username"], "")
        self.assertEqual((self.decision, self.gateway.logins), ("legacy", [""]))
        # Имя без пароля: такой вход не примет никто - ранг 0, не проверяется.
        self.install(self.render(entry_soax_auto_login_choice="session"))
        self.vault.update(vault_proxy_username="someone", vault_proxy_password="")
        self.gateway.logins.clear()
        self.assertEqual(self.deploy(self.now + 120, enabled=False), {})
        self.assertEqual(self.decision, "refuse")
        self.assertNotIn("someone", self.gateway.logins)
        self.assertEqual(self.answer["legacy_check"]["kind"], "auth")

    def test_3a_previous_login_identical_to_the_live_one_is_taken_without_a_check(self) -> None:
        # Случай 3a: vault_proxy_username - сама сессия stateful-<имя>; узел не
        # соединяет (ранг 1 у обоих входов). Раньше - refuse, deploy останавливался.
        self.vault.update(vault_proxy_username=f"stateful-{NAME}", vault_proxy_password=self.P1)
        self.install({"server": "127.0.0.1", "port": self.gateway.port, "username": f"stateful-{NAME}",
                      "password": self.P1})
        self.gateway.logins.clear()
        login = self.deploy(self.now + 5, enabled=False, real=True)
        self.assertEqual(self.decision, "legacy", self.answer)
        self.assertEqual((login["username"], login["password"]), (f"stateful-{NAME}", self.P1))
        self.assertEqual(self.gateway.logins, [], "одинаковый вход не проверяется")

    def test_3b_one_failed_check_of_the_previous_login_is_retried(self) -> None:
        # Случай 3b: прежний вход верный, но первую проверку SOAX отклонил (миг сбоя).
        self.on_session_then_rotated()
        self.vault["vault_proxy_password"] = self.P2
        self.gateway.reject_next = 1
        login = self.deploy(self.now + 60, enabled=False)
        self.assertEqual(self.decision, "legacy", self.answer)
        self.assertTrue(self.accepted(login))
        self.assertEqual(self.sleeps, [soax.LEGACY_RETRY_PAUSE])
        # Отклонён и повторно - refuse, после двух проверок прежнего входа.
        self.install(self.render(entry_soax_auto_login_choice="session"))
        self.gateway.logins.clear()
        self.gateway.reject_next = 2
        self.assertEqual(self.deploy(self.now + 120, enabled=False), {})
        self.assertEqual(self.decision, "refuse")
        self.assertEqual(self.gateway.logins.count(f"package-{PACKAGE}-country-ru"), 2)

    def test_3b_previous_login_accepted_with_a_failing_node_is_usable(self) -> None:
        # Ранг 1 у прежнего входа (SOAX пароль принял, узел не соединил) - legacy,
        # даже если нынешний вход проходит.
        self.on_new_session()
        self.vault["vault_proxy_password"] = self.P2
        login = self.deploy(self.now + 60, enabled=False, real=True)
        self.assertEqual((self.decision, self.answer["legacy_check"]["kind"]), ("legacy", "node"))
        self.assertEqual(login["password"], self.P2)

    def refusal_message(self) -> str:
        task = next(task for task in self.role.tasks()
                    if task["name"] == "Отказ выключить SOAX с неработающим прежним входом")
        return " ".join(self.role.env().from_string(task["ansible.builtin.fail"]["msg"]).render(
            entry_soax_auto_login_reason=self.answer["login_reason"], **self.override_vars()).split())

    def test_4_stale_override_refusal_names_the_override_and_the_way_out(self) -> None:
        # Случай 4: прежний вход - переопределение ru-proxy-set с P1, Vault уже с P2.
        # Совет --enable-ru-proxy меняет только Vault: выключение отказывало бы снова.
        self.override = {"server": "127.0.0.1", "server_port": self.gateway.port,
                         "username": f"package-{PACKAGE}-country-ru", "password": self.P1}
        self.on_new_session()
        self.vault["vault_proxy_password"] = self.P2
        before = self.cfg.singbox_config.read_bytes()
        self.assertEqual(self.deploy(self.now + 60, enabled=False), {})
        self.assertEqual(self.decision, "refuse")
        self.assertEqual(self.cfg.singbox_config.read_bytes(), before)
        self.assertIn("переопределения ru-proxy-set", self.answer["login_reason"])
        message = self.refusal_message()
        for words in ("локальным переопределением ru-proxy-set", "ru-proxy-set reset", "нынешний пароль пакета SOAX: ru-proxy-set",
                      "остаётся в сессии", "--disable-soax-auto", "--enable-soax-auto"):
            self.assertIn(words, message)
        self.assertNotIn("sudo", message)
        # Владелец задал в переопределении нынешний пароль (ru-proxy-set в сессии сохраняет только его).
        self.override = dict(self.override, password=self.P2)
        login = self.deploy(self.now + 120, enabled=False)
        self.assertEqual(self.decision, "legacy")
        self.assertTrue(self.accepted(login))

    def test_4_override_reset_falls_back_to_the_vault_login(self) -> None:
        self.override = {"server": "127.0.0.1", "server_port": self.gateway.port,
                         "username": f"package-{PACKAGE}-country-ru", "password": self.P1}
        self.on_new_session()
        self.vault["vault_proxy_password"] = self.P2
        self.assertEqual(self.deploy(self.now + 60, enabled=False), {})
        self.override = None  # ru-proxy-set reset
        login = self.deploy(self.now + 120, enabled=False)
        self.assertEqual((self.decision, login["password"]), ("legacy", self.P2))
        self.assertTrue(self.accepted(login))

    def test_4_refusal_without_an_override_keeps_the_vault_advice(self) -> None:
        self.on_new_session()
        self.assertEqual(self.deploy(self.now + 60, enabled=False), {})
        message = self.refusal_message()
        self.assertIn("--enable-ru-proxy", message)
        self.assertNotIn("ru-proxy-set reset", message)
        self.assertIn("из Vault", self.answer["login_reason"])


class SettingsChangeTests(SoaxCase):
    def test_new_cities_move_the_session_to_the_new_first_level(self) -> None:
        self.cfg = self.config(cities=[], isps=[])
        self.cycle(self.now)
        self.assertEqual(self.fake.geo(self.fake.only()["ruleset"]), ("msk", None, None))
        # Прежние правила (любой город региона) есть и в новой цепочке, но это
        # уже не первый уровень: следующая проверка переводит сессию на него.
        self.cfg = self.config()
        state = self.cycle(self.now + 30)
        self.assertEqual(state["last_action"]["kind"], "fix")
        self.assertIn("настройки изменились", state["last_action"]["reason"])
        self.assertEqual(self.level_of_fake(), 0)
        self.assertEqual(state["level"], 0)
        patches = len(self.fake.made("PATCH"))
        self.cycle(self.now + 60)
        self.assertEqual(len(self.fake.made("PATCH")), patches)

    def test_reboot_with_the_same_settings_changes_nothing(self) -> None:
        self.fake.no_nodes = {LEVELS[0]}
        self.cycle(self.now)
        self.assertEqual(self.level_of_fake(), 1)
        self.fake.no_nodes = set()
        (self.dir / "run" / "state.json").unlink()  # /run пуст после перезагрузки
        state = self.cycle(self.now + 60)
        self.assertEqual(self.fake.made("PATCH"), [])
        self.assertEqual((state["level"], self.level_of_fake()), (1, 1))


class EchoTests(SoaxCase):
    def setUp(self) -> None:
        super().setUp()
        self.fake.no_nodes = {LEVELS[0]}
        self.cycle(self.now)
        self.fake.no_nodes = set()
        self.assertEqual(self.level_of_fake(), 1)

    def test_rules_echoed_in_another_form_keep_the_own_level(self) -> None:
        self.fake.only()["ruleset"].update({"region": "MSK", "city": "Moscow City", "isp": "Beeline Russia"})
        for hours in (1, 2, 3):
            state = self.cycle(self.now + 3600 * hours)
            self.assertEqual(self.fake.made("PATCH"), [], f"через {hours} ч")
            self.assertEqual(state["level"], 1)
            self.assertIn("не в том виде", state["warning"])

    def test_case_and_underscores_do_not_matter(self) -> None:
        self.fake.only()["ruleset"].update({"region": "Msk", "city": "MOSCOW", "isp": " beeline "})
        state = self.cycle(self.now + 30)
        self.assertEqual(self.fake.made("PATCH"), [])
        self.assertEqual(state["warning"], "")

    def test_rules_changed_elsewhere_are_fixed_once_an_hour_at_most(self) -> None:
        self.fake.only()["ruleset"].update({"region": "spb", "city": None, "isp": None})
        state = self.cycle(self.now + 30)
        self.assertEqual(state["last_action"]["kind"], "fix")
        self.assertEqual(len(self.fake.made("PATCH")), 1)
        self.fake.only()["ruleset"].update({"region": "spb", "city": None, "isp": None})
        state = self.cycle(self.now + 60)
        self.assertEqual(len(self.fake.made("PATCH")), 1)
        self.assertIn("своё имя сессии", state["warning"])


class SummaryKindTests(SoaxCase):
    def summary_of(self, state: dict) -> tuple[str, str, str, str]:
        return soax.summary(self.cfg, state, self.now)

    def test_each_kind_of_failure_has_its_own_words(self) -> None:
        self.fake.offline = True
        network = self.summary_of(self.cycle(self.now))
        self.fake.offline = False
        self.fake.route = lambda *_a: (401, {"detail": "Invalid API key"})
        key = self.summary_of(self.cycle(self.now))
        self.fake = FakeSoax()
        self.fake.no_nodes = set(LEVELS)
        no_node = self.summary_of(self.cycle(self.now))
        self.fake = FakeSoax()
        self.fake.create_errors = [(400, "Stateful sessions limit reached")]
        package = self.summary_of(self.cycle(self.now))
        titles = [network[1], key[1], no_node[1], package[1]]
        self.assertEqual(len(set(titles)), 4, titles)
        self.assertIn("API SOAX недоступен", network[1])
        self.assertIn("не принял ключ", key[1])
        self.assertIn("нет узла ни на одном уровне", no_node[1])
        self.assertIn("ограничение пакета", package[1])
        self.assertIn("--enable-soax-auto", key[3])
        for item in (network, key, no_node, package):
            self.assertEqual(item[0], "WARN")
            self.assertNotIn("sudo", item[3])


class NoSudoHintsTests(unittest.TestCase):
    def test_hints_name_commands_without_sudo(self) -> None:
        # Ограниченный администратор вызывает команды без sudo, через шлюз.
        for path in (PROGRAM, ROLE / "tasks" / "main.yml", ROOT / "docs" / "soax-auto.md",
                     ROOT / "roles" / "operations" / "templates" / "ru-proxy-set.sh.j2"):
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIsNone(re.search(r"sudo (soax-auto|systemctl|kalimera)", text))


class UiBlockTests(unittest.TestCase):
    def test_shared_block_is_the_same_as_everywhere(self) -> None:
        start, end = "# >>> kalimera-ui", "# <<< kalimera-ui"

        def block(path: Path) -> str:
            text = path.read_text(encoding="utf-8")
            return text[text.index(start): text.index(end) + len(end)]

        self.assertEqual(block(PROGRAM), block(ROOT / "scripts" / "lib" / "deploy_progress.py"))


# --- Роль и шаблоны ---


def jinja_environment() -> jinja2.Environment:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined, keep_trailing_newline=True)  # noqa: S701
    env.filters["bool"] = lambda value: value if isinstance(value, bool) else str(value).lower() in ("true", "yes", "1")
    env.filters["to_nice_json"] = lambda value, **_kw: json.dumps(value, indent=4, ensure_ascii=False, sort_keys=True)
    env.filters["basename"] = os.path.basename
    env.filters["hash"] = lambda value, algorithm: hashlib.new(algorithm, str(value).encode("utf-8")).hexdigest()
    return env


def role_defaults(**overrides: object) -> dict:
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
    values = dict(defaults)
    values.update({"inventory_hostname": "entry-managed", "entry_ru_proxy_enabled": True})
    values.update(overrides)
    env = jinja_environment()
    # Значения по умолчанию с шаблонами вычисляются, как это сделал бы Ansible.
    for _ in range(3):
        for key, value in list(values.items()):
            if isinstance(value, str) and "{{" in value:
                rendered = env.from_string(value).render(**values)
                values[key] = {"True": True, "False": False}.get(rendered, rendered)
    return values


class RoleTests(unittest.TestCase):
    # Задачи, которые выполняются и при выключенной автонастройке (нужен вход sing-box).
    BOTH_PATHS = {
        "Действующий вход sing-box в RU-прокси", "Разбор действующего входа sing-box в RU-прокси",
        "Входит ли sing-box сейчас в постоянную сессию SOAX", "Локальное переопределение для прежнего входа RU-прокси",
        "Загрузка переопределения для прежнего входа RU-прокси", "Прежний вход RU-прокси, как его подставит sing-box",
        "Значения прежнего входа RU-прокси для проверки",
    }
    # Упоминают факты со входом, но сами видят только итог без паролей.
    NOT_SECRET = {
        "Входит ли sing-box сейчас в постоянную сессию SOAX", "Локальное переопределение для прежнего входа RU-прокси",
        "Временный каталог проверки прежнего входа RU-прокси", "Программа проверки прежнего входа RU-прокси",
        "Удаление временного каталога проверки прежнего входа",
    }

    def test_defaults(self) -> None:
        values = role_defaults()
        self.assertIs(values["entry_soax_auto_enabled"], False)
        self.assertNotIn("vault_soax_api_key", values)
        self.assertNotIn("vault_soax_auto_password", values)
        # Имени из имени узла больше нет: у всех каскадов оно совпадало бы.
        self.assertEqual(values["entry_soax_auto_session_name"], "")
        self.assertNotIn("inventory_hostname", (ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(values["entry_soax_auto_session_name_path"], "/var/lib/kalimera-soax-auto-session-name")
        self.assertEqual(values["entry_soax_auto_key_path"], "/etc/kalimera-soax/api-key")
        self.assertEqual(values["entry_soax_auto_password_path"], "/etc/kalimera-soax/session-password")
        self.assertEqual((values["entry_soax_auto_proxy_server"], values["entry_soax_auto_proxy_port"]),
                         ("proxy.soax.com", 1337))
        self.assertEqual(values["entry_soax_auto_state_dir"], "/run/kalimera-soax-auto")
        self.assertEqual(values["entry_soax_auto_data_dir"], "/var/lib/kalimera-soax-auto")
        self.assertIs(role_defaults(entry_soax_auto_enabled=True)["entry_soax_auto_active"], True)
        self.assertIs(role_defaults(entry_soax_auto_enabled=True, entry_ru_proxy_enabled=False)["entry_soax_auto_active"], False)

    def test_config_template_is_read_by_the_program(self) -> None:
        values = role_defaults(
            entry_soax_auto_enabled=True, entry_soax_auto_package_id=PACKAGE, entry_soax_auto_region="msk",
            entry_soax_auto_cities=["moscow"], entry_soax_auto_isps=["mts"],
            entry_soax_auto_labels={"msk": "Москва"}, entry_soax_auto_session_name=NAME,
            vault_soax_auto_password=PACKAGE_PASSWORD,
        )
        text = jinja_environment().from_string(
            (ROLE / "templates" / "config.json.j2").read_text(encoding="utf-8")
        ).render(**values)
        document = json.loads(text)
        self.assertNotIn("s_live", text)
        self.assertNotIn(PACKAGE_PASSWORD, text)
        cfg = soax.Config(document)
        self.assertEqual(cfg.key_path, Path("/etc/kalimera-soax/api-key"))
        self.assertEqual(cfg.password_path, Path("/etc/kalimera-soax/session-password"))
        # Шлюз для проверки входа - тот же, что подставит шаблон sing-box.
        self.assertEqual((cfg.session_server, cfg.session_port), ("proxy.soax.com", 1337))
        self.assertEqual(cfg.watch_dir, Path("/run/awg-ru-proxy-watch"))
        self.assertEqual(len(soax.build_chain(cfg)), 4)
        self.assertEqual(cfg.labels, {"msk": "Москва"})
        self.assertEqual(cfg.singbox_config, Path("/etc/sing-box/config.json"))
        self.assertEqual((cfg.singbox_service, cfg.proxy_interface, cfg.secrets_unit),
                         ("sing-box.service", "sb-ru", ""))
        values["runtime_secrets_enabled"] = True
        values["entry_soax_auto_proxy_server"], values["entry_soax_auto_proxy_port"] = "gw.example.net", "2000"
        document = json.loads(jinja_environment().from_string(
            (ROLE / "templates" / "config.json.j2").read_text(encoding="utf-8")).render(**values))
        self.assertEqual(document["secrets_unit"], "kalimera-secrets-unlock.service")
        self.assertEqual((document["session_server"], document["session_port"]), ("gw.example.net", 2000))

    def test_cities_with_their_own_operators_reach_the_program(self) -> None:
        values = role_defaults(
            entry_soax_auto_enabled=True, entry_soax_auto_package_id=PACKAGE, entry_soax_auto_region="msk",
            entry_soax_auto_cities=[{"code": "moscow", "isps": ["mts", "beeline"]}, {"code": "zelenograd", "isps": []},
                                    "khimki"],
            entry_soax_auto_isps=["megafon"], entry_soax_auto_session_name=NAME,
        )
        document = json.loads(jinja_environment().from_string(
            (ROLE / "templates" / "config.json.j2").read_text(encoding="utf-8")).render(**values))
        chain = soax.build_chain(soax.Config(document))
        self.assertEqual([tuple(level[f] for f in ("region", "city", "isp")) for level in chain], [
            ("msk", "moscow", "mts"), ("msk", "moscow", "beeline"), ("msk", "moscow", None),
            ("msk", "zelenograd", None),
            ("msk", "khimki", "megafon"), ("msk", "khimki", None),
            ("msk", None, None), (None, None, None),
        ])

    def test_units(self) -> None:
        values = role_defaults(entry_soax_auto_enabled=True, runtime_secrets_enabled=True)
        env = jinja_environment()
        service = env.from_string((ROLE / "templates" / "kalimera-soax-auto.service.j2").read_text(encoding="utf-8")).render(**values)
        timer = env.from_string((ROLE / "templates" / "kalimera-soax-auto.timer.j2").read_text(encoding="utf-8")).render(**values)
        for line in ("ExecStart=/usr/local/sbin/kalimera-soax-auto tick", "Type=oneshot",
                     "RuntimeDirectory=kalimera-soax-auto", "StateDirectory=kalimera-soax-auto",
                     "RuntimeDirectoryPreserve=yes", "ProtectSystem=strict", "NoNewPrivileges=true",
                     "CapabilityBoundingSet=",
                     "ConditionPathExists=/etc/kalimera-soax-auto/config.json"):
            self.assertIn(line + "\n", service)
        # Ожидание открытия хранилища добавляет роль runtime_secrets: на чистом
        # сервере модуля открытия при включении таймера ещё нет.
        self.assertNotIn("Requires=", service)
        self.assertNotIn("ReadWritePaths=/run\n", service)
        self.assertNotIn("api-key", service)
        self.assertIn("OnUnitActiveSec=30s\n", timer)

    def tasks(self) -> list[dict]:
        return yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))

    def test_tasks(self) -> None:
        tasks = self.tasks()
        by_name = {task["name"]: task for task in tasks}
        key_task = by_name["Ключ API SOAX только для root"]
        self.assertIs(key_task["no_log"], True)
        self.assertEqual(key_task["ansible.builtin.copy"]["mode"], "0600")
        self.assertIn("vault_soax_api_key", key_task["ansible.builtin.copy"]["content"])
        self.assertEqual(key_task["ansible.builtin.copy"]["dest"],
                         "{{ entry_soax_auto_secret_target }}/{{ entry_soax_auto_key_path | basename }}")
        password = by_name["Пароль пакета SOAX для входа в сессию только для root"]
        self.assertIs(password["no_log"], True)
        self.assertEqual(password["ansible.builtin.copy"]["mode"], "0600")
        self.assertEqual(password["ansible.builtin.copy"]["content"], "{{ vault_soax_auto_password | string }}\n")
        self.assertEqual(password["ansible.builtin.copy"]["dest"],
                         "{{ entry_soax_auto_secret_target }}/{{ entry_soax_auto_password_path | basename }}")
        # Пароль прежнего входа RU-прокси роль только читает (для проверки), и только
        # в задаче с no_log; записывать его некуда.
        readers = [task["name"] for task in tasks if "vault_proxy_password" in json.dumps(task, ensure_ascii=False)]
        self.assertEqual(readers, ["Значения прежнего входа RU-прокси для проверки"])
        check = by_name["Проверка пароля пакета SOAX для входа в сессию"]
        self.assertIn("vault_soax_auto_password is defined", check["ansible.builtin.assert"]["that"])
        self.assertIn("--enable-soax-auto", check["ansible.builtin.assert"]["fail_msg"])
        for task in tasks:
            if task.get("ansible.builtin.meta"):
                continue
            with self.subTest(task=task["name"]):
                condition = task["when"] if isinstance(task["when"], str) else task["when"][0]
                if task["name"] in self.BOTH_PATHS:
                    # Вход sing-box нужен и при выключенной автонастройке.
                    self.assertEqual(condition, "entry_ru_proxy_enabled | default(false) | bool")
                else:
                    self.assertIn("entry_soax_auto_active", condition)
            module = next(key for key in task if key.startswith("ansible."))
            self.assertTrue(module.startswith("ansible.builtin."), module)
            # Пароли и ключ - только в задачах с no_log (assert печатает условия, не значения).
            text = json.dumps(task, ensure_ascii=False)
            if any(word in text for word in ("vault_soax", "vault_proxy", "_live_login", "_legacy_login",
                                             "_legacy_override", "_live_raw", "override_content")) \
                    and "ansible.builtin.assert" not in task and "ansible.builtin.debug" not in task \
                    and "ansible.builtin.fail" not in task and task["name"] not in self.NOT_SECRET:
                self.assertIs(task.get("no_log"), True, task["name"])
        # Первая проверка не может остановить deploy.
        first = by_name["Первая проверка сессии SOAX"]
        self.assertIs(first["failed_when"], False)
        removed = by_name["Удаление файлов выключенной автонастройки SOAX"]["loop"]
        for path in ("{{ entry_soax_auto_secret_dir }}", "{{ entry_soax_auto_state_dir }}",
                     "{{ entry_soax_auto_script_path }}", "{{ entry_soax_auto_command_path }}"):
            self.assertIn(path, removed)

    def test_secrets_reach_the_store_before_the_directory_becomes_a_link(self) -> None:
        # Повод: при первом включении каталог ключа был обычным до конца deploy;
        # перезагрузка в этот момент - и kalimera-secretctl link отказывал
        # («источник без runtime-копии»), хранилище не открывалось целиком.
        tasks = self.tasks()
        names = [task["name"] for task in tasks]
        by_name = {task["name"]: task for task in tasks}
        target = by_name["Куда записывать ключ и пароль SOAX"]["ansible.builtin.set_fact"]
        env = jinja_environment()

        def where(enabled: bool, ctl: bool) -> tuple[str, str]:
            variables = {"runtime_secrets_enabled": enabled, "entry_soax_auto_secret_dir": "/etc/kalimera-soax",
                         "entry_soax_auto_secretctl": {"stat": {"exists": ctl}}}
            return (env.from_string(target["entry_soax_auto_secret_target"]).render(**variables).strip(),
                    env.from_string(target["entry_soax_auto_secret_store"]).render(**variables).strip())

        self.assertEqual(where(True, True), ("/run/kalimera-secrets/soax-auto", "True"))
        # Хранилища ещё нет (первый deploy) или оно выключено - обычный каталог.
        self.assertEqual(where(True, False), ("/etc/kalimera-soax", "False"))
        self.assertEqual(where(False, True), ("/etc/kalimera-soax", "False"))
        order = [
            "Каталог ключа и пароля SOAX только для root",
            "Ключ API SOAX только для root",
            "Пароль пакета SOAX для входа в сессию только для root",
            "Сохранение ключа API SOAX в защищённом хранилище",
            "Замена каталога ключа API SOAX ссылкой на хранилище",
            "Ссылка на ключ API SOAX в защищённом хранилище",
            "Настройки автонастройки SOAX",
            "Первая проверка сессии SOAX",
        ]
        self.assertEqual([names.index(name) for name in order], sorted(names.index(name) for name in order))
        closed = by_name["Проверка, что защищённое хранилище ENTRY открыто"]
        self.assertLess(names.index(closed["name"]), names.index(order[0]))
        self.assertNotIn("sudo", closed["ansible.builtin.assert"]["fail_msg"])
        seal = by_name["Сохранение ключа API SOAX в защищённом хранилище"]
        self.assertEqual(seal["ansible.builtin.command"]["argv"][1], "seal")
        self.assertIs(seal["no_log"], True)
        condition = " ".join(seal["when"])
        for part in ("entry_soax_auto_secret_store | bool", "entry_soax_auto_key_written is changed",
                     "entry_soax_auto_password_written is changed", "stat.islnk"):
            self.assertIn(part, condition)
        link = by_name["Ссылка на ключ API SOAX в защищённом хранилище"]["ansible.builtin.file"]
        self.assertEqual((link["src"], link["dest"], link["state"]),
                         ("{{ entry_soax_auto_secret_target }}", "{{ entry_soax_auto_secret_dir }}", "link"))
        self.assertIn("entry_soax_auto_secret_store | bool",
                      by_name["Замена каталога ключа API SOAX ссылкой на хранилище"]["when"])
        # Выключение: ссылка удаляется вместе с каталогом, копия в tmpfs - отдельно,
        # затем хранилище сохраняется без неё.
        copy = by_name["Удаление ключа API SOAX из защищённого хранилища"]
        self.assertEqual(copy["ansible.builtin.file"]["path"],
                         "{{ runtime_secrets_runtime_root | default('/run/kalimera-secrets') }}/soax-auto")
        self.assertEqual(copy["ansible.builtin.file"]["state"], "absent")
        reseal = by_name["Сохранение защищённого хранилища без ключа API SOAX"]
        self.assertEqual(reseal["ansible.builtin.command"]["argv"][1], "seal")
        self.assertIn("entry_soax_auto_runtime_copy is changed", reseal["when"])
        self.assertLess(names.index("Удаление файлов выключенной автонастройки SOAX"), names.index(copy["name"]))
        self.assertLess(names.index(copy["name"]), names.index(reseal["name"]))

    def session_name_script(self, path: Path) -> subprocess.CompletedProcess[str]:
        task = next(task for task in self.tasks() if task["name"] == "Имя сессии SOAX на ENTRY")
        env = jinja_environment()
        env.filters["quote"] = shlex.quote
        script = env.from_string(task["ansible.builtin.shell"]["cmd"]).render(
            entry_soax_auto_session_name_path=str(path))
        # Тест идёт не от root: смена владельца здесь не проверяется.
        script = script.replace("chown root:root", "true")
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)

    @unittest.skipIf(os.name == "nt", "нужен bash на Linux")
    def test_session_name_is_created_on_the_entry_once(self) -> None:
        # Повод: inventory без entry_soax_auto_session_name давал всем каскадам
        # одно имя kw<sha1(entry-managed)>, и они делили одну сессию.
        tasks = self.tasks()
        by_name = {task["name"]: task for task in tasks}
        create = by_name["Имя сессии SOAX на ENTRY"]
        self.assertIn("entry_soax_auto_session_name | default('', true) | string | trim | length == 0", create["when"])
        take = by_name["Имя сессии SOAX из файла на ENTRY"]["ansible.builtin.set_fact"]
        self.assertEqual(take["entry_soax_auto_session_name"],
                         "{{ entry_soax_auto_session_name_file.stdout_lines | last }}")
        names = [task["name"] for task in tasks]
        self.assertLess(names.index("Имя сессии SOAX из файла на ENTRY"), names.index("Проверка параметров автонастройки SOAX"))
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a" / "name", Path(tmp) / "b" / "name"
            made = self.session_name_script(first)
            self.assertEqual(made.returncode, 0, made.stderr)
            lines = made.stdout.split()
            self.assertEqual(lines[0], "created")
            self.assertRegex(lines[-1], r"^kw[a-z0-9]{10}$")
            self.assertEqual(stat.S_IMODE(first.stat().st_mode), 0o600)
            again = self.session_name_script(first)
            self.assertEqual(again.stdout.split(), [lines[-1]], "имя создаётся один раз")
            # Другой ENTRY - другое имя.
            other = self.session_name_script(second).stdout.split()[-1]
            self.assertNotEqual(other, lines[-1])
            # Испорченный файл создаётся заново.
            first.write_text("Bad Name\n", encoding="utf-8")
            fixed = self.session_name_script(first).stdout.split()
            self.assertEqual(fixed[0], "created")
            self.assertRegex(fixed[-1], r"^kw[a-z0-9]{10}$")
            # Имя, заданное вручную в файле, остаётся.
            first.write_text("myentry1\n", encoding="utf-8")
            self.assertEqual(self.session_name_script(first).stdout.split(), ["myentry1"])

    @staticmethod
    def env() -> jinja2.Environment:
        env = jinja_environment()
        env.filters["from_json"] = json.loads
        env.filters["to_json"] = json.dumps
        env.filters["b64decode"] = lambda value: __import__("base64").b64decode(value).decode("utf-8")
        env.tests["match"] = lambda value, pattern: re.match(pattern, str(value)) is not None
        return env

    def facts(self, task_name: str, variables: dict) -> dict:
        """Значения set_fact задачи, вычисленные как в Ansible (строки "True"/"False" - bool)."""
        task = next(task for task in self.tasks() if task["name"] == task_name)
        env = self.env()

        def render(value: object) -> object:
            if isinstance(value, dict):
                return {key: render(item) for key, item in value.items()}
            text = env.from_string(str(value)).render(**variables).strip()
            if text.startswith(("{", "[")):
                # Как Ansible: словарь из шаблона снова становится словарём.
                return __import__("ast").literal_eval(text)
            return {"True": True, "False": False}.get(text, text)

        return {key: render(value) for key, value in task["ansible.builtin.set_fact"].items()}

    def test_sing_box_uses_the_session_only_when_deploy_confirmed_it(self) -> None:
        tasks = self.tasks()
        names = [task["name"] for task in tasks]
        by_name = {task["name"]: task for task in tasks}
        query = by_name["Выбор входа sing-box в SOAX"]
        # Служебная команда choose-login проверяет вход; пароль прежнего входа - в stdin.
        self.assertEqual(query["ansible.builtin.command"]["argv"][1:], ["choose-login"])
        self.assertIn("entry_soax_auto_legacy_login", query["ansible.builtin.command"]["stdin"])
        self.assertIs(query["no_log"], True)
        self.assertIs(query["failed_when"], False)
        decide = by_name["Решение о входе sing-box в сессию SOAX"]
        self.assertLess(names.index("Первая проверка сессии SOAX"), names.index(query["name"]))
        self.assertLess(names.index("Значения прежнего входа RU-прокси для проверки"), names.index(query["name"]))
        self.assertLess(names.index(query["name"]), names.index(decide["name"]))
        self.assertLess(names.index("Пароль пакета SOAX для входа в сессию только для root"), names.index(query["name"]))

        live_on_session = {"server": "proxy.soax.com", "server_port": 1337, "username": f"stateful-{NAME}",
                           "password": PACKAGE_PASSWORD}
        live_legacy = {"server": "gw.example.net", "server_port": 1080, "username": "package-1-country-ru",
                       "password": "Old" + "Pass1"}

        def decide_for(result: dict, on_session: bool, live: dict | None = None) -> dict:
            answer = self.facts("Ответ soax-auto о входе sing-box", {"entry_soax_auto_choice_json": result})
            answer = answer["entry_soax_auto_choice_answer"]
            self.assertIsInstance(answer, dict)
            live = (live_on_session if on_session else {}) if live is None else live
            live_facts = self.facts("Входит ли sing-box сейчас в постоянную сессию SOAX",
                                    {"entry_soax_auto_live_login": live})
            self.assertIs(live_facts["entry_soax_auto_live_on_session"], on_session)
            return self.facts(decide["name"], {"entry_soax_auto_choice_answer": answer, **live_facts})

        ok = {"rc": 0, "stdout": json.dumps({"ready": True, "ready_reason": "вход в сессию проверен",
                                             "login": "session", "login_reason": "вход в сессию проверен"})}
        facts = decide_for(ok, False)
        self.assertEqual((facts["entry_soax_auto_session_ready"], facts["entry_soax_auto_login_choice"]),
                         (True, "session"))
        self.assertEqual(facts["entry_soax_auto_ready_reason"], "вход в сессию проверен")
        kept = {"rc": 0, "stdout": json.dumps({"ready": False, "ready_reason": "проверка входа не прошла",
                                               "login": "keep", "login_reason": "прежний вход не прошёл"})}
        facts = decide_for(kept, True)
        self.assertEqual((facts["entry_soax_auto_session_ready"], facts["entry_soax_auto_login_choice"]),
                         (False, "keep"))
        # Программа не ответила (замок, ошибка): у sing-box есть действующий вход - keep
        # (в сессии или на прежнем входе: пароль в Vault мог смениться без проверки);
        # действующего входа нет (первая установка) - прежний вход.
        for broken in ({"rc": 2, "stdout": ""}, {"rc": 1, "stdout": ""}, {"rc": 0, "stdout": "Traceback"}, {}):
            with self.subTest(result=broken):
                for on_session, live, expected in ((True, None, "keep"), (False, live_legacy, "keep"),
                                                   (False, {}, "legacy"),
                                                   (False, {"server": "", "server_port": 1080}, "legacy"),
                                                   (False, {"server": "gw", "server_port": 0}, "legacy")):
                    facts = decide_for(broken, on_session, live)
                    self.assertEqual(facts["entry_soax_auto_login_choice"], expected)
                    self.assertIs(facts["entry_soax_auto_session_ready"], False)
                    self.assertEqual(facts["entry_soax_auto_ready_reason"], "программа soax-auto не ответила")
        # ready без login == session (чужой ответ) сессию не даёт.
        odd = {"rc": 0, "stdout": json.dumps({"ready": True, "login": "keep"})}
        self.assertIs(decide_for(odd, True)["entry_soax_auto_session_ready"], False)
        warning = by_name["Предупреждение о входе sing-box в SOAX без сессии"]
        self.assertIn("not (entry_soax_auto_session_ready | bool)", warning["when"])
        self.assertIn("прежнем входе RU-прокси", warning["ansible.builtin.debug"]["msg"])
        self.assertIn("нынешнем входе без изменений", warning["ansible.builtin.debug"]["msg"])
        # Шаблон sing-box смотрит на решение роли.
        template = (ROOT / "roles" / "sing_box" / "templates" / "config.json.j2").read_text(encoding="utf-8")
        self.assertIn("entry_soax_auto_login_choice", template)
        self.assertIn("entry_soax_auto_live_login", template)

    def live_login_script(self, path: Path) -> dict:
        task = next(task for task in self.tasks() if task["name"] == "Действующий вход sing-box в RU-прокси")
        argv = task["ansible.builtin.command"]["argv"]
        self.assertEqual(argv[:3], ["python3", "-I", "-c"])
        self.assertIs(task["no_log"], True)
        result = subprocess.run([sys.executable, "-I", "-c", argv[3], str(path)], capture_output=True, text=True,
                                timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_live_login_is_read_from_the_sing_box_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            path = live_config(directory)
            self.assertEqual(self.live_login_script(path), {
                "server": "proxy.soax.com", "server_port": 1337, "username": f"stateful-{NAME}",
                "password": PACKAGE_PASSWORD})
            path.write_text(json.dumps({"outbounds": [{"tag": "ru-socks", "server": "gw", "server_port": 1080}]}),
                            encoding="utf-8")
            self.assertEqual(self.live_login_script(path),
                             {"server": "gw", "server_port": 1080, "username": "", "password": ""})
            for broken in ("not json", "[]", json.dumps({"outbounds": [{"tag": "ru-socks", "server": "",
                                                                         "server_port": 1}]})):
                with self.subTest(broken=broken):
                    path.write_text(broken, encoding="utf-8")
                    self.assertEqual(self.live_login_script(path), {})
            self.assertEqual(self.live_login_script(directory / "missing.json"), {})
        on = self.facts("Входит ли sing-box сейчас в постоянную сессию SOAX",
                        {"entry_soax_auto_live_login": {"username": f"stateful-{NAME}"}})
        self.assertIs(on["entry_soax_auto_live_on_session"], True)
        for live in ({}, {"username": "package-1-country-ru"}, {"username": ""}):
            off = self.facts("Входит ли sing-box сейчас в постоянную сессию SOAX", {"entry_soax_auto_live_login": live})
            self.assertIs(off["entry_soax_auto_live_on_session"], False)

    def test_legacy_login_is_exactly_what_the_template_renders(self) -> None:
        # Проверяется ровно тот прежний вход, который подставит шаблон sing-box.
        import test_proxy_traffic_stats as render_harness

        override = {"server": "o.example.net", "server_port": 1081, "username": "ou", "password": "op"}
        partial = {"server": "o.example.net", "server_port": 1081}
        drop = object()
        cases = {
            "Vault": {},
            "переопределение": {"sing_box_runtime_proxy_override": override},
            "переопределение без входа": {"sing_box_runtime_proxy_override": partial},
            "пустое переопределение пароля": {"sing_box_runtime_proxy_override": {**override, "password": ""}},
            "старые имена": {"vault_proxy_username": drop, "vault_proxy_password": drop,
                             "vault_soax_username": "su", "vault_soax_password": "sp"},
            "без входа": {"vault_proxy_username": drop, "vault_proxy_password": drop},
            # Половина входа: шаблон пишет имя и пароль, только если имя не пустое.
            "пароль без имени": {"vault_proxy_username": "", "vault_proxy_password": "stray"},
            "имя без пароля": {"vault_proxy_username": "lonely", "vault_proxy_password": ""},
        }
        for name, extra in cases.items():
            with self.subTest(case=name):
                variables = render_harness.base_variables(entry_soax_auto_login_choice="legacy")
                for key, value in extra.items():
                    if value is drop:
                        variables.pop(key, None)
                    else:
                        variables[key] = value
                rendered = render_harness.socks(json.loads(render_harness.environment().from_string(
                    render_harness.TEMPLATE.read_text(encoding="utf-8")).render(**variables)))
                override_value = variables.get("sing_box_runtime_proxy_override", {})
                content = __import__("base64").b64encode(json.dumps(override_value).encode()).decode()
                role_vars = dict(variables, entry_soax_auto_override_file={"stat": {"exists": bool(override_value)}},
                                 entry_soax_auto_override_content={"content": content})
                role_vars.update(self.facts("Прежний вход RU-прокси, как его подставит sing-box", role_vars))
                legacy = self.facts("Значения прежнего входа RU-прокси для проверки", role_vars)[
                    "entry_soax_auto_legacy_login"]
                self.assertEqual(
                    (legacy["server"], int(legacy["port"]), legacy["username"]),
                    (rendered["server"], rendered["server_port"], rendered.get("username", "")))
                if rendered.get("username"):
                    self.assertEqual(legacy["password"], rendered.get("password", ""))
                # Программа проверяет ровно то, что получит sing-box (re-review 4, случай B).
                checked = soax.legacy_as_rendered(soax.login_from(legacy))
                if rendered.get("username") and not rendered.get("password"):
                    self.assertIsInstance(checked, str, "имя без пароля не проверяется")
                else:
                    self.assertEqual(
                        (checked["server"], checked["port"], checked["username"], checked["password"]),
                        (rendered["server"], rendered["server_port"], rendered.get("username", ""),
                         rendered.get("password", "")))

    def test_disable_checks_the_previous_login_before_removing_anything(self) -> None:
        tasks = self.tasks()
        names = [task["name"] for task in tasks]
        by_name = {task["name"]: task for task in tasks}
        check = by_name["Проверка прежнего входа RU-прокси перед выключением SOAX"]
        argv = check["ansible.builtin.command"]["argv"]
        self.assertEqual(argv[:2], ["python3", "-I"])
        self.assertEqual(argv[-2:], ["choose-login", "--disable"])
        self.assertIn("entry_soax_auto_legacy_login", check["ansible.builtin.command"]["stdin"])
        self.assertIn("entry_soax_auto_live_login", check["ansible.builtin.command"]["stdin"])
        self.assertIs(check["no_log"], True)
        copy = by_name["Программа проверки прежнего входа RU-прокси"]["ansible.builtin.copy"]
        self.assertEqual((copy["src"], copy["mode"]), ("kalimera-soax-auto.py", "0700"))
        temporary = by_name["Временный каталог проверки прежнего входа RU-прокси"]
        # Round-3: проверка и вне сессии - достаточно действующего входа sing-box.
        self.assertIn("entry_soax_auto_live_present | default(false) | bool", temporary["when"])
        refuse = by_name["Отказ выключить SOAX с неработающим прежним входом"]
        message = refuse["ansible.builtin.fail"]["msg"]
        for words in ("--enable-ru-proxy", "--disable-soax-auto", "--enable-soax-auto", "sing-box не изменён"):
            self.assertIn(words, message)
        self.assertNotIn("sudo", message)
        order = [
            "Проверка, что защищённое хранилище ENTRY открыто для выключения SOAX",
            "Временный каталог проверки прежнего входа RU-прокси", "Программа проверки прежнего входа RU-прокси",
            check["name"], "Удаление временного каталога проверки прежнего входа", "Вход sing-box после выключения SOAX",
            refuse["name"], "Остановка таймера выключенной автонастройки SOAX",
            "Удаление файлов выключенной автонастройки SOAX", "Удаление ключа API SOAX из защищённого хранилища",
        ]
        self.assertEqual(order, sorted(order, key=names.index))

        def choice(answer: dict, live_present: bool, managed: bool = True) -> str:
            return self.facts("Вход sing-box после выключения SOAX", {
                "entry_soax_auto_choice_answer": answer, "entry_soax_auto_live_present": live_present,
                "entry_soax_auto_stale": {"stat": {"exists": managed}},
            })["entry_soax_auto_login_choice"]

        # re-review 5, S7: сессию, заданную вручную (автонастройка здесь не стояла),
        # роль не трогает - ни проверки, ни отказа: вход как без автонастройки.
        self.assertIn("entry_soax_auto_stale.stat.exists | default(false) | bool", temporary["when"])
        for login in ("refuse", "keep", "legacy"):
            self.assertEqual(choice({"login": login}, True, managed=False), "legacy")

        self.assertEqual(choice({}, False), "legacy")
        self.assertEqual(choice({"login": "refuse"}, False), "legacy", "нет действующего входа - менять нечего")
        for login in ("legacy", "keep", "refuse"):
            self.assertEqual(choice({"login": login}, True), login)
        self.assertEqual(choice({}, True), "keep", "программа не ответила - вход не меняется")
        self.assertEqual(choice({"login": "session"}, True), "keep")

    def test_disable_with_runtime_secrets_needs_an_open_store(self) -> None:
        tasks = self.tasks()
        task = next(task for task in tasks
                    if task["name"] == "Проверка, что защищённое хранилище ENTRY открыто для выключения SOAX")
        self.assertEqual(task["ansible.builtin.assert"]["that"],
                         ["entry_soax_auto_stale_unlocked.stat.exists | default(false) | bool"])
        env = self.env()

        def applies(**variables: object) -> bool:
            values = {"entry_soax_auto_active": False, "runtime_secrets_enabled": True, **variables}
            return all(env.from_string("{{ (" + condition + ") | bool }}").render(**values) == "True"
                       for condition in task["when"])

        present = {"stat": {"exists": True}}
        absent = {"stat": {"exists": False}}
        link = {"stat": {"exists": False, "islnk": True}}
        self.assertTrue(applies(entry_soax_auto_stale_secretctl=present, entry_soax_auto_stale=present,
                                entry_soax_auto_stale_secret_dir=absent))
        self.assertTrue(applies(entry_soax_auto_stale_secretctl=present, entry_soax_auto_stale=absent,
                                entry_soax_auto_stale_secret_dir=link), "ссылка в закрытое хранилище")
        self.assertFalse(applies(entry_soax_auto_stale_secretctl=present, entry_soax_auto_stale=absent,
                                 entry_soax_auto_stale_secret_dir=absent), "автонастройки не было")
        self.assertFalse(applies(entry_soax_auto_stale_secretctl=absent, entry_soax_auto_stale=present,
                                 entry_soax_auto_stale_secret_dir=present))
        names = [task["name"] for task in tasks]
        self.assertLess(names.index(task["name"]), names.index("Удаление ключа API SOAX из защищённого хранилища"))

    def test_role_runs_before_sing_box_on_entry(self) -> None:
        for name in ("site.yml", "entry.yml"):
            with self.subTest(playbook=name):
                plays = yaml.safe_load((ROOT / "playbooks" / name).read_text(encoding="utf-8"))
                entry = next(play for play in plays if play.get("hosts") == "entry" and play.get("roles"))
                roles = [role["role"] if isinstance(role, dict) else role for role in entry["roles"]]
                self.assertIn("entry_soax_auto", roles)
                self.assertEqual(roles.index("entry_soax_auto") + 1, roles.index("sing_box"))
                for play in plays:
                    if play is entry:
                        continue
                    others = [role["role"] if isinstance(role, dict) else role for role in play.get("roles") or []]
                    self.assertNotIn("entry_soax_auto", others)


class RuntimeSecretsTests(unittest.TestCase):
    def test_key_directory_is_sealed_with_the_other_secrets(self) -> None:
        from test_runtime_secrets_config import render

        self.assertIn({"source": "/etc/kalimera-soax", "target": "soax-auto"}, render()["mappings"])
        self.assertEqual(role_defaults()["entry_soax_auto_secret_dir"], "/etc/kalimera-soax")
        self.assertTrue(yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
                        ["entry_soax_auto_key_path"].startswith("{{ entry_soax_auto_secret_dir }}/"))


import test_command_messages as commands  # noqa: E402


class RuProxySetTests(commands.CommandCase):
    tools = ("sing-box", "systemctl")
    # Если настоящего jq нет, его заменяет python - ровно для тех вызовов, что
    # делает ru-proxy-set: имя пользователя выхода ru-socks, новые настройки
    # sing-box и переопределение.
    FAKE_JQ = r'''#!/usr/bin/env python3
import json, sys
args, values, positional, null = sys.argv[1:], {}, [], False
index = 0
while index < len(args):
    item = args[index]
    if item == "-n":
        null = True
    elif item in ("--arg", "--argjson", "--rawfile"):
        name, value = args[index + 1], args[index + 2]
        index += 2
        values[name] = json.loads(value) if item == "--argjson" else open(value).read() if item == "--rawfile" else value
    elif item != "-r":
        positional.append(item)
    index += 1
if null:
    print(json.dumps({"server": values["h"], "server_port": values["p"],
                      "username": values.get("u", ""), "password": values.get("pw", "")}))
    sys.exit(0)
document = json.load(open(positional[1]))
outbound = next((item for item in document.get("outbounds", []) if item.get("tag") == "ru-socks"), None)
if "|=" in positional[0]:
    outbound.update(server=values["h"], server_port=values["p"])
    if "u" in values:
        outbound.update(username=values["u"], password=values["pw"])
    else:
        outbound.pop("username", None)
        outbound.pop("password", None)
    print(json.dumps(document))
else:
    print((outbound or {}).get("username") or "")
'''
    # Проверка возможностей SOCKS5: записывает режим UDP, как настоящая.
    FAKE_CAPABILITY = r'''#!/usr/bin/env bash
printf 'capability %s\n' "$*" >>STATE/calls.log
mode=""
while (( $# )); do
    [[ "$1" == --state ]] && mode="$2"
    shift
done
printf 'proxy\n' >"$mode"
'''

    def setUp(self) -> None:
        super().setUp()
        if shutil.which("jq") is None:
            jq = self.fakebin / "jq"
            jq.write_text(self.FAKE_JQ, encoding="utf-8")
            jq.chmod(0o755)
        self.capability = self.dir / "ru-proxy-capability"
        self.capability.write_text(self.FAKE_CAPABILITY.replace("STATE", str(self.dir)), encoding="utf-8")
        self.capability.chmod(0o755)
        self.override = self.dir / "override.json"

    def script(self, live_username: str = "", **variables: object) -> Path:
        self.config_path = self.dir / "config.json"
        document = {"outbounds": [{"type": "socks", "tag": "ru-socks", "server": "proxy.soax.com",
                                   "server_port": 1337, "username": live_username, "password": "x"}]}
        self.config_path.write_text(json.dumps(document) if live_username else "{}", encoding="utf-8")
        variables.setdefault("entry_ru_proxy_capability_path", str(self.capability))
        text = commands.render("ru-proxy-set.sh.j2", sing_box_runtime_override_path=str(self.override),
                               runtime_secrets_enabled=False, **variables)
        text = text.replace("/etc/sing-box/config.json", str(self.config_path))
        return self.install("ru-proxy-set", text.replace("/root/config-backups", str(self.dir / "backups")))

    def run_set(self, script: Path, *arguments: str, answers: str = "") -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PATH": f"{self.fakebin}{os.pathsep}{os.environ['PATH']}"}
        return subprocess.run([self.bash, str(script), *arguments], capture_output=True, text=True, env=env,
                              input=answers, timeout=60)

    def test_session_mode_asks_only_for_the_previous_login(self) -> None:
        script = self.script(f"stateful-{NAME}", entry_soax_auto_enabled=True, entry_ru_proxy_enabled=True)
        result = self.run_set(script)
        self.assertNotEqual(result.returncode, 0, "без ответов на вопросы ничего не сохраняется")
        self.assertIn("в ней\nостанется", result.stdout)
        self.assertIn("soax-auto rotate", result.stdout.replace("\n", " "))
        self.assertIn("--disable-soax-auto", result.stdout)
        self.assertNotIn("sudo", result.stdout + result.stderr)
        self.assertFalse(self.override.exists())
        # Сброс переопределения работает и в сессии.
        self.override.write_text("{}", encoding="utf-8")
        reset = self.run_set(script, "reset")
        self.assertEqual(reset.returncode, 0, reset.stderr)
        self.assertFalse(self.override.exists())

    def test_previous_login_is_saved_while_sing_box_stays_on_the_session(self) -> None:
        # Re-review 4, случай 4: прежний вход из переопределения со старым паролем
        # нельзя было исправить, не выходя из сессии (ru-proxy-set отказывал), а
        # --disable-soax-auto отказывал из-за него же. Теперь сохраняется только
        # переопределение; настройки sing-box, режим UDP и сторож не меняются.
        self.override.write_text(json.dumps({"server": "proxy.soax.com", "server_port": 5000,
                                             "username": "package-1-country-ru", "password": "OldPkgPass1"}),
                                 encoding="utf-8")
        script = self.script(f"stateful-{NAME}", entry_soax_auto_enabled=True, entry_ru_proxy_enabled=True)
        before = self.config_path.read_bytes()
        result = self.run_set(script, answers="proxy.soax.com\n5000\npackage-1-country-ru\nNewPkgPass2\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("sing-box остаётся в сессии SOAX", result.stdout)
        self.assertNotIn("NewPkgPass2", result.stdout + result.stderr)
        self.assertEqual(json.loads(self.override.read_text(encoding="utf-8")), {
            "server": "proxy.soax.com", "server_port": 5000, "username": "package-1-country-ru",
            "password": "NewPkgPass2"})
        self.assertEqual(stat.S_IMODE(self.override.stat().st_mode), 0o600)
        self.assertEqual(self.config_path.read_bytes(), before, "sing-box остаётся в сессии")
        self.assertTrue(self.called("sing-box check"))
        self.assertTrue(self.called("capability --config"), "новый вход проверен до сохранения")
        self.assertEqual(self.called("systemctl"), [], "sing-box и сторож не трогаются")
        # Проверка не прошла - переопределение не меняется.
        self.capability.write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
        failed = self.run_set(script, answers="proxy.soax.com\n5000\npackage-1-country-ru\nTypo\n")
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(json.loads(self.override.read_text(encoding="utf-8"))["password"], "NewPkgPass2")
        self.assertEqual(self.config_path.read_bytes(), before)

    def test_previous_login_can_be_fixed_while_the_session_is_not_confirmed(self) -> None:
        # Повод: автонастройка включена, но сессия не подтверждена и sing-box на
        # прежнем входе. Раньше ru-proxy-set отказывал, и починить прежний вход
        # можно было только через --disable-soax-auto.
        for live in ("package-111-country-ru", ""):
            with self.subTest(live=live):
                result = self.run_set(self.script(live, entry_soax_auto_enabled=True, entry_ru_proxy_enabled=True))
                self.assertNotIn("Включена автонастройка SOAX", result.stdout + result.stderr)

    def test_without_soax_auto_the_questions_are_asked(self) -> None:
        for variables in ({}, {"entry_soax_auto_enabled": False, "entry_ru_proxy_enabled": True},
                          {"entry_soax_auto_enabled": True, "entry_ru_proxy_enabled": False}):
            with self.subTest(variables=variables):
                result = self.run_set(self.script(f"stateful-{NAME}", **variables))
                self.assertNotIn("Включена автонастройка SOAX", result.stdout + result.stderr)


# --- Установщик ---

import test_standby_exit as standby  # noqa: E402

deploy = standby.deploy
read_vault = standby.read_vault


class InstallerTests(standby.InstallerCase):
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
        deploy.update_production_vault(
            self.production, self.vault_password,
            {"vault_proxy_username": "country-ru-network-mob", "vault_proxy_password": "OldProxyPass"},
        )
        self.fake = FakeSoax()
        self.clients: list[soax.SoaxApi] = []
        # Файл имени сессии на ENTRY: в тестах - во временном каталоге.
        self.name_file = self.root / "session-name"
        patcher = mock.patch.object(deploy, "SOAX_SESSION_NAME_FILE", self.name_file)
        patcher.start()
        self.addCleanup(patcher.stop)
        # Переопределение ru-proxy-set на ENTRY: в тестах - во временном каталоге (по умолчанию нет).
        self.override_file = self.root / "ru-proxy-override.json"
        patcher = mock.patch.object(deploy, "RU_PROXY_OVERRIDE_FILE", self.override_file)
        patcher.start()
        self.addCleanup(patcher.stop)

    def client(self, key: str, package_id: str = "") -> soax.SoaxApi:
        api = soax.SoaxApi(BASE, key, package_id, transport=self.fake.transport, sleep=lambda _s: None, max_calls=200)
        self.clients.append(api)
        return api

    def run_enable(self, answers: list[str], key: str = KEY,
                   hidden: list[str] | None = None) -> tuple[bool | None, str, BaseException | None]:
        out = io.StringIO()
        typed = iter(answers)
        secret = iter(hidden if hidden is not None else [key])
        stopped: BaseException | None = None
        result = None
        # Установщик загружает программу сам; здесь - тот же модуль, что у
        # подставного клиента, чтобы классы ошибок API совпадали.
        with mock.patch.object(deploy, "soax_program", return_value=soax), \
                mock.patch.object(deploy, "soax_api_client", side_effect=self.client), \
                mock.patch("builtins.input", side_effect=lambda _text="": next(typed)), \
                mock.patch.object(deploy.getpass, "getpass", side_effect=lambda _text="": next(secret)), \
                contextlib.redirect_stdout(out):
            try:
                result = deploy.enable_soax_auto(self.production, self.vault_password)
            except SystemExit as error:
                stopped = error
        return result, out.getvalue(), stopped

    def test_enable_writes_choices_and_the_key(self) -> None:
        self.fake.packages.append({"id": OTHER_PACKAGE, "name": "resi", "status": "active", "types": ["wifi"]})
        # Пакет 1; мобильные; регион 1 (msk); города 2, 1; операторы Зеленограда:
        # 2 (tele2); операторы Москвы: 1 2. Пароль пакета берётся из API без вопроса.
        result, text, stopped = self.run_enable(["1", "1", "1", "2 1", "2", "1 2"])
        self.assertIsNone(stopped, text)
        self.assertTrue(result)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertIs(entry_vars["entry_soax_auto_enabled"], True)
        self.assertEqual(entry_vars["entry_soax_auto_package_id"], PACKAGE)
        self.assertEqual(entry_vars["entry_soax_auto_network"], "mobile")
        self.assertEqual(entry_vars["entry_soax_auto_region"], "msk")
        # Операторы - свои у каждого города, из списка SOAX этого города.
        self.assertEqual(entry_vars["entry_soax_auto_cities"], [
            {"code": "zelenograd", "isps": ["tele2"]}, {"code": "moscow", "isps": ["mts", "beeline"]},
        ])
        self.assertEqual(entry_vars["entry_soax_auto_isps"], [])
        isp_queries = [item[2] for item in self.fake.requests if item[1].endswith("/isps")]
        self.assertEqual([query.get("city") for query in isp_queries], ["zelenograd", "moscow"])
        self.assertTrue(all(query.get("region") == "msk" for query in isp_queries))
        self.assertEqual(entry_vars["entry_soax_auto_labels"]["zelenograd"], "Зеленоград")
        self.assertRegex(entry_vars["entry_soax_auto_session_name"], r"^kw[a-z0-9]{10}$")
        self.assertEqual(entry_vars["entry_ru_proxy_expected_ip"], "")
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_soax_api_key"], KEY)
        # Пароль пакета - в своей переменной; прежний вход RU-прокси не меняется
        # (по нему sing-box работает до подтверждения сессии и после выключения).
        self.assertEqual(vault["vault_soax_auto_password"], PACKAGE_PASSWORD)
        self.assertEqual(vault["vault_proxy_password"], "OldProxyPass")
        self.assertEqual(vault["vault_proxy_username"], "country-ru-network-mob", "имя RU-прокси остаётся для выключения")
        self.assertIn("записывается в Vault отдельно", text)
        for secret in (KEY, PACKAGE_PASSWORD):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, self.entry_path.read_text(encoding="utf-8"))
        self.assertIn("ПОРЯДОК УРОВНЕЙ", text)
        self.assertIn("1 · регион Москва (msk), город Зеленоград (zelenograd), оператор Tele2 (tele2)", text)
        self.assertIn("3 · регион Москва (msk), город Москва (moscow), оператор МТС (mts)", text)
        self.assertIn("любой адрес в стране RU", text)
        self.assertIn("Проверка ожидаемого внешнего адреса RU-прокси снята", text)
        # Списки мест - того пакета, который выбран.
        self.assertTrue(all(PACKAGE in item[1] for item in self.fake.requests if "/locations/" in item[1]))

    def test_single_package_is_taken_and_enter_means_any(self) -> None:
        # Домашние подключения; любой регион; любой оператор. Прежде здесь был
        # отказ записать пароль пакета - и включение всё равно проходило, а SOAX
        # потом отклонял вход в сессию. Теперь пароль пакета пишется отдельно.
        result, text, stopped = self.run_enable(["2", "", ""])
        self.assertIsNone(stopped, text)
        self.assertIn("Пакет SOAX: mobile-ru", text)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual((entry_vars["entry_soax_auto_region"], entry_vars["entry_soax_auto_cities"],
                          entry_vars["entry_soax_auto_isps"], entry_vars["entry_soax_auto_network"]),
                         ("", [], [], "wifi"))
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_proxy_password"], "OldProxyPass")
        self.assertEqual(vault["vault_soax_auto_password"], PACKAGE_PASSWORD)
        self.assertNotIn("SOAX будет отклонять подключение", text)

    def test_changed_package_password_needs_consent_and_refusal_stops(self) -> None:
        deploy.update_production_vault(self.production, self.vault_password,
                                       {"vault_soax_auto_password": "OldSessionPass"})
        before = (self.entry_path.read_bytes(), self.vault_path.read_bytes())
        _result, text, stopped = self.run_enable(["n"])
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("не совпадает с паролем для сессии", text)
        self.assertIn("Автонастройка SOAX не включена", str(stopped.code))
        self.assertEqual((self.entry_path.read_bytes(), self.vault_path.read_bytes()), before)
        self.assertNotIn("vault_soax_api_key", read_vault(self.vault_path))
        result, text, stopped = self.run_enable(["y", "1", "1", "", ""])
        self.assertIsNone(stopped, text)
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_soax_auto_password"], PACKAGE_PASSWORD)
        self.assertEqual(vault["vault_proxy_password"], "OldProxyPass")
        for secret in (PACKAGE_PASSWORD, "OldSessionPass"):
            self.assertNotIn(secret, text)

    def without_password_in_the_api(self) -> None:
        original = self.fake.route

        def route(method, path, query, body):
            status, answer = original(method, path, query, body)
            if method == "GET" and path == f"/proxy/packages/{PACKAGE}":
                answer = {key: value for key, value in answer.items() if key != "password"}
            return status, answer

        self.fake.route = route

    def test_without_a_password_in_the_api_it_is_asked_hidden(self) -> None:
        # Повод: без поля password в ответе API сравнивать было не с чем, и
        # включение шло молча с паролем, который SOAX мог не принять.
        self.without_password_in_the_api()
        result, text, stopped = self.run_enable(["1", "1", "", ""], hidden=[KEY, "TypedPkgPass1"])
        self.assertIsNone(stopped, text)
        self.assertEqual(read_vault(self.vault_path)["vault_soax_auto_password"], "TypedPkgPass1")
        self.assertIn("API SOAX не вернул пароль пакета", text)
        self.assertIn("проверит deploy", text)
        self.assertNotIn("TypedPkgPass1", text)
        # Enter - сохранённый пароль для сессии.
        result, text, stopped = self.run_enable(["1", "1", "", ""], hidden=[KEY, ""])
        self.assertIsNone(stopped, text)
        self.assertEqual(read_vault(self.vault_path)["vault_soax_auto_password"], "TypedPkgPass1")

    def test_enter_without_a_saved_session_password_takes_the_proxy_password(self) -> None:
        self.without_password_in_the_api()
        result, text, stopped = self.run_enable(["1", "1", "", ""], hidden=[KEY, ""])
        self.assertIsNone(stopped, text)
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_soax_auto_password"], "OldProxyPass")
        self.assertEqual(vault["vault_proxy_password"], "OldProxyPass")

    def test_typed_password_is_not_offered_to_the_previous_login(self) -> None:
        # re-review 5, S6: пароль, введённый вручную или взятый по Enter, никто не
        # проверял - прежнему (рабочему) входу RU-прокси он не предлагается.
        self.without_password_in_the_api()
        deploy.update_production_vault(self.production, self.vault_password, {
            "vault_proxy_username": f"package-{PACKAGE}-country-ru", "vault_soax_auto_password": "OldSaved0",
        })
        result, text, stopped = self.run_enable(["1", "1", "", ""], hidden=[KEY, ""])
        self.assertIsNone(stopped, text)
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_soax_auto_password"], "OldSaved0")
        self.assertEqual(vault["vault_proxy_password"], "OldProxyPass")
        self.assertNotIn("OldSaved0", text)

    def test_password_that_cannot_log_in_is_refused(self) -> None:
        self.without_password_in_the_api()
        deploy.update_production_vault(self.production, self.vault_password, {"vault_proxy_password": ""})
        for typed in ("two words", ""):
            with self.subTest(typed=typed):
                before = self.entry_path.read_bytes()
                _result, text, stopped = self.run_enable([], hidden=[KEY, typed])
                self.assertIsInstance(stopped, SystemExit)
                self.assertIn("одна строка без пробелов", str(stopped.code))
                self.assertNotIn("two words", text + str(stopped.code))
                self.assertEqual(self.entry_path.read_bytes(), before)
                self.assertNotIn("vault_soax_auto_password", read_vault(self.vault_path))

    def test_key_scopes_in_other_shapes(self) -> None:
        original = self.fake.route

        def answer_scopes(value: object) -> None:
            def route(method, path, query, body):
                status, answer = original(method, path, query, body)
                if path == "/api-keys/me":
                    answer = dict(answer)
                    if value is KeyError:
                        answer.pop("scopes")
                    else:
                        answer["scopes"] = value
                return status, answer

            self.fake.route = route

        for value in ("proxy:packages:read proxy:packages:write,proxy:analytics:read",
                      [{"name": "proxy:packages:read"}, {"scope": "proxy:packages:write"}]):
            with self.subTest(value=value):
                answer_scopes(value)
                _result, text, stopped = self.run_enable(["1", "1", "", ""])
                self.assertIsNone(stopped, text)
        for value in (KeyError, None, [1, 2], [{"id": "x"}], {"read": True}):
            with self.subTest(value=value):
                answer_scopes(value)
                _result, _text, stopped = self.run_enable([])
                self.assertIsInstance(stopped, SystemExit)
                self.assertIn("не сообщил права ключа", str(stopped.code))
                self.assertIn("--enable-soax-auto", str(stopped.code))
        self.assertEqual(deploy.soax_key_scopes({"scopes": []}), [])
        self.assertIsNone(deploy.soax_key_scopes(None))

    def test_invalid_numbers_are_asked_again(self) -> None:
        result, text, stopped = self.run_enable(["7", "1", "9", "1", "1 1 5", "1 2", "0", "0"])
        self.assertIsNone(stopped, text)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertEqual(entry_vars["entry_soax_auto_cities"],
                         [{"code": "moscow", "isps": []}, {"code": "zelenograd", "isps": []}])
        self.assertEqual(entry_vars["entry_soax_auto_isps"], [])
        self.assertIn("Введите номер", text)

    def test_saved_key_is_kept_on_enter(self) -> None:
        deploy.update_production_vault(self.production, self.vault_password, {"vault_soax_api_key": KEY})
        result, text, stopped = self.run_enable(["1", "1", "", ""], key="")
        self.assertIsNone(stopped, text)
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], KEY)

    def test_refused_without_the_ru_proxy(self) -> None:
        entry_vars = deploy.load_yaml(self.entry_path)
        entry_vars["entry_ru_proxy_enabled"] = False
        deploy.yaml_write(self.entry_path, entry_vars)
        before = self.entry_path.read_bytes()
        _result, _text, stopped = self.run_enable([])
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("--enable-ru-proxy --enable-soax-auto", str(stopped.code))
        self.assertEqual(self.entry_path.read_bytes(), before)
        self.assertEqual(self.fake.requests, [])

    def test_bad_key_and_refused_key(self) -> None:
        _result, _text, stopped = self.run_enable([], key="not-a-key")
        self.assertIn("s_live_", str(stopped.code))
        self.assertEqual(self.fake.requests, [])
        original = self.fake.route
        self.fake.route = lambda *_a: (401, {"detail": "Invalid API key"})
        _result, _text, stopped = self.run_enable([])
        self.assertIn("Invalid API key", str(stopped.code))
        self.assertNotIn(KEY, str(stopped.code))
        self.fake.route = original
        self.assertNotIn("vault_soax_api_key", read_vault(self.vault_path))

    def test_key_without_the_write_scope_is_refused(self) -> None:
        self.fake.scopes = ["proxy:packages:read", "proxy:analytics:read"]
        before = self.entry_path.read_bytes()
        _result, text, stopped = self.run_enable([])
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("proxy:packages:write", str(stopped.code))
        self.assertEqual(self.entry_path.read_bytes(), before)
        self.assertNotIn("vault_soax_api_key", read_vault(self.vault_path))
        # Без права чтения - тоже отказ, ещё до списка пакетов.
        self.fake.scopes = ["proxy:packages:write"]
        self.fake.requests.clear()
        _result, _text, stopped = self.run_enable([])
        self.assertIn("proxy:packages:read", str(stopped.code))
        self.assertEqual([item[1] for item in self.fake.requests], ["/api-keys/me"])

    def test_key_without_analytics_only_warns(self) -> None:
        self.fake.scopes = ["proxy:packages:read", "proxy:packages:write"]
        result, text, stopped = self.run_enable(["1", "1", "", ""])
        self.assertIsNone(stopped, text)
        self.assertTrue(result)
        self.assertIn("нет права proxy:analytics:read", text)

    def test_key_restricted_to_another_package_is_refused(self) -> None:
        self.fake.key_packages = [OTHER_PACKAGE]
        _result, _text, stopped = self.run_enable([])
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("ограничен другими пакетами", str(stopped.code))
        self.assertNotIn("vault_soax_api_key", read_vault(self.vault_path))

    def test_package_the_key_cannot_open_is_refused(self) -> None:
        original = self.fake.route

        def route(method, path, query, body):
            if method == "GET" and path == f"/proxy/packages/{PACKAGE}":
                return 404, {"detail": "Package not found"}
            return original(method, path, query, body)

        self.fake.route = route
        _result, _text, stopped = self.run_enable([])
        self.assertIsInstance(stopped, SystemExit)
        self.assertIn("не открывает пакет", str(stopped.code))
        self.assertIn("Package not found", str(stopped.code))

    def test_session_name_is_random_free_and_kept(self) -> None:
        # Первое случайное имя уже занято в пакете: берётся следующее.
        self.fake.sessions["00000000-0000-4000-8000-000000000099"] = {
            "id": "00000000-0000-4000-8000-000000000099", "name": "kwaaaaaaaaaa", "status": "enabled",
            "ruleset": {}, "placement_region": "eu",
        }
        letters = iter("a" * 10 + "b" * 10)
        with mock.patch.object(deploy.secrets, "choice", side_effect=lambda _alphabet: next(letters)):
            _result, text, stopped = self.run_enable(["1", "1", "", ""])
        self.assertIsNone(stopped, text)
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_session_name"], "kwbbbbbbbbbb")
        # Повторное включение имя не меняет.
        _result, text, stopped = self.run_enable(["1", "1", "", ""])
        self.assertIsNone(stopped, text)
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_session_name"], "kwbbbbbbbbbb")

    def test_rotated_package_password_is_offered_to_the_previous_login(self) -> None:
        # Повод (re-review 3): пароль пакета сменили, автонастройка записала новый
        # только для сессии, а запасной прежний вход остался со старым.
        deploy.update_production_vault(self.production, self.vault_password, {
            "vault_proxy_username": f"package-{PACKAGE}-country-ru", "vault_proxy_password": "OldPkgPass1",
            "vault_soax_auto_password": "OldPkgPass1",
        })
        # Согласие на новый пароль для сессии, затем Enter - и для прежнего входа (по умолчанию да).
        result, text, stopped = self.run_enable(["y", "", "1", "1", "", ""])
        self.assertIsNone(stopped, text)
        vault = read_vault(self.vault_path)
        self.assertEqual((vault["vault_soax_auto_password"], vault["vault_proxy_password"]),
                         (PACKAGE_PASSWORD, PACKAGE_PASSWORD))
        self.assertEqual(vault["vault_proxy_username"], f"package-{PACKAGE}-country-ru")
        self.assertIn("тот же пакет SOAX", text)
        self.assertNotIn(PACKAGE_PASSWORD, text)
        # Переопределения на ENTRY нет (установщик на ENTRY) - о нём ни слова.
        self.assertNotIn("ru-proxy-set", text)

    def test_rotation_offer_says_the_override_on_the_entry_still_wins(self) -> None:
        # Re-review 4, случай 4: предложение меняет только Vault, а прежним входом
        # служит переопределение ru-proxy-set со старым паролем.
        deploy.update_production_vault(self.production, self.vault_password, {
            "vault_proxy_username": f"package-{PACKAGE}-country-ru", "vault_proxy_password": "OldPkgPass1",
            "vault_soax_auto_password": "OldPkgPass1",
        })
        self.override_file.write_text(json.dumps({
            "server": "proxy.soax.com", "server_port": 5000, "username": f"package-{PACKAGE}-country-ru",
            "password": "OldPkgPass1"}), encoding="utf-8")
        result, text, stopped = self.run_enable(["y", "", "1", "1", "", ""])
        self.assertIsNone(stopped, text)
        flat = " ".join(text.split())
        for words in ("переопределение ru-proxy-set", "запись в Vault его не меняет", "ru-proxy-set reset",
                      "задайте нынешний: ru-proxy-set"):
            self.assertIn(words, flat)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], PACKAGE_PASSWORD)
        self.assertNotIn("OldPkgPass1", text)
        self.assertNotIn("sudo", text)

    def test_override_state_on_the_entry(self) -> None:
        state = deploy.ru_proxy_override_state
        self.assertEqual(state(self.production, {}), "none")
        self.override_file.write_text(json.dumps({"server": "proxy.soax.com", "server_port": 5000}), encoding="utf-8")
        self.assertEqual(state(self.production, {}), "soax")
        self.override_file.write_text(json.dumps({"server": "socks.example.net", "server_port": 1080}),
                                      encoding="utf-8")
        self.assertEqual(state(self.production, {}), "other")
        own = self.root / "own-override.json"
        self.assertEqual(state(self.production, {"sing_box_runtime_override_path": str(own)}), "none")
        self.override_file.write_text("not json", encoding="utf-8")
        self.assertEqual(state(self.production, {}), "")
        # Установщик не на ENTRY: файл чужой машины не читается - не узнать.
        hosts = deploy.load_yaml(self.hosts_path)
        hosts["all"]["children"]["entry"]["hosts"]["entry-managed"]["ansible_connection"] = "ssh"
        deploy.yaml_write(self.hosts_path, hosts)
        self.assertEqual(state(self.production, {}), "")
        with mock.patch.object(deploy, "prompt_bool", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            deploy.soax_legacy_password_update(
                "NewPkgPass2", {"vault_proxy_username": f"package-{PACKAGE}-country-ru",
                                "vault_proxy_password": "OldPkgPass1"},
                {"entry_proxy_server": "proxy.soax.com"}, PACKAGE, state(self.production, {}))
        self.assertIn("Если на ENTRY задано локальное переопределение ru-proxy-set", out.getvalue())

    def test_owner_may_keep_the_previous_login_password(self) -> None:
        deploy.update_production_vault(self.production, self.vault_password, {
            "vault_proxy_username": f"package-{PACKAGE}-country-ru-city-moscow", "vault_proxy_password": "OldPkgPass1",
        })
        result, text, stopped = self.run_enable(["n", "1", "1", "", ""])
        self.assertIsNone(stopped, text)
        vault = read_vault(self.vault_path)
        self.assertEqual((vault["vault_soax_auto_password"], vault["vault_proxy_password"]),
                         (PACKAGE_PASSWORD, "OldPkgPass1"))
        self.assertIn("--disable-soax-auto откажет", text)

    def test_previous_login_of_an_unknown_package_is_left_alone_and_said_so(self) -> None:
        # Имя без правил пакета, прежнего пароля для сессии нет: тот же ли пакет - не понять.
        result, text, stopped = self.run_enable(["1", "1", "", ""])
        self.assertIsNone(stopped, text)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], "OldProxyPass")
        self.assertIn("не может определить, тот же ли это пакет SOAX", text)
        # Имя с правилами другого пакета - тоже не трогается.
        deploy.update_production_vault(self.production, self.vault_password, {
            "vault_proxy_username": f"package-{OTHER_PACKAGE}-country-ru"})
        result, text, stopped = self.run_enable(["1", "1", "", ""])
        self.assertIsNone(stopped, text)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], "OldProxyPass")
        self.assertIn("пароль прежнего входа не изменён", text)

    def test_another_provider_is_never_touched(self) -> None:
        entry_vars = deploy.load_yaml(self.entry_path)
        entry_vars["entry_proxy_server"] = "socks.example.net"
        deploy.yaml_write(self.entry_path, entry_vars)
        deploy.update_production_vault(self.production, self.vault_password, {
            "vault_proxy_username": f"package-{PACKAGE}-country-ru"})
        result, text, stopped = self.run_enable(["1", "1", "", ""])
        self.assertIsNone(stopped, text)
        self.assertEqual(read_vault(self.vault_path)["vault_proxy_password"], "OldProxyPass")
        self.assertNotIn("прежнего входа", text)

    def test_enter_never_sends_another_providers_password_to_soax(self) -> None:
        # SEC: без пароля в ответе API Enter предлагал пароль RU-прокси, даже если
        # прежний вход - другой поставщик; этот пароль ушёл бы шлюзу SOAX.
        self.without_password_in_the_api()
        entry_vars = deploy.load_yaml(self.entry_path)
        entry_vars["entry_proxy_server"] = "socks.example.net"
        deploy.yaml_write(self.entry_path, entry_vars)
        _result, text, stopped = self.run_enable([], hidden=[KEY, ""])
        self.assertIsInstance(stopped, SystemExit)
        self.assertNotIn("Enter - пароль RU-прокси", text)
        self.assertNotIn("vault_soax_auto_password", read_vault(self.vault_path))
        for host, expected in (("proxy.soax.com", True), ("SOAX.com.", True), ("evilsoax.com", False),
                               ("soax.com.example.net", False), ("", False)):
            self.assertIs(deploy.soax_host(host), expected, host)

    def test_session_name_already_on_the_entry_is_reused(self) -> None:
        # LOW #4: inventory был собран вручную, роль уже создала имя на ENTRY.
        self.name_file.write_text("kwexisting01\n", encoding="utf-8")
        _result, text, stopped = self.run_enable(["1", "1", "", ""])
        self.assertIsNone(stopped, text)
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_soax_auto_session_name"], "kwexisting01")
        self.assertIn("взято с ENTRY", text)

    def test_session_name_file_is_read_only_on_the_entry_and_only_when_valid(self) -> None:
        self.name_file.write_text("kwexisting01\n", encoding="utf-8")
        self.assertEqual(deploy.soax_entry_session_name(self.production, {}), "kwexisting01")
        own = self.root / "own-name"
        own.write_text("myentry2\n", encoding="utf-8")
        self.assertEqual(deploy.soax_entry_session_name(
            self.production, {"entry_soax_auto_session_name_path": str(own)}), "myentry2")
        for broken in ("Bad Name\n", "", "x" * 17 + "\n"):
            self.name_file.write_text(broken, encoding="utf-8")
            self.assertEqual(deploy.soax_entry_session_name(self.production, {}), "", broken)
        self.name_file.unlink()
        self.assertEqual(deploy.soax_entry_session_name(self.production, {}), "")
        # Установщик не на ENTRY: файл чужой машины не читается.
        self.name_file.write_text("kwexisting01\n", encoding="utf-8")
        hosts = deploy.load_yaml(self.hosts_path)
        hosts["all"]["children"]["entry"]["hosts"]["entry-managed"]["ansible_connection"] = "ssh"
        deploy.yaml_write(self.hosts_path, hosts)
        self.assertEqual(deploy.soax_entry_session_name(self.production, {}), "")
        # Нечитаемый файл (не root) - тоже пустое имя, без ошибки.
        hosts["all"]["children"]["entry"]["hosts"]["entry-managed"]["ansible_connection"] = "local"
        deploy.yaml_write(self.hosts_path, hosts)
        self.assertEqual(deploy.soax_entry_session_name(self.production, {}), "kwexisting01")
        original = Path.read_text

        def read_text(path: Path, *args, **kwargs) -> str:
            if path == self.name_file:
                raise PermissionError("denied")
            return original(path, *args, **kwargs)

        with mock.patch.object(Path, "read_text", autospec=True, side_effect=read_text):
            self.assertEqual(deploy.soax_entry_session_name(self.production, {}), "")

    def test_disable_keeps_the_values(self) -> None:
        self.run_enable(["1", "1", "1", "1"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertTrue(deploy.disable_soax_auto(self.production))
            self.assertFalse(deploy.disable_soax_auto(self.production))
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertIs(entry_vars["entry_soax_auto_enabled"], False)
        self.assertEqual(entry_vars["entry_soax_auto_region"], "msk")
        self.assertEqual(read_vault(self.vault_path)["vault_soax_api_key"], KEY)
        self.assertIn("уже выключена", out.getvalue())


class SwitchTableTests(unittest.TestCase):
    def test_switches_are_registered_after_the_ru_proxy(self) -> None:
        order = [switch.flag for switch in deploy.FEATURE_SWITCHES]
        self.assertLess(order.index("--enable-ru-proxy"), order.index("--enable-soax-auto"))
        self.assertLess(order.index("--disable-soax-auto"), order.index("--disable-ru-proxy"))
        self.assertEqual(deploy.FEATURE_TITLES["soax-auto"], "автонастройка SOAX")

    def test_soax_auto_cannot_be_enabled_while_the_proxy_is_disabled(self) -> None:
        message = deploy.feature_switch_conflict(["--enable-soax-auto", "--disable-ru-proxy"])
        self.assertIn("--disable-ru-proxy и --enable-soax-auto нельзя указывать вместе", message)
        self.assertEqual(deploy.feature_switch_conflict(["--disable-soax-auto", "--disable-ru-proxy"]), "")
        self.assertEqual(deploy.feature_switch_conflict(["--enable-ru-proxy", "--enable-soax-auto"]), "")

    def test_installer_uses_the_client_of_the_program(self) -> None:
        self.assertEqual(deploy.SOAX_AUTO_PROGRAM, PROGRAM.resolve())
        api = deploy.soax_api_client(KEY, PACKAGE)
        self.assertEqual(type(api).__name__, "SoaxApi")
        self.assertEqual((api.base, api.package_id), (BASE, PACKAGE))
        self.assertNotIn(KEY, repr(api))

    def test_completion_messages(self) -> None:
        for flag in ("--enable-soax-auto", "--disable-soax-auto"):
            switch = next(item for item in deploy.FEATURE_SWITCHES if item.flag == flag)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertTrue(deploy.report_feature_completion([deploy.single_switch_arguments(switch)]))
            self.assertIn("каскад проверен", out.getvalue())
            self.assertIn("SOAX", out.getvalue())


import test_combined_flags as combined  # noqa: E402


class CombinedRunTests(combined.CombinedCase):
    def test_ru_proxy_and_soax_auto_in_one_run(self) -> None:
        fake = FakeSoax()

        def client(key: str, package_id: str = "") -> soax.SoaxApi:
            return soax.SoaxApi(BASE, key, package_id, transport=fake.transport, sleep=lambda _s: None, max_calls=200)

        answers = [
            # RU-прокси: адрес, порт, ожидаемый адрес, область.
            "proxy.soax.com", "1337", "", "1",
            # Автонастройка: тип сети, регион, города, операторы.
            "1", "1", "1", "1 2",
        ]
        hidden = ["country-ru-network-mob", "OldProxyPass", KEY]
        with mock.patch.object(deploy, "soax_program", return_value=soax), \
                mock.patch.object(deploy, "soax_api_client", side_effect=client):
            text = self.run_deploy("--enable-ru-proxy", "--enable-soax-auto", answers=answers, hidden=hidden)
        self.assertIsNone(self.stopped, self.errors + text)
        self.assertEqual(self.site_runs(), 1)
        entry_vars = deploy.load_yaml(self.entry_path)
        self.assertIs(entry_vars["entry_ru_proxy_enabled"], True)
        self.assertIs(entry_vars["entry_soax_auto_enabled"], True)
        self.assertEqual(entry_vars["entry_soax_auto_cities"], [{"code": "moscow", "isps": ["mts", "beeline"]}])
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_soax_api_key"], KEY)
        self.assertEqual(vault["vault_soax_auto_password"], PACKAGE_PASSWORD)
        self.assertEqual(vault["vault_proxy_password"], "OldProxyPass")
        self.assertIn("Автонастройка SOAX установлена, каскад проверен.", text)
        self.assertNotIn(KEY, text)
        # До последнего ответа inventory не менялся.
        self.assertTrue(all(self.untouched))

    def test_soax_auto_with_disabled_proxy_is_refused_before_questions(self) -> None:
        self.run_deploy("--enable-soax-auto", "--disable-ru-proxy")
        self.assertIsInstance(self.stopped, SystemExit)
        self.assertEqual(self.stopped.code, 2)
        self.assertEqual(self.events, [])
        self.assertIn("работает только с RU-прокси", self.errors)


if __name__ == "__main__":
    unittest.main()
