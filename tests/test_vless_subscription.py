"""Подписка внутри туннеля и свой список «напрямую» устройства: vless-user на FRONT.

Требование владельца: править список «напрямую» одной командой, без повторного
импорта профиля в телефон, раздельно по устройствам, и так, чтобы приложение не
делилось между путями. Подписка при этом не должна быть доступна из интернета: в
ней лежит весь профиль устройства.

Поэтому файл подписки отдаёт только сервер nginx на 127.0.0.1, куда Xray FRONT
заворачивает запросы к своему домену, пришедшие через туннель; открытый сервер
о подписке не знает. Прежняя открытая HTTP-подписка (front_subscription_enabled)
остаётся запрещённой. Здесь проверяются ссылка и файлы подписки, правило
профиля, свои правки устройства, запомненные резервы, шаблоны Xray и nginx и
задачи роли. С переменной KALIMERA_TEST_XRAY профили и конфигурацию сервера
проверяет настоящий Xray: xray run -test.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
import uuid
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import test_front_site as site  # noqa: E402
import test_front_xhttp_uplink as uplink  # noqa: E402
import test_vless_client_direct as direct  # noqa: E402

ROOT = Path(__file__).parents[1]
ORIGIN = "origin.example.invalid"
PHONE, TABLET = direct.USERS
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
# Флаг Микронезии (код FM, front_vless_profile_flag): значок сервера в Happ.
FLAG = "\U0001F1EB\U0001F1F2"
# Флаг Гонконга (код HK, front_vless_bucket_profile_flag): значок профилей канала через бакет.
BUCKET_FLAG = "\U0001F1ED\U0001F1F0"
APPS ={"vk": ["vk.com", "userapi.com", "okcdn.ru"], "yandex": ["yandex.ru", "yandex.net"]}


def settings(**overrides: object) -> dict:
    values = {"front_origin_domain": ORIGIN, "front_tunnel_subscription_active": True}
    values.update(overrides)
    return uplink.client_settings(**values)


def document(**extra: object) -> dict:
    value = direct.document()
    value["apps"] = json.loads(json.dumps(APPS))
    value.update(extra)
    return value


class Case(direct.Case):
    def setUp(self) -> None:
        super().setUp()
        self.settings = settings()
        self.sub = self.root / "subscription"
        self.opened = self.root / "subscription-open"
        self.watched: list = []
        self.ns.update(
            DEVICE_DIRECT_FILE=self.root / "vless-direct.json", RESERVES_FILE=self.root / "vless-reserves.json",
            SUBSCRIPTION_TOKENS_FILE=self.root / "vless-subscriptions.json", SUBSCRIPTION_DIR=self.sub,
            SUBSCRIPTION_OPEN_DIR=self.opened, EXPORT_DIR=self.root / "exports",
            subscription_owner=lambda: (os.getuid(), os.getgid()),
            watch_windows=self.watched.append, SUBSCRIPTION_GATE=sys.executable,
        )
        self.users = [dict(PHONE), dict(TABLET)]

    def call(self, function: str, *arguments: object) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "plain"}):
            try:
                code = self.ns[function](*arguments)
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def receive_list(self, raw: dict | None = None) -> str:
        data = json.dumps(raw if raw is not None else document()).encode("utf-8")
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(data))), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.ns["receive_client_direct"](self.users, seal=False, settings=self.settings)
        return out.getvalue()

    def link(self, record: dict = PHONE, new: bool = False, off: bool = False, open_hours: int | None = None,
             close: bool = False) -> tuple[int, str, str]:
        return self.call("command_subscription", record, self.users, self.settings, new, off, open_hours, close)

    def window(self, token: str) -> dict:
        return json.loads((self.opened / f"{token}.state").read_text(encoding="utf-8"))

    def open_files(self) -> list:
        """Имена в каталоге открытых ссылок; пустой каталог уборка убирает."""
        return sorted(path.name for path in self.opened.iterdir()) if self.opened.is_dir() else []

    def set_window(self, token: str, **changes: object) -> None:
        state = self.window(token)
        state.update(changes)
        (self.opened / f"{token}.state").write_text(json.dumps(state), encoding="utf-8")

    def token(self, record: dict = PHONE) -> str:
        code, out, err = self.link(record)
        self.assertEqual(code, 0, err)
        prefix = f"https://{ORIGIN}/"
        self.assertTrue(out.startswith(prefix), out)
        return out.strip()[len(prefix):]

    def profiles(self, token: str) -> list:
        return json.loads((self.sub / token).read_text(encoding="utf-8"))

    def device(self, action: str, *values: str, record: dict = PHONE) -> tuple[int, str, str]:
        return self.call("command_direct", record, self.users, self.settings, action, list(values))

    def direct_rules(self, profile: dict) -> list:
        return [rule for rule in profile["routing"]["rules"] if rule.get("outboundTag") == "direct"]

    def direct_names(self, profile: dict) -> set:
        return {name for rule in self.direct_rules(profile) for name in rule["domain"]}

    def kept_names(self, profile: dict) -> set:
        """Домены правил «оставить на каскаде» (без первого правила подписки)."""
        rules = profile["routing"]["rules"]
        return {name for rule in rules[1:-1] if "domain" in rule and rule.get("outboundTag") != "direct"
                for name in rule["domain"]}


class SettingsTests(unittest.TestCase):
    def test_subscription_needs_the_switch_and_the_domain(self) -> None:
        self.assertEqual(settings()["subscription"], {"enabled": True, "domain": ORIGIN})
        self.assertFalse(settings(front_tunnel_subscription_active=False)["subscription"]["enabled"])
        # Значения роли по умолчанию в тестах не вычисляются: без явного true выключено.
        self.assertFalse(uplink.client_settings(front_origin_domain=ORIGIN)["subscription"]["enabled"])
        self.assertIsNone(direct.manager()["subscription_domain"](settings(front_origin_domain="")))
        # Само выражение роли: FRONT включён, выключатель включён, домен задан.
        import jinja2

        expression = uplink.load_defaults()["front_tunnel_subscription_active"]
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701
        env.filters["bool"] = lambda value: str(value).strip().lower() in {"true", "yes", "on", "1"}

        def active(**variables: object) -> str:
            values = {"front_relay_enabled": True, "front_tunnel_subscription_enabled": True,
                      "front_origin_domain": ORIGIN}
            values.update(variables)
            return env.from_string(expression).render(**values).strip()

        self.assertEqual(active(), "True")
        self.assertEqual(active(front_relay_enabled=False), "False")
        self.assertEqual(active(front_tunnel_subscription_enabled=False), "False")
        self.assertEqual(active(front_origin_domain=""), "False")

    def test_old_public_subscription_stays_forbidden(self) -> None:
        # Прежняя подписка отдавала файл с открытого сервера и была защищена
        # только секретностью адреса: её выключатель остаётся false, роль
        # отказывает при true, установщик пишет false.
        defaults = uplink.load_defaults()
        self.assertIs(defaults["front_subscription_enabled"], False)
        self.assertIs(defaults["front_tunnel_subscription_enabled"], True)
        tasks = (ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8")
        self.assertIn("not (front_subscription_enabled | default(false) | bool)", tasks)
        installer = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn('"front_subscription_enabled": False', installer)


class LinkTests(Case):
    def test_link_is_issued_once_and_names_the_file(self) -> None:
        self.receive_list()
        token = self.token()
        self.assertRegex(token, TOKEN_RE)
        self.assertEqual([path.name for path in self.sub.iterdir()], [token])
        # Повтор отдаёт ту же ссылку: приложению её менять не нужно.
        self.assertEqual(self.token(), token)
        stored = json.loads((self.root / "vless-subscriptions.json").read_text(encoding="utf-8"))
        self.assertEqual(stored, {"schema": 1, "tokens": {"phone": token}})
        # Другое устройство получает свой ключ и свой файл.
        other = self.token(TABLET)
        self.assertNotEqual(other, token)
        self.assertEqual(self.profiles(other)[0]["outbounds"][0]["settings"]["id"], TABLET["id"])
        self.assertEqual(self.profiles(token)[0]["outbounds"][0]["settings"]["id"], PHONE["id"])

    def test_plain_notes_name_the_profiles_of_the_subscription(self) -> None:
        self.receive_list()
        code, _out, err = self.link()
        self.assertEqual(code, 0)
        self.assertIn("В подписке профили: Kalimera-FRONT-MAIN. В них всегда нынешнее состояние устройства", err)
        self.ns["remember_reserves"]("phone", [self.reserve()])
        _code, _out, err = self.link()
        self.assertIn("В подписке профили: Kalimera-FRONT-AUTO, Kalimera-FRONT-MAIN, Kalimera-FRONT-RESERVE.", err)

    def test_link_explains_that_it_opens_only_through_the_tunnel(self) -> None:
        _code, out, err = self.link()
        self.assertEqual(len(out.splitlines()), 1)
        self.assertIn("только запросу, который пришёл через туннель", err)
        self.assertIn("404", err)
        # Ключ ссылки в пояснения не попадает: их можно показать на экране.
        self.assertNotIn(out.strip().rsplit("/", 1)[1], err)

    def test_new_link_replaces_and_off_revokes(self) -> None:
        old = self.token()
        code, out, err = self.link(new=True)
        self.assertEqual(code, 0, err)
        new = out.strip().rsplit("/", 1)[1]
        self.assertNotEqual(new, old)
        self.assertIn("Прежняя ссылка больше не отвечает", err)
        self.assertEqual([path.name for path in self.sub.iterdir()], [new])
        code, out, err = self.link(off=True)
        self.assertEqual((code, out), (0, ""))
        self.assertIn("отозвана", err)
        self.assertEqual(list(self.sub.iterdir()), [])
        self.assertEqual(self.ns["load_tokens"](), {})

    def test_link_is_refused_without_the_feature_or_for_a_disabled_mode(self) -> None:
        self.settings = settings(front_tunnel_subscription_active=False)
        code, out, err = self.link()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("front_tunnel_subscription_enabled", err)
        self.settings = settings(front_access_modes=["direct"])
        code, out, err = self.link()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("выключен на FRONT", err)
        self.assertFalse(self.sub.exists())

    def test_disabling_the_feature_removes_the_files(self) -> None:
        token = self.token()
        self.assertTrue((self.sub / token).exists())
        self.assertEqual(self.ns["refresh_subscriptions"](self.users, settings(front_tunnel_subscription_active=False)), 0)
        self.assertEqual(list(self.sub.iterdir()), [])

    def test_refresh_removes_only_key_shaped_files(self) -> None:
        token = self.token()
        stray = self.sub / ("A" * 43)
        stray.write_text("[]", encoding="utf-8")
        note = self.sub / "README"
        note.write_text("чужой файл", encoding="utf-8")
        self.assertEqual(self.ns["refresh_subscriptions"](self.users, self.settings), 1)
        self.assertEqual(sorted(path.name for path in self.sub.iterdir()), sorted([token, "README"]))

    def test_deleted_user_loses_link_edits_and_reserves(self) -> None:
        self.receive_list()
        token = self.token()
        self.device("add", "example.org")
        self.ns["remember_reserves"]("phone", [self.reserve()])
        self.call("forget_device", "phone", [dict(TABLET)], self.settings)
        self.assertFalse((self.sub / token).exists())
        self.assertEqual(self.ns["load_tokens"](), {})
        self.assertEqual(self.ns["load_device_direct"](), {})
        self.assertEqual(self.ns["load_stored_reserves"](), {})


class OpenLinkTests(Case):
    """Одноразовое открытие ссылки: устройство без профиля забирает первый профиль
    напрямую, а дальше обновляет подписку по той же ссылке через туннель."""

    def setUp(self) -> None:
        super().setUp()
        self.receive_list()
        self.key = self.token()

    def test_open_keeps_the_link_and_puts_a_copy_for_the_public_server(self) -> None:
        self.assertFalse(self.opened.exists())
        before = int(self.ns["time"].time())
        code, out, err = self.link(open_hours=1)
        self.assertEqual(code, 0, err)
        # Ссылка та же: после закрытия приложение обновляет подписку по ней же.
        self.assertEqual(out.strip(), f"https://{ORIGIN}/{self.key}")
        self.assertIn("ОДНОГО скачивания", err)
        self.assertIn("через CDN первый профиль не забирается", err)
        self.assertNotIn(self.key, err)
        self.assertEqual((self.opened / self.key).read_bytes(), (self.sub / self.key).read_bytes())
        state = self.window(self.key)
        self.assertEqual((state["used_at"], state["address"]), (None, None))
        self.assertTrue(before + 3600 <= state["expires"] <= before + 3605)
        # Ежеминутная уборка запущена: копия профиля не лежит дольше ссылки.
        self.assertEqual(self.watched, [True])
        self.assertEqual(self.ns["open_windows"](self.ns["load_tokens"]()), {"phone": state["expires"]})
        # Ссылки других устройств не открываются.
        other = self.token(TABLET)
        self.assertFalse((self.opened / other).exists())
        _code, _out, err = self.link()
        self.assertIn("Сейчас ссылка открыта и для запроса из интернета", err)

    def test_hours_are_limited(self) -> None:
        for hours in (0, -1, 25):
            with self.subTest(hours=hours):
                code, out, err = self.link(open_hours=hours)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("от 1 до 24", err)
        self.assertFalse(self.opened.exists())
        self.assertEqual(self.watched, [])
        code, _out, _err = self.link(open_hours=24)
        self.assertEqual(code, 0)
        self.assertGreater(self.window(self.key)["expires"], int(self.ns["time"].time()) + 24 * 3600 - 5)

    def test_open_needs_the_gatekeeper_installed_by_the_full_deploy(self) -> None:
        # Точечное обновление ставит vless-user без привратника и без блока nginx:
        # ссылка числилась бы открытой, а сервер отвечал бы 404.
        self.ns["SUBSCRIPTION_GATE"] = str(self.root / "no-gate")
        code, out, err = self.link(open_hours=1)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("kalimera-deploy --resume", err)
        self.assertFalse(self.opened.exists())
        self.assertEqual(self.link()[0], 0, "обычная ссылка выдаётся и без привратника")

    def test_reopening_never_erases_the_record_of_a_download(self) -> None:
        # Отметка о скачивании - единственный след того, что ссылку забрал кто-то
        # другой. Раньше повторное --open (его советовала сама команда) стирало её.
        now = int(self.ns["time"].time())
        self.link(open_hours=1)
        self.set_window(self.key, used_at=now - 500, address="198.51.100.77", closed=True)
        code, out, err = self.link(open_hours=1)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("с адреса 198.51.100.77", err)
        self.assertIn("--close, затем --open", err)
        self.assertIn("--new --open", err)
        self.assertEqual(self.window(self.key)["address"], "198.51.100.77", "отметка цела")
        # Пока запас после первого скачивания идёт, правило то же.
        self.set_window(self.key, used_at=now - 5, closed=False)
        self.assertEqual(self.link(open_hours=1)[0], 2)
        # --close показывает отметку в последний раз и убирает её: это подтверждение владельца.
        code, _out, err = self.link(close=True)
        self.assertEqual(code, 0)
        self.assertIn("с адреса 198.51.100.77", err)
        self.assertEqual(self.open_files(), [])
        self.assertEqual(self.link(open_hours=1)[0], 0)
        # Замена ссылки открывается сразу: у новой ссылки отметки нет.
        self.set_window(self.key, used_at=now - 500, address="198.51.100.77")
        code, out, _err = self.link(new=True, open_hours=1)
        self.assertEqual(code, 0)
        fresh = out.strip().rsplit("/", 1)[1]
        self.assertNotEqual(fresh, self.key)
        self.assertEqual(self.open_files(), sorted([fresh, f"{fresh}.state"]))

    def test_sweep_timer_runs_only_while_links_are_open(self) -> None:
        self.link(open_hours=1)
        self.assertEqual(self.watched, [True])
        self.ns["refresh_subscriptions"](self.users, self.settings)
        self.assertEqual(self.watched, [True], "пока ссылка открыта, таймер не трогается")
        self.link(close=True)
        self.ns["refresh_subscriptions"](self.users, self.settings)
        self.assertEqual(self.watched[-1], False)
        # Отметка о скачивании держит уборку до срока: по сроку её убирает она же.
        self.link(open_hours=1)
        self.set_window(self.key, used_at=1, address="203.0.113.5")
        before = len(self.watched)
        self.ns["refresh_subscriptions"](self.users, self.settings)
        self.assertEqual(len(self.watched), before)
        self.set_window(self.key, expires=1)
        self.ns["refresh_subscriptions"](self.users, self.settings)
        self.assertEqual(self.watched[-1], False)

    def test_close_and_new_and_off_close_the_link_at_once(self) -> None:
        self.link(open_hours=1)
        code, _out, err = self.link(close=True)
        self.assertEqual(code, 0)
        self.assertIn("закрыта", err)
        self.assertEqual(self.open_files(), [])
        self.assertIn("и так не открывается", self.link(close=True)[2])
        self.assertTrue((self.sub / self.key).exists(), "закрытие не отзывает подписку через туннель")
        self.link(open_hours=1)
        _code, out, _err = self.link(new=True)
        fresh = out.strip().rsplit("/", 1)[1]
        self.assertNotEqual(fresh, self.key)
        self.assertEqual(self.open_files(), [], "прежняя открытая ссылка закрыта вместе с заменой")
        self.link(open_hours=1)
        self.assertTrue((self.opened / fresh).exists())
        self.link(off=True)
        self.assertEqual(self.open_files(), [])

    def test_expired_and_used_links_lose_their_copy(self) -> None:
        refresh = self.ns["refresh_subscriptions"]
        now = int(self.ns["time"].time())
        self.link(open_hours=2)
        # Скачана, запас после первого скачивания ещё идёт: копия на месте.
        self.set_window(self.key, used_at=now - 10, address="203.0.113.5")
        refresh(self.users, self.settings)
        self.assertTrue((self.opened / self.key).exists())
        # Запас кончился: копия убрана, отметка о скачивании остаётся до срока.
        self.set_window(self.key, used_at=now - self.ns["SUBSCRIPTION_OPEN_GRACE"] - 5)
        refresh(self.users, self.settings)
        self.assertFalse((self.opened / self.key).exists())
        self.assertEqual(self.window(self.key)["address"], "203.0.113.5")
        self.assertEqual(self.ns["open_windows"](self.ns["load_tokens"]()), {})
        _code, _out, err = self.link()
        self.assertIn("с адреса 203.0.113.5", err)
        self.assertIn("Если это не ваше устройство", err)
        # Срок вышел: убирается и отметка.
        self.set_window(self.key, expires=now - 1)
        refresh(self.users, self.settings)
        self.assertEqual(self.open_files(), [])
        # Привратник закрыл ссылку (запрос с другого адреса): копия убирается.
        self.link(open_hours=1)
        self.set_window(self.key, used_at=now, address="203.0.113.5", closed=True)
        refresh(self.users, self.settings)
        self.assertFalse((self.opened / self.key).exists())
        self.link(close=True)
        # Срок вышел без скачивания: ничего не остаётся.
        self.link(open_hours=1)
        self.set_window(self.key, expires=now - 1)
        refresh(self.users, self.settings)
        self.assertEqual(self.open_files(), [])

    def test_open_copy_follows_the_profile_and_foreign_files_stay(self) -> None:
        self.link(open_hours=1)
        note = self.opened / "README"
        note.write_text("чужой файл", encoding="utf-8")
        self.device("add", "example.org")
        copy = json.loads((self.opened / self.key).read_text(encoding="utf-8"))
        self.assertIn("domain:example.org", self.direct_names(copy[0]))
        self.assertEqual((self.opened / self.key).read_bytes(), (self.sub / self.key).read_bytes())
        self.assertTrue(note.exists())
        # Подписку выключили: копии открытых ссылок исчезают вместе с файлами.
        self.ns["refresh_subscriptions"](self.users, settings(front_tunnel_subscription_active=False))
        self.assertEqual(self.open_files(), ["README"])

    def test_list_shows_the_open_link(self) -> None:
        self.link(open_hours=1)
        ui = self.ns["KalimeraUi"](stream=io.StringIO(), fancy=True, width=200)
        screen = "\n".join(self.ns["list_screen"](
            ui, self.users, self.settings, self.ns["load_client_direct"](), {}, {"phone"},
            {}, self.ns["open_windows"](self.ns["load_tokens"]())))
        self.assertIn("ссылка открыта до", screen)
        self.assertIn("--open", screen)


class GateTests(unittest.TestCase):
    """Привратник одноразовых ссылок: один адрес до срока, любой сбой - отказ."""

    TEMPLATE = ROOT / "roles/front/templates/kalimera-front-subscription-gate.py.j2"
    KEY = "k" * 43

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ns: dict = {"__name__": "gate_under_test"}
        exec(compile(uplink.render(self.TEMPLATE, uplink.context()), "gate", "exec"), self.ns)
        self.ns["OPEN_DIR"] = self.root
        self.now = 1_800_000_000

    def state(self, **values: object) -> None:
        state = {"expires": self.now + 3600, "used_at": None, "address": None}
        state.update(values)
        (self.root / f"{self.KEY}.state").write_text(json.dumps(state), encoding="utf-8")

    def stored(self) -> dict:
        return json.loads((self.root / f"{self.KEY}.state").read_text(encoding="utf-8"))

    def ask(self, address: str = "203.0.113.5", shift: int = 0, path: str | None = None) -> bool:
        return self.ns["allowed"](path if path is not None else f"/{self.KEY}", {"x-real-ip": address}, self.now + shift)

    def test_first_address_gets_the_file_and_is_recorded(self) -> None:
        self.state()
        self.assertTrue(self.ask())
        self.assertEqual((self.stored()["used_at"], self.stored()["address"]), (self.now, "203.0.113.5"))
        # Повтор с того же адреса в пределах запаса отметку не меняет.
        self.assertTrue(self.ask(shift=self.ns["GRACE_SECONDS"]))
        self.assertEqual(self.stored()["used_at"], self.now)
        self.assertNotIn("closed", self.stored())

    def test_another_address_closes_the_link_for_everyone(self) -> None:
        self.state()
        self.assertTrue(self.ask())
        self.assertFalse(self.ask("203.0.113.9", shift=5))
        self.assertIs(self.stored()["closed"], True)
        self.assertFalse(self.ask(shift=6), "после чужого запроса закрыта и для первого адреса")
        # Адрес первого скачивания в отметке остаётся: владелец его увидит.
        self.assertEqual(self.stored()["address"], "203.0.113.5")

    def test_grace_and_expiry_end_the_link(self) -> None:
        self.state()
        self.assertTrue(self.ask())
        self.assertFalse(self.ask(shift=self.ns["GRACE_SECONDS"] + 1))
        self.assertFalse(self.ask(shift=1), "закрытая ссылка не открывается снова")
        self.state(expires=self.now)
        self.assertFalse(self.ask())
        self.state(expires=self.now + 1)
        self.assertTrue(self.ask())
        self.state(used_at=self.now + 50, address="203.0.113.5")
        self.assertFalse(self.ask(), "время первого скачивания в будущем - отказ")

    def test_anything_unexpected_is_refused(self) -> None:
        self.assertFalse(self.ask(), "нет отметки")
        self.state()
        for path in ("", "/", f"/{self.KEY}?x=1", f"/{self.KEY}.state", f"/../{self.KEY}", f"/{'k' * 42}", f"//{self.KEY}"):
            with self.subTest(path=path):
                self.assertFalse(self.ask(path=path))
        for address in ("", "not an address", "203.0.113.5, 198.51.100.1", "x" * 60):
            with self.subTest(address=address):
                self.assertFalse(self.ask(address))
        self.assertIsNone(self.stored()["used_at"], "отказы ссылку не расходуют")
        for broken in ("not json", "[]", json.dumps({"expires": "soon"}), json.dumps({"expires": True})):
            (self.root / f"{self.KEY}.state").write_text(broken, encoding="utf-8")
            with self.subTest(state=broken):
                self.assertFalse(self.ask())

    def test_request_is_read_from_the_socket_and_always_answered(self) -> None:
        read, write = os.pipe()
        os.write(write, f"GET /{self.KEY} HTTP/1.0\r\nHost: 127.0.0.1\r\nX-Real-IP: 203.0.113.5\r\n\r\n".encode("ascii"))
        os.close(write)
        path, headers = self.ns["read_request"](read)
        os.close(read)
        self.assertEqual((path, headers["x-real-ip"]), (f"/{self.KEY}", "203.0.113.5"))
        for raw in (b"", b"POST /x HTTP/1.1\r\n\r\n", b"GET /x\r\n\r\n", b"\x00\xff garbage"):
            read, write = os.pipe()
            os.write(write, raw)
            os.close(write)
            with self.subTest(raw=raw):
                self.assertEqual(self.ns["read_request"](read)[0], "")
            os.close(read)
        source = self.TEMPLATE.read_text(encoding="utf-8")
        # Привратник профилей не читает и журнала не ведёт.
        self.assertNotIn("print(", source)
        self.assertEqual(source.count("open("), 1)
        self.assertIn('open(OPEN_DIR / f"{token}.state", "r+"', source)
        self.assertIn("except Exception:", source)
        self.assertIn("return 0", source[source.index("def main()"):])


@unittest.skipUnless(direct.BASH and shutil.which("jq") and shutil.which("flock"), "нужны bash, jq и flock")
class HealthExpiredLinksTests(unittest.TestCase):
    """awg-health: копия профиля не должна лежать в каталоге открытых ссылок после срока."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        health = uplink.HEALTH_TEMPLATE.read_text(encoding="utf-8")
        start = health.index("{% if (front_tunnel_subscription_enabled")
        block = health[start:health.index("{% endif %}", start) + len("{% endif %}")]
        script = uplink.environment().from_string(block).render(**uplink.context(
            front_origin_domain=ORIGIN, front_tunnel_subscription_open_dir=str(self.root)))
        (self.root / "health.sh").write_text(script, encoding="utf-8")
        self.now = int(subprocess.run(["date", "+%s"], capture_output=True, text=True, check=True).stdout)

    def check(self) -> int:
        return subprocess.run(
            [direct.BASH, "-c", f"set -u; source {self.root / 'health.sh'}; front_subscription_has_no_expired_links"],
            capture_output=True, text=True, timeout=30, check=False).returncode

    def state(self, name: str, text: str) -> None:
        (self.root / f"{name * 43}.state").write_text(text, encoding="utf-8")

    def test_open_and_recently_closed_links_pass_and_expired_ones_fail(self) -> None:
        self.assertEqual(self.check(), 0, "каталог без отметок")
        self.state("a", json.dumps({"expires": self.now + 3600, "used_at": None, "address": None}))
        self.assertEqual(self.check(), 0)
        # Срок только что вышел: запас на уборку (запас после скачивания и минута) ещё идёт.
        self.state("b", json.dumps({"expires": self.now - 30, "used_at": None, "address": None}))
        self.assertEqual(self.check(), 0)
        self.state("b", json.dumps({"expires": self.now - 600, "used_at": None, "address": None}))
        self.assertEqual(self.check(), 1)
        for broken in ("", "not json", json.dumps({"expires": "soon"}), json.dumps([])):
            self.state("b", broken)
            with self.subTest(state=broken):
                self.assertEqual(self.check(), 1)


class ProfileTests(Case):
    def test_first_rule_sends_the_subscription_address_through_this_front(self) -> None:
        self.receive_list()
        profile, _err = self.export()
        rules = profile["routing"]["rules"]
        self.assertEqual(rules[0], {"domain": [f"full:{ORIGIN}"], "network": "tcp", "port": "443",
                                    "outboundTag": "proxy", "type": "field"})
        self.assertEqual(rules[1]["outboundTag"], "direct")
        self.assertEqual(rules[-1], {"network": "tcp,udp", "outboundTag": "proxy", "type": "field"})

    def test_profile_with_reserve_pins_the_subscription_to_the_main_cascade(self) -> None:
        # Через резервный каскад запрос ушёл бы в интернет и получил бы 404.
        self.receive_list()
        profile, _err = self.export(auto=True)
        rules = profile["routing"]["rules"]
        self.assertEqual(rules[0]["domain"], [f"full:{ORIGIN}"])
        self.assertEqual(rules[0]["outboundTag"], "kalimera-main")
        self.assertNotIn("balancerTag", rules[0])
        self.assertEqual(rules[-1]["balancerTag"], "kalimera-auto")

    def test_without_the_feature_the_profile_is_as_before(self) -> None:
        self.receive_list()
        with_rule, _err = self.export()
        self.settings = settings(front_tunnel_subscription_active=False)
        without, _err = self.export()
        self.assertEqual(without["routing"]["rules"], with_rule["routing"]["rules"][1:])
        del with_rule["routing"], without["routing"]
        self.assertEqual(with_rule, without)

    def test_subscription_holds_the_current_profile_of_the_device(self) -> None:
        self.receive_list()
        token = self.token()
        profiles = self.profiles(token)
        self.assertEqual([profile["remarks"] for profile in profiles], [f"{FLAG} Kalimera-FRONT-MAIN"])
        # Флаг лежит в файле самим знаком в UTF-8, а не escape-последовательностью.
        self.assertIn(FLAG.encode("utf-8"), (self.sub / token).read_bytes())
        exported, _err = self.export()
        self.assertEqual(profiles[0], exported)
        # Новый список с ENTRY доходит до файла подписки без команд на FRONT.
        changed = document()
        changed["groups"]["banks"] = direct.entries("sberbank.ru", "tbank.ru", "vtb.ru")
        out = self.receive_list(changed)
        self.assertIn("subscriptions\t1", out.splitlines())
        self.assertIn("domain:vtb.ru", self.direct_names(self.profiles(token)[0]))

    def test_devices_with_a_subscription_are_not_named_stale(self) -> None:
        self.receive_list()
        self.export()
        self.token(TABLET)
        changed = document()
        changed["groups"]["banks"] = direct.entries("sberbank.ru", "tbank.ru", "vtb.ru")
        lines = self.receive_list(changed).splitlines()
        # phone выпускался вручную и устарел; tablet получает профиль сам.
        self.assertIn("stale\tphone\texport", lines)
        self.assertFalse([line for line in lines if "tablet" in line])

    def test_remembered_reserves_give_the_auto_main_and_reserve_profiles(self) -> None:
        # Требование владельца: одна ссылка приносит на устройство все профили
        # сразу - с переключением, этот каскад и резервный каскад.
        self.receive_list()
        token = self.token()
        self.ns["remember_reserves"]("phone", [self.reserve()])
        self.ns["refresh_subscriptions"](self.users, self.settings)
        profiles = self.profiles(token)
        self.assertEqual([profile["remarks"] for profile in profiles],
                         [f"{FLAG} Kalimera-FRONT-AUTO", f"{FLAG} Kalimera-FRONT-MAIN",
                          f"{FLAG} Kalimera-FRONT-RESERVE"])
        tags = [outbound.get("tag") for outbound in profiles[0]["outbounds"]]
        self.assertEqual(tags[:2], ["kalimera-main", "kalimera-reserve-1"])
        # Список «напрямую» одинаков во всех профилях набора.
        for profile in profiles[1:]:
            self.assertEqual(self.direct_names(profile), self.direct_names(profiles[0]))
        # Файл резервов пережил чтение: теги назначаются по порядку заново.
        stored = self.ns["load_stored_reserves"]()
        self.assertEqual([item["tag"] for item in stored["phone"]], ["kalimera-reserve-1"])
        self.ns["remember_reserves"]("phone", None)
        self.ns["refresh_subscriptions"](self.users, self.settings)
        self.assertEqual([profile["remarks"] for profile in self.profiles(token)], [f"{FLAG} Kalimera-FRONT-MAIN"])

    def test_reserve_profile_sends_everything_through_the_reserve_cascade(self) -> None:
        self.receive_list()
        token = self.token()
        self.device("exclude", "lk.gosuslugi.ru")
        self.ns["remember_reserves"]("phone", [self.reserve()])
        self.ns["refresh_subscriptions"](self.users, self.settings)
        _auto, main, reserve = self.profiles(token)
        rules = reserve["routing"]["rules"]
        # Весь трафик - через резервный каскад: без балансировщика и наблюдателя.
        self.assertEqual(rules[-1], {"network": "tcp,udp", "outboundTag": "kalimera-reserve-1", "type": "field"})
        self.assertNotIn("balancers", reserve["routing"])
        self.assertNotIn("burstObservatory", reserve)
        # Файл подписки отдаёт только этот FRONT: её адрес идёт через основной
        # каскад, иначе запрос получил бы страницу 404.
        self.assertEqual(rules[0], {"domain": [f"full:{ORIGIN}"], "network": "tcp", "port": "443",
                                    "outboundTag": "kalimera-main", "type": "field"})
        # Исключения устройства идут туда же, куда весь трафик профиля.
        self.assertEqual(self.kept_names(reserve), self.kept_names(main))
        self.assertTrue(self.kept_names(reserve))
        kept = [rule for rule in rules[1:-1] if "domain" in rule and rule.get("outboundTag") != "direct"]
        self.assertEqual({rule["outboundTag"] for rule in kept}, {"kalimera-reserve-1"})
        # Выход резервного каскада стоит первым: Happ для iOS в No Limit Mode
        # пускает мимо туннеля соединения только к первому серверу профиля.
        self.assertEqual([outbound.get("tag") for outbound in reserve["outbounds"]],
                         ["kalimera-reserve-1", "kalimera-main", "direct", "block"])
        # Имена обоих каскадов Xray разрешает сам, мимо туннеля.
        local = [server for server in reserve["dns"]["servers"]
                 if isinstance(server, dict) and str(server.get("address", "")).startswith("tcp+local://")]
        self.assertTrue(local)
        for server in local:
            self.assertEqual(set(server["domains"]),
                             {f"full:{self.settings['domains']['cdn']}", "full:edge2.example.invalid"})
            self.assertIs(server["skipFallback"], True)
        for outbound in reserve["outbounds"][:2]:
            self.assertEqual(outbound["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv4")

    def test_front_without_cdn_keeps_the_reserve_profile_free_of_a_loop(self) -> None:
        # У FRONT без CDN основной каскад - сам адрес подписки. В No Limit Mode
        # соединение ко второму серверу профиля возвращается в туннель и попало
        # бы под правило подписки, то есть в тот же выход, по кругу. Поэтому в
        # -RESERVE такого FRONT нет ни выхода основного каскада, ни правила подписки.
        direct_only = settings(front_access_modes=["direct"])
        record = {"name": "phone", "id": PHONE["id"], "mode": "direct"}
        reserve = self.reserve()
        profile = self.ns["finished_profile"](self.ns["reserve_config"](record, direct_only, reserve, 1), [],
                                              direct_only)
        self.assertEqual([outbound.get("tag") for outbound in profile["outbounds"]],
                         ["kalimera-reserve-1", "direct", "block"])
        self.assertEqual(profile["routing"]["rules"],
                         [{"network": "tcp,udp", "outboundTag": "kalimera-reserve-1", "type": "field"}])
        names = {name for server in profile["dns"]["servers"] if isinstance(server, dict)
                 for name in server.get("domains", [])}
        self.assertEqual(names, {"full:edge2.example.invalid"})
        # Профили -MAIN и -AUTO того же FRONT правило подписки сохраняют.
        main = self.ns["finished_profile"](self.ns["client_config"](record, direct_only), [], direct_only)
        self.assertEqual(main["routing"]["rules"][0]["outboundTag"], "proxy")
        auto = self.ns["finished_profile"](self.ns["auto_config"](record, direct_only, [self.reserve()]), [],
                                           direct_only)
        self.assertEqual(auto["routing"]["rules"][0]["outboundTag"], "kalimera-main")

    def test_every_reserve_cascade_gets_its_own_numbered_profile(self) -> None:
        self.receive_list()
        token = self.token()
        first = self.reserve()
        second = json.loads(json.dumps(first).replace("edge2.example.invalid", "edge3.example.invalid"))
        second["tag"] = "kalimera-reserve-2"
        self.ns["remember_reserves"]("phone", [first, second])
        self.ns["refresh_subscriptions"](self.users, self.settings)
        profiles = self.profiles(token)
        self.assertEqual([profile["remarks"] for profile in profiles],
                         [f"{FLAG} Kalimera-FRONT-AUTO", f"{FLAG} Kalimera-FRONT-MAIN",
                          f"{FLAG} Kalimera-FRONT-RESERVE", f"{FLAG} Kalimera-FRONT-RESERVE-2"])
        last = profiles[3]
        self.assertEqual(last["routing"]["rules"][-1]["outboundTag"], "kalimera-reserve-2")
        self.assertEqual([outbound.get("tag") for outbound in last["outbounds"]],
                         ["kalimera-reserve-2", "kalimera-main", "direct", "block"])
        self.assertEqual(last["outbounds"][0]["settings"]["address"], "edge3.example.invalid")
        described = self.ns["subscription_set"](PHONE, self.settings, self.ns["load_stored_reserves"]()["phone"])
        self.assertEqual([name for name, _about in described],
                         ["Kalimera-FRONT-AUTO", "Kalimera-FRONT-MAIN", "Kalimera-FRONT-RESERVE",
                          "Kalimera-FRONT-RESERVE-2"])
        self.assertIn("edge3.example.invalid", described[3][1])

    def test_real_xray_accepts_the_subscription_profiles(self) -> None:
        binaries = direct.xray_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_XRAY не задан")
        # Настоящая пара VLESS Encryption: фиктивную строку Xray не разбирает.
        generated = subprocess.run([binaries[0], "vlessenc"], capture_output=True, text=True, timeout=60).stdout
        encryption = next(line.split('"')[3] for line in generated.splitlines()
                          if line.startswith('"encryption"') and ".0rtt." in line)
        self.settings = settings(front_vless_encryption=encryption)
        self.receive_list()
        token = self.token()
        self.device("add", "example.org")
        self.device("exclude", "lk.gosuslugi.ru")
        self.ns["remember_reserves"]("phone", [self.reserve()])
        self.ns["refresh_subscriptions"](self.users, self.settings)
        profiles = self.profiles(token)
        self.assertEqual(len(profiles), 3)
        # И профиль -RESERVE у FRONT без CDN: в нём нет выхода основного каскада.
        direct_only = settings(front_vless_encryption=encryption, front_access_modes=["direct"])
        record = {"name": "phone", "id": PHONE["id"], "mode": "direct"}
        profiles.append(self.ns["finished_profile"](
            self.ns["reserve_config"](record, direct_only, self.reserve(), 1), [], direct_only))
        self.assertEqual(len(profiles[3]["outbounds"]), 3)
        for index, profile in enumerate(profiles):
            path = self.root / f"profile-{index}.json"
            path.write_text(json.dumps(profile), encoding="utf-8")
            for binary in binaries:
                with self.subTest(profile=profile["remarks"], binary=binary):
                    result = subprocess.run([binary, "run", "-test", "-c", str(path)], capture_output=True,
                                            text=True, timeout=120, check=False)
                    self.assertEqual(result.returncode, 0, result.stdout[-600:] + result.stderr[-600:])


def without_colour(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


class ScreenTests(Case):
    """В терминале команда отвечает экраном общего стиля, а не сплошным текстом."""

    def fancy(self, function: str, *arguments: object) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "fancy", "COLUMNS": "100"}):
            try:
                code = self.ns[function](*arguments)
            except SystemExit as stop:
                code = stop.code
        return code, without_colour(out.getvalue()), without_colour(err.getvalue())

    def subscription(self, *flags: object) -> tuple[int, str, str]:
        return self.fancy("command_subscription", PHONE, self.users, self.settings, *flags)

    def test_link_is_shown_in_one_screen_with_access_contents_and_steps(self) -> None:
        self.receive_list()
        token = self.token()
        self.ns["remember_reserves"]("phone", [self.reserve()])
        self.ns["refresh_subscriptions"](self.users, self.settings)
        code, out, err = self.subscription(False, False, None, False)
        self.assertEqual((code, err), (0, ""))
        lines = out.splitlines()
        # Ссылка стоит целиком на своей строке: её копируют.
        self.assertIn(f"  https://{ORIGIN}/{token}", lines)
        self.assertEqual(out.count(token), 1)
        titles = [line.split()[1] + (" " + line.split()[2] if line.split()[2] != "─" * len(line.split()[2]) else "")
                  for line in lines if line.startswith("▌ ")]
        self.assertEqual([title.split(" ─")[0] for title in titles], ["ССЫЛКА", "ДОСТУП", "В ПОДПИСКЕ", "ЧТО ДАЛЬШЕ"])
        self.assertIn("подписка устройства", lines[0])
        self.assertIn("FRONT · phone", lines[0])
        for needle in ("Через туннель", "раз в 1 ч", "закрыта: тот же адрес отвечает страницей 404",
                       "Kalimera-FRONT-AUTO", "Kalimera-FRONT-MAIN", "Kalimera-FRONT-RESERVE",
                       "edge2.example.invalid", "Защита настроек", "Provider ID", "профилей: 3",
                       "1. На устройстве с профилем этого каскада", "vless-user subscription phone --open",
                       "Ссылку не пересылайте через мессенджеры"):
            self.assertIn(needle, out)
        # Итог стоит внизу, в рамке.
        self.assertTrue(lines[-1].startswith("└"))
        self.assertIn("OK  ссылка phone действует, из интернета закрыта", out)
        # Строки не шире терминала; длиннее может быть только сама ссылка.
        for line in lines:
            if token not in line:
                self.assertLessEqual(len(line), 99, line)

    def test_open_link_is_named_first_and_marked_as_a_warning(self) -> None:
        self.receive_list()
        code, out, err = self.subscription(False, False, 1, False)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("ОТКРЫТА до", out)
        self.assertIn("WARN  ссылка phone открыта для ОДНОГО скачивания из интернета до", out)
        for needle in ("1. На устройстве без профиля", "через CDN первый профиль не забирается",
                       "закрыть раньше: vless-user subscription phone --close", "профилей: 1",
                       "Нужны профили -AUTO и -RESERVE"):
            self.assertIn(needle, out) if "Нужны" not in needle else self.assertNotIn(needle, out)
        # Повторный показ называет срок и то, что ссылка всё ещё открыта.
        code, out, _err = self.subscription(False, False, None, False)
        self.assertEqual(code, 0)
        self.assertIn("ОТКРЫТА до", out)
        self.assertIn("закрыть ссылку сейчас: vless-user subscription phone --close", out)
        self.assertIn("Нужны профили -AUTO и -RESERVE: vless-user auto phone ФАЙЛ", out)

    def test_piped_link_goes_alone_and_the_screen_never_repeats_the_key(self) -> None:
        # vless-user subscription ИМЯ | программа: в stdout только ссылка; экран
        # идёт в stderr без ключа ссылки.
        self.receive_list()
        token = self.token()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "auto", "TERM": "xterm"}), \
                mock.patch.object(err, "isatty", lambda: True):
            os.environ.pop("NO_COLOR", None)
            code = self.ns["command_subscription"](PHONE, self.users, self.settings, False, False, None, False)
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue(), f"https://{ORIGIN}/{token}\n")
        shown = without_colour(err.getvalue())
        self.assertNotIn(token, shown)
        self.assertIn("передана в stdout", shown)
        self.assertIn("ЧТО ДАЛЬШЕ", shown)

    def test_action_messages_carry_a_state_mark(self) -> None:
        self.receive_list()
        self.token()
        code, out, err = self.fancy("command_direct", PHONE, self.users, self.settings, "add", ["example.org"])
        self.assertEqual((code, out), (0, ""))
        lines = err.splitlines()
        self.assertEqual(lines[0], "  ● example.org: напрямую с этого устройства.")
        self.assertTrue(any(line.startswith("  ● Подписка устройства пересобрана") for line in lines))
        code, _out, err = self.fancy("command_direct", PHONE, self.users, self.settings, "add", ["example.org"])
        self.assertEqual(code, 0)
        self.assertEqual(err.splitlines()[-1], "  ○ Изменений нет.")
        # Отказ - той же строкой с отметкой; без терминала текст прежний.
        code, _out, err = self.fancy("command_subscription", PHONE, self.users, self.settings, False, False, 99, False)
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("  ● vless-user subscription ИМЯ --open ЧАСЫ"))
        code, _out, err = self.link(open_hours=99)
        self.assertTrue(err.startswith("vless-user subscription ИМЯ --open ЧАСЫ"))

    def test_long_profile_names_stay_distinct_on_the_screen(self) -> None:
        # Начало имён до 24 знаков: имена -RESERVE-2 ... не обрезаются до одинаковых.
        self.receive_list()
        self.token()
        first = self.reserve()
        second = json.loads(json.dumps(first).replace("edge2.example.invalid", "edge3.example.invalid"))
        self.ns["remember_reserves"]("phone", [first, second])
        self.ns["PROFILE_PREFIX"] = "Kalimera-FRONT-Yandex-01"
        _code, out, _err = self.subscription(False, False, None, False)
        for name in ("Kalimera-FRONT-Yandex-01-AUTO ", "Kalimera-FRONT-Yandex-01-MAIN ",
                     "Kalimera-FRONT-Yandex-01-RESERVE ", "Kalimera-FRONT-Yandex-01-RESERVE-2 "):
            self.assertEqual(out.count("  " + name), 1, name)
        self.assertNotIn("…", out)

    def test_message_with_several_lines_keeps_them(self) -> None:
        # Отказ из двух строк (кто скачал ссылку и что делать) в терминале
        # остаётся двумя строками: отметка стоит у первой.
        self.receive_list()
        token = self.token()
        self.link(open_hours=1)
        self.set_window(token, used_at=int(self.ns["time"].time()) - 500, address="203.0.113.9", closed=True)
        code, _out, err = self.subscription(False, False, 1, False)
        self.assertEqual(code, 2)
        lines = err.splitlines()
        self.assertTrue(lines[0].startswith("  ● Открытую ссылку скачали"), lines[0])
        follow = next(index for index, line in enumerate(lines) if "Эта ссылка уже была скачана" in line)
        self.assertGreater(follow, 0)
        self.assertTrue(lines[follow].startswith("    Эта ссылка уже была скачана"), lines[follow])

    def test_protection_row_follows_the_settings(self) -> None:
        self.receive_list()
        self.token()
        for hide, provider, expected in ((True, True, "подписка включает её сама: Provider ID задан"),
                                         (False, False, "не запрашивается")):
            with self.subTest(hide=hide, provider=provider):
                self.ns.update(SUBSCRIPTION_HIDE_SETTINGS=hide, SUBSCRIPTION_PROVIDER_ID_SET=provider)
                _code, out, _err = self.subscription(False, False, None, False)
                self.assertIn(expected, out)


class DeviceDirectTests(Case):
    def setUp(self) -> None:
        super().setUp()
        self.receive_list()
        self.key = self.token()

    def profile(self) -> dict:
        return self.profiles(self.key)[0]

    def test_own_domain_goes_direct_only_on_this_device(self) -> None:
        code, _out, err = self.device("add", "Example.ORG.")
        self.assertEqual(code, 0, err)
        self.assertIn("example.org: напрямую с этого устройства.", err)
        self.assertIn("Подписка устройства пересобрана", err)
        self.assertIn("domain:example.org", self.direct_names(self.profile()))
        other = self.token(TABLET)
        self.assertNotIn("domain:example.org", self.direct_names(self.profiles(other)[0]))
        stored = json.loads((self.root / "vless-direct.json").read_text(encoding="utf-8"))
        self.assertEqual(stored["devices"], {"phone": {"add": ["example.org"], "exclude": [], "groups": None}})

    def test_excluded_group_domain_leaves_the_direct_rule(self) -> None:
        # «Нельзя убрать один домен»: домен группы, который не входит в приложение.
        self.assertIn("domain:rutube.ru", self.direct_names(self.profile()))
        code, _out, err = self.device("exclude", "rutube.ru")
        self.assertEqual(code, 0, err)
        profile = self.profile()
        self.assertNotIn("domain:rutube.ru", self.direct_names(profile))
        # Над ним нет домена группы: отдельное правило «на каскад» не нужно.
        self.assertEqual(self.kept_names(profile), set())
        self.assertIn("domain:gov.ru", self.direct_names(profile))

    def test_excluded_name_under_a_group_domain_stays_on_the_cascade(self) -> None:
        self.device("exclude", "lk.gosuslugi.ru")
        profile = self.profile()
        self.assertIn("domain:gosuslugi.ru", self.direct_names(profile))
        self.assertEqual(self.kept_names(profile), {"domain:lk.gosuslugi.ru"})
        rules = profile["routing"]["rules"]
        keep = next(index for index, rule in enumerate(rules) if rule.get("domain") == ["domain:lk.gosuslugi.ru"])
        direct_at = next(index for index, rule in enumerate(rules)
                         if "domain:gosuslugi.ru" in rule.get("domain", []))
        # Xray берёт первое совпавшее правило: исключение стоит раньше домена группы.
        self.assertLess(keep, direct_at)
        self.assertEqual(rules[keep]["outboundTag"], "proxy")

    def test_app_is_never_split_by_an_own_edit(self) -> None:
        # Свой домен, который относится к приложению, ведёт напрямую всё приложение.
        code, _out, err = self.device("add", "api.vk.com")
        self.assertEqual(code, 0, err)
        self.assertIn("все домены приложений: vk", err)
        names = self.direct_names(self.profile())
        for member in APPS["vk"]:
            self.assertIn(f"domain:{member}", names)
        # Исключение домена приложения уводит на каскад всё приложение.
        self.device("reset")
        self.assertIn("domain:okcdn.ru", self.direct_names(self.profile()))
        code, _out, err = self.device("exclude", "okcdn.ru")
        self.assertEqual(code, 0, err)
        self.assertIn("на каскад уходят все домены приложений: vk", err)
        names = self.direct_names(self.profile())
        for member in APPS["vk"]:
            self.assertNotIn(f"domain:{member}", names)
        # Имя ниже домена приложения - исключение внутри него: приложение остаётся.
        self.device("reset")
        self.device("add", "vk.com")
        code, _out, err = self.device("exclude", "music.vk.com")
        self.assertNotIn("уходят все домены", err)
        profile = self.profile()
        self.assertIn("domain:vk.com", self.direct_names(profile))
        self.assertEqual(self.kept_names(profile), {"domain:music.vk.com"})

    def test_longer_name_wins_between_own_decisions(self) -> None:
        self.device("exclude", "example.ru")
        self.device("add", "pay.example.ru")
        profile = self.profile()
        names = self.direct_names(profile)
        self.assertIn("domain:pay.example.ru", names)
        self.assertNotIn("domain:example.ru", names)
        self.assertEqual(self.kept_names(profile), set())

    def test_one_name_holds_one_decision_and_restore_forgets_it(self) -> None:
        self.device("add", "example.org")
        self.device("exclude", "example.org")
        self.assertEqual(self.ns["load_device_direct"]()["phone"],
                         {"groups": None, "add": [], "exclude": ["example.org"]})
        code, _out, err = self.device("restore", "example.org", "absent.example.org")
        self.assertEqual(code, 0, err)
        self.assertIn("example.org: своё решение убрано", err)
        self.assertIn("absent.example.org: своего решения не было", err)
        self.assertEqual(self.ns["load_device_direct"](), {})
        self.assertFalse(json.loads((self.root / "vless-direct.json").read_text(encoding="utf-8"))["devices"])

    def test_own_groups_and_return_to_the_common_selection(self) -> None:
        code, _out, err = self.device("groups", "gov,banks")
        self.assertEqual(code, 0, err)
        names = self.direct_names(self.profile())
        self.assertIn("domain:gov.ru", names)
        self.assertNotIn("domain:rutube.ru", names)
        # Свой выбор групп действует и на ручной выпуск без --direct.
        exported, _err = self.export()
        self.assertEqual(self.direct_names(exported), names)
        self.device("groups", "none")
        self.assertEqual(self.direct_rules(self.profile()), [])
        self.device("groups", "default")
        self.assertIn("domain:rutube.ru", self.direct_names(self.profile()))
        self.assertEqual(self.ns["load_device_direct"](), {})
        code, _out, err = self.device("groups", "gov,everything")
        self.assertEqual(code, 2)
        self.assertIn("Неизвестная группа", err)

    def test_wrong_domains_and_cascade_domains_change_nothing(self) -> None:
        before = (self.sub / self.key).read_bytes()
        for values in (("exa mple.ru",), ("-x",), ("example.ru", "bad..ru"), (), (ORIGIN,), ("edge.example.invalid",),
                       ("example.invalid",)):
            with self.subTest(values=values):
                code, _out, err = self.device("add", *values)
                self.assertEqual(code, 2, err)
                self.assertFalse((self.root / "vless-direct.json").exists())
        self.assertEqual((self.sub / self.key).read_bytes(), before)

    def test_manual_export_becomes_stale_after_an_own_edit(self) -> None:
        self.export()
        ledger = self.ns["load_ledger"]()
        states = self.ns["profile_states"]
        self.assertEqual(states(ledger, self.ns["load_client_direct"](), "phone"), {"export": "fresh"})
        self.device("add", "example.org")
        self.assertEqual(states(ledger, self.ns["load_client_direct"](), "phone"), {"export": "stale"})

    def test_show_lists_the_own_decisions(self) -> None:
        self.device("groups", "gov")
        self.device("add", "example.org")
        self.device("exclude", "lk.gosuslugi.ru")
        code, out, err = self.device("show")
        self.assertEqual(code, 0, err)
        lines = out.splitlines()
        self.assertIn("groups\town\tgov", lines)
        self.assertIn("add\texample.org", lines)
        self.assertIn("exclude\tlk.gosuslugi.ru", lines)
        self.assertIn("cascade\t1", lines)

    def test_last_decision_about_an_app_wins(self) -> None:
        # Раньше оба решения хранились: при exclude vk.com и add api.vk.com
        # напрямую шёл один api.vk.com, а остальной VK - через каскад.
        self.device("exclude", "vk.com")
        code, _out, err = self.device("add", "api.vk.com")
        self.assertEqual(code, 0, err)
        self.assertIn("Сняты прежние исключения, которые уводили эти приложения на каскад: vk.com.", err)
        self.assertEqual(self.ns["load_device_direct"]()["phone"], {"groups": None, "add": ["api.vk.com"],
                                                                    "exclude": []})
        names = self.direct_names(self.profile())
        for member in APPS["vk"]:
            self.assertIn(f"domain:{member}", names)
        # И наоборот: исключение домена приложения снимает свои домены этого приложения.
        code, _out, err = self.device("exclude", "userapi.com")
        self.assertIn("Сняты прежние свои домены этих приложений: api.vk.com.", err)
        self.assertEqual(self.ns["load_device_direct"]()["phone"], {"groups": None, "add": [],
                                                                    "exclude": ["userapi.com"]})
        names = self.direct_names(self.profile())
        self.assertFalse([name for name in names if "vk.com" in name or "userapi" in name or "okcdn" in name])
        # Исключение внутри приложения (ниже его домена) добавлением не снимается.
        self.device("reset")
        self.device("exclude", "music.vk.com")
        _code, _out, err = self.device("add", "vk.com")
        self.assertNotIn("Сняты прежние исключения", err)
        self.assertEqual(self.kept_names(self.profile()), {"domain:music.vk.com"})

    def test_contradictory_stored_decisions_never_split_an_app(self) -> None:
        # Такое состояние командами не получить, но оно возможно после смены
        # состава приложения в выпуске: приложение целиком уходит на каскад.
        self.ns["save_device_direct"]({"phone": {"groups": None, "add": ["api.vk.com", "example.org"],
                                                 "exclude": ["vk.com"]}})
        self.ns["refresh_subscriptions"](self.users, self.settings)
        names = self.direct_names(self.profile())
        self.assertIn("domain:example.org", names)
        self.assertFalse([name for name in names if "vk.com" in name or "userapi" in name or "okcdn" in name])

    def test_app_exclusion_keeps_the_shared_address_checks(self) -> None:
        # Проверки адреса и телеметрия общие для всех приложений: без них
        # проверки показывали бы разным службам разные адреса.
        changed = document()
        changed["default"] = ["heavy", "ip-check", "telemetry"]
        changed["groups"].update({
            "heavy": direct.entries("rutube.ru", "yandex.ru", "yandex.net"),
            "ip-check": direct.entries("ipv4-internet.yandex.net", "ifconfig.example.net"),
            "telemetry": direct.entries("mc.yandex.ru"),
        })
        self.receive_list(changed)
        code, _out, err = self.device("exclude", "yandex.ru")
        self.assertEqual(code, 0, err)
        self.assertIn("на каскад уходят все домены приложений: yandex", err)
        names = self.direct_names(self.profile())
        self.assertNotIn("domain:yandex.ru", names)
        self.assertNotIn("domain:yandex.net", names)
        self.assertIn("domain:ipv4-internet.yandex.net", names)
        self.assertIn("domain:ifconfig.example.net", names)
        # mc.yandex.ru стоит под именем, которое исключено явно: оно уходит.
        self.assertNotIn("domain:mc.yandex.ru", names)
        self.device("reset")
        self.device("exclude", "yandex.net")
        names = self.direct_names(self.profile())
        # Теперь явно названо yandex.net: уходит его проверка адреса, а
        # телеметрия под yandex.ru (домен того же приложения) остаётся.
        self.assertNotIn("domain:ipv4-internet.yandex.net", names)
        self.assertIn("domain:mc.yandex.ru", names)

    def test_names_held_by_the_server_stay_on_the_cascade_under_an_own_domain(self) -> None:
        # se-domain и исключения владельца вне доменов групп ENTRY передаёт
        # отдельным списком: свой домен выше такого имени его напрямую не уводит.
        self.receive_list(document(held=["x.example.org", "far.example.com"]))
        self.device("add", "example.org")
        profile = self.profile()
        self.assertIn("domain:example.org", self.direct_names(profile))
        self.assertEqual(self.kept_names(profile), {"domain:x.example.org"})
        for broken in (["exa mple"], "x.example.org", [1]):
            with self.subTest(held=broken), self.assertRaises(ValueError):
                self.ns["clean_client_direct"](document(held=broken))

    def test_longest_name_wins_at_any_depth(self) -> None:
        # Раньше имя на каскаде под своим доменом, который сам стоит под другим
        # именем на каскаде, терялось: его поглощало внешнее исключение.
        changed = document()
        changed["groups"]["heavy"] = direct.entries("rutube.ru", "yandex.ru")
        self.receive_list(changed)
        self.device("exclude", "music.yandex.ru")
        self.device("add", "api.music.yandex.ru")
        self.device("exclude", "x.api.music.yandex.ru")
        self.device("add", "deep.x.api.music.yandex.ru")
        _code, out, _err = self.device("check", "maps.yandex.ru", "music.yandex.ru", "api.music.yandex.ru",
                                       "x.api.music.yandex.ru", "deep.x.api.music.yandex.ru", "a.music.yandex.ru")
        self.assertEqual([line.split(": ", 1)[1].split(" (")[0] for line in out.splitlines()], [
            "напрямую с телефона", "через каскад", "напрямую с телефона", "через каскад", "напрямую с телефона",
            "через каскад",
        ])
        # Правила профиля идут от самого длинного имени к самому короткому.
        rules = self.profile()["routing"]["rules"][1:-1]
        self.assertEqual([(rule["outboundTag"], rule["domain"]) for rule in rules if any(
            "yandex" in name for name in rule["domain"]) and len(rule["domain"]) == 1], [
            ("direct", ["domain:deep.x.api.music.yandex.ru"]),
            ("proxy", ["domain:x.api.music.yandex.ru"]),
            ("direct", ["domain:api.music.yandex.ru"]),
            ("proxy", ["domain:music.yandex.ru"]),
        ])
        plan = self.ns["direct_plan"](self.ns["load_client_direct"](), ["heavy"],
                                      self.ns["load_device_direct"]()["phone"])
        self.assertEqual([next(iter(item)) for item in plan["deeper"]], ["direct", "keep"])
        # Без глубокого вложения план прежний: отметки о выпуске не меняются.
        self.assertNotIn("deeper", self.ns["direct_plan"](self.ns["load_client_direct"](), ["heavy"]))

    def test_key_without_a_built_file_is_not_a_subscription(self) -> None:
        # Подписку выключили: ключ остался, файла нет. Устройство снова называется
        # устаревшим, а не «по подписке».
        self.export()
        self.assertEqual(self.ns["subscribed_names"](self.settings), {"phone"})
        self.assertNotIn("phone", self.receive_list(document()))
        self.settings = settings(front_tunnel_subscription_active=False)
        changed = document()
        changed["groups"]["banks"] = direct.entries("sberbank.ru", "tbank.ru", "vtb.ru")
        lines = self.receive_list(changed).splitlines()
        self.assertIn("stale\tphone\texport", lines)
        self.assertFalse([line for line in lines if line.startswith("subscriptions")])
        self.assertEqual(self.ns["subscribed_names"](self.settings), set())
        self.assertEqual(self.ns["load_tokens"](), {"phone": self.key})
        _code, _out, err = self.device("add", "example.org")
        self.assertIn("Профиль нужно выпустить заново", err)

    def test_check_names_the_path_of_every_domain(self) -> None:
        # Домены приложения из журнала телефона: видно, не делится ли оно.
        self.device("exclude", "lk.gosuslugi.ru")
        code, out, err = self.device("check", "Api.Sberbank.RU.", "lk.gosuslugi.ru", "x.lk.gosuslugi.ru",
                                     "api.vk.com", "other.example.org")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines(), [
            "api.sberbank.ru: напрямую с телефона (правило sberbank.ru)",
            "lk.gosuslugi.ru: через каскад (исключение lk.gosuslugi.ru)",
            "x.lk.gosuslugi.ru: через каскад (исключение lk.gosuslugi.ru)",
            "api.vk.com: через каскад (в списке «напрямую» нет); приложение vk",
            "other.example.org: через каскад (в списке «напрямую» нет)",
        ])
        self.assertIn("Пути разные: напрямую 1, через каскад 4", err)
        self.assertIn("vless-user direct phone add lk.gosuslugi.ru x.lk.gosuslugi.ru api.vk.com other.example.org", err)
        self.assertIn("vless-user direct phone exclude api.sberbank.ru", err)
        # Проверка ничего не меняет.
        self.assertEqual(self.ns["load_device_direct"]()["phone"]["exclude"], ["lk.gosuslugi.ru"])
        # Один путь у всех - подсказки нет; имя только из списка auto совпадает точно.
        code, out, err = self.device("check", "lk.example.net", "rutube.ru")
        self.assertEqual(out.splitlines(), [
            "lk.example.net: напрямую с телефона (правило lk.example.net)",
            "rutube.ru: напрямую с телефона (правило rutube.ru)",
        ])
        self.assertEqual(err, "")
        code, out, _err = self.device("check", "sub.lk.example.net")
        self.assertEqual(out.strip(), "sub.lk.example.net: через каскад (в списке «напрямую» нет)")
        self.assertEqual(self.device("check")[0], 2)
        self.assertEqual(self.device("check", "exa mple")[0], 2)

    def test_edit_without_a_subscription_says_how_to_deliver_it(self) -> None:
        code, _out, err = self.device("add", "example.org", record=TABLET)
        self.assertEqual(code, 0, err)
        self.assertIn("vless-user subscription tablet", err)


class DocumentTests(Case):
    def test_apps_are_accepted_and_do_not_change_the_revision(self) -> None:
        clean = self.ns["clean_client_direct"]
        plain = clean(direct.document())
        with_apps = clean(document())
        self.assertNotIn("apps", plain)
        self.assertEqual(with_apps["apps"], {"vk": sorted(APPS["vk"]), "yandex": sorted(APPS["yandex"])})
        # FRONT прежнего выпуска считает сумму без приложений и список принимает.
        self.assertEqual(with_apps["revision"], plain["revision"])
        for broken in ({"vk": "vk.com"}, {"VK": ["vk.com"]}, {"vk": ["exa mple"]}, ["vk.com"], {"vk": [1]}):
            with self.subTest(apps=broken):
                with self.assertRaises(ValueError):
                    clean(document(apps=broken))

    def test_shipped_app_names_fit_the_front_pattern(self) -> None:
        text = (ROOT / "roles/operations/files/client-direct.txt").read_text(encoding="utf-8")
        names = re.findall(r"^\[app-([a-z-]+)\]$", text, flags=re.M)
        self.assertGreater(len(names), 5)
        for name in names:
            self.assertRegex(name, self.ns["APP_RE"])


class ServerTemplateTests(unittest.TestCase):
    def config(self, **overrides: object) -> dict:
        values = {"front_origin_domain": ORIGIN, "front_tunnel_subscription_active": True,
                  "front_tunnel_subscription_addresses": []}
        values.update(overrides)
        return json.loads(uplink.render(uplink.SERVER_TEMPLATE, uplink.context(**values)))

    def test_tunnel_requests_to_the_own_domain_go_to_the_loopback_server(self) -> None:
        config = self.config()
        self.assertEqual([outbound["tag"] for outbound in config["outbounds"]], ["to-entry", "subscription"])
        inner = config["outbounds"][1]
        self.assertEqual(inner["protocol"], "freedom")
        self.assertEqual(inner["settings"]["redirect"], "127.0.0.1:8444")
        # Xray-core 26 не пускает freedom на местные адреса: разрешён ровно один.
        # Список правил назван так, как его называет закреплённый Xray-core
        # (с 26.12.22 - firewall; выбор имени по версии - в tests/test_xray_pair.py).
        self.assertEqual(inner["settings"]["firewall"],
                         [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": "8444"}])
        self.assertNotIn("finalRules", inner["settings"])
        self.assertEqual(config["routing"]["rules"], [
            {"type": "field", "network": "tcp", "domain": [f"full:{ORIGIN}"], "port": "443",
             "outboundTag": "subscription"},
        ])

    def test_address_rule_is_added_when_the_address_is_known(self) -> None:
        rules = self.config(front_tunnel_subscription_addresses=["203.0.113.10/32"])["routing"]["rules"]
        self.assertEqual(rules[1], {"type": "field", "network": "tcp", "ip": ["203.0.113.10/32"], "port": "443",
                                    "outboundTag": "subscription"})

    def test_without_the_feature_the_server_config_is_as_before(self) -> None:
        config = self.config(front_tunnel_subscription_active=False)
        self.assertEqual([outbound["tag"] for outbound in config["outbounds"]], ["to-entry"])
        self.assertNotIn("routing", config)
        # Значения роли по умолчанию в тестах не вычисляются: без явного true
        # конфигурация остаётся прежней.
        plain = json.loads(uplink.render(uplink.SERVER_TEMPLATE, uplink.context()))
        self.assertEqual(plain, config)

    def test_address_default_takes_only_a_public_ipv4(self) -> None:
        import jinja2

        expression = uplink.load_defaults()["front_tunnel_subscription_addresses"]
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701
        env.tests["match"] = lambda value, pattern: re.match(pattern, str(value)) is not None

        def addresses(**variables: object) -> str:
            return env.from_string(expression).render(**variables).strip()

        self.assertEqual(addresses(ansible_host="203.0.113.10"), "['203.0.113.10/32']")
        for local in ("127.0.0.1", "10.1.2.3", "192.168.1.5", "172.16.0.9", "172.31.255.1", "100.64.0.1",
                      "169.254.1.1", "front.example.net", "2001:db8::1", ""):
            with self.subTest(host=local):
                self.assertEqual(addresses(ansible_host=local), "[]")
        self.assertEqual(addresses(), "[]")
        self.assertEqual(addresses(ansible_host="172.32.0.1"), "['172.32.0.1/32']")

    def test_real_xray_accepts_the_server_config(self) -> None:
        binaries = direct.xray_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_XRAY не задан")
        with tempfile.TemporaryDirectory() as tmp:
            config = self.config(front_tunnel_subscription_addresses=["203.0.113.10/32"])
            # Строки пары в тестах условные: проверяются выход и правила.
            config["inbounds"][0]["settings"]["decryption"] = "none"
            config["inbounds"][0]["settings"]["clients"] = [{"id": str(uuid.UUID(int=7))}]
            config["outbounds"][0] = {"tag": "to-entry", "protocol": "freedom"}
            path = Path(tmp) / "server.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            for binary in binaries:
                with self.subTest(binary=binary):
                    result = subprocess.run([binary, "run", "-test", "-c", str(path)], capture_output=True,
                                            text=True, timeout=120, check=False)
                    self.assertEqual(result.returncode, 0, result.stdout[-600:] + result.stderr[-600:])


class NginxTemplateTests(unittest.TestCase):
    def render(self, **overrides: object) -> str:
        values = {"front_tunnel_subscription_active": True, "front_tunnel_subscription_listen_port": 8444,
                  "front_tunnel_subscription_dir": "/run/kalimera-front-subscription",
                  "front_tunnel_subscription_open_dir": "/run/kalimera-front-subscription-open",
                  "front_tunnel_subscription_gate_port": 8445,
                  "front_tunnel_subscription_headers": {"profile-title": "Kalimera PRO",
                                                        "profile-update-interval": "1"}}
        with_site = overrides.pop("with_site", True)
        values.update(overrides)
        return site.nginx_config(with_site, **values)

    def block(self, text: str, opening: str) -> str:
        """Блок location целиком: от открывающей строки до его закрывающей скобки."""
        start = text.index(opening)
        return text[start:text.index("\n    }\n", start)]

    def servers(self, text: str) -> list:
        """Блоки server в порядке следования (скобки внутри regex location учтены)."""
        blocks, depth, start = [], 0, None
        for match in re.finditer(r'"[^"\n]*"|[{}]', text):
            token = match.group(0)
            if token == "{":
                if depth == 0 and text[:match.start()].rstrip().endswith("server"):
                    start = match.start()
                depth += 1
            elif token == "}":
                depth -= 1
                if depth == 0 and start is not None:
                    blocks.append(text[start:match.end()])
                    start = None
        return blocks

    def test_files_are_served_only_by_the_loopback_server(self) -> None:
        text = self.render()
        servers = self.servers(text)
        self.assertEqual(len(servers), 3)
        holders = [block for block in servers if "root /run/kalimera-front-subscription;" in block]
        self.assertEqual(len(holders), 1)
        inner = holders[0]
        self.assertEqual(re.findall(r"^\s*listen\s+([^;]+);", inner, flags=re.M), ["127.0.0.1:8444 ssl http2"])
        self.assertIn("access_log off;", inner)
        self.assertIn("error_log /dev/null crit;", inner)
        # Открытый сервер (порт 443, он же origin для CDN) каталога подписок не
        # знает: ему виден только каталог копий ссылок, открытых на время.
        public = next(block for block in servers if "listen 443 ssl http2;" in block)
        for needle in ("root /run/kalimera-front-subscription;", "8444", "@front_site"):
            self.assertNotIn(needle, public)
        self.assertEqual(public.count("/run/kalimera-front-subscription-open"), 1)

    def test_public_server_gives_an_open_link_only_through_the_gate(self) -> None:
        text = self.render()
        public = next(block for block in self.servers(text) if "listen 443 ssl http2;" in block)
        # Сюда попадает только адрес, которого нет на сайте; своего location с
        # регулярным выражением нет: путь XHTTP от него не зависит.
        self.assertIn("try_files $uri $uri/ @kalimera_subscription_open;", public)
        self.assertNotIn("location ~", public)
        opened = self.block(public, "location @kalimera_subscription_open {")
        lines = [line.strip() for line in opened.splitlines()]
        checks = [
            "root /run/kalimera-front-subscription-open;",
            'if ($uri !~ "^/[A-Za-z0-9_-]{43}$") { return 404; }',
            "if (!-f $request_filename) { return 404; }",
            'if ($host != "origin.example.invalid") { return 404; }',
            "if ($kalimera_subscription_relayed) { return 404; }",
            "if ($kalimera_subscription_preview) { return 404; }",
            "auth_request /_kalimera_subscription_gate;",
        ]
        positions = [lines.index(line) for line in checks]
        self.assertEqual(positions, sorted(positions), "отказы стоят до обращения к привратнику")
        self.assertIn('add_header profile-update-interval "1";', lines)
        self.assertIn('add_header profile-title "base64:S2FsaW1lcmEgUFJP";', lines)
        self.assertIn('add_header Cache-Control "no-store";', lines)
        # Любой отказ привратника и его сбой - та же страница 404, что у сайта; и
        # сама страница 404 сайта названа здесь же: error_page блока заменяет
        # унаследованный, а сюда приходит каждый несуществующий адрес.
        self.assertIn("error_page 404 /404.html;", lines)
        self.assertIn("error_page 401 403 500 502 503 504 =404 /404.html;", lines)
        gate = self.block(public, "location = /_kalimera_subscription_gate {")
        self.assertIn("internal;", gate)
        self.assertIn("proxy_pass http://127.0.0.1:8445$request_uri;", gate)
        self.assertIn("proxy_set_header X-Real-IP $remote_addr;", gate)
        self.assertIn("proxy_pass_request_body off;", gate)
        # Заголовки клиента до привратника не доходят.
        self.assertIn("proxy_pass_request_headers off;", gate)
        # Через CDN первый профиль не забирается: отказ получает запрос с любым
        # заголовком посредника. Набор задан одной переменной на уровне http.
        relayed = text[text.index("map \"$http_x_forwarded_for"):text.index("$kalimera_subscription_relayed {")]
        for header in ("$http_x_forwarded_for", "$http_forwarded", "$http_via", "$http_x_real_ip",
                       "$http_x_forwarded_proto", "$http_x_forwarded_host", "$http_cdn_loop", "$http_true_client_ip"):
            self.assertIn(header, relayed)
        self.assertLess(text.index("$kalimera_subscription_relayed {"), text.index("server {"))

    def test_public_server_without_the_site_answers_like_before(self) -> None:
        public = next(block for block in self.servers(self.render(with_site=False)) if "listen 443 ssl http2;" in block)
        root = self.block(public, "location / {")
        self.assertIn("root /run/kalimera-front-subscription-open;", root)
        self.assertIn("try_files /.kalimera-none @kalimera_subscription_open;", root)
        opened = self.block(public, "location @kalimera_subscription_open {")
        self.assertIn("error_page 401 403 500 502 503 504 =404 @kalimera_subscription_missing;", opened)
        self.assertNotIn("/404.html", public)
        self.assertIn("return 404;", self.block(public, "location @kalimera_subscription_missing {"))

    def test_only_a_key_shaped_address_reaches_the_files(self) -> None:
        inner = self.servers(self.render())[-1]
        self.assertIn('location ~ "^/[A-Za-z0-9_-]{43}$" {', inner)
        location = inner[inner.index('location ~ "^/[A-Za-z0-9_-]{43}$"'):]
        location = location[:location.index("}\n") + 1]
        self.assertIn("default_type application/json;", location)
        self.assertIn('add_header profile-title "base64:S2FsaW1lcmEgUFJP";', location)
        self.assertIn('add_header profile-update-interval "1";', location)
        self.assertIn('add_header Cache-Control "no-store";', location)
        # Неверный ключ и любой другой адрес получают ответ открытого сайта.
        self.assertIn("try_files $uri @front_site;", location)
        self.assertEqual(inner.count("proxy_pass https://127.0.0.1:443;"), 2)
        self.assertNotIn("autoindex on", inner)

    def test_the_title_is_sent_as_base64_and_other_headers_as_is(self) -> None:
        # Happ принимает название и текстом, и в base64. Название из одних букв и
        # цифр длиной, кратной четырём, само выглядит как base64: «Kalimera»
        # приложение раскодировало в шесть байт, которые не являются текстом
        # UTF-8, и показывало вместо названия адрес ссылки. Поэтому название
        # уходит с пометкой base64 при любом значении, в обоих серверах.
        garbage = base64.b64decode("Kalimera", validate=True)
        with self.assertRaises(UnicodeDecodeError):
            garbage.decode("utf-8")
        for title in ("Kalimera", "Kalimera PRO", "VPN2"):
            with self.subTest(title=title):
                text = self.render(front_tunnel_subscription_headers={"Profile-Title": title,
                                                                      "profile-update-interval": "12"})
                sent = re.findall(r'add_header Profile-Title "([^"]*)";', text)
                self.assertEqual(len(sent), 2)
                for value in sent:
                    self.assertTrue(value.startswith("base64:"))
                    self.assertEqual(base64.b64decode(value[len("base64:"):], validate=True).decode("utf-8"), title)
                self.assertEqual(text.count('add_header profile-update-interval "12";'), 2)
        # Пустое название заголовка не даёт: nginx пустой заголовок не отправляет.
        empty = self.render(front_tunnel_subscription_headers={"profile-title": ""})
        self.assertEqual(empty.count('add_header profile-title "";'), 2)
        self.assertNotIn("base64:", empty)
        # Определение значения заголовка строк в конфигурации не оставляет.
        self.assertNotIn("macro", self.render())
        self.assertNotIn("\n\n\n", self.render())

    def test_settings_protection_is_requested_by_headers(self) -> None:
        # Happ: «Скрыть настройки серверов» подписка включает заголовком
        # hide-settings; по документации приложение выполняет его только вместе
        # с Provider ID (заголовок providerid). Оба сервера отдают одно и то же.
        text = self.render()
        self.assertEqual(text.count('add_header hide-settings "1";'), 2)
        self.assertNotIn("providerid", text)
        with_id = self.render(front_tunnel_subscription_provider_id="Ab3_x-9")
        self.assertEqual(with_id.count('add_header providerid "Ab3_x-9";'), 2)
        self.assertEqual(with_id.count('add_header hide-settings "1";'), 2)
        off = self.render(front_tunnel_subscription_hide_settings=False,
                          front_tunnel_subscription_provider_id="Ab3_x-9")
        self.assertNotIn("hide-settings", off)
        self.assertEqual(off.count('add_header providerid "Ab3_x-9";'), 2)
        # Заголовок с тем же именем из словаря владельца главнее.
        own = self.render(front_tunnel_subscription_headers={"Hide-Settings": "0", "ProviderID": "mine"},
                          front_tunnel_subscription_provider_id="Ab3_x-9")
        self.assertEqual(own.count('add_header Hide-Settings "0";'), 2)
        self.assertEqual(own.count('add_header ProviderID "mine";'), 2)
        self.assertNotIn('add_header hide-settings "1";', own)
        self.assertNotIn("Ab3_x-9", own)
        # Пустое значение в YAML (null, no, 0) - это «не задан», а не строка «None».
        for empty in (None, False, 0, ""):
            with self.subTest(provider=empty):
                cleared = self.render(front_tunnel_subscription_provider_id=empty)
                self.assertNotIn("providerid", cleared)
                self.assertEqual(cleared, text)
        for rendered in (text, with_id, off, own):
            self.assertNotIn("\n\n\n", rendered)
            self.assertNotIn("kalimera_subscription_extra", rendered)
        defaults = uplink.load_defaults()
        self.assertIs(defaults["front_tunnel_subscription_hide_settings"], True)
        self.assertEqual(defaults["front_tunnel_subscription_provider_id"], "")

    def test_without_the_feature_the_configuration_is_unchanged(self) -> None:
        self.assertEqual(self.render(front_tunnel_subscription_active=False), site.nginx_config(True))
        self.assertEqual(site.nginx_config(False, front_tunnel_subscription_active=False), site.nginx_config(False))
        for text in (site.nginx_config(True), site.nginx_config(False)):
            for needle in ("auth_request", "kalimera_subscription", "subscription-open", "8445", "relayed"):
                self.assertNotIn(needle, text)


class ProfileFlagTests(unittest.TestCase):
    """Значок сервера в Happ - флаг страны в начале имени профиля."""

    def name(self, code: object) -> str:
        rendered = uplink.render(uplink.MANAGER_TEMPLATE, uplink.context(front_vless_profile_flag=code))
        namespace: dict = {"__name__": "vless_user_flag_under_test"}
        exec(compile(rendered, "vless-user", "exec"), namespace)
        return namespace["profile_name"]("Kalimera")

    def test_flag_is_built_from_the_country_code(self) -> None:
        self.assertEqual(uplink.load_defaults()["front_vless_profile_flag"], "FM")
        self.assertEqual(self.name("FM"), f"{FLAG} Kalimera")
        self.assertEqual(self.name("SE"), "\U0001F1F8\U0001F1EA Kalimera")

    def test_without_a_valid_code_the_name_is_as_before(self) -> None:
        # Пустой код - без флага (значок-глобус). Код иного вида, в том числе
        # «NO» без кавычек (YAML читает его как false) и сам эмодзи, флага не
        # даёт; роль такое значение отклоняет ещё до установки.
        for code in ("", "fm", "FMX", "F", "F1", False, FLAG):
            with self.subTest(code=code):
                self.assertEqual(self.name(code), "Kalimera")
        tasks = (ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8")
        self.assertIn("(front_vless_profile_flag | string) is match('^([A-Z]{2})?$')", tasks)

    def bucket_name(self, code: object, main: object = "FM") -> str:
        rendered = uplink.render(uplink.MANAGER_TEMPLATE, uplink.context(
            front_vless_profile_flag=main, front_vless_bucket_profile_flag=code))
        namespace: dict = {"__name__": "vless_user_flag_under_test"}
        exec(compile(rendered, "vless-user", "exec"), namespace)
        return namespace["profile_name"]("Kalimera", namespace["BUCKET_FLAG_CODE"])

    def test_bucket_profiles_have_a_flag_of_their_own(self) -> None:
        # Профили канала через бакет отличимы в списке приложения: у них свой
        # флаг (HK - Гонконг), не тот, что у основных профилей.
        self.assertEqual(uplink.load_defaults()["front_vless_bucket_profile_flag"], "HK")
        self.assertEqual(self.bucket_name("HK"), f"{BUCKET_FLAG} Kalimera")
        # Тот же код, что у основных, - один значок у всех профилей.
        self.assertEqual(self.bucket_name("FM"), f"{FLAG} Kalimera")
        # Свой флаг от общего не зависит: без общего он остаётся.
        self.assertEqual(self.bucket_name("HK", main=""), f"{BUCKET_FLAG} Kalimera")
        # Без своего флага профиль канала идёт без значка, а не с общим.
        for code in ("", "hk", "HKG", "H", "H1", False, BUCKET_FLAG):
            with self.subTest(code=code):
                self.assertEqual(self.bucket_name(code), "Kalimera")
        tasks = (ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8")
        self.assertIn("(front_vless_bucket_profile_flag | string) is match('^([A-Z]{2})?$')", tasks)


class ProfileNameTests(unittest.TestCase):
    """Имена профилей: общее начало из inventory и окончание по назначению."""

    def namespace(self, **overrides: object) -> dict:
        rendered = uplink.render(uplink.MANAGER_TEMPLATE, uplink.context(**overrides))
        namespace: dict = {"__name__": "vless_user_names_under_test"}
        exec(compile(rendered, "vless-user", "exec"), namespace)
        return namespace

    def test_prefix_comes_from_the_inventory(self) -> None:
        self.assertEqual(uplink.load_defaults()["front_vless_profile_prefix"], "Kalimera-FRONT")
        default = self.namespace()
        self.assertEqual(default["PROFILE_PREFIX"], "Kalimera-FRONT")
        self.assertEqual(default["reserve_profile_name"](1), "Kalimera-FRONT-RESERVE")
        own = self.namespace(front_vless_profile_prefix="Home.VPN")
        self.assertEqual([own["reserve_profile_name"](position) for position in (1, 2, 5)],
                         ["Home.VPN-RESERVE", "Home.VPN-RESERVE-2", "Home.VPN-RESERVE-5"])

    def test_screen_facts_follow_what_nginx_really_sends(self) -> None:
        # Экран vless-user subscription называет защиту настроек, Provider ID и
        # срок обновления по тем же правилам, по которым nginx собирает
        # заголовки: словарь владельца главнее переменных, имя - без учёта регистра.
        def facts(**overrides: object) -> tuple:
            namespace = self.namespace(**overrides)
            return (namespace["SUBSCRIPTION_HIDE_SETTINGS"], namespace["SUBSCRIPTION_PROVIDER_ID_SET"],
                    namespace["SUBSCRIPTION_UPDATE_HOURS"])

        self.assertEqual(facts(), (True, False, "1"))
        self.assertEqual(facts(front_tunnel_subscription_provider_id="Ab3_x-9"), (True, True, "1"))
        self.assertEqual(facts(front_tunnel_subscription_hide_settings=False), (False, False, "1"))
        for empty in (None, False, 0, ""):
            with self.subTest(provider=empty):
                self.assertEqual(facts(front_tunnel_subscription_provider_id=empty), (True, False, "1"))
        own = {"Hide-Settings": "0", "ProviderID": "mine", "Profile-Update-Interval": 12, "profile-title": "X"}
        self.assertEqual(facts(front_tunnel_subscription_headers=own), (False, True, "12"))
        self.assertEqual(facts(front_tunnel_subscription_headers={"hide-settings": True},
                               front_tunnel_subscription_hide_settings=False), (True, False, ""))
        # Пустое начало имён в YAML - имена по умолчанию (роль такое значение отклоняет).
        self.assertEqual(self.namespace(front_vless_profile_prefix=None)["PROFILE_PREFIX"], "Kalimera-FRONT")

    def test_role_refuses_a_prefix_or_provider_id_that_would_break_the_files(self) -> None:
        tasks = (ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8")
        prefix = re.search(r"\(front_vless_profile_prefix \| default\('', true\) \| string\) is match\('([^']+)'\)",
                           tasks).group(1)
        provider = re.search(
            r"\(front_tunnel_subscription_provider_id \| default\('', true\) \| string\) is match\('([^']+)'\)",
            tasks).group(1)
        for good in ("Kalimera-FRONT", "Home.VPN", "a", "x" * 24):
            self.assertRegex(good, prefix)
        for bad in ("", "-Home", "Мой", 'a"b', "a b", "x" * 25, "a$b"):
            with self.subTest(prefix=bad):
                self.assertIsNone(re.match(prefix, bad))
        for good in ("", "Ab3_x-9", "x" * 64):
            self.assertRegex(good, provider)
        for bad in ('a"b', "a b", "a;b", "a$b", "x" * 65, "ключ"):
            with self.subTest(provider=bad):
                self.assertIsNone(re.match(provider, bad))
        # Знак $ совпадает и перед завершающим переводом строки: он проверяется отдельно.
        block = tasks[tasks.index("[front_vless_profile_prefix | default('', true) | string,"):]
        self.assertIn("front_tunnel_subscription_provider_id | default('', true) | string]", block[:200])
        self.assertIn(r"| select('search', '[\r\n]') | list | length == 0", block[:260])


class RoleTests(unittest.TestCase):
    TASKS = (ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8")

    def test_role_checks_the_settings_and_builds_the_files(self) -> None:
        for needle in (
            "front_tunnel_subscription_listen_port | int != front_xhttp_listen_port | int",
            "front_tunnel_subscription_dir is match('^/run/kalimera-[a-z0-9-]+$')",
            "front_tunnel_subscription_dir != front_vless_export_dir",
            "(front_tunnel_subscription_headers['profile-title'] | default('') | string | length) <= 25",
        ):
            self.assertIn(needle, self.TASKS)
        tasks = uplink.yaml.safe_load(self.TASKS)
        names = [task.get("name") for task in tasks]
        build = tasks[names.index("Сборка: файлы подписок внутри туннеля")]
        self.assertEqual(build["ansible.builtin.command"]["argv"][1], "subscription-refresh")
        # Сборка идёт после приёма списка и до проверки конфигурации Xray.
        self.assertLess(names.index("Передача: список «напрямую с телефона» в vless-user"), names.index(build["name"]))
        self.assertLess(names.index(build["name"]), names.index("Проверка конфигурации Xray-core перед применением"))
        removal = tasks[names.index("Удаление: служба и файлы подписок при отключении")]
        self.assertIn("item is match('^/run/kalimera-[a-z0-9-]+$')", " ".join(map(str, removal["when"])))

    def test_header_values_cannot_break_out_of_the_nginx_string(self) -> None:
        pattern = re.search(r"reject\('match', '([^']+)'\)", self.TASKS).group(1)
        for good in ("Kalimera", "1", "My VPN (home) #2", ""):
            self.assertRegex(good, pattern)
        for bad in ('a"b', "a$b", "a\\b", "a[b", "a]b", "строка", "a\nb", "x" * 201):
            with self.subTest(value=bad):
                self.assertIsNone(re.match(pattern, bad))

    def test_header_names_and_values_cannot_carry_a_line_break(self) -> None:
        # Знак $ совпадает и перед завершающим переводом строки: значение из
        # блочного скаляра YAML («Kalimera\n») проходило проверку набора знаков.
        pattern = re.search(r"reject\('match', '([^']+)'\)", self.TASKS).group(1)
        self.assertIsNotNone(re.match(pattern, "Kalimera\n"))
        block = self.TASKS[self.TASKS.index("(front_tunnel_subscription_headers | dict2items | map(attribute='key')"):]
        block = block[:block.index("fail_msg")]
        self.assertIn("front_tunnel_subscription_headers | dict2items | map(attribute='value')", block)
        self.assertIn(r"| select('search', '[\r\n]') | list | length == 0", block)

    def test_xray_is_restarted_when_it_runs_an_older_config(self) -> None:
        # Перезапуск Xray - обработчик синхронизации; deploy, прерванный до конца
        # роли, терял его, и правило подписки не начинало действовать.
        tasks = uplink.yaml.safe_load(self.TASKS)
        names = [task.get("name") for task in tasks]
        task = tasks[names.index("Проверка: Xray-core запущен с нынешней конфигурацией")]
        # Проверка смотрит и на файл юнита: новый юнит systemd сначала перечитывает.
        self.assertEqual(task["notify"], ["Перезагрузить модули systemd для Xray-core FRONT",
                                          "Перезапустить Xray-core FRONT"])
        self.assertEqual(task["changed_when"], "'stale' in front_xray_config_age.stdout")
        self.assertIn("--timestamp=unix --property=ActiveEnterTimestamp", task["ansible.builtin.shell"]["cmd"])
        self.assertLess(names.index("Синхронизация: пользователей с конфигурацией Xray-core"), names.index(task["name"]))
        self.assertLess(names.index(task["name"]), names.index("Включение: служба Xray-core FRONT"))

    def test_point_update_enables_the_subscription_only_with_the_nginx_server(self) -> None:
        # Точечное обновление nginx не трогает: без сервера на 127.0.0.1 правило
        # Xray вело бы на порт, который никто не слушает.
        tasks = uplink.yaml.safe_load((ROOT / "roles/front/tasks/client-export-update.yml").read_text(encoding="utf-8"))
        names = [task.get("name") for task in tasks]
        probe = tasks[names.index("Проверка сервера подписки в установленной конфигурации Nginx")]
        self.assertEqual(probe["ansible.builtin.command"]["argv"][2],
                         "listen 127.0.0.1:{{ front_tunnel_subscription_listen_port | int }} ssl")
        guard = names.index("Подписка внутри туннеля только при установленном сервере Nginx")
        self.assertIn("front_client_export_subscription_server.rc == 0",
                      tasks[guard]["ansible.builtin.set_fact"]["front_tunnel_subscription_active"])
        for later in ("Установка серверной конфигурации VLESS Encryption",
                      "Установка параметров полного клиентского VLESS JSON"):
            self.assertLess(guard, names.index(later))
        # Профиль и правило Xray включаются одной переменной.
        client = (ROOT / "roles/front/templates/vless-client-settings.json.j2").read_text(encoding="utf-8")
        self.assertIn('"enabled": {{ (front_tunnel_subscription_active | default(false) | bool) | to_json }}', client)

    def test_front_replacement_names_the_links_it_does_not_carry(self) -> None:
        # От заменяемого FRONT берётся только реестр: ему могли перестать доверять.
        manager = (ROOT / "roles/front/templates/vless-user.py.j2").read_text(encoding="utf-8")
        self.assertIn('"subscriptions": len(names & set(load_tokens()))', manager)
        installer = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn('links = state.get("subscriptions")', installer)
        self.assertIn("На новый сервер они не переносятся", installer)

    def test_gate_is_installed_started_by_a_socket_and_removed_with_the_feature(self) -> None:
        tasks = uplink.yaml.safe_load(self.TASKS)
        names = [task.get("name") for task in tasks]
        script = tasks[names.index("Установка: привратник одноразовых ссылок подписки")]
        self.assertEqual(script["ansible.builtin.template"]["dest"], "{{ front_tunnel_subscription_gate_path }}")
        self.assertEqual(script["ansible.builtin.template"]["mode"], "0755")
        socket = tasks[names.index("Включение: сокет привратника одноразовых ссылок")]["ansible.builtin.systemd_service"]
        self.assertEqual(socket["name"], "{{ front_tunnel_subscription_gate_unit }}.socket")
        self.assertIs(socket["enabled"], True)
        removal = tasks[names.index("Удаление: служба и файлы подписок при отключении")]
        for item in ("/etc/systemd/system/{{ front_tunnel_subscription_gate_unit }}.socket",
                     "/etc/systemd/system/{{ front_tunnel_subscription_gate_unit }}@.service",
                     "{{ front_tunnel_subscription_open_dir }}", "{{ front_tunnel_subscription_gate_path }}"):
            self.assertIn(item, removal["loop"])
        for needle in (
            "front_tunnel_subscription_open_dir is match('^/run/kalimera-[a-z0-9-]+$')",
            "front_tunnel_subscription_open_dir not in [front_tunnel_subscription_dir, front_vless_export_dir]",
            "front_tunnel_subscription_open_max_hours | int <= 168",
        ):
            self.assertIn(needle, self.TASKS)
        templates = ROOT / "roles/front/templates"
        socket_unit = (templates / "kalimera-front-subscription-gate.socket.j2").read_text(encoding="utf-8")
        self.assertIn("ListenStream=127.0.0.1:{{ front_tunnel_subscription_gate_port | int }}", socket_unit)
        self.assertIn("Accept=yes", socket_unit)
        service = (templates / "kalimera-front-subscription-gate@.service.j2").read_text(encoding="utf-8")
        for needle in ("StandardInput=socket", "User={{ front_tunnel_subscription_gate_user }}", "PrivateNetwork=true",
                       "ProtectSystem=strict", "ReadWritePaths=-{{ front_tunnel_subscription_open_dir }}",
                       "InaccessiblePaths=-{{ front_tunnel_subscription_dir }}",
                       "StandardError=null", "CapabilityBoundingSet=\n"):
            self.assertIn(needle, service)
        # Уборка закрывшихся ссылок: таймер не включён при загрузке, его запускает
        # и останавливает vless-user; служба идёт, только пока каталог не пуст.
        sweep = (templates / "kalimera-front-subscription-sweep.service.j2").read_text(encoding="utf-8")
        self.assertIn("ConditionDirectoryNotEmpty={{ front_tunnel_subscription_open_dir }}", sweep)
        self.assertIn("ExecStart={{ front_vless_user_command_path }} subscription-refresh", sweep)
        timer = (templates / "kalimera-front-subscription-sweep.timer.j2").read_text(encoding="utf-8")
        self.assertIn("OnUnitActiveSec=60", timer)
        self.assertNotIn("[Install]", timer)
        installed = tasks[names.index("Установка: уборка закрывшихся одноразовых ссылок")]
        self.assertEqual([item["suffix"] for item in installed["loop"]], [".service", ".timer"])
        self.assertIn("/etc/systemd/system/{{ front_tunnel_subscription_sweep_unit }}.timer", removal["loop"])
        self.assertNotIn("front_systemd_run_path", uplink.load_defaults())
        manifest = (ROOT / "roles/operations/templates/awg-managed-integrity.sh.j2").read_text(encoding="utf-8")
        self.assertIn("front_tunnel_subscription_gate_path | default('/usr/local/libexec/kalimera-front-subscription-gate')",
                      manifest)
        defaults = uplink.load_defaults()
        self.assertEqual(defaults["front_tunnel_subscription_open_grace_seconds"], 180)
        self.assertEqual(defaults["front_tunnel_subscription_open_max_hours"], 24)
        self.assertTrue(defaults["front_tunnel_subscription_open_dir"].startswith("/run/kalimera-"))

    def test_health_does_not_spend_an_open_link(self) -> None:
        health = (ROOT / "roles/health/templates/awg-health.sh.j2").read_text(encoding="utf-8")
        probe = health[health.index("front_subscription_first_key() {"):]
        probe = probe[:probe.index("\n}\n")]
        # Запрос проверки привратник засчитал бы как единственное скачивание.
        self.assertIn("front_tunnel_subscription_open_dir", probe)
        self.assertIn("|| continue", probe.split("front_tunnel_subscription_open_dir")[1].splitlines()[0])
        # Выбор ключа и запрос - под общим замком vless-user: ссылку не откроют между ними.
        public = health[health.index("front_subscription_is_not_public() {"):]
        public = public[:public.index("\n}\n")]
        self.assertIn("flock -s -w 20 9", public)
        self.assertIn(") 9>>/run/kalimera-vless-user.lock", public)
        # Отметку привратник переписывает на месте: читается она под общим замком.
        expired = health[health.index("front_subscription_has_no_expired_links() {"):]
        self.assertIn('flock -s "$state" jq -e', expired[:expired.index("\n}\n")])
        for needle in (
            "check_minor 'подписка: привратник одноразовых ссылок принимает запросы'",
            "check_minor 'подписка: открытых ссылок с истёкшим сроком нет' front_subscription_has_no_expired_links",
        ):
            self.assertIn(needle, health)

    def test_boot_service_waits_for_the_secrets_without_a_hard_dependency(self) -> None:
        unit = (ROOT / "roles/front/templates/kalimera-front-subscription.service.j2").read_text(encoding="utf-8")
        self.assertIn("ExecStart={{ front_vless_user_command_path }} subscription-refresh", unit)
        self.assertIn("After=local-fs.target {{ runtime_secrets_service_name", unit)
        self.assertNotIn("Requires=", unit)
        # Пока пакет не открыт, реестра нет: запуск пропускается, а не остаётся failed.
        self.assertIn("ConditionPathExists={{ front_vless_users_path }}", unit)
        # Зависимость через роль runtime_secrets перезапускала бы при deploy все
        # защищённые службы: в её списках этой службы нет.
        secrets = (ROOT / "roles/runtime_secrets/tasks/main.yml").read_text(encoding="utf-8")
        self.assertNotIn("front_tunnel_subscription_service_name", secrets)
        manifest = (ROOT / "roles/operations/templates/awg-managed-integrity.sh.j2").read_text(encoding="utf-8")
        self.assertIn("front_tunnel_subscription_service_name | default('kalimera-front-subscription.service')",
                      manifest)

    def test_state_files_live_in_the_sealed_directory(self) -> None:
        defaults = uplink.load_defaults()
        for name in ("front_vless_device_direct_path", "front_vless_reserves_path",
                     "front_tunnel_subscription_tokens_path"):
            self.assertTrue(defaults[name].startswith("{{ front_xray_state_dir }}/"), name)
        self.assertTrue(defaults["front_tunnel_subscription_dir"].startswith("/run/kalimera-"))
        runtime = (ROOT / "roles/runtime_secrets/templates/config.json.j2").read_text(encoding="utf-8")
        self.assertIn("{'source': '/usr/local/etc/xray', 'target': 'xray'}", runtime)

    def test_health_checks_that_the_file_is_not_public(self) -> None:
        health = (ROOT / "roles/health/templates/awg-health.sh.j2").read_text(encoding="utf-8")
        for needle in (
            "check 'подписка: открытый сервер Nginx не отдаёт файл по ключу (404)' front_subscription_is_not_public",
            "check_minor 'подписка: сервер файлов слушает только 127.0.0.1' front_subscription_listener_is_local",
            "check_minor 'подписка: сервер на 127.0.0.1 отдаёт файл по ключу' front_subscription_is_served_inside",
        ):
            self.assertIn(needle, health)
        # Ключ уходит в curl через стандартный ввод, а не аргументом.
        probe = health[health.index("front_subscription_answer() {"):health.index("front_subscription_first_key() {")]
        self.assertIn("--config -", probe)
        self.assertNotIn('"https://', probe.replace('url = \\"https://', ""))

    def test_gateway_names_the_new_commands(self) -> None:
        gateway = (ROOT / "roles/security/templates/kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        self.assertIn("Разрешено: vless-user list, status, domains, profiles, create, export, auto, subscription, bundle, bundle-import, direct, route, bucket, announce, delete", gateway)


class ParserTests(unittest.TestCase):
    SOURCE = (ROOT / "roles/front/templates/vless-user.py.j2").read_text(encoding="utf-8")

    def test_commands_are_wired(self) -> None:
        for needle in (
            'subparsers.add_parser(\n        "subscription",',
            'choices=("show", "check", "add", "exclude", "restore", "groups", "reset")',
            'subparsers.add_parser("subscription-refresh", help=argparse.SUPPRESS)',
            "return command_subscription(record, users, settings, args.new, args.off, args.open, args.close)",
            '"--open", nargs="?", type=int, const=1, default=None',
            'subscription.add_argument("--close", action="store_true"',
            "return command_direct([record], users, settings, args.action, args.values)",
            "remember_reserves(record[\"name\"], reserves)",
            "forget_devices(names, remaining, settings)",
            "return command_subscriptions(records, users, settings, args.new, args.off, args.open, args.close)",
        ):
            self.assertIn(needle, self.SOURCE)

    def test_delete_is_committed_before_the_cleanup_and_create_drops_leftovers(self) -> None:
        # Прерывание уборки возвращало пользователя, чьи ссылка и свой список уже
        # стёрты; а ключ, оставшийся от оборванного удаления, доставался новому
        # пользователю с тем же именем.
        # Поведение проверяет tests/test_vless_batch.py (команды целиком); здесь -
        # порядок шагов в тексте программы.
        delete = self.SOURCE[self.SOURCE.index('state["users"] = remaining'):]
        delete = delete[:delete.index("except BaseException:")]
        self.assertLess(delete.index("commit_users(state, settings)"), delete.index("touched = False"))
        self.assertLess(delete.index("touched = False"), delete.index("forget_removed(names, remaining, settings)"))
        commit = self.SOURCE[self.SOURCE.index("def commit_users("):self.SOURCE.index("def add_users(")]
        self.assertLess(commit.index("restart_xray()"), commit.index("persist_protected_state()"))
        create = self.SOURCE[self.SOURCE.index("def add_users("):self.SOURCE.index("def remaining_users(")]
        self.assertIn("forget_devices(names, users, settings)", create)
        self.assertIn("forget_exports(names)", create)
        self.assertLess(create.index("forget_devices("), create.index('state["users"].extend(records)'))

    def test_received_list_and_sync_rebuild_the_subscriptions(self) -> None:
        receive = self.SOURCE[self.SOURCE.index("def receive_client_direct("):self.SOURCE.index("def main() -> int:")]
        self.assertIn("refresh_subscriptions_quietly(users, settings)", receive)
        sync = self.SOURCE[self.SOURCE.index('if args.command == "sync":'):]
        sync = sync[:sync.index("return 0")]
        self.assertIn("refresh_subscriptions_quietly(users, settings)", sync)


if __name__ == "__main__":
    unittest.main()
