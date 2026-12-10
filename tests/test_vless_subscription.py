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

import contextlib
import io
import json
import os
import re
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
APPS = {"vk": ["vk.com", "userapi.com", "okcdn.ru"], "yandex": ["yandex.ru", "yandex.net"]}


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
        self.ns.update(
            DEVICE_DIRECT_FILE=self.root / "vless-direct.json", RESERVES_FILE=self.root / "vless-reserves.json",
            SUBSCRIPTION_TOKENS_FILE=self.root / "vless-subscriptions.json", SUBSCRIPTION_DIR=self.sub,
            EXPORT_DIR=self.root / "exports", subscription_owner=lambda: (os.getuid(), os.getgid()),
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

    def link(self, record: dict = PHONE, new: bool = False, off: bool = False) -> tuple[int, str, str]:
        return self.call("command_subscription", record, self.users, self.settings, new, off)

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
        self.assertEqual([profile["remarks"] for profile in profiles], ["Kalimera-FRONT-disguiseV3"])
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

    def test_remembered_reserves_put_the_reserve_profile_first(self) -> None:
        self.receive_list()
        token = self.token()
        self.ns["remember_reserves"]("phone", [self.reserve()])
        self.ns["refresh_subscriptions"](self.users, self.settings)
        profiles = self.profiles(token)
        self.assertEqual([profile["remarks"] for profile in profiles],
                         ["Kalimera-AUTO phone", "Kalimera-FRONT-disguiseV3"])
        tags = [outbound.get("tag") for outbound in profiles[0]["outbounds"]]
        self.assertEqual(tags[:2], ["kalimera-main", "kalimera-reserve-1"])
        self.assertEqual(self.direct_names(profiles[0]), self.direct_names(profiles[1]))
        # Файл резервов пережил чтение: теги назначаются по порядку заново.
        stored = self.ns["load_stored_reserves"]()
        self.assertEqual([item["tag"] for item in stored["phone"]], ["kalimera-reserve-1"])
        self.ns["remember_reserves"]("phone", None)
        self.ns["refresh_subscriptions"](self.users, self.settings)
        self.assertEqual(len(self.profiles(token)), 1)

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
        for index, profile in enumerate(self.profiles(token)):
            path = self.root / f"profile-{index}.json"
            path.write_text(json.dumps(profile), encoding="utf-8")
            for binary in binaries:
                with self.subTest(profile=profile["remarks"], binary=binary):
                    result = subprocess.run([binary, "run", "-test", "-c", str(path)], capture_output=True,
                                            text=True, timeout=120, check=False)
                    self.assertEqual(result.returncode, 0, result.stdout[-600:] + result.stderr[-600:])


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
        self.assertEqual(inner["settings"]["finalRules"],
                         [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": "8444"}])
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
                  "front_tunnel_subscription_headers": {"profile-title": "Kalimera", "profile-update-interval": "1"}}
        values.update(overrides)
        return site.nginx_config(True, **values)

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
        holders = [block for block in servers if "/run/kalimera-front-subscription" in block]
        self.assertEqual(len(holders), 1)
        inner = holders[0]
        self.assertEqual(re.findall(r"^\s*listen\s+([^;]+);", inner, flags=re.M), ["127.0.0.1:8444 ssl http2"])
        self.assertIn("access_log off;", inner)
        self.assertIn("error_log /dev/null crit;", inner)
        # Открытый сервер (порт 443, он же origin для CDN) о подписке не знает.
        public = next(block for block in servers if "listen 443 ssl http2;" in block)
        for needle in ("kalimera-front-subscription", "8444", "profile-title", "A-Za-z0-9_-"):
            self.assertNotIn(needle, public)

    def test_only_a_key_shaped_address_reaches_the_files(self) -> None:
        inner = self.servers(self.render())[-1]
        self.assertIn('location ~ "^/[A-Za-z0-9_-]{43}$" {', inner)
        location = inner[inner.index('location ~ "^/[A-Za-z0-9_-]{43}$"'):]
        location = location[:location.index("}\n") + 1]
        self.assertIn("default_type application/json;", location)
        self.assertIn('add_header profile-title "Kalimera";', location)
        self.assertIn('add_header profile-update-interval "1";', location)
        self.assertIn('add_header Cache-Control "no-store";', location)
        # Неверный ключ и любой другой адрес получают ответ открытого сайта.
        self.assertIn("try_files $uri @front_site;", location)
        self.assertEqual(inner.count("proxy_pass https://127.0.0.1:443;"), 2)
        self.assertNotIn("autoindex on", inner)

    def test_without_the_feature_the_configuration_is_unchanged(self) -> None:
        self.assertEqual(self.render(front_tunnel_subscription_active=False), site.nginx_config(True))
        self.assertEqual(site.nginx_config(False, front_tunnel_subscription_active=False), site.nginx_config(False))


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
        self.assertEqual(task["notify"], "Перезапустить Xray-core FRONT")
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
        self.assertIn("Разрешено: vless-user list, create, export, auto, subscription, direct, delete", gateway)


class ParserTests(unittest.TestCase):
    SOURCE = (ROOT / "roles/front/templates/vless-user.py.j2").read_text(encoding="utf-8")

    def test_commands_are_wired(self) -> None:
        for needle in (
            'subparsers.add_parser(\n        "subscription",',
            'choices=("show", "check", "add", "exclude", "restore", "groups", "reset")',
            'subparsers.add_parser("subscription-refresh", help=argparse.SUPPRESS)',
            "return command_subscription(record, users, settings, args.new, args.off)",
            "return command_direct(record, users, settings, args.action, args.values)",
            "remember_reserves(record[\"name\"], reserves)",
            "forget_device(args.name, remaining, settings)",
        ):
            self.assertIn(needle, self.SOURCE)

    def test_delete_is_committed_before_the_cleanup_and_create_drops_leftovers(self) -> None:
        # Прерывание уборки возвращало пользователя, чьи ссылка и свой список уже
        # стёрты; а ключ, оставшийся от оборванного удаления, доставался новому
        # пользователю с тем же именем.
        delete = self.SOURCE[self.SOURCE.index('state["users"] = remaining'):]
        delete = delete[:delete.index("except BaseException:")]
        self.assertLess(delete.index("persist_protected_state()"), delete.index("touched = False"))
        self.assertLess(delete.index("touched = False"), delete.index("forget_device(args.name, remaining, settings)"))
        create = self.SOURCE[self.SOURCE.index('if args.command == "create":'):self.SOURCE.index('state["users"].append(record)')]
        self.assertIn("forget_device(args.name, users, settings)", create)
        self.assertIn("forget_export(args.name)", create)

    def test_received_list_and_sync_rebuild_the_subscriptions(self) -> None:
        receive = self.SOURCE[self.SOURCE.index("def receive_client_direct("):self.SOURCE.index("def main() -> int:")]
        self.assertIn("refresh_subscriptions_quietly(users, settings)", receive)
        sync = self.SOURCE[self.SOURCE.index('if args.command == "sync":'):]
        sync = sync[:sync.index("return 0")]
        self.assertIn("refresh_subscriptions_quietly(users, settings)", sync)


if __name__ == "__main__":
    unittest.main()
