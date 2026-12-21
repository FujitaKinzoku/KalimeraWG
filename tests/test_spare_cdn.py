"""Запасной CDN: ещё один ресурс CDN с тем же источником.

Требование владельца: CDN - узкое место; если основной выйдет из строя, VLESS
должен идти через дополнительный CDN, который есть в подписке. Раньше второй
CDN можно было добавить только руками как «резервный каскад»: запись была
статичной, исчезала при `vless-user auto` и `bundle-import`, а awg-health о ней
не знал.

Здесь проверяются: профили подписки с запасным CDN (-SPARE и место в -AUTO между
основным CDN и резервными каскадами), холодный резерв (запасной CDN только
отдельным профилем, без проб с FRONT), проверка на FRONT, команды установщика и
их место в шлюзе администратора. С переменной KALIMERA_TEST_XRAY профили
проверяет настоящий Xray: xray run -test.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).parent))
# Установщик загружается первым: он импортирует настоящие pwd и fcntl, а тесты
# vless-user ставят на их место заглушки, если модули ещё не загружены.
from test_standby_exit import InstallerCase, deploy  # noqa: E402
import test_front_xhttp_uplink as uplink  # noqa: E402
import test_vless_client_direct as direct  # noqa: E402
import test_vless_subscription as sub  # noqa: E402

ROOT = Path(__file__).parents[1]
SPARE = "spare.example.invalid"
SPARE2 = "spare2.example.invalid"
MAIN = "edge.example.invalid"
FLAG = sub.FLAG


def manager(**overrides: object) -> dict:
    """Программа vless-user этого FRONT, собранная с запасным CDN."""
    rendered = uplink.render(uplink.MANAGER_TEMPLATE, uplink.context(**overrides))
    namespace: dict = {"__name__": "vless_user_spare_cdn_under_test"}
    exec(compile(rendered, "vless-user", "exec"), namespace)
    return namespace


class SpareCase(sub.Case):
    DOMAINS: list = [SPARE]
    AUTO = True

    def setUp(self) -> None:
        values = {"front_spare_cdn_domains": self.DOMAINS, "front_spare_cdn_auto": self.AUTO}
        with mock.patch.object(direct, "manager", lambda: manager(**values)):
            super().setUp()
        self.values = values
        self.settings = sub.settings(**values)
        self.ns["PROFILE_SETS_FILE"] = self.root / "vless-profile-sets.json"

    def names(self, token: str) -> list:
        return [profile["remarks"].replace(f"{FLAG} Kalimera-FRONT-", "") for profile in self.profiles(token)]

    def subscription(self, reserves: bool = False) -> tuple:
        self.receive_list()
        token = self.token()
        if reserves:
            self.ns["remember_reserves"]("phone", [self.reserve()])
            self.ns["refresh_subscriptions"](self.users, self.settings)
        return token, self.profiles(token)

    @staticmethod
    def by_tag(profile: dict) -> dict:
        return {outbound.get("tag"): outbound for outbound in profile["outbounds"]}


class WarmTests(SpareCase):
    """Запасной CDN в профиле AUTO: переключение само."""

    def test_subscription_gets_auto_main_and_spare_without_any_reserve_cascade(self) -> None:
        # Раньше AUTO собирался только с резервным каскадом; с запасным CDN ему
        # есть из чего выбирать и без него.
        token, profiles = self.subscription()
        self.assertEqual(self.names(token), ["AUTO", "MAIN", "SPARE"])
        auto = self.by_tag(profiles[0])
        self.assertEqual([outbound.get("tag") for outbound in profiles[0]["outbounds"]][:2],
                         ["kalimera-main", "kalimera-spare-1"])
        main, spare = auto["kalimera-main"], auto["kalimera-spare-1"]
        self.assertEqual((main["settings"]["address"], spare["settings"]["address"]), (MAIN, SPARE))
        # Тот же FRONT и тот же пользователь: отличается только клиентский домен.
        for part in ("id", "encryption", "port", "flow"):
            self.assertEqual(spare["settings"][part], main["settings"][part])
        stream = spare["streamSettings"]
        self.assertEqual(stream["tlsSettings"]["serverName"], SPARE)
        self.assertEqual(stream["xhttpSettings"]["host"], SPARE)
        self.assertEqual(stream["xhttpSettings"]["path"], main["streamSettings"]["xhttpSettings"]["path"])
        self.assertEqual(stream["xhttpSettings"]["extra"]["headers"]["Referer"], f"https://{SPARE}/")
        self.assertEqual(main["streamSettings"]["xhttpSettings"]["extra"]["headers"]["Referer"], f"https://{MAIN}/")
        different = json.loads(json.dumps(spare).replace(SPARE, MAIN).replace("kalimera-spare-1", "kalimera-main"))
        self.assertEqual(different, main)

    def test_spare_is_used_only_when_the_main_cdn_is_excluded(self) -> None:
        _token, profiles = self.subscription()
        routing = profiles[0]["routing"]
        balancer = routing["balancers"][0]
        self.assertEqual(balancer["selector"], ["kalimera-main", "kalimera-spare-1"])
        self.assertEqual(balancer["fallbackTag"], "kalimera-main")
        self.assertEqual(profiles[0]["burstObservatory"]["subjectSelector"], ["kalimera-main", "kalimera-spare-1"])
        # Цена запасного пути та же, что была у первого резерва: множитель 10 000.
        self.assertEqual(balancer["strategy"]["settings"]["costs"],
                         [{"regexp": True, "match": "^kalimera-spare-1$", "value": 10_000 ** 2}])
        # Имена обоих CDN Xray разрешает сам, мимо туннеля.
        direct_dns = [server for server in profiles[0]["dns"]["servers"] if isinstance(server, dict)]
        self.assertTrue(direct_dns)
        for server in direct_dns:
            self.assertEqual(server["domains"], [f"full:{MAIN}", f"full:{SPARE}"])
            self.assertIs(server["skipFallback"], True)
        # Подписка по-прежнему идёт через основной путь этого каскада.
        self.assertEqual(routing["rules"][0]["outboundTag"], "kalimera-main")

    def test_order_is_main_cdn_then_spare_cdn_then_reserve_cascades(self) -> None:
        token, profiles = self.subscription(reserves=True)
        self.assertEqual(self.names(token), ["AUTO", "MAIN", "SPARE", "RESERVE"])
        tags = [outbound.get("tag") for outbound in profiles[0]["outbounds"]][:3]
        self.assertEqual(tags, ["kalimera-main", "kalimera-spare-1", "kalimera-reserve-1"])
        costs = profiles[0]["routing"]["balancers"][0]["strategy"]["settings"]["costs"]
        self.assertEqual([item["match"] for item in costs], ["^kalimera-spare-1$", "^kalimera-reserve-1$"])
        values = [item["value"] for item in costs]
        self.assertEqual(values[0], 10_000 ** 2)
        self.assertGreater(values[1], values[0] * 1000)
        # Предел прежний: множитель не больше 3e9, иначе Xray переполнит счёт времени.
        self.assertLessEqual(values[1], 3_000_000_000 ** 2)
        # Профиль резервного каскада запасного CDN не содержит: это другой каскад.
        reserve = self.by_tag(profiles[3])
        self.assertNotIn("kalimera-spare-1", reserve)

    def test_spare_profile_is_this_cascade_through_the_other_domain(self) -> None:
        _token, profiles = self.subscription()
        spare = profiles[2]
        self.assertEqual(spare["remarks"], f"{FLAG} Kalimera-FRONT-SPARE")
        self.assertEqual([outbound.get("tag") for outbound in spare["outbounds"]], ["proxy", "direct", "block"])
        self.assertEqual(spare["outbounds"][0]["settings"]["address"], SPARE)
        # Запрос подписки через запасной CDN приходит на этот же FRONT.
        self.assertEqual(spare["routing"]["rules"][0]["domain"], [f"full:{sub.ORIGIN}"])
        self.assertEqual(spare["routing"]["rules"][0]["outboundTag"], "proxy")
        self.assertEqual(spare["routing"]["rules"][-1], {"network": "tcp,udp", "outboundTag": "proxy", "type": "field"})
        # Список «напрямую» тот же, что в остальных профилях набора.
        self.assertEqual(self.direct_names(spare), self.direct_names(profiles[1]))

    def test_listing_says_what_each_profile_is(self) -> None:
        described = self.ns["subscription_set"](sub.PHONE, self.settings, None)
        self.assertEqual(described, [
            ("Kalimera-FRONT-AUTO", "этот каскад через основной и запасной CDN: переключение само при отказе"),
            ("Kalimera-FRONT-MAIN", f"только этот каскад · {MAIN}"),
            ("Kalimera-FRONT-SPARE", f"этот каскад через запасной CDN · {SPARE}"),
        ])
        with_reserve = self.ns["subscription_set"](sub.PHONE, self.settings, [self.reserve()])
        self.assertEqual(with_reserve[0][1],
                         "этот каскад через основной и запасной CDN и резервный: переключение само при отказе")
        self.assertEqual([name for name, _text in with_reserve][-1], "Kalimera-FRONT-RESERVE")

    def test_spare_domain_is_not_accepted_as_a_reserve_cascade(self) -> None:
        # Раньше второй CDN добавляли руками как «резерв»: копией своего профиля с
        # другим доменом. Теперь это отказ с тем же объяснением, что для своих доменов.
        own = self.ns["client_config"](sub.PHONE, self.settings)
        own["outbounds"][0] = self.ns["proxy_outbound"](sub.PHONE, self.settings, "cdn", "proxy", SPARE)
        path = self.root / "own-spare.json"
        path.write_text(json.dumps(own), encoding="utf-8")
        with self.assertRaises(SystemExit):
            code, _out, err = self.call("load_reserve_outbound", str(path), self.settings, "kalimera-reserve-1")
            self.assertIn("Профиль резерва выдан этим же FRONT", err)
            raise SystemExit(code)
        # И в список «напрямую» устройства домен каскада не попадает.
        code, _out, err = self.call("normalize_device_domains", [SPARE], self.settings)
        self.assertEqual(code, 2)
        self.assertIn("Домены самого каскада в список не входят", err)

    def test_device_set_may_leave_the_spare_profile_out(self) -> None:
        self.receive_list()
        token = self.token()
        self.assertEqual(self.ns["PROFILE_KINDS"], ("auto", "main", "spare", "reserve"))
        code, out, err = self.call("command_profiles", self.users, self.settings, "phone", "auto,main", None)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.names(token), ["AUTO", "MAIN"])
        code, out, err = self.call("command_profiles", self.users, self.settings, "phone", "spare", None)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.names(token), ["SPARE"])
        code, _out, err = self.call("command_profiles", self.users, self.settings, "phone", "spear", None)
        self.assertEqual(code, 2)
        self.assertIn("auto, main, spare, reserve через запятую или all", err)

    def test_real_xray_accepts_the_profiles(self) -> None:
        binaries = direct.xray_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_XRAY не задан")
        generated = subprocess.run([binaries[0], "vlessenc"], capture_output=True, text=True, timeout=60).stdout
        encryption = next(line.split('"')[3] for line in generated.splitlines()
                          if line.startswith('"encryption"') and ".0rtt." in line)
        self.settings = sub.settings(front_vless_encryption=encryption, **self.values)
        _token, profiles = self.subscription(reserves=True)
        self.assertEqual(len(profiles), 4)
        for index, profile in enumerate(profiles):
            path = self.root / f"profile-{index}.json"
            path.write_text(json.dumps(profile), encoding="utf-8")
            for binary in binaries:
                with self.subTest(profile=profile["remarks"], binary=binary):
                    result = subprocess.run([binary, "run", "-test", "-c", str(path)], capture_output=True,
                                            text=True, timeout=120, check=False)
                    self.assertEqual(result.returncode, 0, result.stdout[-600:] + result.stderr[-600:])


class ColdTests(SpareCase):
    """Холодный резерв: запасной CDN только отдельным профилем."""

    AUTO = False

    def test_spare_stays_out_of_auto_and_is_a_profile_of_its_own(self) -> None:
        token, profiles = self.subscription()
        # Без резервного каскада AUTO собрать не из чего: запасной CDN в него не входит.
        self.assertEqual(self.names(token), ["MAIN", "SPARE"])
        self.assertEqual(profiles[1]["outbounds"][0]["settings"]["address"], SPARE)
        self.ns["remember_reserves"]("phone", [self.reserve()])
        self.ns["refresh_subscriptions"](self.users, self.settings)
        profiles = self.profiles(token)
        self.assertEqual(self.names(token), ["AUTO", "MAIN", "SPARE", "RESERVE"])
        # Телефон не опрашивает запасной CDN: в AUTO его нет вовсе.
        text = json.dumps(profiles[0])
        self.assertNotIn(SPARE, text)
        self.assertEqual(profiles[0]["burstObservatory"]["subjectSelector"], ["kalimera-main", "kalimera-reserve-1"])
        self.assertEqual(profiles[0]["routing"]["balancers"][0]["strategy"]["settings"]["costs"],
                         self.ns["reserve_costs"](1))
        described = self.ns["subscription_set"](sub.PHONE, self.settings, [self.reserve()])
        self.assertEqual(described[0][1], "этот каскад и резервный: переключение само при отказе")

    def test_front_sends_no_probe_through_a_cold_spare(self) -> None:
        cold = health_block(front_spare_cdn_domains=[SPARE], front_spare_cdn_auto=False)
        self.assertNotIn(SPARE, cold)
        self.assertNotIn("запасной CDN", cold)
        warm = health_block(front_spare_cdn_domains=[SPARE, SPARE2])
        self.assertEqual(warm.count("check_minor 'аплинк packet-up через запасной CDN доходит до Xray "
                                    "(GET без тела)' \\\n    front_uplink_reaches_xray "), 2)
        self.assertIn(f"front_uplink_reaches_xray {SPARE}\n", warm)
        self.assertIn(f"front_uplink_reaches_xray {SPARE2}\n", warm)
        # Отказ запасного CDN - замечание, основной путь остаётся обязательной проверкой.
        self.assertIn("\ncheck 'аплинк packet-up через CDN доходит до Xray (GET без тела)' \\\n", warm)
        self.assertEqual(health_block().count("запасной CDN"), health_block().count("# Запасной CDN"))


class TwoSparesTests(SpareCase):
    DOMAINS = [SPARE, SPARE2]

    def test_each_spare_gets_its_own_profile_and_place_in_auto(self) -> None:
        token, profiles = self.subscription(reserves=True)
        self.assertEqual(self.names(token), ["AUTO", "MAIN", "SPARE", "SPARE-2", "RESERVE"])
        self.assertEqual([outbound.get("tag") for outbound in profiles[0]["outbounds"]][:4],
                         ["kalimera-main", "kalimera-spare-1", "kalimera-spare-2", "kalimera-reserve-1"])
        self.assertEqual(profiles[3]["outbounds"][0]["settings"]["address"], SPARE2)
        values = [item["value"] for item in profiles[0]["routing"]["balancers"][0]["strategy"]["settings"]["costs"]]
        self.assertEqual(values, sorted(values))
        self.assertEqual(len(set(values)), 3)
        self.assertLessEqual(values[-1], 3_000_000_000 ** 2)

    def test_domains_of_the_front_itself_and_repeats_are_dropped(self) -> None:
        settings = dict(self.settings)
        settings["spare_cdn"] = {"domains": [MAIN, SPARE, SPARE, "not a domain", 7, SPARE2, "third.example.invalid"],
                                 "auto": True}
        self.assertEqual(self.ns["spare_domains"](settings), [SPARE, SPARE2])


class PlainFrontTests(sub.Case):
    """FRONT без запасного CDN: всё как было."""

    def test_nothing_changes_without_a_spare_cdn(self) -> None:
        self.assertEqual(self.ns["PROFILE_KINDS"], ("auto", "main", "reserve"))
        self.assertEqual(self.ns["spare_domains"](self.settings), [])
        self.assertEqual(self.settings["spare_cdn"], {"domains": [], "auto": True})
        # Домены в настройках без записи о запасном CDN у программы ничего не включают.
        forged = dict(self.settings, spare_cdn={"domains": [SPARE], "auto": True})
        self.assertEqual(self.ns["spare_domains"](forged), [])
        self.assertEqual(self.ns["available_profiles"](None, None), ["main"])
        code, _out, err = self.call("command_profiles", self.users, self.settings, "phone", "spare", None)
        self.assertEqual(code, 2)
        self.assertIn("auto, main, reserve через запятую или all", err)
        # Цены резервов прежние.
        self.assertEqual(self.ns["reserve_costs"](1), [{"regexp": True, "match": "^kalimera-reserve-1$",
                                                       "value": 10_000 ** 2}])
        self.assertEqual(self.ns["backup_costs"]([]), [])
        self.assertEqual(self.ns["reserve_costs"](3), self.ns["backup_costs"](
            ["kalimera-reserve-1", "kalimera-reserve-2", "kalimera-reserve-3"]))

    def test_front_without_cdn_never_gets_a_spare_profile(self) -> None:
        namespace = manager(front_spare_cdn_domains=[SPARE], front_access_modes=["direct"])
        self.assertEqual(namespace["PROFILE_KINDS"], ("auto", "main", "reserve"))


def health_block(**overrides: object) -> str:
    """Проверки CDN в awg-health этого FRONT."""
    template = (ROOT / "roles/health/templates/awg-health.sh.j2").read_text(encoding="utf-8")
    start = template.index("{% if 'cdn' in front_access_modes %}\ncheck 'TLS endpoint CDN")
    end = template.index("{% if front_entry_reality_stopped", start)
    values = uplink.context(**overrides)
    values.setdefault("front_replacement_state", "active")
    return uplink.environment().from_string(template[start:end]).render(**values)


class RoleTests(unittest.TestCase):
    def test_role_refuses_a_wrong_spare_setting(self) -> None:
        tasks = (ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8")
        for needle in (
            "front_spare_cdn_domains | length <= 2",
            "(front_spare_cdn_domains | length == 0) or ('cdn' in front_access_modes)",
            "front_spare_cdn_domains | intersect([front_cdn_domain, front_origin_domain]) | length == 0",
        ):
            self.assertIn(needle, tasks)
        defaults = yaml.safe_load((ROOT / "roles/front/defaults/main.yml").read_text(encoding="utf-8"))
        self.assertEqual((defaults["front_spare_cdn_domains"], defaults["front_spare_cdn_auto"]), ([], True))

    def test_self_heal_knows_the_check_and_does_not_restart_xray_for_it(self) -> None:
        table = (ROOT / "roles/health/templates/awg-self-heal.sh.j2").read_text(encoding="utf-8")
        row = table[table.index("'аплинк packet-up через запасной CDN доходит до Xray (GET без тела)')"):]
        self.assertTrue(row.split("\n")[1].strip().startswith("plan_reason='external:ресурс запасного CDN"))

    def test_remote_channel_accepts_the_new_profile_kinds(self) -> None:
        remote = (ROOT / "roles/cascade_check/templates/kalimera-remote.py.j2").read_text(encoding="utf-8")
        import re

        pattern = re.search(r'PROFILES_RE = re\.compile\(r"([^"]+)"\)', remote).group(1)
        for good in ("all", "spare", "auto,main,spare,reserve", "main,bucket", "auto,main,spare,reserve,bucket"):
            self.assertRegex(good, pattern)
        for bad in ("spear", "auto;spare", "auto,main,spare,reserve,bucket,main", "", "auto, spare"):
            self.assertNotRegex(bad, pattern)


class InstallerTests(InstallerCase):
    """kalimera-deploy --resume --enable-spare-cdn и --disable-spare-cdn."""

    def setUp(self) -> None:
        super().setUp()
        deploy.yaml_write(self.front_path, {
            "awg_node_role": "front", "front_enabled": True, "front_relay_enabled": True,
            "front_access_modes": ["cdn"], "front_cdn_domain": "cdn.example.com",
            "front_origin_domain": "front.example.com", "front_xhttp_path": "/Path123",
        })

    def enable(self, answers: tuple, decisions: tuple, statuses: dict) -> tuple:
        typed, decided = iter(answers), iter(decisions)
        asked: list = []

        def status(url: str, timeout: float = 10.0, address: str = "") -> object:
            asked.append(url)
            return statuses.get(url.split("/")[2])

        with mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(typed)), \
                mock.patch.object(deploy, "prompt_bool", side_effect=lambda *_a, **_k: next(decided)) as confirmed, \
                mock.patch.object(deploy, "http_status", side_effect=status), \
                mock.patch.object(deploy, "ui_panel") as panel, mock.patch("builtins.print") as printed:
            self.confirmed, self.panel, self.printed = confirmed, panel, printed
            result = deploy.enable_spare_cdn(self.production)
        self.asked = asked
        return result

    def shown(self) -> str:
        return " ".join(str(call.args[0]) for call in self.printed.call_args_list if call.args)

    def front(self) -> dict:
        return deploy.load_yaml(self.front_path)

    def test_spare_cdn_that_reaches_this_front_is_written_to_the_inventory(self) -> None:
        good = {"front.example.com": 400, "cdn2.example.net": 400}
        self.assertTrue(self.enable(("CDN2.Example.net.",), (True,), good))
        front = self.front()
        self.assertEqual((front["front_spare_cdn_domains"], front["front_spare_cdn_auto"]), (["cdn2.example.net"], True))
        # Один и тот же запрос на некэшируемый путь: напрямую и через запасной CDN.
        self.assertEqual(self.asked, ["https://front.example.com/Path123", "https://cdn2.example.net/Path123"])
        text = " ".join(self.panel.call_args.args[1])
        self.assertIn("источником: front.example.com", text)
        self.assertIn("Холодный резерв", text)
        self.assertIn("войдёт в профили -AUTO и -SPARE", self.shown())
        # Остальные настройки FRONT не тронуты.
        self.assertEqual((front["front_cdn_domain"], front["front_xhttp_path"]), ("cdn.example.com", "/Path123"))
        # Повтор без изменений ничего не пишет.
        before = self.front_path.read_text(encoding="utf-8")
        self.assertFalse(self.enable((), (False, True), good))
        self.assertEqual(self.front_path.read_text(encoding="utf-8"), before)

    def test_cold_reserve_and_a_second_domain(self) -> None:
        good = {"front.example.com": 400, "cdn2.example.net": 400, "cdn3.example.org": 400}
        self.assertTrue(self.enable(("cdn2.example.net",), (False,), good))
        self.assertIs(self.front()["front_spare_cdn_auto"], False)
        self.assertIn("в холодном резерве, только профиль -SPARE", self.shown())
        # Второй домен; режим меняется той же командой.
        self.assertTrue(self.enable(("cdn3.example.org",), (True, True), good))
        self.assertEqual(self.front()["front_spare_cdn_domains"], ["cdn2.example.net", "cdn3.example.org"])
        self.assertIs(self.front()["front_spare_cdn_auto"], True)
        # Третий не подключается: только режим.
        self.assertTrue(self.enable((), (False,), good))
        self.assertIn("больше не подключается", self.shown())
        self.assertEqual(len(self.front()["front_spare_cdn_domains"]), 2)

    def test_domain_that_does_not_lead_to_this_front_is_not_accepted(self) -> None:
        before = self.front_path.read_text(encoding="utf-8")
        cases = (
            ({"front.example.com": 400, "cdn2.example.net": 404}, "приходит ответ 404, а от самого FRONT - 400"),
            ({"front.example.com": 400}, "не отвечает по HTTPS"),
            ({"front.example.com": 502, "cdn2.example.net": 502}, "сам FRONT не ответил по HTTPS"),
            ({"cdn2.example.net": 400}, "сам FRONT не ответил по HTTPS"),
        )
        for statuses, reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaises(SystemExit) as stopped:
                    self.enable(("cdn2.example.net", "-"), (), statuses)
                self.assertEqual(stopped.exception.code, 0)
                self.assertIn(reason, self.shown())
                self.assertEqual(self.front_path.read_text(encoding="utf-8"), before)
        for domain, reason in (("cdn.example.com", "основного CDN"), ("front.example.com", "самого FRONT"),
                               ("not a domain", "нужно доменное имя"), ("", "нужно доменное имя")):
            with self.subTest(domain=domain):
                self.assertIn(reason, deploy.spare_cdn_problem(domain, self.front()))
        # Исправленный ввод принимается в том же запуске.
        statuses = {"front.example.com": 400, "cdn2.example.net": 400}
        self.assertTrue(self.enable(("cdn.example.com", "", "cdn2.example.net"), (True,), statuses))

    def test_front_without_cdn_or_without_front_is_told_what_to_do(self) -> None:
        front = self.front()
        front["front_access_modes"] = ["direct"]
        deploy.yaml_write(self.front_path, front)
        with self.assertRaises(SystemExit) as stopped:
            self.enable((), (), {})
        self.assertIn("который работает через CDN", str(stopped.exception))
        self.front_path.unlink()
        with self.assertRaises(SystemExit) as stopped:
            self.enable((), (), {})
        self.assertIn("--enable-front", str(stopped.exception))

    def test_disable_takes_the_domains_out(self) -> None:
        with mock.patch("builtins.print") as printed:
            self.assertFalse(deploy.disable_spare_cdn(self.production))
        self.assertIn("не подключён", printed.call_args.args[0])
        self.assertTrue(self.enable(("cdn2.example.net",), (True,), {"front.example.com": 400, "cdn2.example.net": 400}))
        with mock.patch("builtins.print") as printed:
            self.assertTrue(deploy.disable_spare_cdn(self.production))
        front = self.front()
        self.assertNotIn("front_spare_cdn_domains", front)
        self.assertNotIn("front_spare_cdn_auto", front)
        self.assertIn("ресурс CDN у провайдера удалите сами", printed.call_args.args[0])

    def test_commands_are_wired_everywhere(self) -> None:
        self.assertEqual(deploy.FEATURE_TITLES["spare-cdn"], "запасной CDN")
        flags = [switch.flag for switch in deploy.FEATURE_SWITCHES]
        self.assertIn("--enable-spare-cdn", flags)
        self.assertIn("--disable-spare-cdn", flags)
        gateway = (ROOT / "roles/security/templates/kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        # Команда меняет только состав клиентских профилей: пароль sudo не нужен.
        self.assertIn("'--resume --enable-spare-cdn'|'--resume --disable-spare-cdn'|", gateway)
        self.assertIn("--enable-spare-cdn, --disable-spare-cdn,", gateway)
        self.assertIn("--enable-spare-cdn|--disable-spare-cdn|", gateway)
        source = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn("Запасной CDN подключён, каскад проверен.", source)
        self.assertIn("Запасной CDN отключён, каскад проверен.", source)


if __name__ == "__main__":
    unittest.main()
