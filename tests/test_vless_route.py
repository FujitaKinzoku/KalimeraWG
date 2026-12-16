"""vless-user для меню kalimera на ENTRY: список в JSON, путь домена, резервы из stdin.

Меню на ENTRY показывает устройства VLESS вместе с AmneziaWG и отвечает, каким
путём сайт пойдёт с каждого устройства. Файлов FRONT на ENTRY нет, поэтому
профили резервных каскадов передаются в stdin, несколько - одним списком. Здесь
проверяются эти три формы: в ответах нет идентификаторов пользователей и ключей
ссылок, путь считается так же, как правила профиля, а прежние формы не меняются.
"""

from __future__ import annotations

import io
import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import test_vless_client_direct as direct  # noqa: E402
import test_vless_subscription as sub  # noqa: E402

ROOT = Path(__file__).parents[1]
PROGRAM = ROOT / "roles" / "front" / "templates" / "vless-user.py.j2"
PHONE, TABLET = sub.PHONE, sub.TABLET


class RouteTests(sub.Case):
    def route(self, *domains: str, as_json: bool = True) -> tuple:
        code, out, err = self.call("command_route", self.users, self.settings, list(domains), as_json)
        return code, (json.loads(out) if as_json and code == 0 else out), err

    def test_every_device_answers_by_its_own_list(self) -> None:
        self.receive_list()
        self.device("exclude", "sberbank.ru")
        self.device("add", "own.example.net", record=TABLET)
        code, answer, _err = self.route("Sberbank.RU.", "own.example.net", "foreign.example.org")
        self.assertEqual(code, 0)
        self.assertEqual(answer["domains"], ["sberbank.ru", "own.example.net", "foreign.example.org"])
        self.assertIs(answer["list_received"], True)
        phone, tablet = answer["devices"][PHONE["name"]], answer["devices"][TABLET["name"]]
        # Своё исключение телефона убирает запись группы из его профиля; у планшета она действует.
        self.assertEqual(phone["routes"]["sberbank.ru"][0], "cascade")
        self.assertEqual(tablet["routes"]["sberbank.ru"], ["direct", "sberbank.ru"])
        self.assertEqual(phone["routes"]["own.example.net"], ["cascade", ""])
        self.assertEqual(tablet["routes"]["own.example.net"], ["direct", "own.example.net"])
        self.assertEqual(phone["routes"]["foreign.example.org"], ["cascade", ""])
        self.assertEqual((phone["own_list"], tablet["own_list"]), (True, True))

    def test_answer_matches_the_check_of_one_device(self) -> None:
        # Тот же расчёт, что у vless-user direct ИМЯ check: правила профиля.
        self.receive_list(sub.document(**{"except": ["music.sberbank.ru"]}))
        self.device("add", "example.org")
        names = ["music.sberbank.ru", "online.sberbank.ru", "example.org", "www.example.org", "vk.com"]
        _code, answer, _err = self.route(*names)
        _code, text, _err = self.device("check", *names)
        for name in names:
            way = answer["devices"][PHONE["name"]]["routes"][name][0]
            line = next(line for line in text.splitlines() if line.startswith(name + ":"))
            self.assertEqual("напрямую с телефона" in line, way == "direct", line)

    def test_profile_age_is_reported(self) -> None:
        self.receive_list()
        _code, answer, _err = self.route("sberbank.ru")
        self.assertEqual({device["profile"] for device in answer["devices"].values()}, {"never"})
        self.assertEqual(self.link()[0], 0)
        _code, answer, _err = self.route("sberbank.ru")
        self.assertEqual(answer["devices"][PHONE["name"]]["profile"], "subscription")
        self.assertEqual(answer["devices"][TABLET["name"]]["profile"], "never")

    def test_text_form_names_each_device_and_the_rule(self) -> None:
        self.receive_list()
        code, out, err = self.route("sberbank.ru", "foreign.example.org", as_json=False)
        self.assertEqual((code, err), (0, ""))
        lines = out.splitlines()
        self.assertEqual(lines[0], "sberbank.ru:")
        self.assertRegex(lines[1], rf"^  {PHONE['name']} +напрямую с телефона \(правило sberbank\.ru\) · профиль выпущен")
        self.assertIn("foreign.example.org:", lines)
        self.assertRegex(out, rf"  {TABLET['name']} +через каскад \(в списке «напрямую» нет\)")

    def test_list_not_received_yet_is_said_aloud(self) -> None:
        code, out, err = self.route("sberbank.ru", as_json=False)
        self.assertEqual(code, 0)
        self.assertIn("через каскад", out)
        self.assertIn("ещё не получен с ENTRY", err)
        self.assertIs(self.route("sberbank.ru")[1]["list_received"], False)

    def test_bad_domains_are_refused(self) -> None:
        for names in (["не домен"], ["a b"], []):
            code, out, err = self.route(*names)
            self.assertEqual((code, out), (2, ""))
            self.assertTrue(err)


class ListTests(sub.Case):
    def listing(self) -> dict:
        code, out, err = self.call("list_document", self.users, self.settings)
        self.assertIsInstance(code, dict, err)
        self.assertEqual(out, "")
        return code

    def test_json_list_carries_states_and_no_secrets(self) -> None:
        self.receive_list()
        token = self.token()
        self.device("add", "own.example.net", record=TABLET)
        value = self.listing()
        self.assertEqual((value["schema"], value["list_received"], value["subscription"]), (1, True, True))
        self.assertEqual(set(value["users"][0]), {"name", "mode", "address", "profile", "status", "subscribed",
                                                  "own_list", "delivery", "profiles", "own_profiles"})
        phone, tablet = value["users"]
        self.assertEqual((phone["name"], phone["profile"], phone["status"], phone["subscribed"]),
                         (PHONE["name"], "по подписке", "OK", True))
        self.assertEqual((tablet["own_list"], tablet["status"], tablet["subscribed"]), (True, "WARN", False))
        # Ни идентификаторов пользователей, ни ключа ссылки подписки в ответе нет.
        text = json.dumps(value)
        self.assertNotIn(token, text)
        for user in self.users:
            self.assertNotIn(user["id"], text)

    def test_open_link_is_visible_in_the_list(self) -> None:
        self.receive_list()
        self.assertEqual(self.link(open_hours=1)[0], 0)
        phone = self.listing()["users"][0]
        self.assertEqual(phone["status"], "INFO")
        self.assertTrue(phone["profile"].startswith("ссылка открыта до "))

    def test_command_line_knows_the_new_forms_and_keeps_the_old_one(self) -> None:
        source = PROGRAM.read_text(encoding="utf-8")
        self.assertIn('listing.add_argument("--json", action="store_true", help=argparse.SUPPRESS)', source)
        self.assertIn('route.add_argument("domains", nargs="+", metavar="ДОМЕН")', source)
        # Без терминала и без --json список остаётся прежней строкой «имя<TAB>режим».
        self.assertIn('print(f"{record[\'name\']}\\t{record[\'mode\']}")', source)
        self.assertLess(source.index('if args.command == "list" and args.json:'),
                        source.index('if args.command == "list":'))


class ReserveTests(direct.Case):
    def stdin(self, value: object) -> mock._patch:
        data = value if isinstance(value, bytes) else json.dumps(value).encode("utf-8")
        return mock.patch.object(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(data)))

    def profile(self, number: int) -> dict:
        import uuid

        other = direct.uplink.client_settings(front_direct_domain=f"origin{number}.example.invalid",
                                              front_cdn_domain=f"edge{number}.example.invalid",
                                              front_vless_encryption=self.settings["encryption"])
        return self.ns["client_config"]({"name": "phone", "id": str(uuid.UUID(int=number)), "mode": "cdn"}, other)

    def load(self, sources: list) -> tuple:
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            try:
                return self.ns["load_reserves"](sources, self.settings), err.getvalue()
            except SystemExit as stop:
                return stop.code, err.getvalue()

    def test_several_reserves_come_in_stdin_as_one_list(self) -> None:
        with self.stdin([self.profile(2), self.profile(3), self.profile(4)]):
            reserves, _err = self.load(["-"])
        self.assertEqual([item["tag"] for item in reserves],
                         ["kalimera-reserve-1", "kalimera-reserve-2", "kalimera-reserve-3"])
        self.assertEqual([item["settings"]["address"] for item in reserves],
                         ["edge2.example.invalid", "edge3.example.invalid", "edge4.example.invalid"])
        # Один профиль в stdin, как раньше.
        with self.stdin(self.profile(2)):
            reserves, _err = self.load(["-"])
        self.assertEqual(len(reserves), 1)

    def test_list_is_checked_like_single_profiles(self) -> None:
        for value, expected in (([], "должен состоять из JSON-профилей"), (["текст"], "должен состоять из JSON-профилей"),
                                ([self.profile(2), self.profile(2)], "указан резервом дважды"),
                                ([self.profile(index) for index in range(2, 9)], "Резервов не больше 5"),
                                ([{"outbounds": []}], "нет outbound 'proxy'"), (b"\xff\xfe", "не JSON")):
            with self.stdin(value):
                code, err = self.load(["-"])
            with self.subTest(expected=expected):
                self.assertEqual(code, 2)
                self.assertIn(expected, err)
        # Список допустим только в stdin: файл - это один профиль.
        path = self.root / "many.json"
        path.write_text(json.dumps([self.profile(2), self.profile(3)]), encoding="utf-8")
        code, err = self.load([str(path)])
        self.assertEqual(code, 2)
        self.assertIn("нет outbound 'proxy'", err)


if __name__ == "__main__":
    unittest.main()
