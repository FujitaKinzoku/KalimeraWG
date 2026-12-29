"""Замена закрытого домена CDN без deploy: vless-user domains replace и restore.

Требование владельца: когда домен CDN закрывают у абонентов, поставить на его место
заранее принятый без применения всей конфигурации. FRONT меняет только профили и
подписку, проверки на FRONT сразу смотрят на новый набор, а в inventory замену
записывает следующий kalimera-deploy --resume.

Команды выполняются целиком, через main(); ответы доменов подставные. Порядок
доменов в awg-health и kalimera-updates считают настоящие bash и jq.
"""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).parent))
import test_spare_cdn as spare  # noqa: E402
import test_vless_batch as batch  # noqa: E402
import test_vless_client_direct as direct  # noqa: E402
import test_vless_subscription as subscription  # noqa: E402

deploy = spare.deploy
ROOT = Path(__file__).parents[1]
MAIN, SPARE, SPARE2 = spare.MAIN, spare.SPARE, spare.SPARE2
QUEUE, QUEUE2 = "queue.example.invalid", "queue2.example.invalid"
BASH_AND_JQ = os.name == "posix" and shutil.which("bash") and shutil.which("jq")


class ReplaceCase(batch.Cascade):
    DOMAINS = [SPARE, SPARE2, QUEUE, QUEUE2]

    def setUp(self) -> None:
        values = {"front_spare_cdn_domains": self.DOMAINS, "front_spare_cdn_auto": True}
        with mock.patch.object(direct, "manager", lambda: spare.manager(**values)):
            super().setUp()
        self.settings = subscription.settings(**values)
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")
        self.order_file = self.root / "vless-domains.json"
        self.sealed = 0
        # Что отвечает домен: код HTTP или None; FRONT отвечает по loopback.
        self.answers: dict = {}
        self.asked: list = []

        def answer(domain: str, path: str, address: str | None = None) -> int | None:
            self.assertEqual(path, self.settings["xhttp"]["path"])
            self.asked.append((domain, address))
            return self.answers.get(domain, 404)

        def seal() -> None:
            self.sealed += 1

        # Чей CDN у домена; нет в списке - не видно.
        self.owners: dict = {}
        self.ns.update(DOMAIN_ORDER_FILE=self.order_file, PROFILE_SETS_FILE=self.root / "vless-profile-sets.json",
                       https_answer=answer, seal_runtime=seal, cdn_owner=lambda name: self.owners.get(name, ""))
        self.users[1]["mode"] = "cdn"
        self.save_users(self.users)

    def domains(self, *argv: str) -> tuple[int, str, str]:
        code, out, err = self.run_main("domains", *argv)
        return code, out + err, err

    def order(self) -> list:
        return self.document()["order"]

    def document(self) -> dict:
        code, out, err = self.run_main("domains", "--json")
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def record(self) -> dict:
        return json.loads(self.order_file.read_text(encoding="utf-8"))

    def link_of(self, name: str = "phone") -> str:
        code, out, err = self.run_main("subscription", name)
        self.assertEqual(code, 0, err)
        return out.strip().rsplit("/", 1)[-1]

    def addresses(self, token: str) -> set:
        """Домены, на которые идут выходы профилей этой подписки."""
        found = set()
        for profile in self.profiles(token):
            for outbound in profile["outbounds"]:
                address = (outbound.get("settings") or {}).get("address")
                if address:
                    found.add(address)
        return found

    def redeploy(self, domains: list) -> None:
        """Применение с новым inventory: настройки записывает роль, затем сборка подписок."""
        self.settings = subscription.settings(front_cdn_domain=domains[0], front_spare_cdn_domains=domains[1:],
                                              front_spare_cdn_auto=True)
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")
        code, _out, err = self.run_main("subscription-refresh")
        self.assertEqual(code, 0, err)


class ReplaceTests(ReplaceCase):
    def test_main_domain_is_replaced_in_the_profiles_at_once(self) -> None:
        self.receive_list()
        token = self.link_of()
        self.assertEqual(self.addresses(token), {MAIN, SPARE, SPARE2})
        self.restarts = self.sealed = 0
        code, text, _err = self.domains("replace", MAIN.upper() + ".")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.addresses(token), {SPARE, SPARE2, QUEUE})
        self.assertIn(f"{MAIN} заменён: вместо него {QUEUE}", text)
        self.assertIn(f"Основной домен теперь {SPARE}", text)
        self.assertIn("выдать заново (vless-user export ИМЯ): tablet", text)
        self.assertIn("kalimera-deploy --resume", text)
        # Xray не перезапускается: домен есть только в профилях.
        self.assertEqual((self.restarts, self.sealed), (0, 1))
        document = self.document()
        self.assertEqual((document["order"], document["queue"], document["retired"]),
                         ([SPARE, SPARE2, QUEUE, QUEUE2], [QUEUE2], [MAIN]))
        # Новый профиль, ссылка и список собираются уже без заменённого домена.
        code, out, err = self.run_main("export", "tablet")
        self.assertEqual(code, 0, err)
        self.assertNotIn(MAIN, out)
        self.assertEqual({user["address"] for user in json.loads(self.run_main("list", "--json")[1])["users"]}, {SPARE})
        # Повтор ничего не меняет.
        before = self.order_file.read_bytes()
        code, text, _err = self.domains("replace", MAIN)
        self.assertEqual((code, self.order_file.read_bytes()), (0, before))
        self.assertIn("уже заменён", text)

    def test_spare_domain_is_replaced_and_the_main_one_stays(self) -> None:
        code, text, _err = self.domains("replace", SPARE)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.order(), [MAIN, SPARE2, QUEUE, QUEUE2])
        self.assertNotIn("Основной домен теперь", text)

    def test_candidate_is_checked_and_a_broken_one_waits_at_the_end(self) -> None:
        self.answers = {QUEUE: None}
        code, text, _err = self.domains("replace", MAIN)
        self.assertEqual(code, 0, text)
        self.assertIn(f"{QUEUE} на замену не годится: не отвечает по HTTPS", text)
        self.assertEqual(self.order(), [SPARE, SPARE2, QUEUE2, QUEUE])
        # Себя FRONT спрашивает по loopback, домен из очереди - как телефон.
        self.assertIn((subscription.ORIGIN, "127.0.0.1"), self.asked)
        self.assertIn((QUEUE2, None), self.asked)

    def test_domain_of_another_cdn_is_taken_first(self) -> None:
        # Закрыт бывает весь CDN: домен того же провайдера тогда не поможет.
        self.owners = {MAIN: "cdn-one.example", QUEUE: "cdn-one.example", QUEUE2: "cdn-two.example"}
        code, text, _err = self.domains("replace", MAIN)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.order(), [SPARE, SPARE2, QUEUE2, QUEUE])
        self.assertNotIn("того же CDN", text)

    def test_domain_of_the_same_cdn_is_better_than_none(self) -> None:
        self.owners = dict.fromkeys((MAIN, QUEUE, QUEUE2), "cdn-one.example")
        code, text, _err = self.domains("replace", MAIN)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.order(), [SPARE, SPARE2, QUEUE, QUEUE2])
        self.assertIn(f"{QUEUE} у того же CDN (cdn-one.example)", text)

    def test_unknown_cdn_is_not_the_same_cdn(self) -> None:
        self.owners = {MAIN: "cdn-one.example", QUEUE: "cdn-one.example"}
        self.assertEqual(self.domains("replace", MAIN)[0], 0)
        self.assertEqual(self.order(), [SPARE, SPARE2, QUEUE2, QUEUE])
        # Чей закрытый домен, не видно: порядок очереди прежний.
        self.owners = {QUEUE: "cdn-one.example"}
        self.assertEqual(self.ns["other_cdn_first"](SPARE, [QUEUE, "x.example"])[1], [QUEUE, "x.example"])

    def test_answer_says_whether_front_changed_the_order(self) -> None:
        self.assertIs(self.document()["changed"], False)
        self.assertEqual(self.domains("replace", MAIN)[0], 0)
        self.assertIs(self.document()["changed"], True)
        self.assertEqual(self.domains("restore", MAIN)[0], 0)
        self.assertEqual((self.document()["changed"], self.document()["retired"]), (True, []))

    def test_nothing_changes_when_no_candidate_answers_like_front(self) -> None:
        for answers in ({QUEUE: 502, QUEUE2: 403}, {subscription.ORIGIN: None}, {subscription.ORIGIN: 502}):
            with self.subTest(answers=answers):
                self.answers = answers
                code, text, _err = self.domains("replace", MAIN)
                self.assertEqual(code, 1)
                self.assertIn(f"{MAIN} не заменён", text)
                self.assertFalse(self.order_file.exists())
        self.assertEqual(self.sealed, 0)

    def test_last_spare_is_never_spent(self) -> None:
        self.assertEqual(self.domains("replace", MAIN)[0], 0)
        self.assertEqual(self.domains("replace", SPARE)[0], 0)
        self.assertEqual(self.order(), [SPARE2, QUEUE, QUEUE2])
        code, text, _err = self.domains("replace", SPARE2)
        self.assertEqual(code, 1)
        self.assertIn("готового домена в очереди нет", text)
        self.assertEqual(self.order(), [SPARE2, QUEUE, QUEUE2])

    def test_wrong_names_are_refused_before_any_request(self) -> None:
        for argv, reason in ((("replace", "stranger.example"), "не домен CDN этого каскада"), (("replace",), "назовите домен"),
                             (("replace", QUEUE), "стоит в очереди"), (("restore", "stranger.example"), "не домен CDN"),
                             (("show", MAIN), "Использование")):
            with self.subTest(argv=argv):
                code, text, _err = self.domains(*argv)
                self.assertEqual(code, 2)
                self.assertIn(reason, text)
        self.assertEqual(self.asked, [])
        self.assertFalse(self.order_file.exists())

    def test_restored_domain_waits_in_the_queue(self) -> None:
        self.assertIn("не заменён", self.domains("restore", MAIN)[1])
        self.domains("replace", MAIN)
        self.answers = {MAIN: None}
        code, text, _err = self.domains("restore", MAIN)
        self.assertEqual(code, 1)
        self.assertIn("не возвращён: не отвечает по HTTPS", text)
        self.assertEqual(self.document()["retired"], [MAIN])
        self.answers = {}
        code, text, _err = self.domains("restore", MAIN)
        self.assertEqual(code, 0, text)
        self.assertIn("в очереди, последний", text)
        document = self.document()
        self.assertEqual((document["order"], document["retired"]), ([SPARE, SPARE2, QUEUE, QUEUE2, MAIN], []))

    def test_record_lives_until_the_inventory_repeats_it(self) -> None:
        self.domains("replace", MAIN)
        # Применение с прежним inventory (например, не с этого ENTRY) замену не отменяет.
        self.redeploy([MAIN, *self.DOMAINS])
        self.assertEqual(self.order(), [SPARE, SPARE2, QUEUE, QUEUE2])
        # Замена записана в inventory: запись на FRONT больше не нужна.
        self.redeploy([SPARE, SPARE2, QUEUE, QUEUE2])
        self.assertFalse(self.order_file.exists())
        # Домен, который через месяц снова приняли в запас, не вычеркнут.
        self.redeploy([SPARE, SPARE2, QUEUE, QUEUE2, MAIN])
        self.assertEqual(self.document()["queue"], [QUEUE2, MAIN])

    def test_order_without_retired_domains_is_kept_too(self) -> None:
        self.domains("replace", MAIN)
        self.domains("restore", MAIN)
        self.redeploy([MAIN, *self.DOMAINS])
        self.assertEqual(self.order(), [SPARE, SPARE2, QUEUE, QUEUE2, MAIN])
        self.redeploy([SPARE, SPARE2, QUEUE, QUEUE2, MAIN])
        self.assertFalse(self.order_file.exists())

    def test_main_domain_changed_in_the_inventory_wins_over_the_record(self) -> None:
        # Замена была, а потом владелец сменил основной домен в inventory: без этого
        # правила новый домен встал бы на FRONT последним.
        fresh = "fresh.example.com"
        self.domains("replace", MAIN)
        self.redeploy([fresh, SPARE2, SPARE, QUEUE])
        self.assertEqual(self.order(), [fresh, SPARE2, SPARE, QUEUE])
        self.assertFalse(self.order_file.exists())
        # Вычеркнутый запасной домен при этом вычеркнутым и остаётся.
        self.domains("replace", SPARE2)
        self.redeploy([MAIN, SPARE2, SPARE, QUEUE])
        self.assertEqual((self.order(), self.document()["retired"]), ([MAIN, SPARE, QUEUE], [SPARE2]))

    def test_damaged_record_means_no_replacements(self) -> None:
        for text in ("{", "[]", '{"schema": 2}', '{"schema": 1, "retired": ["x"], "order": "y"}',
                     '{"schema": 1, "retired": {"../x": 1}, "order": [7, null]}'):
            with self.subTest(text=text):
                self.order_file.write_text(text, encoding="utf-8")
                self.assertEqual(self.order(), [MAIN, *self.DOMAINS])
        # Если вычеркнуты все, профиль остаётся с доменами из inventory.
        everything = {name: 1 for name in [MAIN, *self.DOMAINS]}
        self.order_file.write_text(json.dumps({"schema": 1, "retired": everything, "order": []}), encoding="utf-8")
        self.assertEqual(self.order(), [MAIN, *self.DOMAINS])

    def test_failed_seal_is_named_and_the_replacement_stays(self) -> None:
        self.ns["seal_runtime"] = mock.Mock(side_effect=OSError)
        code, text, _err = self.domains("replace", MAIN)
        self.assertEqual(code, 0)
        self.assertIn("kalimera-secretctl seal", text)
        self.assertEqual(self.document()["retired"], [MAIN])

    def test_replaced_domain_is_still_a_domain_of_the_cascade(self) -> None:
        self.domains("replace", MAIN)
        code, _out, err = self.run_main("direct", "phone", "add", MAIN)
        self.assertEqual(code, 2)
        self.assertIn("Домены самого каскада", err)

    def test_screen_names_the_queue_and_the_replaced(self) -> None:
        self.domains("replace", MAIN)
        code, out, err = self.run_main("domains", style="fancy")
        self.assertEqual(code, 0, err)
        text = " ".join(re.sub(r"\x1b\[[0-9;]*m", "", out).replace("│", " ").split())
        self.assertIn(f"готовы на замену: {QUEUE2}", text)
        self.assertIn(f"заменены: {MAIN}", text)


@unittest.skipIf(shutil.which("openssl") is None, "нужен openssl")
@unittest.skipIf(os.name == "nt", "программа ENTRY пользуется fcntl")
class ActModeTests(ReplaceCase):
    """kalimera-domains act с настоящей vless-user: ответ и замена, подставные только сеть и домены."""

    def setUp(self) -> None:
        super().setUp()
        import test_domain_sensor as sensor
        self.entry = sensor.load_program()
        self.cfg = self.entry.Config({
            "front_command": ["front", "domains", "--json"], "replace_command": ["front", "domains", "replace"],
            "table": 100, "interfaces": ["awg3"], "state_dir": str(self.root / "entry"), "interval_seconds": 300,
            "hold_file": str(self.root / "deploy"), "works_mark": str(self.root / "works"), "notify_command": ["telegram"]})
        self.cfg.state_dir.mkdir()
        self.cfg.mode_file.write_text("act\n", encoding="ascii")
        # Домены стоят в профилях давно: новый программа не заменяет трое суток.
        self.entry.write_state(self.cfg, {**self.entry.empty_state(), "domains": {
            name: {**self.entry.clean_entry({}), "appeared": 1} for name in (MAIN, SPARE, SPARE2)}})
        self.marks = self.root / "domain-state.json"
        self.ns.update(DOMAIN_SENSOR=True, DOMAIN_SENSOR_STATE=self.marks)
        self.now, self.sent, self.commands = 400_000, [], []
        self.entry.run = self.run_on_entry

    def run_on_entry(self, argv: list, _timeout: int) -> subprocess.CompletedProcess:
        if argv[0] == "front":
            self.commands.append(argv[2])
            with mock.patch.object(self.ns["time"], "monotonic", lambda: float(self.now)):
                code, out, err = self.run_main(*argv[1:])
            return subprocess.CompletedProcess(argv, code, out, err)
        if argv[0] == "telegram":
            self.sent.append(argv[-1])
        # Домены отвечают с ENTRY: молчащий закрыт у абонентов.
        return subprocess.CompletedProcess(argv, 0, "404" if argv[0] == "curl" else "", "")

    def hours(self, count: float) -> None:
        for _ in range(int(count * 12)):
            self.now += 300
            alive = {"auto": self.now - 5}
            self.marks.write_text(json.dumps({
                "schema": 1, "nameless": {}, "auto": {"since": 1000, "last": self.now - 5},
                "domains": {name: alive for name in self.DOMAINS} | {MAIN: {"auto": 399_000}}}), encoding="ascii")
            with mock.patch.object(self.entry, "provider", lambda _name: ""):
                self.entry.tick(self.cfg, self.now)

    def test_silent_domain_is_replaced_by_the_program_of_front(self) -> None:
        self.receive_list()
        token = self.link_of()
        self.hours(2)
        self.assertEqual(self.commands.count("replace"), 1)
        self.assertEqual(self.addresses(token), {SPARE, SPARE2, QUEUE})
        self.assertEqual(self.document()["retired"], [MAIN])
        self.assertIn(f"каскад заменил его сам, вместо него {QUEUE}. Готовых доменов осталось: 1.", self.sent[-1])
        self.assertEqual([item["result"] for item in self.entry.read_journal(self.cfg)], ["replaced"])

    def test_reason_of_a_failure_comes_from_front(self) -> None:
        self.answers = {QUEUE: None, QUEUE2: None}
        self.hours(2)
        self.assertEqual(self.commands.count("replace"), 1)
        self.assertEqual(self.document()["retired"], [])
        self.assertIn(f"заменить его каскад не смог: {MAIN} не заменён: ни один домен из очереди не прошёл проверку", self.sent[-1])


class AnswerTests(unittest.TestCase):
    """Ответ домена читается с настоящего TLS-сервера, как это сделает телефон."""

    def test_answer_counts_only_with_a_certificate_of_that_name(self) -> None:
        answer = spare.manager(front_spare_cdn_domains=[SPARE])["https_answer"]
        folder = Path(self.enterContext(contextlib.closing(_Folder())).path)
        cert, key = folder / "one.crt", folder / "one.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={SPARE}",
                        "-addext", f"subjectAltName=DNS:{SPARE}", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(404 if self.path == "/Path123" else 200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_arguments: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        server.socket = context.wrap_socket(server.socket, server_side=True)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        connect, trusted = socket.create_connection, ssl.create_default_context
        asked: list = []

        def local(address: tuple, timeout: float = 10, *_rest: object, **_named: object) -> socket.socket:
            asked.append(address)
            return connect(("127.0.0.1", server.server_port), timeout)

        with mock.patch.object(socket, "create_connection", local):
            self.assertIsNone(answer(SPARE, "/Path123"))
            with mock.patch.object(ssl, "create_default_context", lambda: trusted(cafile=str(cert))), \
                    mock.patch.object(ssl, "_create_default_https_context", lambda: trusted(cafile=str(cert))):
                self.assertEqual(answer(SPARE, "/Path123"), 404)
                self.assertEqual(answer(SPARE, "/Path123", "127.0.0.1"), 404)
                self.assertEqual(answer(SPARE, "/"), 200)
                self.assertIsNone(answer(MAIN, "/Path123"))
        self.assertEqual(asked[:3], [(SPARE, 443), (SPARE, 443), ("127.0.0.1", 443)])
        with mock.patch.object(socket, "create_connection", side_effect=OSError):
            self.assertIsNone(answer(SPARE, "/Path123"))


class PlainFrontTests(batch.Cascade):
    def test_front_without_spare_domains_has_nothing_to_replace(self) -> None:
        self.ns["DOMAIN_ORDER_FILE"] = self.root / "vless-domains.json"
        code, _out, err = self.run_main("domains", "replace", MAIN)
        self.assertEqual(code, 2)
        self.assertIn("нет запасных доменов CDN", err)


@unittest.skipUnless(BASH_AND_JQ, "порядок доменов считают bash и jq")
class FrontCheckTests(unittest.TestCase):
    """awg-health и kalimera-updates на FRONT учитывают замену без deploy."""

    def setUp(self) -> None:
        self.root = Path(self.enterContext(contextlib.closing(_Folder())).path)
        self.file = self.root / "vless-domains.json"

    def write(self, retired: list, order: list) -> None:
        self.file.write_text(json.dumps({"schema": 1, "retired": dict.fromkeys(retired, 1), "order": order}), encoding="utf-8")

    def health(self, **overrides: object) -> list:
        values = {"front_spare_cdn_domains": [SPARE, SPARE2, QUEUE], "front_vless_domain_order_path": str(self.file)}
        block = spare.health_block(**{**values, **overrides})
        script = ('set -Eeuo pipefail\ncheck() { shift; "$@"; }\ncheck_minor() { shift; echo -n "minor "; "$@"; }\n'
                  'front_tls_endpoint_ready() { echo "tls $1"; }\nfront_uplink_reaches_xray() { echo "uplink $1"; }\n' + block)
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.split("\n")[:-1]

    def expected(self, main: str, *others: str) -> list:
        return [f"tls {main}", f"uplink {main}", *(f"minor uplink {name}" for name in others)]

    def test_health_checks_the_domains_that_phones_use_now(self) -> None:
        self.assertEqual(self.health(), self.expected(MAIN, SPARE, SPARE2))
        self.write([MAIN], [SPARE, SPARE2, QUEUE])
        self.assertEqual(self.health(), self.expected(SPARE, SPARE2, QUEUE))
        self.write([SPARE], [MAIN, SPARE2, QUEUE])
        self.assertEqual(self.health(), self.expected(MAIN, SPARE2, QUEUE))
        self.write([], [SPARE, SPARE2, QUEUE, MAIN])
        self.assertEqual(self.health(), self.expected(SPARE, SPARE2, QUEUE))
        # Домен, добавленный в inventory позже записи, встаёт в конец.
        self.write([MAIN], [SPARE])
        self.assertEqual(self.health(), self.expected(SPARE, SPARE2, QUEUE))
        # Чужое имя в записи в проверку не попадает.
        self.write([], ["stranger.example", SPARE])
        self.assertEqual(self.health(), self.expected(SPARE, MAIN, SPARE2))

    def test_health_falls_back_to_the_inventory(self) -> None:
        for text in ("{", "[]", '{"retired": 7}'):
            with self.subTest(text=text):
                self.file.write_text(text, encoding="utf-8")
                self.assertEqual(self.health(), self.expected(MAIN, SPARE, SPARE2))
        self.write([MAIN, SPARE, SPARE2, QUEUE], [])
        self.assertEqual(self.health(), self.expected(MAIN, SPARE, SPARE2))
        self.assertEqual(self.health(front_spare_cdn_domains=[]), self.expected(MAIN))
        # Холодный резерв: запасной домен не опрашивается и после замены.
        self.write([MAIN], [SPARE, SPARE2, QUEUE])
        self.assertEqual(self.health(front_spare_cdn_auto=False), self.expected(SPARE))

    def test_restored_front_checks_the_replaced_main_domain(self) -> None:
        # После --restore-front путь через CDN - замечание, домен тоже нынешний.
        self.write([MAIN], [SPARE, SPARE2, QUEUE])
        lines = self.health(front_replacement_state="restored", front_origin_domain=subscription.ORIGIN)
        self.assertIn(f"uplink {subscription.ORIGIN}", lines)
        self.assertIn(f"minor uplink {SPARE}", lines)
        self.assertNotIn(f"minor uplink {MAIN}", lines)

    def test_program_and_health_agree_on_the_order(self) -> None:
        namespace = spare.manager(front_spare_cdn_domains=[SPARE, SPARE2, QUEUE])
        namespace["DOMAIN_ORDER_FILE"] = self.file
        settings = subscription.settings(front_spare_cdn_domains=[SPARE, SPARE2, QUEUE])
        for retired, order in (([MAIN], [SPARE2, QUEUE, SPARE]), ([], [QUEUE, MAIN]), ([SPARE, QUEUE], []), ([QUEUE], [SPARE2])):
            with self.subTest(retired=retired, order=order):
                self.write(retired, order)
                now = namespace["with_domain_order"](settings, namespace["load_domain_order"]())
                used = [now["domains"]["cdn"], *namespace["spare_domains"](now)]
                self.assertEqual(self.health(), self.expected(*used))

    def test_expiry_of_a_replaced_domain_is_not_reported(self) -> None:
        template = (ROOT / "roles/operations/templates/kalimera-updates.sh.j2").read_text(encoding="utf-8")
        function = template[template.index("domain_is_retired() {"):template.index("# Срок регистрации доменов каскада. Недо")]
        self.write([MAIN], [SPARE])
        script = f'set -Eeuo pipefail\nDOMAIN_ORDER_FILE="$1"\n{function}\nfor n in {MAIN} {SPARE}; do ! domain_is_retired "$n" || continue; echo "$n"; done'
        for path, expected in ((self.file, SPARE), (self.root / "absent", f"{MAIN}\n{SPARE}")):
            result = subprocess.run(["bash", "-c", script, "bash", str(path)], capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip(), expected)
        self.assertEqual(template.count('! domain_is_retired "'), 3)


class _Folder:
    def __init__(self) -> None:
        import tempfile
        self.path = tempfile.mkdtemp()

    def close(self) -> None:
        shutil.rmtree(self.path, True)


class RoleTests(unittest.TestCase):
    def test_record_is_part_of_the_state_copied_to_entry(self) -> None:
        defaults = yaml.safe_load((ROOT / "roles/front/defaults/main.yml").read_text(encoding="utf-8"))
        self.assertIn({"name": "domains.json", "path": "{{ front_vless_domain_order_path }}"}, defaults["front_state_files"])
        self.assertEqual([item["name"] for item in defaults["front_state_files"]], list(deploy.FRONT_STATE_FILES))
        # Рядом с остальным состоянием vless-user: этот каталог лежит в зашифрованном пакете.
        self.assertEqual(defaults["front_vless_domain_order_path"], "{{ front_xray_state_dir }}/vless-domains.json")

    def test_former_spare_becomes_main_without_a_strict_check(self) -> None:
        # Домен, который уже стоял в профилях запасным, - не первое подключение: его
        # временный сбой не должен останавливать deploy (код 3 - предупреждение).
        tasks = yaml.safe_load((ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8"))
        script = next(task for task in tasks if task["name"] == "Проверка DNS и TLS готового CDN-ресурса")["ansible.builtin.shell"]
        code = re.search(r"python3 -I -c '([^']+)'", script).group(1)
        with contextlib.closing(_Folder()) as folder:
            path = Path(folder.path) / "settings.json"
            path.write_text(json.dumps(subscription.settings(front_spare_cdn_domains=[SPARE])), encoding="utf-8")
            for name, expected in ((MAIN, 0), (SPARE, 0), ("new.example.invalid", 1)):
                result = subprocess.run([sys.executable, "-I", "-c", code, name, str(path)], check=False)
                self.assertEqual(result.returncode, expected, name)


class InventoryTests(spare.InstallerCase):
    """Следующий kalimera-deploy --resume записывает замену в inventory."""

    def setUp(self) -> None:
        super().setUp()
        self.save(front_cdn_domain="cdn.example.com", front_client_domain="cdn.example.com",
                  front_spare_cdn_domains=["one.example.net", "two.example.org", "three.example.dev"])

    def save(self, **values: object) -> None:
        deploy.yaml_write(self.front_path, {
            "awg_node_role": "front", "front_enabled": True, "front_access_modes": ["cdn"],
            "front_origin_domain": "front.example.com", "front_xhttp_path": "/Path123", **values})

    def on_front(self, action: object, order: object, retired: object = (), code: int = 0,
                 text: str | None = None, changed: object = True) -> object:
        """Выполнить действие, пока FRONT отвечает таким порядком доменов."""
        document = {"schema": 1, "order": order, "retired": list(retired) if isinstance(retired, tuple) else retired}
        if changed is not None:
            document["changed"] = changed
        answer = text if text is not None else json.dumps(document)
        self.shown = io.StringIO()
        with mock.patch.object(deploy, "REMOTE_COMMAND_PATH", Path(sys.executable)), \
                mock.patch.object(deploy.subprocess, "run", return_value=mock.Mock(returncode=code, stdout=answer)) as run, \
                contextlib.redirect_stdout(self.shown):
            result = action()
        self.assertEqual(run.call_args.args[0][1:],
                         ["call", "--tier", "open", "--", "front", "vless-user", "domains", "--json"])
        return result

    def settle(self, order: object, retired: object = (), **answer: object) -> bool:
        return self.on_front(lambda: deploy.settle_replaced_domains(self.production), order, retired, **answer)

    def front(self) -> dict:
        return deploy.load_yaml(self.front_path)

    def test_replacement_is_written_with_the_new_main_domain(self) -> None:
        self.assertTrue(self.settle(["one.example.net", "two.example.org", "three.example.dev"], ("cdn.example.com",)))
        front = self.front()
        self.assertEqual((front["front_cdn_domain"], front["front_client_domain"]), ("one.example.net",) * 2)
        self.assertEqual(front["front_spare_cdn_domains"], ["two.example.org", "three.example.dev"])
        self.assertEqual(front["front_spare_cdn_retired"], ["cdn.example.com"])
        self.assertIn("основной домен - one.example.net", self.shown.getvalue())
        self.assertEqual(deploy.domain_places(front)[-1], ("cdn.example.com", "-", "заблокирован"))
        # Второй раз записывать нечего.
        self.assertFalse(self.settle(["one.example.net", "two.example.org", "three.example.dev"], ("cdn.example.com",)))

    def test_domain_that_front_has_not_received_yet_stays_in_the_queue(self) -> None:
        self.assertTrue(self.settle(["one.example.net", "two.example.org"], ("cdn.example.com",)))
        self.assertEqual(self.front()["front_spare_cdn_domains"], ["two.example.org", "three.example.dev"])

    def test_front_can_only_reorder_the_accepted_domains(self) -> None:
        self.assertFalse(self.settle(["stranger.example", "cdn.example.com", "one.example.net", "two.example.org"]))
        self.assertFalse(self.settle(["cdn.example.com"], ("stranger.example",)))
        self.assertNotIn("stranger.example", json.dumps(self.front()))
        # Все домены вычеркнуты: такого FRONT не делает, inventory остаётся.
        self.assertFalse(self.settle([], ("cdn.example.com", "one.example.net", "two.example.org", "three.example.dev")))

    def test_strange_answer_changes_nothing(self) -> None:
        before = self.front_path.read_bytes()
        for answer in ({"text": "{"}, {"text": "[]"}, {"order": None}, {"order": [7]}, {"order": ["one.example.net"], "code": 1},
                       {"order": ["one.example.net"], "retired": "cdn.example.com"}, {"text": '{"schema": 1, "domains": []}'}):
            with self.subTest(answer=answer):
                self.assertFalse(self.settle(**{"order": [], **answer}))
        self.assertEqual(self.front_path.read_bytes(), before)

    def test_change_made_in_the_inventory_is_not_undone(self) -> None:
        # Замен на FRONT не было: он отвечает порядком из прежнего inventory.
        self.save(front_cdn_domain="new.example.com", front_spare_cdn_domains=["two.example.org", "one.example.net"])
        before = self.front_path.read_bytes()
        for changed in (False, None, "yes", 1):
            with self.subTest(changed=changed):
                self.assertFalse(self.settle(["cdn.example.com", "one.example.net", "two.example.org"], changed=changed))
        self.assertEqual(self.front_path.read_bytes(), before)
        # Замена на FRONT была, но основной домен владелец с тех пор сменил сам: он и остаётся.
        self.assertTrue(self.settle(["one.example.net", "two.example.org"], ("cdn.example.com",)))
        front = self.front()
        self.assertEqual(front["front_cdn_domain"], "new.example.com")
        self.assertEqual(front["front_spare_cdn_domains"], ["one.example.net", "two.example.org"])

    def test_list_shows_the_domains_that_are_in_the_profiles(self) -> None:
        def show() -> bool:
            return deploy.run_domains_command(self.production, [])

        before = self.front_path.read_bytes()
        self.on_front(show, ["one.example.net", "two.example.org", "three.example.dev"], ("cdn.example.com",))
        rows = [line for line in self.shown.getvalue().splitlines() if ".example." in line]
        self.assertRegex(rows[0], r"one\.example\.net\s.*основной")
        self.assertRegex(rows[2], r"three\.example\.dev\s.*запасной")
        self.assertRegex(rows[3], r"cdn\.example\.com\s.*заблокирован")
        self.assertIn("заменены на самом FRONT", self.shown.getvalue())
        self.on_front(show, [], code=1)
        self.assertIn("места показаны по inventory", self.shown.getvalue())
        self.assertEqual(self.front_path.read_bytes(), before)

    def test_domain_that_front_put_into_the_profiles_is_not_removed_silently(self) -> None:
        # По inventory третий домен ещё в очереди, а FRONT уже поставил его в профили.
        with mock.patch.object(deploy, "prompt_bool", return_value=False) as asked:
            self.on_front(lambda: deploy.run_domains_command(self.production, ["remove", "three.example.dev"]),
                          ["one.example.net", "two.example.org", "three.example.dev"], ("cdn.example.com",))
        self.assertEqual(asked.call_args.args[0], "Убрать его из профилей")
        self.assertIn("стоит в профилях телефонов", self.shown.getvalue())
        self.assertEqual(self.front()["front_spare_cdn_domains"], ["two.example.org", "three.example.dev"])
        # Пока FRONT восстанавливается, о заменах его не спрашивают.
        self.save(front_cdn_domain="cdn.example.com", front_spare_cdn_domains=["one.example.net"])
        with mock.patch.object(deploy, "front_restore_unfinished", return_value=True), \
                mock.patch.object(deploy, "front_domain_order") as order, \
                mock.patch.object(deploy, "prompt_bool", return_value=False), contextlib.redirect_stdout(io.StringIO()):
            deploy.run_domains_command(self.production, ["remove", "one.example.net"])
        order.assert_not_called()

    def test_front_is_not_asked_without_a_reserve_or_a_channel(self) -> None:
        with mock.patch.object(deploy.subprocess, "run") as run:
            self.assertFalse(deploy.settle_replaced_domains(self.production))
            self.save(front_cdn_domain="cdn.example.com")
            with mock.patch.object(deploy, "REMOTE_COMMAND_PATH", Path(sys.executable)):
                self.assertFalse(deploy.settle_replaced_domains(self.production))
        run.assert_not_called()

    def test_resume_asks_front_only_when_it_is_the_former_server(self) -> None:
        source = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn("if not args.restore_front and not front_restore_unfinished(state_root):\n"
                      "            settle_restored_front(production)\n            settle_replaced_domains(production)\n", source)

    def test_replaced_domain_can_be_accepted_again_or_forgotten(self) -> None:
        self.settle(["one.example.net", "two.example.org", "three.example.dev"], ("cdn.example.com",))
        with mock.patch.object(deploy, "http_status", return_value=400), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(deploy, "served_certificate", return_value={"names": ["cdn.example.com"], "days": 60}):
            self.assertTrue(deploy.domains_add(self.production, "cdn.example.com"))
        self.assertEqual(self.front()["front_spare_cdn_domains"], ["two.example.org", "three.example.dev", "cdn.example.com"])
        self.assertNotIn("front_spare_cdn_retired", self.front())
        self.save(front_cdn_domain="one.example.net", front_spare_cdn_retired=["cdn.example.com"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(deploy.domains_remove(self.production, "cdn.example.com"))
        self.assertNotIn("front_spare_cdn_retired", self.front())


# Тесты подписок, запасного CDN и пакетов запускают их собственные модули.
def load_tests(loader: unittest.TestLoader, _tests: object, _pattern: object) -> unittest.TestSuite:
    suite = unittest.TestSuite()
    for case in (ReplaceTests, ActModeTests, AnswerTests, PlainFrontTests, FrontCheckTests, RoleTests, InventoryTests):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()
