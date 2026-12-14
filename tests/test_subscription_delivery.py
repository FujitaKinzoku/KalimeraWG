"""Конфиги по подписке: общие и свои настройки, состояние обновления.

Требование владельца: править конфиги сразу у всех устройств и у отдельного,
доставлять правку по подписке (она обновляется при включённом туннеле) и видеть,
на каких устройствах конфиг уже обновлён, а на каких нет.

Что здесь проверяется:
* учёт скачиваний: nginx сообщает приёмнику отметок ETag отданного файла,
  vless-user status сравнивает его с ETag нынешней версии; без приёмника никто
  не называется ни обновлённым, ни опоздавшим;
* набор профилей подписки (AUTO, MAIN, RESERVE): общий для всех устройств и
  свой у отдельного, без резерва в подписке остаётся MAIN;
* свой список «напрямую» сразу нескольким устройствам одной командой;
* формы канала с ENTRY и пункты меню kalimera;
* на настоящем nginx: строка, которую получает приёмник, и ETag в ней - тот же,
  что считает vless-user.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import test_front_site as site  # noqa: E402
import test_front_xhttp_uplink as uplink  # noqa: E402
import test_kalimera_menu as menu  # noqa: E402
import test_kalimera_remote as remote  # noqa: E402
import test_vless_batch as batch  # noqa: E402

ROOT = Path(__file__).parents[1]
TEMPLATES = ROOT / "roles" / "front" / "templates"
RECEIVER_TEMPLATE = TEMPLATES / "kalimera-front-subscription-seen.py.j2"
DEFAULTS = ROOT / "roles" / "front" / "defaults" / "main.yml"
TASKS = ROOT / "roles" / "front" / "tasks" / "main.yml"


def receiver(directory: Path) -> dict:
    rendered = uplink.render(RECEIVER_TEMPLATE, {"front_tunnel_subscription_seen_dir": str(directory)})
    namespace: dict = {"__name__": "subscription_seen_under_test"}
    exec(compile(rendered, "kalimera-front-subscription-seen", "exec"), namespace)
    return namespace


def message(token: str, etag: str, method: str = "GET", status: str = "200", done: str = "OK",
            probe: str | None = "0") -> bytes:
    """Строка, которую nginx шлёт приёмнику (log_format kalimera_subscription_seen, nohostname)."""
    tail = f" {probe}" if probe is not None else ""
    return f"<190>Dec 14 12:00:00 kalimera_seen: {method} /{token} {status} {etag} {done}{tail}".encode("ascii")


@unittest.skipIf(os.name == "nt", "нужны unix-сокеты")
class Case(batch.Cascade):
    def setUp(self) -> None:
        super().setUp()
        self.seen = self.root / "seen"
        self.seen.mkdir()
        self.socket_path = self.root / "seen.sock"
        self.ns.update(SUBSCRIPTION_SEEN_DIR=self.seen, SUBSCRIPTION_SEEN_SOCKET=self.socket_path,
                       PROFILE_SETS_FILE=self.root / "vless-profile-sets.json")
        self.receiver = receiver(self.seen)
        # Пробный запрос vless-user через nginx: здесь nginx нет, и цепочка
        # «nginx - приёмник» либо работает (отметка проверки появляется), либо нет.
        self.chain_works = True
        self.probes: list = []

        def probe(tokens: dict, settings: dict) -> None:
            self.probes.append(sorted(tokens))
            if self.chain_works and tokens:
                self.receiver["record"]("heartbeat", '"0-0"', int(time.time()), self.seen)

        self.ns["probe_seen"] = probe

    def listen(self) -> None:
        """Приёмник работает: сокет есть (его создаёт systemd)."""
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        listener.bind(str(self.socket_path))
        self.addCleanup(listener.close)

    def link(self, name: str = "phone") -> str:
        code, out, err = self.run_main("subscription", name)
        self.assertEqual(code, 0, err)
        return out.strip().rsplit("/", 1)[-1]

    def etag(self, token: str, directory: Path | None = None) -> str:
        return self.ns["file_etag"](((directory or self.sub) / token).stat())

    def fetched(self, token: str, etag: str | None = None, **parts: str) -> bool:
        """nginx отдал файл: приёмник получает строку и записывает отметку."""
        parsed = self.receiver["parse"](message(token, etag or self.etag(token), **parts))
        if parsed is None:
            return False
        return self.receiver["record"](*parsed, int(time.time()), self.seen)

    def status(self) -> dict:
        code, out, err = self.run_main("status", "--json")
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def devices(self) -> dict:
        return {item["name"]: item for item in self.status()["devices"]}

    def remarks(self, token: str) -> list:
        return [profile["remarks"].split(" ", 1)[-1] for profile in self.profiles(token)]


class DeliveryTests(Case):
    def test_device_that_fetched_the_current_version_is_updated(self) -> None:
        self.listen()
        token = self.link()
        self.assertEqual(self.devices()["phone"]["state"], "never")
        self.assertTrue(self.fetched(token))
        phone, tablet = self.devices()["phone"], self.devices()["tablet"]
        self.assertEqual((phone["state"], phone["status"], phone["subscribed"]), ("current", "OK", True))
        self.assertIsInstance(phone["fetched"], int)
        self.assertTrue(phone["text"].startswith("обновлено · скачано "))
        self.assertEqual((tablet["state"], tablet["subscribed"], tablet["text"]), ("none", False, "без подписки"))

    def test_any_change_makes_the_device_wait_until_it_fetches_again(self) -> None:
        self.listen()
        token = self.link()
        first = self.etag(token)
        self.fetched(token)
        # Правка в ту же секунду: время файла сдвигается, ETag другой.
        code, _out, err = self.run_main("direct", "phone", "add", "example.org")
        self.assertEqual(code, 0, err)
        self.assertIn("vless-user status", err)
        self.assertNotEqual(self.etag(token), first)
        phone = self.devices()["phone"]
        self.assertEqual((phone["state"], phone["status"]), ("behind", "UPD"))
        self.assertTrue(phone["text"].startswith("ждёт · скачало прежнюю в "))
        self.fetched(token)
        self.assertEqual(self.devices()["phone"]["state"], "current")
        # Пересборка без изменений файл не трогает: устройство остаётся обновлённым.
        self.run_main("subscription-refresh")
        self.assertEqual(self.devices()["phone"]["state"], "current")

    def test_two_versions_of_one_size_in_one_second_get_different_etags(self) -> None:
        token = self.link()
        path = self.sub / token
        payload = path.read_bytes()
        # Прежняя версия той же длины, записанная в эту же секунду.
        path.write_bytes(b"x" * len(payload))
        now = time.time_ns()
        os.utime(path, ns=(now, now))
        before = self.ns["file_etag"](path.stat())
        self.run_main("subscription-refresh")
        self.assertEqual(path.read_bytes(), payload)
        self.assertNotEqual(self.ns["file_etag"](path.stat()), before)
        self.assertGreater(path.stat().st_mtime_ns // 10**9, now // 10**9)
        # Время версии - через запись, а не после неё: переименованный файл уже с ним.
        self.assertEqual(self.ns["version_time"](now) // 10**9, now // 10**9 + 1)
        self.assertGreaterEqual(self.ns["version_time"](None), now)

    def test_without_a_confirmed_chain_nobody_is_said_to_wait(self) -> None:
        self.listen()
        self.chain_works = False
        token = self.link()
        phone = self.devices()["phone"]
        self.assertEqual((phone["state"], phone["status"], phone["late"]), ("unconfirmed", "WARN", False))
        self.assertIn("учёт не подтверждён", phone["text"])
        self.assertIsNone(self.status()["confirmed"])
        # Отметка нынешней версии - сама по себе доказательство: обновлено.
        self.fetched(token)
        self.assertEqual(self.devices()["phone"]["state"], "current")
        code, out, _err = self.run_main("status", style="fancy")
        self.assertIn("Учёт не подтверждён", out)
        # Устаревшая отметка проверки тоже не подтверждение.
        stale = int(time.time()) - 3600
        (self.seen / "heartbeat").write_text(json.dumps({"at": stale, "first": stale}), encoding="ascii")
        self.run_main("direct", "phone", "add", "example.org")
        self.assertEqual(self.devices()["phone"]["state"], "unconfirmed")
        self.chain_works = True
        # Неудачная проба повторяется не раньше чем через минуту.
        self.assertEqual(self.devices()["phone"]["state"], "unconfirmed")
        (self.seen / ".probe").unlink()
        self.assertEqual(self.devices()["phone"]["state"], "behind")
        code, out, _err = self.run_main("status", style="fancy")
        self.assertIn("Учёт проверен пробным запросом", out)

    def test_waiting_is_counted_from_the_first_confirmation(self) -> None:
        self.listen()
        self.link()
        now = int(time.time())
        self.ns["seen_since"] = lambda: now - 3600
        (self.seen / "heartbeat").write_text(json.dumps({"at": now, "first": now - 600}), encoding="ascii")
        # Сообщения nginx подтверждены только с первой проверки: раньше неё
        # «не скачивало» сказать нельзя.
        self.assertEqual(self.status()["since"], now - 600)

    def test_real_atomic_write_sets_the_version_time_before_the_rename(self) -> None:
        vless = batch.subscription.direct.manager()
        target = self.root / "version"
        stamp = (int(time.time()) - 50) * 10**9
        vless["atomic_write"](target, b"[]", 0o640, (os.getuid(), os.getgid()), mtime_ns=stamp)
        self.assertEqual(target.stat().st_mtime_ns, stamp)
        self.assertEqual(target.read_bytes(), b"[]")

    def test_failed_probe_is_not_repeated_on_every_screen(self) -> None:
        self.listen()
        self.chain_works = False
        self.link()
        self.devices()
        self.devices()
        self.assertEqual(len(self.probes), 1)

    def test_fresh_confirmation_is_not_probed_again(self) -> None:
        self.listen()
        self.link()
        self.devices()
        self.devices()
        self.assertEqual(len(self.probes), 1)
        self.assertEqual(self.probes[0], ["phone"])

    def test_without_the_receiver_nobody_is_called_updated(self) -> None:
        token = self.link()
        self.fetched(token)  # отметка есть, но сокета приёмника нет
        phone = self.devices()["phone"]
        self.assertEqual((phone["state"], phone["status"], phone["late"]), ("unknown", "WARN", False))
        self.assertIn("приёмник отметок не работает", phone["text"])
        self.assertIsNone(self.status()["since"])
        self.ns["SUBSCRIPTION_SEEN_ENABLED"] = False
        self.listen()
        phone = self.devices()["phone"]
        self.assertEqual((phone["state"], phone["status"]), ("unknown", "OFF"))
        self.assertIn("front_tunnel_subscription_seen_enabled", phone["text"])

    def test_a_plain_file_in_place_of_the_socket_is_not_a_receiver(self) -> None:
        self.socket_path.write_text("", encoding="utf-8")
        self.assertIsNone(self.ns["seen_since"]())

    def test_a_device_waiting_longer_than_the_update_interval_is_late(self) -> None:
        self.listen()
        token = self.link()
        self.ns["SUBSCRIPTION_UPDATE_HOURS"] = "1"
        now = int(time.time())
        self.ns["seen_since"] = lambda: now - 3 * 3600
        (self.seen / "heartbeat").write_text(json.dumps({"at": now, "first": now - 3 * 3600}), encoding="ascii")
        os.utime(self.sub / token, (now - 2 * 3600, now - 2 * 3600))
        phone = self.devices()["phone"]
        self.assertEqual((phone["state"], phone["late"], phone["status"]), ("never", True, "WARN"))
        # Новая версия, собранная 20 минут назад, ещё в пределах интервала.
        os.utime(self.sub / token, (now - 1200, now - 1200))
        self.assertEqual(self.devices()["phone"]["late"], False)
        # Без интервала (заголовок не задан) опоздавших не бывает.
        os.utime(self.sub / token, (now - 2 * 3600, now - 2 * 3600))
        self.ns["SUBSCRIPTION_UPDATE_HOURS"] = ""
        self.assertEqual(self.devices()["phone"]["late"], False)

    def test_marks_of_revoked_and_replaced_links_are_removed(self) -> None:
        self.listen()
        token = self.link()
        self.fetched(token)
        mark = self.seen / hashlib.sha256(token.encode("ascii")).hexdigest()[:32]
        self.assertTrue(mark.is_file())
        self.run_main("subscription", "phone", "--new")
        self.assertFalse(mark.exists())
        token = self.tokens()["phone"]
        self.fetched(token)
        self.run_main("subscription", "phone", "--off")
        # Остаются только отметка проверки учёта и время пробы: они не относятся к ссылке.
        self.assertEqual(sorted(path.name for path in self.seen.iterdir()), [".probe", "heartbeat"])

    def test_copy_of_an_open_link_is_the_same_version(self) -> None:
        self.listen()
        token = self.link()
        old = int(time.time()) - 100
        os.utime(self.sub / token, (old, old))
        code, out, err = self.run_main("subscription", "phone", "--open", "1")
        self.assertEqual(code, 0, err)
        token = out.strip().rsplit("/", 1)[-1]
        copy_etag = self.etag(token, self.opened)
        self.assertEqual(copy_etag, self.etag(token))
        # Первое скачивание с открытого сервера - это скачивание нынешней версии.
        self.fetched(token, copy_etag)
        self.assertEqual(self.devices()["phone"]["state"], "current")

    def test_plain_output_for_other_programs(self) -> None:
        self.listen()
        token = self.link()
        self.fetched(token)
        code, out, _err = self.run_main("status")
        self.assertEqual(code, 0)
        lines = [line.split("\t") for line in out.splitlines()]
        self.assertEqual([line[:2] for line in lines], [["phone", "current"], ["tablet", "none"]])
        self.assertTrue(lines[0][2].isdigit() and lines[0][3].isdigit())
        self.assertEqual(lines[1][2:], ["-", "-"])

    def test_terminal_screen_names_who_waits(self) -> None:
        self.listen()
        self.run_main("subscription", "tablet")
        token = self.link()
        self.fetched(token)
        code, out, _err = self.run_main("status", style="fancy")
        self.assertEqual(code, 0)
        self.assertIn("ОБНОВЛЕНИЕ", out)
        self.assertIn("Устройство", out)
        self.assertIn("нынешнюю версию скачали 1 из 2; ждут обновления: tablet", out)
        self.assertIn("что из него применило", out)
        self.fetched(self.tokens()["tablet"])
        code, out, _err = self.run_main("status", style="fancy")
        self.assertIn("все устройства с подпиской скачали нынешнюю версию (2)", out)

    def test_list_carries_the_delivery_state(self) -> None:
        self.listen()
        token = self.link()
        self.fetched(token)
        code, out, _err = self.run_main("list", "--json")
        self.assertEqual(code, 0)
        value = json.loads(out)
        phone = value["users"][0]
        self.assertEqual((phone["profile"], phone["delivery"]["state"]), ("по подписке", "current"))
        self.assertEqual((phone["profiles"], phone["own_profiles"]), (["auto", "main", "reserve"], False))
        self.assertIsInstance(value["seen_since"], int)
        self.assertNotIn(token, out)
        code, out, _err = self.run_main("list", style="fancy")
        self.assertIn("Обновление", out)
        # Другим программам list по-прежнему отдаёт «имя<TAB>режим».
        code, out, _err = self.run_main("list")
        self.assertEqual(out.splitlines(), ["phone\tcdn", "tablet\tcdn"])

    def test_subscription_screen_shows_the_delivery_row(self) -> None:
        self.listen()
        token = self.link()
        self.fetched(token)
        code, out, _err = self.run_main("subscription", "phone", style="fancy")
        self.assertEqual(code, 0)
        self.assertIn("Обновление", out)
        self.assertIn("обновлено · скачано", out)


@unittest.skipIf(os.name == "nt", "нужны unix-сокеты")
class ReceiverTests(unittest.TestCase):
    TOKEN = "T" * 43
    ETAG = '"675d3a10-1f4"'

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.ns = receiver(self.directory)

    def test_only_a_delivered_file_counts(self) -> None:
        parse = self.ns["parse"]
        mark = hashlib.sha256(self.TOKEN.encode("ascii")).hexdigest()[:32]
        self.assertEqual(parse(message(self.TOKEN, self.ETAG)), (mark, self.ETAG))
        # 304: у приложения та же версия, nginx это подтвердил.
        self.assertEqual(parse(message(self.TOKEN, self.ETAG, status="304")), (mark, self.ETAG))
        # Строка nginx с прежней конфигурацией (без поля пробы) - обычное скачивание.
        self.assertEqual(parse(message(self.TOKEN, self.ETAG, probe=None)), (mark, self.ETAG))
        # Пробный запрос - отметка проверки, а не скачивание этой ссылки.
        self.assertEqual(parse(message(self.TOKEN, self.ETAG, probe="1")), ("heartbeat", self.ETAG))
        for bad in (message(self.TOKEN, self.ETAG, method="HEAD"), message(self.TOKEN, self.ETAG, status="404"),
                    message(self.TOKEN, self.ETAG, done="-"), message(self.TOKEN, self.ETAG, done=""),
                    message(self.TOKEN, "-"), message(self.TOKEN, '"XYZ-1"'), message("short", self.ETAG),
                    message("../" + "T" * 40, self.ETAG),
                    message(self.TOKEN, self.ETAG).replace(b"kalimera_seen", b"other_tag"),
                    b"kalimera_seen: GET /" + self.TOKEN.encode() + b" 200 " + self.ETAG.encode() + b" OK",
                    message(self.TOKEN, self.ETAG) + b" extra", "<190>x kalimera_seen: GET /ж 200".encode(),
                    message(self.TOKEN, self.ETAG)[1:].replace(b"190>", b"x "),
                    message(self.TOKEN, self.ETAG, probe="2"), b""):
            with self.subTest(bad=bad[:60]):
                self.assertIsNone(parse(bad))

    def test_only_the_last_fetch_is_kept_without_the_link_key(self) -> None:
        name, etag = self.ns["parse"](message(self.TOKEN, self.ETAG))
        self.assertTrue(self.ns["record"](name, etag, 100, self.directory))
        self.assertTrue(self.ns["record"](name, '"675d3a11-1f4"', 200, self.directory))
        files = sorted(path.name for path in self.directory.iterdir())
        self.assertEqual(files, [name])
        self.assertEqual(json.loads((self.directory / name).read_text(encoding="ascii")),
                         {"etag": '"675d3a11-1f4"', "at": 200})
        self.assertNotIn(self.TOKEN, (self.directory / name).read_text(encoding="ascii") + name)

    def test_confirmation_keeps_its_first_time(self) -> None:
        self.assertTrue(self.ns["record"]("heartbeat", self.ETAG, 100, self.directory))
        self.assertTrue(self.ns["record"]("heartbeat", self.ETAG, 400, self.directory))
        self.assertEqual(json.loads((self.directory / "heartbeat").read_text(encoding="ascii")),
                         {"at": 400, "first": 100})

    def test_marks_are_bounded(self) -> None:
        self.ns["MAX_MARKS"] = 2
        for index in range(2):
            self.assertTrue(self.ns["record"](f"{index:032x}", self.ETAG, 1, self.directory))
        self.assertFalse(self.ns["record"]("f" * 32, self.ETAG, 1, self.directory))
        # Отметка уже известной ссылки обновляется и при полном каталоге.
        self.assertTrue(self.ns["record"](f"{0:032x}", self.ETAG, 2, self.directory))

    def test_serves_messages_until_silence(self) -> None:
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        right.send(message(self.TOKEN, self.ETAG))
        right.send(b"noise")
        self.assertEqual(self.ns["serve"](left, 0.2, self.directory), 0)
        self.assertEqual(len(list(self.directory.iterdir())), 1)

    def test_runs_only_under_systemd_socket_activation(self) -> None:
        with mock.patch.dict(os.environ, {"LISTEN_PID": "1", "LISTEN_FDS": "1"}), \
                mock.patch.object(sys, "stderr", new=open(os.devnull, "w", encoding="utf-8")) as quiet:
            self.addCleanup(quiet.close)
            self.assertEqual(self.ns["main"](), 2)


class ProfileSetTests(Case):
    def setUp(self) -> None:
        super().setUp()
        self.ns["remember_reserves"]("phone", [self.reserve()])

    def test_by_default_the_subscription_keeps_every_profile(self) -> None:
        token = self.link()
        self.assertEqual(self.remarks(token), ["Kalimera-FRONT-AUTO", "Kalimera-FRONT-MAIN", "Kalimera-FRONT-RESERVE"])
        self.assertFalse(self.ns["PROFILE_SETS_FILE"].exists())

    def test_common_set_applies_to_every_device_without_its_own(self) -> None:
        phone, tablet = self.link("phone"), self.link("tablet")
        code, _out, err = self.run_main("profiles", "--all", "auto")
        self.assertEqual(code, 0, err)
        self.assertIn("Набор профилей для всех устройств: AUTO.", err)
        self.assertEqual(self.remarks(phone), ["Kalimera-FRONT-AUTO"])
        # Без резервного каскада AUTO собрать не из чего: в подписке остаётся MAIN.
        self.assertEqual(self.remarks(tablet), ["Kalimera-FRONT-MAIN"])
        self.assertIn("Без резервного каскада у tablet в подписке только MAIN", err)
        self.assertIn("Подписки пересобраны (phone, tablet)", err)
        # all - снова все профили; файл набора остаётся без общего набора.
        self.run_main("profiles", "--all", "all")
        self.assertEqual(len(self.remarks(phone)), 3)
        self.assertNotIn("common", json.loads(self.ns["PROFILE_SETS_FILE"].read_text(encoding="utf-8")))

    def test_own_set_of_several_devices_and_back_to_common(self) -> None:
        phone = self.link("phone")
        self.run_main("profiles", "--all", "auto")
        code, _out, err = self.run_main("profiles", "phone,tablet", "main,reserve")
        self.assertEqual(code, 0, err)
        self.assertIn("phone, tablet: свой набор - MAIN, RESERVE.", err)
        self.assertIn("Без подписки (набор действует только в подписке): tablet.", err)
        self.assertEqual(self.remarks(phone), ["Kalimera-FRONT-MAIN", "Kalimera-FRONT-RESERVE"])
        # Общий набор меняется, свой остаётся.
        code, _out, err = self.run_main("profiles", "--all", "main")
        self.assertIn("Свой набор оставлен: phone, tablet", err)
        self.assertEqual(self.remarks(phone), ["Kalimera-FRONT-MAIN", "Kalimera-FRONT-RESERVE"])
        code, _out, err = self.run_main("profiles", "phone", "common")
        self.assertIn("phone: набор как у всех - MAIN.", err)
        self.assertEqual(self.remarks(phone), ["Kalimera-FRONT-MAIN"])
        code, _out, err = self.run_main("profiles", "phone", "common")
        self.assertIn("Изменений нет.", err)

    def test_refusals_change_nothing(self) -> None:
        for argv, words in ((("profiles", "phone", "auto,bogus"), "Неизвестный набор профилей bogus"),
                            (("profiles", "--all", "common"), "Неизвестный набор профилей"),
                            (("profiles", "phone,ghost", "auto"), "Не найдены: ghost"),
                            (("profiles", "ghost", "auto"), "Пользователь ghost не найден"),
                            (("profiles", "phone"), "vless-user profiles ИМЯ[,ИМЯ...] НАБОР|common"),
                            (("profiles", "--all", "auto", "phone"), "vless-user profiles --all НАБОР"),
                            (("profiles", "phone,phone", "auto"), "названо дважды")):
            with self.subTest(argv=argv):
                code, _out, err = self.run_main(*argv)
                self.assertEqual(code, 2)
                self.assertIn(words, err)
        self.assertFalse(self.ns["PROFILE_SETS_FILE"].exists())

    def test_deleted_device_takes_its_own_set_with_it(self) -> None:
        self.run_main("profiles", "tablet", "main")
        self.assertIn("tablet", self.ns["load_profile_sets"]()["devices"])
        code, _out, err = self.run_main("delete", "tablet", "--yes")
        self.assertEqual(code, 0, err)
        self.assertNotIn("tablet", self.ns["load_profile_sets"]()["devices"])

    def test_screen_for_other_programs_and_the_terminal(self) -> None:
        self.link("phone")
        self.run_main("profiles", "phone", "auto")
        code, out, _err = self.run_main("profiles")
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), ["common\tauto,main,reserve\tdefault", "phone\tauto\town\tauto",
                                            "tablet\tauto,main,reserve\tdefault\t-"])
        code, out, _err = self.run_main("profiles", style="fancy")
        self.assertIn("ДЛЯ ВСЕХ", out)
        self.assertIn("(по умолчанию: все)", out)
        self.assertIn("без подписки", out)

    def test_broken_file_means_every_profile(self) -> None:
        self.ns["PROFILE_SETS_FILE"].write_text('{"schema": 1, "common": ["nothing"], "devices": {"bad name": ["main"]}}',
                                                encoding="utf-8")
        self.assertEqual(self.ns["load_profile_sets"](), {"common": None, "devices": {}})
        self.ns["PROFILE_SETS_FILE"].write_text("not json", encoding="utf-8")
        self.assertEqual(self.ns["profile_set"](None, "phone"), (["auto", "main", "reserve"], "default"))


class BatchDirectTests(Case):
    def edits(self) -> dict:
        return self.ns["load_device_direct"]()

    def test_one_change_for_several_devices(self) -> None:
        self.receive_list()
        self.link("phone")
        refreshes: list = []
        original = self.ns["refresh_subscriptions"]

        def counted(*arguments: object) -> int:
            refreshes.append(True)
            return original(*arguments)

        self.ns["refresh_subscriptions"] = counted
        code, _out, err = self.run_main("direct", "phone,tablet", "add", "example.org")
        self.assertEqual(code, 0, err)
        self.assertEqual({name: item["add"] for name, item in self.edits().items()},
                         {"phone": ["example.org"], "tablet": ["example.org"]})
        self.assertEqual(err.splitlines().count("example.org: напрямую с этих устройств."), 1)
        self.assertIn("Подписки пересобраны (phone)", err)
        self.assertIn("Без подписки, профиль нужно выпустить заново", err)
        self.assertEqual(len(refreshes), 1)

    def test_messages_that_differ_name_their_devices(self) -> None:
        self.receive_list()
        self.run_main("direct", "phone", "add", "example.org")
        code, _out, err = self.run_main("direct", "phone,tablet", "restore", "example.org")
        self.assertEqual(code, 0, err)
        self.assertIn("phone: example.org: своё решение убрано, действует общий список.", err)
        self.assertIn("tablet: example.org: своего решения не было.", err)
        self.assertEqual(self.edits(), {})
        code, _out, err = self.run_main("direct", "phone,tablet", "reset")
        self.assertIn("Изменений нет.", err)

    def test_refusals_change_nothing(self) -> None:
        self.receive_list()
        for argv, words in ((("direct", "phone,ghost", "add", "example.org"), "Не найдены: ghost"),
                            (("direct", "phone,tablet"), "по одному устройству"),
                            (("direct", "phone,tablet", "check", "example.org"), "vless-user route"),
                            (("direct", "phone,phone", "reset"), "названо дважды"),
                            (("direct", "phone,tablet", "add", "bad domain"), "")):
            with self.subTest(argv=argv):
                code, _out, err = self.run_main(*argv)
                self.assertEqual(code, 2)
                self.assertIn(words, err)
        self.ns["DEVICE_DIRECT_MAX_DOMAINS"] = 1
        self.run_main("direct", "tablet", "add", "one.example.org")
        code, _out, err = self.run_main("direct", "phone,tablet", "add", "two.example.org")
        self.assertEqual(code, 2)
        self.assertIn("Своих доменов у устройства tablet не больше 1", err)
        self.assertEqual(self.edits(), {"tablet": {"groups": None, "add": ["one.example.org"], "exclude": []}})

    def test_groups_for_several_devices(self) -> None:
        self.receive_list()
        code, _out, err = self.run_main("direct", "phone,tablet", "groups", "gov,banks")
        self.assertEqual(code, 0, err)
        self.assertIn("Свои группы - gov, banks.", err)
        self.assertEqual({name: item["groups"] for name, item in self.edits().items()},
                         {"phone": ["gov", "banks"], "tablet": ["gov", "banks"]})


class ChannelTests(unittest.TestCase):
    def test_forms(self) -> None:
        classify = remote.program("front")["classify"]
        self.assertEqual(classify(["vless-user", "status"]), ("view", False))
        self.assertEqual(classify(["vless-user", "profiles"]), ("view", False))
        self.assertEqual(classify(["vless-user", "profiles", "phone,tablet", "auto,reserve"]), ("admin", False))
        self.assertEqual(classify(["vless-user", "direct", "phone,tablet", "exclude", "vk.com"]), ("admin", False))
        self.assertIsNone(classify(["vless-user", "direct", "phone,tablet", "show"]))


class MenuTests(unittest.TestCase):
    SECTION = "Конфиги по подписке"
    # Тот же экран, что у тестов устройств меню: подставные ответы vpn-user и vless-user.
    screen = menu.DeviceTests.screen

    def run_item(self, *path: str, answers: list) -> object:
        screen = self.screen("entry", [self.SECTION])
        screen.answers = menu.path_keys(screen.session, "Устройства", self.SECTION, *path) + answers
        return screen.run()

    def test_status_is_a_view_without_password(self) -> None:
        screen = self.run_item("Кто скачал нынешнюю версию", answers=[""])
        self.assertEqual(screen.commands, [["kalimera-on", "front", "vless-user", "status"]])
        # Просмотр идёт без пароля sudo: шлюз пароля не спрашивает.
        self.assertNotIn(menu.PASSWORD, " ".join(map(" ".join, screen.runner.lines)))

    def test_profile_sets_for_all_and_for_several(self) -> None:
        screen = self.run_item("Набор профилей для всех устройств", answers=["1 3", ""])
        self.assertIn(["sudo", menu.PASSWORD, "kalimera-on", "front", "vless-user", "profiles", "--all", "auto,reserve"],
                      screen.runner.lines)
        screen = self.run_item("Набор профилей нескольких устройств", answers=["phone tablet", "2 4", ""])
        self.assertIn(["sudo", menu.PASSWORD, "kalimera-on", "front", "vless-user", "profiles", "phone,tablet",
                       "common"], screen.runner.lines)

    def test_direct_list_of_several_devices(self) -> None:
        screen = self.run_item("Список «напрямую» нескольких устройств", "Открывать домены напрямую",
                               answers=["phone tablet", "example.com", ""])
        self.assertIn(["sudo", menu.PASSWORD, "kalimera-on", "front", "vless-user", "direct", "phone,tablet", "add",
                       "example.com"], screen.runner.lines)
        screen = self.run_item("Список «напрямую» нескольких устройств", "Свой выбор групп этих устройств",
                               answers=["phone tablet", "1 2", ""])
        self.assertIn(["sudo", menu.PASSWORD, "kalimera-on", "front", "vless-user", "direct", "phone,tablet", "groups",
                       "gov,banks"], screen.runner.lines)

    def test_joined_names_fit_one_channel_argument(self) -> None:
        many = " ".join(f"device_number_{index:02d}" for index in range(40))
        screen = self.run_item("Набор профилей нескольких устройств", answers=[many, "phone tablet", "1", ""])
        self.assertIn("Имена вместе - не длиннее 500 знаков", screen.text)
        self.assertIn(["sudo", menu.PASSWORD, "kalimera-on", "front", "vless-user", "profiles", "phone,tablet", "auto"],
                      screen.runner.lines)

    def test_device_table_shows_whether_the_subscription_was_fetched(self) -> None:
        users = json.loads(menu.VLESS_USERS)
        users["users"][0]["delivery"] = {"state": "behind", "text": "ждёт · скачало прежнюю в 12:40", "status": "UPD"}
        users["users"][0]["subscribed"] = True
        screen = self.screen("entry", ["Все устройства"])
        screen.runner.outputs[("kalimera-on", "front", "vless-user", "list", "--json")] = (0, json.dumps(users), "")
        text = screen.run().text
        self.assertRegex(text, r"3 +phone +VLESS · через CDN +подписка: ждёт · скачало прежнюю в 12:40")


class TemplateTests(unittest.TestCase):
    def nginx(self, **values: object) -> str:
        base = {"front_tunnel_subscription_active": True, "front_tunnel_subscription_listen_port": 8444,
                "front_tunnel_subscription_dir": "/run/kalimera-front-subscription",
                "front_tunnel_subscription_open_dir": "/run/kalimera-front-subscription-open",
                "front_tunnel_subscription_gate_port": 8445}
        base.update(values)
        return site.nginx_config(True, **base)

    def test_nginx_reports_only_when_the_receiver_is_on(self) -> None:
        self.assertNotIn("syslog", self.nginx())
        self.assertNotIn("kalimera_seen", self.nginx(front_tunnel_subscription_seen_active=False))
        text = self.nginx(front_tunnel_subscription_seen_active=True,
                          front_tunnel_subscription_seen_socket="/run/kalimera-front-subscription-seen.sock")
        line = ("access_log syslog:server=unix:/run/kalimera-front-subscription-seen.sock,facility=local7,"
                "severity=info,tag=kalimera_seen,nohostname kalimera_subscription_seen "
                "if=$kalimera_subscription_seen_status;")
        # Оба места, где отдаётся файл подписки: сервер подписки и открытая ссылка.
        self.assertEqual(text.count(line), 2)
        self.assertIn("log_format kalimera_subscription_seen escape=none '$request_method $uri $status "
                      "$sent_http_etag $request_completion $kalimera_subscription_seen_probe';", text)
        self.assertIn('    "kalimera-health-probe" 1;', text)
        self.assertNotIn("remote_addr", text.split("log_format kalimera_subscription_seen", 1)[1].split("\n", 1)[0])

    def test_health_probe_identifies_itself(self) -> None:
        health = (ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2").read_text(encoding="utf-8")
        answer = health[health.index("front_subscription_answer() {"):health.index("front_subscription_first_key() {")]
        self.assertIn("--user-agent kalimera-health-probe", answer)

    def test_role_defaults_units_and_tasks(self) -> None:
        defaults = DEFAULTS.read_text(encoding="utf-8")
        self.assertIn("front_tunnel_subscription_seen_enabled: true", defaults)
        values = {"front_tunnel_subscription_seen_socket": "/run/kalimera-front-subscription-seen.sock",
                  "front_tunnel_subscription_seen_dir": "/run/kalimera-front-subscription-seen",
                  "front_tunnel_subscription_seen_unit": "kalimera-front-subscription-seen",
                  "front_tunnel_subscription_seen_path": "/usr/local/libexec/kalimera-front-subscription-seen",
                  "front_tunnel_subscription_nginx_group": "www-data", "front_tunnel_subscription_gate_user": "www-data",
                  "front_tunnel_subscription_dir": "/run/kalimera-front-subscription",
                  "front_tunnel_subscription_open_dir": "/run/kalimera-front-subscription-open"}
        socket_unit = uplink.render(TEMPLATES / "kalimera-front-subscription-seen.socket.j2", values)
        service = uplink.render(TEMPLATES / "kalimera-front-subscription-seen.service.j2", values)
        for line in ("ListenDatagram=/run/kalimera-front-subscription-seen.sock", "SocketGroup=www-data",
                     "SocketMode=0620"):
            self.assertIn(line, socket_unit)
        for line in ("RuntimeDirectory=kalimera-front-subscription-seen", "RuntimeDirectoryPreserve=yes",
                     "PrivateNetwork=true", "RestrictAddressFamilies=AF_UNIX", "User=www-data",
                     "InaccessiblePaths=-/run/kalimera-front-subscription -/run/kalimera-front-subscription-open"):
            self.assertIn(line, service)
        tasks = TASKS.read_text(encoding="utf-8")
        for name in ("Установка: приёмник отметок о скачивании подписок", "Включение: сокет приёмника отметок",
                     "Удаление: приёмник отметок и отметки при отключении учёта"):
            self.assertIn(name, tasks)


@unittest.skipIf(os.name == "nt", "нужны unix-сокеты")
class SeenRealNginxTests(site.RealNginxTests):
    """На настоящем nginx: что получает приёмник и совпадает ли ETag с расчётом vless-user."""

    test_probe_sees_a_working_site = None
    test_xhttp_path_still_reaches_the_backend = None
    test_without_the_site_the_answer_is_the_old_404 = None
    test_alpn_offers_http2 = None

    def start_with_receiver(self) -> tuple:
        self.token = "K" * 43
        self.subscriptions = Path(tempfile.mkdtemp(dir=self.base))
        self.opened = Path(tempfile.mkdtemp(dir=self.base))
        for directory in (self.subscriptions, self.opened):
            (directory / self.token).write_text('[{"remarks": "MAIN"}]', encoding="utf-8")
        self.socket_path = Path(tempfile.mkdtemp(dir="/tmp")) / "seen.sock"
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.listener.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o666)
        self.listener.settimeout(3)
        self.addCleanup(self.listener.close)

        class Gate(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - имя задано http.server
                self.send_response(204)
                self.end_headers()

            def log_message(self, *arguments: object) -> None:
                return

        gate_port = site.free_port()
        gate = http.server.ThreadingHTTPServer(("127.0.0.1", gate_port), Gate)
        threading.Thread(target=gate.serve_forever, daemon=True).start()
        self.addCleanup(gate.server_close)
        self.addCleanup(gate.shutdown)
        self.loopback = site.free_port()
        values = {"front_tunnel_subscription_active": True, "front_tunnel_subscription_listen_port": self.loopback,
                  "front_tunnel_subscription_dir": str(self.subscriptions),
                  "front_tunnel_subscription_open_dir": str(self.opened),
                  "front_tunnel_subscription_gate_port": gate_port,
                  "front_tunnel_subscription_seen_active": True,
                  "front_tunnel_subscription_seen_socket": str(self.socket_path)}
        original = site.nginx_config
        with mock.patch.object(site, "nginx_config", lambda with_site, **rest: original(with_site, **values, **rest)):
            port, _plain = self.start(site=True)
        return port

    def received(self) -> list:
        found = []
        self.listener.settimeout(1)
        while True:
            try:
                found.append(self.listener.recv(2048))
            except socket.timeout:
                return found

    def test_receiver_gets_the_etag_vless_user_computes(self) -> None:
        public = self.start_with_receiver()
        seen = receiver(Path(self.base))
        status, headers, _body = self.fetch(self.loopback, f"/{self.token}", headers={"User-Agent": "Happ/3.2.1"})
        self.assertEqual(status, 200)
        datagrams = self.received()
        self.assertEqual(len(datagrams), 1, datagrams)
        mark, etag = seen["parse"](datagrams[0])
        self.assertEqual(etag, headers["ETag"])
        # Тот же ETag считает vless-user по файлу (file_etag): по нему и сравнивается версия.
        vless = batch.subscription.direct.manager()
        self.assertEqual(etag, vless["file_etag"]((self.subscriptions / self.token).stat()))
        self.assertEqual(mark, hashlib.sha256(self.token.encode("ascii")).hexdigest()[:32])
        self.assertNotIn(b"127.0.0.1", datagrams[0])
        # 304 на повторный запрос с тем же ETag - тоже скачивание этой версии.
        status, _headers, _body = self.fetch(self.loopback, f"/{self.token}", headers={"If-None-Match": etag})
        self.assertEqual(status, 304)
        self.assertEqual(seen["parse"](self.received()[0]), (mark, etag))
        # HEAD приходит, но приёмник его не считает; неизвестный ключ не приходит вовсе.
        self.fetch(self.loopback, f"/{self.token}", method="HEAD")
        self.assertIsNone(seen["parse"](self.received()[0]))
        # Неизвестный ключ уходит к сайту (здесь его нет, поэтому не 404): строки нет.
        status, _headers, _body = self.fetch(self.loopback, "/" + "Z" * 43)
        self.assertNotEqual(status, 200)
        self.assertEqual(self.received(), [])
        # Открытая ссылка с открытого сервера: та же строка.
        status, headers, _body = self.fetch(public, f"/{self.token}", headers={"User-Agent": "Happ/3.2.1"})
        self.assertEqual(status, 200)
        self.assertEqual(seen["parse"](self.received()[0])[1], headers["ETag"])
        # Проверка awg-health представляется: это отметка проверки, а не скачивание.
        self.fetch(self.loopback, f"/{self.token}", headers={"User-Agent": "kalimera-health-probe"})
        self.assertEqual(seen["parse"](self.received()[0]), ("heartbeat", etag))

    def test_vless_user_probe_reaches_the_receiver_through_nginx(self) -> None:
        self.start_with_receiver()
        marks = Path(tempfile.mkdtemp(dir=self.base))
        seen = receiver(marks)
        worker = threading.Thread(target=seen["serve"], args=(self.listener, 3, marks), daemon=True)
        worker.start()
        vless = batch.subscription.direct.manager()
        vless.update(SUBSCRIPTION_DIR=self.subscriptions, SUBSCRIPTION_SEEN_DIR=marks,
                     SUBSCRIPTION_LISTEN_PORT=self.loopback)
        settings = batch.subscription.settings()
        started = int(time.time())
        vless["probe_seen"]({"phone": self.token}, settings)
        beat = vless["load_heartbeat"]()
        self.assertIsNotNone(beat)
        self.assertGreaterEqual(beat["at"], started)
        # Пробный запрос не стал скачиванием ссылки устройства.
        self.assertEqual(sorted(path.name for path in marks.iterdir()), ["heartbeat"])

    def test_without_a_listening_receiver_the_subscription_is_still_served(self) -> None:
        self.start_with_receiver()
        self.listener.close()
        self.socket_path.unlink()
        status, _headers, body = self.fetch(self.loopback, f"/{self.token}")
        self.assertEqual((status, json.loads(body)), (200, [{"remarks": "MAIN"}]))


if __name__ == "__main__":
    unittest.main()
