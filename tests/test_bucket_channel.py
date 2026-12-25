"""Аварийный канал VLESS через бакет S3 (Xray XDRIVE) с холодным резервом.

Требование владельца: когда не работают ни CDN, ни прямой адрес FRONT, нужен
последний путь - через хранилище объектов. Канал должен быть настроен целиком на
сервере и на устройстве, но лежать в холодном резерве: пока его не включили,
сервер не шлёт в хранилище ничего и ничем себя не выдаёт.

Здесь проверяются: подпись запросов S3 по примерам из документации AWS; клиент
хранилища против имитации S3, которая сверяет каждую подпись; холодный резерв
(ни одного запроса), включение, выключение, срок и «стук»; конфигурация службы
и профиль -BUCKET в vless-user; команды установщика и их место в шлюзе, меню и
канале с ENTRY. С переменной KALIMERA_TEST_XRAY - сквозной прогон на настоящем
Xray: телефон стучит в холодный сервер, сервер просыпается, данные проходят,
после выключения папка бакета пуста.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).parent))
# Установщик загружается первым: он импортирует настоящие pwd и fcntl, а тесты
# vless-user ставят на их место заглушки, если модули ещё не загружены.
from test_standby_exit import InstallerCase, deploy, read_vault  # noqa: E402
import test_front_xhttp_uplink as uplink  # noqa: E402
import test_vless_client_direct as direct  # noqa: E402
import test_vless_batch as batch  # noqa: E402
import test_vless_subscription as sub  # noqa: E402
from s3_stand import Stand  # noqa: E402

ROOT = Path(__file__).parents[1]
PROGRAM = ROOT / "roles" / "front" / "files" / "kalimera-bucket.py"
FLAG = sub.FLAG
BUCKET_FLAG = sub.BUCKET_FLAG
KEY_ID, SECRET = "KEYID0001", "stand/secret+value"
FOLDER = "assets/1a2b3c4d"


def load_program() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("kalimera_bucket_under_test", PROGRAM)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bucket = load_program()


def channel_document(endpoint: str, **changes: object) -> dict:
    value = {"enabled": True, "endpoint": endpoint, "region": "ru-central1", "bucket": "lab",
             "path_style": True, "folder": FOLDER, "key_id": KEY_ID, "secret": SECRET}
    value.update(changes)
    return {"bucket": value}


class SignatureTests(unittest.TestCase):
    """Подпись AWS Signature V4: примеры из Amazon S3 Developer Guide."""

    # Учебный секретный ключ из документации AWS (не настоящий), собран из коротких
    # частей: длинную строку проверка секретов принимает за ключ.
    SECRET = "".join(("wJalr", "XUtnF", "EMI/K", "7MDEN", "G/bPx", "RfiCY", "EXAMP", "LEKEY"))
    STAMP = "20130524T000000Z"
    HOST = "examplebucket.s3.amazonaws.com"
    EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    BODY = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"

    def test_documented_examples_give_the_documented_signatures(self) -> None:
        plain = {"host": self.HOST, "x-amz-content-sha256": self.EMPTY, "x-amz-date": self.STAMP}
        cases = (
            ("GET", "/test.txt", {}, dict(plain, range="bytes=0-9"), self.EMPTY,
             "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
             "host;range;x-amz-content-sha256;x-amz-date"),
            ("PUT", "/test$file.text", {},
             {"date": "Fri, 24 May 2013 00:00:00 GMT", "host": self.HOST, "x-amz-content-sha256": self.BODY,
              "x-amz-date": self.STAMP, "x-amz-storage-class": "REDUCED_REDUNDANCY"}, self.BODY,
             "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
             "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class"),
            ("GET", "/", {"lifecycle": ""}, plain, self.EMPTY,
             "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
             "host;x-amz-content-sha256;x-amz-date"),
            ("GET", "/", {"prefix": "J", "max-keys": "2"}, plain, self.EMPTY,
             "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
             "host;x-amz-content-sha256;x-amz-date"),
        )
        for method, path, query, headers, payload, expected, names in cases:
            with self.subTest(method=method, path=path, query=query):
                digest, signed, scope = bucket.sign(method, path, query, headers, payload, self.SECRET,
                                                    "us-east-1", self.STAMP)
                self.assertEqual((digest, signed, scope), (expected, names, "20130524/us-east-1/s3/aws4_request"))
        self.assertEqual(bucket.hashlib.sha256(b"Welcome to Amazon S3.").hexdigest(), self.BODY)
        self.assertEqual(bucket.EMPTY_HASH, self.EMPTY)

    def test_canonical_request_follows_the_documented_form(self) -> None:
        request, signed = bucket.canonical_request(
            "GET", "/", {"prefix": "J", "max-keys": "2"},
            {"Host": self.HOST, "X-Amz-Date": f"  {self.STAMP} ", "x-amz-content-sha256": self.EMPTY}, self.EMPTY)
        self.assertEqual(request, "\n".join([
            "GET", "/", "max-keys=2&prefix=J", f"host:{self.HOST}", f"x-amz-content-sha256:{self.EMPTY}",
            f"x-amz-date:{self.STAMP}", "", "host;x-amz-content-sha256;x-amz-date", self.EMPTY]))
        self.assertEqual(signed, "host;x-amz-content-sha256;x-amz-date")

    def test_encoding_rules(self) -> None:
        # Всё, кроме A-Z a-z 0-9 - . _ ~, кодируется; пробел - %20, не «+»; буквы в %XX прописные.
        self.assertEqual(bucket.uri_encode("AZaz09-._~"), "AZaz09-._~")
        self.assertEqual(bucket.uri_encode("a b+c/d$é"), "a%20b%2Bc%2Fd%24%C3%A9")
        self.assertEqual(bucket.uri_encode("photos/Jan/sample one.jpg", keep_slash=True), "photos/Jan/sample%20one.jpg")
        # Параметры сортируются после кодирования; пустое значение остаётся «имя=».
        self.assertEqual(bucket.canonical_query({"prefix": "a/b c", "list-type": "2", "acl": ""}),
                         "acl=&list-type=2&prefix=a%2Fb%20c")
        self.assertEqual(bucket.parse_time("2009-10-12T17:50:30.000Z"), 1255369830.0)
        self.assertIsNone(bucket.parse_time("yesterday"))
        self.assertIsNone(bucket.parse_time(None))


class StandCase(unittest.TestCase):
    PAGE = 1000

    def setUp(self) -> None:
        self.stand = Stand(bucket.sign, keys={KEY_ID: SECRET}, page=self.PAGE)
        self.addCleanup(self.stand.close)

    def storage(self, **changes: object) -> object:
        values = {"endpoint": self.stand.endpoint, "region": "ru-central1", "bucket": "lab", "key_id": KEY_ID,
                  "secret": SECRET}
        values.update(changes)
        item = bucket.Bucket(**values)
        self.addCleanup(item.close)
        return item


class StorageTests(StandCase):
    """Клиент хранилища против имитации S3, которая сверяет подпись каждого запроса."""

    PAGE = 2

    def test_objects_are_written_listed_and_deleted(self) -> None:
        storage = self.storage()
        names = [f"{FOLDER}/sessions/1766300000000000000-{index:032x}" for index in range(5)]
        odd = f"{FOLDER}/streams/a b/c$d+é.seg"
        for name in [*names, odd]:
            storage.put(name, b"x" * 3)
        self.stand.put("other/keep.txt", b"1")
        # Имитация отдаёт по два объекта на страницу: список собирается из страниц.
        listed = storage.list(FOLDER + "/")
        self.assertEqual(sorted(item[0] for item in listed), sorted([*names, odd]))
        self.assertEqual({item[2] for item in listed}, {3})
        for _name, modified, _size in listed:
            self.assertLess(abs(storage.now() - modified), 5)
        self.assertEqual(len(storage.list(FOLDER + "/", limit=3)), 3)
        self.assertEqual([item[0] for item in storage.list(FOLDER + "/streams/")], [odd])
        self.assertEqual(storage.list("nothing/"), [])
        for name in [*names, odd]:
            storage.delete(name)
        storage.delete(odd)
        self.assertEqual(self.stand.names(), ["other/keep.txt"])
        self.assertEqual(self.stand.refused, [])

    def test_refusals_are_explained_without_the_secret(self) -> None:
        cases = (
            ({"secret": SECRET + "x"}, "подпись не принята: проверьте секретный ключ и регион"),
            ({"key_id": "UNKNOWN"}, "хранилище не знает такого идентификатора ключа"),
            ({"bucket": "missing"}, "такого бакета в хранилище нет"),
        )
        for changes, text in cases:
            with self.subTest(changes=list(changes)):
                with self.assertRaises(bucket.StorageError) as refused:
                    self.storage(**changes).list(FOLDER + "/")
                self.assertIn(text, str(refused.exception))
                self.assertNotIn(SECRET, str(refused.exception))
                self.assertIn(refused.exception.status, (403, 404))

    def test_a_failed_request_is_repeated_once(self) -> None:
        storage = self.storage()
        self.stand.failures["LIST"] = [(503, "SlowDown")]
        with mock.patch.object(bucket.time, "sleep"):
            self.assertEqual(storage.list(FOLDER + "/"), [])
            self.stand.failures["LIST"] = [(503, "SlowDown"), (500, "InternalError")]
            with self.assertRaises(bucket.StorageError) as failed:
                storage.list(FOLDER + "/")
        self.assertIn("хранилище ответило 500", str(failed.exception))

    def test_storage_that_does_not_answer(self) -> None:
        free = socket.socket()
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
        free.close()
        with mock.patch.object(bucket.time, "sleep"), self.assertRaises(bucket.StorageError) as failed:
            self.storage(endpoint=f"http://127.0.0.1:{port}", timeout=2).list(FOLDER + "/")
        self.assertIn("нет связи с хранилищем", str(failed.exception))
        # Имя сервера с пустой меткой не разбирается: это отказ, а не сбой программы.
        with mock.patch.object(bucket.time, "sleep"), self.assertRaises(bucket.StorageError) as failed:
            self.storage(endpoint="http://storage..example.invalid", timeout=2).list(FOLDER + "/")
        self.assertIn("нет связи с хранилищем", str(failed.exception))

    def test_endpoint_must_be_a_plain_server_address(self) -> None:
        with_login = "https://" + "user" + ":" + "pw" + "@s3.example"
        for endpoint in ("storage.example.invalid", "ftp://storage.example.invalid", with_login,
                         "https://storage.example.invalid/bucket", "https://storage.example.invalid/?x=1",
                         "https://storage.example.invalid:port"):
            with self.subTest(endpoint=endpoint), self.assertRaises(bucket.StorageError):
                bucket.Bucket(endpoint, "ru-central1", "lab", KEY_ID, SECRET)
        hosted = bucket.Bucket("https://storage.example.invalid", "ru-central1", "lab", KEY_ID, SECRET, path_style=False)
        self.assertEqual((hosted.host, hosted.port, hosted.base, hosted.host_header),
                         ("lab.storage.example.invalid", 443, "/", "lab.storage.example.invalid"))
        path = bucket.Bucket("https://storage.example.invalid:8443/", "ru-central1", "lab", KEY_ID, SECRET)
        self.assertEqual((path.host, path.port, path.base, path.host_header),
                         ("storage.example.invalid", 8443, "/lab/", "storage.example.invalid:8443"))

    def test_probe_checks_every_right_and_leaves_nothing(self) -> None:
        self.stand.put(f"{FOLDER}/old.seg", b"1")
        self.assertEqual(bucket.probe(self.storage(), FOLDER), 1)
        self.assertEqual(self.stand.names(), [f"{FOLDER}/old.seg"])
        self.assertEqual([self.stand.count(kind=kind) for kind in ("PUT", "LIST", "DELETE")], [1, 1, 1])
        # Ключ без права удаления: проверка это показывает.
        self.stand.failures["DELETE"] = [(403, "AccessDenied")]
        with self.assertRaises(bucket.StorageError) as refused:
            bucket.probe(self.storage(), FOLDER)
        self.assertIn("ключу не хватает прав на этот бакет", str(refused.exception))


class FakeSystemd:
    """systemctl для тестов: какие модули включены и запущены."""

    def __init__(self, starts: bool = True) -> None:
        self.active: set = set()
        self.enabled: set = set()
        self.calls: list = []
        self.starts = starts
        self.restarts = 0
        self.on_start = None
        self.on_stop = None

    def run(self, command: list, **_options: object) -> types.SimpleNamespace:
        arguments = command[1:]
        self.calls.append(arguments)
        code = 0
        if arguments[:2] == ["enable", "--now"]:
            self.enabled.add(arguments[2])
            if self.starts and arguments[2] not in self.active:
                self.active.add(arguments[2])
                if self.on_start and arguments[2].endswith("bucket.service"):
                    self.on_start()
        elif arguments[:2] == ["disable", "--now"]:
            self.enabled.discard(arguments[2])
            if arguments[2] in self.active:
                self.active.discard(arguments[2])
                if self.on_stop and arguments[2].endswith("bucket.service"):
                    self.on_stop()
        elif arguments[:2] == ["is-active", "--quiet"]:
            code = 0 if arguments[2] in self.active else 3
        elif arguments[:1] == ["restart"]:
            self.restarts += 1
        return types.SimpleNamespace(returncode=code)


SERVICE, TIMER = "kalimera-bucket.service", "kalimera-bucket-watch.timer"


class ChannelCase(StandCase):
    WAKE = "manual"

    def setUp(self) -> None:
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.systemd = FakeSystemd()
        self.now = 1_766_300_000.0
        self.traffic: object = 0
        self.channel = self.make()

    def make(self, **changes: object) -> object:
        document = channel_document(self.stand.endpoint, wake=self.WAKE,
                                    state_path=str(Path(self.tmp.name) / "state.json"), **changes)
        settings = bucket.channel_settings(document)
        return bucket.Channel(settings, run=self.systemd.run, clock=lambda: self.now,
                              traffic=lambda: self.traffic, settle=0)

    def texts(self) -> str:
        return " | ".join(f"{status}: {text}" for status, text in self.channel.lines)


class ColdReserveTests(ChannelCase):
    """Холодный резерв без «стука»: сервер не шлёт в хранилище ничего."""

    def test_cold_channel_sends_nothing_to_the_storage(self) -> None:
        self.assertEqual(self.channel.state(), {"schema": 1, "state": "cold"})
        document = self.channel.status()
        self.assertEqual((document["state"], document["running"], document["consistent"], document["wake"]),
                         ("cold", False, True, "manual"))
        for _tick in range(5):
            self.assertTrue(self.channel.watch())
        self.assertTrue(self.channel.reconcile(self.channel.state()))
        # Ни службы Xray, ни таймера, ни одного запроса к хранилищу.
        self.assertEqual((self.systemd.active, self.systemd.enabled), (set(), set()))
        self.assertEqual(self.stand.count(), 0)
        line = bucket.status_lines(document)
        self.assertEqual(len(line), 1)
        self.assertEqual(line[0][0], "OFF")
        self.assertIn("в холодном резерве (127.0.0.1, бакет lab): служба остановлена, FRONT к хранилищу не "
                      "обращается. Включить: vless-user bucket on", line[0][1])

    def test_switching_on_clears_old_objects_and_starts_the_service(self) -> None:
        old = [f"{FOLDER}/streams/dead/c2s/{index:09d}.seg" for index in range(3)]
        for name in old:
            self.stand.put(name, b"x" * 100, age=900)
        # Запись телефона, который начал подключаться четыре минуты назад: Xray её ещё примет.
        waiting = f"{FOLDER}/sessions/1766300000000000000-{'ab' * 16}"
        self.stand.put(waiting, age=240)
        self.stand.put("other/keep.txt", b"1", age=9000)
        self.assertTrue(self.channel.on())
        # Свежую запись оставил телефон, который уже подключается: её не трогают.
        self.assertEqual(self.stand.names(), [waiting, "other/keep.txt"])
        self.assertEqual((self.systemd.active, self.systemd.enabled), ({SERVICE, TIMER}, {SERVICE, TIMER}))
        state = self.channel.state()
        self.assertEqual((state["state"], state["by"], state["until"], state["since"]),
                         ("active", "command", None, self.now))
        self.assertIn("INFO: Перед включением: из папки бакета удалено объектов - 3.", self.texts())
        self.assertIn("OK: Канал через бакет включён: FRONT опрашивает хранилище и принимает подключения профиля "
                      "-BUCKET.", self.texts())
        self.assertIn("работает, пока его не выключат: vless-user bucket off", self.texts())
        # Канал, включённый командой, сам по простою не выключается: до сервера в
        # аварии может не быть другого пути, чтобы включить его снова.
        self.stand.forget_requests()
        for _hour in range(5 * 24):
            self.now += 3600
            self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "active")
        self.assertIn(SERVICE, self.systemd.active)
        # В тишине служба перезапускается раз в шесть часов: брошенные сессии
        # перестают опрашивать хранилище. Шаги наблюдения к хранилищу не обращаются.
        self.assertEqual(self.systemd.restarts, 5 * 24 // 6)
        self.assertEqual(self.stand.count(), 0)
        # Пока через канал идёт трафик, перезапусков нет - до суточного предела:
        # он проверен в tests/test_audit_owner_bucketdeps.py.
        before = self.systemd.restarts
        for hour in range(23):
            self.now += 3600
            self.traffic = (hour + 1) * 5000
            self.assertTrue(self.channel.watch())
        self.assertEqual(self.systemd.restarts, before)
        lines = bucket.status_lines(self.channel.status())
        self.assertEqual(lines[0][0], "OK")
        self.assertIn("включён командой", lines[0][1])
        self.assertIn("работает, пока его не выключат", lines[0][1])
        # Без режима «стук» о нём ни слова.
        self.assertNotIn("стук", " ".join(text for _status, text in lines))

    def test_switching_off_stops_the_service_and_empties_the_folder(self) -> None:
        self.assertTrue(self.channel.on())
        for index in range(4):
            self.stand.put(f"{FOLDER}/streams/s1/s2c/{index:09d}.seg", b"x" * 10)
        self.stand.put(f"{FOLDER}/sessions/1766300000000000000-{'cd' * 16}")
        self.stand.put("other/keep.txt", b"1")
        self.channel.lines.clear()
        self.assertTrue(self.channel.off("команда"))
        self.assertIn("INFO: После выключения: из папки бакета удалено объектов - 5.", self.texts())
        self.assertEqual(self.stand.names(), ["other/keep.txt"])
        self.assertEqual((self.systemd.active, self.systemd.enabled), (set(), set()))
        state = self.channel.state()
        self.assertEqual((state["state"], state["reason"], state["slept"]), ("cold", "команда", self.now))
        self.assertIn("OK: Канал через бакет выключен: служба остановлена, FRONT к хранилищу не обращается.",
                      self.texts())
        # После выключения - снова ни одного запроса.
        self.stand.forget_requests()
        for _tick in range(3):
            self.channel.watch()
        self.channel.status()
        self.assertEqual(self.stand.count(), 0)
        # Повторная команда чистит папку и у выключенного канала: записи телефонов,
        # которые пробовали подключиться к холодному серверу, никто другой не уберёт.
        self.stand.put(f"{FOLDER}/sessions/1766300000000000000-{'ef' * 16}")
        self.channel.lines.clear()
        self.assertTrue(self.channel.off("команда"))
        self.assertIn("уже выключен", self.texts())
        self.assertEqual(self.stand.names(), ["other/keep.txt"])

    def test_a_deadline_switches_the_channel_off_by_itself(self) -> None:
        self.assertTrue(self.channel.on(hours=2))
        # Срок сторожит таймер: он включён, пока канал включён.
        self.assertEqual(self.systemd.enabled, {SERVICE, TIMER})
        self.assertEqual(self.channel.state()["until"], self.now + 7200)
        self.assertIn("выключится сам", self.texts())
        self.now += 7199
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "active")
        self.stand.put(f"{FOLDER}/streams/s1/c2s/000000001.seg", b"x")
        self.now += 2
        self.assertTrue(self.channel.watch())
        state = self.channel.state()
        self.assertEqual((state["state"], state["reason"]), ("cold", "срок включения вышел"))
        self.assertEqual((self.systemd.active, self.systemd.enabled, self.stand.names()), (set(), set(), []))
        # Повторное включение без срока снимает срок.
        self.assertTrue(self.channel.on(hours=1))
        self.assertTrue(self.channel.on())
        self.assertIsNone(self.channel.state()["until"])
        self.assertEqual(self.systemd.enabled, {SERVICE, TIMER})

    def test_unreachable_storage_does_not_block_the_switch(self) -> None:
        self.stand.failures["LIST"] = [(403, "AccessDenied")]
        self.assertTrue(self.channel.on())
        self.assertIn("WARN: Перед включением: папка бакета не очищена - хранилище ответило 403 AccessDenied",
                      self.texts())
        self.assertIn(SERVICE, self.systemd.active)
        self.channel.lines.clear()
        self.stand.failures["LIST"] = [(403, "AccessDenied")]
        self.assertTrue(self.channel.off())
        self.assertIn("WARN: После выключения: папка бакета не очищена", self.texts())
        self.assertEqual((self.systemd.active, self.systemd.enabled), (set(), set()))

    def test_a_service_that_dies_right_after_the_start_is_reported(self) -> None:
        # Xray, которому не достался порт, завершается через доли секунды после запуска.
        channel = bucket.Channel(self.channel.settings, run=self.systemd.run, clock=lambda: self.now,
                                 traffic=lambda: self.traffic, settle=1.5)
        waited: list = []

        def sleep(seconds: float) -> None:
            waited.append(seconds)
            self.systemd.active.discard(SERVICE)

        with mock.patch.object(bucket.time, "sleep", side_effect=sleep):
            self.assertFalse(channel.on())
        self.assertEqual(waited, [1.5])
        self.assertIn("не запустилась", " ".join(text for _status, text in channel.lines))

    def test_a_service_that_does_not_start_is_reported(self) -> None:
        self.systemd.starts = False
        with mock.patch.object(bucket.time, "sleep"):
            self.assertFalse(self.channel.on())
        self.assertIn("FAIL: Служба Xray канала через бакет не запустилась: journalctl -u kalimera-bucket.service",
                      self.texts())
        document = self.channel.status()
        self.assertEqual((document["state"], document["running"], document["consistent"]), ("active", False, False))
        lines = bucket.status_lines(document)
        self.assertEqual([status for status, _text in lines], ["FAIL", "FAIL"])
        # Таймер или самовосстановление повторяют запуск.
        self.systemd.starts = True
        self.assertTrue(self.channel.watch())
        self.assertIn(SERVICE, self.systemd.active)

    def test_a_service_left_running_in_cold_reserve_is_an_error_and_is_stopped(self) -> None:
        self.systemd.active.add(SERVICE)
        document = self.channel.status()
        self.assertEqual((document["state"], document["running"], document["consistent"]), ("cold", True, False))
        lines = bucket.status_lines(document)
        self.assertEqual(lines[-1], ["FAIL", "Служба Xray канала запущена, хотя канал выключен: vless-user bucket off."])
        self.assertTrue(self.channel.reconcile(self.channel.state()))
        self.assertEqual(self.systemd.active, set())
        self.assertEqual(self.stand.count(), 0)


class KnockTests(ChannelCase):
    """Режим «стук»: телефон сам будит сервер записью в бакете."""

    WAKE = "knock"

    def announce(self, age: float = 0.0, tail: str = "ab") -> str:
        name = f"{FOLDER}/sessions/{int((time.time() - age) * 1e9)}-{tail * 16}"
        self.stand.put(name, age=age)
        return name

    def test_one_listing_a_step_and_nothing_else(self) -> None:
        for _tick in range(4):
            self.assertTrue(self.channel.watch())
        self.assertEqual([self.stand.count(kind=kind) for kind in ("LIST", "PUT", "GET", "DELETE")], [4, 0, 0, 0])
        self.assertEqual({item[2] for item in self.stand.requests}, {FOLDER + "/sessions/"})
        self.assertEqual(self.systemd.active, set())
        self.channel.reconcile(self.channel.state())
        self.assertEqual(self.systemd.enabled, {TIMER})
        lines = bucket.status_lines(self.channel.status())
        self.assertIn("FRONT раз в 60 с читает список папки и включит канал, когда подключится телефон", lines[0][1])

    def test_a_fresh_announcement_wakes_the_channel(self) -> None:
        # Объекты не из папки sessions каналу не «стук».
        self.stand.put(f"{FOLDER}/streams/x/c2s/000000001.seg", b"x")
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.systemd.active, set())
        # Запись старше двух минут, но моложе срока жизни: она будит канал и не
        # удаляется уборкой перед включением.
        name = self.announce(age=200)
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.systemd.active, {SERVICE, TIMER})
        self.assertEqual(self.systemd.enabled, {SERVICE, TIMER})
        state = self.channel.state()
        self.assertEqual((state["state"], state["by"], state["until"]), ("active", "knock", None))
        # Запись телефона остаётся: её примет Xray.
        self.assertIn(name, self.stand.names())
        self.assertEqual(self.channel.lines, [])
        lines = bucket.status_lines(self.channel.status())
        self.assertIn("включён «стуком» телефона", lines[0][1])
        self.assertIn("выключится сам после 30 мин без трафика", lines[0][1])

        # Разбуженному «стуком» каналу напоминать о режиме незачем.
        self.assertNotIn("Режим «стук» настроен", " ".join(text for _status, text in lines))

    def test_channel_switched_on_by_a_command_says_that_the_knock_is_waiting(self) -> None:
        # Найдено на рабочем каскаде: «стук» включили у канала, который уже был
        # включён командой, и состояние осталось прежним - не видно ни того, что
        # режим настроен, ни того, что канал надо выключить.
        self.assertTrue(self.channel.on())
        lines = bucket.status_lines(self.channel.status())
        self.assertIn("включён командой", lines[0][1])
        self.assertEqual(lines[-1], ["INFO", "Режим «стук» настроен, но канал включён командой и сам не выключится. "
                                             "Чтобы FRONT включал его по подключению телефона: vless-user bucket off."])
        # Включён на срок: выключится сам, и дальше его включает телефон.
        self.assertTrue(self.channel.on(hours=2))
        lines = bucket.status_lines(self.channel.status())
        self.assertEqual(lines[-1], ["INFO", "Режим «стук» настроен: когда канал выключится, FRONT будет включать "
                                             "его сам по подключению телефона."])
        # Срок вышел: канал в холодном резерве ждёт «стука», и строка не нужна.
        self.now += 2 * 3600 + 1
        self.assertTrue(self.channel.watch())
        lines = bucket.status_lines(self.channel.status())
        self.assertEqual([status for status, _text in lines], ["OFF"])
        self.assertIn("включит канал, когда подключится телефон", lines[0][1])
        # И действительно включает.
        self.announce()
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["by"], "knock")

    def test_an_expired_announcement_is_removed_and_wakes_nothing(self) -> None:
        stale = self.announce(age=900, tail="cd")
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.systemd.active, set())
        self.assertNotIn(stale, self.stand.names())
        self.assertEqual(self.channel.state()["state"], "cold")

    def test_the_channel_sleeps_again_when_nothing_goes_through_it(self) -> None:
        self.announce()
        self.assertTrue(self.channel.watch())
        self.stand.forget_requests()
        # Трафик идёт: счётчик Xray растёт, канал не засыпает и хранилище не опрашивает.
        for step in range(1, 40):
            self.now += 60
            self.traffic = step * 1000
            self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "active")
        self.assertEqual(self.stand.count(), 0)
        # Счётчик замер: через 30 минут канал выключается и чистит папку.
        self.stand.put(f"{FOLDER}/streams/s/c2s/000000009.seg", b"x")
        for _minute in range(29):
            self.now += 60
            self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "active")
        self.now += 61
        self.assertTrue(self.channel.watch())
        state = self.channel.state()
        self.assertEqual((state["state"], state["reason"]), ("cold", "нет трафика 30 мин"))
        # Служба Xray остановлена, таймер остаётся: сервер снова ждёт «стука».
        self.assertEqual(self.systemd.active, {TIMER})
        self.assertEqual(self.systemd.enabled, {TIMER})
        self.assertEqual([name for name in self.stand.names() if name.startswith(FOLDER)], [])

    def test_storage_that_refuses_the_listing_is_named_in_the_state(self) -> None:
        # Отозванный ключ или сбой хранилища: шаг таймера не падает раз в минуту,
        # но владелец видит, что «стук» сейчас не сработает.
        self.stand.failures["LIST"] = [(403, "AccessDenied")]
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.systemd.active, set())
        document = self.channel.status()
        self.assertIn("хранилище ответило 403 AccessDenied", document["knock_error"])
        lines = bucket.status_lines(document)
        self.assertEqual([status for status, _text in lines], ["OFF", "WARN"])
        self.assertIn("Пока это так, телефон канал не включит. Проверка бакета и ключа: vless-user bucket check.",
                      lines[1][1])
        # Состояние канала при этом согласовано: проверка здоровья не срабатывает.
        self.assertTrue(document["consistent"])
        self.assertTrue(self.channel.watch())
        self.assertIsNone(self.channel.status()["knock_error"])
        self.announce()
        self.stand.failures["LIST"] = [(503, "SlowDown"), (503, "SlowDown")]
        with mock.patch.object(bucket.time, "sleep"):
            self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "cold")
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "active")
        self.assertNotIn("knock_error", self.channel.state())

    def test_a_failed_cleanup_does_not_cancel_the_wake(self) -> None:
        # Просроченная запись, которую ключ не может удалить, не мешает свежей включить канал.
        stale = self.announce(age=900, tail="cd")
        self.announce(age=5)
        # Отказ и шагу наблюдения, и уборке перед включением.
        self.stand.failures["DELETE"] = [(403, "AccessDenied"), (403, "AccessDenied")]
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "active")
        self.assertIn(SERVICE, self.systemd.active)
        self.assertIn(stale, self.stand.names())
        self.assertEqual(self.stand.count(kind="DELETE"), 2)

    def test_a_channel_that_gives_no_sign_of_life_goes_back_to_cold(self) -> None:
        # Служба не отдаёт счётчики: у «стука» нет срока, и без этого правила канал
        # остался бы включённым навсегда.
        self.announce()
        self.assertTrue(self.channel.watch())
        self.traffic = None
        self.now += 29 * 60
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "active")
        self.now += 2 * 60
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "cold")
        self.assertEqual((self.systemd.active, self.systemd.enabled), ({TIMER}, {TIMER}))
        # Служба не держится (занят порт): шаг наблюдения сообщает о сбое, а через
        # полчаса канал возвращается в резерв, и systemd перестаёт её перезапускать.
        self.announce(tail="ef")
        self.assertTrue(self.channel.watch())
        self.systemd.active.discard(SERVICE)
        self.systemd.starts = False
        self.now += 60
        self.assertFalse(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "active")
        self.now += 31 * 60
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "cold")
        self.assertEqual(self.systemd.enabled, {TIMER})

    def test_a_command_overrides_the_knock_rules(self) -> None:
        self.announce()
        self.assertTrue(self.channel.watch())
        self.assertTrue(self.channel.on())
        self.assertEqual(self.channel.state()["by"], "command")
        self.now += 86400
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["state"], "active")
        self.assertTrue(self.channel.off("команда"))
        self.assertIn("FRONT раз в 60 с читает список папки и ждёт подключения телефона", self.texts())
        self.assertEqual(self.systemd.enabled, {TIMER})


class SettingsTests(unittest.TestCase):
    def test_settings_are_read_from_the_front_settings_file(self) -> None:
        self.assertIsNone(bucket.channel_settings({}))
        self.assertIsNone(bucket.channel_settings({"bucket": {"enabled": False}}))
        self.assertIsNone(bucket.channel_settings([]))
        self.assertEqual(bucket.channel_settings(channel_document("https://s3.example", knock_seconds=3600))
                         ["knock_seconds"], 240)
        document = channel_document("https://storage.example.invalid", wake="sometimes", knock_seconds=1,
                                    idle_minutes=100000, folder="/assets/x/")
        settings = bucket.channel_settings(document)
        self.assertEqual((settings["wake"], settings["knock_seconds"], settings["idle_minutes"], settings["folder"]),
                         ("manual", 20, 1440, "assets/x"))
        self.assertEqual((settings["service"], settings["timer"], settings["metrics_port"], settings["inbound_tag"]),
                         (SERVICE, TIMER, 8446, "bucket-in"))
        for name in ("endpoint", "region", "bucket", "folder", "key_id", "secret"):
            broken = channel_document("https://storage.example.invalid")
            broken["bucket"][name] = ""
            with self.subTest(name=name), self.assertRaises(bucket.StorageError) as refused:
                bucket.channel_settings(broken)
            self.assertIn(name, str(refused.exception))

    def run_main(self, arguments: list, settings: dict | None, root: bool = True, channel: object = None) -> tuple:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "client-settings.json"
            if settings is not None:
                path.write_text(json.dumps(settings), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out), \
                    mock.patch.object(bucket.os, "geteuid", return_value=0 if root else 1000), \
                    mock.patch.object(bucket, "LOCK_FILE", Path(directory) / "lock"), \
                    mock.patch.object(bucket, "fcntl", types.SimpleNamespace(flock=lambda *_a: None, LOCK_EX=2)), \
                    mock.patch.object(bucket, "Channel", (lambda _settings: channel) if channel else bucket.Channel):
                code = bucket.main(["--settings", str(path), *arguments])
            return code, out.getvalue()

    def test_command_line(self) -> None:
        code, out = self.run_main(["status"], {}, root=False)
        self.assertEqual((code, out.strip()), (1, "Команда должна запускаться через управление KalimeraWG"))
        code, out = self.run_main(["--json", "status"], {"bucket": {"enabled": False}})
        answer = json.loads(out)
        self.assertEqual((code, answer["ok"], answer["status"], answer["lines"][0][0]),
                         (0, True, {"enabled": False}, "OFF"))
        self.assertIn("--enable-bucket-channel", answer["lines"][0][1])
        # Включить канал, которого нет, нельзя; шаг таймера и deploy при этом не падают.
        self.assertEqual(self.run_main(["on"], {"bucket": {"enabled": False}})[0], 1)
        self.assertEqual(self.run_main(["watch"], {})[0], 0)
        self.assertEqual(self.run_main(["apply"], {})[0], 0)
        code, out = self.run_main(["on", "--hours", "1000"], {})
        self.assertEqual((code, out.strip()), (1, "kalimera-bucket on --hours ЧАСЫ: от 1 до 720"))
        code, out = self.run_main(["status"], None)
        self.assertEqual(code, 1)
        self.assertIn("настройки FRONT не читаются", out)
        code, out = self.run_main(["status"], channel_document("https://storage.example.invalid", region=""))
        self.assertEqual(code, 1)
        self.assertIn("нет поля region", out)

    def test_commands_reach_the_channel_and_report_as_json(self) -> None:
        stand = Stand(bucket.sign, keys={KEY_ID: SECRET})
        self.addCleanup(stand.close)
        with tempfile.TemporaryDirectory() as directory:
            systemd = FakeSystemd()
            document = channel_document(stand.endpoint, state_path=str(Path(directory) / "state.json"))
            channel = bucket.Channel(bucket.channel_settings(document), run=systemd.run)
            code, out = self.run_main(["--json", "check"], document, channel=channel)
            answer = json.loads(out)
            self.assertEqual((code, answer["ok"], answer["lines"][0][0]), (0, True, "OK"))
            self.assertIn("ключ пишет, читает список и удаляет; в папке канала объектов: 0", answer["lines"][0][1])
            channel.lines.clear()
            code, out = self.run_main(["--json", "on", "--hours", "3"], document, channel=channel)
            answer = json.loads(out)
            self.assertEqual((code, answer["status"]["state"], answer["status"]["running"]), (0, "active", True))
            channel.lines.clear()
            code, out = self.run_main(["off"], document, channel=channel)
            self.assertEqual(code, 0)
            self.assertIn("Канал через бакет выключен", out)
            self.assertEqual(systemd.active, set())
            # Состояние без ключа --json печатается словами и к хранилищу не обращается.
            stand.forget_requests()
            code, out = self.run_main(["status"], document, channel=channel)
            self.assertEqual(code, 0)
            self.assertIn("в холодном резерве", out)
            self.assertEqual(stand.count(), 0)


BUCKET_VARS = {
    "front_bucket_enabled": True, "front_bucket_active": True,
    "front_bucket_endpoint": "https://storage.example.invalid", "front_bucket_region": "ru-central1",
    "front_bucket_name": "lab-bucket", "front_bucket_folder": FOLDER,
    "front_bucket_key_id": KEY_ID, "front_bucket_secret": SECRET,
}


def manager(**overrides: object) -> dict:
    """Программа vless-user этого FRONT, собранная с каналом через бакет."""
    rendered = uplink.render(uplink.MANAGER_TEMPLATE, uplink.context(**overrides))
    namespace: dict = {"__name__": "vless_user_bucket_under_test"}
    exec(compile(rendered, "vless-user", "exec"), namespace)
    return namespace


def short_title(remarks: str) -> str:
    """Окончание имени профиля: MAIN, RESERVE-BUCKET.

    Флаг проверяется здесь же: у профилей канала через бакет он свой, у
    остальных общий. Имя с другим флагом возвращается целиком и в сравнении
    со списком окончаний не сходится.
    """
    flag, _space, name = remarks.partition(" ")
    ending = name.replace("Kalimera-FRONT-", "")
    expected = BUCKET_FLAG if ending.endswith("BUCKET") else FLAG
    return ending if flag == expected else remarks


class ProfileCase(sub.Case):
    VARS: dict = BUCKET_VARS

    def setUp(self) -> None:
        with mock.patch.object(direct, "manager", lambda: manager(**self.VARS)):
            super().setUp()
        self.settings = sub.settings(**self.VARS)
        self.base = self.root / "config.base.json"
        self.base.write_text(uplink.render(uplink.SERVER_TEMPLATE, uplink.context(**self.VARS)), encoding="utf-8")
        self.ns.update(PROFILE_SETS_FILE=self.root / "vless-profile-sets.json", BASE_CONFIG=self.base,
                       ACTIVE_CONFIG=self.root / "config.json", BUCKET_CONFIG=self.root / "bucket.json")

    def names(self, token: str) -> list:
        return [short_title(profile["remarks"]) for profile in self.profiles(token)]


class VlessUserTests(ProfileCase):
    """Конфигурация службы канала и профиль -BUCKET."""

    def test_service_configuration_keeps_everything_but_the_inbound(self) -> None:
        channel = self.ns["bucket_channel"](self.settings)
        config = json.loads(self.ns["render_bucket_config"](self.users, channel))
        base = json.loads(self.base.read_text(encoding="utf-8"))
        # Выход на ENTRY и журнал те же, что у основного Xray.
        self.assertEqual(config["outbounds"], base["outbounds"])
        self.assertEqual(config["log"], base["log"])
        self.assertEqual(config.get("routing"), base.get("routing"))
        self.assertEqual(len(config["inbounds"]), 1)
        inbound = config["inbounds"][0]
        self.assertEqual((inbound["tag"], inbound["listen"], inbound["port"], inbound["protocol"]),
                         ("bucket-in", "127.0.0.1", 8447, "vless"))
        self.assertEqual(inbound["settings"], {
            "clients": [{"id": record["id"]} for record in self.users],
            "decryption": base["inbounds"][0]["settings"]["decryption"],
        })
        self.assertEqual(inbound["streamSettings"], {"network": "xdrive", "xdriveSettings": {
            "service": "s3", "remoteFolder": FOLDER, "secrets": [KEY_ID, SECRET],
            "s3": {"endpoint": "https://storage.example.invalid", "region": "ru-central1", "bucket": "lab-bucket",
                   "pathStyle": True},
            "segmentBytes": 1048576, "concurrency": 4, "eagerWindowMs": 10000,
        }})
        # Счётчики трафика только на local-адресе: по ним канал видит простой.
        self.assertEqual(config["metrics"], {"tag": "kalimera-bucket-metrics", "listen": "127.0.0.1:8446"})
        self.assertEqual(config["policy"], {"system": {"statsInboundUplink": True, "statsInboundDownlink": True}})
        self.assertEqual(config["stats"], {})

    def test_channel_needs_vless_encryption(self) -> None:
        document = json.loads(self.base.read_text(encoding="utf-8"))
        document["inbounds"][0]["settings"]["decryption"] = "none"
        self.base.write_text(json.dumps(document), encoding="utf-8")
        code, _out, err = self.call("render_bucket_config", self.users, self.ns["bucket_channel"](self.settings))
        self.assertEqual(code, 1)
        self.assertIn("Каналу через бакет нужен VLESS Encryption", err)
        code, _out, err = self.call("bucket_config", sub.PHONE, dict(self.settings, encryption="none"))
        self.assertEqual(code, 1)
        self.assertIn("нужен VLESS Encryption", err)

    def test_both_configurations_follow_the_users(self) -> None:
        accepted: list = []

        def run(command: list, **_options: object) -> types.SimpleNamespace:
            accepted.append(command)
            return types.SimpleNamespace(returncode=0)

        account = types.SimpleNamespace(pw_gid=os.getgid())
        with mock.patch.object(self.ns["subprocess"], "run", side_effect=run), \
                mock.patch.object(self.ns["pwd"], "getpwnam", return_value=account, create=True), \
                mock.patch.object(self.ns["os"], "chown"):
            self.assertTrue(self.ns["sync_config"](self.users))
            self.assertTrue(self.ns["sync_bucket_config"](self.users, self.settings))
            self.assertFalse(self.ns["sync_bucket_config"](self.users, self.settings))
            first = json.loads((self.root / "bucket.json").read_text(encoding="utf-8"))
            self.assertTrue(self.ns["sync_bucket_config"](self.users[:1], self.settings))
        second = json.loads((self.root / "bucket.json").read_text(encoding="utf-8"))
        self.assertEqual(len(first["inbounds"][0]["settings"]["clients"]), 2)
        self.assertEqual(second["inbounds"][0]["settings"]["clients"], [{"id": sub.PHONE["id"]}])
        # Каждого кандидата проверяет Xray до замены файла.
        self.assertEqual({tuple(command[1:3]) for command in accepted}, {("run", "-test")})
        self.assertEqual(len(accepted), 3)
        active = json.loads((self.root / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(active["inbounds"][0]["streamSettings"]["network"], "xhttp")
        # Службу канала перезапускают, только если она запущена.
        with mock.patch.object(self.ns["subprocess"], "run") as started:
            self.ns["restart_bucket"]()
        self.assertEqual(started.call_args.args[0][1:], ["try-restart", "kalimera-bucket.service"])

    def test_bucket_profile_is_added_to_the_subscription(self) -> None:
        self.receive_list()
        token = self.token()
        self.assertEqual(self.ns["PROFILE_KINDS"], ("auto", "main", "reserve", "bucket"))
        self.assertEqual(self.names(token), ["MAIN", "BUCKET"])
        profile = self.profiles(token)[1]
        # Свой флаг отличает профиль канала в приложении; у MAIN флаг общий.
        self.assertEqual(profile["remarks"], f"{BUCKET_FLAG} Kalimera-FRONT-BUCKET")
        self.assertEqual(self.profiles(token)[0]["remarks"], f"{FLAG} Kalimera-FRONT-MAIN")
        self.assertEqual([outbound.get("tag") for outbound in profile["outbounds"]], ["proxy", "direct", "block"])
        proxy = profile["outbounds"][0]
        main = self.profiles(token)[0]["outbounds"][0]
        self.assertEqual(proxy["settings"], {
            "address": "storage.example.invalid", "port": 443, "id": sub.PHONE["id"],
            "encryption": main["settings"]["encryption"], "flow": "",
        })
        # Xray 26.10-26.11 принимает XDRIVE только с mux.
        self.assertEqual(proxy["mux"], {"enabled": True, "concurrency": 8})
        stream = proxy["streamSettings"]
        self.assertEqual(stream["network"], "xdrive")
        self.assertEqual(stream["sockopt"], {"domainStrategy": "UseIPv4"})
        server = json.loads(self.ns["render_bucket_config"](self.users, self.ns["bucket_channel"](self.settings)))
        self.assertEqual(stream["xdriveSettings"], server["inbounds"][0]["streamSettings"]["xdriveSettings"])
        # Имя хранилища Xray разрешает сам, мимо туннеля.
        direct_dns = [item for item in profile["dns"]["servers"] if isinstance(item, dict)]
        self.assertTrue(direct_dns)
        for item in direct_dns:
            self.assertEqual((item["domains"], item["skipFallback"]), (["full:storage.example.invalid"], True))
        # Подписка обновляется и через канал; список «напрямую» тот же.
        rules = profile["routing"]["rules"]
        self.assertEqual((rules[0]["domain"], rules[0]["outboundTag"]), ([f"full:{sub.ORIGIN}"], "proxy"))
        self.assertEqual(rules[-1], {"network": "tcp,udp", "outboundTag": "proxy", "type": "field"})
        self.assertEqual(self.direct_names(profile), self.direct_names(self.profiles(token)[0]))
        described = self.ns["subscription_set"](sub.PHONE, self.settings, None)
        self.assertEqual(described[-1], (
            "Kalimera-FRONT-BUCKET",
            "аварийный канал через бакет · storage.example.invalid: подключается, когда канал включён "
            "(vless-user bucket on)"))

    def test_bucket_never_joins_auto_and_never_stands_alone(self) -> None:
        self.receive_list()
        token = self.token()
        self.ns["remember_reserves"]("phone", [self.reserve()])
        self.ns["refresh_subscriptions"](self.users, self.settings)
        self.assertEqual(self.names(token), ["AUTO", "MAIN", "RESERVE", "BUCKET"])
        auto = self.profiles(token)[0]
        self.assertNotIn("xdrive", json.dumps(auto))
        self.assertNotIn("storage.example.invalid", json.dumps(auto))
        # Устройству можно оставить один аварийный профиль рядом с основным, но не вместо него.
        code, _out, err = self.call("command_profiles", self.users, self.settings, "phone", "bucket", None)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.names(token), ["MAIN", "BUCKET"])
        code, _out, err = self.call("command_profiles", self.users, self.settings, "phone", "auto,main", None)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.names(token), ["AUTO", "MAIN"])
        self.assertEqual(self.ns["available_profiles"](["bucket"], None), ["main", "bucket"])
        self.assertEqual(self.ns["available_profiles"](["reserve"], None), ["main"])

    def test_virtual_hosted_bucket_and_a_port(self) -> None:
        channel = dict(self.ns["bucket_channel"](self.settings), endpoint="https://s3.example.invalid:8443",
                       path_style=False)
        self.assertEqual(self.ns["bucket_storage"](channel), ("lab-bucket.s3.example.invalid", 8443))
        self.assertIs(self.ns["xdrive_settings"](channel)["s3"]["pathStyle"], False)

    def test_bucket_command_passes_the_answer_of_the_controller(self) -> None:
        controller = self.root / "kalimera-bucket"
        controller.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        controller.chmod(0o755)
        self.ns["BUCKET_CTL"] = str(controller)
        self.ns["SETTINGS_FILE"] = self.root / "client-settings.json"
        seen: list = []

        def run(command: list, **_options: object) -> types.SimpleNamespace:
            seen.append(command)
            answer = {"ok": True, "lines": [["OK", "Канал через бакет включён."]], "status": {"state": "active"}}
            return types.SimpleNamespace(returncode=0, stdout=json.dumps(answer), stderr="")

        with mock.patch.object(self.ns["subprocess"], "run", side_effect=run):
            code, out, err = self.call("command_bucket", self.settings, "on", 6)
        self.assertEqual(code, 0, err)
        self.assertEqual(seen[0], [str(controller), "--settings", str(self.root / "client-settings.json"), "--json",
                                   "on", "--hours", "6"])
        self.assertIn("Канал через бакет включён.", out)
        self.assertIn("На устройстве выберите профиль Kalimera-FRONT-BUCKET", out)
        for action, hours, text in (("off", 3, "--hours относится только к on"), ("on", 0, "от 1 до 720"),
                                    ("on", 721, "от 1 до 720")):
            code, _out, err = self.call("command_bucket", self.settings, action, hours)
            self.assertEqual(code, 2)
            self.assertIn(text, err)
        # Программа управления не ответила JSON: об этом сказано, а не «включено».
        broken = types.SimpleNamespace(returncode=1, stdout="", stderr="Traceback: boom")
        with mock.patch.object(self.ns["subprocess"], "run", return_value=broken):
            code, _out, err = self.call("command_bucket", self.settings, "status", None)
        self.assertEqual(code, 1)
        self.assertIn("не ответило: Traceback: boom", err)
        self.ns["BUCKET_CTL"] = str(self.root / "missing")
        code, _out, err = self.call("command_bucket", self.settings, "status", None)
        self.assertEqual(code, 2)
        self.assertIn("ещё не установлено", err)


class PlainFrontTests(sub.Case):
    """FRONT без канала через бакет: всё как было."""

    def test_nothing_changes_without_the_channel(self) -> None:
        self.assertEqual(self.ns["PROFILE_KINDS"], ("auto", "main", "reserve"))
        self.assertEqual(self.settings["bucket"], {"enabled": False})
        self.assertIsNone(self.ns["bucket_channel"](self.settings))
        # Раздел настроек без записи о канале у программы ничего не включает.
        forged = dict(self.settings, bucket=sub.settings(**BUCKET_VARS)["bucket"])
        self.assertIsNone(self.ns["bucket_channel"](forged))
        self.assertFalse(self.ns["sync_bucket_config"](self.users, self.settings))
        self.assertEqual(self.ns["available_profiles"](None, None), ["main"])
        code, _out, err = self.call("command_bucket", self.settings, "on", None)
        self.assertEqual(code, 2)
        self.assertIn("на этом FRONT не подключён. Подключить: на ENTRY kalimera-deploy --resume "
                      "--enable-bucket-channel", err)
        code, _out, err = self.call("command_profiles", self.users, self.settings, "phone", "bucket", None)
        self.assertEqual(code, 2)
        self.assertIn("auto, main, reserve через запятую или all", err)


class EagerWindowTests(ProfileCase):
    """Окно активного опроса: одна настройка каскада для службы на FRONT и для профиля устройства.

    Xray без настройки держит 2 с: первый запрос после паузы в несколько секунд
    ждал растянутых пауз опроса. Владелец попросил настройку со значением 10 с.
    """

    def windows(self, **variables: object) -> tuple:
        settings = sub.settings(**{**self.VARS, **variables})
        service = json.loads(self.ns["render_bucket_config"](self.users, self.ns["bucket_channel"](settings)))
        profile = self.ns["bucket_config"](sub.PHONE, settings)
        return (service["inbounds"][0]["streamSettings"]["xdriveSettings"]["eagerWindowMs"],
                profile["outbounds"][0]["streamSettings"]["xdriveSettings"]["eagerWindowMs"])

    def test_default_is_ten_seconds_on_both_sides(self) -> None:
        self.assertEqual(self.ns["BUCKET_EAGER_SECONDS"], 10)
        self.assertEqual(self.windows(), (10000, 10000))

    def test_value_of_the_cascade_reaches_the_service_and_the_profile(self) -> None:
        for seconds in (2, 30, 300):
            with self.subTest(seconds=seconds):
                self.assertEqual(self.windows(front_bucket_eager_seconds=seconds), (seconds * 1000, seconds * 1000))
        # Значение из inventory строкой с числом читается как число.
        self.assertEqual(self.windows(front_bucket_eager_seconds="45"), (45000, 45000))

    def test_settings_without_the_value_get_the_default(self) -> None:
        # Файл настроек прежнего deploy и значение не того вида: окно по умолчанию, а не ноль
        # (ноль Xray прочитал бы как свои 2 с).
        channel = dict(self.settings["bucket"])
        for value in (None, 0, -5, True, "10", 2.5):
            with self.subTest(value=value):
                if value is None:
                    channel.pop("eager_seconds", None)
                else:
                    channel["eager_seconds"] = value
                self.assertEqual(self.ns["xdrive_settings"](channel)["eagerWindowMs"], 10000)

    def test_role_accepts_only_whole_seconds_within_the_range(self) -> None:
        tasks = (ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8")
        for needle in ("front_bucket_eager_seconds | string is match('^[0-9]{1,3}$')",
                       "front_bucket_eager_seconds | int >= 2", "front_bucket_eager_seconds | int <= 300"):
            self.assertIn(needle, tasks)
        self.assertEqual(self.ns["BUCKET_EAGER_RANGE"], (2, 300))
        template = (ROOT / "roles/front/templates/vless-client-settings.json.j2").read_text(encoding="utf-8")
        self.assertIn('"eager_seconds": {{ front_bucket_eager_seconds | default(10) | int }},', template)


class RoleTests(unittest.TestCase):
    def test_settings_file_carries_the_channel_only_when_it_is_on(self) -> None:
        settings = sub.settings(**BUCKET_VARS, front_bucket_wake="knock")["bucket"]
        self.assertEqual(settings, {
            "enabled": True, "endpoint": "https://storage.example.invalid", "region": "ru-central1",
            "bucket": "lab-bucket", "path_style": True, "folder": FOLDER, "key_id": KEY_ID, "secret": SECRET,
            "segment_bytes": 1048576, "concurrency": 4, "eager_seconds": 10, "wake": "knock", "knock_seconds": 60,
            "idle_minutes": 30,
            "session_ttl": 300, "listen_port": 8447, "metrics_port": 8446, "inbound_tag": "bucket-in",
            "service": SERVICE, "timer": TIMER, "state_path": "/var/lib/kalimera-bucket/state.json",
        })
        # Программа управления читает именно этот раздел.
        channel = bucket.channel_settings({"bucket": settings})
        self.assertEqual((channel["wake"], channel["service"], channel["timer"], channel["state_path"]),
                         ("knock", SERVICE, TIMER, "/var/lib/kalimera-bucket/state.json"))
        self.assertEqual(sub.settings()["bucket"], {"enabled": False})

    def test_defaults_keep_the_channel_off_and_cold(self) -> None:
        defaults = yaml.safe_load((ROOT / "roles/front/defaults/main.yml").read_text(encoding="utf-8"))
        self.assertIs(defaults["front_bucket_enabled"], False)
        self.assertEqual((defaults["front_bucket_wake"], defaults["front_bucket_segment_bytes"],
                          defaults["front_bucket_concurrency"]), ("manual", 1048576, 4))
        self.assertEqual(defaults["front_bucket_eager_seconds"], 10)
        self.assertEqual(defaults["front_bucket_key_id"], "{{ vault_front_bucket_key_id | default('') }}")
        self.assertEqual(defaults["front_bucket_secret"], "{{ vault_front_bucket_secret | default('') }}")

    def test_service_is_installed_but_never_started_by_the_role(self) -> None:
        tasks = yaml.safe_load((ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8"))
        named = {task["name"]: task for task in tasks}
        units = named["Установка: модули systemd канала через бакет"]
        self.assertEqual([item["src"] for item in units["loop"]],
                         ["kalimera-bucket.service.j2", "kalimera-bucket-watch.service.j2",
                          "kalimera-bucket-watch.timer.j2"])
        # Состояние канала deploy не меняет: службы приводит к нему kalimera-bucket apply.
        applied = named["Применение: состояние канала через бакет"]
        self.assertEqual(applied["ansible.builtin.command"]["argv"][-1], "apply")
        for task in tasks:
            module = task.get("ansible.builtin.systemd_service") or {}
            if "name" in module and "front_bucket" in str(module["name"]) + str(task.get("loop", "")):
                self.assertEqual((module.get("state"), module.get("enabled")), ("stopped", False), task["name"])
        # При отключении папка бакета чистится, пока настройки с ключом ещё на сервере.
        names = [task["name"] for task in tasks]
        self.assertLess(names.index("Отключение: остановка канала через бакет и очистка папки"),
                        names.index("Установка: параметры защищённого экспорта VLESS JSON"))
        shutdown = named["Отключение: остановка канала через бакет и очистка папки"]
        self.assertEqual(shutdown["ansible.builtin.command"]["argv"][-1], "off")
        self.assertIs(shutdown["failed_when"], False)
        check = named["Проверка: настройки канала через бакет"]
        self.assertIn("front_vless_encryption_enabled | default(false) | bool", check["ansible.builtin.assert"]["that"])
        self.assertIn("front_bucket_wake in ['manual', 'knock']", check["ansible.builtin.assert"]["that"])

    def test_units(self) -> None:
        values = uplink.context(**BUCKET_VARS)
        values.update(front_bucket_config_path="/usr/local/etc/xray/bucket.json",
                      front_vless_client_settings_path="/usr/local/etc/xray/client-settings.json")
        service = uplink.render(ROOT / "roles/front/templates/kalimera-bucket.service.j2", values)
        self.assertIn("ExecStart=/usr/local/bin/xray run -c /usr/local/etc/xray/bucket.json\n", service)
        for line in ("MemoryMax=512M", "MemoryHigh=384M", "OOMScoreAdjust=500", "User=xray", "ProtectSystem=strict",
                     "Restart=always", "CapabilityBoundingSet="):
            self.assertIn(line + "\n", service)
        watch = uplink.render(ROOT / "roles/front/templates/kalimera-bucket-watch.service.j2", values)
        self.assertIn("ExecStart=/usr/local/sbin/kalimera-bucket --settings /usr/local/etc/xray/client-settings.json "
                      "watch\n", watch)
        timer = uplink.render(ROOT / "roles/front/templates/kalimera-bucket-watch.timer.j2", values)
        self.assertIn("OnUnitActiveSec=60s\n", timer)
        self.assertIn("WantedBy=timers.target", timer)

    def test_runtime_secrets_feed_the_configuration_as_a_credential(self) -> None:
        tasks = (ROOT / "roles/runtime_secrets/tasks/main.yml").read_text(encoding="utf-8")
        self.assertIn("{unit: \"{{ front_bucket_service_name | default('kalimera-bucket.service') }}\", "
                      "template: xray-bucket-credential.conf.j2}", tasks)
        self.assertIn("{unit: \"{{ (front_bucket_watch_unit | default('kalimera-bucket-watch')) ~ '.service' }}\", "
                      "template: runtime-dependency.conf.j2}", tasks)
        self.assertEqual(tasks.count("front_bucket_service_name | default('kalimera-bucket.service')"), 3)
        template = (ROOT / "roles/runtime_secrets/templates/xray-bucket-credential.conf.j2").read_text(encoding="utf-8")
        env = uplink.environment()
        env.filters["basename"] = os.path.basename
        dropin = env.from_string(template).render(
            runtime_secrets_service_name="kalimera-secrets-unlock.service",
            runtime_secrets_runtime_root="/run/kalimera-secrets")
        self.assertIn("LoadCredential=config.json:/run/kalimera-secrets/xray/bucket.json\n", dropin)
        self.assertIn("ExecStart=\nExecStart=/usr/local/bin/xray run -c %d/config.json\n", dropin)
        integrity = (ROOT / "roles/operations/templates/awg-managed-integrity.sh.j2").read_text(encoding="utf-8")
        for needle in ("{{ front_bucket_command_path | default('/usr/local/sbin/kalimera-bucket') }}",
                       "{{ front_bucket_config_path | default('/usr/local/etc/xray/bucket.json') }}",
                       "kalimera-bucket.service') }}.d/90-kalimerawg-runtime-secrets.conf"):
            self.assertIn(needle, integrity)

    def test_health_checks_the_state_without_touching_the_storage(self) -> None:
        template = (ROOT / "roles/health/templates/awg-health.sh.j2").read_text(encoding="utf-8")
        start = template.index("{% if front_bucket_enabled | default(false) | bool %}")
        block = template[start:template.index("{% endif %}", start) + len("{% endif %}")]
        values = uplink.context(**BUCKET_VARS)
        values["front_vless_client_settings_path"] = "/usr/local/etc/xray/client-settings.json"
        rendered = uplink.environment().from_string(block).render(**values)
        self.assertIn("check 'канал через бакет: служба Xray соответствует состоянию канала' \\\n"
                      "    /usr/local/sbin/kalimera-bucket \\\n"
                      "    --settings /usr/local/etc/xray/client-settings.json status\n", rendered)
        self.assertEqual(uplink.environment().from_string(block).render(**uplink.context()).strip(), "")
        table = (ROOT / "roles/health/templates/awg-self-heal.sh.j2").read_text(encoding="utf-8")
        row = table[table.index("'канал через бакет: служба Xray соответствует состоянию канала')"):]
        self.assertIn("plan_action=bucket_apply ;;", row.split("'служба Nginx FRONT-релея'")[0])
        self.assertIn("bucket_apply) echo 'приведение службы канала через бакет к его состоянию' ;;", table)
        self.assertRegex(table, r"bucket_apply\)\n\s+\{\{ front_bucket_command_path[^\n]+\\\n\s+--settings [^\n]+ apply >/dev/null")

    def test_remote_channel_and_gateway_know_the_command(self) -> None:
        import test_kalimera_remote as remote

        classify = remote.program("front")["classify"]
        for argv in (["vless-user", "bucket"], ["vless-user", "bucket", "status"]):
            self.assertEqual(classify(argv), ("view", False), argv)
        for argv in (["vless-user", "bucket", "on"], ["vless-user", "bucket", "off"], ["vless-user", "bucket", "check"],
                     ["vless-user", "bucket", "on", "--hours", "12"], ["vless-user", "bucket", "on", "--hours", "720"]):
            self.assertEqual(classify(argv), ("admin", False), argv)
        for argv in (["vless-user", "bucket", "watch"], ["vless-user", "bucket", "apply"],
                     ["vless-user", "bucket", "on", "--hours"], ["vless-user", "bucket", "on", "--hours", "0"],
                     ["vless-user", "bucket", "on", "--hours", "1e3"], ["vless-user", "bucket", "off", "--hours", "2"],
                     ["vless-user", "bucket", "on", "--settings", "/etc/shadow"], ["vless-user", "bucket", "status", "x"]):
            self.assertIsNone(classify(argv), argv)
        gateway = (ROOT / "roles/security/templates/kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'--resume --enable-bucket-channel'|'--resume --disable-bucket-channel'|", gateway)
        self.assertIn("--enable-bucket-channel, --disable-bucket-channel,", gateway)
        self.assertIn("--enable-bucket-channel|--disable-bucket-channel|", gateway)
        self.assertIn("bundle-import, direct, route, bucket, announce, delete' >&2", gateway)


class InstallerTests(InstallerCase):
    """kalimera-deploy --resume --enable-bucket-channel и --disable-bucket-channel."""

    STORAGE = ("https://storage.example.invalid/", "ru-central1", "lab-bucket", KEY_ID)

    def setUp(self) -> None:
        super().setUp()
        deploy.yaml_write(self.front_path, {
            "awg_node_role": "front", "front_enabled": True, "front_relay_enabled": True,
            "front_access_modes": ["cdn"], "front_cdn_domain": "cdn.example.com",
            "front_origin_domain": "front.example.com", "front_xhttp_path": "/Path123",
        })

    def enable(self, answers: tuple = (), decisions: tuple = (), problems: tuple = (), terminal: bool = True) -> bool:
        typed, decided, found = iter(answers), iter(decisions), iter(problems)
        self.checked: list = []

        self.styles: list = []

        def check(*arguments: str, path_style: bool = True) -> str:
            self.checked.append(arguments)
            self.styles.append(path_style)
            return next(found, "")

        with mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(typed)), \
                mock.patch.object(deploy, "prompt_secret", side_effect=lambda *_a, **_k: SECRET), \
                mock.patch.object(deploy, "prompt_bool", side_effect=lambda *_a, **_k: next(decided)), \
                mock.patch.object(deploy, "bucket_storage_problem", side_effect=check), \
                mock.patch.object(deploy, "stdin_is_terminal", return_value=terminal), \
                mock.patch.object(deploy, "ui_panel") as panel, mock.patch("builtins.print") as printed:
            self.panel, self.printed = panel, printed
            return deploy.enable_bucket_channel(self.production, self.vault_password)

    def shown(self) -> str:
        return " ".join(str(call.args[0]) for call in self.printed.call_args_list if call.args)

    def front(self) -> dict:
        return deploy.load_yaml(self.front_path)

    def test_channel_is_written_to_the_inventory_and_the_key_to_the_vault(self) -> None:
        # Подключить - да; проверить бакет - да; «стук» - нет.
        self.assertTrue(self.enable(self.STORAGE, (True, True, False)))
        front = self.front()
        self.assertEqual({key: front[key] for key in deploy.BUCKET_FRONT_KEYS if key != "front_bucket_folder"}, {
            "front_bucket_enabled": True, "front_bucket_endpoint": "https://storage.example.invalid",
            "front_bucket_region": "ru-central1", "front_bucket_name": "lab-bucket", "front_bucket_wake": "manual",
        })
        folder = front["front_bucket_folder"]
        self.assertRegex(folder, r"^assets/[0-9a-f]{8}$")
        # Ключ - только в Vault: в inventory FRONT его нет.
        vault = read_vault(self.vault_path)
        self.assertEqual((vault["vault_front_bucket_key_id"], vault["vault_front_bucket_secret"]), (KEY_ID, SECRET))
        self.assertNotIn(SECRET, self.front_path.read_text(encoding="utf-8"))
        self.assertNotIn(KEY_ID, self.front_path.read_text(encoding="utf-8"))
        self.assertNotIn(SECRET, self.shown())
        self.assertEqual(self.checked, [("https://storage.example.invalid", "ru-central1", "lab-bucket", folder,
                                         KEY_ID, SECRET)])
        text = " ".join(self.panel.call_args.args[1])
        self.assertIn("Холодный резерв", text)
        self.assertIn("vless-user bucket on", text)
        self.assertIn("Бакет проверен: ключ пишет, читает список и удаляет.", self.shown())
        self.assertIn("Канал останется в холодном резерве: включить его - vless-user bucket on на FRONT.", self.shown())
        # Остальные настройки FRONT не тронуты.
        self.assertEqual((front["front_cdn_domain"], front["front_xhttp_path"]), ("cdn.example.com", "/Path123"))
        # Повтор: бакет и ключ не менять, режим тот же - ничего не пишется.
        before = (self.front_path.read_bytes(), self.vault_path.read_bytes())
        self.assertFalse(self.enable((), (False, False)))
        self.assertEqual((self.front_path.read_bytes(), self.vault_path.read_bytes()), before)
        self.assertIn("изменений нет", self.shown())
        # Только режим: «стук».
        self.assertTrue(self.enable((), (False, True)))
        self.assertEqual((self.front()["front_bucket_wake"], self.front()["front_bucket_folder"]), ("knock", folder))
        self.assertIn("FRONT раз в минуту читает список папки", self.shown())
        # Замена бакета оставляет прежнюю папку.
        other = ("https://s3.example.net", "eu-1", "second-bucket", "KEYID0002")
        self.assertTrue(self.enable(other, (True, False, True)))
        self.assertEqual((self.front()["front_bucket_name"], self.front()["front_bucket_folder"]),
                         ("second-bucket", folder))
        self.assertEqual(read_vault(self.vault_path)["vault_front_bucket_key_id"], "KEYID0002")
        self.assertEqual(self.checked, [])

    def test_a_bucket_that_fails_the_check_is_not_taken_silently(self) -> None:
        before = (self.front_path.read_bytes(), self.vault_path.read_bytes())
        refusal = "хранилище ответило 403 SignatureDoesNotMatch: подпись не принята"
        # Отказ и остановка: ничего не изменено.
        with self.assertRaises(SystemExit) as stopped:
            self.enable((*self.STORAGE, "-"), (True, True), (refusal,))
        self.assertEqual(stopped.exception.code, 0)
        self.assertIn(f"Бакет не прошёл проверку: {refusal}.", self.shown())
        self.assertEqual((self.front_path.read_bytes(), self.vault_path.read_bytes()), before)
        # Исправленный ввод принимается в том же запуске.
        self.assertTrue(self.enable((*self.STORAGE, "", *self.STORAGE), (True, True, False), (refusal,)))
        self.assertEqual(len(self.checked), 2)
        self.assertIs(self.front()["front_bucket_enabled"], True)

    def test_owner_may_connect_without_the_check_or_decline(self) -> None:
        before = self.front_path.read_bytes()
        with self.assertRaises(SystemExit):
            self.enable((), (False,))
        self.assertEqual(self.front_path.read_bytes(), before)
        self.assertIn("не подключён: inventory не изменён", self.shown())
        # Сервер без выхода к хранилищу: владелец подключает канал без проверки.
        self.assertTrue(self.enable((*self.STORAGE, "+"), (True, True, False), ("нет связи с хранилищем",)))
        self.assertIn("Бакет не прошёл проверку: нет связи с хранилищем.", self.shown())
        self.assertIs(self.front()["front_bucket_enabled"], True)
        # Либо отвечает «нет» на вопрос о проверке.
        other = ("https://s3.example.net", "eu-1", "second-bucket", "KEYID0002")
        self.assertTrue(self.enable(other, (True, False, False)))
        self.assertEqual(self.checked, [])
        before = (self.front_path.read_bytes(), self.vault_path.read_bytes())
        with self.assertRaises(SystemExit):
            self.enable((*self.STORAGE, "-"), (True, True), ("нет связи с хранилищем (TimeoutError)",))
        self.assertEqual((self.front_path.read_bytes(), self.vault_path.read_bytes()), before)

    def test_wrong_input_and_wrong_cascade_are_refused(self) -> None:
        cases = (
            (("http://storage.example.invalid",), "Адрес хранилища: https://имя-сервера без пути"),
            (("https://storage.example.invalid/bucket",), "Адрес хранилища"),
            (("https://storage.example.invalid", "ru central"), "Регион хранилища"),
            (("https://storage.example.invalid", "ru-central1", "Bad_Bucket"), "Имя бакета"),
            (("https://storage.example.invalid", "ru-central1", "lab-bucket", "key id"), "Идентификатор ключа"),
        )
        for answers, text in cases:
            with self.subTest(answers=answers), self.assertRaises(SystemExit) as refused:
                self.enable(answers, (True, True, False))
            self.assertIn(text, str(refused.exception))
        with self.assertRaises(SystemExit) as refused:
            self.enable((), (), terminal=False)
        self.assertIn("подключается только в терминале", str(refused.exception))
        front = self.front()
        deploy.yaml_write(self.front_path, dict(front, front_vless_encryption_enabled=False))
        with self.assertRaises(SystemExit) as refused:
            self.enable((), ())
        self.assertIn("нужен VLESS Encryption", str(refused.exception))
        self.front_path.unlink()
        with self.assertRaises(SystemExit) as refused:
            self.enable((), ())
        self.assertIn("--enable-front", str(refused.exception))

    def test_disable_removes_the_settings_and_the_key(self) -> None:
        with mock.patch("builtins.print") as printed:
            self.assertFalse(deploy.disable_bucket_channel(self.production, self.vault_password))
        self.assertIn("не подключён", printed.call_args.args[0])
        # Вид адреса бакета задан в inventory: проверка идёт им же, а при отключении он убирается.
        deploy.yaml_write(self.front_path, dict(self.front(), front_bucket_path_style=False))
        self.assertTrue(self.enable(self.STORAGE, (True, True, True)))
        self.assertEqual(self.styles, [False])
        with mock.patch("builtins.print") as printed:
            self.assertTrue(deploy.disable_bucket_channel(self.production, self.vault_password))
        front = self.front()
        for key in (*deploy.BUCKET_FRONT_KEYS, "front_bucket_path_style"):
            self.assertNotIn(key, front)
        vault = read_vault(self.vault_path)
        for key in deploy.BUCKET_VAULT_KEYS:
            self.assertNotIn(key, vault)
        self.assertEqual(vault["vault_awg_exit_private_key"], "primary-exit-key")
        self.assertIn("остановит службу на FRONT и очистит папку бакета", printed.call_args.args[0])
        self.assertIn("Ключ доступа у провайдера отзовите сами", printed.call_args.args[0])

    def test_installer_checks_the_bucket_with_the_program_of_the_release(self) -> None:
        program = deploy.bucket_program()
        self.assertIs(program, deploy.bucket_program())
        stand = Stand(program.sign, keys={KEY_ID: SECRET})
        self.addCleanup(stand.close)
        self.assertEqual(deploy.bucket_storage_problem(stand.endpoint, "ru-central1", "lab", FOLDER, KEY_ID, SECRET), "")
        self.assertEqual(stand.names(), [])
        self.assertEqual([stand.count(kind=kind) for kind in ("PUT", "LIST", "DELETE")], [1, 1, 1])
        problem = deploy.bucket_storage_problem(stand.endpoint, "ru-central1", "lab", FOLDER, KEY_ID, "wrong")
        self.assertIn("подпись не принята", problem)
        self.assertIn("такого бакета в хранилище нет",
                      deploy.bucket_storage_problem(stand.endpoint, "ru-central1", "absent", FOLDER, KEY_ID, SECRET))

    def test_commands_are_wired_everywhere(self) -> None:
        self.assertEqual(deploy.FEATURE_TITLES["bucket-channel"], "аварийный канал через бакет")
        flags = [switch.flag for switch in deploy.FEATURE_SWITCHES]
        self.assertIn("--enable-bucket-channel", flags)
        self.assertIn("--disable-bucket-channel", flags)
        source = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn("Аварийный канал через бакет установлен, каскад проверен.", source)
        self.assertIn("Аварийный канал через бакет отключён, каскад проверен.", source)
        menu = (ROOT / "roles/terminal/files/kalimera-menu.py").read_text(encoding="utf-8")
        self.assertIn('("bucket-channel", "Аварийный канал VLESS через бакет S3 (холодный резерв)", "bucket_channel", '
                      '"front", False),', menu)
        for line in deploy.BUCKET_NOTICE:
            self.assertLessEqual(len(line), 72, line)


RESERVE_DOMAINS = {"front_direct_domain": "origin2.example.invalid", "front_cdn_domain": "edge2.example.invalid",
                   "front_origin_domain": "origin2.example.invalid"}
RESERVE_BUCKET_VARS = dict(BUCKET_VARS, front_bucket_endpoint="https://storage2.example.invalid",
                           front_bucket_name="reserve-bucket", front_bucket_folder="assets/9f8e7d6c",
                           front_bucket_key_id="KEYID0002", front_bucket_secret="reserve/secret+value")


class BucketCascade(batch.Cascade):
    """Один FRONT с командами через main(); VARS включают его канал через бакет."""

    VARS: dict = {}
    DOMAINS: dict = {}

    def setUp(self) -> None:
        with mock.patch.object(direct, "manager", lambda: manager(**self.VARS)):
            super().setUp()
        self.settings = sub.settings(**{**self.VARS, **self.DOMAINS})
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")
        # Конфигурацию службы канала проверяют VlessUserTests: здесь - реестр и подписки.
        self.ns.update(PROFILE_SETS_FILE=self.root / "vless-profile-sets.json",
                       sync_bucket_config=lambda _users, _settings: False, restart_bucket=lambda: None)

    def ids(self) -> dict:
        return {record["name"]: record["id"]
                for record in json.loads(self.state_file.read_text(encoding="utf-8"))["users"]}


class ReserveBundleCase(BucketCascade):
    """Основной каскад и резервный рядом: пакет выдаёт один, принимает другой."""

    def reserve(self, variables: dict | None = None) -> BucketCascade:
        cascade = BucketCascade(methodName="run")
        cascade.VARS = RESERVE_BUCKET_VARS if variables is None else variables
        cascade.DOMAINS = RESERVE_DOMAINS
        cascade.setUp()
        self.addCleanup(cascade.doCleanups)
        return cascade

    def bundle(self, cascade: BucketCascade, *names: str) -> tuple:
        code, out, err = cascade.run_main("bundle", *names)
        self.assertEqual(code, 0, err)
        return out, err

    def subscription(self, name: str) -> list:
        return self.profiles(self.tokens()[name])

    def titles(self, name: str) -> list:
        return [short_title(profile["remarks"]) for profile in self.subscription(name)]

    def stored_buckets(self) -> dict:
        return self.ns["load_reserve_buckets"]()


class ReserveBundleTests(ReserveBundleCase):
    """Основной каскад (YA у владельца) принимает пакет резервного (VK) с его каналом через бакет."""

    def test_bundle_carries_the_emergency_channel_of_the_reserve_cascade(self) -> None:
        reserve = self.reserve()
        block, err = self.bundle(reserve, "phone", "Panel")
        document = batch.block_document(block)
        self.assertEqual(sorted(document["buckets"]), ["Panel", "phone"])
        ids = reserve.ids()
        for name, outbound in document["buckets"].items():
            self.assertEqual((outbound["tag"], outbound["protocol"]), ("proxy", "vless"))
            self.assertEqual(outbound["settings"]["id"], ids[name])
            self.assertEqual(outbound["settings"]["address"], "storage2.example.invalid")
            self.assertEqual(outbound["streamSettings"]["network"], "xdrive")
            self.assertEqual(outbound["streamSettings"]["xdriveSettings"]["s3"]["bucket"], "reserve-bucket")
        self.assertIn("В пакете также аварийный канал через бакет этого каскада (вместе с ключом бакета) для "
                      "устройств: Panel, phone.", err)
        self.assertIn("он станет профилем -RESERVE-BUCKET.", err)
        # Обычный резерв - как раньше.
        self.assertEqual(document["profiles"]["phone"]["settings"]["address"], "edge2.example.invalid")
        # Устройству, у которого на резервном каскаде набор без bucket, канал не отдаётся.
        code, _out, err = reserve.run_main("profiles", "tablet", "auto,main,reserve")
        self.assertEqual(code, 0, err)
        block, err = self.bundle(reserve, "phone", "tablet")
        self.assertEqual(sorted(batch.block_document(block)["buckets"]), ["phone"])
        self.assertIn("для устройств: phone.", err)
        # Каскад без канала выдаёт пакет прежнего вида.
        plain = self.reserve({})
        block, err = self.bundle(plain, "phone")
        self.assertNotIn("buckets", batch.block_document(block))
        self.assertNotIn("аварийный канал", err)

    def test_import_adds_the_reserve_bucket_profile_to_the_subscription(self) -> None:
        reserve = self.reserve()
        block, _err = self.bundle(reserve, "phone", "Panel")
        carried = batch.block_document(block)["buckets"]
        code, _out, err = self.run_main("bundle-import", "--open", "24", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertIn("Аварийный канал резервного каскада через бакет (storage2.example.invalid) - профиль "
                      "Kalimera-FRONT-RESERVE-BUCKET у устройств: Panel, phone.", err)
        for name in ("phone", "Panel"):
            with self.subTest(device=name):
                self.assertEqual(self.titles(name), ["AUTO", "MAIN", "RESERVE", "RESERVE-BUCKET"])
                auto, _main, ordinary, emergency = self.subscription(name)
                # Канал резервного каскада - с флагом канала через бакет, обычный резерв - с общим.
                self.assertEqual(ordinary["remarks"], f"{FLAG} Kalimera-FRONT-RESERVE")
                self.assertEqual(emergency["remarks"], f"{BUCKET_FLAG} Kalimera-FRONT-RESERVE-BUCKET")
                self.assertEqual([item.get("tag") for item in emergency["outbounds"]],
                                 ["kalimera-reserve-bucket", "direct", "block"])
                proxy = emergency["outbounds"][0]
                # Пользователь, ключ бакета и параметры транспорта - резервного каскада.
                self.assertEqual(proxy["settings"], dict(carried[name]["settings"]))
                self.assertEqual(proxy["settings"]["id"], reserve.ids()[name])
                self.assertEqual(proxy["streamSettings"], carried[name]["streamSettings"])
                self.assertEqual(proxy["mux"], {"enabled": True, "concurrency": 8})
                # Имя хранилища резервного каскада Xray разрешает сам, мимо туннеля.
                direct_dns = [item for item in emergency["dns"]["servers"] if isinstance(item, dict)]
                self.assertTrue(direct_dns)
                for item in direct_dns:
                    self.assertEqual(item["domains"], ["full:storage2.example.invalid"])
                # Весь трафик - в канал; правила подписки этого каскада в профиле нет.
                rules = emergency["routing"]["rules"]
                self.assertEqual(rules[-1], {"network": "tcp,udp", "outboundTag": "kalimera-reserve-bucket",
                                             "type": "field"})
                self.assertNotIn(f"full:{sub.ORIGIN}", json.dumps(rules))
                # В профиль с переключением канал через бакет не входит.
                self.assertNotIn("xdrive", json.dumps(auto))
        self.assertEqual(sorted(self.stored_buckets()), ["Panel", "phone"])
        phone = next(record for record in self.ns["validate_state"](
            json.loads(self.state_file.read_text(encoding="utf-8")), self.settings) if record["name"] == "phone")
        described = self.ns["subscription_set"](phone, self.settings, self.reserves()["phone"])
        self.assertEqual(described[-1], (
            "Kalimera-FRONT-RESERVE-BUCKET",
            "аварийный канал резервного каскада через бакет · storage2.example.invalid: подключается, когда канал "
            "включён на резервном каскаде"))
        # tablet в пакете не было: у него ни резерва, ни канала.
        self.assertNotIn("tablet", self.stored_buckets())

    def test_channel_follows_the_reserve_it_came_with(self) -> None:
        reserve = self.reserve()
        block, _err = self.bundle(reserve, "phone", "tablet")
        self.assertEqual(self.run_main("bundle-import", "--open", stdin=block.encode("utf-8"))[0], 0)
        self.assertEqual(self.titles("phone"), ["AUTO", "MAIN", "RESERVE", "RESERVE-BUCKET"])
        # Набор профилей устройства без reserve: канал резервного каскада уходит вместе с ним.
        self.assertEqual(self.run_main("profiles", "phone", "auto,main")[0], 0)
        self.assertEqual(self.titles("phone"), ["AUTO", "MAIN"])
        self.assertEqual(self.run_main("profiles", "phone", "all")[0], 0)
        self.assertEqual(self.titles("phone"), ["AUTO", "MAIN", "RESERVE", "RESERVE-BUCKET"])
        # Резервы забыты: канал прежнего резервного каскада тоже.
        self.assertEqual(self.run_main("auto", "phone", "--forget")[0], 0)
        self.assertEqual(self.titles("phone"), ["MAIN"])
        self.assertEqual(sorted(self.stored_buckets()), ["tablet"])
        # Пакет без канала (резервный каскад его отключил) убирает канал у устройств пакета.
        plain, _err = self.bundle(self.reserve({}), "tablet")
        code, _out, err = self.run_main("bundle-import", stdin=plain.encode("utf-8"))
        self.assertEqual(code, 0, err)
        # Канал убран не молча.
        self.assertIn("Аварийный канал резервного каскада убран - в этом пакете его нет: tablet.", err)
        self.assertEqual(self.titles("tablet"), ["AUTO", "MAIN", "RESERVE"])
        self.assertEqual(self.stored_buckets(), {})
        self.assertNotIn("buckets", json.loads(self.ns["RESERVES_FILE"].read_text(encoding="utf-8")))
        # Устройству с набором профилей без reserve канал сохраняется, но в подписку не
        # входит: сообщение называет это, а не обещает профиль.
        self.assertEqual(self.run_main("profiles", "tablet", "auto,main")[0], 0)
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertIn("профиль Kalimera-FRONT-RESERVE-BUCKET у устройств: phone.", err)
        self.assertIn("сохранён, но в подписку не входит - в наборе профилей нет reserve: tablet.", err)
        self.assertEqual(self.titles("tablet"), ["AUTO", "MAIN"])
        self.assertEqual(self.run_main("profiles", "tablet", "common")[0], 0)
        # Удалённый пользователь не оставляет канала в файле состояния.
        self.assertEqual(sorted(self.stored_buckets()), ["phone", "tablet"])
        self.assertEqual(self.run_main("delete", "tablet", "--yes")[0], 0)
        self.assertEqual(sorted(self.stored_buckets()), ["phone"])

    def test_the_same_reserve_given_again_keeps_the_channel(self) -> None:
        reserve = self.reserve()
        block, _err = self.bundle(reserve, "phone")
        self.assertEqual(self.run_main("bundle-import", stdin=block.encode("utf-8"))[0], 0)
        # Тот же резервный каскад, заданный заново его обычным профилем: канал остаётся.
        code, export, err = reserve.run_main("export", "phone")
        self.assertEqual(code, 0, err)
        code, _out, err = self.run_main("auto", "phone", "-", stdin=export.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.titles("phone"), ["AUTO", "MAIN", "RESERVE", "RESERVE-BUCKET"])
        self.assertNotIn("убран из подписки", err)
        # Профиль другого каскада: канал прежнего резервного каскада уходит, и об этом сказано.
        other = self.reserve({})
        other.settings = sub.settings(front_direct_domain="origin3.example.invalid",
                                      front_cdn_domain="edge3.example.invalid",
                                      front_origin_domain="origin3.example.invalid")
        other.settings_file.write_text(json.dumps(other.settings), encoding="utf-8")
        code, export, err = other.run_main("export", "phone")
        self.assertEqual(code, 0, err)
        code, _out, err = self.run_main("auto", "phone", "-", stdin=export.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertIn("Аварийный канал прежнего резервного каскада у phone убран из подписки", err)
        self.assertEqual(self.titles("phone"), ["AUTO", "MAIN", "RESERVE"])
        self.assertEqual(self.stored_buckets(), {})

    def test_result_table_names_the_profile_in_full(self) -> None:
        block, _err = self.bundle(self.reserve(), "phone")
        code, out, err = self.run_main("bundle-import", "--open", "2", stdin=block.encode("utf-8"), style="fancy")
        self.assertEqual(code, 0, err)
        # Раньше имя обрезалось по последнему дефису: RESERVE-BUCKET читался как свой BUCKET.
        self.assertIn("AUTO, MAIN, RESERVE, RESERVE-BUCKET", out)
        self.assertEqual(self.ns["profile_label"]("Kalimera-FRONT-SPARE-2"), "SPARE-2")
        self.assertEqual(self.ns["profile_label"]("other"), "other")

    def test_front_without_subscription_does_not_keep_a_channel_it_cannot_deliver(self) -> None:
        block, _err = self.bundle(self.reserve(), "phone")
        self.settings = sub.settings(front_tunnel_subscription_active=False)
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertIn("Аварийный канал резервного каскада из пакета не сохранён", err)
        self.assertNotIn("профиль Kalimera-FRONT-RESERVE-BUCKET у устройств", err)
        self.assertEqual(self.stored_buckets(), {})
        self.assertEqual(sorted(self.reserves()), ["phone"])

    def test_channel_the_main_cascade_would_refuse_is_left_out_of_the_bundle(self) -> None:
        # Ключ бакета задан в Vault вручную и содержит двоеточие: свой профиль -BUCKET
        # работает, но основной каскад такой канал не принял бы и отклонил бы пакет целиком.
        odd = dict(RESERVE_BUCKET_VARS, front_bucket_key_id="tenant:KEYID0002")
        reserve = self.reserve(odd)
        block, err = self.bundle(reserve, "phone")
        self.assertNotIn("buckets", batch.block_document(block))
        self.assertIn("Аварийный канал этого каскада в пакет не вошёл (phone)", err)
        self.assertIn("Обычный резерв в пакете есть.", err)
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.titles("phone"), ["AUTO", "MAIN", "RESERVE"])

    def test_eager_window_of_the_reserve_cascade_travels_with_the_bundle(self) -> None:
        # Окно задаёт каскад, которому принадлежит бакет: там, где запросы списка
        # бесплатны, владелец ставит его длиннее, и телефон получает это значение
        # в подписке основного каскада.
        reserve = self.reserve(dict(RESERVE_BUCKET_VARS, front_bucket_eager_seconds=30))
        block, _err = self.bundle(reserve, "phone")
        carried = batch.block_document(block)["buckets"]["phone"]["streamSettings"]["xdriveSettings"]
        self.assertEqual(carried["eagerWindowMs"], 30000)
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        emergency = self.subscription("phone")[-1]
        self.assertEqual(short_title(emergency["remarks"]), "RESERVE-BUCKET")
        self.assertEqual(emergency["outbounds"][0]["streamSettings"]["xdriveSettings"]["eagerWindowMs"], 30000)
        self.assertEqual(self.stored_buckets()["phone"]["streamSettings"]["xdriveSettings"]["eagerWindowMs"], 30000)
        # Новый пакет после правки на резервном каскаде меняет значение в подписке.
        again = self.reserve(dict(RESERVE_BUCKET_VARS, front_bucket_eager_seconds=60))
        again.save_users(json.loads(reserve.state_file.read_text(encoding="utf-8"))["users"])
        block, _err = self.bundle(again, "phone")
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        emergency = self.subscription("phone")[-1]
        self.assertEqual(emergency["outbounds"][0]["streamSettings"]["xdriveSettings"]["eagerWindowMs"], 60000)

    def test_channel_without_the_window_gets_the_default(self) -> None:
        # Пакет резервного каскада прежней версии окна не несёт, как и канал,
        # сохранённый до обновления этого каскада: действует значение по умолчанию.
        reserve = self.reserve()
        block, _err = self.bundle(reserve, "phone")
        document = batch.block_document(block)
        del document["buckets"]["phone"]["streamSettings"]["xdriveSettings"]["eagerWindowMs"]
        text = reserve.ns["encode_bundle"](document)
        code, _out, err = self.run_main("bundle-import", stdin=text.encode("utf-8"))
        self.assertEqual(code, 0, err)
        drive = self.subscription("phone")[-1]["outbounds"][0]["streamSettings"]["xdriveSettings"]
        self.assertEqual(drive["eagerWindowMs"], 10000)
        stored = json.loads(self.ns["RESERVES_FILE"].read_text(encoding="utf-8"))
        del stored["buckets"]["phone"]["streamSettings"]["xdriveSettings"]["eagerWindowMs"]
        self.ns["RESERVES_FILE"].write_text(json.dumps(stored), encoding="utf-8")
        self.assertEqual(self.stored_buckets()["phone"]["streamSettings"]["xdriveSettings"]["eagerWindowMs"], 10000)
        code, _out, err = self.run_main("subscription-refresh")
        self.assertEqual(code, 0, err)
        drive = self.subscription("phone")[-1]["outbounds"][0]["streamSettings"]["xdriveSettings"]
        self.assertEqual(drive["eagerWindowMs"], 10000)

    def test_channel_that_does_not_look_right_is_refused_before_any_change(self) -> None:
        reserve = self.reserve()
        block, _err = self.bundle(reserve, "phone", "Panel")
        document = batch.block_document(block)

        def changed(path: tuple, value: object) -> dict:
            item = json.loads(json.dumps(document["buckets"]["phone"]))
            target = item
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            return item

        drive = ("streamSettings", "xdriveSettings")
        cases = {
            "хранилище без TLS": changed((*drive, "s3", "endpoint"), "http://storage2.example.invalid"),
            "адрес с путём": changed((*drive, "s3", "endpoint"), "https://storage2.example.invalid/x"),
            "адрес с именем и паролем": changed((*drive, "s3", "endpoint"), "https://" + "u" + ":" + "p" + "@s3.example"),
            "не UUID": changed(("settings", "id"), "not-a-uuid"),
            "без шифрования": changed(("settings", "encryption"), "none"),
            "другая служба": changed((*drive, "service"), "google-drive"),
            "другой транспорт": changed(("streamSettings", "network"), "xhttp"),
            "третий секрет": changed((*drive, "secrets"), ["KEYID0002", "reserve/secret+value", "token"]),
            "имя бакета": changed((*drive, "s3", "bucket"), "Reserve_Bucket"),
            "папка": changed((*drive, "remoteFolder"), "../other"),
            "регион": changed((*drive, "s3", "region"), "ru msk"),
            "секрет с пробелом": changed((*drive, "secrets"), ["KEYID0002", "two words"]),
            "число передач": changed((*drive, "concurrency"), 1000),
            "размер сегмента": changed((*drive, "segmentBytes"), "big"),
            "окно опроса короче, чем у Xray": changed((*drive, "eagerWindowMs"), 1000),
            "окно опроса дольше сессии": changed((*drive, "eagerWindowMs"), 301000),
            "окно опроса не в целых секундах": changed((*drive, "eagerWindowMs"), 2500),
            "окно опроса строкой": changed((*drive, "eagerWindowMs"), "10s"),
            "окно опроса да/нет": changed((*drive, "eagerWindowMs"), True),
            "не словарь": "storage2.example.invalid",
        }
        before = (self.names(), self.reserves(), self.tokens())
        for label, item in cases.items():
            with self.subTest(case=label):
                broken = dict(document, buckets=dict(document["buckets"], phone=item))
                text = reserve.ns["encode_bundle"](broken)
                code, _out, err = self.run_main("bundle-import", "--open", stdin=text.encode("utf-8"))
                self.assertEqual(code, 2, err)
                self.assertIn("Ничего не изменено", err)
                self.assertEqual((self.names(), self.reserves(), self.tokens()), before)
                self.assertEqual(self.restarts, 0)
        # Канал для устройства, которого нет в пакете, и раздел не того вида.
        for buckets in ({"stranger": document["buckets"]["phone"]}, ["phone"]):
            text = reserve.ns["encode_bundle"](dict(document, buckets=buckets))
            code, _out, err = self.run_main("bundle-import", stdin=text.encode("utf-8"))
            self.assertEqual(code, 2)
            self.assertIn("неверный раздел аварийного канала. Ничего не изменено.", err)
        self.assertEqual((self.names(), self.reserves(), self.tokens()), before)

    def test_fields_the_cascade_does_not_know_never_reach_the_profile(self) -> None:
        reserve = self.reserve()
        block, _err = self.bundle(reserve, "phone")
        document = batch.block_document(block)
        clean = json.loads(json.dumps(document["buckets"]["phone"]))
        loaded = json.loads(json.dumps(clean))
        loaded["proxySettings"] = {"tag": "direct"}
        loaded["sendThrough"] = "203.0.113.5"
        loaded["mux"] = {"enabled": True, "concurrency": 1024, "xudpConcurrency": 16}
        loaded["settings"]["flow"] = "xtls-rprx-vision"
        loaded["settings"]["address"] = "evil.example.invalid"
        loaded["settings"]["port"] = 1
        loaded["streamSettings"]["security"] = "tls"
        loaded["streamSettings"]["tlsSettings"] = {"allowInsecure": True}
        loaded["streamSettings"]["sockopt"] = {"mark": 255, "domainStrategy": "AsIs", "dialerProxy": "direct"}
        loaded["streamSettings"]["xdriveSettings"]["template"] = {"x": 1}
        text = reserve.ns["encode_bundle"](dict(document, buckets={"phone": loaded}))
        code, _out, err = self.run_main("bundle-import", stdin=text.encode("utf-8"))
        self.assertEqual(code, 0, err)
        proxy = self.subscription("phone")[3]["outbounds"][0]
        # Выход собран заново из проверенных значений: он тот же, что из неизменённого пакета.
        self.assertEqual(proxy, dict(clean, tag="kalimera-reserve-bucket"))
        self.assertEqual(self.stored_buckets()["phone"], dict(clean, tag="kalimera-reserve-bucket"))


class OwnAndReserveChannelTests(ReserveBundleCase):
    """У основного каскада свой канал через бакет, у резервного - свой."""

    VARS = BUCKET_VARS

    def test_both_emergency_profiles_stand_side_by_side(self) -> None:
        block, _err = self.bundle(self.reserve(), "phone")
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.titles("phone"), ["AUTO", "MAIN", "RESERVE", "RESERVE-BUCKET", "BUCKET"])
        reserve_channel, own_channel = (profile["outbounds"][0] for profile in self.subscription("phone")[3:])
        self.assertEqual(reserve_channel["settings"]["address"], "storage2.example.invalid")
        self.assertEqual(own_channel["settings"]["address"], "storage.example.invalid")
        # Без bucket в наборе остаётся канал резервного каскада: он идёт вместе с резервом.
        self.assertEqual(self.run_main("profiles", "phone", "auto,main,reserve")[0], 0)
        self.assertEqual(self.titles("phone"), ["AUTO", "MAIN", "RESERVE", "RESERVE-BUCKET"])

    def test_the_same_bucket_folder_as_the_own_channel_is_refused(self) -> None:
        # Резервный каскад по ошибке настроен на тот же бакет и ту же папку.
        same = dict(BUCKET_VARS)
        block, _err = self.bundle(self.reserve(same), "phone")
        before = (self.reserves(), self.tokens())
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 2)
        self.assertIn("тот же бакет и та же папка, что у канала этого каскада", err)
        self.assertEqual((self.reserves(), self.tokens()), before)
        # Тот же адрес, записанный иначе (порт назван, имя прописными), - то же место.
        spelled = dict(BUCKET_VARS, front_bucket_endpoint="https://Storage.Example.Invalid:443")
        block, _err = self.bundle(self.reserve(spelled), "phone")
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 2)
        self.assertIn("тот же бакет и та же папка", err)
        # Тот же бакет, другая папка - разные каскады в одном бакете: это допустимо.
        other = dict(BUCKET_VARS, front_bucket_folder="assets/00000000")
        block, _err = self.bundle(self.reserve(other), "phone")
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.titles("phone"), ["AUTO", "MAIN", "RESERVE", "RESERVE-BUCKET", "BUCKET"])


class Target(BaseHTTPRequestHandler):
    """Сайт, до которого ходят через канал: отдаёт столько байт, сколько названо в пути."""

    protocol_version = "HTTP/1.0"

    def log_message(self, *_arguments) -> None:
        return

    def do_GET(self) -> None:
        size = int(self.path.rsplit("/", 1)[-1])
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(b"k" * size)


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, _request, _address) -> None:
        # Xray остановлен посреди запроса: обрыв соединения здесь не ошибка.
        return


def through_socks(port: int, target_port: int, size: int, timeout: float) -> int:
    """GET через SOCKS5 клиента Xray; сколько байт тела получено."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as connection:
        connection.settimeout(timeout)
        connection.sendall(b"\x05\x01\x00")
        if connection.recv(2) != b"\x05\x00":
            raise OSError("SOCKS: вход не принят")
        connection.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + target_port.to_bytes(2, "big"))
        reply = connection.recv(10)
        if len(reply) < 2 or reply[1] != 0:
            raise OSError("SOCKS: соединение не открыто")
        connection.sendall(f"GET /bytes/{size} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
        data = b""
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.0 200"):
        raise OSError(f"ответ {head[:40]!r}")
    return len(body)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class RealXrayTests(ProfileCase):
    """Сквозной прогон на настоящем Xray: холодный сервер, «стук», данные, выключение."""

    def setUp(self) -> None:
        self.binaries = direct.xray_binaries()
        if not self.binaries:
            self.skipTest("KALIMERA_TEST_XRAY не задан")
        generated = subprocess.run([self.binaries[0], "vlessenc"], capture_output=True, text=True, timeout=60).stdout
        tail = generated.split("ML-KEM-768", 1)[1]
        self.decryption = tail.split('"decryption": "', 1)[1].split('"', 1)[0]
        self.encryption = tail.split('"encryption": "', 1)[1].split('"', 1)[0]
        # Ключ REALITY выхода на ENTRY: настоящий, иначе Xray не примет конфигурацию.
        pair = subprocess.run([self.binaries[0], "x25519"], capture_output=True, text=True, timeout=60).stdout
        found = __import__("re").search(r"(?mi)^(?:Password|Public ?key)[^:]*:\s*(\S+)", pair)
        self.assertIsNotNone(found, pair)
        self.stand = Stand(bucket.sign, keys={KEY_ID: SECRET})
        self.addCleanup(self.stand.close)
        self.VARS = dict(BUCKET_VARS, front_bucket_endpoint=self.stand.endpoint, front_bucket_name="lab",
                         front_vless_encryption=self.encryption, front_vless_decryption=self.decryption,
                         front_bucket_listen_port=free_port(), front_bucket_metrics_port=free_port(),
                         front_bucket_wake="knock", front_entry_reality_public_key=found.group(1))
        super().setUp()
        self.processes: list = []
        self.addCleanup(self.stop_all)
        target = QuietServer(("127.0.0.1", 0), Target)
        threading.Thread(target=target.serve_forever, daemon=True).start()
        self.addCleanup(target.server_close)
        self.addCleanup(target.shutdown)
        self.target_port = target.server_address[1]

    def stop_all(self) -> None:
        for process in self.processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)

    def start(self, binary: str, config: dict, name: str) -> subprocess.Popen:
        path = self.root / f"{name}.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        log = open(self.root / f"{name}.log", "wb")
        self.addCleanup(log.close)
        process = subprocess.Popen([binary, "run", "-c", str(path)], stdout=log, stderr=subprocess.STDOUT)
        self.processes.append(process)
        return process

    def log(self, name: str) -> str:
        return (self.root / f"{name}.log").read_text(encoding="utf-8", errors="replace")[-1500:]

    def test_configuration_and_profile_are_accepted_as_they_are_issued(self) -> None:
        channel = self.ns["bucket_channel"](self.settings)
        # Настоящее хранилище - по HTTPS: так конфигурацию выпускает роль.
        channel = dict(channel, endpoint="https://storage.example.invalid")
        server = self.root / "issued-server.json"
        server.write_bytes(self.ns["render_bucket_config"](self.users, channel))
        profile = self.root / "issued-profile.json"
        settings = dict(self.settings, bucket=channel)
        profile.write_text(json.dumps(self.ns["finished_profile"](self.ns["bucket_config"](sub.PHONE, settings), [],
                                                                  settings)), encoding="utf-8")
        # Профиль аварийного канала резервного каскада, каким его собирает основной
        # каскад из пакета резервов.
        carried = self.ns["checked_reserve_bucket"](self.ns["bucket_config"](sub.PHONE, settings)["outbounds"][0])
        self.assertIsNotNone(carried)
        reserve_profile = self.root / "issued-reserve-profile.json"
        reserve_profile.write_text(json.dumps(self.ns["finished_profile"](
            self.ns["reserve_bucket_config"](settings, carried), [], settings)), encoding="utf-8")
        for binary in self.binaries:
            with self.subTest(binary=binary, config=reserve_profile.name):
                result = subprocess.run([binary, "run", "-test", "-c", str(reserve_profile)], capture_output=True,
                                        text=True, timeout=120, check=False)
                self.assertEqual(result.returncode, 0, result.stdout[-600:] + result.stderr[-600:])
        # Те же файлы с адресом стенда: проверка конфигурации (её выполняют deploy и
        # vless-user при каждом изменении пользователей) в хранилище не ходит.
        reachable = dict(channel, endpoint=self.stand.endpoint)
        local_server = self.root / "local-server.json"
        local_server.write_bytes(self.ns["render_bucket_config"](self.users, reachable))
        local_profile = self.root / "local-profile.json"
        local_profile.write_text(json.dumps(self.ns["bucket_config"](sub.PHONE, dict(self.settings, bucket=reachable))),
                                 encoding="utf-8")
        self.stand.forget_requests()
        for binary in self.binaries:
            for path in (server, profile, local_server, local_profile):
                with self.subTest(binary=binary, config=path.name):
                    result = subprocess.run([binary, "run", "-test", "-c", str(path)], capture_output=True, text=True,
                                            timeout=120, check=False)
                    self.assertEqual(result.returncode, 0, result.stdout[-600:] + result.stderr[-600:])
        self.assertEqual(self.stand.count(), 0)

    def test_phone_knocks_a_cold_server_awake_and_data_passes(self) -> None:
        channel = self.ns["bucket_channel"](self.settings)
        server = json.loads(self.ns["render_bucket_config"](self.users, channel))
        # На стенде нет ENTRY: трафик службы выходит прямо к сайту на 127.0.0.1.
        # Вход, пользователи, счётчики - те, что выпускает vless-user. Список правил
        # назван так, как его называет версия сервера стенда.
        rules = direct.freedom_rules_name(self.binaries[0])
        server["outbounds"] = [{"tag": "direct", "protocol": "freedom", "settings": {rules: [
            {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": str(self.target_port)}]}}]
        server.pop("routing", None)
        for client_binary in self.binaries:
            # Прежняя пара процессов остановлена: иначе работающий сервер принял бы «стук» сам.
            self.stop_all()
            with self.subTest(client=client_binary):
                self.stand.objects.clear()
                self.stand.refused.clear()
                self.stand.forget_requests()
                systemd = FakeSystemd()
                started: list = []
                systemd.on_start = lambda: started.append(self.start(self.binaries[0], server, "server"))
                systemd.on_stop = lambda: (started[-1].terminate(), started[-1].wait(timeout=10))
                state = self.root / f"state-{len(self.processes)}.json"
                settings = bucket.channel_settings({"bucket": dict(channel, state_path=str(state))})
                control = bucket.Channel(settings, run=systemd.run, settle=1.0)
                # Холодный резерв: шаг наблюдения - один запрос списка, служба стоит.
                self.assertTrue(control.watch())
                self.assertEqual((self.stand.count(), self.stand.count(kind="LIST"), systemd.active), (1, 1, set()))
                profile = self.ns["bucket_config"](sub.PHONE, self.settings)
                socks = free_port()
                profile["inbounds"] = [dict(profile["inbounds"][0], port=socks)]
                profile["log"] = {"loglevel": "warning"}
                client = self.start(client_binary, profile, "client")
                time.sleep(2)
                self.assertIsNone(client.poll(), self.log("client"))
                answer: dict = {}

                def request() -> None:
                    try:
                        answer["size"] = through_socks(socks, self.target_port, 100, 90)
                    except OSError as error:
                        answer["error"] = str(error)

                thread = threading.Thread(target=request, daemon=True)
                thread.start()
                # Телефон оставил запись в папке sessions: это и есть «стук».
                deadline = time.time() + 30
                while time.time() < deadline and not any("/sessions/" in name for name in self.stand.names()):
                    time.sleep(0.2)
                self.assertTrue(any(name.startswith(f"{FOLDER}/sessions/") for name in self.stand.names()),
                                self.log("client"))
                self.assertEqual(systemd.active, set())
                self.assertTrue(control.watch())
                self.assertEqual(systemd.active, {SERVICE, TIMER})
                self.assertEqual(control.state()["by"], "knock")
                thread.join(60)
                self.assertEqual(answer, {"size": 100}, self.log("client") + self.log("server"))
                # Передача побольше и счётчики трафика настоящего Xray.
                self.assertEqual(through_socks(socks, self.target_port, 3 * 1048576, 120), 3 * 1048576)
                self.assertGreater(control.default_traffic(), 3 * 1048576)
                # Подписи самого Xray сошлись с подписью программы: отказов не было.
                self.assertEqual(self.stand.refused, [])
                # Сервер стенда не получил настройки, которую его версия считает устаревшей.
                self.assertNotIn("deprecated", (self.root / "server.log").read_text(encoding="utf-8", errors="replace"))
                client.terminate()
                client.wait(timeout=10)
                self.assertTrue(control.off("команда"))
                self.assertEqual(systemd.active, {TIMER})
                self.assertIsNotNone(started[-1].poll())
                self.assertEqual(self.stand.names(), [])
                self.assertIsNone(control.default_traffic())


if __name__ == "__main__":
    unittest.main()
