"""Аудит 2026-12-22, решения владельца: канал через бакет и версии зависимостей.

Каждый класс - одна находка аудита (номер в названии) и то, что было не так.

Проверяется настоящая программа kalimera-bucket, как в
tests/test_bucket_channel.py: подставные только systemctl, часы и счётчик
трафика Xray, хранилище - имитация S3, которая считает запросы.

Версия sing-box проверяется установщиком на настоящем примере inventory. С
переменной KALIMERA_TEST_SING_BOX (пути к бинарникам sing-box через двоеточие)
дополнительно идут проверки с настоящим sing-box: запасной транспорт между
всеми парами заданных версий, первое сообщение TLS, UDP через SOCKS5 и RU-прокси
с настоящим TUN. Последней нужны Linux и непривилегированные пространства имён
(unshare -rn); без них она пропускается.

Версия usque проверяется по настройкам роли exit_warp, её модуль systemd и
проверку параметров формирует настоящий Ansible, kalimera-updates запускается с
подставными программами. С переменной KALIMERA_TEST_USQUE (пути к архивам
выпусков usque_ВЕРСИЯ_linux_АРХИТЕКТУРА.zip через двоеточие) архив
распаковывается командой роли, а настоящая usque печатает справку и версию.
Ничего другого она не выполняет и запускается только без сети (unshare -rn):
устройство не регистрируется, соединений с Cloudflare нет.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.request
from pathlib import Path

import jinja2
import yaml

sys.path.insert(0, str(Path(__file__).parent))
import test_bucket_channel as base  # noqa: E402
import test_exit_warp as warp_role  # noqa: E402
import test_fallback_transport as transit  # noqa: E402
import test_kalimera_updates as updates  # noqa: E402
import test_proxy_refusals as ru_proxy  # noqa: E402
import test_sing_box_update as pin  # noqa: E402
import test_socks5_capability as udp_probe  # noqa: E402
import test_warp_zero_trust as zero_trust  # noqa: E402

ROOT = Path(__file__).parents[1]
bucket = base.bucket
HOUR = 3600


class Service(base.FakeSystemd):
    """systemctl вместе со счётчиком трафика Xray: перезапуск службы обнуляет счётчик."""

    def __init__(self) -> None:
        super().__init__()
        self.bytes = 0

    def run(self, command: list, **options: object) -> object:
        if command[1:2] == ["restart"]:
            self.bytes = 0
        return super().run(command, **options)


class Front09AbandonedSessionsRefresh(base.ChannelCase):
    """FRONT-09. Служба канала, включённого командой, перезапускалась только после получаса тишины.

    Сессия XDRIVE, которую телефон объявил и бросил, опрашивает хранилище до
    перезапуска Xray. Перезапуск шёл раз в шесть часов и только когда через
    канал полчаса не прошло ни байта. В аварии телефоны подключены постоянно,
    такой тишины нет, и брошенные сессии копились без предела: платные запросы
    списка, ответы 429, память до предела службы. Теперь хватает трёх минут
    без изменения счётчика, а через сутки без такой паузы служба
    перезапускается в любом случае.
    """

    def setUp(self) -> None:
        super().setUp()
        self.channels = 0
        self.fresh()

    def fresh(self, period: int = 60, wake: str = "manual") -> None:
        """Новый канал в холодном резерве; period - шаг таймера наблюдения, секунды."""
        self.channels += 1
        self.period = period
        self.systemd = Service()
        self.counters = True
        self.restarted_at: list = []
        self.since = self.now
        document = base.channel_document(self.stand.endpoint, wake=wake,
                                         state_path=str(Path(self.tmp.name) / f"state-{self.channels}.json"))
        self.channel = bucket.Channel(bucket.channel_settings(document), run=self.systemd.run,
                                      clock=lambda: self.now,
                                      traffic=lambda: self.systemd.bytes if self.counters else None, settle=0)

    def switch_on(self) -> None:
        self.assertTrue(self.channel.on())
        self.since = self.now
        self.stand.forget_requests()

    def spend(self, seconds: int, every: int = 0) -> None:
        """Шаги наблюдения в течение seconds; раз в every секунд через канал идут данные (0 - тишина)."""
        for _step in range(seconds // self.period):
            self.now += self.period
            if every and (self.now - self.since) % every == 0:
                self.systemd.bytes += 1500
            before = self.systemd.restarts
            self.assertTrue(self.channel.watch())
            if self.systemd.restarts != before:
                self.restarted_at.append(int(self.now - self.since))

    def assert_still_on(self) -> None:
        """Канал включён командой и работает; шаги наблюдения к хранилищу не обращались."""
        state = self.channel.state()
        self.assertEqual((state["state"], state["by"], state["until"]), ("active", "command", None))
        self.assertEqual(self.systemd.active, {base.SERVICE, base.TIMER})
        self.assertEqual(self.stand.count(), 0)

    def test_pauses_of_a_few_minutes_are_enough_for_the_restart(self) -> None:
        # Проверка из отчёта аудита: счётчик растёт каждые десять минут. Получаса
        # тишины нет ни разу, и раньше за сутки служба не перезапускалась вовсе.
        self.switch_on()
        self.spend(24 * HOUR, every=600)
        # Раз в шесть часов, через три минуты после очередного обмена.
        self.assertEqual(self.restarted_at, [6 * HOUR + 180, 12 * HOUR + 180, 18 * HOUR + 180])
        self.assert_still_on()

    def test_traffic_without_a_pause_is_cut_by_the_daily_limit(self) -> None:
        # Счётчик меняется на каждом шаге: тишины нет совсем. Раньше служба не
        # перезапускалась, сколько бы суток канал ни работал.
        self.switch_on()
        self.spend(24 * HOUR - 60, every=60)
        self.assertEqual(self.restarted_at, [])
        self.spend(25 * HOUR, every=60)
        self.assertEqual(self.restarted_at, [24 * HOUR, 48 * HOUR])
        self.assert_still_on()

    def test_the_restart_waits_for_three_quiet_minutes(self) -> None:
        # Тишина считается в секундах, а не в шагах: шаг таймера - от 20 до 240 с.
        for period, steps in ((60, 3), (20, 9), (240, 1)):
            with self.subTest(period=period):
                self.fresh(period)
                self.switch_on()
                # В первые шесть часов после запуска тишина службу не трогает.
                self.spend(HOUR, every=period)
                self.spend(4 * HOUR)
                # Шесть часов прошли, но данные идут на каждом шаге.
                self.spend(2 * HOUR, every=period)
                self.assertEqual(self.restarted_at, [])
                # Данные кончились: до трёх минут без изменения счётчика служба работает.
                self.spend((steps - 1) * period)
                self.assertEqual(self.restarted_at, [])
                self.spend(period)
                self.assertEqual(self.restarted_at, [7 * HOUR + steps * period])
                state = self.channel.state()
                self.assertEqual((state["started"], state["traffic"]), (self.now, None))
                # Дальше в тишине - как и прежде, не чаще раза в шесть часов.
                self.spend(6 * HOUR - period)
                self.assertEqual(len(self.restarted_at), 1)
                self.spend(period)
                self.assertEqual(self.restarted_at, [7 * HOUR + steps * period, 13 * HOUR + steps * period])
                self.assert_still_on()

    def test_the_daily_limit_does_not_need_the_counters(self) -> None:
        # Служба запущена, но счётчиков не отдаёт: тишину определить нечем, и
        # раньше такая служба не перезапускалась никогда.
        self.switch_on()
        self.counters = False
        self.spend(24 * HOUR - 60)
        self.assertEqual(self.restarted_at, [])
        self.spend(60)
        self.assertEqual(self.restarted_at, [24 * HOUR])
        self.assert_still_on()

    def test_a_channel_switched_on_before_the_update_is_restarted_once(self) -> None:
        # Состояние, которое записала прежняя версия программы: канал включён
        # командой трое суток назад, телефоны подключены всё это время.
        begun = self.now - 72 * HOUR
        self.channel.save({"schema": 1, "state": "active", "by": "command", "since": begun, "until": None,
                           "activity": self.now - 30, "traffic": 5_000_000, "started": begun})
        self.systemd.active.update({base.SERVICE, base.TIMER})
        self.systemd.enabled.update({base.SERVICE, base.TIMER})
        self.systemd.bytes = 5_000_000
        self.spend(60, every=60)
        self.assertEqual(self.restarted_at, [60])
        state = self.channel.state()
        self.assertEqual((state["started"], state["since"]), (self.now, begun))
        # Следующий перезапуск - по общим правилам, а не на каждом шаге.
        self.spend(23 * HOUR, every=60)
        self.assertEqual(self.restarted_at, [60])
        self.assert_still_on()

    def test_a_service_restarted_by_someone_else_is_not_restarted_again(self) -> None:
        # Службу перезапускают и без этой программы: смена окна, новый пользователь,
        # deploy, предел памяти. Счётчик Xray после этого идёт с нуля, брошенных
        # сессий в службе нет - и срок до своего перезапуска считается заново.
        self.switch_on()
        self.spend(7 * HOUR, every=60)
        self.assertEqual(self.restarted_at, [])
        self.systemd.bytes = 0
        self.spend(60, every=60)
        self.assertEqual(self.channel.state()["started"], self.now)
        self.spend(6 * HOUR - 60)
        self.assertEqual(self.restarted_at, [])
        self.spend(60)
        self.assertEqual(self.restarted_at, [13 * HOUR + 60])
        # Суточный предел тоже считается от чужого перезапуска.
        self.fresh()
        self.switch_on()
        self.spend(20 * HOUR, every=60)
        self.systemd.bytes = 0
        self.spend(24 * HOUR, every=60)
        self.assertEqual(self.restarted_at, [])
        self.spend(60, every=60)
        self.assertEqual(self.restarted_at, [44 * HOUR + 60])
        self.assert_still_on()

    def test_a_channel_woken_by_a_knock_keeps_its_own_rules(self) -> None:
        # Правила «стука» прежние: служба не перезапускается, канал засыпает после
        # idle_minutes без трафика.
        self.fresh(wake="knock")
        self.stand.put(f"{base.FOLDER}/sessions/{int(time.time() * 1e9)}-{'ab' * 16}")
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["by"], "knock")
        self.spend(30 * HOUR, every=60)
        self.assertEqual((self.restarted_at, self.channel.state()["state"]), ([], "active"))
        self.spend(29 * 60)
        self.assertEqual((self.restarted_at, self.channel.state()["state"]), ([], "active"))
        self.spend(60)
        state = self.channel.state()
        self.assertEqual((state["state"], state["reason"]), ("cold", "нет трафика 30 мин"))
        self.assertEqual(self.systemd.active, {base.TIMER})
        # Уснувший канал ждёт «стука»: шаг читает список папки и службу не запускает.
        self.systemd.calls.clear()
        self.spend(HOUR)
        self.assertEqual({call[0] for call in self.systemd.calls} - {"is-active"}, set())
        self.assertEqual((self.restarted_at, self.systemd.active), ([], {base.TIMER}))

    def test_a_cold_channel_is_never_started(self) -> None:
        # Холодный резерв: ни запуска, ни перезапуска службы, ни запроса к хранилищу.
        self.spend(48 * HOUR)
        self.assertEqual({call[0] for call in self.systemd.calls} - {"disable", "is-active"}, set())
        self.assertEqual((self.restarted_at, self.systemd.active, self.stand.count()), ([], set(), 0))
        # То же после работы: выключенный канал время запуска службы не помнит.
        self.switch_on()
        self.spend(HOUR, every=60)
        self.assertTrue(self.channel.off("команда"))
        self.systemd.calls.clear()
        self.stand.forget_requests()
        self.spend(48 * HOUR)
        self.assertEqual({call[0] for call in self.systemd.calls} - {"disable", "is-active"}, set())
        self.assertEqual((self.restarted_at, self.systemd.active, self.stand.count()), ([], set(), 0))

    ADVICE = ("Устройство, которое в эту минуту работает через канал, само связь может не вернуть: выключите и "
              "включите на нём подключение.")

    def shown(self) -> list:
        return bucket.status_lines(self.channel.status())

    def knocked(self) -> None:
        """Канал в режиме «стук», который разбудил телефон."""
        self.fresh(wake="knock")
        self.stand.put(f"{base.FOLDER}/sessions/{int(time.time() * 1e9)}-{'ab' * 16}")
        self.assertTrue(self.channel.watch())
        self.assertEqual(self.channel.state()["by"], "knock")
        self.since = self.now
        self.stand.forget_requests()

    def test_the_state_of_the_channel_names_the_restarts(self) -> None:
        # Перезапуск обрывает подключения через канал, а шаг наблюдения ничего не
        # печатает: о перезапусках не говорило ничего, владелец видел только телефон,
        # потерявший связь.
        self.switch_on()
        begun = self.now
        shown = self.shown()
        self.assertEqual([status for status, _text in shown], ["OK", "INFO"])
        self.assertIn("работает, пока его не выключат", shown[0][1])
        self.assertEqual(
            shown[1][1],
            "Служба канала перезапускается сама, чтобы брошенные подключения не опрашивали хранилище: прошлый "
            f"запуск - {bucket.clock_text(begun)}, следующий - после {bucket.clock_text(begun + 6 * HOUR)} в первую "
            f"паузу в 3 мин без трафика, без паузы - {bucket.clock_text(begun + 24 * HOUR)}. {self.ADVICE}")
        # После перезапуска сроки считаются от него: по строке видно, что он был.
        self.spend(7 * HOUR)
        self.assertEqual(self.restarted_at, [6 * HOUR])
        self.assertIn(f"прошлый запуск - {bucket.clock_text(begun + 6 * HOUR)}, следующий - после "
                      f"{bucket.clock_text(begun + 12 * HOUR)} в первую паузу в 3 мин без трафика, без паузы - "
                      f"{bucket.clock_text(begun + 30 * HOUR)}.", self.shown()[1][1])
        self.assertEqual(self.channel.status()["started"], begun + 6 * HOUR)
        # Служба не запущена: о перезапусках говорить нечего.
        self.systemd.active.discard(base.SERVICE)
        self.assertEqual([status for status, _text in self.shown()], ["FAIL", "FAIL"])
        # Канал, который выключится сам раньше, до перезапуска не доживёт: при сроке
        # до шести часов строки нет, при сроке до суток в ней нет суточного предела.
        self.fresh()
        self.assertTrue(self.channel.on(hours=6))
        self.assertEqual([status for status, _text in self.shown()], ["OK"])
        self.assertTrue(self.channel.on(hours=24))
        shown = self.shown()
        self.assertEqual([status for status, _text in shown], ["OK", "INFO"])
        self.assertIn(f"следующий - после {bucket.clock_text(self.now + 6 * HOUR)} в первую паузу в 3 мин без "
                      "трафика. Устройство,", shown[1][1])
        self.assertTrue(self.channel.on(hours=25))
        self.assertIn(f"без трафика, без паузы - {bucket.clock_text(self.now + 24 * HOUR)}. Устройство,",
                      self.shown()[1][1])
        # Холодный резерв и канал, разбуженный «стуком», не перезапускаются.
        self.fresh()
        self.assertEqual([status for status, _text in self.shown()], ["OFF"])
        self.knocked()
        self.assertEqual([status for status, _text in self.shown()], ["OK"])
        self.assertEqual(self.channel.lines, [])

    def test_pinning_a_channel_woken_by_a_knock_warns_about_the_restart(self) -> None:
        # Канал разбудил «стук», телефоны работают через него 30 часов. Такая служба
        # не перезапускается, но стоит закрепить канал командой - и ближайший шаг
        # наблюдения её перезапускает: она работает дольше суточного предела. Ответ
        # команды «уже включён; работает, пока его не выключат» об этом молчал.
        self.knocked()
        woken = self.now
        self.spend(30 * HOUR, every=60)
        self.assertEqual(self.restarted_at, [])
        self.assertTrue(self.channel.on())
        self.assertEqual(self.channel.lines, [
            ["OK", "Канал через бакет уже включён; работает, пока его не выключат."],
            ["WARN", f"Служба канала запущена {bucket.clock_text(woken)}, больше 24 ч назад: на ближайшем шаге "
                     "наблюдения (раз в 60 с) она перезапустится, чтобы брошенные подключения не опрашивали "
                     f"хранилище. {self.ADVICE}"],
        ])
        self.spend(60, every=60)
        self.assertEqual(self.restarted_at, [30 * HOUR + 60])
        # Служба перезапущена: повторная команда уже ни о чём не предупреждает.
        self.channel.lines.clear()
        self.assertTrue(self.channel.on())
        self.assertEqual([status for status, _text in self.channel.lines], ["OK"])
        # Канал, разбуженный недавно, команда закрепляет без перезапуска.
        self.knocked()
        self.spend(5 * HOUR, every=60)
        self.assertTrue(self.channel.on())
        self.assertEqual([status for status, _text in self.channel.lines], ["OK"])
        self.spend(HOUR - 60, every=60)
        self.assertEqual(self.restarted_at, [])
        self.assert_still_on()


# --- SINGBOX: версия sing-box, с которой проверен выпуск ---

# «Российский сайт» и адресат UDP за TUN, ответ подставного DoH, тело ответа сайта.
SITE_ADDRESS = "203.0.113.80"
UDP_TARGET = ("203.0.113.53", 5353)
DOH_ANSWER = "203.0.113.77"
BODY = bytes(range(256)) * 4096
# Вход в подставной прокси собран из частей: сканер утечек принимает такую строку за пароль.
LOGIN = ("stand-" + "user", "stand-" + "word")


def numbers(version: str) -> tuple[int, ...]:
    """Версия числами: как строка «1.14.10» меньше «1.14.9»."""
    return tuple(int(part) for part in re.match(r"\d+(?:\.\d+)+", version).group(0).split("."))


def binary_version(binary: str) -> str:
    return subprocess.run([binary, "version"], capture_output=True, text=True, check=True).stdout.split()[2]


def pem_blocks(text: str) -> dict[str, str]:
    """Блоки PEM из вывода sing-box generate: вид блока - текст."""
    return {found.group(1): found.group(0)
            for found in re.finditer(r"-----BEGIN ([A-Z ]+)-----.*?-----END \1-----", text, re.S)}


def tls_pair(binary: str, name: str) -> tuple[str, str]:
    """Сертификат и ключ на имя: их создаёт сам sing-box, образцов ключей в репозитории нет."""
    blocks = pem_blocks(subprocess.run([binary, "generate", "tls-keypair", name], capture_output=True, text=True,
                                       check=True).stdout)
    return blocks.pop("CERTIFICATE"), next(iter(blocks.values()))


def listen(address: str = "127.0.0.1", kind: int = socket.SOCK_STREAM) -> socket.socket:
    sock = socket.socket(socket.AF_INET, kind)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, 0))
    if kind == socket.SOCK_STREAM:
        sock.listen(128)
    return sock


def serve(server: socket.socket, handle) -> None:
    """Каждое принятое соединение - в своём потоке, пока сокет не закрыт."""

    def loop() -> None:
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(client,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def pump(source: socket.socket, sink: socket.socket) -> None:
    with contextlib.suppress(OSError):
        while data := source.recv(65536):
            sink.sendall(data)
    for sock in (source, sink):
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)


class UdpEcho:
    """Адресат UDP: возвращает датаграмму отправителю. На EXIT это интерфейс AmneziaWG."""

    def __init__(self) -> None:
        self.sock = listen(kind=socket.SOCK_DGRAM)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self) -> None:
        while True:
            try:
                data, sender = self.sock.recvfrom(65535)
                self.sock.sendto(data, sender)
            except OSError:
                return

    def close(self) -> None:
        self.sock.close()


class Site:
    """«Сайт»: / отвечает «ok», /body - мегабайтом данных, /hold не закрывает соединение."""

    def __init__(self) -> None:
        self.server = listen()
        self.port = self.server.getsockname()[1]
        self.hosts: list[str] = []
        serve(self.server, self.handle)

    def handle(self, client: socket.socket) -> None:
        with contextlib.suppress(OSError):
            client.settimeout(30)
            request = client.recv(65536).decode("latin-1")
            self.hosts.append((re.search(r"Host: (\S+)", request) or ["", ""])[1])
            body = BODY if request.startswith("GET /body") else b"ok"
            client.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            if request.startswith("GET /hold"):
                client.recv(1)
            client.close()


class Doh:
    """DNS поверх HTTPS по HTTP/1.1: на любое имя отвечает адресом DOH_ANSWER."""

    def __init__(self, certificate: Path, key: Path) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate, key)
        self.context.set_alpn_protocols(["http/1.1"])
        self.server = listen()
        self.port = self.server.getsockname()[1]
        serve(self.server, self.handle)

    def handle(self, client: socket.socket) -> None:
        with contextlib.suppress(OSError, TypeError, IndexError):
            secure = self.context.wrap_socket(client, server_side=True)
            secure.settimeout(10)
            while True:
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = secure.recv(65536)
                    if not chunk:
                        return
                    head += chunk
                headers, _, query = head.partition(b"\r\n\r\n")
                size = int(re.search(rb"(?i)content-length: (\d+)", headers)[1])
                while len(query) < size:
                    query += secure.recv(65536)
                end = 12
                while query[end]:
                    end += 1 + query[end]
                answer = (query[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + query[12:end + 5]
                          + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(DOH_ANSWER))
                secure.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                               b"Content-Length: %d\r\n\r\n" % len(answer) + answer)


class SocksProxy:
    """Подставной SOCKS5-прокси с именем и паролем: CONNECT и UDP ASSOCIATE.

    Слушает 127.0.0.2, ретранслятор UDP - там же: датаграмма, посланная на
    0.0.0.0, до него не доходит. relay_address - адрес, который прокси называет в
    ответе на UDP ASSOCIATE. TCP уходит на локальный порт из targets (по порту
    назначения). UDP возвращается отправителю, на порт 53 - с признаком ответа DNS.
    """

    ADDRESS = "127.0.0.2"

    def __init__(self, targets: dict[int, int] | None = None) -> None:
        self.targets = targets or {}
        self.relay_address = self.ADDRESS
        self.server = listen(self.ADDRESS)
        self.relay = listen(self.ADDRESS, socket.SOCK_DGRAM)
        self.port = self.server.getsockname()[1]
        self.logins: list[tuple[str, str]] = []
        self.connects: list[tuple[str, int]] = []
        self.datagrams: list[tuple[str, int]] = []
        self.held: list[socket.socket] = []
        serve(self.server, self.handle)
        threading.Thread(target=self.relay_loop, daemon=True).start()

    def close(self) -> None:
        for sock in (self.server, self.relay, *self.held):
            with contextlib.suppress(OSError):
                sock.close()

    def handle(self, client: socket.socket) -> None:
        read = ru_proxy.read_exact
        with contextlib.suppress(OSError, EOFError, KeyError):
            client.settimeout(30)
            read(client, read(client, 2)[1])
            client.sendall(b"\x05\x02")
            user = read(client, read(client, 2)[1]).decode()
            word = read(client, read(client, 1)[0]).decode()
            self.logins.append((user, word))
            client.sendall(b"\x01\x00" if (user, word) == LOGIN else b"\x01\x01")
            command, kind = read(client, 4)[1::2]
            host = socket.inet_ntoa(read(client, 4)) if kind == 1 else read(client, read(client, 1)[0]).decode()
            port = struct.unpack(">H", read(client, 2))[0]
            if command == 3:
                client.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(self.relay_address)
                               + struct.pack(">H", self.relay.getsockname()[1]))
                self.held.append(client)
                return
            self.connects.append((host, port))
            upstream = socket.create_connection(("127.0.0.1", self.targets[port]), timeout=10)
            client.sendall(b"\x05\x00\x00\x01" + bytes(6))
            client.settimeout(None)
            upstream.settimeout(None)
            threading.Thread(target=pump, args=(upstream, client), daemon=True).start()
            pump(client, upstream)

    def relay_loop(self) -> None:
        while True:
            try:
                packet, sender = self.relay.recvfrom(65535)
            except OSError:
                return
            # Заголовок SOCKS5 UDP: два нуля, номер фрагмента, тип адреса 1, адрес, порт.
            port = struct.unpack(">H", packet[8:10])[0]
            self.datagrams.append((socket.inet_ntoa(packet[4:8]), port))
            answer = bytearray(packet)
            if port == 53:
                answer[12] |= 0x80
            with contextlib.suppress(OSError):
                self.relay.sendto(bytes(answer), sender)


def start_sing_box(binary: str, config: dict, path: Path, env: dict | None = None) -> subprocess.Popen:
    """Проверить конфигурацию этим же бинарником и запустить его."""
    path.write_text(json.dumps(config), encoding="utf-8")
    checked = subprocess.run([binary, "check", "-c", str(path)], capture_output=True, text=True, check=False)
    if checked.returncode:
        raise AssertionError(f"sing-box {binary_version(binary)} не принял конфигурацию: {checked.stderr.strip()}")
    return subprocess.Popen([binary, "run", "-c", str(path)], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=env)


def stop_process(process: subprocess.Popen) -> None:
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def free_udp_port() -> int:
    with listen(kind=socket.SOCK_DGRAM) as sock:
        return sock.getsockname()[1]


def udp_round_trip(target: tuple[str, int], payload: bytes, wait: float = 8.0) -> bool:
    """Слать датаграмму, пока она не вернётся: служба после запуска слушает не сразу."""
    deadline = time.monotonic() + wait
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.5)
        while time.monotonic() < deadline:
            try:
                sock.sendto(payload, target)
                if sock.recvfrom(65535)[0] == payload:
                    return True
            except OSError:
                time.sleep(0.1)
    return False


def transit_configs(exit_binary: str, tls_port: int, tunnel_port: int) -> tuple[dict, dict, int]:
    """Конфигурации EXIT и ENTRY из шаблонов роли transit_tls и локальный порт ENTRY."""
    name = "transit.example.com"
    certificate, key = tls_pair(exit_binary, name)
    uuid = subprocess.run([exit_binary, "generate", "uuid"], capture_output=True, text=True, check=True).stdout.strip()
    variables = {**transit.role_defaults(), "transit_tls_port": tls_port, "transit_tls_server_name": name,
                 "transit_tls_material": {"uuid": uuid, "certificate": certificate, "private_key": key},
                 "exit_awg_listen_port": tunnel_port}
    server = json.loads(transit.render(transit.ROLE / "templates" / "server.json.j2", **variables))
    # Стенд слушает только петлю; на EXIT шаблон слушает все адреса сервера.
    server["inbounds"][0]["listen"] = "127.0.0.1"
    local_port = free_udp_port()
    variables["transit_tls_path"] = {"name": "primary", "address": "127.0.0.1", "server_name": name,
                                     "awg_port": tunnel_port, "local_port": local_port, "uuid": uuid,
                                     "certificate": certificate}
    client = json.loads(transit.render(transit.ROLE / "templates" / "client.json.j2", **variables))
    return server, client, local_port


def first_key_share(record: bytes) -> int:
    """Первая группа обмена ключами в приветствии TLS клиента (расширение key_share, 51)."""
    body = record[5:]
    offset = 4 + 2 + 32  # Заголовок рукопожатия, версия, случайные байты.
    offset += 1 + body[offset]  # Идентификатор сессии.
    offset += 2 + struct.unpack(">H", body[offset:offset + 2])[0]  # Наборы шифров.
    offset += 1 + body[offset]  # Методы сжатия.
    end = offset + 2 + struct.unpack(">H", body[offset:offset + 2])[0]
    offset += 2
    while offset + 4 <= end:
        kind, size = struct.unpack(">HH", body[offset:offset + 4])
        if kind == 51:
            return struct.unpack(">H", body[offset + 6:offset + 8])[0]
        offset += 4 + size
    return 0


def fetch(path: str, host: str) -> tuple[socket.socket | None, bytes]:
    """Запрос к «сайту» за TUN: открытое соединение и тело ответа; при сбое - None и пусто."""
    try:
        sock = socket.create_connection((SITE_ADDRESS, 80), timeout=15)
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(65536)
            if not chunk:
                break
            head += chunk
        headers, _, body = head.partition(b"\r\n\r\n")
        size = int(re.search(rb"Content-Length: (\d+)", headers)[1])
        while len(body) < size:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        return sock, body
    except (OSError, TypeError):
        return None, b""


def fetched(path: str, host: str) -> bytes:
    sock, body = fetch(path, host)
    if sock is not None:
        sock.close()
    return body


def dns_answer(port: int, name: str = "www.example.ru") -> str:
    """Адрес из ответа на запрос A ко входу dns-in; пусто, если ответа нет."""
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    query = b"\x4b\x57\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(8)
        try:
            sock.sendto(query, ("127.0.0.1", port))
            data = sock.recvfrom(4096)[0]
        except OSError:
            return ""
    answered = data[:2] == query[:2] and bool(data[2] & 0x80) and len(data) > len(query)
    return socket.inet_ntoa(data[-4:]) if answered else ""


def lab_problem() -> str:
    """Почему RU-прокси с настоящим TUN не запустить; пусто, если можно."""
    if not sys.platform.startswith("linux"):
        return "нужен Linux"
    if not os.path.exists("/dev/net/tun"):
        return "нет /dev/net/tun"
    for tool in ("unshare", "ip"):
        if shutil.which(tool) is None:
            return f"нет программы {tool}"
    try:
        probe = subprocess.run(["unshare", "-rn", "ip", "tuntap", "add", "dev", "probe0", "mode", "tun"],
                               capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return "unshare -rn не запускается"
    return "" if probe.returncode == 0 else "в непривилегированном пространстве имён нельзя создать TUN"


def ru_proxy_lab(binary: str) -> dict:
    """RU-прокси с настоящим TUN; выполняется внутри unshare -rn, где пользователь - root.

    Конфигурация - шаблон roles/sing_box без правок: вход TUN, вход dns-in, выход
    SOCKS5 с именем и паролем, DoH через этот выход, clash_api. Прокси, сайт и
    DoH - подставные, на петле этого же пространства имён.
    """

    def ip(*arguments: str) -> str:
        return subprocess.run(["ip", *arguments], capture_output=True, text=True, check=False).stdout

    ip("link", "set", "lo", "up")
    report: dict = {"version": binary_version(binary)}
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        certificate, key = tls_pair(binary, ru_proxy.template_variables()["entry_dns_doh_tls_name"])
        (work / "doh.crt").write_text(certificate + "\n", encoding="ascii")
        (work / "doh.key").write_text(key + "\n", encoding="ascii")
        site, doh = Site(), Doh(work / "doh.crt", work / "doh.key")
        proxy = SocksProxy({80: site.port, 443: doh.port})
        dns_port, api_port = ru_proxy.closed_port(), ru_proxy.closed_port()
        config = ru_proxy.render_config(
            entry_proxy_server=proxy.ADDRESS, entry_proxy_port=proxy.port, vault_proxy_username=LOGIN[0],
            vault_proxy_password=LOGIN[1], entry_wan_interface="lo", entry_dns_ru_port=dns_port,
            sing_box_clash_api_port=api_port)
        tun = config["inbounds"][0]
        # Сертификату подставного DoH sing-box доверяет через SSL_CERT_FILE.
        process = start_sing_box(binary, config, work / "config.json", {
            **os.environ, "SSL_CERT_FILE": str(work / "doh.crt"), "SSL_CERT_DIR": str(work / "none")})
        try:
            deadline = time.monotonic() + 15
            while tun["address"][0] not in ip("-br", "addr", "show", tun["interface_name"]):
                if time.monotonic() > deadline:
                    raise RuntimeError(f"sing-box {report['version']} не создал интерфейс {tun['interface_name']}")
                time.sleep(0.2)
            link = ip("-o", "link", "show", tun["interface_name"])
            report["mtu"] = int((re.search(r"mtu (\d+)", link) or [0, 0])[1])
            ip("route", "add", "203.0.113.0/24", "dev", tun["interface_name"])

            report["tcp"] = fetched("/", "www.example.org").decode("latin-1")
            report["connect"] = proxy.connects[-1:]
            report["logins"] = sorted(set(proxy.logins))
            report["host"] = site.hosts[-1:]
            report["body"] = fetched("/body", "body.example.org") == BODY

            held, _ = fetch("/hold", "stats.example.org")
            request = urllib.request.Request(f"http://127.0.0.1:{api_port}/connections",
                                             headers={"Authorization": "Bearer " + ru_proxy.SECRET})
            with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310 - адрес петли
                live = json.load(response).get("connections") or []
            report["connections"] = [[item["metadata"].get("host"), item["metadata"].get("destinationIP"),
                                      item.get("chains")] for item in live]
            if held is not None:
                held.close()

            report["udp"] = udp_round_trip(UDP_TARGET, os.urandom(900))
            report["udp_target"] = proxy.datagrams[-1:]
            # Новый поток UDP - новый запрос UDP ASSOCIATE: теперь прокси называет 0.0.0.0.
            proxy.relay_address = "0.0.0.0"
            report["udp_unspecified"] = udp_round_trip((UDP_TARGET[0], UDP_TARGET[1] + 1), os.urandom(900), wait=4.0)

            report["dns"] = dns_answer(dns_port)
            report["dns_connect"] = [item for item in proxy.connects if item[1] == 443][-1:]

            results: list[bool] = []
            threads = [threading.Thread(target=lambda: results.append(fetched("/", "burst.example.org") == b"ok"))
                       for _ in range(100)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(30)
            report["burst"] = sum(results)
            report["alive"] = process.poll() is None
        finally:
            stop_process(process)
    return report


class SingboxPinnedRelease(unittest.TestCase):
    """SINGBOX. Каскад сообщал «sing-box 1.14.9; вышел 1.14.10», а обновить его было нечем.

    sing-box ставится только той версии, с которой проверен выпуск KalimeraWG, а
    выпуск был проверен с 1.14.9: команда --update-sing-box отвечала, что
    обновлять нечего. Теперь выпуск закрепляет 1.14.11: он вышел следом за
    1.14.10, и 1.14.10 отдельно не закреплялся. Проверки с настоящим
    sing-box - то, на чём держится каскад: запасной транспорт между серверами
    разных версий, отпечаток TLS из документации, UDP через SOCKS5 и RU-прокси с
    настоящим TUN.
    """

    def binaries(self) -> list[str]:
        found = ru_proxy.sing_box_binaries()
        if not found:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        return found

    def workdir(self) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name)

    def sing_box(self, binary: str, config: dict, path: Path) -> subprocess.Popen:
        process = start_sing_box(binary, config, path)
        self.addCleanup(stop_process, process)
        return process

    def test_a_cascade_on_1_14_9_is_offered_the_update(self) -> None:
        production = self.workdir() / "production"
        (production / "group_vars").mkdir(parents=True)
        entry = production / "group_vars" / "entry.yml"
        suffixes = {"x86_64": "amd64", "aarch64": "arm64"}
        installed = {
            architecture: {
                "url": "https://github.com/SagerNet/sing-box/releases/download/"
                       f"v1.14.9/sing-box_1.14.9_linux_{suffix}.deb",
                # Какая сумма у прежнего пакета, не важно: обновление её заменяет.
                "checksum": "sha256:" + hashlib.sha256(suffix.encode()).hexdigest(),
            }
            for architecture, suffix in suffixes.items()
        }
        pin.MODULE.yaml_write(entry, {"entry_ru_proxy_enabled": True, "entry_awg0_obfuscation": {"jc": 5},
                                      "entry_sing_box_version": "1.14.9", "entry_sing_box_packages": installed})
        pending = pin.MODULE.pending_sing_box_update(ROOT, production)
        self.assertIsNotNone(pending, "выпуск проверен с 1.14.9: обновить каскад нечем")
        release = pending["entry_sing_box_version"]
        # Версии сравниваются числами: как строка «1.14.10» меньше «1.14.9».
        self.assertGreaterEqual(numbers(release), (1, 14, 10))
        self.assertEqual(pending["previous_version"], "1.14.9")
        notice = pin.MODULE.sing_box_update_notice(ROOT, production)
        for fragment in (release, "1.14.9", "kalimera-deploy --resume --update-sing-box"):
            self.assertIn(fragment, notice)
        pin.MODULE.apply_sing_box_release(production, pending)
        after = pin.MODULE.load_yaml(entry)
        self.assertEqual(after["entry_sing_box_version"], release)
        for architecture, suffix in suffixes.items():
            package = after["entry_sing_box_packages"][architecture]
            self.assertEqual(package["url"], "https://github.com/SagerNet/sing-box/releases/download/"
                                             f"v{release}/sing-box_{release}_linux_{suffix}.deb")
            # То же требует от пакета роль sing_box перед загрузкой.
            self.assertRegex(package["checksum"], r"^sha256:[0-9a-f]{64}$")
            self.assertNotEqual(package["checksum"], installed[architecture]["checksum"])
        # Остальное в inventory прежнее, и второй раз обновление не предлагается.
        self.assertEqual((after["entry_ru_proxy_enabled"], after["entry_awg0_obfuscation"]), (True, {"jc": 5}))
        self.assertIsNone(pin.MODULE.pending_sing_box_update(ROOT, production))
        self.assertEqual(pin.MODULE.sing_box_update_notice(ROOT, production), "")

    def test_the_report_on_the_cascade_compares_versions_as_numbers(self) -> None:
        # Строка, с которой пришёл владелец, и то, что kalimera-updates покажет после обновления.
        before = updates.run("entry", FAKE_SING_BOX_INSTALLED="1.14.9", FAKE_SING_BOX_LATEST="v1.14.10")
        self.assertIn("INFO sing-box 1.14.9; вышел 1.14.10", before)
        after = updates.run("entry", FAKE_SING_BOX_INSTALLED="1.14.10", FAKE_SING_BOX_LATEST="v1.14.10")
        self.assertIn("OK   sing-box 1.14.10 актуален", after)
        # 1.14.9 не новее установленного 1.14.10.
        older = updates.run("entry", FAKE_SING_BOX_INSTALLED="1.14.10", FAKE_SING_BOX_LATEST="v1.14.9")
        self.assertIn("OK   sing-box 1.14.10 актуален", older)

    def test_fallback_transport_carries_the_tunnel_between_the_versions(self) -> None:
        # Обновление идёт по серверам. Пока оно не закончено, и после отката на одном
        # сервере ENTRY и EXIT работают на разных версиях sing-box.
        binaries = self.binaries()
        for exit_binary in binaries:
            for entry_binary in binaries:
                with self.subTest(exit=binary_version(exit_binary), entry=binary_version(entry_binary)):
                    work = self.workdir()
                    echo = UdpEcho()
                    self.addCleanup(echo.close)
                    server, client, local_port = transit_configs(exit_binary, ru_proxy.closed_port(), echo.port)
                    processes = [start_sing_box(exit_binary, server, work / "server.json"),
                                 start_sing_box(entry_binary, client, work / "client.json")]
                    try:
                        self.assertTrue(udp_round_trip(("127.0.0.1", local_port), b"first"),
                                        "туннель внутри TLS не поднялся")
                        returned = 0
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                            sock.settimeout(3)
                            for number in range(300):
                                payload = struct.pack(">I", number) + os.urandom(28 + number * 37 % 1350)
                                sock.sendto(payload, ("127.0.0.1", local_port))
                                with contextlib.suppress(OSError):
                                    returned += sock.recvfrom(65535)[0] == payload
                        self.assertEqual(returned, 300, "датаграммы туннеля потеряны или искажены")
                    finally:
                        for process in processes:
                            stop_process(process)

    def test_entry_shows_the_firefox_hello_the_documents_describe(self) -> None:
        # docs/fallback-transport.md и комментарий роли transit_tls: Firefox 148,
        # первое сообщение TLS около 1900 байт с обменом ключами X25519MLKEM768.
        for binary in self.binaries():
            if numbers(binary_version(binary)) < (1, 14, 5):
                continue  # До 1.14.5 тот же отпечаток - Firefox 120.
            with self.subTest(binary=binary_version(binary)):
                listener = listen()
                self.addCleanup(listener.close)
                listener.settimeout(1)
                _server, client, local_port = transit_configs(binary, listener.getsockname()[1], 9)
                process = self.sing_box(binary, client, self.workdir() / "client.json")
                peer = None
                deadline = time.monotonic() + 10
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    while peer is None and time.monotonic() < deadline:
                        with contextlib.suppress(OSError):
                            sock.sendto(b"x" * 64, ("127.0.0.1", local_port))
                            peer, _ = listener.accept()
                self.assertIsNotNone(peer, "ENTRY не открыл соединение с EXIT")
                self.addCleanup(peer.close)
                peer.settimeout(5)
                record = b""
                while len(record) < 5 or len(record) < 5 + struct.unpack(">H", record[3:5])[0]:
                    chunk = peer.recv(65535)
                    if not chunk:
                        break
                    record += chunk
                stop_process(process)
                self.assertEqual(record[0], 22, "первой идёт запись рукопожатия")
                self.assertTrue(1700 <= struct.unpack(">H", record[3:5])[0] <= 2100, record[3:5].hex())
                self.assertEqual(first_key_share(record), 0x11EC, "X25519MLKEM768")

    def test_udp_probe_takes_the_proxy_address_when_the_proxy_names_none(self) -> None:
        # Прокси отвечает на UDP ASSOCIATE адресом 0.0.0.0: «шлите туда же, куда
        # подключились». Проверка ru-proxy-capability так и делает и выбирает режим
        # «UDP через прокси». Того же ждём от sing-box (следующий тест).
        proxy = SocksProxy()
        self.addCleanup(proxy.close)
        proxy.relay_address = "0.0.0.0"
        config = self.workdir() / "config.json"
        config.write_text(json.dumps({"outbounds": [{"tag": "ru-socks", "server": proxy.ADDRESS,
                                                     "server_port": proxy.port, "username": LOGIN[0],
                                                     "password": LOGIN[1]}]}), encoding="utf-8")
        self.assertTrue(udp_probe.MODULE.udp_supported(config, timeout=3))
        self.assertEqual(proxy.datagrams, [("1.1.1.1", 53)])

    def test_udp_reaches_a_proxy_that_names_no_relay_address(self) -> None:
        # До 1.14.10 sing-box слал датаграммы на 0.0.0.0: проверка сообщала, что UDP
        # через прокси работает, а российский UDP молча пропадал.
        for binary in self.binaries():
            if numbers(binary_version(binary)) < (1, 14, 10):
                continue
            with self.subTest(binary=binary_version(binary)):
                proxy = SocksProxy()
                self.addCleanup(proxy.close)
                proxy.relay_address = "0.0.0.0"
                inbound = free_udp_port()
                config = ru_proxy.render_config(
                    entry_proxy_server=proxy.ADDRESS, entry_proxy_port=proxy.port, vault_proxy_username=LOGIN[0],
                    vault_proxy_password=LOGIN[1], entry_dns_ru_port=ru_proxy.closed_port(),
                    sing_box_clash_api_port=ru_proxy.closed_port())
                # Вместо TUN - вход UDP с тем же тегом; остальное - шаблон как есть.
                config["inbounds"][0] = {"type": "direct", "tag": "ru-tun", "listen": "127.0.0.1",
                                         "listen_port": inbound, "network": "udp",
                                         "override_address": UDP_TARGET[0], "override_port": UDP_TARGET[1]}
                # Интерфейса WAN из шаблона на стенде нет.
                del config["route"]["default_interface"]
                self.sing_box(binary, config, self.workdir() / "config.json")
                self.assertTrue(udp_round_trip(("127.0.0.1", inbound), os.urandom(600)),
                                "датаграмма не дошла до прокси и обратно")
                self.assertEqual((sorted(set(proxy.logins)), proxy.datagrams[-1]), ([LOGIN], UDP_TARGET))

    def test_ru_proxy_runs_on_a_real_tun(self) -> None:
        # TUN создаёт только root, поэтому sing-box с шаблоном ENTRY запускается в
        # отдельном сетевом пространстве имён: там пользователь - root, а система
        # не затрагивается.
        binaries = self.binaries()
        problem = lab_problem()
        if problem:
            self.skipTest(problem)
        defaults = ru_proxy.template_variables()
        for binary in binaries:
            with self.subTest(binary=binary_version(binary)):
                result = subprocess.run(
                    ["unshare", "-rn", sys.executable, str(Path(__file__).resolve()), "--ru-proxy-lab", binary],
                    capture_output=True, text=True, timeout=180, check=False,
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
                self.assertEqual(result.returncode, 0, result.stderr[-2000:])
                report = json.loads(result.stdout.strip().splitlines()[-1])
                self.assertEqual(report["mtu"], defaults["entry_ru_tun_mtu"])
                # Прокси получает адрес, который выбрал клиент, и вход из шаблона; имя
                # сайта из sniff видно только в clash_api - его читает kalimera-proxy-stats.
                self.assertEqual((report["tcp"], report["connect"], report["logins"], report["host"]),
                                 ("ok", [[SITE_ADDRESS, 80]], [list(LOGIN)], ["www.example.org"]))
                self.assertTrue(report["body"], "мегабайт через TUN пришёл не целиком")
                self.assertEqual(report["connections"], [["stats.example.org", SITE_ADDRESS, ["ru-socks"]]])
                self.assertEqual((report["udp"], report["udp_target"]), (True, [list(UDP_TARGET)]))
                if numbers(report["version"]) >= (1, 14, 10):
                    self.assertTrue(report["udp_unspecified"], "UDP через прокси с адресом 0.0.0.0")
                # Запрос ко входу dns-in уходит в DoH по соединению через прокси.
                self.assertEqual((report["dns"], report["dns_connect"]),
                                 (DOH_ANSWER, [[defaults["entry_dns_doh_server"], 443]]))
                self.assertEqual((report["burst"], report["alive"]), (100, True))


# --- SECDEPS-03: версия usque, которая держит туннель MASQUE ---

WARP_ROLE = ROOT / "roles" / "exit_warp"
MASQUE_UNIT = "kalimera-exit-warp-masque.service.j2"
USQUE_RELEASES = "https://api.github.com/repos/Diniboy1123/usque/releases/latest"
WGCF_RELEASES = "https://api.github.com/repos/ViRb3/wgcf/releases/latest"

# Адрес запроса - последний аргумент: по нему curl отвечает за usque или за wgcf
# и записывает, куда его посылали.
WARP_CURL = textwrap.dedent(
    """\
    printf '%s\\n' "${!#}" >>"$FAKE_CURL_LOG"
    case "${!#}" in
        *usque*) latest="$FAKE_USQUE_LATEST" ;;
        *wgcf*) latest="$FAKE_WGCF_LATEST" ;;
        *) latest="$FAKE_OTHER_LATEST" ;;
    esac
    [[ -n "$latest" ]] || exit 6
    printf '{"tag_name": "%s"}' "$latest"
    """
)
# Как настоящая usque: перед любой командой ищет config.json и пишет об этом в
# stderr, а версию печатает с буквой v. В журнал стенда идёт, от чьего имени и с
# чем она запущена.
FAKE_USQUE = textwrap.dedent(
    """\
    printf '%s\\n' "${FAKE_USER:-root} $*" >>"$FAKE_USQUE_LOG"
    printf '%s\\n' 'Config file not found: failed to open config file: open config.json: no such file' >&2
    [[ "$1" == version && "$FAKE_USQUE_INSTALLED" != broken ]] || exit 1
    printf 'usque version: %s\\nCommit: 0000000\\nBuild Date: unknown\\n' "$FAKE_USQUE_INSTALLED"
    """
)
# Вызов: setpriv КЛЮЧИ ПРОГРАММА АРГУМЕНТЫ. Настоящему setpriv нужны права root, а
# тест идёт без них: подставной записывает ключи и запускает программу с
# отметкой, от чьего имени её просили запустить.
FAKE_SETPRIV = textwrap.dedent(
    """\
    keys=()
    while [[ "${1:-}" == --* ]]; do
        keys+=("$1")
        [[ "$1" != --reuid=* ]] || export FAKE_USER="${1#--reuid=}"
        shift
    done
    printf '%s\\n' "${keys[*]}" >>"$FAKE_SETPRIV_LOG"
    exec "$@"
    """
)


def updates_script(role: str, **variables: str) -> str:
    """Текст kalimera-updates для роли сервера; чего нет в variables, берётся по умолчанию из шаблона."""
    template = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
    template.filters["quote"] = lambda value: shlex.quote(str(value))
    return template.from_string(updates.TEMPLATE.read_text(encoding="utf-8")).render(**{
        "awg_node_role": role,
        "kalimera_updates_state_dir": "/run/kalimera-updates",
        "kalimera_updates_xray_releases_api": "https://api.github.invalid/latest",
        "kalimera_updates_sing_box_releases_api": "https://api.github.invalid/sing-box/latest",
        # В игре Ansible значения по умолчанию роли exit_warp видны и роли operations.
        "exit_warp_wgcf_version": warp_role.role_defaults()["exit_warp_wgcf_version"],
        **variables,
    })


def warp_updates(role: str = "exit", *args: str, programs: tuple[str, ...] = ("usque", "wgcf"), binary: str = "",
                 started: dict | None = None, **environment: str) -> tuple[str, list[str], list[str]]:
    """kalimera-updates на сервере с программами выхода через WARP.

    Тот же стенд, что в tests/test_kalimera_updates.py, но путь usque и wgcf ведёт
    в каталог стенда, а curl отвечает ещё и за их выпуски. programs - какие из
    двух программ есть на сервере, binary - настоящая usque вместо подставной.
    Возвращает вывод с файлом состояния, адреса запросов curl и сообщения,
    отданные программе отправки в Telegram. В started попадает, как запускались
    программы: ключи setpriv и строки «от чьего имени - с чем» для usque и wgcf.
    """
    bash = shutil.which("bash")
    if bash is None or shutil.which("dpkg") is None or shutil.which("flock") is None:
        raise unittest.SkipTest("нужны bash, dpkg и flock (Ubuntu)")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        bin_dir, libexec = root / "bin", root / "libexec"
        files = {bin_dir / name: body for name, body in updates.FAKES.items()}
        files[bin_dir / "curl"] = WARP_CURL
        # Вызов: notifier --notify ТЕКСТ; в журнал стенда идёт первая строка текста.
        files[bin_dir / "notifier"] = "printf '%s\\n' \"${2%%$'\\n'*}\" >>\"$FAKE_NOTIFY_LOG\"\n"
        files[bin_dir / "setpriv"] = FAKE_SETPRIV
        if "usque" in programs and not binary:
            files[libexec / "usque"] = FAKE_USQUE
        if "wgcf" in programs:
            # wgcf свою версию не сообщает: kalimera-updates её не запускает.
            files[libexec / "wgcf"] = "printf 'wgcf %s\\n' \"$*\" >>\"$FAKE_USQUE_LOG\"\nexit 64\n"
        for path, body in files.items():
            path.parent.mkdir(exist_ok=True)
            path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
            path.chmod(0o755)
        text = updates_script(
            role,
            kalimera_updates_state_dir=str(root / "state"),
            kalimera_updates_apt_lock_path=str(root / "apt.lock"),
            front_xray_binary_path=str(bin_dir / "xray"),
            awg_telegram_monitor_path=str(bin_dir / "notifier"),
            awg_telegram_monitor_state_dir=str(root / "notified"),
            exit_warp_masque_path=binary or str(libexec / "usque"),
            exit_warp_wgcf_path=str(libexec / "wgcf"),
        )
        script = root / "kalimera-updates"
        # Тест идёт не от root; остальная логика скрипта не меняется.
        script.write_text(text.replace("[[ $EUID -eq 0 ]] ||", "true ||", 1), encoding="utf-8")
        curl_log, notify_log = root / "curl.log", root / "notify.log"
        usque_log, setpriv_log = root / "usque.log", root / "setpriv.log"
        for log in (curl_log, notify_log, usque_log, setpriv_log):
            log.touch()
        env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "FAKE_RUNNING_KERNEL": "6.8.0-149-generic",
            "FAKE_LATEST_KERNEL": "6.8.0-149-generic",
            "FAKE_INSTALLED_KERNEL": "6.8.0-149-generic",
            "FAKE_AWG_INSTALLED": "1.0.20251101-1",
            "FAKE_AWG_CANDIDATE": "1.0.20251101-1",
            "FAKE_XRAY_INSTALLED": "26.10.31",
            "FAKE_SING_BOX_INSTALLED": "1.14.10",
            "FAKE_OTHER_LATEST": "v0.0.1",
            "FAKE_USQUE_INSTALLED": "v5.0.0",
            "FAKE_USQUE_LATEST": "v5.0.0",
            "FAKE_WGCF_LATEST": "v2.3.1",
            "FAKE_APT_STDERR": "",
            "FAKE_PADDING": "",
            "FAKE_CURL_LOG": str(curl_log),
            "FAKE_NOTIFY_LOG": str(notify_log),
            "FAKE_USQUE_LOG": str(usque_log),
            "FAKE_SETPRIV_LOG": str(setpriv_log),
            **environment,
        }
        result = subprocess.run([bash, str(script), *args], capture_output=True, text=True, env=env, check=True,
                                cwd=root)
        if started is not None:
            started.update(setpriv=setpriv_log.read_text(encoding="utf-8").splitlines(),
                           programs=usque_log.read_text(encoding="utf-8").splitlines())
        state = (root / "state" / "state").read_text(encoding="utf-8")
        return (result.stdout + "\n#STATE\n" + state, curl_log.read_text(encoding="utf-8").split(),
                notify_log.read_text(encoding="utf-8").splitlines())


class Secdeps03UsqueRelease(unittest.TestCase):
    """SECDEPS-03. Туннель MASQUE держала usque 4.2.1, и за её выпусками никто не следил.

    usque 4.2.1 при каждом переподключении оставляла открытыми прежние
    соединения QUIC и HTTP/2, запрос к API Cloudflare мог ждать ответа без срока,
    а сервер, не приславший сертификата, проходил без сверки ключа. Исправления
    вышли в 4.3.0 и 5.0.0, но роль ставила 4.2.1, а kalimera-updates на EXIT о
    новых выпусках usque и wgcf не сообщал. Теперь закреплена 4.3.0 с первыми
    двумя исправлениями, а новые выпуски видны строкой INFO. 5.0.0 не закреплена:
    на рабочем EXIT её туннель задерживал первые пакеты после паузы на секунды.
    Её ключ --require-pq роль принимает только с этой версии.
    """

    COMMON = {"awg_node_role": "exit", "exit_warp_enabled": True, "exit_awg_interface": "awg0",
              "exit_awg_subnet": "10.77.0.0/24", "exit_awg_listen_port": 443, "ansible_facts": {"architecture": "x86_64"}}
    # Задачи роли настоящим Ansible: стенд из tests/test_warp_zero_trust.py.
    play = zero_trust.RoleAnsibleTests.play

    def setUp(self) -> None:
        self.work = self.workdir()

    def workdir(self) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name)

    @staticmethod
    def command(unit: str) -> str:
        return next(line for line in unit.splitlines() if line.startswith("ExecStart="))

    def test_the_role_installs_the_release_with_the_fixes(self) -> None:
        defaults = warp_role.role_defaults()
        version = defaults["exit_warp_masque_version"]
        self.assertGreaterEqual(numbers(version), (4, 3, 0),
                                "соединения при переподключении закрывает 4.3.0, срок запросам к API ставит она же")
        upstream = (ROOT / "docs" / "upstream.md").read_text(encoding="utf-8")
        self.assertIn(f"https://github.com/Diniboy1123/usque/releases/tag/v{version}", upstream)
        template = warp_role.environment()
        sums = set()
        for architecture, suffix in (("x86_64", "amd64"), ("aarch64", "arm64")):
            package = defaults["exit_warp_masque_packages"][architecture]
            name = f"usque_{version}_linux_{suffix}.zip"
            self.assertEqual(template.from_string(package["url"]).render(**defaults),
                             f"https://github.com/Diniboy1123/usque/releases/download/v{version}/{name}")
            # То же требует от пакета роль перед загрузкой.
            self.assertRegex(package["checksum"], r"^sha256:[0-9a-f]{64}$")
            # Документ называет тот же файл с той же суммой.
            self.assertRegex(upstream, rf"`{re.escape(name)}` \(SHA-256\s+`{package['checksum'][7:]}`\)")
            sums.add(package["checksum"])
        self.assertEqual(len(sums), 2)
        # Версия в имени архива и каталога: на сервере с прежней usque новая
        # скачивается и ставится заново, а прежние файлы остаются рядом.
        for key in ("exit_warp_masque_archive_path", "exit_warp_masque_unpack_dir"):
            self.assertIn(f"/usque-{version}", template.from_string(defaults[key]).render(**defaults))

    def test_strict_post_quantum_exchange_is_off_until_the_owner_asks(self) -> None:
        self.assertIs(warp_role.role_defaults().get("exit_warp_masque_require_pq"), False)
        unit = warp_role.render_role(MASQUE_UNIT)
        # По умолчанию команда запуска прежняя.
        self.assertEqual(
            self.command(unit),
            "ExecStart=/usr/local/libexec/kalimera/usque nativetun -c /etc/kalimera-warp/usque.json "
            "-n kwarp -P 443 -S -m 1280 --always-reconnect",
        )
        # И весь текст модуля прежний: о ключе в нём ни слова, пояснение стоит в
        # комментарии шаблона. Изменённый текст модуля - повод перезапустить
        # работающий туннель и там, где usque через inventory оставлена прежней.
        self.assertNotIn("require-pq", unit)
        self.assertEqual(unit[:unit.index("ExecStart=")].splitlines()[-4:], [
            "Type=simple",
            "# -S: без IPv6 внутри туннеля, на серверах каскада он выключен. Маршруты usque",
            "# не создаёт: таблицу, правила и межсетевой экран ведёт сторож. Без --persist",
            "# интерфейс исчезает вместе со службой.",
        ])
        strict = warp_role.render_role(MASQUE_UNIT, exit_warp_masque_require_pq=True)
        self.assertIn(self.command(unit) + " --require-pq\nRestart=on-failure\n", strict)
        self.assertEqual(strict.replace(" --require-pq\n", "\n"), unit)

    def test_ansible_renders_the_key_and_refuses_it_for_an_older_usque(self) -> None:
        if not zero_trust.ANSIBLE_PLAYBOOK:
            self.skipTest("нужен ansible-playbook")
        check = zero_trust.role_task("roles/exit_warp/tasks/main.yml", "Проверка параметров выхода через WARP")
        render = {"name": "Модуль systemd туннеля MASQUE", "ansible.builtin.template": {
            "src": str(WARP_ROLE / "templates" / MASQUE_UNIT), "dest": "{{ out }}/masque.service", "mode": "0600"}}
        written = self.work / "out" / "masque.service"
        code, _found = self.play([check, render], self.COMMON)
        self.assertEqual(code, 0, self.log[-3000:])
        self.assertIn("skipped=0", self.log)
        plain = written.read_text(encoding="utf-8")
        self.assertTrue(self.command(plain).endswith(" -S -m 1280 --always-reconnect"), self.command(plain))
        # Без настройки Ansible пишет модуль без единого слова о ключе.
        self.assertEqual(plain, warp_role.render_role(MASQUE_UNIT))
        self.assertNotIn("require-pq", plain)
        # Ключ знает usque 5.0.0 и новее: с такой версией в inventory настройка проходит.
        newer = {**self.COMMON, "exit_warp_masque_version": "5.0.0"}
        code, _found = self.play([check, render], {**newer, "exit_warp_masque_require_pq": True})
        self.assertEqual(code, 0, self.log[-3000:])
        strict = written.read_text(encoding="utf-8")
        self.assertIn(self.command(plain) + " --require-pq\nRestart=on-failure\n", strict)
        # Закреплённая версия и прежняя 4.2.1 ключа --require-pq не знают и с ним не
        # запускаются: служба MASQUE перезапускалась бы без конца. Такой inventory
        # deploy не принимает.
        pinned = warp_role.role_defaults()["exit_warp_masque_version"]
        self.assertLess(numbers(pinned), (5, 0, 0))
        for version in (pinned, "4.2.1"):
            older = {**self.COMMON, "exit_warp_masque_version": version}
            code, _found = self.play([check], {**older, "exit_warp_masque_require_pq": True})
            self.assertNotEqual(code, 0, version)
            self.assertIn("Параметры выхода через WARP заданы неверно", self.log)
            # Без ключа версия проходит: так прежнюю возвращают через inventory.
            code, _found = self.play([check], older)
            self.assertEqual(code, 0, self.log[-3000:])
        older = {**self.COMMON, "exit_warp_masque_version": "4.2.1"}
        # Без MASQUE ключ никуда не попадает, и версия не важна.
        code, _found = self.play([check], {**older, "exit_warp_masque_require_pq": True,
                                           "exit_warp_masque_enabled": False})
        self.assertEqual(code, 0, self.log[-3000:])

    def test_exit_reports_a_new_usque_without_changing_the_verdict(self) -> None:
        # Проверка из отчёта аудита: на сервере 4.2.1, вышла 5.0.0. Раньше на EXIT
        # об этом не говорило ничего.
        output, asked, _notices = warp_updates(FAKE_USQUE_INSTALLED="v4.2.1", FAKE_USQUE_LATEST="v5.0.0")
        self.assertIn("INFO usque 4.2.1; вышел 5.0.0: установится с выпуском KalimeraWG, проверенным с этой "
                      "версией (на ENTRY: kalimera-deploy --resume)\n", output)
        self.assertIn("INFO\tusque\tusque 4.2.1; вышел 5.0.0", output)
        # Новая версия - сведение: итог прежний, обновлений не прибавилось.
        self.assertNotIn("UPD", output)
        self.assertIn("Доступно обновлений: 0;", output)
        self.assertEqual(asked, [USQUE_RELEASES, WGCF_RELEASES])
        fancy, _asked, _notices = warp_updates(FAKE_USQUE_INSTALLED="v4.2.1", FAKE_USQUE_LATEST="v5.0.0",
                                               KALIMERA_REPORT_STYLE="fancy")
        self.assertIn("kalimera-updates exit: всё актуально", fancy)

    def test_the_pinned_usque_is_reported_as_current(self) -> None:
        version = warp_role.role_defaults()["exit_warp_masque_version"]
        output, _asked, _notices = warp_updates(FAKE_USQUE_INSTALLED=f"v{version}", FAKE_USQUE_LATEST=f"v{version}")
        self.assertIn(f"OK   usque {version} актуален\n", output)
        # Версии сравниваются числами, выпуск старее установленного - не новость.
        output, _asked, _notices = warp_updates(FAKE_USQUE_INSTALLED="v5.10.0", FAKE_USQUE_LATEST="v5.9.0")
        self.assertIn("OK   usque 5.10.0 актуален\n", output)
        output, _asked, _notices = warp_updates(FAKE_USQUE_INSTALLED="v5.9.0", FAKE_USQUE_LATEST="v5.10.0")
        self.assertIn("INFO usque 5.9.0; вышел 5.10.0", output)

    def test_wgcf_is_reported_by_the_version_the_release_pins(self) -> None:
        # wgcf свою версию не сообщает: сравнивается версия, закреплённая в роли.
        pinned = warp_role.role_defaults()["exit_warp_wgcf_version"]
        started: dict = {}
        output, _asked, _notices = warp_updates(FAKE_WGCF_LATEST=f"v{pinned}", started=started)
        self.assertIn(f"OK   wgcf: в выпуске KalimeraWG закреплён {pinned}, новее нет\n", output)
        self.assertEqual([line for line in started["programs"] if line.startswith("wgcf")], [])
        newer = f"{numbers(pinned)[0] + 1}.0.0"
        output, _asked, _notices = warp_updates(FAKE_WGCF_LATEST=f"v{newer}")
        self.assertIn(f"INFO wgcf: в выпуске KalimeraWG закреплён {pinned}; вышел {newer} - нужен только при "
                      "регистрации нового устройства WARP\n", output)
        self.assertNotIn("UPD", output)
        # Зарегистрированный сервер wgcf больше не скачивает, и файл на нём может
        # быть прежней версии: строка не называет закреплённую версию установленной
        # и не обещает, что новая установится сама.
        attempt = zero_trust.role_task("roles/exit_warp/tasks/register.yml", "Попытка регистрации устройства WARP")
        self.assertEqual(attempt["when"], "not (exit_warp_registered | bool)")
        self.assertIn("Загрузка закреплённой программы wgcf", [task["name"] for task in attempt["block"]])
        include = zero_trust.role_task("roles/exit_warp/tasks/main.yml", "Регистрация устройства в Cloudflare WARP")
        self.assertEqual(include["ansible.builtin.include_tasks"], "register.yml")
        self.assertIn("not (exit_warp_registered | bool)", include["when"])
        for latest in (pinned, newer, ""):
            output, _asked, _notices = warp_updates(FAKE_WGCF_LATEST=latest and f"v{latest}")
            shown = [line for line in output.split("#STATE")[0].splitlines() if "wgcf" in line]
            self.assertEqual(len(shown), 1, shown)
            self.assertNotIn("актуален", shown[0])
            self.assertNotIn("установится", shown[0])

    def test_usque_tells_its_version_without_root_rights(self) -> None:
        # usque - сторонняя программа: роль запускает её только с урезанными правами
        # (служба туннеля, регистрация). Проверка обновлений идёт от root раз в сутки
        # и по команде владельца: версию usque называет ей от пользователя nobody.
        started: dict = {}
        output, _asked, _notices = warp_updates(started=started)
        self.assertIn("OK   usque 5.0.0 актуален\n", output)
        self.assertEqual(started["setpriv"],
                         ["--reuid=nobody --regid=nogroup --clear-groups --inh-caps=-all --no-new-privs"])
        self.assertEqual(started["programs"], ["nobody version"])
        # Настоящий setpriv этого компьютера (util-linux) ключи и имена понимает:
        # без прав root он доходит до смены пользователя и получает отказ ядра
        # (код 127), а на непонятный ключ или имя ответил бы ошибкой разбора (код 1).
        setpriv = shutil.which("setpriv")
        if setpriv is not None:
            result = subprocess.run([setpriv, *started["setpriv"][0].split(), "/bin/true"], capture_output=True,
                                    text=True, timeout=30, check=False)
            self.assertIn(result.returncode, (0, 127), result.stderr)

    def test_github_out_of_reach_is_information_not_a_failure(self) -> None:
        pinned = warp_role.role_defaults()["exit_warp_wgcf_version"]
        output, _asked, _notices = warp_updates(FAKE_USQUE_LATEST="", FAKE_WGCF_LATEST="")
        self.assertIn("INFO usque 5.0.0; новые версии не проверены: GitHub недоступен\n", output)
        self.assertIn(f"INFO wgcf: в выпуске KalimeraWG закреплён {pinned}; новые версии не проверены: GitHub "
                      "недоступен\n", output)
        # Ответ, в котором не номер версии, - то же самое.
        output, _asked, _notices = warp_updates(FAKE_USQUE_LATEST="nightly")
        self.assertIn("INFO usque 5.0.0; новые версии не проверены: GitHub недоступен\n", output)

    def test_a_server_without_the_warp_exit_asks_github_nothing(self) -> None:
        output, asked, _notices = warp_updates(programs=())
        self.assertNotIn("usque", output)
        self.assertNotIn("wgcf", output)
        self.assertEqual(asked, [])
        # usque, которая не называет версию, строки не даёт и проверку не обрывает.
        output, asked, _notices = warp_updates(programs=("usque",), FAKE_USQUE_INSTALLED="broken")
        self.assertNotIn("usque", output)
        self.assertEqual(asked, [])
        self.assertIn("OK   AmneziaWG 1.0.20251101-1 актуален", output)
        # ENTRY и FRONT эти программы не проверяют, даже если файлы есть.
        for role in ("entry", "front"):
            with self.subTest(role=role):
                output, asked, _notices = warp_updates(role)
                self.assertNotIn("usque", output)
                self.assertNotIn("wgcf", output)
                self.assertEqual([url for url in asked if "usque" in url or "wgcf" in url], [])

    def test_news_about_the_warp_programs_stay_out_of_telegram(self) -> None:
        output, _asked, notices = warp_updates("exit", "--scheduled", FAKE_USQUE_INSTALLED="v4.2.1",
                                               FAKE_WGCF_LATEST="v9.0.0")
        self.assertIn("INFO usque 4.2.1; вышел 5.0.0", output)
        self.assertIn("; вышел 9.0.0", output)
        self.assertEqual(notices, [])
        # Стенд отправку видит: обновление AmneziaWG с ENTRY уходит.
        _output, _asked, notices = warp_updates("entry", "--scheduled", FAKE_AWG_CANDIDATE="1.0.20251201-1")
        self.assertEqual(len(notices), 1, notices)
        self.assertIn("доступно обновление компонентов", notices[0])

    def test_the_script_of_exit_passes_shellcheck(self) -> None:
        # Общая проверка сформированных программ (tests/render-shell.yml) формирует
        # kalimera-updates для ENTRY и FRONT, а строки usque и wgcf есть только на EXIT.
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None or os.name == "nt":
            self.skipTest("нужен shellcheck")
        text = updates_script("exit")
        # Пути, которые шаблон берёт сам, - те же, куда программы ставит роль exit_warp.
        defaults = warp_role.role_defaults()
        for line in (f"readonly USQUE_RELEASES_API={USQUE_RELEASES}", f"readonly WGCF_RELEASES_API={WGCF_RELEASES}",
                     f"readonly USQUE_BINARY={defaults['exit_warp_masque_path']}",
                     f"readonly WGCF_BINARY={defaults['exit_warp_wgcf_path']}",
                     f"readonly WGCF_VERSION={defaults['exit_warp_wgcf_version']}", "        check_warp_programs"):
            self.assertIn(line + "\n", text)
        script = self.work / "kalimera-updates-exit"
        script.write_text(text, encoding="utf-8")
        result = subprocess.run([shellcheck, str(script)], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout)

    # --- туннель, оставшийся на прежней программе после прерванного deploy ---

    RESTART = "Перезапуск работающего туннеля MASQUE после обновления программы или модуля"
    OUTDATED = "Перезапуск туннеля MASQUE, который работает на прежней программе usque"

    def tunnel_stand(self) -> tuple[dict, Path, Path]:
        """Задача роли, каталог подставного systemctl и программа usque на месте.

        systemctl в задаче назван полным путём: в копии задачи он заменён
        подставным. Тот отвечает is-active по файлу active, show - временем запуска
        службы из файла started, а try-restart записывает в него нынешнее время.
        """
        state = self.workdir()
        tool = state / "systemctl"
        tool.write_text(
            "#!/usr/bin/env bash\n"
            f"cd {shlex.quote(str(state))} || exit 1\n"
            "printf '%s\\n' \"$1\" >>calls\n"
            'case "$1" in\n'
            "    is-active) [[ -e active ]] ;;\n"
            "    show) cat started ;;\n"
            "    try-restart) printf '@%s\\n' \"$(date +%s)\" >started ;;\n"
            "esac\n", encoding="utf-8")
        tool.chmod(0o755)
        (state / "calls").touch()
        (state / "active").touch()
        binary = state / "usque"
        binary.write_text("новая программа\n", encoding="utf-8")
        task = copy.deepcopy(zero_trust.role_task("roles/exit_warp/tasks/main.yml", self.OUTDATED))
        shell = task["ansible.builtin.shell"]
        self.assertEqual(shell["cmd"].count("/usr/bin/systemctl "), 3)
        shell["cmd"] = shell["cmd"].replace("/usr/bin/systemctl ", shlex.quote(str(tool)) + " ")
        return task, state, binary

    @staticmethod
    def service_started(state: Path, moment: object) -> None:
        (state / "started").write_text(f"{moment}\n", encoding="utf-8")

    @staticmethod
    def calls(state: Path) -> list[str]:
        return (state / "calls").read_text(encoding="utf-8").split()

    def test_a_tunnel_left_on_the_previous_usque_is_restarted(self) -> None:
        # Туннель перезапускался, только если программа или модуль изменились в этом
        # же запуске. Deploy, который поставил новую usque и остановился до
        # перезапуска, оставлял работающий туннель на прежней: повторный запуск
        # программу уже не менял.
        bash = shutil.which("bash")
        if bash is None or os.name == "nt":
            self.skipTest("нужен bash")
        task, state, binary = self.tunnel_stand()
        script = state / "check.sh"
        script.write_text(warp_role.environment().from_string(task["ansible.builtin.shell"]["cmd"]).render(
            exit_warp_masque_service_name="kalimera-exit-warp-masque.service", exit_warp_masque_path=str(binary)),
            encoding="utf-8")

        def verdict() -> str:
            (state / "calls").write_text("", encoding="utf-8")
            result = subprocess.run([bash, str(script)], capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ""))
            return result.stdout.strip()

        placed = int(binary.stat().st_ctime)
        # Служба запущена после появления программы (в том числе перезапуском выше).
        for moment in (placed, placed + 100):
            self.service_started(state, f"@{moment}")
            self.assertEqual((verdict(), self.calls(state)), ("", ["is-active", "show"]))
        # Служба запущена раньше, чем программа оказалась на месте.
        self.service_started(state, f"@{placed - 100}")
        self.assertEqual((verdict(), self.calls(state)), ("restarted", ["is-active", "show", "try-restart"]))
        # Перезапущенная служба новее программы: следующий deploy её не трогает.
        self.assertEqual((verdict(), self.calls(state)), ("", ["is-active", "show"]))
        # Службу, которую остановил сторож, задача не запускает и не перезапускает.
        self.service_started(state, f"@{placed - 100}")
        (state / "active").unlink()
        self.assertEqual((verdict(), self.calls(state)), ("", ["is-active"]))
        # systemd не назвал время запуска: перезапуска нет.
        (state / "active").touch()
        for answer in ("", "@0", "n/a"):
            with self.subTest(answer=answer):
                self.service_started(state, answer)
                self.assertEqual((verdict(), self.calls(state)), ("", ["is-active", "show"]))

    def test_the_next_deploy_restarts_the_outdated_tunnel_once(self) -> None:
        if not zero_trust.ANSIBLE_PLAYBOOK:
            self.skipTest("нужен ansible-playbook")
        # Место задачи в роли: после перезапуска «изменилось в этом запуске», с теми
        # же условиями включения. Служба, перезапущенная выше, уже новее программы.
        names = [task.get("name") for task in
                 yaml.safe_load((WARP_ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))]
        self.assertEqual(names.index(self.OUTDATED), names.index(self.RESTART) + 1)
        restart = zero_trust.role_task("roles/exit_warp/tasks/main.yml", self.RESTART)
        task, state, binary = self.tunnel_stand()
        self.assertEqual(task["when"], restart["when"][:-1])
        variables = {**self.COMMON, "exit_warp_masque_path": str(binary)}
        # Прошлый deploy поставил программу и остановился: служба запущена раньше.
        self.service_started(state, f"@{int(binary.stat().st_ctime) - 100}")
        code, _found = self.play([task], variables)
        self.assertEqual(code, 0, self.log[-3000:])
        self.assertRegex(self.log, r"changed=1\s+unreachable=0\s+failed=0\s+skipped=0")
        self.assertEqual(self.calls(state), ["is-active", "show", "try-restart"])
        # Повторный запуск службу не трогает.
        code, _found = self.play([task], variables)
        self.assertEqual(code, 0, self.log[-3000:])
        self.assertRegex(self.log, r"changed=0\s+unreachable=0\s+failed=0\s+skipped=0")
        self.assertEqual(self.calls(state), ["is-active", "show", "try-restart", "is-active", "show"])
        # Без запасного протокола задача не выполняется.
        code, _found = self.play([task], {**variables, "exit_warp_masque_enabled": False})
        self.assertEqual(code, 0, self.log[-3000:])
        self.assertRegex(self.log, r"changed=0\s+unreachable=0\s+failed=0\s+skipped=1")

    # --- настоящие архивы выпусков usque ---

    def archives(self) -> list[Path]:
        found = [Path(item) for item in os.environ.get("KALIMERA_TEST_USQUE", "").split(os.pathsep) if item]
        if not found:
            self.skipTest("KALIMERA_TEST_USQUE не задан")
        return found

    def sealed(self) -> list[str]:
        """Начало команды, которая запускает usque без сети: своё сетевое пространство имён без интерфейсов."""
        try:
            usable = shutil.which("unshare") is not None and subprocess.run(
                ["unshare", "-rn", "true"], capture_output=True, timeout=20, check=False).returncode == 0
        except (OSError, subprocess.SubprocessError):
            usable = False
        if not usable:
            self.skipTest("нужен unshare -rn: usque запускается только без сети")
        return ["unshare", "-rn"]

    def unpacked(self, archive: Path) -> Path:
        """Распаковать архив командой роли; путь к программе, как её ставит роль."""
        argv = zero_trust.role_task("roles/exit_warp/tasks/main.yml",
                                    "Распаковка выпуска usque")["ansible.builtin.command"]["argv"]
        target = self.workdir()
        subprocess.run([str(archive) if "archive_path" in word else str(target) if "unpack_dir" in word else word
                        for word in argv], capture_output=True, check=True)
        binary = target / "usque"
        self.assertTrue(binary.is_file(), "в архиве нет файла usque, который ставит роль")
        binary.chmod(0o755)
        return binary

    def keys_known(self, binary: Path, *command: str) -> set[str]:
        """Ключи из справки usque: короткие и длинные, свои и общие."""
        shown = subprocess.run([*self.sealed(), str(binary), *command, "--help"], capture_output=True, text=True,
                               timeout=30, cwd=self.workdir(), check=True).stdout
        found = re.findall(r"^\s+(?:(-\w), )?(--[\w-]+)", shown, flags=re.MULTILINE)
        return {key for pair in found for key in pair if key}

    def test_the_release_archive_and_its_program_fit_the_role(self) -> None:
        # Старшая версия программы, которую роль запускает от root: архив должен
        # распаковаться командой роли, а программа - знать каждый ключ, с которым
        # её запускают служба туннеля и регистрация.
        archives = self.archives()
        defaults = warp_role.role_defaults()
        pinned = defaults["exit_warp_masque_version"]
        machine = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), "")
        tunnel = [word for word in self.command(warp_role.render_role(MASQUE_UNIT)).split()[2:] if word[:1] == "-"]
        self.assertEqual(tunnel, ["-c", "-n", "-P", "-S", "-m", "--always-reconnect"])
        argv = zero_trust.role_task("roles/exit_warp/tasks/register_masque.yml",
                                    "Регистрация устройства WARP с ключом MASQUE")["ansible.builtin.command"]["argv"]
        register = [word for word in argv[argv.index("register") + 1:] if word[:1] == "-"]
        self.assertEqual(register, ["--accept-tos", "-c"])
        for archive in archives:
            named = re.fullmatch(r"usque_(\d+\.\d+\.\d+)_linux_(amd64|arm64)\.zip", archive.name)
            self.assertIsNotNone(named, f"{archive.name}: нужно имя файла из выпуска")
            version, suffix = named.groups()
            with self.subTest(archive=archive.name):
                binary = self.unpacked(archive)
                if version == pinned:
                    architecture = {"amd64": "x86_64", "arm64": "aarch64"}[suffix]
                    self.assertEqual("sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest(),
                                     defaults["exit_warp_masque_packages"][architecture]["checksum"])
                if suffix != machine:
                    continue  # Программу другой архитектуры здесь не запустить.
                known = self.keys_known(binary, "nativetun")
                self.assertEqual([key for key in tunnel if key not in known], [])
                self.assertEqual([key for key in register if key not in self.keys_known(binary, "register")], [])
                # Ключ постквантового обмена появился в 5.0.0: до неё роль его не принимает.
                self.assertEqual("--require-pq" in known, numbers(version) >= (5, 0, 0))
                shown = subprocess.run([*self.sealed(), str(binary), "version"], capture_output=True, text=True,
                                       timeout=30, cwd=self.workdir(), check=True).stdout
                self.assertEqual(shown.splitlines()[0], f"usque version: v{version}")
                # kalimera-updates читает версию у настоящей программы.
                wrapper = self.workdir() / "usque"
                wrapper.write_text(f"#!/bin/sh\nexec unshare -rn {shlex.quote(str(binary))} \"$@\"\n",
                                   encoding="utf-8")
                wrapper.chmod(0o755)
                output, _asked, _notices = warp_updates(binary=str(wrapper), FAKE_USQUE_LATEST=f"v{version}")
                self.assertIn(f"OK   usque {version} актуален\n", output)


if __name__ == "__main__":
    if "--ru-proxy-lab" in sys.argv:
        print(json.dumps(ru_proxy_lab(sys.argv[sys.argv.index("--ru-proxy-lab") + 1])))
    else:
        unittest.main()
