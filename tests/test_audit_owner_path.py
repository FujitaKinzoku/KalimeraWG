"""Решения владельца по аудиту 2026-12-22: переключатель путей до EXIT.

PATH-03. Минута молчания пути переводила туннель на запасной транспорт и тогда,
когда TLS помочь не мог, а путь с трафиком возвращался на прямой только в
назначенный час.

Здесь ENTRY и EXIT работают в одних часах: решения принимают сами программы -
переключатель путей на ENTRY и сторож транспорта на каждом EXIT, - а сеть между
ними задаётся таблицами.
"""

from __future__ import annotations

import calendar
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

from test_cold_standby import ColdMixin
from test_path_diagnosis import PORT, PRIMARY_ADDRESS, STANDBY_ADDRESS
from test_standby_exit import PRIMARY, STANDBY, selector
from test_transport_guard import FakeServer, guard
from test_transport_selector import TransportCase, path_document

ROOT = Path(__file__).parents[1]
SELECTOR_ROLE = ROOT / "roles" / "entry_exit_path"
GUARD_ROLE = ROOT / "roles" / "transit_tls"
THIRD = selector.THIRD
THIRD_ADDRESS = "198.51.100.3"
ADDRESSES = {PRIMARY: PRIMARY_ADDRESS, STANDBY: STANDBY_ADDRESS, THIRD: THIRD_ADDRESS}
EARLY = "проверка прямого транспорта: на другом сервере он снова работает"


class WorldCase(ColdMixin, TransportCase):
    """ENTRY и EXIT в одних часах: переключатель путей и сторожа транспорта.

    Прежние наборы подменяют EXIT таблицей «какой транспорт проходит»: путь
    отвечает сразу, как только ENTRY выбрал проходящий транспорт. Здесь на
    каждом EXIT работает сама программа сторожа на подставном межсетевом экране:
    транспорт открывается, только когда ENTRY в него стучится, а открытый молчит.
    Сеть задают три таблицы: есть ли связь у ENTRY, доступен ли сервер и какой
    транспорт до него проходит (passes).
    """

    NAMES: tuple[str, ...] = (PRIMARY, STANDBY)
    COLD = False
    SETTINGS: dict = {}

    def setUp(self) -> None:
        super().setUp()
        if THIRD in self.NAMES:
            self.document["paths"].append(path_document("third", "третий EXIT", "awg5", 79, THIRD_ADDRESS))
        for item in self.document["paths"]:
            item.update(server_address=ADDRESSES[item["name"]], keepalive=25)
        self.document.update(
            liveness_port=PORT,
            source_port_range=[21000, 32000],
            episodes_file=str(self.dir / "lib" / "episodes.json"),
            # Как в настройках роли: час плановой проверки пути с трафиком.
            transport_retest_hour_utc=1,
        )
        if self.COLD:
            self.document.update(
                cold_standby=True, cold_heartbeat_seconds=[180, 540], cold_check_seconds=[7200, 21600]
            )
        self.document.update(self.SETTINGS)
        self.cfg = selector.Config(self.document)
        self.assertEqual(self.cfg.problems, [])
        for name in self.NAMES:
            self.passes[(name, "awg")] = self.passes[(name, "tls")] = True
            self.reach[name] = 3
            self.slow[name] = 0
        self.install_cold()
        for name in self.NAMES:
            self.handshake[name] = None
        # Сеть: связь у ENTRY, доступен ли сервер и отвечает ли порт проверки адреса.
        self.entry_up = True
        self.server_up = {name: True for name in self.NAMES}
        self.liveness = {name: True for name in self.NAMES}
        # Проверка туннеля не увидела связь, которая вернулась секундой позже.
        self.blind = False
        # Что ENTRY на самом деле применил к туннелю пути: транспорт или пусто,
        # если туннель закрыт. И что из отправленного за прошедшие 10 с EXIT принял.
        self.sent = {name: "awg" for name in self.NAMES}
        self.during = dict(self.sent)
        self.accepted = {name: True for name in self.NAMES}
        self.trace: list[dict] = []

        def ensure_transport(_cfg, path: str, transport: str) -> None:
            self.sent[path] = transport
            self.applied.append((path, transport))

        def probe_path(_cfg, name: str) -> list[float | None]:
            self.probed.append(name)
            return [0.05] * 3 if self.answers_now(name) else [None] * 3

        self.guard_log: list[str] = []
        self.serving: FakeServer | None = None
        for module, name, replacement in (
            (selector, "ensure_transport", ensure_transport),
            (selector, "probe_path", probe_path),
            (guard, "run", lambda argv, timeout=30: self.serving.run(argv, timeout)),
            (guard, "log", self.guard_log.append),
        ):
            patcher = mock.patch.object(module, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        defaults = yaml.safe_load((GUARD_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.servers = {name: FakeServer() for name in self.NAMES}
        self.guards = {
            name: guard.Config(
                {
                    "peer_ipv4": "192.0.2.10",
                    "wan_interface": "eth0",
                    "awg_interface": "awg3",
                    "transports": [
                        {"name": "awg", "label": "AmneziaWG по UDP", "proto": "udp", "port": 443},
                        {"name": "tls", "label": "TLS по TCP", "proto": "tcp", "port": 443,
                         "service": "kalimera-transit-tls.service"},
                    ],
                    # Сроки сторожа - из настроек роли; серверы загружены давно.
                    "idle_seconds": defaults["transport_guard_idle_seconds"],
                    "knock_packets": defaults["transport_guard_knock_packets"],
                    "knock_fresh_seconds": defaults["transport_guard_knock_fresh_seconds"],
                    "boot_grace_seconds": 0,
                    "state_dir": str(self.dir / "exit" / name / "run"),
                    "active_file": str(self.dir / "exit" / name / "lib" / "active"),
                }
            )
            for name in self.NAMES
        }
        # Полдень по UTC: до часа плановой проверки (01:00) тринадцать часов.
        self.now = calendar.timegm((2026, 11, 27, 12, 0, 0))
        for name in self.NAMES:
            self.serving = self.servers[name]
            guard.tick(self.guards[name], self.now)

    # --- сеть и EXIT ---

    def reaches(self, name: str, transport: str) -> bool:
        """Доходят ли пакеты ENTRY этим транспортом до сервера пути."""
        return bool(transport) and self.entry_up and self.server_up[name] and self.passes[(name, transport)]

    def exit_accepts(self, name: str, transport: str, count: int) -> bool:
        """Пакеты ENTRY на порт транспорта: принял ли их EXIT; закрытый порт считает стук."""
        proto = "udp" if transport == "awg" else "tcp"
        return self.servers[name].packets_from_entry(proto, 443, count) == "ACCEPT"

    def answers_now(self, name: str) -> bool:
        """Ответит ли путь на проверку туннеля прямо сейчас."""
        transport = self.sent[name]
        if self.blind or not self.reaches(name, transport):
            return False
        if transport == self.during.get(name):
            # Туннель работает, если EXIT принимал его пакеты последние 10 с.
            return self.accepted[name]
        # Туннель только что открыт: отвечает, если его транспорт открыт на EXIT.
        return self.exit_accepts(name, transport, 0)

    def opened(self, name: str) -> str:
        """Какой транспорт сейчас открыт на EXIT этого пути."""
        return guard.read_state(self.guards[name], self.now)["active"]

    def step(self, seconds: int = 10, blind: bool = False) -> dict:
        self.now += seconds
        self.during = dict(self.sent)
        for name in self.cfg.names:
            transport = self.during[name]
            accepted = self.reaches(name, transport) and self.exit_accepts(name, transport, 3)
            if accepted:
                self.servers[name].tunnel_traffic()
            self.accepted[name] = accepted
            self.serving = self.servers[name]
            guard.tick(self.guards[name], self.now)
            alive = self.server_up[name] and self.liveness[name]
            self.answers[(None, ADDRESSES[name])] = "refused" if alive and self.entry_up else "silent"
            for other in self.cfg.others(name):
                self.answers[(self.cfg.interface(other), ADDRESSES[name])] = "refused" if alive else "silent"
        self.blind = blind
        try:
            state = selector.tick(self.cfg, self.now)
        finally:
            self.blind = False
        self.trace.append(
            {
                "now": self.now,
                "active": state["active"],
                "transport": {name: state["paths"][name]["transport"] for name in self.cfg.names},
                "ok": {name: int(state["paths"][name]["fail"]) == 0 for name in self.cfg.names},
            }
        )
        return state

    # --- вопросы к ходу событий ---

    def entry(self, name: str = PRIMARY) -> dict:
        return selector.read_state(self.cfg)["paths"][name]

    @staticmethod
    def works(transport: str, *names: str):
        """Условие для until: названные пути идут этим транспортом и уже ответили на нём."""

        def condition(state: dict) -> bool:
            return all(
                state["paths"][name]["transport"] == transport
                and bool(state["paths"][name]["transport_ok"])
                and int(state["paths"][name]["fail"]) == 0
                for name in names
            )

        return condition

    def outage(self, seconds: int) -> None:
        """У ENTRY нет связи столько секунд: молчат и туннели, и адреса серверов."""
        self.entry_up = False
        self.steps(seconds // 10)
        self.entry_up = True

    def transports_seen(self, name: str, since: int = 0) -> list[str]:
        """Транспорты пути по порядку смены, начиная с момента since."""
        seen: list[str] = []
        for row in self.trace:
            if row["now"] >= since and (not seen or seen[-1] != row["transport"][name]):
                seen.append(row["transport"][name])
        return seen

    def silence(self, name: str, since: int) -> int:
        """Сколько секунд подряд путь не отвечал, начиная с момента since."""
        longest = current = 0
        for row in self.trace:
            if row["now"] < since:
                continue
            current = 0 if row["ok"][name] else current + 10
            longest = max(longest, current)
        return longest

    def early_checks(self) -> list[str]:
        return [message for message in self.messages if EARLY in message]

    def traffic_breaks(self, since: int) -> list[tuple[str, int]]:
        """Перерывы связи у пути с трафиком после момента since: час и минута конца по
        UTC и длительность в секундах."""
        breaks: list[tuple[str, int]] = []
        current = 0
        for row in self.trace:
            if row["now"] < since:
                continue
            if not row["ok"][row["active"]]:
                current += 10
            elif current:
                breaks.append((time.strftime("%H:%M", time.gmtime(row["now"])), current))
                current = 0
        return breaks

    def until_utc(self, hour: int, minute: int = 0) -> None:
        """Шагать до названного времени суток по UTC."""
        while (time.gmtime(self.now).tm_hour, time.gmtime(self.now).tm_min) != (hour, minute):
            self.step()

    def all_direct(self) -> None:
        for name in self.cfg.names:
            self.assertEqual(self.transport(name), "awg", name)
            self.assertEqual(self.opened(name), "awg", f"сторож на EXIT пути {name}")


class Path03SilentAddressKeepsTheDirectTransport(WorldCase):
    """PATH-03. Минута молчания пути уводила туннель в TLS, хотя TLS помочь не мог.

    Запасной транспорт ведёт на тот же адрес сервера. Единственным условием
    смены было «путь не отвечает 60 секунд». Сбой сети ENTRY или хостера EXIT на
    одну-три минуты переводил пути в TLS; когда связь возвращалась, ENTRY стучался
    в TLS, сторож на EXIT шёл за стуком, и каскад оставался на запасном
    транспорте, хотя UDP никто не закрывал.
    """

    def test_entry_outages_up_to_four_minutes_leave_the_cascade_on_the_direct_transport(self) -> None:
        self.steps(6)
        for seconds in (70, 90, 120, 180, 210, 240):
            with self.subTest(outage=seconds):
                started = self.now
                self.outage(seconds)
                state = self.steps(3)
                # Связь вернулась: оба пути отвечают сразу, прямым транспортом.
                for name in (PRIMARY, STANDBY):
                    self.assertEqual(state["paths"][name]["fail"], 0, name)
                self.assertLessEqual(self.silence(PRIMARY, started), seconds)
                self.all_direct()
                self.steps(30)
        for name in (PRIMARY, STANDBY):
            self.assertEqual(self.transports_seen(name), ["awg"], "путь ни разу не уходил с прямого")
        self.assertEqual(self.routes, [], "уходить было некуда, трафик остался на основном пути")
        self.assertEqual([notice for notice in self.notices if "транспорт туннеля" in notice], [])
        self.assertEqual(self.guard_log, [], "сторожа на EXIT ничего не переключали")

    def test_journal_says_why_the_tunnel_stays_on_the_direct_transport(self) -> None:
        self.steps(6)
        self.outage(120)
        told = [message for message in self.messages if "не отвечает и адрес сервера" in message]
        # По одной строке на путь за отказ, а не на каждой проверке.
        self.assertEqual(len(told), 2)
        self.assertIn("основной EXIT: вместе с туннелем не отвечает и адрес сервера", told[0])
        self.assertIn("туннель остаётся на прямом до 5 мин без ответа", told[0])

    def test_status_says_what_the_selector_is_waiting_for(self) -> None:
        self.steps(6)
        self.entry_up = False
        state = self.steps(9)
        text = "\n".join(selector.status_lines(self.cfg, state, "auto", self.now))
        self.assertIn(
            "  транспорт: прямой; адрес сервера тоже молчит, запасной транспорт ведёт на тот же "
            "адрес и пробуется через 3 мин",
            text,
        )
        # На экране строка переносится под свой столбец, а не обрезается.
        for width in (99, 60):
            ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=width)
            lines = selector.status_screen(self.cfg, state, "auto", self.now, ui)
            self.assertTrue(all(len(line) <= width for line in lines), (width, max(lines, key=len)))
            self.assertIn("адрес сервера тоже молчит, запасной транспорт", " ".join("\n".join(lines).split()))
        self.entry_up = True
        state = self.steps(2)
        text = "\n".join(selector.status_lines(self.cfg, state, "auto", self.now))
        self.assertIn("  транспорт: прямой\n", text + "\n")
        self.assertNotIn("адрес сервера тоже молчит", text)

    def test_outage_of_one_hoster_does_not_park_its_path_on_tls(self) -> None:
        self.steps(6)
        self.server_up[STANDBY] = False
        self.steps(15)
        self.assertEqual(self.transport(STANDBY), "awg")
        self.server_up[STANDBY] = True
        state = self.steps(3)
        self.assertEqual(state["paths"][STANDBY]["fail"], 0)
        self.assertEqual(self.transports_seen(STANDBY), ["awg"])
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.silence(PRIMARY, 0), 0, "путь с трафиком сбоя не заметил")

    def test_traffic_returns_in_fifteen_minutes_after_an_outage_of_its_hoster(self) -> None:
        # Сеть хостера основного EXIT пропала на две с половиной минуты. Раньше
        # путь за это время уходил в TLS и оставался в нём до своей проверки
        # через полчаса: трафик возвращался с резерва не через 15 минут, а
        # примерно через 45.
        self.steps(6)
        self.server_up[PRIMARY] = False
        self.assertEqual(self.until(lambda state: state["active"] == STANDBY), 30)
        self.steps(12)
        self.server_up[PRIMARY] = True
        recovered = self.now
        self.until(lambda state: state["active"] == PRIMARY, limit=200)
        self.assertLessEqual(self.now - recovered, 900 + 20)
        self.assertEqual(self.transports_seen(PRIMARY), ["awg"])
        self.assertEqual(self.opened(PRIMARY), "awg")
        self.assertEqual(self.routes, ["awg4", "awg3"])

    def test_link_that_returns_in_the_very_check_of_the_decision_changes_nothing(self) -> None:
        # Туннель проверяется раньше адреса сервера. Связь вернулась между ними:
        # туннель «не отвечает», адрес уже отвечает. По одному этому ответу путь
        # ушёл бы в TLS в ту самую секунду, когда сбой кончился.
        for failed_probes in (6, 9, 15):
            with self.subTest(failed_probes=failed_probes):
                self.steps(6)
                self.entry_up = False
                self.steps(failed_probes)
                self.entry_up = True
                state = self.step(blind=True)
                self.assertGreater(state["paths"][PRIMARY]["fail"], 0)
                self.assertEqual(self.transport(PRIMARY), "awg")
                state = self.step()
                self.assertEqual(state["paths"][PRIMARY]["fail"], 0)
                self.all_direct()
                self.steps(30)
        self.assertEqual(self.transports_seen(PRIMARY), ["awg"])

    def test_blocked_udp_with_an_answering_address_moves_into_tls_as_before(self) -> None:
        self.steps(6)
        blocked = self.now
        self.passes[(PRIMARY, "awg")] = False
        # Трафик уходит на резерв за три проверки, туннель в TLS - через минуту
        # после первой неудачной: адрес сервера отвечает, не проходит сам туннель.
        self.assertEqual(self.until(lambda state: state["active"] == STANDBY), 30)
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        self.assertEqual(self.now - blocked, 70)
        self.assertIn("основной EXIT: транспорт туннеля прямой → внутри TLS", self.notices[-1])
        # Сторож на EXIT открывает TLS, когда прямой молчит 75 секунд.
        took = self.until(lambda state: state["paths"][PRIMARY]["fail"] == 0)
        self.assertLessEqual(self.now - blocked, 70 + 40)
        self.assertGreater(took, 0)
        self.assertEqual(self.opened(PRIMARY), "tls")
        self.assertEqual(self.opened(STANDBY), "awg")

    def test_udp_blocked_to_every_exit_still_takes_a_minute(self) -> None:
        self.steps(6)
        blocked = self.now
        self.passes[(PRIMARY, "awg")] = self.passes[(STANDBY, "awg")] = False
        self.until(lambda state: all(
            state["paths"][name]["transport"] == "tls" and state["paths"][name]["fail"] == 0
            for name in (PRIMARY, STANDBY)
        ))
        self.assertLessEqual(self.now - blocked, 70 + 40)
        self.assertEqual(self.transports_seen(PRIMARY), ["awg", "tls"])

    def test_long_outage_still_tries_the_fallback_transport(self) -> None:
        self.steps(6)
        self.entry_up = False
        self.step()
        failed = self.now
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        # Пять минут от первой неудачной проверки, а не одна.
        self.assertEqual(self.now - failed, 300)
        self.assertEqual(self.transport(STANDBY), "tls")
        self.steps(4)
        # Связь вернулась, пока ENTRY стучится в TLS: сторож идёт за стуком.
        self.entry_up = True
        self.until(lambda state: state["paths"][PRIMARY]["fail"] == 0)
        self.assertEqual(self.opened(PRIMARY), "tls")

    def test_only_tcp_443_passes_and_the_cascade_still_finds_tls(self) -> None:
        # Белый список: до серверов проходит только порт запасного транспорта.
        # Порт проверки адреса молчит так же, как при сбое сети, поэтому срок
        # конечен: после него туннель пробует TLS и находит его.
        self.steps(6)
        blocked = self.now
        for name in (PRIMARY, STANDBY):
            self.passes[(name, "awg")] = False
            self.liveness[name] = False
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        self.assertEqual(self.now - blocked, 10 + 300)
        self.until(lambda state: state["paths"][PRIMARY]["fail"] == 0)
        self.assertLessEqual(self.now - blocked, 10 + 300 + 40)
        self.assertEqual(self.opened(PRIMARY), "tls")

    def test_address_that_answers_again_gets_a_minute_before_tls(self) -> None:
        # Сеть вернулась, а UDP теперь закрыт: адрес отвечает, туннель - нет.
        # Запасной транспорт пробуется через минуту после последнего молчания
        # адреса, а не сразу и не через пять минут.
        self.steps(6)
        self.entry_up = False
        self.steps(10)
        self.passes[(PRIMARY, "awg")] = self.passes[(STANDBY, "awg")] = False
        self.entry_up = True
        returned = self.now
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        self.assertEqual(self.now - returned, 60)

    def test_silence_of_the_address_counts_from_the_second_check_in_a_row(self) -> None:
        self.steps(6)
        self.entry_up = False
        # Адрес спрашивается с 30-й секунды отказа; первая молчащая проверка -
        # ещё не молчание: так выглядят и два потерянных подряд пакета.
        self.steps(4)
        self.assertEqual(self.entry()["address_miss_at"], self.now)
        self.assertEqual(self.entry()["address_silent_at"], 0)
        self.assertEqual([m for m in self.messages if "не отвечает и адрес сервера" in m], [])
        self.step()
        self.assertEqual(self.entry()["address_silent_at"], self.now)
        self.assertEqual(len([m for m in self.messages if "не отвечает и адрес сервера" in m]), 2)
        # К решению на 60-й секунде молчание уже записано: путь остаётся на прямом.
        state = self.steps(4)
        self.assertEqual(self.transport(PRIMARY), "awg")
        self.assertGreater(selector.direct_hold_left(self.cfg, state, PRIMARY, self.now), 0)

    def lossy_address_check(self, silent) -> int:
        """UDP закрыт обоим серверам, порт проверки адреса молчит по правилу silent(номер
        проверки); вернуть, через сколько секунд основной путь ушёл в TLS."""
        self.steps(6)
        blocked = self.now
        self.passes[(PRIMARY, "awg")] = self.passes[(STANDBY, "awg")] = False
        for index in range(60):
            for name in (PRIMARY, STANDBY):
                self.liveness[name] = not silent(index)
            if self.step()["paths"][PRIMARY]["transport"] == "tls":
                break
        return self.now - blocked

    def test_single_silent_checks_on_a_lossy_line_do_not_delay_tls(self) -> None:
        # Адрес отвечает на двух проверках из трёх: не проходит сам туннель, и
        # запасной транспорт пробуется через минуту. Одно молчание из шести
        # проверок не оставляет путь на прямом ещё на минуту, и так до пяти.
        self.assertEqual(self.lossy_address_check(lambda index: index % 3 == 1), 70)
        self.assertEqual([m for m in self.messages if "не отвечает и адрес сервера" in m], [])
        self.until(lambda state: state["paths"][PRIMARY]["fail"] == 0, limit=10)
        self.assertEqual(self.opened(PRIMARY), "tls")

    def test_silent_check_at_the_moment_of_the_decision_delays_it_by_one_check(self) -> None:
        # Молчание пришлось на ту самую проверку, где решается смена транспорта:
        # одно молчание - ещё не молчание адреса, но и не ответ. Решение ждёт
        # следующей проверки, а не минуту и не пять.
        self.assertEqual(self.lossy_address_check(lambda index: index % 3 == 0), 70 + 10)
        self.assertEqual([m for m in self.messages if "не отвечает и адрес сервера" in m], [])

    def test_address_first_asked_after_a_deploy_is_asked_twice_before_the_tunnel_moves(self) -> None:
        # Во время deploy адрес не спрашивается. Deploy кончился, путь молчит уже
        # дольше минуты: первая проверка адреса молчит - путь остаётся на прямом
        # до второй, а не уходит на запасной транспорт по одной проверке туннеля.
        self.steps(6)
        self.entry_up = False
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            self.steps(9)
        self.assertEqual(self.entry()["address_miss_at"], 0)
        self.step()
        self.assertEqual(self.transport(PRIMARY), "awg")
        self.assertEqual((self.entry()["address_miss_at"], self.entry()["address_silent_at"]), (self.now, 0))
        self.step()
        self.assertEqual(self.transport(PRIMARY), "awg")
        self.assertEqual(self.entry()["address_silent_at"], self.now)
        self.entry_up = True
        state = self.steps(2)
        self.assertEqual(state["paths"][PRIMARY]["fail"], 0)
        self.all_direct()

    def test_address_that_is_mostly_silent_still_keeps_the_direct_transport(self) -> None:
        # Молчат две проверки из трёх, подряд: адрес скорее недоступен, чем
        # доступен, и путь остаётся на прямом весь срок.
        self.assertEqual(self.lossy_address_check(lambda index: index % 3 != 2), 10 + 300)

    def test_port_that_never_answered_proves_nothing_and_changes_nothing(self) -> None:
        # Порт проверки адреса закрыт у хостера с самого начала: его молчание при
        # отказе ничего не значит, и транспорт меняется через минуту, как раньше.
        for name in (PRIMARY, STANDBY):
            self.liveness[name] = False
        self.steps(6)
        self.assertEqual(self.entry()["direct_ok_at"], 0)
        self.entry_up = False
        self.step()
        failed = self.now
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        self.assertEqual(self.now - failed, 60)

    def test_address_is_not_asked_during_a_deploy(self) -> None:
        self.steps(6)
        self.probes.clear()
        self.entry_up = False
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            self.steps(12)
        self.assertEqual(self.probes, [], "во время deploy адрес сервера не спрашивается")
        self.assertEqual(self.transport(PRIMARY), "awg")

    def test_server_under_planned_works_is_not_asked_about(self) -> None:
        # Сервер под работами молчит намеренно: о транспорте по этому молчанию не
        # судят, и адрес его ради транспорта не спрашивается.
        self.steps(6)
        selector.write_works(self.cfg, STANDBY, self.now + 3600)
        self.server_up[STANDBY] = False
        self.probes.clear()
        self.steps(12)
        self.assertEqual([probe for probe in self.probes if probe[1] == STANDBY_ADDRESS], [])
        self.assertEqual(self.transport(STANDBY), "awg")


class Path03PreviousRuleIsReachable(WorldCase):
    """PATH-03. Прежнее правило остаётся доступным: срок 60 секунд и ранняя проверка 0."""

    SETTINGS = {"transport_unreachable_seconds": 60, "transport_early_retest_seconds": 0}

    def test_sixty_seconds_mean_no_address_check_at_all(self) -> None:
        self.steps(6)
        self.probes.clear()
        self.entry_up = False
        self.step()
        failed = self.now
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        self.assertEqual(self.now - failed, 60)
        self.assertEqual(self.probes, [], "адрес сервера перед сменой транспорта не спрашивается")

    def test_without_the_early_check_the_traffic_moves_as_before(self) -> None:
        self.steps(6)
        self.outage(120)
        self.until(lambda state: all(
            state["paths"][name]["transport"] == "tls" and state["paths"][name]["fail"] == 0
            for name in (PRIMARY, STANDBY)
        ))
        # Резерв вернулся на прямой через полчаса; трафик уходит на него через
        # 15 минут устойчивых ответов, как раньше.
        self.until(lambda state: state["active"] == STANDBY, limit=400)
        self.assertEqual(
            selector.read_state(self.cfg)["last_switch"]["reason"],
            "основной путь работает через запасной транспорт",
        )
        self.assertEqual(self.early_checks(), [])


class Path03RestingPathKeepsItsCheckWindow(WorldCase):
    """PATH-03. Проверка туннеля холодного резерва по-прежнему заканчивается на прямом.

    Окно проверки рассчитано на попытку на каждом транспорте и возврат на первый.
    С полным сроком ожидания запасной транспорт не получал бы своей попытки, путь
    заканчивал бы окно на нём, и проверка вернувшегося сервера начиналась бы с TLS.
    """

    COLD = True

    def check_now(self) -> None:
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY]["check_now"] = True
        selector.write_state(self.cfg, state)

    def test_dead_resting_server_is_tried_on_both_transports_and_left_on_the_direct_one(self) -> None:
        self.steps(30)
        self.assertTrue(self.entry(STANDBY)["cold"])
        self.assertGreater(self.entry(STANDBY)["direct_ok_at"], 0)
        self.server_up[STANDBY] = False
        self.check_now()
        self.step()
        opened = self.now
        self.assertFalse(self.entry(STANDBY)["cold"])
        self.until(lambda state: state["paths"][STANDBY]["cold"])
        self.assertEqual(self.now - opened, 360, "окно проверки прежнее")
        self.assertEqual(self.transports_seen(STANDBY, opened), ["awg", "tls", "awg"])
        moved = next(row["now"] for row in self.trace if row["transport"][STANDBY] == "tls")
        # Адрес сервера молчит: на прямом - одна попытка (150 с), а не минута.
        self.assertEqual(moved - opened, 150)
        self.assertEqual(self.entry(STANDBY)["check_failures"], 1)
        # Сервер вернулся: проверка начинается с прямого транспорта и проходит сразу.
        self.server_up[STANDBY] = True
        self.check_now()
        state = self.step()
        self.assertEqual(state["paths"][STANDBY]["fail"], 0)
        self.assertEqual(self.transport(STANDBY), "awg")
        self.assertEqual(self.opened(STANDBY), "awg")
        self.assertEqual(self.silence(PRIMARY, 0), 0)


class Path03EarlyRetestOfThePathWithTraffic(WorldCase):
    """PATH-03. Путь с трафиком возвращался на прямой транспорт только в 01:00 UTC.

    После сбоя, который увёл в TLS все пути, каскад оставался на запасном
    транспорте до ночи. С резервом выходило около часа на TLS и два лишних
    перехода: резерв возвращался на прямой через полчаса, ещё через 15 минут
    трафик уходил на него и потом обратно.

    Ранняя проверка прерывает связь днём, поэтому по умолчанию выключена: здесь
    она включена настройкой, как это делает владелец каскада.
    """

    SETTINGS = {"transport_early_retest_seconds": 300}

    def common_loss(self) -> int:
        """Долгий сбой сети ENTRY: оба пути в TLS; вернуть момент ухода с прямого."""
        self.steps(6)
        self.entry_up = False
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        lost = self.now
        self.steps(4)
        self.entry_up = True
        self.until(lambda state: all(
            state["paths"][name]["transport"] == "tls" and state["paths"][name]["fail"] == 0
            for name in (PRIMARY, STANDBY)
        ))
        self.assertEqual(selector.read_state(self.cfg)["active"], PRIMARY)
        return lost

    def test_direct_transport_comes_back_early_and_without_a_change_of_the_path(self) -> None:
        lost = self.common_loss()
        self.notices.clear()
        # Резерв проверяет прямой через полчаса и возвращается на него.
        self.until(self.works("awg", STANDBY), limit=400)
        witness = self.now
        state = selector.read_state(self.cfg)
        note = (
            "прямой проверится через 5 мин: на другом сервере (резервный EXIT) он снова "
            "работает; связь на время проверки прервётся"
        )
        # Проверка прервёт связь: статус, экран и cascade-check называют её заранее.
        self.assertIn(note, "\n".join(selector.status_lines(self.cfg, state, "auto", self.now)))
        self.assertIn(
            ("WARN", f"основной EXIT: туннель идёт запасным транспортом (внутри TLS); {note}"),
            selector.report_rows(self.cfg, state, "auto", self.now),
        )
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=60)
        lines = selector.status_screen(self.cfg, state, "auto", self.now, ui)
        self.assertTrue(all(len(line) <= 60 for line in lines), max(lines, key=len))
        self.assertIn("связь на время проверки прервётся", " ".join("\n".join(lines).split()))
        # Пять минут устойчивых ответов резерва - и путь с трафиком проверяет прямой.
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "awg", limit=60)
        started = self.now
        self.assertEqual(started - witness, 300)
        self.until(self.works("awg", PRIMARY), limit=30)
        # Перерыв - время, за которое сторож на EXIT открывает прямой транспорт.
        self.assertLessEqual(self.silence(PRIMARY, started), 110)
        self.assertLess(self.now - lost, 45 * 60)
        self.all_direct()
        state = self.steps(120)
        # Трафик всё это время шёл через основной путь: ни одного перехода.
        self.assertEqual(self.routes, [])
        self.assertIsNone(state["last_switch"])
        self.assertEqual({row["active"] for row in self.trace}, {PRIMARY})
        self.assertEqual(len(self.early_checks()), 1)
        self.assertEqual(self.notices, [], "о плановых проверках не сообщается")
        self.assertEqual(self.transports_seen(PRIMARY, started), ["awg"])
        self.assertEqual(self.transports_seen(STANDBY, witness), ["awg"])

    def test_nothing_is_tried_while_the_direct_transport_stays_blocked(self) -> None:
        self.steps(6)
        self.passes[(PRIMARY, "awg")] = self.passes[(STANDBY, "awg")] = False
        self.until(lambda state: all(
            state["paths"][name]["transport"] == "tls" and state["paths"][name]["fail"] == 0
            for name in (PRIMARY, STANDBY)
        ))
        self.until(lambda state: state["active"] == PRIMARY, limit=200)
        settled = self.now
        # Три часа: резерв каждые полчаса пробует прямой и возвращается в TLS.
        self.steps(3 * 360)
        self.assertGreater(len(self.transports_seen(STANDBY, settled)), 6)
        self.assertEqual(self.transports_seen(PRIMARY, settled), ["tls"])
        self.assertEqual(self.silence(PRIMARY, settled), 0, "путь с трафиком не прерывался")
        self.assertEqual(self.early_checks(), [])
        self.assertEqual({row["active"] for row in self.trace if row["now"] >= settled}, {PRIMARY})

    def test_another_path_that_lost_the_direct_transport_at_another_time_is_no_reason(self) -> None:
        # Резервный сервер лежал сам по себе, прямой транспорт основного закрыли
        # позже. Возврат резерва на прямой ничего не говорит об основном пути:
        # проверка только оборвала бы связь.
        self.steps(6)
        self.server_up[STANDBY] = False
        self.until(lambda state: state["paths"][STANDBY]["transport"] == "tls")
        self.steps(90)
        self.passes[(PRIMARY, "awg")] = False
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls"
                   and state["paths"][PRIMARY]["fail"] == 0)
        settled = self.now
        self.server_up[STANDBY] = True
        self.until(lambda state: state["active"] == STANDBY, limit=600)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["last_switch"]["reason"], "основной путь работает через запасной транспорт")
        self.assertEqual(self.early_checks(), [])
        # До перехода основной путь нёс трафик внутри TLS и не прерывался.
        self.assertEqual(self.transports_seen(PRIMARY, settled), ["tls"])
        self.assertEqual(self.silence(PRIMARY, settled), 0)

    def test_failed_early_check_is_not_repeated(self) -> None:
        # UDP закрыли обоим серверам сразу, открыли только резервному.
        self.steps(6)
        self.passes[(PRIMARY, "awg")] = self.passes[(STANDBY, "awg")] = False
        self.until(lambda state: all(
            state["paths"][name]["transport"] == "tls" and state["paths"][name]["fail"] == 0
            for name in (PRIMARY, STANDBY)
        ))
        self.until(lambda state: state["active"] == PRIMARY, limit=200)
        self.passes[(STANDBY, "awg")] = True
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "awg", limit=400)
        started = self.now
        self.assertEqual(len(self.early_checks()), 1)
        # Прямой у основного по-прежнему закрыт: через срок попытки путь снова в TLS.
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls"
                   and state["paths"][PRIMARY]["fail"] == 0, limit=40)
        self.assertLessEqual(self.silence(PRIMARY, started), 170)
        # Трафик на время проверки с пути не уходил; дальше действует прежнее
        # правило: резерв устойчиво отвечает по прямому, трафик уходит на него.
        self.assertEqual({row["active"] for row in self.trace if row["now"] <= self.now}, {PRIMARY})
        self.until(lambda state: state["active"] == STANDBY, limit=120)
        self.steps(3 * 360)
        self.assertEqual(len(self.early_checks()), 1, "тот же повод второй раз не действует")
        self.assertEqual({row["active"] for row in self.trace if row["now"] > started + 1200}, {STANDBY})

    def test_second_early_check_waits_six_hours(self) -> None:
        self.common_loss()
        self.until(self.works("awg", PRIMARY), limit=400)
        self.assertEqual(len(self.early_checks()), 1)
        self.steps(60)
        # Через час - ещё один долгий сбой. Ранней проверки больше нет: трафик
        # уходит на резерв по прежнему правилу, без перерыва связи.
        self.entry_up = False
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        again = self.now
        self.steps(4)
        self.entry_up = True
        self.until(lambda state: state["active"] == STANDBY, limit=600)
        self.assertEqual(len(self.early_checks()), 1)
        self.assertEqual(
            selector.read_state(self.cfg)["last_switch"]["reason"],
            "основной путь работает через запасной транспорт",
        )
        self.assertLess(self.now - again, selector.EARLY_RETEST_SPACING_SECONDS)

    def both_blocked(self) -> None:
        """UDP закрыт обоим серверам: оба пути идут внутри TLS, трафик на основном."""
        self.steps(6)
        self.passes[(PRIMARY, "awg")] = self.passes[(STANDBY, "awg")] = False
        self.until(lambda state: all(
            state["paths"][name]["transport"] == "tls" and state["paths"][name]["fail"] == 0
            for name in (PRIMARY, STANDBY)
        ))
        self.until(lambda state: state["active"] == PRIMARY, limit=200)

    def test_failed_scheduled_check_is_not_followed_by_an_early_one(self) -> None:
        # Плановая проверка в 01:00 не проходит: UDP закрыт обоим серверам. Через
        # несколько минут его открывают, но только резервному. Возврат резерва
        # на прямой - не повод для ранней проверки: это был бы второй перерыв
        # связи через сорок минут после первого.
        self.both_blocked()
        self.until_utc(0, 59)
        mark = self.now
        self.until_utc(1, 6)
        self.assertEqual(self.entry()["early_retest_at"], calendar.timegm((2026, 11, 28, 1, 0, 0)))
        self.passes[(STANDBY, "awg")] = True
        self.until_utc(3, 0)
        self.assertEqual(self.transport(STANDBY), "awg")
        self.assertEqual(self.early_checks(), [])
        self.assertEqual(self.traffic_breaks(mark), [("01:02", 150)])
        # Дальше действует прежнее правило: резерв устойчиво отвечает по прямому,
        # и трафик уходит на него без перерыва связи.
        state = selector.read_state(self.cfg)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(state["last_switch"]["reason"], "основной путь работает через запасной транспорт")

    def test_no_early_check_in_the_hour_before_the_scheduled_one(self) -> None:
        # Путь закреплён командой use, UDP закрыт обоим серверам; в полночь его
        # открывают только резервному. До плановой проверки меньше часа: она
        # пройдёт в 01:00. Иначе ранняя проверка шла бы сразу, а плановая - через
        # час после неё: два перерыва связи вместо одного.
        self.both_blocked()
        selector.write_mode(self.cfg, PRIMARY)
        self.until_utc(0, 0)
        mark = self.now
        self.passes[(STANDBY, "awg")] = True
        self.until_utc(0, 59)
        state = selector.read_state(self.cfg)
        # Резерв отвечает на прямом дольше срока ранней проверки, а её нет.
        self.assertEqual(state["paths"][STANDBY]["transport"], "awg")
        self.assertGreaterEqual(self.now - state["paths"][STANDBY]["healthy_since"], 300)
        self.assertIn(
            "прямой проверится в 01:00 UTC или по команде exit-path retest",
            "\n".join(selector.status_lines(self.cfg, state, PRIMARY, self.now)),
        )
        self.until_utc(2, 10)
        self.assertEqual(self.early_checks(), [])
        self.assertEqual(self.traffic_breaks(mark), [("01:02", 150)])
        self.assertEqual({row["active"] for row in self.trace if row["now"] >= mark}, {PRIMARY})

    def test_command_retest_of_the_path_with_traffic_starts_the_six_hours_too(self) -> None:
        # Проверка по команде exit-path retest прерывает связь так же, как ранняя.
        self.common_loss()
        state = selector.read_state(self.cfg)
        for name in (PRIMARY, STANDBY):
            state["paths"][name]["retest_now"] = True
        selector.write_state(self.cfg, state)
        self.step()
        self.assertEqual([self.transport(name) for name in (PRIMARY, STANDBY)], ["awg", "awg"])
        self.assertEqual(self.entry(PRIMARY)["early_retest_at"], self.now)
        # Путь без трафика своей проверкой связь не прерывает и срок не начинает.
        self.assertEqual(self.entry(STANDBY)["early_retest_at"], 0)

    def shown_by_status(self) -> tuple[str, list[tuple[str, str]]]:
        """Текст exit-path status и строки для cascade-check, как их строит команда
        status: настройки читаются заново, проверка путей не запускается."""
        cfg = selector.Config(self.document)
        selector.apply_selection(cfg)
        state = selector.read_state(cfg)
        return (
            "\n".join(selector.status_lines(cfg, state, "auto", self.now)),
            selector.report_rows(cfg, state, "auto", self.now),
        )

    def test_status_promises_no_early_check_during_planned_works(self) -> None:
        # Во время плановых работ ранней проверки нет, и статус с cascade-check
        # её не обещают: отметку работ команда status читает сама.
        self.common_loss()
        self.until(self.works("awg", STANDBY), limit=400)
        selector.write_works(self.cfg, STANDBY, self.now + 3600)
        self.steps(2)
        scheduled = "прямой проверится в 01:00 UTC или по команде exit-path retest"
        text, rows = self.shown_by_status()
        self.assertNotIn("связь на время проверки прервётся", text)
        self.assertIn(scheduled, text)
        self.assertIn(
            ("WARN", f"основной EXIT: туннель идёт запасным транспортом (внутри TLS); {scheduled}"), rows
        )
        self.steps(60)
        self.assertEqual(self.early_checks(), [], "во время работ ранней проверки нет")
        self.assertEqual(self.transport(PRIMARY), "tls")
        # Работы закончены: проверка снова обещана и проходит.
        selector.write_works(self.cfg, "", 0)
        text, _rows = self.shown_by_status()
        self.assertIn(
            "прямой проверится при следующей проверке: на другом сервере (резервный EXIT) он снова "
            "работает; связь на время проверки прервётся",
            text,
        )
        self.until(self.works("awg", PRIMARY), limit=30)
        self.assertEqual(len(self.early_checks()), 1)

    def test_use_says_that_a_pinned_path_may_check_the_direct_transport_early(self) -> None:
        self.common_loss()

        def said() -> str:
            with mock.patch("builtins.print") as printed, \
                    mock.patch.object(selector.time, "time", return_value=self.now):
                self.assertEqual(selector.command_use(self.cfg, mock.Mock(path=PRIMARY)), 0)
            return printed.call_args_list[1].args[0]

        # Ранняя проверка выключена: сообщение прежнее.
        with mock.patch.object(self.cfg, "transport_early_retest_seconds", 0):
            self.assertIn(
                "прямой сам проверяется только раз в сутки; проверить сейчас: exit-path retest", said()
            )
        self.assertIn(
            "прямой сам проверяется раз в сутки, а раньше - только если другой сервер снова "
            "отвечает на прямом 5 мин подряд; проверить сейчас: exit-path retest",
            said(),
        )
        # Так и происходит: закреплённый путь проверяет прямой раньше назначенного часа.
        self.until(self.works("awg", PRIMARY), limit=400)
        self.assertEqual(len(self.early_checks()), 1)
        self.assertEqual(selector.read_mode(self.cfg), PRIMARY)

    def test_reasons_that_do_not_count(self) -> None:
        self.steps(3)
        state = selector.read_state(self.cfg)
        now = self.now
        state["active"] = PRIMARY
        state["paths"][PRIMARY].update(
            transport="tls", transport_ok=True, transport_since=now - 3000, direct_lost_at=now - 3000,
            fail=0, healthy_since=now - 2900,
        )
        state["paths"][STANDBY].update(
            transport="awg", transport_ok=True, transport_since=now - 700, direct_lost_at=now - 3010,
            fail=0, healthy_since=now - 600, cold=False,
        )
        self.assertEqual(selector.early_retest(self.cfg, state, PRIMARY, now), (0, STANDBY))
        self.assertEqual(selector.choose_transport(self.cfg, state, PRIMARY, now), ("awg", EARLY))
        # Резерв отвечает на прямом меньше срока: проверка ещё ждёт.
        state["paths"][STANDBY]["healthy_since"] = now - 100
        self.assertEqual(selector.early_retest(self.cfg, state, PRIMARY, now), (200, STANDBY))
        self.assertEqual(selector.choose_transport(self.cfg, state, PRIMARY, now), ("tls", ""))
        state["paths"][STANDBY]["healthy_since"] = now - 600

        def refused(**changes: object) -> None:
            entries = {name: dict(state["paths"][name]) for name in (PRIMARY, STANDBY)}
            for key, value in changes.items():
                name, _, field = key.partition("__")
                entries[name][field] = value
            changed = dict(state, paths=entries)
            self.assertIsNone(selector.early_retest(self.cfg, changed, PRIMARY, now), changes)
            self.assertEqual(selector.choose_transport(self.cfg, changed, PRIMARY, now), ("tls", ""), changes)

        # Резерв ушёл с прямого в другое время: причина не общая.
        refused(standby__direct_lost_at=now - 3000 - selector.COMMON_LOSS_SECONDS - 10)
        # Резерв вернулся на прямой после учения, а не после потери: отметки нет.
        refused(standby__direct_lost_at=0)
        refused(primary__direct_lost_at=0)
        # Резерв вернулся на прямой раньше, чем этот путь в последний раз менял транспорт.
        refused(standby__transport_since=now - 3100)
        # Резерв отдыхает, не отвечает или сам на запасном транспорте.
        refused(standby__cold=True)
        refused(standby__fail=1)
        refused(standby__transport="tls")
        refused(standby__transport_ok=False)
        # Ранняя проверка уже была меньше шести часов назад.
        refused(primary__early_retest_at=now - 3600)
        with mock.patch.object(self.cfg, "transport_early_retest_seconds", 0):
            refused()
        # Час плановой проверки не задан: проверка пути с трафиком - только по команде.
        with mock.patch.object(self.cfg, "transport_retest_hour", None):
            refused()
        # До плановой проверки меньше часа: она пройдёт в назначенный час.
        hour = time.gmtime(now).tm_hour
        with mock.patch.object(self.cfg, "transport_retest_hour", (hour + 1) % 24):
            refused()
        # В сам назначенный час ранняя проверка идёт: плановая ждёт часа после
        # последней смены транспорта, а этот путь сменил его 50 минут назад.
        with mock.patch.object(self.cfg, "transport_retest_hour", hour):
            self.assertEqual(selector.choose_transport(self.cfg, state, PRIMARY, now), ("awg", EARLY))
        # Час считается от времени, когда ранняя проверка началась бы: статус не
        # обещает за три минуты до этого часа проверку, которая не начнётся.
        soon = now - now % 3600 + 3600 - 120
        state["paths"][STANDBY]["healthy_since"] = soon - 100
        with mock.patch.object(self.cfg, "transport_retest_hour", (hour + 2) % 24):
            self.assertIsNone(selector.early_retest(self.cfg, state, PRIMARY, soon))
        self.assertEqual(selector.early_retest(self.cfg, state, PRIMARY, soon), (200, STANDBY))
        state["paths"][STANDBY]["healthy_since"] = now - 600
        # Самый быстрый путь: трафик сам уходит на путь с прямым транспортом.
        with mock.patch.object(self.cfg, "fastest", True):
            refused()
        # На сервере резерва идут плановые работы: запаса нет, перерыв некстати.
        with mock.patch.object(self.cfg, "works", STANDBY):
            refused()
        # Трафик на резерве, а на прямой вернулся обычный путь: сработает правило возврата.
        state["active"] = STANDBY
        mirrored = {PRIMARY: dict(state["paths"][STANDBY]), STANDBY: dict(state["paths"][PRIMARY])}
        self.assertIsNone(selector.early_retest(self.cfg, dict(state, paths=mirrored), STANDBY, now))

    def test_drill_and_return_from_it_leave_no_mark(self) -> None:
        # Учебный переход резерва в TLS и обратно - не потеря прямого транспорта:
        # он не должен стать поводом прервать связь у пути с трафиком.
        self.steps(6)
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY]["transport_drill_until"] = self.now + 300
        # Отметка прежней потери: учение её снимает, иначе возврат с учения
        # выглядел бы возвратом после той потери.
        state["paths"][STANDBY]["direct_lost_at"] = self.now - 3000
        selector.write_state(self.cfg, state)
        self.until(self.works("tls", STANDBY))
        self.assertEqual(self.entry(STANDBY)["direct_lost_at"], 0)
        self.until(self.works("awg", STANDBY), limit=80)
        self.assertEqual(self.entry(STANDBY)["direct_lost_at"], 0)

    def test_replaced_server_starts_without_the_mark_of_the_old_one(self) -> None:
        self.steps(6)
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY]["direct_lost_at"] = self.now - 3000
        selector.write_state(self.cfg, state)
        self.cfg.paths[STANDBY]["transports"][0]["endpoint"] = "198.51.100.9:443"
        self.step()
        self.assertEqual(self.entry(STANDBY)["direct_lost_at"], 0)


class Path03ThreeExits(WorldCase):
    """PATH-03. Три EXIT и холодный резерв: то же правило для каждого пути."""

    NAMES = (PRIMARY, STANDBY, THIRD)
    COLD = True
    # Ранняя проверка включена настройкой: по умолчанию её нет.
    SETTINGS = {"transport_early_retest_seconds": 300}

    def settle(self) -> None:
        self.steps(30)
        for name in (STANDBY, THIRD):
            self.assertTrue(self.entry(name)["cold"], name)
            self.assertGreater(self.entry(name)["direct_ok_at"], 0, name)

    def test_short_outage_wakes_the_reserves_and_moves_nobody_into_tls(self) -> None:
        self.settle()
        started = self.now
        self.outage(150)
        state = self.steps(3)
        self.assertEqual(state["paths"][PRIMARY]["fail"], 0)
        self.assertEqual(state["active"], PRIMARY)
        self.steps(30)
        for name in self.NAMES:
            self.assertEqual(self.transports_seen(name, started), ["awg"], name)
            self.assertEqual(self.opened(name), "awg", name)
        # Резервы открывались на время отказа и снова отдыхают.
        for name in (STANDBY, THIRD):
            self.assertTrue(self.entry(name)["cold"], name)
        self.assertEqual(self.routes, [])

    def test_blocked_udp_moves_every_path_into_tls_in_a_minute(self) -> None:
        self.settle()
        blocked = self.now
        for name in self.NAMES:
            self.passes[(name, "awg")] = False
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls"
                   and state["paths"][PRIMARY]["fail"] == 0)
        self.assertLessEqual(self.now - blocked, 70 + 40)
        for name in self.NAMES:
            self.assertEqual(self.transport(name), "tls", name)

    def test_long_outage_is_followed_by_an_early_return_of_every_path(self) -> None:
        self.settle()
        self.entry_up = False
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        lost = self.now
        self.steps(4)
        self.entry_up = True
        self.until(lambda state: state["paths"][PRIMARY]["fail"] == 0)
        self.assertEqual([self.transport(name) for name in self.NAMES], ["tls", "tls", "tls"])
        self.until(lambda state: self.works("awg", PRIMARY)(state) and all(
            state["paths"][name]["transport"] == "awg" for name in self.NAMES
        ), limit=400)
        self.assertLess(self.now - lost, 45 * 60)
        self.assertEqual(len(self.early_checks()), 1)
        self.steps(30)
        for name in self.NAMES:
            self.assertEqual(self.opened(name), "awg", name)
        self.assertEqual(self.routes, [], "трафик не менял путь")
        self.assertEqual({row["active"] for row in self.trace}, {PRIMARY})


class Path03OnlyOneWorkingExit(WorldCase):
    """PATH-03. Второй сервер недоступен: каскад живёт на одном EXIT.

    Без резерва уходить некуда, и повода для ранней проверки нет: путь с
    трафиком проверяет прямой транспорт в назначенный час, как раньше.
    """

    def setUp(self) -> None:
        super().setUp()
        self.server_up[STANDBY] = False

    def test_short_outage_keeps_the_only_path_on_the_direct_transport(self) -> None:
        self.steps(6)
        self.outage(180)
        state = self.steps(2)
        self.assertEqual(state["paths"][PRIMARY]["fail"], 0)
        self.assertEqual(self.transports_seen(PRIMARY), ["awg"])
        self.assertEqual(self.opened(PRIMARY), "awg")

    def test_blocked_udp_runs_on_tls_until_the_set_hour(self) -> None:
        self.steps(6)
        blocked = self.now
        self.passes[(PRIMARY, "awg")] = False
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls"
                   and state["paths"][PRIMARY]["fail"] == 0)
        self.assertLessEqual(self.now - blocked, 70 + 40)
        settled = self.now
        # До 02:00 следующих суток.
        while time.gmtime(self.now).tm_hour != 2 or time.gmtime(self.now).tm_mday == 27:
            self.step()
        changes = [
            row["now"]
            for previous, row in zip(self.trace, self.trace[1:])
            if row["now"] > settled and row["transport"][PRIMARY] != previous["transport"][PRIMARY]
        ]
        # Одна проверка за сутки, в 01:00 UTC: на прямой и обратно в TLS.
        self.assertEqual([time.gmtime(moment).tm_hour for moment in changes], [1, 1])
        self.assertEqual(self.early_checks(), [])
        self.assertEqual({row["active"] for row in self.trace}, {PRIMARY})


class Path03SettingsAndState(unittest.TestCase):
    """PATH-03. Новые сроки: значения по умолчанию, проверка в роли и состояние."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def document(self, **extra: object) -> dict:
        document = {
            "paths": [
                dict(path_document("primary", "основной EXIT", "awg3", 77, PRIMARY_ADDRESS),
                     server_address=PRIMARY_ADDRESS),
                dict(path_document("standby", "резервный EXIT", "awg4", 78, STANDBY_ADDRESS),
                     server_address=STANDBY_ADDRESS),
            ],
            "probe_targets": [["192.0.2.1", 443], ["192.0.2.2", 443], ["192.0.2.3", 443]],
            "probe_quorum": 2,
            "probe_timeout_seconds": 1,
            "fail_threshold": 3,
            "failback_seconds": 900,
            "table": 100,
            "state_dir": str(self.dir / "run"),
            "mode_file": str(self.dir / "lib" / "mode"),
            "liveness_port": PORT,
        }
        document.update(extra)
        return document

    def test_program_defaults_match_the_role(self) -> None:
        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        cfg = selector.Config(self.document())
        self.assertEqual(
            (cfg.transport_unreachable_seconds, cfg.transport_early_retest_seconds),
            (defaults["entry_exit_path_transport_unreachable_seconds"],
             defaults["entry_exit_path_transport_early_retest_seconds"]),
        )
        # Ранняя проверка прерывает связь днём: без настройки владельца её нет.
        self.assertEqual((cfg.transport_unreachable_seconds, cfg.transport_early_retest_seconds), (300, 0))
        self.assertEqual(cfg.problems, [])
        # Значение, с которым её проверяют тесты: ранняя проверка должна успеть
        # раньше, чем трафик уйдёт на резерв по правилу «резерв устойчиво отвечает
        # по прямому».
        self.assertLess(
            Path03EarlyRetestOfThePathWithTraffic.SETTINGS["transport_early_retest_seconds"],
            defaults["entry_exit_path_failback_seconds"],
        )

    def test_wrong_value_switches_off_its_rule_and_not_the_selector(self) -> None:
        for wrong in ("пять минут", -1, True, None, [300]):
            with self.subTest(wrong=wrong):
                cfg = selector.Config(self.document(
                    transport_unreachable_seconds=wrong, transport_early_retest_seconds=wrong,
                ))
                # Как раньше: минута без ответа и проверка только в назначенный час.
                self.assertEqual(cfg.transport_unreachable_seconds, cfg.transport_fail_seconds)
                self.assertEqual(cfg.transport_early_retest_seconds, 0)
                text = " ".join(cfg.problems)
                self.assertIn("адрес перед сменой транспорта не проверяется", text)
                self.assertIn("проверяет прямой только в назначенный час", text)

    def test_terms_outside_the_bounds_of_the_role_are_refused_by_the_program_too(self) -> None:
        # Роль такие значения не пропустит, но config.json могли править вручную.
        # Без границ в программе срок в миллиард секунд навсегда оставил бы путь
        # с молчащим адресом на прямом транспорте, а срок в секунду начинал бы
        # раннюю проверку по первому же ответу другого пути.
        for wrong in (1, 59, 3601, 10**9, float("inf"), float("nan")):
            with self.subTest(wrong=wrong):
                cfg = selector.Config(self.document(
                    transport_unreachable_seconds=wrong, transport_early_retest_seconds=wrong,
                ))
                self.assertEqual(cfg.transport_unreachable_seconds, cfg.transport_fail_seconds)
                self.assertEqual(cfg.transport_early_retest_seconds, 0)
                self.assertEqual(len(cfg.problems), 2, cfg.problems)
        # Ноль - допустимое значение только для ранней проверки: она выключена.
        cfg = selector.Config(self.document(
            transport_unreachable_seconds=0, transport_early_retest_seconds=0,
        ))
        self.assertEqual((cfg.transport_unreachable_seconds, cfg.transport_early_retest_seconds), (60, 0))
        self.assertEqual(len(cfg.problems), 1, cfg.problems)
        self.assertIn("адрес перед сменой транспорта не проверяется", cfg.problems[0])
        # Границы роли: от минуты до часа.
        for right in (60, 3600, "300"):
            with self.subTest(right=right):
                cfg = selector.Config(self.document(
                    transport_unreachable_seconds=right, transport_early_retest_seconds=right,
                ))
                self.assertEqual(
                    (cfg.transport_unreachable_seconds, cfg.transport_early_retest_seconds),
                    (int(right), int(right)),
                )
                self.assertEqual(cfg.problems, [])
        # Строка «Настройки:» в exit-path status называет, что выключено.
        cfg = selector.Config(self.document(transport_unreachable_seconds=10**9))
        text = "\n".join(selector.status_lines(cfg, selector.read_state(cfg), "auto", 2_000_000))
        self.assertIn(
            "Настройки: срок прямого транспорта при молчащем адресе сервера задан неверно: адрес "
            "перед сменой транспорта не проверяется",
            text,
        )

    def render(self, **extra: object) -> dict:
        from test_fallback_transport import render

        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        variables = dict(
            {key: value for key, value in defaults.items() if "{{" not in str(value)},
            entry_exit_interface="awg3",
            entry_exit_tunnel_address="10.77.0.2/32",
            awg3_peer_tunnel_address="10.77.0.1",
            entry_standby_exit_interface="awg4",
            entry_standby_exit_tunnel_address="10.78.0.2/32",
            entry_standby_exit_peer_tunnel_address="10.78.0.1",
            entry_exit_table=100,
            entry_exit_path_state_dir="/run/kalimera-exit-path",
            security_interserver_peer_ipv4="192.0.2.20",
            entry_exit_endpoint="exit.example.com:443",
            entry_standby_exit_public_ipv4="198.51.100.7",
            entry_standby_exit_endpoint="198.51.100.7:443",
        )
        variables.update(extra)
        return json.loads(render(SELECTOR_ROLE / "templates" / "config.json.j2", **variables))

    def test_role_passes_the_terms_with_the_fallback_transport(self) -> None:
        document = self.render(transit_tls_enabled=True)
        self.assertEqual(document["transport_unreachable_seconds"], 300)
        self.assertEqual(document["transport_early_retest_seconds"], 0, "ранняя проверка выключена")
        cfg = selector.Config(document)
        self.assertEqual(cfg.problems, [])
        self.assertEqual(cfg.transport_retest_hour, 1, "час плановой проверки прежний")
        enabled = self.render(transit_tls_enabled=True, entry_exit_path_transport_early_retest_seconds=300)
        self.assertEqual(enabled["transport_early_retest_seconds"], 300)
        self.assertEqual(selector.Config(enabled).transport_early_retest_seconds, 300)
        changed = self.render(
            transit_tls_enabled=True,
            entry_exit_path_transport_unreachable_seconds=60,
            entry_exit_path_transport_early_retest_seconds="0",
        )
        self.assertEqual(
            (changed["transport_unreachable_seconds"], changed["transport_early_retest_seconds"]), (60, 0)
        )
        # Без запасного транспорта настройки прежние.
        plain = self.render()
        self.assertNotIn("transport_unreachable_seconds", plain)
        self.assertNotIn("transport_early_retest_seconds", plain)

    def test_role_checks_the_terms_before_any_server_is_touched(self) -> None:
        playbook_bin = shutil.which("ansible-playbook")
        if playbook_bin is None or os.name == "nt":
            raise unittest.SkipTest("нужен ansible-playbook на Linux")
        tasks = yaml.safe_load((SELECTOR_ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        names = [item["name"] for item in tasks]
        check = tasks[names.index("Проверка сроков смены транспорта туннеля")]
        self.assertLess(names.index(check["name"]), names.index("Установка conntrack для переключателя путей EXIT"))
        self.assertEqual(check["when"], "entry_standby_exit_enabled | default(false) | bool")
        cases = {
            "defaults": ({}, False),
            "as_before": ({"entry_exit_path_transport_unreachable_seconds": 60,
                           "entry_exit_path_transport_early_retest_seconds": 0}, False),
            "longest": ({"entry_exit_path_transport_unreachable_seconds": 3600,
                         "entry_exit_path_transport_early_retest_seconds": "3600"}, False),
            "shorter_than_a_minute": ({"entry_exit_path_transport_unreachable_seconds": 59}, True),
            "too_long": ({"entry_exit_path_transport_unreachable_seconds": 3601}, True),
            "not_a_number": ({"entry_exit_path_transport_unreachable_seconds": "5m"}, True),
            "early_too_short": ({"entry_exit_path_transport_early_retest_seconds": 30}, True),
            "early_not_a_number": ({"entry_exit_path_transport_early_retest_seconds": "скоро"}, True),
            "early_negative": ({"entry_exit_path_transport_early_retest_seconds": -300}, True),
        }
        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        base = {
            key: defaults[key]
            for key in ("entry_exit_path_transport_unreachable_seconds",
                        "entry_exit_path_transport_early_retest_seconds")
        }
        play_tasks: list[dict] = []
        for label, (values, _fails) in cases.items():
            item = dict(check, vars=values, register=f"result_{label}", ignore_errors=True)
            item.pop("when")
            play_tasks.append(item)
            play_tasks.append(
                {"ansible.builtin.debug": {"msg": f"OUT {label} {{{{ result_{label} is failed }}}}"}}
            )
        (self.dir / "play.yml").write_text(
            yaml.safe_dump(
                [{"hosts": "localhost", "gather_facts": False, "connection": "local", "become": False,
                  "vars": base, "tasks": play_tasks}],
                allow_unicode=True, sort_keys=False,
            ),
            encoding="utf-8",
        )
        result = subprocess.run(  # noqa: S603
            [playbook_bin, "-i", "localhost,", str(self.dir / "play.yml")],
            capture_output=True, text=True,
            env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("skipping:", result.stdout)
        found: dict[str, bool] = {}
        # Читается только ответ задачи debug. Ansible с 2.19 при ошибке печатает и
        # строки самого сценария, а в них тот же текст с невычисленным шаблоном:
        # по ним отказ читался как согласие.
        for line in result.stdout.splitlines():
            if line.strip().startswith('"msg": "OUT '):
                label, value = line.split("OUT ", 1)[1].split()[:2]
                found[label] = value.strip('"') == "True"
        self.assertEqual(found, {label: fails for label, (_values, fails) in cases.items()})

    def test_state_of_the_previous_version_is_read_and_starts_no_early_check(self) -> None:
        cfg = selector.Config(self.document(transport_retest_hour_utc=1))
        now = 2_000_000
        state = selector.empty_state()
        state["active"] = PRIMARY
        state["paths"][PRIMARY].update(
            transport="tls", transport_ok=True, transport_since=now - 3000, fail=0,
            healthy_since=now - 2900, reached=3,
        )
        state["paths"][STANDBY].update(
            transport="awg", transport_ok=True, transport_since=now - 700, fail=0,
            healthy_since=now - 600, reached=3,
        )
        added = ("address_silent_at", "address_miss_at", "direct_lost_at", "early_retest_at")
        for name in (PRIMARY, STANDBY):
            for key in added:
                del state["paths"][name][key]
        (self.dir / "run").mkdir()
        (self.dir / "run" / "state.json").write_text(json.dumps(state), encoding="utf-8")
        loaded = selector.read_state(cfg)
        for name in (PRIMARY, STANDBY):
            for key in added:
                self.assertEqual(loaded["paths"][name][key], 0, (name, key))
        # Путь ушёл в TLS ещё при прежней версии: когда и почему, неизвестно.
        # Ранней проверки нет, действует прежнее расписание.
        self.assertIsNone(selector.early_retest(cfg, loaded, PRIMARY, now))
        self.assertEqual(selector.direct_hold_left(cfg, loaded, PRIMARY, now), 0)
        # Новые поля - числа внутри записи пути: прежняя версия читает из записи
        # только известные ей ключи и остальные пропускает.
        selector.write_state(cfg, loaded)
        saved = json.loads((self.dir / "run" / "state.json").read_text(encoding="utf-8"))
        for key in added:
            self.assertIsInstance(saved["paths"][PRIMARY][key], int)
        self.assertEqual(set(saved) - set(selector.empty_state()), set())


if __name__ == "__main__":
    unittest.main()
