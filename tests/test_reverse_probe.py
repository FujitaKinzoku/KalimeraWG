"""Обратная проверка: запросы EXIT к ENTRY, пока ENTRY не слышен.

Вопрос, на который отвечает функция: когда адрес EXIT заблокирован, проходят ли
соединения, которые начинает сам EXIT. От ответа зависит, нужен ли обратный
туннель. Это измерение, и маршруты оно не меняет.

Программа на EXIT проверяется прямым вызовом функций с подставными туннелем и
сетью; переключатель путей на ENTRY - на тех же подставных проверках, что в
test_path_diagnosis.py, и на подставном межсетевом экране из
test_transport_selector.py. Настоящих серверов здесь нет: что измерение
показывает на них, перечислено в docs/reverse-probe.md.
"""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

from test_one_run_install import EVERYTHING, WizardCase
from test_path_diagnosis import PRIMARY_ADDRESS, STANDBY_ADDRESS, DiagnosisCase
from test_standby_exit import PRIMARY, STANDBY, InstallerCase, deploy, selector
from test_transport_selector import FakeFirewall, path_document

ROOT = Path(__file__).parents[1]
ROLE = ROOT / "roles" / "exit_reverse_probe"
SELECTOR_ROLE = ROOT / "roles" / "entry_exit_path"
PROGRAM = ROLE / "files" / "kalimera-reverse-probe.py"
SPEC = importlib.util.spec_from_file_location("kalimera_reverse_probe", PROGRAM)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

ENTRY = "192.0.2.10"
PORT, CONFIRM = 4436, 4437
CHAIN = "KALIMERA-REVERSE"
REVERSE = {
    "chain": CHAIN,
    "port": PORT,
    "confirm_port": CONFIRM,
    "quiet_seconds": 90,
    "fast_interval_seconds": [30, 60],
    "slow_interval_seconds": [180, 540],
    "tick_seconds": 30,
}


# --- Программа на EXIT ---


class FakeExit:
    """Туннель и сеть EXIT глазами программы."""

    def __init__(self) -> None:
        self.rx = 1000
        self.awg_ok = True
        # Чем ENTRY отвечает на запрос каждого протокола.
        self.answers = {"tcp": "answered", "udp": "answered"}
        self.sent: list[tuple[str, int]] = []
        self.targets: set[str] = set()
        self.payloads: list[bytes] = []
        self.spreads: list[tuple[int, int]] = []
        self.logs: list[str] = []

    def tunnel_traffic(self, amount: int = 500) -> None:
        self.rx += amount

    def run(self, argv: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:  # noqa: ARG002
        if argv[:2] == ["awg", "show"] and argv[3] == "transfer":
            if not self.awg_ok:
                return subprocess.CompletedProcess(argv, 1, "", "нет интерфейса")
            return subprocess.CompletedProcess(argv, 0, f"PEERKEY=\t{self.rx}\t777\n", "")
        raise AssertionError(f"неожиданная команда: {argv}")

    def tcp_probe(self, host: str, port: int, _timeout: float) -> str:
        self.targets.add(host)
        self.sent.append(("tcp", port))
        return self.answers["tcp"]

    def udp_probe(self, host: str, port: int, _wait: float, payload: bytes) -> str:
        self.targets.add(host)
        self.sent.append(("udp", port))
        self.payloads.append(payload)
        return self.answers["udp"]

    def spread(self, low: int, high: int) -> int:
        # Сроки в тестах - нижняя граница диапазона: расписание предсказуемо.
        self.spreads.append((low, high))
        return low


class ProbeCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.document = {
            "node": "EXIT",
            "server_label": "резервный EXIT",
            "peer_ipv4": ENTRY,
            "awg_interface": "awg3",
            "port": PORT,
            "confirm_port": CONFIRM,
            "quiet_seconds": 90,
            "fast_seconds": 600,
            "fast_interval_seconds": [30, 60],
            "slow_interval_seconds": [180, 540],
            "state_dir": str(self.dir / "run"),
        }
        self.cfg = probe.Config(self.document)
        self.server = FakeExit()
        for name in ("run", "tcp_probe", "udp_probe", "spread"):
            patcher = mock.patch.object(probe, name, getattr(self.server, name))
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(probe, "log", self.server.logs.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = 100_000

    def tick(self, seconds: int = 30, traffic: bool = False) -> dict:
        """Одна проверка через seconds секунд; traffic - от ENTRY пришли пакеты туннеля."""
        self.now += seconds
        if traffic:
            self.server.tunnel_traffic()
        return probe.tick(self.cfg, self.now)

    def ticks(self, count: int, traffic: bool = False) -> dict:
        state: dict = {}
        for _ in range(count):
            state = self.tick(traffic=traffic)
        return state

    def silence(self, seconds: int) -> dict:
        """ENTRY слышен, затем молчит указанное время (кратное 30 секундам)."""
        self.tick()
        self.tick(traffic=True)
        return self.ticks(seconds // 30)

    def pairs(self) -> list[tuple[tuple[str, int], tuple[str, int]]]:
        sent = self.server.sent
        return [(sent[index], sent[index + 1]) for index in range(0, len(sent), 2)]


class HearingTests(ProbeCase):
    def test_while_entry_is_heard_nothing_is_sent(self) -> None:
        state = self.ticks(40, traffic=True)
        self.assertEqual(self.server.sent, [])
        self.assertEqual(state["heard_at"], self.now)
        self.assertEqual(state["sent"], 0)
        self.assertEqual(self.server.logs, [])

    def test_first_check_after_boot_counts_as_heard_now(self) -> None:
        # Состояние лежит в /run: после перезагрузки его нет, а счётчик туннеля
        # ещё не с чем сравнить. Запросы не уходят, пока не пройдёт срок молчания.
        state = self.tick()
        self.assertEqual(state["heard_at"], self.now)
        booted = self.now
        self.ticks(2)
        self.assertEqual(self.server.sent, [], "60 секунд - ещё не молчание")
        state = self.tick()
        self.assertEqual(self.now - booted, 90)
        self.assertEqual(self.pairs(), [(("tcp", PORT), ("udp", PORT))])
        self.assertEqual(state["heard_at"], booted)

    def test_damaged_state_starts_over(self) -> None:
        self.silence(300)
        self.assertGreater(len(self.server.sent), 0)
        (self.dir / "run" / "state.json").write_text("{не json", encoding="utf-8")
        self.server.sent.clear()
        state = self.tick()
        self.assertEqual((state["heard_at"], state["sent"]), (self.now, 0))
        self.assertEqual(self.server.sent, [])

    def test_restarted_interface_is_not_taken_for_entry(self) -> None:
        # Счётчик интерфейса после перезапуска начинается с нуля: это не рост.
        self.tick()
        self.tick(traffic=True)
        heard = self.now
        self.server.rx = 10
        state = self.tick()
        self.assertEqual(state["heard_at"], heard)
        # А следующий рост - уже ENTRY.
        state = self.tick(traffic=True)
        self.assertEqual(state["heard_at"], self.now)

    def test_missing_interface_counts_as_silence(self) -> None:
        self.tick()
        self.tick(traffic=True)
        self.server.awg_ok = False
        state = self.ticks(3)
        self.assertIs(state["interface_ok"], False)
        self.assertEqual(len(self.pairs()), 1)
        self.assertIn("интерфейс awg3 не отвечает", "\n".join(probe.status_lines(self.cfg, state, self.now)))

    def test_clock_set_back_does_not_put_the_silence_into_the_future(self) -> None:
        self.silence(300)
        self.now -= 4000
        state = probe.tick(self.cfg, self.now)
        self.assertLessEqual(state["heard_at"], self.now)


class CadenceTests(ProbeCase):
    def test_probes_start_after_the_quiet_time_and_go_to_entry_only(self) -> None:
        self.tick()
        self.tick(traffic=True)
        self.ticks(2)
        self.assertEqual(self.server.sent, [])
        state = self.tick()
        self.assertEqual(self.pairs(), [(("tcp", PORT), ("udp", PORT))])
        self.assertEqual(self.server.targets, {ENTRY})
        self.assertEqual(state["sent"], 1)
        self.assertEqual(self.server.logs, ["ENTRY не слышен 1 мин: начаты запросы обратной проверки"])

    def test_first_ten_minutes_are_frequent_then_the_probes_become_rare(self) -> None:
        self.silence(90)
        # Срок до следующей пары - из диапазона частых запросов.
        self.assertIn((30, 60), self.server.spreads)
        self.assertNotIn((180, 540), self.server.spreads)
        self.ticks(16)
        # 90, 120, ..., 570 секунд молчания: пара на каждой проверке.
        self.assertEqual(len(self.pairs()), 17)
        self.assertNotIn((180, 540), self.server.spreads)
        # 600 секунд: дальше срок берётся из диапазона редких запросов.
        state = self.tick()
        self.assertEqual(len(self.pairs()), 18)
        self.assertEqual(self.server.spreads[-1], (180, 540))
        self.assertEqual(state["next_probe_at"], self.now + 180)
        self.ticks(5)
        self.assertEqual(len(self.pairs()), 18, "до срока запросов нет")
        self.tick()
        self.assertEqual(len(self.pairs()), 19)

    def test_longer_interval_from_the_range_is_respected(self) -> None:
        self.server.spread = lambda low, high: high  # type: ignore[method-assign]
        with mock.patch.object(probe, "spread", self.server.spread):
            self.silence(90)
            self.assertEqual(len(self.pairs()), 1)
            self.tick()
            self.assertEqual(len(self.pairs()), 1, "через 30 секунд ещё рано: срок 60")
            self.tick()
            self.assertEqual(len(self.pairs()), 2)

    def test_one_check_never_sends_more_than_one_pair(self) -> None:
        self.tick()
        self.tick(traffic=True)
        # Таймер не работал час: пропущенные запросы не досылаются.
        self.tick(seconds=3600)
        self.assertEqual(len(self.server.sent), 2)
        self.assertEqual(self.pairs(), [(("tcp", PORT), ("udp", PORT))])
        self.tick()
        self.assertEqual(len(self.server.sent), 2, "молчание давнее: следующая пара не раньше чем через 3 минуты")

    def test_heard_entry_stops_the_probes_and_the_next_silence_starts_over(self) -> None:
        self.silence(180)
        self.assertEqual(len(self.pairs()), 4)
        started = self.now - 180
        state = self.tick(traffic=True)
        self.assertEqual((state["sent"], state["next_probe_at"], state["heard_at"]), (0, 0, self.now))
        self.assertEqual(state["previous"], {"from": started, "to": self.now, "sent": 4})
        self.assertEqual(state["confirm"], {"tcp": False, "udp": False})
        self.assertIn("ENTRY снова слышен: молчал 3 мин, запросов обратной проверки отправлено 4", self.server.logs)
        self.server.sent.clear()
        self.ticks(2)
        self.assertEqual(self.server.sent, [])
        self.tick()
        # Новое молчание начинается с порта запроса, а не с порта подтверждения.
        self.assertEqual(self.pairs(), [(("tcp", PORT), ("udp", PORT))])

    def test_payload_is_random_and_of_random_length(self) -> None:
        with mock.patch.object(probe, "spread", probe.random.SystemRandom().randint):
            self.silence(600)
        lengths = [len(payload) for payload in self.server.payloads]
        self.assertGreaterEqual(len(lengths), 8)
        self.assertTrue(all(32 <= length <= 96 for length in lengths), lengths)
        self.assertGreater(len(set(lengths)), 1)
        self.assertEqual(len(set(self.server.payloads)), len(self.server.payloads))


class ConfirmPortTests(ProbeCase):
    def test_answered_probe_is_followed_by_the_confirm_port(self) -> None:
        self.silence(150)
        self.assertEqual(
            self.pairs(),
            [
                (("tcp", PORT), ("udp", PORT)),
                (("tcp", CONFIRM), ("udp", CONFIRM)),
                (("tcp", CONFIRM), ("udp", CONFIRM)),
            ],
        )

    def test_each_protocol_follows_its_own_answers(self) -> None:
        # Обычный случай: отказ на TCP возвращается, сообщение «порт недоступен» - нет.
        self.server.answers["udp"] = "no_answer"
        state = self.silence(150)
        self.assertEqual(
            self.pairs(),
            [
                (("tcp", PORT), ("udp", PORT)),
                (("tcp", CONFIRM), ("udp", PORT)),
                (("tcp", CONFIRM), ("udp", PORT)),
            ],
        )
        self.assertEqual(state["last"]["tcp"], {"at": self.now, "kind": "confirm", "port": CONFIRM, "answer": "answered"})
        self.assertEqual(state["last"]["udp"], {"at": self.now, "kind": "probe", "port": PORT, "answer": "no_answer"})

    def test_lost_answer_returns_the_protocol_to_the_probe_port(self) -> None:
        self.silence(120)
        self.assertEqual(self.pairs()[-1], (("tcp", CONFIRM), ("udp", CONFIRM)))
        # Ответы перестали возвращаться: этот запрос ещё идёт на порт
        # подтверждения, следующий - снова на порт запроса.
        self.server.answers.update(tcp="silent", udp="no_answer")
        self.tick()
        self.assertEqual(self.pairs()[-1], (("tcp", CONFIRM), ("udp", CONFIRM)))
        self.tick()
        self.assertEqual(self.pairs()[-1], (("tcp", PORT), ("udp", PORT)))

    def test_silent_entry_is_probed_on_the_probe_port_only(self) -> None:
        self.server.answers.update(tcp="silent", udp="no_answer")
        self.silence(300)
        self.assertEqual({port for _protocol, port in self.server.sent}, {PORT})


class FakeSocket:
    """Сокет, который ведёт себя заданным образом: outcome - что случится."""

    def __init__(self, family: int, kind: int, outcome: str, log: list) -> None:
        self.kind, self.outcome, self.log = kind, outcome, log
        log.append(("socket", family, kind))

    def __enter__(self) -> "FakeSocket":
        return self

    def __exit__(self, *_error: object) -> None:
        self.log.append(("closed",))

    def settimeout(self, value: float) -> None:
        self.log.append(("timeout", value))

    def connect(self, address: tuple[str, int]) -> None:
        self.log.append(("connect", address))
        if self.kind == socket.SOCK_STREAM:
            if self.outcome == "refused":
                raise ConnectionRefusedError
            if self.outcome == "timeout":
                raise socket.timeout
            if self.outcome == "unreachable":
                raise OSError(113, "No route to host")

    def send(self, data: bytes) -> int:
        self.log.append(("send", len(data)))
        return len(data)

    def recv(self, _size: int) -> bytes:
        if self.outcome == "refused":
            raise ConnectionRefusedError
        if self.outcome == "timeout":
            raise socket.timeout
        return b"x"


class SocketTests(unittest.TestCase):
    def probe(self, protocol: str, outcome: str) -> str:
        self.log: list = []
        factory = lambda family, kind: FakeSocket(family, kind, outcome, self.log)  # noqa: E731
        with mock.patch.object(probe.socket, "socket", factory):
            if protocol == "tcp":
                return probe.tcp_probe(ENTRY, PORT, 4)
            return probe.udp_probe(ENTRY, PORT, 2, b"z" * 40)

    def test_tcp_refusal_is_an_answer_and_a_timeout_is_silence(self) -> None:
        # Отказ - тоже ответ: пакет дошёл до ENTRY и вернулся.
        self.assertEqual(self.probe("tcp", "refused"), "answered")
        self.assertIn(("socket", socket.AF_INET, socket.SOCK_STREAM), self.log)
        self.assertIn(("timeout", 4), self.log)
        self.assertIn(("connect", (ENTRY, PORT)), self.log)
        self.assertEqual(self.probe("tcp", "open"), "answered")
        self.assertEqual(self.probe("tcp", "timeout"), "silent")
        self.assertEqual(self.probe("tcp", "unreachable"), "silent")
        self.assertEqual(self.log[-1], ("closed",), "сокет закрывается и после неудачи")

    def test_udp_answer_is_the_refusal_on_the_next_read(self) -> None:
        self.assertEqual(self.probe("udp", "refused"), "answered")
        # Сокет соединён с адресом ENTRY: иначе ядро не сообщило бы об отказе.
        self.assertEqual(
            self.log,
            [("socket", socket.AF_INET, socket.SOCK_DGRAM), ("timeout", 2), ("connect", (ENTRY, PORT)),
             ("send", 40), ("closed",)],
        )
        # Отсутствие ответа - не доказательство потери, и называется оно иначе, чем у TCP.
        self.assertEqual(self.probe("udp", "timeout"), "no_answer")
        self.assertEqual(self.probe("udp", "open"), "answered")

    @unittest.skipUnless(sys.platform.startswith("linux"), "поведение ядра Linux")
    def test_closed_local_port_answers_both_real_probes(self) -> None:
        # Настоящие сокеты и настоящее ядро: порт, на котором никто не слушает,
        # отвечает отказом на TCP и сообщением «порт недоступен» на UDP.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
            holder.bind(("127.0.0.1", 0))
            port = holder.getsockname()[1]
        self.assertEqual(probe.tcp_probe("127.0.0.1", port, 2), "answered")
        self.assertEqual(probe.udp_probe("127.0.0.1", port, 2, os.urandom(40)), "answered")


class StatusTests(ProbeCase):
    def lines(self, state: dict) -> str:
        return "\n".join(probe.status_lines(self.cfg, state, self.now))

    def test_heard_entry(self) -> None:
        state = self.ticks(3, traffic=True)
        text = self.lines(state)
        self.assertIn("ENTRY: слышен: пакеты туннеля приходили 0 с назад", text)
        self.assertIn("Запросы: не отправляются, пока ENTRY слышен; начнутся через 90 с его молчания", text)
        self.assertNotIn("Последний TCP", text)
        self.assertEqual(
            probe.report_row(self.cfg, state, self.now),
            ("INFO", "обратная проверка: ENTRY слышен", "запросы не отправляются", ""),
        )

    def test_silence_names_the_time_the_probes_and_both_answers(self) -> None:
        self.server.answers["udp"] = "no_answer"
        state = self.silence(180)
        text = self.lines(state)
        self.assertRegex(text, r"ENTRY: не слышен с \d\d-\d\d \d\d:\d\d UTC \(3 мин\)")
        self.assertIn("Запросы: отправлено пар: 4; следующий через 30 с", text)
        self.assertIn(f"Последний TCP: 0 с назад на порт подтверждения {CONFIRM}: ENTRY ответил", text)
        self.assertIn(
            f"Последний UDP: 0 с назад на порт запроса {PORT}: ответа нет; для UDP это потерю не доказывает", text
        )
        self.assertIn(f"Куда идут запросы: {ENTRY}, TCP и UDP, порты {PORT} и {CONFIRM}; с собственного адреса", text)
        self.assertNotRegex(text, r"[\x00-\x09\x0b-\x1f]")
        level, label, value, hint = probe.report_row(self.cfg, state, self.now)
        self.assertEqual((level, label), ("INFO", "обратная проверка: ENTRY не слышен 3 мин"))
        self.assertEqual(value, "запросов отправлено: 4; TCP: ответ есть; UDP: ответа нет")
        self.assertIn("exit-path status на ENTRY", hint)

    def test_report_is_information_whatever_happens(self) -> None:
        # Это измерение: замечанием каскада оно не становится ни в каком состоянии.
        self.server.answers.update(tcp="silent", udp="no_answer")
        silent = self.silence(900)
        stale = dict(silent, checked=self.now - 1000)
        never = probe.empty_state(self.now)
        for state in (silent, stale, never):
            self.assertEqual(probe.report_row(self.cfg, state, self.now)[0], "INFO")
        self.assertIn("состояние неизвестно", probe.report_row(self.cfg, stale, self.now)[1])
        self.assertIn("kalimera-reverse-probe.timer", probe.report_row(self.cfg, stale, self.now)[3])

    def test_cold_standby_says_that_long_silence_is_ordinary(self) -> None:
        self.cfg = probe.Config(dict(self.document, cold_standby=True))
        state = self.silence(300)
        self.assertIn("Холодный резерв: включён", self.lines(state))
        self.cfg = probe.Config(self.document)
        self.assertNotIn("Холодный резерв", self.lines(state))

    def test_past_silence_and_old_probes_are_marked(self) -> None:
        self.silence(180)
        state = self.tick(traffic=True)
        text = self.lines(state)
        self.assertRegex(text, r"Прошлое молчание: с \d\d-\d\d \d\d:\d\d UTC, длилось 3 мин; отправлено пар: 4")
        self.assertIn("(до того как ENTRY снова стал слышен)", text)

    def test_terminal_screen_has_a_section_and_the_summary_at_the_bottom(self) -> None:
        state = self.silence(180)
        plain = probe.status_screen(self.cfg, state, self.now, probe.KalimeraUi(io.StringIO(), fancy=False, width=99))
        fancy = probe.status_screen(self.cfg, state, self.now, probe.KalimeraUi(io.StringIO(), fancy=True, width=99))
        text = "\n".join(plain)
        self.assertIn("KalimeraWG · обратная проверка", plain[0])
        self.assertIn("резервный EXIT", plain[0])
        self.assertIn("▌ СОСТОЯНИЕ", text)
        self.assertIn("INFO  reverse-probe: обратная проверка: ENTRY не слышен 3 мин", text)
        self.assertLess(text.index("▌ СОСТОЯНИЕ"), text.index("┌"))
        self.assertTrue(all(len(line) <= 99 for line in plain), "строки не шире экрана")
        self.assertNotIn("\033", text)
        # Оформленный экран отличается от простого только цветом и знаком отметки.
        self.assertIn("\033", "\n".join(fancy))
        marks = str.maketrans("", "", "●○↑✓!·")
        self.assertEqual(
            [re.sub(r"\033\[[0-9;]*m", "", line).translate(marks) for line in fancy],
            [line.translate(marks) for line in plain],
        )


class CommandLineTests(ProbeCase):
    def setUp(self) -> None:
        super().setUp()
        self.config_path = self.dir / "config.json"
        self.config_path.write_text(json.dumps(self.document), encoding="utf-8")

    def main(self, *arguments: str, root: bool = True, style: str = "plain") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(probe.os, "geteuid", return_value=0 if root else 1000), \
                mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": style}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = probe.main(list(arguments), config_path=self.config_path)
        return code, out.getvalue(), err.getvalue()

    def test_status_is_the_default_and_needs_no_root(self) -> None:
        code, out, _err = self.main(root=False)
        self.assertEqual(code, 0)
        self.assertIn("ENTRY: слышен", out)
        self.assertNotIn("\033", out)
        code, fancy, _err = self.main("status", root=False, style="fancy")
        self.assertEqual(code, 0)
        self.assertIn("\033", fancy)
        self.assertIn("reverse-probe: обратная проверка", fancy)

    def test_tick_runs_only_as_root(self) -> None:
        code, _out, err = self.main("tick", root=False)
        self.assertEqual(code, 2)
        self.assertIn("от root", err)
        self.assertFalse((self.dir / "run" / "state.json").exists())
        self.assertEqual(self.main("tick")[0], 0)
        self.assertTrue((self.dir / "run" / "state.json").exists())

    def test_machine_outputs(self) -> None:
        self.main("tick")
        code, out, _err = self.main("status", "--json", root=False)
        document = json.loads(out)
        self.assertEqual((code, document["silent"], document["stale"]), (0, False, False))
        self.assertIn("heard_at", document["state"])
        code, out, _err = self.main("status", "--report", root=False)
        self.assertEqual(out.rstrip("\n").split("\x1f")[:2], ["INFO", "обратная проверка: ENTRY слышен"])

    def test_json_says_silent_only_while_the_program_runs(self) -> None:
        # По этому признаку сводный экран сервера решает, показывать ли строку.
        real = probe.time.time
        self.main("tick")
        with mock.patch.object(probe.time, "time", lambda: real() + 120):
            self.assertIs(json.loads(self.main("status", "--json")[1])["silent"], True)
        with mock.patch.object(probe.time, "time", lambda: real() + 4000):
            document = json.loads(self.main("status", "--json")[1])
        self.assertEqual((document["silent"], document["stale"]), (False, True))

    def test_unknown_arguments_and_bad_settings_are_refused(self) -> None:
        for arguments in (["status", "--config", "x"], ["down"], ["probe"]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                probe.main(arguments, config_path=self.config_path)
        for broken in (
            dict(self.document, confirm_port=PORT),
            dict(self.document, peer_ipv4="entry.invalid"),
            dict(self.document, quiet_seconds=5),
            dict(self.document, fast_interval_seconds=[60, 30]),
            dict(self.document, udp_payload_bytes=[32, 4000]),
            {key: value for key, value in self.document.items() if key != "port"},
        ):
            self.config_path.write_text(json.dumps(broken), encoding="utf-8")
            code, _out, err = self.main("status")
            self.assertEqual(code, 2, broken)
            self.assertIn("Настройки обратной проверки не читаются", err)


# --- Роль на EXIT ---


def environment() -> jinja2.Environment:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, trim_blocks=True, keep_trailing_newline=True)
    env.filters["bool"] = lambda value: value is True or str(value).strip().lower() in ("true", "yes", "1", "on")
    env.filters["to_nice_json"] = lambda value, **kwargs: json.dumps(value, indent=4, **kwargs)
    env.filters["quote"] = lambda value: "'" + str(value).replace("'", "'\\''") + "'"
    return env


def role_defaults() -> dict:
    return yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))


def render_role(name: str, **extra: object) -> str:
    variables = dict(
        role_defaults(),
        security_interserver_peer_ipv4=ENTRY,
        exit_awg_interface="awg3",
        inventory_hostname="exit-standby-managed",
        groups={"exit": ["exit-managed", "exit-standby-managed"]},
    )
    variables.update(extra)
    return environment().from_string((ROLE / "templates" / name).read_text(encoding="utf-8")).render(**variables)


class RoleTemplateTests(unittest.TestCase):
    def test_default_settings_load_into_the_program(self) -> None:
        document = json.loads(render_role("config.json.j2"))
        cfg = probe.Config(document)
        self.assertEqual((cfg.peer, cfg.awg_interface, cfg.port, cfg.confirm_port), (ENTRY, "awg3", 4436, 4437))
        self.assertEqual((cfg.quiet_seconds, cfg.fast_seconds), (90, 600))
        self.assertEqual((cfg.fast_interval, cfg.slow_interval), ((30, 60), (180, 540)))
        self.assertEqual((cfg.tcp_timeout, cfg.udp_wait, cfg.payload_range), (4.0, 2.0, (32, 96)))
        self.assertEqual(cfg.state_dir, Path("/run/kalimera-reverse-probe"))
        self.assertEqual((cfg.server_label, cfg.cold_standby), ("резервный EXIT", True))

    def test_label_and_cold_standby_follow_the_inventory(self) -> None:
        primary = json.loads(render_role("config.json.j2", inventory_hostname="exit-managed"))
        self.assertEqual(primary["server_label"], "основной EXIT")
        warm = json.loads(render_role("config.json.j2", entry_exit_path_cold_standby=False))
        self.assertIs(warm["cold_standby"], False)
        userspace = json.loads(render_role("config.json.j2", awg3_transit_enabled=True))
        self.assertIs(userspace["cold_standby"], False)

    def test_rare_probes_are_no_more_frequent_than_the_heartbeat_of_entry(self) -> None:
        selector_defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(
            role_defaults()["exit_reverse_probe_slow_interval_seconds"],
            selector_defaults["entry_exit_path_cold_heartbeat_seconds"],
        )

    def test_service_runs_one_hardened_check(self) -> None:
        unit = render_role("kalimera-reverse-probe.service.j2")
        for line in (
            "Type=oneshot", "ExecStart=/usr/local/sbin/kalimera-reverse-probe tick", "NoNewPrivileges=true",
            "ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true", "ReadWritePaths=/run",
            "ConditionPathExists=/etc/kalimera-reverse-probe/config.json",
        ):
            self.assertIn(line + "\n", unit)
        self.assertIn("awg-quick@awg3.service", unit)
        # Сроки ожидания ответов вместе короче срока службы.
        defaults = role_defaults()
        waits = defaults["exit_reverse_probe_tcp_timeout_seconds"] + defaults["exit_reverse_probe_udp_wait_seconds"]
        self.assertLess(waits, int(re.search(r"TimeoutStartSec=(\d+)", unit).group(1)))

    def test_timer_runs_every_half_minute(self) -> None:
        timer = render_role("kalimera-reverse-probe.timer.j2")
        self.assertIn("OnUnitActiveSec=30s\n", timer)
        self.assertIn("OnBootSec=45s\n", timer)
        self.assertIn("WantedBy=timers.target\n", timer)


class RoleTests(unittest.TestCase):
    TASKS = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")

    def test_feature_is_off_by_default(self) -> None:
        self.assertIs(role_defaults()["exit_reverse_probe_enabled"], False)
        example = yaml.safe_load(
            (ROOT / "inventory" / "example" / "group_vars" / "all" / "main.yml").read_text(encoding="utf-8")
        )
        self.assertIs(example["exit_reverse_probe_enabled"], False)
        self.assertEqual(
            (role_defaults()["exit_reverse_probe_port"], role_defaults()["exit_reverse_probe_confirm_port"]),
            (4436, 4437),
        )

    def test_every_task_is_limited_to_exit_and_to_the_toggle(self) -> None:
        tasks = yaml.safe_load(self.TASKS)
        self.assertGreater(len(tasks), 8)
        for task in tasks:
            if "ansible.builtin.meta" in task:
                continue
            with self.subTest(task=task["name"]):
                self.assertIn("awg_node_role == 'exit'", task["when"])
                self.assertTrue(
                    "exit_reverse_probe_enabled | bool" in task["when"]
                    or "not (exit_reverse_probe_enabled | bool)" in task["when"]
                )

    def test_disabling_removes_everything(self) -> None:
        tasks = {task["name"]: task for task in yaml.safe_load(self.TASKS) if "name" in task}
        removed = tasks["Удаление файлов выключенной обратной проверки"]["loop"]
        self.assertEqual(
            removed,
            [
                "/etc/systemd/system/{{ exit_reverse_probe_timer_name }}",
                "/etc/systemd/system/{{ exit_reverse_probe_service_name }}",
                "{{ exit_reverse_probe_command_path }}",
                "{{ exit_reverse_probe_script_path }}",
                "{{ exit_reverse_probe_config_dir }}",
                "{{ exit_reverse_probe_state_dir }}",
            ],
        )
        stop = tasks["Остановка таймера выключенной обратной проверки"]
        self.assertEqual(stop["ansible.builtin.systemd_service"]["state"], "stopped")
        self.assertIs(stop["ansible.builtin.systemd_service"]["enabled"], False)
        # Всё, что роль ставит, она же и снимает: других путей в ней нет.
        installed = {
            path for path in re.findall(r"(?:dest|path): \"([^\"]+)\"", self.TASKS) if "item" not in path
        }
        units = {"{{ exit_reverse_probe_service_name }}", "{{ exit_reverse_probe_timer_name }}"}
        self.assertEqual(
            installed - units,
            {"{{ exit_reverse_probe_script_path }}", "{{ exit_reverse_probe_command_path }}",
             "{{ exit_reverse_probe_config_dir }}", "{{ exit_reverse_probe_config_dir }}/config.json"},
        )
        for path in installed:
            where = f"/etc/systemd/system/{path}" if path in units else path
            self.assertTrue(any(where.startswith(item) for item in removed), path)

    def test_role_changes_no_firewall_and_no_routes_on_exit(self) -> None:
        # Запросы - исходящие соединения сервера: открывать на EXIT нечего.
        for word in ("ufw", "iptables", "ip rule", "ip route", "sysctl"):
            self.assertNotIn(word, re.sub(r"(?m)^#.*$", "", self.TASKS))
        program = PROGRAM.read_text(encoding="utf-8")
        body = program[program.index("# <<< kalimera-ui"):]
        for word in ("iptables", '"ip"', "ufw", '"set"', '"systemctl"'):
            self.assertNotIn(word, body)
        # Команд системы две: запись в журнал и чтение счётчика туннеля.
        self.assertEqual(
            re.findall(r"run\(\[([^\]]+)\]", body),
            ['logger, "-t", "kalimera-reverse-probe", message', '"awg", "show", cfg.awg_interface, "transfer"'],
        )
        security = (ROOT / "roles" / "security" / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertNotIn("reverse_probe", security)

    def test_role_stands_before_operations_in_both_playbooks(self) -> None:
        for playbook in ("site.yml", "exit.yml"):
            plays = yaml.safe_load((ROOT / "playbooks" / playbook).read_text(encoding="utf-8"))
            play = next(item for item in plays if item.get("hosts") == "exit" and "roles" in item)
            roles = [item["role"] if isinstance(item, dict) else item for item in play["roles"]]
            with self.subTest(playbook=playbook):
                self.assertLess(roles.index("security"), roles.index("exit_reverse_probe"))
                # Манифест целостности и проверки состояния собираются после роли.
                self.assertLess(roles.index("exit_reverse_probe"), roles.index("operations"))
                self.assertLess(roles.index("exit_reverse_probe"), roles.index("health"))
                entry = next(item for item in play["roles"]
                             if isinstance(item, dict) and item["role"] == "exit_reverse_probe")
                self.assertEqual(entry["when"], "awg_adoption_mode == 'apply'")
        site = (ROOT / "playbooks" / "site.yml").read_text(encoding="utf-8")
        self.assertEqual(site.count("role: exit_reverse_probe"), 1)

    def test_health_checks_are_deterministic_and_guarded(self) -> None:
        health = (ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2").read_text(encoding="utf-8")
        start = health.index("# Обратная проверка: здесь проверяется только то, что установлено")
        guard = health.rindex("{% if ", 0, start)
        self.assertEqual(health[guard:start].strip(), "{% if exit_reverse_probe_enabled | default(false) | bool %}")
        block = health[start:health.index("{% endif %}", start)]
        self.assertEqual(
            re.findall(r"^check '([^']+)' (\S+)$", block, flags=re.MULTILINE),
            [
                ("таймер обратной проверки", "reverse_probe_timer_ready"),
                ("программа и настройки обратной проверки установлены", "reverse_probe_files_present"),
            ],
        )
        # Блок стоит в ветви EXIT, а то, что зависит от сети, в строгую проверку
        # deploy не входит.
        self.assertLess(health.index("{% elif awg_node_role == 'exit' %}"), start)
        self.assertLess(start, health.index("{% elif awg_node_role == 'front' %}"))
        code = "\n".join(line for line in block.splitlines() if not line.startswith("#"))
        for outside in ("reverse-probe status", "state.json", "/dev/tcp", "ping", "curl", "awg show", "iptables"):
            self.assertNotIn(outside, code)

    def test_self_heal_knows_both_checks_and_the_unit(self) -> None:
        heal = (ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'таймер обратной проверки')\n            plan_action=timer_reverse_probe ;;", heal)
        self.assertIn(
            "'программа и настройки обратной проверки установлены')\n            plan_reason=deploy ;;", heal
        )
        self.assertIn("timer_reverse_probe) systemctl enable --now {{ exit_reverse_probe_timer_name", heal)
        units = heal[heal.index("classify_unit() {"):heal.index("exit_path_uses_standby() {")]
        self.assertRegex(units, r"\|kalimera-reverse-probe\.service\|[^\n]+\n +plan_action=\"unit_rerun:\$1\"")

    def test_integrity_manifest_lists_the_program_only_while_enabled(self) -> None:
        manifest = (ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2").read_text(
            encoding="utf-8"
        )
        start = manifest.index("{% if awg_node_role == 'exit' and (exit_reverse_probe_enabled | default(false) | bool) %}")
        block = manifest[start:manifest.index("{% endif %}", start)]
        for path in (
            "{{ exit_reverse_probe_script_path | default('/usr/local/sbin/kalimera-reverse-probe') }}",
            "{{ exit_reverse_probe_config_dir | default('/etc/kalimera-reverse-probe') }}/config.json",
            "/etc/systemd/system/{{ exit_reverse_probe_service_name | default('kalimera-reverse-probe.service') }}",
            "/etc/systemd/system/{{ exit_reverse_probe_timer_name | default('kalimera-reverse-probe.timer') }}",
        ):
            self.assertIn(path + "\n", block)

    def test_audit_has_nothing_to_learn(self) -> None:
        # Программа не слушает портов и не хранит секретов, а цепочку
        # переключателя путей на ENTRY аудит не разбирает - как и ту, которой
        # закрыт прямой транспорт.
        audit = (ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2").read_text(encoding="utf-8")
        for word in ("KALIMERA-TRANSIT", "KALIMERA-REVERSE", "reverse_probe"):
            self.assertNotIn(word, audit)

    def test_defaults_used_by_other_roles_match_the_role(self) -> None:
        # Шаблоны других ролей подставляют значения сами: роль в их play не входит.
        defaults = role_defaults()
        sources = "".join(
            (ROOT / path).read_text(encoding="utf-8")
            for path in (
                "roles/entry_exit_path/templates/config.json.j2",
                "roles/entry_exit_path/tasks/main.yml",
                "roles/health/templates/awg-health.sh.j2",
                "roles/health/templates/awg-self-heal.sh.j2",
                "roles/operations/templates/awg-managed-integrity.sh.j2",
                "roles/cascade_check/templates/kalimera-report.sh.j2",
            )
        )
        found = re.findall(r"(exit_reverse_probe_[a-z_]+) \| default\(([^()]+)\)", sources)
        self.assertGreater(len(found), 15)
        for name, literal in found:
            with self.subTest(name=name):
                self.assertEqual(yaml.safe_load(literal), defaults[name])


class ServerReportTests(unittest.TestCase):
    REPORT = (ROOT / "roles" / "cascade_check" / "templates" / "kalimera-report.sh.j2").read_text(encoding="utf-8")

    def run_check(self, tool_body: str | None) -> str:
        bash = shutil.which("bash")
        if bash is None or sys.platform.startswith("win"):
            self.skipTest("нужен bash на Linux")
        body = self.REPORT[self.REPORT.index("check_reverse_probe() {"):self.REPORT.index("# Перезагрузка после обновления.")]
        with tempfile.TemporaryDirectory() as folder:
            tool = Path(folder) / "reverse-probe"
            if tool_body is not None:
                tool.write_text(tool_body, encoding="utf-8")
                tool.chmod(0o755)
            script = (
                'add() { printf "%s|" "$@"; echo; }\n'
                f"reverse_probe='{tool}'\n" + body + "check_reverse_probe\n"
            )
            result = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_row_of_the_program_is_an_ordinary_row(self) -> None:
        out = self.run_check(
            "#!/bin/sh\nprintf 'INFO\\037обратная проверка: ENTRY не слышен 3 ч\\037запросов отправлено: 40\\037подсказка\\n'\n"
        )
        self.assertEqual(out, "OK|обратная проверка: ENTRY не слышен 3 ч|запросов отправлено: 40|подсказка|\n")

    def test_missing_or_silent_program_adds_nothing(self) -> None:
        # Установлена ли программа, проверяет awg-health; здесь замечаний нет.
        self.assertEqual(self.run_check(None), "")
        self.assertEqual(self.run_check("#!/bin/sh\nexit 2\n"), "")
        self.assertEqual(self.run_check("#!/bin/sh\nprintf 'WARN\\037что-то\\037\\037\\n'\n"), "")

    def test_row_is_built_only_on_exit_with_the_feature(self) -> None:
        self.assertIn("        EXIT)\n            check_exit_warp\n            check_reverse_probe\n", self.REPORT)
        self.assertIn(
            "if ((awg_node_role | default('')) == 'exit' and (exit_reverse_probe_enabled | default(false) | bool)) else '')",
            self.REPORT,
        )
        body = self.REPORT[self.REPORT.index("check_reverse_probe() {"):self.REPORT.index("# Перезагрузка после обновления.")]
        for level in ("WARN", "FAIL"):
            self.assertNotIn(level, body)


class GatewayTests(unittest.TestCase):
    GATEWAY = (ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2").read_text(encoding="utf-8")

    def branch(self) -> str:
        return self.GATEWAY[self.GATEWAY.index("    reverse-probe)\n"):self.GATEWAY.index("    exit-warp)\n")]

    def test_gateway_allows_only_the_status(self) -> None:
        branch = self.branch()
        self.assertIn("''|'status'|'status --json'|'status --report')", branch)
        self.assertIn("echo 'Разрешено: reverse-probe status' >&2\n        exit 2", branch)
        self.assertNotIn("'tick'", branch)
        tools = (ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2").read_text(encoding="utf-8")
        self.assertIn('    function reverse-probe { _kalimera_admin reverse-probe "$@"; }\n', tools)

    def test_gateway_branch_refuses_the_internal_command(self) -> None:
        bash = shutil.which("bash")
        if bash is None or sys.platform.startswith("win"):
            self.skipTest("нужен bash на Linux")
        with tempfile.TemporaryDirectory() as folder:
            tool = Path(folder) / "reverse-probe"
            tool.write_text('#!/bin/sh\necho "run:$*"\n', encoding="utf-8")
            tool.chmod(0o755)
            # Здесь проверяется разбор аргументов ветки. Нужен ли форме пароль sudo,
            # решает общая функция шлюза: её проверяет tests/test_audit_owner_gateway.py.
            script = ('view_or_password() { :; }\ncommand_name=reverse-probe\ncase "$command_name" in\n'
                      + self.branch().replace("/usr/local/sbin/reverse-probe", str(tool)) + "esac\n")
            for arguments, code, text in (
                ([], 0, "run:\n"), (["status"], 0, "run:status\n"), (["status", "--json"], 0, "run:status --json\n"),
                (["status", "--report"], 0, "run:status --report\n"),
                (["tick"], 2, ""), (["status", "--config"], 2, ""), (["status", "tick"], 2, ""),
            ):
                result = subprocess.run([bash, "-c", script, "gateway", *arguments], capture_output=True, text=True)
                with self.subTest(arguments=arguments):
                    self.assertEqual((result.returncode, result.stdout), (code, text))
            # Функция выключена: команды на сервере нет, и шлюз говорит почему.
            tool.unlink()
            result = subprocess.run([bash, "-c", script, "gateway", "status"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 127)
            self.assertIn("обратная проверка не включена", result.stderr)

    def test_deploy_flags_are_known_to_the_gateway(self) -> None:
        for flag in ("--enable-reverse-probe", "--disable-reverse-probe"):
            self.assertIn(f"'--resume {flag}'|", self.GATEWAY)
            self.assertIn(f"{flag},", self.GATEWAY)
        password = self.GATEWAY[
            self.GATEWAY.index("'--resume --replace-front'|"):self.GATEWAY.index('password_only "kalimera-deploy')
        ]
        self.assertNotIn("reverse-probe", password)


# --- Переключатель путей на ENTRY: межсетевой экран ---


class CountingFirewall(FakeFirewall):
    """Межсетевой экран ENTRY со счётчиками пакетов правил обратной проверки."""

    def __init__(self) -> None:
        super().__init__()
        self.packets: dict[str, int] = {}

    def arrive(self, name: str, protocol: str, kind: str, count: int = 1) -> str:
        """Пакет от сервера пути: возвращает, чем ответил межсетевой экран."""
        marker = f"reverse:{name}:{protocol}:{kind}"
        for rule in self.chains.get(CHAIN, []):
            if marker in rule:
                self.packets[marker] = self.packets.get(marker, 0) + count
                return rule[-1]
        return "UFW"

    def run(self, argv: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
        if list(argv[:3]) == ["iptables", "-w", "10"] and argv[3] == "-nvxL":
            chain = argv[4]
            if chain not in self.chains:
                return subprocess.CompletedProcess(argv, 1, "", "No chain/target/match by that name.")
            # Так печатает iptables 1.8.10 из Ubuntu 24.04: протокол числом.
            lines = [
                f"Chain {chain} (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
            ]
            for rule in self.chains[chain]:
                marker = rule[rule.index("--comment") + 1]
                protocol = rule[rule.index("-p") + 1]
                number = {"tcp": 6, "udp": 17}[protocol]
                lines.append(
                    f"{self.packets.get(marker, 0):8d} {0:8d} REJECT     {number}    --  *      *       "
                    f"{rule[rule.index('-s') + 1]:20s} 0.0.0.0/0            {protocol} "
                    f"dpt:{rule[rule.index('--dport') + 1]} /* {marker} */ reject-with {rule[-1]}"
                )
            return subprocess.CompletedProcess(argv, 0, "\n".join(lines) + "\n", "")
        if list(argv[:3]) == ["iptables", "-w", "10"] and argv[3] == "-Z":
            self.changes.append(list(argv[3:]))
            if self.broken or argv[4] not in self.chains:
                return subprocess.CompletedProcess(argv, 1, "", "")
            self.packets.clear()
            return subprocess.CompletedProcess(argv, 0, "", "")
        result = super().run(argv, **kwargs)
        if argv[3] == "-F" and result.returncode == 0 and argv[4] == CHAIN:
            self.packets.clear()
        return result


def selector_document(reverse: dict | None = REVERSE, **extra: object) -> dict:
    document = {
        "paths": [
            dict(path_document("primary", "основной EXIT", "awg3", 77, PRIMARY_ADDRESS), server_address=PRIMARY_ADDRESS),
            dict(path_document("standby", "резервный EXIT", "awg4", 78, STANDBY_ADDRESS), server_address=STANDBY_ADDRESS),
        ],
        "probe_targets": [["192.0.2.1", 443]],
        "probe_quorum": 1,
        "probe_timeout_seconds": 1,
        "fail_threshold": 3,
        "failback_seconds": 900,
        "table": 100,
        "state_dir": "/nonexistent/run",
        "mode_file": "/nonexistent/mode",
        **extra,
    }
    if reverse is not None:
        document["reverse_probe"] = dict(reverse)
    return document


def expected_rules(name: str, address: str) -> list[list[str]]:
    rules = []
    for kind, port in (("probe", PORT), ("confirm", CONFIRM)):
        for protocol, answer in (("tcp", "tcp-reset"), ("udp", "icmp-port-unreachable")):
            marker = f"reverse:{name}:{protocol}:{kind}"
            rules.append(
                ["-s", address, "-p", protocol, "--dport", str(port), "-m", "comment", "--comment", marker,
                 "-j", "REJECT", "--reject-with", answer]
            )
    return rules


class EntryFirewallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = selector.Config(selector_document())
        self.firewall = CountingFirewall()
        self.pristine = copy.deepcopy(self.firewall.chains)
        patcher = mock.patch.object(selector.subprocess, "run", side_effect=self.firewall.run)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.logs: list[str] = []
        patcher = mock.patch.object(selector, "log", self.logs.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.state = selector.empty_state()

    def sync(self) -> dict[str, int] | None:
        self.firewall.changes.clear()
        return selector.sync_reverse_firewall(self.cfg, self.state)

    def test_four_rules_for_each_exit_ahead_of_ufw(self) -> None:
        self.assertEqual(self.sync(), {})
        chains = self.firewall.chains
        self.assertEqual(
            chains[CHAIN], expected_rules("primary", PRIMARY_ADDRESS) + expected_rules("standby", STANDBY_ADDRESS)
        )
        # Раньше правил UFW: входящая политика ENTRY - отказ без ответа.
        self.assertEqual(chains["INPUT"], [["-j", CHAIN]] + self.pristine["INPUT"])
        # Исходящие правила ENTRY не трогаются, и других цепочек не появилось.
        self.assertEqual(chains["OUTPUT"], self.pristine["OUTPUT"])
        self.assertEqual(set(chains), {"INPUT", "OUTPUT", CHAIN})
        self.assertEqual(self.state["reverse_chain"], CHAIN)

    def test_rules_answer_only_the_exit_addresses_and_only_with_a_refusal(self) -> None:
        self.sync()
        for rule in self.firewall.chains[CHAIN]:
            self.assertIn(rule[rule.index("-s") + 1], (PRIMARY_ADDRESS, STANDBY_ADDRESS))
            self.assertEqual(rule[rule.index("-j") + 1], "REJECT")
            self.assertIn(int(rule[rule.index("--dport") + 1]), (PORT, CONFIRM))
        self.assertEqual(self.firewall.arrive("primary", "tcp", "probe"), "tcp-reset")
        self.assertEqual(self.firewall.arrive("standby", "udp", "confirm"), "icmp-port-unreachable")

    def test_second_check_changes_nothing(self) -> None:
        self.sync()
        self.assertEqual(self.sync(), {marker: 0 for marker in self.markers()})
        self.assertEqual(self.firewall.changes, [], "без пакетов нет ни пересборки, ни обнуления")

    def markers(self) -> list[str]:
        return [
            f"reverse:{name}:{protocol}:{kind}"
            for name in ("primary", "standby")
            for kind in ("probe", "confirm")
            for protocol in ("tcp", "udp")
        ]

    def test_counters_are_read_and_zeroed(self) -> None:
        self.sync()
        self.firewall.arrive("standby", "tcp", "probe", 3)
        self.firewall.arrive("standby", "udp", "probe")
        counters = self.sync()
        self.assertEqual(counters["reverse:standby:tcp:probe"], 3)
        self.assertEqual(counters["reverse:standby:udp:probe"], 1)
        self.assertEqual(sum(counters.values()), 4)
        self.assertEqual(self.firewall.changes, [["-Z", CHAIN]])
        self.assertEqual(sum(self.sync().values()), 0)

    def test_chain_stands_behind_the_one_that_closes_the_direct_transport(self) -> None:
        # Та цепочка требует первого места: спор за него пересобирал бы обе.
        self.state["paths"][STANDBY]["transport"] = "tls"
        self.assertTrue(selector.sync_transport_firewall(self.cfg, self.state))
        self.sync()
        transit = self.cfg.transport_chain
        self.assertEqual(self.firewall.chains["INPUT"][:2], [["-j", transit], ["-j", CHAIN]])
        self.firewall.changes.clear()
        for _ in range(3):
            self.assertTrue(selector.sync_transport_firewall(self.cfg, self.state))
            self.assertIsNotNone(selector.sync_reverse_firewall(self.cfg, self.state))
        self.assertEqual(self.firewall.changes, [])
        # Обратный порядок появления: сначала обратная проверка, потом закрытый транспорт.
        self.state["paths"][STANDBY]["transport"] = "awg"
        selector.sync_transport_firewall(self.cfg, self.state)
        self.assertEqual(self.firewall.chains["INPUT"][0], ["-j", CHAIN])
        self.state["paths"][STANDBY]["transport"] = "tls"
        selector.sync_transport_firewall(self.cfg, self.state)
        self.assertEqual(self.firewall.chains["INPUT"][:2], [["-j", transit], ["-j", CHAIN]])
        self.assertEqual(self.sync(), {marker: 0 for marker in self.markers()})
        self.assertEqual(self.firewall.changes, [])

    def test_rebuilt_firewall_gets_the_chain_back_without_losing_the_count(self) -> None:
        self.sync()
        self.firewall.arrive("primary", "tcp", "probe")
        # Пересборка UFW убрала подключение цепочки.
        self.firewall.chains["INPUT"] = [["-j", "ufw-before-input"]]
        counters = self.sync()
        self.assertEqual(counters["reverse:primary:tcp:probe"], 1)
        self.assertEqual(self.firewall.chains["INPUT"][0], ["-j", CHAIN])
        self.assertEqual(self.firewall.chains["INPUT"].count(["-j", CHAIN]), 1)
        # Цепочку очистили или удалили совсем.
        self.firewall.chains[CHAIN].clear()
        self.sync()
        self.assertEqual(len(self.firewall.chains[CHAIN]), 8)
        del self.firewall.chains["INPUT"][0]
        del self.firewall.chains[CHAIN]
        self.assertEqual(self.sync(), {})
        self.assertEqual(len(self.firewall.chains[CHAIN]), 8)

    def test_foreign_rule_ahead_of_the_chain_is_not_tolerated(self) -> None:
        self.sync()
        self.firewall.chains["INPUT"].insert(0, ["-s", STANDBY_ADDRESS, "-j", "DROP"])
        self.sync()
        self.assertEqual(self.firewall.chains["INPUT"][0], ["-j", CHAIN])

    def test_replaced_server_gets_new_rules_and_a_fresh_count(self) -> None:
        self.sync()
        self.firewall.arrive("primary", "tcp", "probe")
        document = selector_document()
        document["paths"][0]["server_address"] = "198.51.100.9"
        self.cfg = selector.Config(document)
        # Пакеты прежнего сервера к новому не относятся.
        self.assertEqual(self.sync(), {})
        self.assertEqual(self.firewall.chains[CHAIN][:4], expected_rules("primary", "198.51.100.9"))
        self.assertEqual(len(self.firewall.chains[CHAIN]), 8)

    def test_path_without_an_address_has_no_rules(self) -> None:
        document = selector_document()
        del document["paths"][1]["server_address"]
        document["paths"][0]["server_address"] = "не адрес"
        self.cfg = selector.Config(document)
        self.assertEqual(self.sync(), {})
        self.assertEqual(self.firewall.chains, self.pristine)

    def test_switched_off_feature_removes_the_chain(self) -> None:
        self.sync()
        self.cfg = selector.Config(selector_document(reverse=None))
        self.assertEqual(self.sync(), {})
        self.assertEqual(self.firewall.chains, self.pristine)
        self.assertEqual((self.state["reverse_chain"], self.state["reverse_rules"]), ("", []))
        # Дальше межсетевой экран не трогается и не читается вовсе.
        with mock.patch.object(selector.subprocess, "run", side_effect=AssertionError("команд быть не должно")):
            selector.manage_reverse(self.cfg, self.state, 1000)

    def test_renamed_chain_replaces_the_old_one(self) -> None:
        self.sync()
        self.cfg = selector.Config(selector_document(reverse=dict(REVERSE, chain="KALIMERA-BACK")))
        self.sync()
        self.assertNotIn(CHAIN, self.firewall.chains)
        self.assertEqual(self.firewall.chains["INPUT"][0], ["-j", "KALIMERA-BACK"])
        self.assertEqual(self.state["reverse_chain"], "KALIMERA-BACK")

    def test_rules_that_cannot_be_applied_are_reported_once(self) -> None:
        self.firewall.broken = True
        for now in (1000, 1010, 1020):
            selector.manage_reverse(self.cfg, self.state, now)
        self.assertIs(self.state["reverse_failed"], True)
        self.assertEqual(self.logs, ["правила обратной проверки на ENTRY применить не удалось"])
        self.assertIn(
            "запросы от сервера: правила на ENTRY применить не удалось, запросы не считаются",
            selector.reverse_lines(self.cfg, self.state, PRIMARY, 1020),
        )
        self.firewall.broken = False
        selector.manage_reverse(self.cfg, self.state, 1030)
        self.assertIs(self.state["reverse_failed"], False)
        self.assertEqual(len(self.firewall.chains[CHAIN]), 8)

    def test_arrivals_become_times_in_the_state_of_the_path(self) -> None:
        selector.manage_reverse(self.cfg, self.state, 1000)
        self.firewall.arrive("standby", "tcp", "probe", 3)
        self.firewall.arrive("standby", "udp", "confirm")
        selector.manage_reverse(self.cfg, self.state, 1010)
        standby, primary = self.state["paths"][STANDBY], self.state["paths"][PRIMARY]
        self.assertEqual(
            [standby[key] for key in ("reverse_tcp_probe_at", "reverse_udp_probe_at",
                                      "reverse_tcp_confirm_at", "reverse_udp_confirm_at")],
            [1010, 0, 0, 1010],
        )
        self.assertEqual(standby["reverse_address"], STANDBY_ADDRESS)
        self.assertEqual(primary["reverse_tcp_probe_at"], 0)
        # Без новых пакетов отметки остаются прежними.
        selector.manage_reverse(self.cfg, self.state, 1020)
        self.assertEqual(standby["reverse_tcp_probe_at"], 1010)
        # Состояние переживает запись и чтение.
        self.assertEqual(
            {key for key in selector.empty_state()["paths"][PRIMARY] if key.startswith("reverse_")},
            {"reverse_address", "reverse_tcp_probe_at", "reverse_udp_probe_at",
             "reverse_tcp_confirm_at", "reverse_udp_confirm_at"},
        )

    def test_replaced_server_forgets_the_arrivals_of_the_old_one(self) -> None:
        selector.manage_reverse(self.cfg, self.state, 1000)
        self.firewall.arrive("primary", "tcp", "confirm")
        selector.manage_reverse(self.cfg, self.state, 1010)
        document = selector_document()
        document["paths"][0]["server_address"] = "198.51.100.9"
        self.cfg = selector.Config(document)
        selector.manage_reverse(self.cfg, self.state, 1020)
        primary = self.state["paths"][PRIMARY]
        self.assertEqual((primary["reverse_address"], primary["reverse_tcp_confirm_at"]), ("198.51.100.9", 0))


class SelectorConfigTests(unittest.TestCase):
    def test_block_is_optional_and_the_feature_is_off_without_it(self) -> None:
        cfg = selector.Config(selector_document(reverse=None))
        self.assertIsNone(cfg.reverse)
        self.assertEqual(cfg.problems, [])
        self.assertEqual(selector.reverse_rules(cfg), [])

    def test_wrong_block_switches_off_only_the_measurement(self) -> None:
        for broken in (
            dict(REVERSE, confirm_port=PORT),
            dict(REVERSE, port=0),
            dict(REVERSE, chain="плохое имя"),
            dict(REVERSE, chain="KALIMERA-TRANSIT"),
            dict(REVERSE, fast_interval_seconds=[60, 30]),
            {key: value for key, value in REVERSE.items() if key != "port"},
            "да",
        ):
            cfg = selector.Config(selector_document(reverse=None, reverse_probe=broken))
            with self.subTest(broken=broken):
                self.assertIsNone(cfg.reverse)
                self.assertEqual(cfg.problems, ["обратная проверка задана неверно: она выключена"])

    def test_minimum_for_silence_comes_from_the_timing_of_the_exit_program(self) -> None:
        cfg = selector.Config(selector_document())
        # Сервер нёс трафик: молчание ENTRY 90 с и две пары с наибольшим частым
        # сроком 60 с, каждая ждёт проверки программы до 30 с.
        self.assertEqual(selector.reverse_minimum(cfg, resting=False), 90 + 2 * (60 + 30))
        # Сервер отдыхал в холодном резерве: запросы редкие.
        self.assertEqual(selector.reverse_minimum(cfg, resting=True), 2 * (540 + 30))
        slower = selector.Config(selector_document(reverse=dict(REVERSE, quiet_seconds=120, fast_interval_seconds=[60, 120])))
        self.assertEqual(selector.reverse_minimum(slower, resting=False), 120 + 2 * (120 + 30))


class SelectorTemplateTests(unittest.TestCase):
    ADDRESSES = {"security_interserver_peer_ipv4": "192.0.2.20", "entry_standby_exit_public_ipv4": "198.51.100.7"}

    def render(self, **extra: object) -> dict:
        from test_path_diagnosis import RoleTests

        return RoleTests().render(**dict(self.ADDRESSES, **extra))

    def test_block_appears_only_with_the_toggle(self) -> None:
        self.assertNotIn("reverse_probe", self.render())
        document = self.render(exit_reverse_probe_enabled=True)
        self.assertEqual(
            document["reverse_probe"],
            {
                "chain": "KALIMERA-REVERSE", "port": 4436, "confirm_port": 4437, "quiet_seconds": 90,
                "fast_interval_seconds": [30, 60], "slow_interval_seconds": [180, 540], "tick_seconds": 30,
            },
        )
        cfg = selector.Config(document)
        self.assertEqual(cfg.problems, [])
        self.assertEqual(len(selector.reverse_rules(cfg)), 8)

    def test_settings_of_the_exit_role_reach_the_selector(self) -> None:
        document = self.render(
            exit_reverse_probe_enabled=True, exit_reverse_probe_port=5001, exit_reverse_probe_confirm_port=5002,
            exit_reverse_probe_quiet_seconds=120, exit_reverse_probe_interval="20s",
            exit_reverse_probe_fast_interval_seconds=[40, 80], exit_reverse_probe_entry_chain="KALIMERA-BACK",
        )
        block = document["reverse_probe"]
        self.assertEqual((block["port"], block["confirm_port"], block["chain"]), (5001, 5002, "KALIMERA-BACK"))
        self.assertEqual((block["quiet_seconds"], block["tick_seconds"], block["fast_interval_seconds"]),
                         (120, 20, [40, 80]))

    def test_addresses_are_given_even_without_the_cause_of_failure(self) -> None:
        # Причина отказа выключена: адреса серверов всё равно нужны правилам.
        off = self.render(entry_exit_path_diagnosis_enabled=False)
        self.assertNotIn("server_address", off["paths"][0])
        document = self.render(entry_exit_path_diagnosis_enabled=False, exit_reverse_probe_enabled=True)
        self.assertEqual([path["server_address"] for path in document["paths"]], ["192.0.2.20", "198.51.100.7"])
        cfg = selector.Config(document)
        self.assertEqual(cfg.liveness_port, 0, "проверка адреса сервера от этого не включается")
        self.assertFalse(selector.diagnosis_enabled(cfg, PRIMARY))
        self.assertEqual(len(selector.reverse_rules(cfg)), 8)

    def test_role_checks_the_ports_and_removes_a_stale_chain(self) -> None:
        tasks = yaml.safe_load((SELECTOR_ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        by_name = {task["name"]: task for task in tasks if "name" in task}
        check = by_name["Проверка параметров обратной проверки на ENTRY"]
        self.assertEqual(
            check["when"],
            ["entry_standby_exit_enabled | default(false) | bool", "exit_reverse_probe_enabled | default(false) | bool"],
        )
        conditions = " ".join(str(item) for item in check["ansible.builtin.assert"]["that"])
        for name in ("ssh_listen_port", "security_liveness_port", "security_interserver_listen_port"):
            self.assertIn(name, conditions)
        removal = by_name["Удаление цепочки выключенной обратной проверки на ENTRY"]
        self.assertIn("not (exit_reverse_probe_enabled | default(false) | bool)", removal["when"])
        self.assertIn("not (entry_standby_exit_enabled | default(false) | bool)", removal["when"])
        script = removal["ansible.builtin.shell"]
        self.assertIn("iptables -w 10 -S \"$chain\" >/dev/null 2>&1 || exit 0", script)
        self.assertIn("-D INPUT -j \"$chain\"", script)
        # Повторный deploy без цепочки изменений не показывает.
        self.assertEqual(removal["changed_when"], "'removed' in entry_exit_path_reverse_chain.stdout")
        names = [task.get("name") for task in tasks]
        self.assertLess(names.index("Остановка таймера отключённого переключателя путей EXIT"), names.index(removal["name"]))


# --- Переключатель путей на ENTRY: отказ пути ---


class ReverseCase(DiagnosisCase):
    """Причина отказа, как в test_path_diagnosis.py, плюс запросы от EXIT."""

    def setUp(self) -> None:
        super().setUp()
        self.document["reverse_probe"] = dict(REVERSE)
        self.cfg = selector.Config(self.document)
        self.arrivals: dict[str, int] = {}
        self.reverse_ok = True
        self.synced = 0

        def sync_reverse_firewall(_cfg, _state) -> dict[str, int] | None:
            self.synced += 1
            counters, self.arrivals = self.arrivals, {}
            return counters if self.reverse_ok else None

        patcher = mock.patch.object(selector, "sync_reverse_firewall", sync_reverse_firewall)
        patcher.start()
        self.addCleanup(patcher.stop)

    def arrive(self, protocol: str, kind: str, name: str = PRIMARY, packets: int = 1) -> None:
        """К следующей проверке от сервера пути пришёл пакет этого вида."""
        self.arrivals[f"reverse:{name}:{protocol}:{kind}"] = packets

    def probe_pair(self, kind: str = "probe", name: str = PRIMARY) -> dict:
        self.arrive("tcp", kind, name)
        self.arrive("udp", kind, name)
        return self.step()

    def break_for(self, steps: int = 12, blocked: bool = False) -> None:
        """Основной путь отказал; прошло столько проверок (по 10 секунд).

        blocked - адрес сервера из России недоступен, из-за рубежа сервер
        отвечает. До отказа проверка адреса из России отвечала: иначе её
        молчание ничего бы не значило.
        """
        self.step()
        if blocked:
            self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        self.break_primary()
        self.steps(steps)

    def recover(self) -> dict:
        self.mend_primary()
        self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        (episode,) = self.episodes()
        return episode



class EpisodeTests(ReverseCase):
    def test_confirmed_needs_a_probe_and_then_a_packet_on_the_confirm_port(self) -> None:
        self.break_for()
        state = self.probe_pair("probe")
        self.assertEqual(state["paths"][PRIMARY]["episode"]["reverse"], {"tcp": "reached", "udp": "reached"})
        self.steps(3)
        self.arrive("tcp", "confirm")
        self.arrive("udp", "probe")
        state = self.step()
        self.assertEqual(state["paths"][PRIMARY]["episode"]["reverse"], {"tcp": "confirmed", "udp": "reached"})
        episode = self.recover()
        self.assertEqual(episode["reverse"], {"tcp": "confirmed", "udp": "reached"})

    def test_first_packet_on_the_confirm_port_confirms_nothing(self) -> None:
        # Оно говорит об ответе, который EXIT получил ещё до отказа.
        self.break_for()
        self.probe_pair("confirm")
        self.assertEqual(self.entry()["episode"]["reverse"], {"tcp": "reached", "udp": "reached"})
        # Повторные пакеты той же попытки соединения в одну проверку - тоже нет.
        self.assertEqual(self.entry()["episode"]["reverse_seen"]["tcp"]["confirmed"], 0)
        self.steps(3)
        self.probe_pair("confirm")
        self.assertEqual(self.recover()["reverse"], {"tcp": "confirmed", "udp": "confirmed"})

    def test_retransmitted_packets_of_one_probe_are_one_arrival(self) -> None:
        self.break_for()
        # Ответ не вернулся: ядро EXIT повторило первый пакет соединения дважды.
        self.arrive("tcp", "confirm", packets=3)
        self.step()
        self.assertEqual(self.entry()["episode"]["reverse"]["tcp"], "reached")

    def test_nothing_in_a_long_failure_is_silence(self) -> None:
        self.break_for(steps=40)
        self.assertEqual(self.entry()["episode"]["reverse"], {"tcp": "silent", "udp": "silent"})
        self.assertEqual(self.recover()["reverse"], {"tcp": "silent", "udp": "silent"})

    def test_short_failure_proves_nothing(self) -> None:
        # Отказ попал в журнал (дольше двух минут), но короче срока, за который
        # EXIT успел бы отправить несколько запросов.
        self.break_for(steps=15)
        self.assertEqual(self.entry()["episode"]["reverse"], {"tcp": "unknown", "udp": "unknown"})
        episode = self.recover()
        self.assertLess(episode["ended"] - episode["started"], selector.reverse_minimum(self.cfg, False))
        self.assertEqual(episode["reverse"], {"tcp": "unknown", "udp": "unknown"})

    def test_silence_starts_exactly_at_the_minimum(self) -> None:
        minimum = selector.reverse_minimum(self.cfg, False)
        self.assertEqual(minimum, 270)
        self.step()
        self.break_primary()
        # Отказ начинается на первой проверке после поломки.
        self.steps(minimum // 10)
        self.assertEqual(self.now - self.entry()["episode"]["started"], minimum - 10)
        self.assertNotIn("reverse_from", self.entry()["episode"])
        self.assertEqual(self.entry()["episode"]["reverse"]["tcp"], "unknown")
        self.step()
        self.assertEqual(self.entry()["episode"]["reverse"]["tcp"], "silent")

    def test_resting_server_needs_a_longer_failure(self) -> None:
        episode = {"started": 1000, "codes": [], "reverse_seen": {}, "resting": True}
        short = selector.reverse_verdict(self.cfg, episode, 1000 + 600)
        self.assertEqual(short, {"tcp": "unknown", "udp": "unknown"})
        long = selector.reverse_verdict(self.cfg, episode, 1000 + 1140)
        self.assertEqual(long, {"tcp": "silent", "udp": "silent"})
        self.assertEqual(
            selector.reverse_verdict(self.cfg, dict(episode, resting=False), 1000 + 600),
            {"tcp": "silent", "udp": "silent"},
        )

    def test_feature_switched_on_in_the_middle_of_a_failure_counts_from_that_moment(self) -> None:
        # До включения запросы никто не считал: их отсутствие за то время ничего не значит.
        del self.document["reverse_probe"]
        self.cfg = selector.Config(self.document)
        self.break_for(steps=60)
        self.assertNotIn("reverse", self.entry()["episode"])
        self.document["reverse_probe"] = dict(REVERSE)
        self.cfg = selector.Config(self.document)
        self.step()
        episode = self.entry()["episode"]
        self.assertEqual(episode["reverse_from"], self.now)
        self.assertEqual(episode["reverse"], {"tcp": "unknown", "udp": "unknown"})
        self.steps(26)
        self.assertEqual(self.entry()["episode"]["reverse"]["tcp"], "unknown")
        self.step()
        self.assertEqual(self.entry()["episode"]["reverse"], {"tcp": "silent", "udp": "silent"})

    def test_server_that_heard_entry_all_along_is_not_called_silent(self) -> None:
        # Туннель работал, сервер был без выхода в интернет: запросов он не отправлял.
        self.step()
        self.break_primary()
        self.handshake[PRIMARY] = 5
        self.steps(40)
        self.assertEqual(self.entry()["confirmed"]["code"], "uplink")
        self.assertEqual(self.entry()["episode"]["reverse"], {"tcp": "unknown", "udp": "unknown"})
        self.assertNotIn("обратная проверка", self.status())
        self.assertEqual(self.recover()["reverse"], {"tcp": "unknown", "udp": "unknown"})

    def test_packets_that_came_before_the_failure_do_not_count(self) -> None:
        self.step()
        self.probe_pair("probe")
        self.steps(3)
        self.probe_pair("confirm")
        self.break_primary()
        self.steps(40)
        self.assertEqual(self.entry()["episode"]["reverse"], {"tcp": "silent", "udp": "silent"})

    def test_packets_between_the_start_and_the_opening_of_the_failure_count(self) -> None:
        self.step()
        self.break_primary()
        # Отказ открывается на третьей неудачной проверке, а начинается с первой.
        self.step()
        started = self.now
        self.assertIsNone(self.entry()["episode"])
        self.probe_pair("probe")
        arrived = self.now
        self.steps(2)
        episode = self.entry()["episode"]
        self.assertEqual(episode["started"], started)
        self.assertEqual(episode["reverse_seen"]["tcp"], {"first": arrived, "confirmed": 0})
        self.assertEqual(episode["reverse"], {"tcp": "reached", "udp": "reached"})

    def test_measurement_never_changes_the_path_the_transport_or_the_port(self) -> None:
        # Один и тот же отказ с запросами от EXIT и без них: решения те же.
        def flow(with_probes: bool) -> tuple:
            self.break_for(steps=5)
            for index in range(30):
                if with_probes and index % 4 == 0:
                    self.arrive("tcp", "confirm" if index else "probe")
                    self.arrive("udp", "probe")
                self.step()
            state = selector.read_state(self.cfg)
            entry = state["paths"][PRIMARY]
            return (
                state["active"], entry["transport"], entry["fail"], len(self.ports), list(self.routes),
                [item for item in self.applied], entry["confirmed"]["code"],
            )

        with_probes = flow(True)
        self.tearDown()
        self.doCleanups()
        self.setUp()
        self.assertEqual(with_probes, flow(False))


class TextTests(ReverseCase):
    def test_wording_of_every_combination(self) -> None:
        text = selector.reverse_text
        both = {"tcp": "confirmed", "udp": "confirmed"}
        self.assertEqual(
            text(both),
            "обратное направление работает: запросы EXIT доходят до ENTRY, и ответы возвращаются (TCP и UDP)",
        )
        self.assertEqual(
            text(both, past=True),
            "обратное направление работало: запросы EXIT доходили до ENTRY, и ответы возвращались (TCP и UDP)",
        )
        self.assertEqual(
            text({"tcp": "reached", "udp": "reached"}), "запросы EXIT доходят до ENTRY, подтверждения ответов нет"
        )
        self.assertEqual(text({"tcp": "silent", "udp": "silent"}, past=True), "от EXIT ничего не приходило")
        self.assertEqual(text({"tcp": "silent", "udp": "silent"}), "от EXIT ничего не приходит")
        self.assertEqual(
            text({"tcp": "confirmed", "udp": "reached"}),
            "обратное направление работает: запросы EXIT доходят до ENTRY, и ответы возвращаются (TCP); "
            "по UDP запросы доходят, подтверждения ответов нет",
        )
        self.assertEqual(
            text({"tcp": "reached", "udp": "silent"}, past=True),
            "запросы EXIT доходили до ENTRY, подтверждения ответов не было (TCP); по UDP ничего не приходило",
        )
        self.assertEqual(text({"tcp": "silent", "udp": "unknown"}), "от EXIT ничего не приходит (TCP)")
        # Нечего сказать - нет и текста.
        for empty in ({"tcp": "unknown", "udp": "unknown"}, None, {}, "confirmed"):
            self.assertEqual(text(empty), "")
        self.assertEqual(selector.reverse_short(both), "работает")
        self.assertEqual(selector.reverse_short({"tcp": "reached", "udp": "silent"}), "доходит")
        self.assertEqual(selector.reverse_short({"tcp": "silent", "udp": "unknown"}), "молчит")
        self.assertEqual(selector.reverse_short({"tcp": "unknown", "udp": "unknown"}), "-")
        self.assertEqual(selector.reverse_short(None), "-")

    def one_way_failure(self) -> dict:
        """Блокировка адреса, при которой соединения от EXIT проходят в обе стороны."""
        self.break_for(blocked=True, steps=10)
        self.probe_pair("probe")
        self.steps(3)
        self.probe_pair("confirm")
        return self.steps(20)

    def test_one_way_block_is_named_in_the_message_and_in_the_status(self) -> None:
        state = self.one_way_failure()
        self.assertEqual(self.entry()["confirmed"]["code"], "address")
        (told,) = [notice for notice in self.notices if "блокировку по адресу" in notice]
        self.assertTrue(
            told.endswith(
                "Сервер нужно заменить: kalimera-deploy --resume --replace-exit primary. Пока замены нет, дайте "
                "адресу отдых: exit-path quarantine primary. Обратная проверка: обратное "
                "направление работает: запросы EXIT доходят до ENTRY, и ответы возвращаются (TCP и UDP). "
                "Блокировка похожа на одностороннюю: соединения, начатые с адреса сервера, проходят"
            ),
            told,
        )
        self.assertIn(
            "  обратная проверка: обратное направление работает: запросы EXIT доходят до ENTRY, и ответы "
            "возвращаются (TCP и UDP); блокировка похожа на одностороннюю: соединения, начатые с адреса "
            "сервера, проходят",
            self.status(state),
        )
        # В --json тот же итог лежит в открытом отказе пути.
        self.assertEqual(
            json.loads(json.dumps(state))["paths"][PRIMARY]["episode"]["reverse"],
            {"tcp": "confirmed", "udp": "confirmed"},
        )

    def test_farewell_and_the_journal_keep_the_result(self) -> None:
        self.one_way_failure()
        episode = self.recover()
        self.assertEqual(episode["reverse"], {"tcp": "confirmed", "udp": "confirmed"})
        (farewell,) = [notice for notice in self.notices if "путь снова отвечает" in notice]
        self.assertTrue(
            farewell.endswith(
                "Причина была: блокировка по адресу. Обратная проверка за время отказа: обратное направление "
                "работало: запросы EXIT доходили до ENTRY, и ответы возвращались (TCP и UDP)."
            ),
            farewell,
        )
        line = selector.episode_text(self.cfg, episode, self.now)
        self.assertTrue(
            line.endswith(
                "; обратная проверка: обратное направление работало: запросы EXIT доходили до ENTRY, и ответы "
                "возвращались (TCP и UDP); блокировка похожа на одностороннюю: соединения, начатые с адреса "
                "сервера, проходят"
            ),
            line,
        )
        self.assertIn(line, self.status())

    def test_other_causes_get_the_result_without_the_one_way_sentence(self) -> None:
        # Адрес из России доступен, туннель не проходит: о блокировке адреса речи нет.
        self.break_for(steps=10)
        self.probe_pair("probe")
        self.steps(3)
        self.probe_pair("confirm")
        state = self.steps(20)
        self.assertEqual(self.entry()["confirmed"]["code"], "protocol")
        (told,) = [notice for notice in self.notices if "туннель до него не проходит" in notice]
        self.assertIn(". Обратная проверка: обратное направление работает", told)
        self.assertNotIn("односторон", told)
        self.assertNotIn("односторон", self.status(state))
        self.assertNotIn("односторон", selector.episode_text(self.cfg, self.recover(), self.now))

    def test_silence_is_said_plainly(self) -> None:
        self.break_for(blocked=True, steps=40)
        (told,) = [notice for notice in self.notices if "блокировку по адресу" in notice]
        self.assertTrue(told.endswith(". Обратная проверка: от EXIT ничего не приходит"), told)
        self.assertIn("  обратная проверка: от EXIT ничего не приходит", self.status())
        episode = self.recover()
        self.assertTrue(
            selector.episode_text(self.cfg, episode, self.now).endswith("; обратная проверка: от EXIT ничего не приходило")
        )
        (farewell,) = [notice for notice in self.notices if "путь снова отвечает" in notice]
        self.assertTrue(farewell.endswith("Обратная проверка за время отказа: от EXIT ничего не приходило."))

    def test_message_without_a_result_is_the_old_one(self) -> None:
        for code in selector.DIAGNOSIS_TEXT:
            plain = selector.diagnosis_message(self.cfg, PRIMARY, code)
            self.assertEqual(selector.diagnosis_message(self.cfg, PRIMARY, code, None), plain)
            self.assertEqual(
                selector.diagnosis_message(self.cfg, PRIMARY, code, {"tcp": "unknown", "udp": "unknown"}), plain
            )
            measured = selector.diagnosis_message(self.cfg, PRIMARY, code, {"tcp": "silent", "udp": "silent"})
            self.assertEqual(measured, plain.rstrip(".") + ". Обратная проверка: от EXIT ничего не приходит")
            self.assertNotIn("..", measured)

    def test_rows_for_cascade_check_are_information(self) -> None:
        state = self.step()
        rows = selector.report_rows(self.cfg, state, "auto", self.now)
        # Путь отвечает: EXIT слышит ENTRY, и запросов нет. Это обычное
        # состояние, а не отказ, и строка говорит это прямо.
        self.assertIn(
            ("INFO", "основной EXIT: запросы обратной проверки: запросов нет: EXIT слышит ENTRY и не отправляет их"),
            rows,
        )
        self.assertEqual(len([level for level, _text in rows if level == "INFO"]), 2)
        # Последняя строка - по-прежнему итог о пути трафика: по ней назван экран.
        self.assertEqual(rows[-1], ("OK", "зарубежный трафик идёт через основной EXIT"))
        # Запросы, которые приходят, хотя путь давно отвечает, - сведения о самом
        # EXIT: он не видит пакетов туннеля. Замечанием они не становятся.
        self.steps(25)
        self.probe_pair("probe", STANDBY)
        self.steps(3)
        self.arrive("tcp", "confirm", STANDBY)
        state = self.steps(2)
        rows = selector.report_rows(self.cfg, state, "auto", self.now)
        anomaly = (
            "приходят, хотя путь отвечает: последний 10 с назад (TCP); EXIT не видит пакетов туннеля от ENTRY "
            "(счётчик интерфейса не растёт или не читается) - reverse-probe status на этом EXIT"
        )
        self.assertIn(("INFO", f"резервный EXIT: запросы обратной проверки: {anomaly}"), rows)
        self.assertNotIn("WARN", [level for level, _text in rows])
        self.assertIn(f"  запросы от сервера: {anomaly}", self.status(state))

    def test_requests_from_the_silence_before_the_path_answered_are_not_an_anomaly(self) -> None:
        # Путь открылся только что: запрос, отправленный, пока EXIT ещё не слышал
        # ENTRY, приходит в первые минуты и аномалией не считается.
        self.step()
        state = self.probe_pair("probe", STANDBY)
        self.assertIn(
            "  запросы от сервера: запросов нет: EXIT слышит ENTRY и не отправляет их; последний 0 с назад "
            "(TCP и UDP), когда ENTRY молчал",
            self.status(state),
        )
        self.steps(3)
        state = self.probe_pair("confirm", STANDBY)
        self.assertIn(
            "  запросы от сервера: запросов нет: EXIT слышит ENTRY и не отправляет их; последний 0 с назад "
            "(TCP и UDP), когда ENTRY молчал; ответ ENTRY тогда дошёл",
            self.status(state),
        )

    def test_failure_with_requests_and_no_confirmation_points_at_the_direction_to_exit(self) -> None:
        # Запросы EXIT доходят, подтверждений нет: ответы ENTRY до сервера не
        # доходят. Так выглядит блокировка направления ENTRY -> EXIT.
        self.break_for(steps=10)
        state = self.probe_pair("probe")
        status = self.status(state)
        self.assertIn("  запросы от сервера: последний 0 с назад (TCP и UDP); подтверждений ответа ENTRY не было",
                      status)
        # EXIT ещё не успел бы прислать подтверждение: вывода нет.
        self.assertNotIn("не доходят", status)
        state = self.steps(12)
        self.assertIn(
            "  запросы от сервера: последний 2 мин назад (TCP и UDP); подтверждений ответа ENTRY не было; "
            "ответы ENTRY до сервера не доходят: похоже на блокировку направления ENTRY → EXIT",
            self.status(state),
        )
        # Подтверждение пришло: ответы доходят, вывода о блокировке нет.
        state = self.probe_pair("confirm")
        self.assertNotIn("не доходят", self.status(state))

    def test_resting_server_in_cold_standby_sends_requests_as_a_matter_of_course(self) -> None:
        state = self.step()
        entry = state["paths"][STANDBY]
        entry["cold"] = True
        self.assertEqual(
            selector.reverse_arrival_text(self.cfg, state, STANDBY, self.now),
            "не приходили; сервер отдыхает в холодном резерве, запросы начнутся, когда он не услышит ENTRY",
        )
        entry["reverse_tcp_probe_at"] = entry["reverse_udp_probe_at"] = self.now - 200
        entry["reverse_tcp_confirm_at"] = self.now - 20
        self.assertEqual(
            selector.reverse_arrival_text(self.cfg, state, STANDBY, self.now),
            "сервер отдыхает в холодном резерве и ENTRY не слышит: запросы - обычная проверка обратного "
            "направления; последний 20 с назад (TCP); ответ ENTRY до сервера дошёл, подтверждение 20 с назад",
        )

    def screen(self, state: dict, width: int = 99) -> list[str]:
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=width)
        return selector.status_screen(self.cfg, state, "auto", self.now, ui)

    def test_screen_has_the_rows_and_a_compact_column_within_the_width(self) -> None:
        self.one_way_failure()
        self.recover()
        state = self.step()
        for width in (99, 80, 60):
            lines = self.screen(state, width)
            text = "\n".join(lines)
            # На узком экране место уступает самый широкий столбец - причина: её
            # текст переносится под свой столбец или идёт под записью с названием
            # столбца, но не обрезается. Столбец обратной проверки короткий и
            # остаётся целым.
            self.assertTrue(all(len(line) <= width for line in lines), (width, max(lines, key=len)))
            self.assertRegex(text, r"Длился +Обратно")
            self.assertRegex(text, r"\d+ (с|мин) +работает")
            self.assertIn("Причина", text)
            self.assertIn("блокировка по адресу", " ".join(text.split()))
            self.assertNotIn("…", text[text.index("▌ ПЕРЕКЛЮЧЕНИЯ И ОТКАЗЫ"): text.index("┌")])
            self.assertIn("Столбец «Обратно»", text)
        text = "\n".join(self.screen(state))
        self.assertRegex(text, r"Начало, UTC +Закончился +Путь +Длился +Обратно +Причина")
        self.assertRegex(text, r"основной EXIT +\d+ (с|мин) +работает +блокировка по адресу")
        self.assertRegex(
            text, r"Запросы от сервера +запросов нет: EXIT слышит ENTRY и не отправляет их; последний \d+ (с|мин) назад"
        )
        # Сведения обратной проверки замечанием в итоговой рамке не становятся.
        # Замечаний два: трафик ещё на резервном пути, а основной путь ответил
        # через запасной транспорт. Адрес его сервера молчал шесть минут: первые
        # пять туннель оставался на прямом, к восстановлению он пробовал TLS.
        box = text[text.index("┌"):]
        self.assertIn("WARN  exit-path: зарубежный трафик идёт через резервный EXIT", box)
        self.assertIn("основной EXIT: туннель идёт запасным транспортом", " ".join(box.split()))
        self.assertEqual(box.count("│ ! "), 2)
        self.assertNotIn("запросы обратной проверки", box)

    def test_live_failure_is_a_row_of_the_path_on_the_screen(self) -> None:
        state = self.one_way_failure()
        text = " ".join("\n".join(self.screen(state)).split())
        self.assertIn("Обратная проверка обратное направление работает: запросы EXIT доходят до ENTRY", text)
        self.assertIn("блокировка похожа на одностороннюю", text)

    def test_table_without_any_result_has_no_column(self) -> None:
        self.break_for(steps=15)
        self.recover()
        text = "\n".join(self.screen(self.step()))
        self.assertIn("Причина", text)
        self.assertNotIn("Обратно", text)
        self.assertNotIn("Столбец", text)


class FeatureOffTests(DiagnosisCase):
    """Без reverse_probe в настройках переключатель ведёт себя как раньше."""

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.object(
            selector, "sync_reverse_firewall", side_effect=AssertionError("функция выключена")
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_no_field_no_text_no_rows_and_no_firewall_calls(self) -> None:
        self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        self.step()
        self.break_primary()
        state = self.steps(40)
        self.assertNotIn("reverse", self.entry()["episode"])
        self.assertNotIn("reverse_seen", self.entry()["episode"])
        for text in (self.status(state), self.rows(state), " ".join(self.notices)):
            self.assertNotIn("братная проверка", text)
            self.assertNotIn("запросы от сервера", text)
        self.assertNotIn("INFO", [level for level, _text in selector.report_rows(self.cfg, state, "auto", self.now)])
        self.mend_primary()
        self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        (episode,) = self.episodes()
        self.assertNotIn("reverse", episode)
        self.assertEqual(
            set(episode), {"path", "started", "ended", "codes", "unknown", "ports", "after_port", "direct"}
        )
        self.assertNotIn("братная проверка", self.status() + " ".join(self.notices))
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=99)
        screen = "\n".join(selector.status_screen(self.cfg, selector.read_state(self.cfg), "auto", self.now, ui))
        self.assertNotIn("Обратно", screen)
        self.assertNotIn("Запросы от сервера", screen)

    def test_old_journal_entries_read_as_before(self) -> None:
        episode = {"path": "primary", "started": self.now - 900, "ended": self.now - 300, "codes": ["address"],
                   "unknown": False, "ports": 0, "after_port": None, "direct": True}
        self.assertEqual(
            selector.episode_text(self.cfg, episode, self.now),
            "5 мин назад, основной EXIT: не отвечал 10 мин, блокировка по адресу",
        )


class SwitchOffTests(ReverseCase):
    def test_switching_off_stops_the_count_and_drops_the_chain_once(self) -> None:
        self.break_for()
        self.probe_pair("probe")
        state = selector.read_state(self.cfg)
        state["reverse_chain"] = CHAIN
        selector.write_state(self.cfg, state)
        del self.document["reverse_probe"]
        self.cfg = selector.Config(self.document)
        before = self.synced
        self.step()
        # Первая проверка без функции зовёт сверку правил: она удаляет цепочку.
        self.assertEqual(self.synced, before + 1)
        state = selector.read_state(self.cfg)
        state["reverse_chain"] = ""
        selector.write_state(self.cfg, state)
        self.steps(5)
        self.assertEqual(self.synced, before + 1)
        self.assertNotIn("запросы от сервера", self.status())
        self.assertNotIn("reverse", self.recover())


# --- Установщик ---


class DeployToggleTests(InstallerCase):
    def switch(self, enabled: bool) -> tuple[bool, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            changed = deploy.set_reverse_probe(self.production, enabled)
        return changed, out.getvalue()

    def value(self) -> object:
        return deploy.load_yaml(self.all_path).get(deploy.REVERSE_PROBE_KEY)

    def test_feature_needs_a_standby_exit(self) -> None:
        before = self.all_path.read_text(encoding="utf-8")
        with self.assertRaises(SystemExit) as stopped:
            self.switch(True)
        self.assertIn("только с резервным EXIT", str(stopped.exception))
        self.assertIn("--enable-standby-exit", str(stopped.exception))
        self.assertEqual(self.all_path.read_text(encoding="utf-8"), before)

    def test_one_shared_variable_is_written_and_removed(self) -> None:
        self.enable()
        before = deploy.load_yaml(self.all_path)
        entry = deploy.load_yaml(self.entry_path)
        changed, text = self.switch(True)
        self.assertTrue(changed)
        self.assertIs(self.value(), True)
        self.assertIn("обратная проверка включена", text)
        self.assertEqual(self.switch(True), (False, "Обратная проверка уже включена.\n"))
        # Переменная общая для ENTRY и обоих EXIT; остальное не тронуто.
        self.assertEqual(deploy.load_yaml(self.entry_path), entry)
        changed, text = self.switch(False)
        self.assertTrue(changed)
        self.assertIn("обратная проверка выключена", text)
        self.assertEqual(deploy.load_yaml(self.all_path), before)
        self.assertEqual(self.switch(False), (False, "Обратная проверка уже выключена.\n"))

    def test_removing_the_standby_exit_removes_the_feature_too(self) -> None:
        self.enable()
        self.switch(True)
        self.assertTrue(self.disable())
        self.assertIsNone(self.value())


class DeployWiringTests(unittest.TestCase):
    SOURCE = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")

    def run_main(self, *arguments: str) -> object:
        argv = ["deploy", "--repo-root", str(ROOT), *arguments]
        with mock.patch.object(sys, "argv", argv), mock.patch("sys.stderr"), \
                self.assertRaises(SystemExit) as raised:
            deploy.main()
        return raised.exception.code

    def test_flags_are_wired_like_the_other_single_toggles(self) -> None:
        for flag in ("--enable-reverse-probe", "--disable-reverse-probe"):
            self.assertIn(f'("{flag}", args.{flag[2:].replace("-", "_")}),', self.SOURCE)
        self.assertIn("        if args.enable_reverse_probe:\n            set_reverse_probe(production, True)\n", self.SOURCE)
        self.assertIn("        if args.disable_reverse_probe:\n            set_reverse_probe(production, False)\n", self.SOURCE)
        self.assertIn("            or args.enable_reverse_probe\n            or args.disable_reverse_probe\n", self.SOURCE)
        self.assertIn('"Обратная проверка включена, каскад проверен. ', self.SOURCE)
        self.assertIn('"Обратная проверка выключена, каскад проверен. ', self.SOURCE)

    def test_flags_need_resume_and_exclude_each_other(self) -> None:
        self.assertEqual(self.run_main("--enable-reverse-probe"), 2)
        self.assertEqual(self.run_main("--disable-reverse-probe"), 2)
        self.assertEqual(self.run_main("--resume", "--enable-reverse-probe", "--disable-reverse-probe"), 2)
        # С командами других функций флаг объединяется (tests/test_combined_flags.py);
        # с обновлениями, операциями FRONT и заменой EXIT - по-прежнему нет.
        for other in ("--update-sing-box", "--enable-front", "--replace-exit"):
            self.assertEqual(self.run_main("--resume", "--enable-reverse-probe", other), 2, other)

    def test_summary_names_the_state_and_the_flag(self) -> None:
        self.assertIn('"Обратная проверка",', self.SOURCE)
        self.assertIn('else "нет · --enable-reverse-probe"', self.SOURCE)
        self.assertIn('else "нет · нужен резервный EXIT",', self.SOURCE)

    def test_catalogue_and_dashboard_know_the_feature(self) -> None:
        status = (ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2").read_text(encoding="utf-8")
        self.assertIn(
            '"reverse_probe": {{ \'True\' if (exit_reverse_probe_enabled | default(false) | bool) else \'False\' }},',
            status,
        )
        self.assertIn('("reverse-probe status", ', status)
        self.assertIn('("--enable-reverse-probe | --disable-…", ', status)


class WizardQuestionTests(unittest.TestCase):
    def ask(self, answers: list[bool], standby: object):
        with mock.patch.object(deploy, "prompt_bool", side_effect=answers) as asked, \
                mock.patch.object(deploy, "ask_install_standby_exit", return_value=standby), \
                mock.patch.object(deploy, "ask_install_transit_tls", return_value=None), \
                mock.patch.object(deploy, "ui_panel"), mock.patch("builtins.print"):
            result = deploy.ask_install_resilience("exit.invalid", {22}, set(), True)
        self.asked = asked
        return result

    def questions(self) -> list[str]:
        return [call.args[0] for call in self.asked.call_args_list]

    def test_question_is_asked_only_with_a_standby_exit_and_its_default_is_no(self) -> None:
        # Резервный EXIT - да, транспорт - нет, третий EXIT - нет, функции - да.
        result = self.ask([True, False, False, True, True, False], object())
        self.assertIs(result.reverse_probe, True)
        self.assertEqual(self.asked.call_args_list[-2], mock.call(deploy.REVERSE_PROBE_QUESTION, False))
        result = self.ask([False, True, False], None)
        self.assertIs(result.reverse_probe, False)
        self.assertNotIn(deploy.REVERSE_PROBE_QUESTION, self.questions())
        # Сервер согласились подключить, но не назвали: вопроса тоже нет.
        self.ask([True, True, False], None)
        self.assertNotIn(deploy.REVERSE_PROBE_QUESTION, self.questions())

    def test_general_yes_does_not_cover_the_measurement(self) -> None:
        result = self.ask([True, False, False, True, False, False], object())
        self.assertIs(result.reverse_probe, False)
        self.assertTrue(result.loss_switch and result.cold_standby)

    def test_summary_follows_the_answer(self) -> None:
        server = deploy.StandbyExitServer("standby.invalid", "203.0.113.7", "root", 22, 56777, "secret")
        chosen = deploy.InstallResilience(server, None, False, False, False, False, False, True)
        self.assertEqual(
            deploy.install_resilience_summary(chosen), "резервный EXIT (203.0.113.7), обратная проверка"
        )
        self.assertNotIn(
            "обратная проверка",
            deploy.install_resilience_summary(deploy.InstallResilience(server, None, True, True, True)),
        )


class CleanInstallTests(WizardCase):
    def test_yes_in_the_wizard_enables_the_feature_in_the_same_run(self) -> None:
        answers = list(EVERYTHING)
        answers[-2] = "y"
        self.install(answers)
        self.assertIs(self.load("group_vars", "all", "main.yml")["exit_reverse_probe_enabled"], True)
        self.assertIn("обратная проверка", self.printed)

    def test_default_answer_leaves_the_feature_off(self) -> None:
        self.install(EVERYTHING)
        self.assertFalse(self.load("group_vars", "all", "main.yml").get("exit_reverse_probe_enabled"))


# --- Документация ---


class DocumentationTests(unittest.TestCase):
    def read(self, name: str) -> str:
        return (ROOT / name).read_text(encoding="utf-8")

    def test_feature_is_documented_where_the_owner_looks(self) -> None:
        guide = self.read("docs/reverse-probe.md")
        for phrase in (
            "--enable-reverse-probe", "--disable-reverse-probe", "reverse-probe status", "exit-path status",
            "4436", "4437", "KALIMERA-REVERSE", "Чего измерение не доказывает", "Что не проверено на настоящих серверах",
        ):
            self.assertIn(phrase, guide)
        # Везде названы флаг включения и команда на EXIT; из документов есть ссылка
        # на руководство.
        for name in ("README.md", "README.en.md", "docs/operations.md", "docs/operations.en.md",
                     "docs/terminal.md", "docs/interactive-deploy.md", "docs/standby-exit.md", "CHANGELOG.md"):
            text = self.read(name)
            with self.subTest(name=name):
                self.assertIn("--enable-reverse-probe", text)
                self.assertIn("reverse-probe status", text)
                link = "(reverse-probe.md)" if name.startswith("docs/") else "docs/reverse-probe.md"
                self.assertIn(link, text)
        changelog = self.read("CHANGELOG.md")
        unreleased = changelog[changelog.index("## [3.12.0]"):]
        unreleased = unreleased[:unreleased.index("\n## [", 10)]
        self.assertIn("--enable-reverse-probe", unreleased)

    def test_documented_wording_is_the_wording_of_the_program(self) -> None:
        guide = " ".join(self.read("docs/reverse-probe.md").split())
        for verdict in ("confirmed", "reached", "silent"):
            self.assertIn(selector.REVERSE_TEXT[verdict][1], guide)
        self.assertIn(selector.REVERSE_ONE_WAY, guide)

    def test_no_real_names_or_addresses_in_the_guide(self) -> None:
        guide = self.read("docs/reverse-probe.md")
        for address in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", guide):
            self.assertRegex(address, r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.")


if __name__ == "__main__":
    unittest.main()
