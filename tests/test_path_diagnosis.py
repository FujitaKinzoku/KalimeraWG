"""Причина отказа пути до EXIT и смена исходного порта туннеля.

Когда путь перестал отвечать, от причины зависит, что делать: ждать, менять
транспорт или заменять сервер. Переключатель проверяет адрес сервера из России
и из-за рубежа (через второй путь) и различает блокировку по адресу, туннель,
который не проходит при доступном адресе, сбой сервера и потерю сервером
выхода в интернет.

Исходный порт: ТСПУ запоминает заблокированное соединение по четвёрке адресов и
портов на 420 секунд, и каждый пакет продлевает срок (FOCI 2026). Путь, который
не отвечает на прямом транспорте, меняет исходный порт.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

from test_standby_exit import PRIMARY, STANDBY, SelectorCase, selector
from test_transport_selector import TransportCase

ROOT = Path(__file__).parents[1]
SELECTOR_ROLE = ROOT / "roles" / "entry_exit_path"
SECURITY = ROOT / "roles" / "security"
AUDIT = ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2"
PRIMARY_ADDRESS = "198.51.100.1"
STANDBY_ADDRESS = "198.51.100.2"
PORT = 4434


class Probes:
    """Подставные проверки адреса, рукопожатие туннеля, смена порта и Telegram."""

    def install_probes(self) -> None:
        # (откуда, адрес) -> open, refused или silent; по умолчанию сервер отвечает отказом.
        self.answers: dict[tuple[str | None, str], str] = {}
        self.probes: list[tuple[str | None, str, int]] = []
        self.handshake: dict[str, int | None] = {PRIMARY: None, STANDBY: None}
        self.port_codes: list[int] = []
        self.ports: list[tuple[str, int]] = []
        self.port_commands = 0
        self.interfaces = True
        self.notice_ok = True
        if not hasattr(self, "notices"):
            self.notices: list[str] = []

        def tcp_answer(interface, host, port, _timeout):
            self.probes.append((interface, host, port))
            return self.answers.get((interface, host), "refused")

        def run_quiet(argv, timeout=15):  # noqa: ARG001
            if argv[:2] == ["awg", "set"] and argv[3] == "listen-port":
                self.port_commands += 1
                code = self.port_codes.pop(0) if self.port_codes else 0
                if code == 0:
                    self.ports.append((argv[2], int(argv[4])))
                    getattr(self, "sequence", []).append(("port", argv[2]))
                return code
            raise AssertionError(f"неожиданная команда: {argv}")

        def notify_cause(_cfg, message: str) -> bool:
            if self.notice_ok:
                self.notices.append(message)
            return self.notice_ok

        for name, replacement in {
            "tcp_answer": tcp_answer,
            "run_quiet": run_quiet,
            "handshake_age": lambda _cfg, name, _now: self.handshake[name],
            "interface_exists": lambda _interface: self.interfaces,
            "notify_cause": notify_cause,
        }.items():
            patcher = mock.patch.object(selector, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)


class DiagnosisCase(Probes, TransportCase):
    """Два пути с запасным транспортом, включены причина отказа и смена порта."""

    def setUp(self) -> None:
        super().setUp()
        self.document["paths"][0]["server_address"] = PRIMARY_ADDRESS
        self.document["paths"][1]["server_address"] = STANDBY_ADDRESS
        self.document.update(
            liveness_port=PORT,
            source_port_range=[21000, 32000],
            episodes_file=str(self.dir / "lib" / "episodes.json"),
        )
        self.cfg = selector.Config(self.document)
        self.install_probes()

    def entry(self, name: str = PRIMARY) -> dict:
        return selector.read_state(self.cfg)["paths"][name]

    def break_primary(self) -> None:
        self.passes[(PRIMARY, "awg")] = False
        self.passes[(PRIMARY, "tls")] = False

    def mend_primary(self) -> None:
        self.passes[(PRIMARY, "awg")] = True
        self.passes[(PRIMARY, "tls")] = True

    def episodes(self) -> list[dict]:
        return json.loads((self.dir / "lib" / "episodes.json").read_text(encoding="utf-8"))

    def rows(self, state: dict) -> str:
        return " | ".join(text for _level, text in selector.report_rows(self.cfg, state, "auto", self.now))

    def status(self, state: dict | None = None) -> str:
        state = selector.read_state(self.cfg) if state is None else state
        return "\n".join(selector.status_lines(self.cfg, state, "auto", self.now))


class AddressCheckTests(DiagnosisCase):
    def test_address_checks_run_in_advance_once_an_hour(self) -> None:
        # Молчание проверки при отказе что-то значит, только если раньше она отвечала.
        self.step()
        self.assertCountEqual(
            self.probes,
            [
                (None, PRIMARY_ADDRESS, PORT), ("awg4", PRIMARY_ADDRESS, PORT),
                (None, STANDBY_ADDRESS, PORT), ("awg3", STANDBY_ADDRESS, PORT),
            ],
        )
        for name in (PRIMARY, STANDBY):
            self.assertEqual(self.entry(name)["direct_ok_at"], self.now)
            self.assertEqual(self.entry(name)["outside_ok_at"], self.now)
        self.assertIn("проверка адреса сервера: из России отвечает, из-за рубежа отвечает", self.status())
        self.probes.clear()
        self.steps(359)
        self.assertEqual(self.probes, [], "чаще раза в час впрок не проверяется")
        self.step()
        self.assertEqual(len(self.probes), 4)
        self.assertEqual(self.notices, [])

    def test_silent_check_of_a_working_server_is_shown_and_retried_sooner(self) -> None:
        # Порт закрыл межсетевой экран хостера: проверка молчит, хотя сервер работает.
        self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        self.answers[("awg4", PRIMARY_ADDRESS)] = "silent"
        self.step()
        lines = self.status()
        self.assertIn(
            "проверка адреса сервера: из России НЕ ОТВЕЧАЕТ, из-за рубежа НЕ ОТВЕЧАЕТ; "
            "при отказе пути причину установить не удастся",
            lines,
        )
        self.assertIn("проверка адреса сервера: из России отвечает, из-за рубежа отвечает", lines)
        self.probes.clear()
        self.steps(30)
        # Неответившая проверка повторяется через пять минут, а не через час.
        self.assertCountEqual(
            self.probes, [(None, PRIMARY_ADDRESS, PORT), ("awg4", PRIMARY_ADDRESS, PORT)]
        )

    def test_check_that_went_silent_loses_its_earlier_answer(self) -> None:
        # Раньше прежний ответ считался годным двое суток: статус говорил «отвечает»,
        # а отказ пути назывался блокировкой по адресу.
        self.step()
        self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        self.steps(360)
        self.assertEqual(self.entry()["direct_ok_at"], 0)
        self.assertGreater(self.entry()["outside_ok_at"], 0)
        self.assertIn("из России НЕ ОТВЕЧАЕТ, из-за рубежа отвечает", self.status())
        self.break_primary()
        self.steps(FailureFlowTests.CONFIRMED)
        self.assertEqual(self.entry()["confirmed"]["code"], "alive")

    def test_replaced_server_starts_without_the_answers_of_the_old_one(self) -> None:
        self.step()
        self.assertGreater(self.entry()["outside_ok_at"], 0)
        # Сервер заменён; порт проверки у нового хостера закрыт.
        self.document["paths"][0]["server_address"] = "198.51.100.9"
        self.cfg = selector.Config(self.document)
        for source in (None, "awg4"):
            self.answers[(source, "198.51.100.9")] = "silent"
        self.probes.clear()
        self.step()
        self.assertCountEqual(
            self.probes, [(None, "198.51.100.9", PORT), ("awg4", "198.51.100.9", PORT)],
            "новый сервер проверяется сразу, а не через час",
        )
        entry = self.entry()
        self.assertEqual((entry["evidence_address"], entry["direct_ok_at"], entry["outside_ok_at"]),
                         ("198.51.100.9", 0, 0))
        self.assertIn("из России НЕ ОТВЕЧАЕТ, из-за рубежа НЕ ОТВЕЧАЕТ", self.status())

    def test_check_from_abroad_waits_for_the_other_path(self) -> None:
        self.passes[(STANDBY, "awg")] = False
        self.passes[(STANDBY, "tls")] = False
        self.steps(2)
        self.assertEqual(self.entry()["address_answers"], ["reached", "unknown"])
        self.assertIn("из-за рубежа не проверялась (второй путь не отвечает)", self.status())

    def test_no_checks_during_deploy(self) -> None:
        (self.dir / "deploy.active").write_text("", encoding="utf-8")
        self.steps(3)
        self.assertEqual(self.probes, [])

    def test_answer_of_an_open_port_counts_like_a_refusal(self) -> None:
        self.answers[(None, PRIMARY_ADDRESS)] = "open"
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY].update({"fail": 0, "healthy_since": 1})
        self.assertEqual(
            selector.check_address(self.cfg, state, PRIMARY, 500, healthy=True), ("reached", "reached")
        )
        # Второй путь сам не отвечает: проверять из-за рубежа неоткуда.
        state["paths"][STANDBY].update({"fail": 2, "healthy_since": None})
        self.assertEqual(
            selector.check_address(self.cfg, state, PRIMARY, 600, healthy=True), ("reached", "unknown")
        )
        self.assertEqual(state["paths"][PRIMARY]["outside_ok_at"], 500, "«неизвестно» прежний ответ не стирает")

    def test_silence_during_a_failure_keeps_the_earlier_answer(self) -> None:
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY].update({"fail": 0, "healthy_since": 1})
        selector.check_address(self.cfg, state, PRIMARY, 500, healthy=True)
        for source in (None, "awg4"):
            self.answers[(source, PRIMARY_ADDRESS)] = "silent"
        self.assertEqual(
            selector.check_address(self.cfg, state, PRIMARY, 900, healthy=False), ("silent", "silent")
        )
        self.assertEqual(
            (state["paths"][PRIMARY]["direct_ok_at"], state["paths"][PRIMARY]["outside_ok_at"]), (500, 500)
        )


class ClassifyTests(DiagnosisCase):
    SINCE = 1_000_000

    def classify(self, direct: str, outside: str, **seen: int) -> str:
        return selector.classify_failure(self.cfg, dict(seen), direct, outside, self.SINCE)

    def test_table_of_causes(self) -> None:
        fresh, stale = self.SINCE - 3600, self.SINCE - self.cfg.liveness_valid_seconds - 1
        # Адрес из России отвечает: не проходит сам туннель.
        self.assertEqual(self.classify("reached", "reached"), "protocol")
        self.assertEqual(self.classify("reached", "unknown"), "protocol")
        # Из России молчит, из-за рубежа отвечает.
        self.assertEqual(self.classify("silent", "reached", direct_ok_at=fresh), "address")
        self.assertEqual(self.classify("silent", "reached"), "alive")
        self.assertEqual(self.classify("silent", "reached", direct_ok_at=stale), "alive")
        # Молчит отовсюду: вывод только по проверке, которая отвечала до отказа.
        self.assertEqual(self.classify("silent", "silent", outside_ok_at=fresh), "server")
        self.assertEqual(self.classify("silent", "silent"), "unknown")
        self.assertEqual(self.classify("silent", "silent", outside_ok_at=stale), "unknown")
        self.assertEqual(self.classify("silent", "unknown", direct_ok_at=fresh), "unknown")

    def test_cause_of_a_long_failure_does_not_change_with_time(self) -> None:
        # Давность ответа считается от начала отказа: через двое суток блокировка
        # по адресу не превращается в «отличить нельзя».
        entry = {"direct_ok_at": self.SINCE - 60}
        for _later in (0, 3 * 86400):
            self.assertEqual(
                selector.classify_failure(self.cfg, entry, "silent", "reached", self.SINCE), "address"
            )

    def test_every_cause_has_a_text_and_advice(self) -> None:
        for code in selector.DIAGNOSIS_TEXT:
            with self.subTest(code=code):
                message = selector.diagnosis_message(self.cfg, PRIMARY, code)
                self.assertTrue(message.startswith("основной EXIT: "))
                self.assertIn(code, selector.EPISODE_CAUSE)
        self.assertIn(
            "kalimera-deploy --resume --replace-exit primary",
            selector.diagnosis_message(self.cfg, PRIMARY, "address"),
        )
        # Резервный сервер заменяется той же командой, на своём месте: раньше
        # сообщение отсылало к документации, и замена шла в несколько шагов.
        standby = selector.diagnosis_message(self.cfg, STANDBY, "address")
        self.assertIn("Сервер нужно заменить: kalimera-deploy --resume --replace-exit standby", standby)
        self.assertNotIn("docs/standby-exit.md", standby)


class FailureFlowTests(DiagnosisCase):
    # Отказ начинается на первом шаге после поломки: причина впервые проверяется
    # через 120 с (13-й шаг) и подтверждается ещё через 180 с (31-й шаг).
    FIRST_CHECK = 13
    CONFIRMED = 31
    # Первую минуту отказа адрес сервера напрямую спрашивает и правило смены
    # транспорта: уходить ли с прямого. Проверки причины считаются после неё.
    TRANSPORT_DECIDED = 7

    def cause_probes(self) -> list[tuple[str | None, str, int]]:
        """Проверки адреса через туннель другого пути: их делает только проверка причины.

        Напрямую адрес спрашивает и правило смены транспорта, пока путь с
        молчащим адресом сервера остаётся на прямом.
        """
        return [probe for probe in self.probes if probe[0] is not None]

    def test_blocked_address_is_reported_once_with_what_to_do(self) -> None:
        self.step()
        self.break_primary()
        self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        self.steps(self.FIRST_CHECK - 1)
        self.assertIsNone(self.entry()["diagnosis"], "раньше двух минут причина не определяется")
        self.probes.clear()
        state = self.step()
        self.assertEqual((self.entry()["diagnosis"]["code"], self.entry()["diagnosis"]["seen"]), ("address", 1))
        self.assertEqual(
            set(self.probes), {(None, PRIMARY_ADDRESS, PORT), ("awg4", PRIMARY_ADDRESS, PORT)}
        )
        self.assertEqual(self.cause_probes(), [("awg4", PRIMARY_ADDRESS, PORT)])
        # Первая проверка - ещё не причина: так же выглядит перезагрузка сервера.
        self.assertIsNone(self.entry()["confirmed"])
        self.assertNotIn("блокировку по адресу", " ".join(self.notices))
        self.assertNotIn("блокировку по адресу", self.rows(state))
        self.assertIn("  причина (предварительно): " + selector.DIAGNOSIS_TEXT["address"], self.status(state))
        self.probes.clear()
        self.steps(self.CONFIRMED - self.FIRST_CHECK - 1)
        self.assertEqual(self.cause_probes(), [])
        state = self.step()
        self.assertEqual(self.entry()["confirmed"]["code"], "address")
        told = [notice for notice in self.notices if "блокировку по адресу" in notice]
        self.assertEqual(len(told), 1)
        self.assertIn("сервер работает и отвечает из-за рубежа", told[0])
        self.assertIn("Сервер нужно заменить: kalimera-deploy --resume --replace-exit primary", told[0])
        self.assertEqual(self.entry()["diagnosis_notified"], "address")
        self.assertIn(("WARN", f"основной EXIT: {selector.DIAGNOSIS_TEXT['address']}"),
                      selector.report_rows(self.cfg, state, "auto", self.now))
        self.assertIn("  причина: " + selector.DIAGNOSIS_TEXT["address"], self.status(state))
        # Дальше проверки идут раз в пять минут и о той же причине не сообщают.
        self.probes.clear()
        self.steps(29)
        self.assertEqual(self.probes, [])
        self.step()
        self.assertEqual(len(self.probes), 2)
        self.assertEqual(len([notice for notice in self.notices if "блокировку по адресу" in notice]), 1)

    def test_changed_cause_is_reported_again_after_it_is_confirmed(self) -> None:
        self.step()
        self.break_primary()
        self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        self.steps(self.CONFIRMED)
        # Теперь сервер не отвечает и из-за рубежа.
        self.answers[("awg4", PRIMARY_ADDRESS)] = "silent"
        state = self.steps(30)
        self.assertEqual((self.entry()["diagnosis"]["code"], self.entry()["diagnosis"]["seen"]), ("server", 1))
        # Одна проверка с иным ответом подтверждённую причину не отменяет.
        self.assertEqual(self.entry()["confirmed"]["code"], "address")
        self.assertIn("блокировку по адресу", self.rows(state))
        self.assertEqual([n for n in self.notices if "сбой сервера или хостера" in n], [])
        self.steps(18)
        self.assertEqual(self.entry()["confirmed"]["code"], "server")
        self.assertEqual(self.entry()["episode"]["codes"], ["address", "server"])
        told = [notice for notice in self.notices if "сбой сервера или хостера" in notice]
        self.assertEqual(len(told), 1)
        self.assertIn("Проверьте сервер в панели хостера", told[0])

    def test_check_without_an_answer_does_not_hide_a_confirmed_cause(self) -> None:
        self.step()
        self.break_primary()
        self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        self.steps(self.CONFIRMED)
        # Второй путь надолго перестал отвечать: проверять из-за рубежа неоткуда.
        self.passes[(STANDBY, "awg")] = False
        self.passes[(STANDBY, "tls")] = False
        state = self.steps(60)
        self.assertEqual(self.entry()["diagnosis"]["code"], "unknown")
        self.assertEqual(self.entry()["confirmed"]["code"], "address")
        self.assertIn("блокировку по адресу", self.rows(state))
        self.assertEqual(self.entry()["episode"]["codes"], ["address"])
        self.assertIn("  причина: " + selector.DIAGNOSIS_TEXT["address"], self.status(state))

    def test_ordinary_reboot_of_the_server_is_not_reported(self) -> None:
        # Перезагрузка EXIT: две-три минуты сервер молчит отовсюду, потом возвращается.
        self.step()
        self.break_primary()
        for source in (None, "awg4"):
            self.answers[(source, PRIMARY_ADDRESS)] = "silent"
        before = len(self.notices)
        self.steps(self.FIRST_CHECK + 3)
        self.assertEqual(self.entry()["diagnosis"]["code"], "server")
        self.mend_primary()
        self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        self.assertEqual([n for n in self.notices[before:] if "сбой сервера" in n or "снова отвечает" in n], [])
        (episode,) = self.episodes()
        self.assertEqual(episode["codes"], [], "неподтверждённая причина в журнал не идёт")
        self.assertIn("причина не подтверждена", self.status())

    def test_reboot_shorter_than_two_minutes_is_not_journaled(self) -> None:
        # Порт при этом сменился, но запись «путь ответил после смены порта» была
        # бы после каждой перезагрузки и ничего не значила.
        self.step()
        self.break_primary()
        self.steps(8)
        self.assertEqual(len(self.ports), 1)
        self.mend_primary()
        self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        self.assertFalse((self.dir / "lib" / "episodes.json").exists())

    def test_reachable_address_with_a_dead_tunnel_is_not_called_a_filter_outright(self) -> None:
        # Так же выглядит сервер, на котором туннель не запущен: отличает cascade-check.
        self.step()
        self.break_primary()
        self.steps(self.CONFIRMED)
        self.assertEqual(self.entry()["confirmed"]["code"], "protocol")
        told = [notice for notice in self.notices if "туннель до него не проходит" in notice]
        self.assertEqual(len(told), 1)
        self.assertIn("туннель не работает на самом сервере либо его пакеты отбрасывает фильтр", told[0])
        self.assertIn("Запустите cascade-check", told[0])
        self.assertNotIn("replace-exit", told[0])

    def test_server_without_internet_is_not_called_a_block(self) -> None:
        # Туннель обменивается ключами уже во время отказа: он работает, не
        # отвечают адреса за ним.
        self.step()
        self.break_primary()
        self.handshake[PRIMARY] = 40
        self.steps(self.TRANSPORT_DECIDED)
        self.probes.clear()
        self.steps(self.CONFIRMED - self.TRANSPORT_DECIDED)
        self.assertEqual(self.entry()["confirmed"]["code"], "uplink")
        self.assertEqual(self.probes, [], "адрес сервера при этом не проверяется")
        self.assertEqual(len([n for n in self.notices if "потерял выход в интернет" in n]), 1)

    def test_handshake_from_before_the_failure_proves_nothing(self) -> None:
        # Рукопожатию 170 с, отказу 120: ключами обменялись до отказа.
        self.step()
        self.break_primary()
        self.handshake[PRIMARY] = 170
        self.steps(self.TRANSPORT_DECIDED)
        self.probes.clear()
        self.steps(self.FIRST_CHECK - self.TRANSPORT_DECIDED)
        self.assertEqual(self.entry()["diagnosis"]["code"], "protocol")
        self.assertEqual(len(self.probes), 2)

    def test_unknown_cause_is_not_sent_to_telegram(self) -> None:
        # Проверки впрок не отвечали: молчание при отказе ничего не значит.
        for source in (None, "awg4"):
            self.answers[(source, PRIMARY_ADDRESS)] = "silent"
        self.step()
        self.break_primary()
        before = len(self.notices)
        state = self.steps(self.CONFIRMED)
        self.assertEqual((self.entry()["diagnosis"]["code"], self.entry()["diagnosis"]["seen"]), ("unknown", 2))
        self.assertIsNone(self.entry()["confirmed"])
        self.assertEqual(
            [notice for notice in self.notices[before:] if "причину" in notice], []
        )
        self.assertNotIn("причину установить не удалось", self.rows(state))
        self.mend_primary()
        self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        self.assertIn("причина не установлена", self.status())

    def test_recovery_is_journaled_announced_and_the_cause_is_forgotten(self) -> None:
        self.step()
        self.break_primary()
        self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        started = self.now + 10
        self.steps(self.CONFIRMED)
        self.mend_primary()
        self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        entry = self.entry()
        self.assertEqual(
            (entry["episode"], entry["diagnosis"], entry["confirmed"], entry["diagnosis_notified"]),
            (None, None, None, ""),
        )
        (episode,) = self.episodes()
        self.assertEqual((episode["path"], episode["started"], episode["ended"]), (PRIMARY, started, self.now))
        self.assertEqual(episode["codes"], ["address"])
        self.assertGreaterEqual(episode["ports"], 1)
        text = self.status()
        self.assertIn("Последние отказы путей:", text)
        self.assertRegex(text, r"основной EXIT: не отвечал \d+ мин, блокировка по адресу; исходный порт сменён")
        # Последним словом о сервере не должно остаться «нужно заменить».
        farewell = [notice for notice in self.notices if "путь снова отвечает" in notice]
        self.assertEqual(len(farewell), 1)
        self.assertIn("Причина была: блокировка по адресу.", farewell[0])

    def test_recovery_through_the_fallback_transport_is_not_credited_to_the_port(self) -> None:
        self.step()
        # Прямой транспорт закрыт, запасной проходит: путь ответит внутри TLS.
        self.passes[(PRIMARY, "awg")] = False
        self.passes[(PRIMARY, "tls")] = False
        self.steps(self.FIRST_CHECK + 2)
        self.passes[(PRIMARY, "tls")] = True
        self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        self.assertEqual(self.transport(PRIMARY), "tls")
        (episode,) = self.episodes()
        self.assertIsNone(episode["after_port"])
        self.assertIs(episode["direct"], False)
        self.assertIn("путь ответил через запасной транспорт", self.status())
        self.assertNotIn("после смены", self.status())

    def test_unsent_notice_is_repeated(self) -> None:
        self.step()
        self.break_primary()
        self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        self.notice_ok = False
        self.steps(self.CONFIRMED)
        self.assertEqual(self.entry()["diagnosis_notified"], "")
        self.assertEqual(self.entry()["notice_retry_at"], self.now + selector.NOTICE_RETRY_SECONDS)
        self.notice_ok = True
        self.steps(29)
        self.assertEqual([n for n in self.notices if "блокировку по адресу" in n], [])
        self.step()
        self.assertEqual(len([n for n in self.notices if "блокировку по адресу" in n]), 1)
        self.assertEqual(self.entry()["diagnosis_notified"], "address")

    def test_notice_is_sent_after_the_state_is_written(self) -> None:
        # Если Telegram не отвечает и служба прервёт проверку по сроку, решения
        # переключателя уже записаны.
        self.step()
        self.break_primary()
        self.answers[(None, PRIMARY_ADDRESS)] = "silent"
        self.steps(self.CONFIRMED - 1)
        seen: list[object] = []

        def notify_cause(_cfg, _message: str) -> bool:
            seen.append(selector.read_state(self.cfg)["paths"][PRIMARY]["confirmed"])
            return True

        with mock.patch.object(selector, "notify_cause", notify_cause):
            self.step()
        self.assertEqual([item["code"] for item in seen], ["address"])

    def test_short_blip_is_not_an_episode(self) -> None:
        self.step()
        self.break_primary()
        self.steps(2)
        self.passes[(PRIMARY, "awg")] = True
        self.step()
        self.assertFalse((self.dir / "lib" / "episodes.json").exists())
        self.assertEqual(self.ports, [])

    def test_journal_keeps_the_last_fifty(self) -> None:
        for index in range(55):
            selector.record_episode(self.cfg, {"path": PRIMARY, "started": index, "ended": index + 5})
        episodes = self.episodes()
        self.assertEqual(len(episodes), 50)
        self.assertEqual(episodes[0]["started"], 5)
        # Испорченный файл журнала не останавливает переключатель.
        (self.dir / "lib" / "episodes.json").write_text("not json", encoding="utf-8")
        self.assertEqual(selector.read_episodes(self.cfg), [])

    def test_drill_is_not_a_failure(self) -> None:
        self.step()
        state = selector.read_state(self.cfg)
        state["paths"][STANDBY]["transport_drill_until"] = self.now + 600
        selector.write_state(self.cfg, state)
        self.passes[(STANDBY, "tls")] = False
        self.probes.clear()
        self.steps(15)
        self.assertIsNone(self.entry(STANDBY)["diagnosis"])
        self.assertIsNone(self.entry(STANDBY)["episode"])
        self.assertEqual(self.ports, [])
        self.assertEqual(self.probes, [])

    def test_deploy_is_not_a_failure(self) -> None:
        # Во время deploy туннели останавливаются намеренно: ни причины, ни журнала,
        # ни смены порта.
        self.step()
        (self.dir / "deploy.active").write_text("", encoding="utf-8")
        self.break_primary()
        self.probes.clear()
        self.steps(40)
        self.assertEqual(self.probes, [])
        self.assertEqual(self.ports, [])
        self.assertIsNone(self.entry()["episode"])
        self.assertIsNone(self.entry()["diagnosis"])

    def test_planned_retest_of_the_direct_transport_is_not_a_failure(self) -> None:
        # Путь стоит на запасном транспорте и раз в полчаса проверяет прямой,
        # который по-прежнему закрыт. Раньше каждая проверка давала запись в журнал
        # и ещё одну смену порта.
        self.step()
        self.passes[(PRIMARY, "awg")] = False
        self.until(lambda _state: self.transport(PRIMARY) == "tls")
        self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        ports = len(self.ports)
        self.assertFalse((self.dir / "lib" / "episodes.json").exists())
        self.probes.clear()
        # Плановая проверка: на прямой и обратно.
        self.until(lambda _state: self.transport(PRIMARY) == "awg")
        self.assertGreater(self.entry()["trial_until"], self.now)
        self.until(lambda _state: self.transport(PRIMARY) == "tls")
        self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        self.assertEqual(len(self.ports), ports + 1, "порт меняется один раз: перед возвратом на прямой")
        self.assertFalse((self.dir / "lib" / "episodes.json").exists())
        self.assertEqual(self.entry()["trial_until"], 0)
        self.assertEqual([n for n in self.notices if "причин" in n or "снова отвечает" in n], [])


class SourcePortTests(DiagnosisCase):
    def test_failing_direct_transport_gets_a_new_source_port(self) -> None:
        self.step()
        self.passes[(PRIMARY, "awg")] = False
        self.steps(3)
        self.assertEqual(self.ports, [], "первые 30 секунд порт прежний")
        self.step()
        ((interface, port),) = self.ports
        self.assertEqual(interface, "awg3")
        self.assertTrue(21000 <= port <= 32000)
        self.assertEqual(self.entry()["source_port"], port)
        self.assertIn("основной EXIT: путь не отвечает 30 с, исходный порт туннеля сменён", self.messages)
        # Дальше путь уходит на запасной транспорт: там исходный порт ни при чём.
        self.steps(40)
        self.assertEqual(self.transport(PRIMARY), "tls")
        self.assertEqual(len(self.ports), 1)

    def test_return_to_the_direct_transport_starts_from_a_new_port(self) -> None:
        self.step()
        self.passes[(PRIMARY, "awg")] = False
        self.until(lambda _state: self.transport(PRIMARY) == "tls")
        self.assertEqual(len(self.ports), 1)
        first = self.ports[0][1]
        self.passes[(PRIMARY, "awg")] = True
        self.until(lambda _state: self.transport(PRIMARY) == "awg")
        self.assertEqual(len(self.ports), 2)
        self.assertNotEqual(self.ports[1][1], first)
        # Порт меняется до того, как сняты правила, закрывающие прямой транспорт,
        # и до перевода адреса пира: первый пакет уходит уже с нового порта.
        position = len(self.sequence) - 1 - self.sequence[::-1].index(("port", "awg3"))
        self.assertEqual(self.sequence[position:position + 3], [("port", "awg3"), "firewall", (PRIMARY, "awg")])

    def test_busy_port_is_skipped(self) -> None:
        self.step()
        self.passes[(PRIMARY, "awg")] = False
        self.port_codes = [1, 1]
        self.steps(4)
        self.assertEqual(len(self.ports), 1)
        self.assertNotIn("сменить исходный порт туннеля не удалось", " ".join(self.messages))

    def test_failed_change_is_logged_once_and_not_repeated_every_check(self) -> None:
        self.step()
        self.passes[(PRIMARY, "awg")] = False
        self.passes[(PRIMARY, "tls")] = False
        self.port_codes = [1] * 60
        self.steps(6)
        self.assertEqual(self.ports, [])
        self.assertEqual(self.port_commands, 6, "шесть портов за одну попытку, дальше - пауза")
        self.assertEqual(
            self.messages.count("основной EXIT: сменить исходный порт туннеля не удалось"), 1
        )

    def test_missing_interface_is_left_alone(self) -> None:
        # ENTRY после загрузки, пока хранилище секретов закрыто: интерфейса ещё нет.
        self.step()
        self.interfaces = False
        self.break_primary()
        self.steps(60)
        self.assertEqual(self.port_commands, 0)
        self.assertNotIn("сменить исходный порт туннеля не удалось", " ".join(self.messages))

    def test_healthy_paths_keep_their_port(self) -> None:
        self.steps(400)
        self.assertEqual(self.ports, [])

    def test_wrong_setting_switches_off_its_rule_and_not_the_selector(self) -> None:
        # Раньше неверный диапазон останавливал переключатель целиком: путь не
        # менялся и при отказе сервера.
        for wrong in ([80, 90], [32000, 21000], [21000, 70000], "21000-32000", [21000]):
            with self.subTest(wrong=wrong):
                cfg = selector.Config(dict(self.document, source_port_range=wrong))
                self.assertIsNone(cfg.source_port_range)
                self.assertIn("смена порта выключена", " ".join(cfg.problems))
        cfg = selector.Config(dict(self.document, liveness_port=70000))
        self.assertEqual(cfg.liveness_port, 0)
        self.assertFalse(selector.diagnosis_enabled(cfg, PRIMARY))
        state = selector.tick(cfg, self.now + 10)
        self.assertIn(
            "Настройки: порт проверки адреса сервера задан неверно",
            "\n".join(selector.status_lines(cfg, state, "auto", self.now + 10)),
        )
        # Без диапазона правило выключено, и это не ошибка.
        plain = selector.Config(dict(self.document, source_port_range=[]))
        self.assertEqual((plain.source_port_range, plain.problems), (None, []))


class SingleTransportTests(Probes, SelectorCase):
    """Путь без запасного транспорта: порт меняется не чаще раза в восемь минут."""

    def setUp(self) -> None:
        super().setUp()
        self.cfg = selector.Config(
            {
                "paths": [
                    {"name": "primary", "label": "основной EXIT", "interface": "awg3",
                     "tunnel_address": "10.77.0.2", "peer_tunnel_address": "10.77.0.1"},
                    {"name": "standby", "label": "резервный EXIT", "interface": "awg4",
                     "tunnel_address": "10.78.0.2", "peer_tunnel_address": "10.78.0.1"},
                ],
                "probe_targets": [["192.0.2.1", 443], ["192.0.2.2", 443], ["192.0.2.3", 443]],
                "probe_quorum": 2,
                "probe_timeout_seconds": 1,
                "fail_threshold": 3,
                "failback_seconds": 900,
                "table": 100,
                "state_dir": str(self.dir / "run"),
                "mode_file": str(self.dir / "lib" / "mode"),
                "hold_file": str(self.dir / "deploy.active"),
                "source_port_range": [21000, 32000],
            }
        )
        self.install_probes()
        patcher = mock.patch.object(selector, "notify", lambda _cfg, _message: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_old_tuple_stays_silent_longer_than_the_block_lasts(self) -> None:
        self.run_ticks(1000, 2)
        self.reach[PRIMARY] = 0
        # Отказ начался в 1020: первая смена через 30 с, следующая через 480 с.
        self.run_ticks(1020, 80)
        self.assertEqual([interface for interface, _port in self.ports], ["awg3", "awg3"])
        state = selector.read_state(self.cfg)
        self.assertEqual(state["paths"][PRIMARY]["port_changed_at"], 1020 + 30 + 480)
        self.assertGreater(self.cfg.source_port_retry_seconds, 420)
        # Причина без проверок адреса не определяется.
        self.assertEqual(self.probes, [])
        self.assertIsNone(state["paths"][PRIMARY]["diagnosis"])

    def test_state_of_the_previous_version_gets_the_new_fields(self) -> None:
        state = selector.empty_state()
        added = ("source_port", "port_changed_at", "port_retry_at", "trial_until", "evidence_address",
                 "address_check_due", "address_answers", "direct_ok_at", "outside_ok_at", "diagnosis",
                 "confirmed", "diagnosis_notified", "notice_retry_at", "episode")
        for name in (PRIMARY, STANDBY):
            for key in added:
                del state["paths"][name][key]
        (self.dir / "run").mkdir()
        (self.dir / "run" / "state.json").write_text(json.dumps(state), encoding="utf-8")
        loaded = selector.read_state(self.cfg)
        self.assertEqual(loaded["paths"][PRIMARY]["port_changed_at"], 0)
        self.assertIsNone(loaded["paths"][PRIMARY]["episode"])
        self.run_ticks(2000, 2)

    def test_damaged_state_does_not_stop_the_check(self) -> None:
        # Состояние читается из файла: значения могли оказаться не тех типов.
        self.run_ticks(1000, 1)
        state = selector.read_state(self.cfg)
        state["paths"][PRIMARY].update(
            {"episode": {}, "diagnosis": "x", "confirmed": [], "address_answers": "oops",
             "fail": 5, "fail_since": 900, "healthy_since": None}
        )
        selector.write_state(self.cfg, state)
        self.reach[PRIMARY] = 0
        self.run_ticks(1010, 3)
        selector.status_lines(self.cfg, selector.read_state(self.cfg), "auto", 1040)
        self.reach[PRIMARY] = 3
        self.run_ticks(1040, 2)


class DisabledTests(TransportCase):
    def test_without_the_new_keys_nothing_changes(self) -> None:
        # Настройки прежней версии: ни проверок адреса, ни смены порта, ни журнала.
        with mock.patch.object(selector, "tcp_answer", side_effect=AssertionError("проверка адреса")), \
                mock.patch.object(selector, "run_quiet", side_effect=AssertionError("команда")), \
                mock.patch.object(selector, "notify_cause", side_effect=AssertionError("сообщение")), \
                mock.patch.object(selector, "handshake_age", side_effect=AssertionError("рукопожатие")):
            self.steps(3)
            self.passes[(PRIMARY, "awg")] = False
            self.passes[(PRIMARY, "tls")] = False
            state = self.steps(40)
            self.passes[(PRIMARY, "awg")] = True
            self.passes[(PRIMARY, "tls")] = True
            self.until(lambda current: current["paths"][PRIMARY]["fail"] == 0)
        self.assertIsNone(state["paths"][PRIMARY]["diagnosis"])
        self.assertFalse((self.dir / "lib" / "episodes.json").exists())
        self.assertNotIn("Последние отказы", "\n".join(selector.status_lines(self.cfg, state, "auto", self.now)))


class TcpAnswerTests(unittest.TestCase):
    def answer(self, error: BaseException | None, interface: str | None = None) -> tuple[str, mock.MagicMock]:
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        connection.connect.side_effect = error
        with mock.patch.object(selector.socket, "socket", return_value=connection):
            return selector.tcp_answer(interface, "198.51.100.1", PORT, 3), connection

    def test_refusal_is_an_answer_and_silence_is_not(self) -> None:
        self.assertEqual(self.answer(None)[0], "open")
        self.assertEqual(self.answer(ConnectionRefusedError())[0], "refused")
        self.assertEqual(self.answer(TimeoutError())[0], "silent")
        self.assertEqual(self.answer(OSError(113, "No route to host"))[0], "silent")
        # Неверный порт из настроек проверку путей не обрывает.
        self.assertEqual(self.answer(OverflowError("port must be 0-65535"))[0], "silent")

    def test_check_goes_directly_or_through_a_tunnel(self) -> None:
        _answer, direct = self.answer(None)
        direct.setsockopt.assert_not_called()
        _answer, tunnelled = self.answer(None, "awg4")
        tunnelled.setsockopt.assert_called_once_with(
            selector.socket.SOL_SOCKET, selector.SO_BINDTODEVICE, b"awg4\0"
        )
        tunnelled.connect.assert_called_once_with(("198.51.100.1", PORT))


class HandshakeTests(unittest.TestCase):
    def age(self, output: str) -> int | None:
        cfg = mock.MagicMock()
        cfg.interface.return_value = "awg3"
        result = mock.MagicMock(stdout=output)
        with mock.patch.object(selector.subprocess, "run", return_value=result) as run:
            age = selector.handshake_age(cfg, PRIMARY, 1_000)
        self.assertEqual(run.call_args.args[0], ["awg", "show", "awg3", "latest-handshakes"])
        return age

    def test_age_of_the_latest_handshake(self) -> None:
        self.assertEqual(self.age("PEERKEY=\t960\n"), 40)
        self.assertIsNone(self.age("PEERKEY=\t0\n"), "рукопожатия ещё не было")
        self.assertIsNone(self.age(""))
        self.assertLessEqual(selector.HANDSHAKE_FRESH_SECONDS, 180)


class NoticeTests(unittest.TestCase):
    def test_notice_reports_whether_it_was_delivered(self) -> None:
        cfg = mock.MagicMock()
        cfg.notify_command = ["/usr/local/sbin/awg-telegram-monitor", "--notify"]
        with mock.patch.object(selector, "run_quiet", return_value=1) as run:
            self.assertFalse(selector.notify_cause(cfg, "текст"))
        self.assertEqual(run.call_args.args[0], [*cfg.notify_command, "текст"])
        # Срок короче минуты, которую служба даёт на всю проверку.
        self.assertLessEqual(run.call_args.kwargs["timeout"], 20)
        with mock.patch.object(selector, "run_quiet", return_value=0):
            self.assertTrue(selector.notify_cause(cfg, "текст"))
        cfg.notify_command = []
        with mock.patch.object(selector, "run_quiet", side_effect=AssertionError("Telegram выключен")):
            self.assertTrue(selector.notify_cause(cfg, "текст"))


class RoleTests(unittest.TestCase):
    def variables(self, **extra: object) -> dict:
        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        return dict(
            {key: value for key, value in defaults.items() if "{{" not in str(value)},
            entry_exit_interface="awg3",
            entry_exit_tunnel_address="10.77.0.2/32",
            awg3_peer_tunnel_address="10.77.0.1",
            entry_standby_exit_interface="awg4",
            entry_standby_exit_tunnel_address="10.78.0.2/32",
            entry_standby_exit_peer_tunnel_address="10.78.0.1",
            entry_exit_table=100,
            entry_exit_path_state_dir="/run/kalimera-exit-path",
            **extra,
        )

    def render(self, **extra: object) -> dict:
        from test_fallback_transport import render

        return json.loads(render(SELECTOR_ROLE / "templates" / "config.json.j2", **self.variables(**extra)))

    ADDRESSES = {"security_interserver_peer_ipv4": "192.0.2.20", "entry_standby_exit_public_ipv4": "198.51.100.7"}

    def test_role_turns_both_rules_on_by_default(self) -> None:
        document = self.render(**self.ADDRESSES)
        self.assertEqual([path["server_address"] for path in document["paths"]], ["192.0.2.20", "198.51.100.7"])
        self.assertEqual(document["liveness_port"], 4434)
        self.assertEqual(document["source_port_range"], [21000, 32000])
        self.assertEqual(document["episodes_file"], "/var/lib/kalimera-exit-path/episodes.json")
        cfg = selector.Config(document)
        self.assertEqual(cfg.problems, [])
        self.assertTrue(selector.diagnosis_enabled(cfg, PRIMARY))
        self.assertTrue(selector.diagnosis_enabled(cfg, STANDBY))
        self.assertEqual(
            (cfg.diagnosis_after_seconds, cfg.diagnosis_confirm_seconds, cfg.diagnosis_interval_seconds),
            (120, 180, 300),
        )
        # Прежняя четвёрка должна молчать дольше, чем ТСПУ помнит блокировку (420 с).
        self.assertGreater(cfg.source_port_retry_seconds, 420)
        # Журнал лежит рядом с файлом закрепления пути: служба пишет только туда.
        self.assertEqual(Path(document["episodes_file"]).parent, Path(document["mode_file"]).parent)

    def test_rules_can_be_switched_off_separately(self) -> None:
        document = self.render(entry_exit_path_diagnosis_enabled=False, **self.ADDRESSES)
        self.assertNotIn("liveness_port", document)
        self.assertNotIn("server_address", document["paths"][0])
        self.assertIn("source_port_range", document)
        document = self.render(entry_exit_path_source_port_rotation=False, **self.ADDRESSES)
        self.assertNotIn("source_port_range", document)
        self.assertEqual(document["liveness_port"], 4434)

    def test_without_the_rule_on_exit_entry_does_not_probe(self) -> None:
        # Правило на EXIT выключено: проверки молчали бы, а переключатель двое суток
        # называл бы любой отказ сбоем сервера.
        document = self.render(security_liveness_enabled=False, **self.ADDRESSES)
        self.assertNotIn("liveness_port", document)
        self.assertNotIn("server_address", document["paths"][1])

    def test_userspace_engine_keeps_its_fixed_port(self) -> None:
        # На ENTRY для userspace-движка открыт входящий порт, и командой awg его
        # интерфейс не управляется.
        document = self.render(awg3_transit_enabled=True, **self.ADDRESSES)
        self.assertNotIn("source_port_range", document)

    def test_config_without_server_addresses_still_loads(self) -> None:
        document = self.render()
        self.assertNotIn("server_address", document["paths"][0])
        self.assertFalse(selector.diagnosis_enabled(selector.Config(document), PRIMARY))

    def test_port_range_avoids_the_ports_the_cascade_uses(self) -> None:
        low, high = self.variables()["entry_exit_path_source_port_range"]
        for taken in (443, 8443, 20443, 20444, 39745, 39746):
            self.assertFalse(low <= taken <= high, taken)
        # Ниже диапазона, из которого ядро выдаёт порты исходящим соединениям.
        self.assertLess(high, 32768)

    def test_role_refuses_what_would_switch_a_rule_off(self) -> None:
        tasks = yaml.safe_load((SELECTOR_ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        check = next(item for item in tasks
                     if item["name"] == "Проверка параметров причины отказа и смены исходного порта")
        conditions = " ; ".join(check["ansible.builtin.assert"]["that"])
        for expected in (
            "entry_exit_path_source_port_range is not string",
            "entry_exit_path_source_port_range | length == 2",
            "entry_exit_path_source_port_range[0] | int >= 1024",
            "entry_exit_path_source_port_range[0] | int < entry_exit_path_source_port_range[1] | int",
            "entry_exit_path_source_port_retry_seconds | int > 420",
            "security_liveness_port | default(4434) | int <= 65535",
        ):
            self.assertIn(expected, conditions)
        # Порт проверки не может совпасть с портом SSH: правило отказа на EXIT
        # заменило бы правило, которое пускает ENTRY.
        self.assertIn("ssh_listen_port | default(22) | int", conditions)
        self.assertIn("transit_tls_port | default(443) | int", conditions)

    def test_journal_survives_disconnecting_the_standby(self) -> None:
        # Резервный сервер заменяют отключением и подключением - как раз после
        # отказа, запись о котором лежит в журнале.
        tasks = yaml.safe_load((SELECTOR_ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        removed = next(item for item in tasks
                       if item["name"] == "Удаление файлов отключённого переключателя путей EXIT")["loop"]
        self.assertIn("{{ entry_exit_path_mode_file }}", removed)
        self.assertNotIn("{{ entry_exit_path_mode_file | dirname }}", removed)


class ExitRuleTests(unittest.TestCase):
    TASKS = SECURITY / "tasks" / "main.yml"
    WANTED = "Адреса, которым EXIT отвечает на проверку адреса сервера"
    STALE = "Удаление ответа на проверку адреса для прежних адресов"

    def tasks(self) -> list[dict]:
        return yaml.safe_load(self.TASKS.read_text(encoding="utf-8"))

    def task(self, name: str) -> dict:
        return next(item for item in self.tasks() if item.get("name") == name)

    def test_exit_answers_only_with_a_refusal_and_only_as_exit(self) -> None:
        tasks = self.tasks()
        names = [item.get("name") for item in tasks]
        check = names.index("Проверка порта проверки адреса сервера")
        wanted = names.index(self.WANTED)
        stale = names.index(self.STALE)
        allow = names.index("Ответ отказом на проверку адреса сервера с ENTRY и второго EXIT")
        saved = names.index("Запись адресов проверки адреса сервера")
        self.assertTrue(check < wanted < stale < allow < saved < names.index("Настройка: безопасность - этап 11"))
        self.assertGreater(wanted, names.index("Сброс прежних UFW-правил перед авторитетной пересборкой"))
        for index in (stale, allow):
            rule = tasks[index]["community.general.ufw"]
            # Отказ, а не разрешение: службы на порту нет, и открытого порта не появляется.
            self.assertEqual((rule["rule"], rule["proto"], rule["direction"]), ("reject", "tcp", "in"))
            self.assertEqual(rule["interface"], "{{ exit_wan_interface }}")
            self.assertEqual(rule["from_ip"], "{{ item.split(':')[0] }}")
        self.assertIs(tasks[stale]["community.general.ufw"]["delete"], True)
        self.assertNotIn("delete", tasks[allow]["community.general.ufw"])
        for index in range(wanted, saved + 1):
            self.assertEqual(tasks[index]["when"], "awg_node_role == 'exit'")

    def test_port_cannot_be_the_ssh_port(self) -> None:
        # Правило отказа с тем же адресом и портом, что у разрешения SSH для ENTRY,
        # UFW принял бы за изменение того же правила: ENTRY потерял бы вход на EXIT.
        check = self.task("Проверка порта проверки адреса сервера")
        conditions = " ; ".join(check["ansible.builtin.assert"]["that"])
        for port in ("ansible_port | default(22) | int", "ssh_listen_port | int",
                     "transit_tls_port | default(443) | int"):
            self.assertIn(port, conditions)
        self.assertEqual(check["when"], ["awg_node_role == 'exit'", "security_liveness_enabled | bool"])

    def test_defaults(self) -> None:
        defaults = yaml.safe_load((SECURITY / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertIs(defaults["security_liveness_enabled"], True)
        self.assertEqual(defaults["security_liveness_port"], 4434)
        # Тот же порт подставляется в настройки переключателя на ENTRY.
        template = (SELECTOR_ROLE / "templates" / "config.json.j2").read_text(encoding="utf-8")
        self.assertIn("'liveness_port': security_liveness_port | default(4434) | int", template)

    def play(self, inventory: str, tasks: list[dict], **variables: object) -> dict[str, list[str]]:
        """Выполнить задачи роли настоящим Ansible на подставном inventory.

        Возвращает по каждому серверу строки, напечатанные задачами с пометкой OUT.
        """
        playbook_bin = shutil.which("ansible-playbook")
        if playbook_bin is None or os.name == "nt":
            raise unittest.SkipTest("нужен ansible-playbook на Linux")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "hosts.ini").write_text(textwrap.dedent(inventory), encoding="utf-8")
            state = root / "liveness-sources"
            if "previous" in variables:
                state.write_text(str(variables.pop("previous")), encoding="utf-8")
            (root / "play.yml").write_text(
                yaml.safe_dump(
                    [{
                        "hosts": "exit",
                        "gather_facts": False,
                        "connection": "local",
                        "vars": dict(
                            {"awg_node_role": "exit", "security_interserver_peer_ipv4": "192.0.2.10",
                             "security_liveness_enabled": True, "security_liveness_port": 4434,
                             "security_liveness_state_path": str(state), "exit_wan_interface": "eth0"},
                            **variables,
                        ),
                        "tasks": tasks,
                    }],
                    allow_unicode=True, sort_keys=False,
                ),
                encoding="utf-8",
            )
            result = subprocess.run(  # noqa: S603
                [playbook_bin, "-i", str(root / "hosts.ini"), str(root / "play.yml")],
                capture_output=True, text=True,
                env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"},
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        found: dict[str, list[str]] = {}
        host = ""
        for line in result.stdout.splitlines():
            if line.startswith(("ok: [", "skipping: [")):
                host = line.split("[", 1)[1].split("]", 1)[0]
            if '"msg": "OUT ' in line:
                found.setdefault(host, []).append(json.loads(line.split('"msg": ', 1)[1].rstrip(","))[4:])
        return found

    def wanted(self, inventory: str, **variables: object) -> dict[str, list[str]]:
        shown = self.play(
            inventory,
            [self.task(self.WANTED),
             {"ansible.builtin.debug": {"msg": "OUT {{ security_liveness_wanted | to_json }}"}}],
            **variables,
        )
        return {host: json.loads(lines[0]) for host, lines in shown.items()}

    TWO_EXITS = """\
        [exit]
        exit-managed ansible_host=198.51.100.1 runtime_secrets_advertise_ipv4=198.51.100.1
        exit-standby-managed ansible_host=198.51.100.2
        """

    def test_each_exit_answers_entry_and_the_other_exit(self) -> None:
        self.assertEqual(
            self.wanted(self.TWO_EXITS),
            {
                "exit-managed": ["192.0.2.10:4434", "198.51.100.2:4434"],
                "exit-standby-managed": ["192.0.2.10:4434", "198.51.100.1:4434"],
            },
        )

    def test_single_exit_and_switched_off_rule_answer_nobody(self) -> None:
        single = """\
            [exit]
            exit-managed ansible_host=198.51.100.1
            """
        self.assertEqual(self.wanted(single), {"exit-managed": []})
        self.assertEqual(
            self.wanted(self.TWO_EXITS, security_liveness_enabled=False),
            {"exit-managed": [], "exit-standby-managed": []},
        )

    def test_server_known_by_name_is_not_put_into_the_rule(self) -> None:
        # В правило межсетевого экрана идёт только адрес; имя сервера пропускается.
        named = """\
            [exit]
            exit-managed ansible_host=198.51.100.1
            exit-standby-managed ansible_host=standby.example.org
            """
        self.assertEqual(self.wanted(named)["exit-managed"], ["192.0.2.10:4434"])

    def test_rule_for_the_address_of_a_replaced_server_is_removed(self) -> None:
        # Второй EXIT заменён: прежний адрес записан при прошлом deploy. Без
        # удаления сервер продолжал бы отвечать чужому адресу.
        stale = dict(self.task(self.STALE))
        del stale["community.general.ufw"]
        stale["ansible.builtin.debug"] = {"msg": "OUT {{ item }}"}
        shown = self.play(
            self.TWO_EXITS,
            [self.task(self.WANTED), self.task("Чтение прежних адресов проверки адреса сервера"), stale],
            previous="192.0.2.10:4434\n203.0.113.77:4434\n198.51.100.2:4000\nне адрес\n",
        )
        # Прежний адрес и прежний порт удаляются; нынешние адреса и мусор в файле - нет.
        for host in ("exit-managed", "exit-standby-managed"):
            self.assertCountEqual(shown[host], ["203.0.113.77:4434", "198.51.100.2:4000"])


class AuditListenerTests(unittest.TestCase):
    """server-audit не принимает сменённый порт туннеля за неожиданного слушателя."""

    START = "# Внешние сокеты вне ожидаемого списка"
    END = "systemd_config_last_value() {"

    def unexpected(self, sockets: str, state: dict | None, standby: bool = True) -> str:
        bash = shutil.which("bash")
        if bash is None or not Path("/proc/sys/net/ipv4/ip_local_port_range").exists():
            raise unittest.SkipTest("нужен bash на Linux")
        text = AUDIT.read_text(encoding="utf-8")
        snippet = text[text.index(self.START):text.index(self.END)]
        environment = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)  # noqa: S701
        environment.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
        environment.filters["quote"] = lambda value: shlex.quote(str(value))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            if state is not None:
                (root / "state.json").write_text(json.dumps(state, ensure_ascii=False) + "\n", encoding="utf-8")
            (root / "sockets").write_text(textwrap.dedent(sockets), encoding="utf-8")
            functions = environment.from_string(snippet).render(
                awg_node_role="entry",
                front_backend_enabled=False,
                ssh_listen_port=56777,
                ansible_port=56777,
                entry_awg0_listen_port=443,
                entry_mobile_client_listen_port=8443,
                entry_legacy_client_listen_port=39744,
                awg3_transit_listen_port=39745,
                entry_standby_exit_enabled=standby,
                entry_standby_exit_listen_port=39746,
                entry_exit_path_state_dir=root.as_posix(),
            )
            script = textwrap.dedent(
                f"""\
                set -Eeuo pipefail
                ss() {{ cat "{root.as_posix()}/sockets"; }}
                systemctl() {{ echo 0; }}
                """
            ) + functions + textwrap.dedent(
                """\
                known_public_listeners_only || true
                printf 'ports=%s\\n' "$(paste -sd ' ' <<<"$unexpected_listeners")"
                """
            )
            (root / "check.sh").write_text(script, encoding="utf-8", newline="\n")
            result = subprocess.run(  # noqa: S603
                [bash, (root / "check.sh").as_posix()], capture_output=True, text=True, encoding="utf-8",
                env={**os.environ, "SERVER_AUDIT_LISTENER_RECHECK_SECONDS": "0"}, check=True,
            )
        return dict(line.split("=", 1) for line in result.stdout.splitlines())["ports"]

    SOCKETS = """\
        udp UNCONN 0 0 0.0.0.0:443 0.0.0.0:*
        udp UNCONN 0 0 0.0.0.0:27123 0.0.0.0:*
        udp UNCONN 0 0 0.0.0.0:39746 0.0.0.0:*
        tcp LISTEN 0 4096 0.0.0.0:56777 0.0.0.0:*
        """

    def state(self, primary: object, standby: object = None) -> dict:
        state = selector.empty_state()
        state["paths"][PRIMARY]["source_port"] = primary
        state["paths"][STANDBY]["source_port"] = standby
        return state

    def test_rotated_tunnel_port_is_known(self) -> None:
        self.assertEqual(self.unexpected(self.SOCKETS, self.state(27123)), "")
        self.assertEqual(self.unexpected(self.SOCKETS, self.state(None, 27123)), "")

    def test_other_ports_are_still_reported(self) -> None:
        # Порта нет в состоянии переключателя, либо он вне его диапазона.
        self.assertEqual(self.unexpected(self.SOCKETS, self.state(None)), "udp/27123")
        self.assertEqual(self.unexpected(self.SOCKETS, None), "udp/27123")
        outside = self.SOCKETS.replace("27123", "5555")
        self.assertEqual(self.unexpected(outside, self.state(5555)), "udp/5555")
        # Без резервного EXIT переключателя нет: состояние не читается.
        self.assertEqual(self.unexpected(self.SOCKETS, self.state(27123), standby=False), "udp/27123 udp/39746")


if __name__ == "__main__":
    unittest.main()
