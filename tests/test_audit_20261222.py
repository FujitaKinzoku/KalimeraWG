"""Регрессионные тесты полного аудита проекта (2026-12-22).

Каждый тест воспроизводит найденную ошибку: на коде до исправления он не
проходит. Номера в названиях классов - номера находок из AUDIT_REPORT.md.
Тесты обрезанного вывода (находки OUT) лежат рядом с экранами, которые они
проверяют: tests/test_ui_style.py и tests/test_deploy_progress.py.
"""

from __future__ import annotations

import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

from test_standby_exit import PRIMARY, STANDBY, selector
from test_transport_selector import TransportCase

ROOT = Path(__file__).parents[1]


class _AnsibleYaml(yaml.SafeLoader):
    """SafeLoader, который не спотыкается о теги Ansible (!vault, !unsafe)."""


def _any_tag(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_AnsibleYaml.add_multi_constructor("!", _any_tag)

CONDITION_KEYS = ("when", "that", "failed_when", "changed_when", "until")


def odd_conditions(node, found: list[str], where: str = "") -> list[str]:
    """Условия задач, которые YAML разобрал не как строку и не как да/нет."""
    if isinstance(node, dict):
        name = node.get("name") if isinstance(node.get("name"), str) else where
        for key, value in node.items():
            if key in CONDITION_KEYS:
                for item in value if isinstance(value, list) else [value]:
                    if item is not None and not isinstance(item, (str, bool)):
                        found.append(f"[{name}] {key}: {type(item).__name__} {str(item)[:120]}")
            odd_conditions(value, found, name)
    elif isinstance(node, list):
        for item in node:
            odd_conditions(item, found, where)
    return found


class Stat01ConditionsAreStrings(unittest.TestCase):
    """STAT-01. Условие с «: » без кавычек YAML читает как словарь.

    Ansible считает условие-словарь истинным всегда: предупреждение «Пока сессия
    не работает, адреса RU-прокси идут напрямую» печаталось после каждого deploy
    с автонастройкой SOAX, и при итоге OK тоже. Проверено настоящим Ansible 2.18.
    """

    def test_no_condition_in_roles_and_playbooks_is_parsed_as_a_mapping(self) -> None:
        checked = 0
        for base in ("roles", "playbooks", "tests"):
            for path in sorted((ROOT / base).rglob("*.yml")):
                documents = list(yaml.load_all(path.read_text(encoding="utf-8"), Loader=_AnsibleYaml))
                checked += 1
                for document in documents:
                    with self.subTest(file=path.relative_to(ROOT).as_posix()):
                        self.assertEqual(odd_conditions(document, []), [])
        self.assertGreater(checked, 100)

    def test_the_scanner_sees_the_mistake_it_is_written_for(self) -> None:
        broken = yaml.load(
            "- name: Предупреждение\n"
            "  when:\n"
            "    - active | bool\n"
            "    - (status.stdout_lines)[-1] is not match('^Итог: (OK|INFO) ')\n",
            Loader=_AnsibleYaml,
        )
        self.assertEqual(len(odd_conditions(broken, [])), 1)
        fixed = yaml.load(
            "- name: Предупреждение\n"
            "  when:\n"
            "    - active | bool\n"
            "    - \"(status.stdout_lines)[-1] is not match('^Итог: (OK|INFO) ')\"\n",
            Loader=_AnsibleYaml,
        )
        self.assertEqual(odd_conditions(fixed, []), [])

    def test_soax_warning_is_tied_to_the_verdict_line(self) -> None:
        tasks = yaml.load(
            (ROOT / "roles/entry_soax_auto/tasks/main.yml").read_text(encoding="utf-8"), Loader=_AnsibleYaml
        )
        warning = next(task for task in tasks if task.get("name") == "Предупреждение о сессии SOAX")
        self.assertEqual(
            warning["when"],
            [
                "entry_soax_auto_active | bool",
                "(entry_soax_auto_first_status.stdout_lines | default([''], true))[-1] "
                "is not match('^Итог: (OK|INFO) ')",
            ],
        )


class Path01NoticesGoAfterTheTransportIsApplied(TransportCase):
    """PATH-01. Сообщение о смене транспорта уходило до применения и записи состояния.

    При молчащем Telegram два-три сообщения подряд занимали весь срок службы
    (TimeoutStartSec=60): systemd обрывал проверку, транспорт не менялся, и на
    следующей проверке всё повторялось.
    """

    def block_direct(self) -> None:
        self.steps(3)
        self.passes[(PRIMARY, "awg")] = self.passes[(STANDBY, "awg")] = False

    def test_notice_is_sent_after_the_rules_the_peer_address_and_the_state(self) -> None:
        self.block_direct()
        seen: list[dict] = []

        def notify(_cfg, message: str) -> None:
            state = selector.read_state(self.cfg)
            seen.append({
                "message": message,
                "saved": {name: state["paths"][name]["transport"] for name in (PRIMARY, STANDBY)},
                "applied": list(self.sequence),
            })

        with mock.patch.object(selector, "notify", notify):
            self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls")
        changes = [item for item in seen if "транспорт туннеля прямой → внутри TLS" in item["message"]]
        self.assertTrue(changes, seen)
        for item in changes:
            path = PRIMARY if item["message"].startswith("основной EXIT") else STANDBY
            # К моменту отправки новый транспорт записан в состояние и применён.
            self.assertEqual(item["saved"][path], "tls", item)
            self.assertIn((path, "tls"), item["applied"])
            self.assertLess(
                max(index for index, step in enumerate(item["applied"]) if step == "firewall"),
                len(item["applied"]),
            )

    def test_slow_telegram_does_not_eat_the_time_of_the_check(self) -> None:
        # Срок службы на исходе: сообщение не отправляется, а не ждёт Telegram.
        self.cfg.notify_command = ["telegram-stub"]
        calls: list[int] = []
        with mock.patch.object(selector, "run_quiet", lambda argv, timeout=15: calls.append(timeout) or 0), \
                mock.patch.object(selector, "log", lambda _message: None):
            self.cfg.notify_deadline = time.monotonic() + 30
            self.assertTrue(selector.notify_within(self.cfg, "сообщение", 45))
            self.cfg.notify_deadline = time.monotonic() + 1
            self.assertFalse(selector.notify_within(self.cfg, "сообщение", 45))
            # Команда оператора: срока проверки нет, действует срок самого сообщения.
            self.cfg.notify_deadline = None
            self.assertTrue(selector.notify_within(self.cfg, "сообщение", 45))
        self.assertEqual(len(calls), 2)
        self.assertLessEqual(calls[0], 30)
        self.assertEqual(calls[1], 45)

    def test_every_check_starts_with_its_own_budget_and_an_empty_queue(self) -> None:
        self.cfg.pending_notices = ["осталось от прежней проверки"]
        self.cfg.notify_deadline = None
        self.step()
        self.assertEqual(self.cfg.pending_notices, [])
        self.assertIsNotNone(self.cfg.notify_deadline)
        self.assertLessEqual(self.cfg.notify_deadline - time.monotonic(), selector.NOTIFY_BUDGET_SECONDS)
        self.assertLess(selector.NOTIFY_BUDGET_SECONDS + selector.NOTIFY_MIN_SECONDS, 60)
        self.assertLess(selector.TRANSPORT_UNIT_TIMEOUT_SECONDS, 60)


class Path02PlannedRetestIsNotAFailure(TransportCase):
    """PATH-02. Плановая проверка прямого транспорта считалась отказом пути.

    UDP закрыт ко всем EXIT, оба пути идут внутри TLS, резерв отвечает. Каждую
    ночь в назначенный час путь с трафиком пробует прямой транспорт и молчит
    150 секунд. Правило «путь не отвечает» уводило трафик на резерв и через
    15 минут возвращало: два обрыва соединений, две смены внешнего адреса,
    сообщение об отказе.
    """

    def both_on_tls_at_noon(self) -> None:
        self.cfg.transport_retest_hour = 3
        self.now = int(time.mktime(time.strptime("2026-11-27 12:00", "%Y-%m-%d %H:%M"))) - time.timezone
        self.steps(3)
        self.passes[(PRIMARY, "awg")] = self.passes[(STANDBY, "awg")] = False
        self.until(lambda state: all(
            state["paths"][name]["transport"] == "tls" and state["paths"][name]["fail"] == 0
            for name in (PRIMARY, STANDBY)
        ))
        self.until(lambda state: state["active"] == PRIMARY, limit=200)

    def night(self) -> tuple[list[tuple[int, str]], list[int]]:
        """Сутки шагом 10 с: кто нёс трафик и когда путь с трафиком менял транспорт."""
        carriers: list[tuple[int, str]] = []
        changes: list[int] = []
        previous = "tls"
        while time.gmtime(self.now).tm_hour != 5 or time.gmtime(self.now).tm_mday == 27:
            state = self.step()
            if not carriers or carriers[-1][1] != state["active"]:
                carriers.append((self.now, state["active"]))
            current = state["paths"][PRIMARY]["transport"]
            if current != previous:
                changes.append(self.now)
                previous = current
        return carriers, changes

    def test_traffic_stays_on_the_path_during_its_nightly_retest(self) -> None:
        self.both_on_tls_at_noon()
        self.notices.clear()
        switched = selector.read_state(self.cfg).get("last_switch")
        carriers, changes = self.night()
        # Проверка была: уход на прямой в 03:00 и возврат в TLS через 150 с.
        self.assertEqual([time.gmtime(moment).tm_hour for moment in changes], [3, 3])
        self.assertEqual(changes[1] - changes[0], 150)
        # Трафик всё это время шёл через основной путь, сообщений не было.
        self.assertEqual([name for _moment, name in carriers], [PRIMARY])
        self.assertEqual(selector.read_state(self.cfg).get("last_switch"), switched)
        self.assertEqual(self.notices, [])

    def test_silence_of_the_retest_is_not_counted_as_packet_loss(self) -> None:
        self.both_on_tls_at_noon()
        self.night()
        entry = selector.read_state(self.cfg)["paths"][PRIMARY]
        _total, _lost, down = selector.quality_counts(entry, self.now)
        self.assertEqual(down, 0)

    def test_path_that_does_not_come_back_after_the_retest_is_left_as_usual(self) -> None:
        self.both_on_tls_at_noon()
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "awg", limit=6000)
        started = self.now
        # Сервер погиб во время проверки: не отвечает и запасной транспорт.
        self.passes[(PRIMARY, "tls")] = False
        took = self.until(lambda state: state["active"] == STANDBY, limit=200)
        entry = selector.read_state(self.cfg)["paths"][PRIMARY]
        self.assertLessEqual(took, 2 * self.cfg.transport_trial_seconds + 60 + 10)
        self.assertGreaterEqual(self.now, started)
        self.assertEqual(selector.read_state(self.cfg)["last_switch"]["reason"], "основной путь не отвечает")
        self.assertGreater(int(entry["fail"]), 0)

    def test_path_that_answered_after_the_retest_and_failed_again_is_left_at_once(self) -> None:
        self.both_on_tls_at_noon()
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "awg", limit=6000)
        self.until(lambda state: state["paths"][PRIMARY]["transport"] == "tls"
                   and state["paths"][PRIMARY]["fail"] == 0)
        state = selector.read_state(self.cfg)
        # Путь ответил на запасном транспорте: дальше его молчание - настоящий отказ,
        # даже если срок проверки (trial_until) ещё не вышел.
        self.assertFalse(selector.trial_silence(state["paths"][PRIMARY], self.now))
        entry = dict(state["paths"][PRIMARY], trial_until=self.now + 300)
        self.assertTrue(selector.on_trial(entry, self.now))
        self.assertFalse(selector.trial_silence(entry, self.now))
        self.passes[(PRIMARY, "tls")] = False
        took = self.until(lambda state: state["active"] == STANDBY)
        self.assertEqual(took, 30)


if __name__ == "__main__":
    unittest.main()
