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

import test_command_messages as commands_base
import test_selective_proxy as proxy_base
import test_self_heal as heal_base
from test_standby_exit import PRIMARY, STANDBY, selector
from test_transport_selector import TransportCase

ROOT = Path(__file__).parents[1]
VAULT = "пороговое хранилище 2-of-N открыто и аутентифицировано"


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
        # Проверка по таймеру (команда tick): у службы минута на всё.
        self.cfg.scheduled = True
        self.step()
        self.assertEqual(self.cfg.pending_notices, [])
        self.assertIsNotNone(self.cfg.notify_deadline)
        self.assertLessEqual(self.cfg.notify_deadline - time.monotonic(), selector.NOTIFY_BUDGET_SECONDS)
        self.assertLess(selector.NOTIFY_BUDGET_SECONDS + selector.NOTIFY_MIN_SECONDS, 60)
        # Первое сообщение проверки получает свой срок и сверх бюджета: вместе они
        # тоже короче срока службы.
        self.assertLess(selector.NOTIFY_BUDGET_SECONDS + selector.NOTIFY_FLOOR_SECONDS, 60)
        self.assertLess(selector.TRANSPORT_UNIT_TIMEOUT_SECONDS, 60)

    def test_operator_command_has_no_deadline_of_the_timer_check(self) -> None:
        # R-13. Команды use, prefer, drill, retest тоже проходят через tick, но их
        # никто не прерывает: срок сообщений остаётся только у проверки по таймеру.
        self.cfg.notify_deadline = time.monotonic() - 100
        self.step()
        self.assertIsNone(self.cfg.notify_deadline)
        tick_calls: list[bool] = []
        with mock.patch.object(selector, "tick", lambda cfg: tick_calls.append(cfg.scheduled)):
            selector.command_tick(self.cfg, mock.Mock())
        self.assertEqual(tick_calls, [True])


class Path01FirstNoticeOfACheckIsNotDropped(unittest.TestCase):
    """R-13. Сообщение о переводе трафика не теряется из-за долгой проверки.

    Срок сообщений считается от начала проверки. Если сама проверка заняла его
    целиком (медленные пробы), сообщение о переводе трафика не отправлялось бы
    вовсе. Первое сообщение проверки получает свой наименьший срок, следующие -
    только то, что осталось от бюджета.
    """

    def test_first_notice_gets_its_floor_and_the_next_ones_do_not(self) -> None:
        cfg = mock.Mock(spec_set=["notify_command", "notify_deadline", "notify_floor_used"])
        cfg.notify_command = ["telegram-stub"]
        cfg.notify_deadline = time.monotonic() - 5
        cfg.notify_floor_used = False
        calls: list[int] = []
        with mock.patch.object(selector, "run_quiet", lambda argv, timeout=15: calls.append(timeout) or 0), \
                mock.patch.object(selector, "log", lambda _message: None):
            selector.notify(cfg, "Зарубежный трафик переведён")
            selector.notify(cfg, "второе сообщение той же проверки")
        self.assertEqual(calls, [selector.NOTIFY_FLOOR_SECONDS])

    def test_notice_inside_the_budget_is_bounded_by_what_is_left(self) -> None:
        cfg = mock.Mock(spec_set=["notify_command", "notify_deadline", "notify_floor_used"])
        cfg.notify_command = ["telegram-stub"]
        cfg.notify_deadline = time.monotonic() + 25
        cfg.notify_floor_used = False
        calls: list[int] = []
        with mock.patch.object(selector, "run_quiet", lambda argv, timeout=15: calls.append(timeout) or 0), \
                mock.patch.object(selector, "log", lambda _message: None):
            selector.notify(cfg, "первое")
            selector.notify(cfg, "второе")
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(selector.NOTIFY_FLOOR_SECONDS <= limit <= 25 for limit in calls), calls)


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

    def test_retest_during_works_does_not_send_traffic_to_the_server_under_works(self) -> None:
        # R-04. Плановые работы на резервном сервере, трафик на основном. Ночная
        # проверка транспорта у основного - намеренный перерыв: раньше правило
        # «не отвечает» уводило трафик на единственный другой путь - сервер под работами.
        self.steps(3)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["active"], PRIMARY)
        self.cfg.works = STANDBY
        entry = state["paths"][PRIMARY]
        entry.update(fail=self.cfg.fail_threshold, trial_until=self.now + 100, transport_ok=False)
        self.assertTrue(selector.path_is_healthy(state, STANDBY))
        self.assertEqual(selector.decide_works(state, self.cfg, self.now), (PRIMARY, ""))
        # Настоящий отказ (путь на этом транспорте уже отвечал и замолчал) и отказ
        # после срока проверки уводят трафик, как раньше.
        entry["transport_ok"] = True
        self.assertEqual(selector.decide_works(state, self.cfg, self.now)[0], STANDBY)
        entry.update(transport_ok=False, trial_until=self.now - 1)
        self.assertEqual(selector.decide_works(state, self.cfg, self.now)[0], STANDBY)


class Ops01OneshotUnitsHaveAStartTimeout(unittest.TestCase):
    """OPS-01, PATH-09. У модулей Type=oneshot срок запуска по умолчанию не ограничен.

    Зависший шаг ночного обслуживания оставлял awg-maintenance.service в состоянии
    activating навсегда: самовосстановление каждый цикл пропускало работу,
    автоматическая перезагрузка ждала, таймер больше не срабатывал. Зависший
    запуск монитора Telegram или сторожа RU-прокси так же молча их останавливал.
    """

    # Модули, которым срок не нужен: одна команда modprobe до sysinit и применение
    # маршрутизации (оборванное применение оставило бы правила наполовину).
    WITHOUT = {
        "roles/operations/templates/kalimera-watchdog.service.j2",
        "roles/entry_routing/templates/awg-entry-routing.service.j2",
    }

    def test_every_oneshot_unit_is_bounded(self) -> None:
        checked = 0
        for path in sorted((ROOT / "roles").rglob("*.service*")):
            text = path.read_text(encoding="utf-8")
            name = path.relative_to(ROOT).as_posix()
            if "Type=oneshot" not in text or name in self.WITHOUT:
                continue
            checked += 1
            with self.subTest(unit=name):
                self.assertRegex(text, r"(?m)^Timeout(Start)?Sec=\S")
                self.assertNotRegex(text, r"(?m)^Timeout(Start)?Sec=(0|infinity)\s*$")
        self.assertGreater(checked, 20)

    def test_maintenance_and_monitors_have_their_terms(self) -> None:
        for name, value in (
            ("roles/operations/templates/awg-maintenance.service.j2", "3h"),
            # R-08. Монитор сам запускает аудит сервера (до 15 минут) и шлёт сообщения:
            # срок монитора длиннее срока аудита, иначе долгий аудит обрывал бы монитор.
            ("roles/operations/templates/telegram-monitor.service.j2", "20min"),
            ("roles/operations/templates/server-audit.service.j2", "15min"),
            ("roles/operations/templates/kalimera-updates.service.j2", "15min"),
        ):
            self.assertIn(f"\nTimeoutStartSec={value}\n", (ROOT / name).read_text(encoding="utf-8"), name)
        watch = (ROOT / "roles/entry_watchdog/templates/awg-ru-proxy-watch.service.j2").read_text(encoding="utf-8")
        # R-09. Срок сторожа прокси следует за сроком его самой долгой проверки: за
        # запуск идёт несколько проверок и, при отказе, перезапуск sing-box с ожиданием.
        self.assertIn(
            "TimeoutStartSec={{ [300, (entry_ru_proxy_max_probe_time | default(10) | int) + 240] | max }}", watch
        )


class Health01CrashedHealthCheckIsNotAllClear(heal_base.SelfHealCase):
    """HEALTH-01. Самовосстановление принимало сбой самой awg-health за «всё пройдено».

    Код возврата awg-health отбрасывался, список ошибок строился только по строкам
    FAIL и WARN. Если программа не дошла до итога (ошибка в ней, нехватка памяти,
    переполненный /run), цикл писал OK и закрывал открытые ошибки как исправленные.
    """

    def crash(self, code: int) -> None:
        self.write_tool("awg-health", f"#!/usr/bin/env bash\nexit {code}\n")

    def test_health_check_that_did_not_finish_is_a_failure_of_its_own(self) -> None:
        for code in (2, 127, 137):
            with self.subTest(code=code):
                self.crash(code)
                result = self.run_heal("--scheduled")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.state()[0], "UNRESOLVED")
                self.assertIn("проверка awg-health выполнена до конца", self.state()[3])
                self.assertIn("awg-health --strict", self.state()[3])
                self.assertEqual(self.changes(), [])

    def test_errors_reported_by_the_exit_code_alone_are_not_lost(self) -> None:
        # Код 1 без единой строки о причине: файл результатов записать не удалось.
        self.crash(1)
        self.run_heal("--scheduled")
        self.assertEqual(self.state()[0], "UNRESOLVED")

    def test_open_error_is_not_closed_as_repaired_by_a_crashed_check(self) -> None:
        self.health("last", "UFW соответствует последней управляемой политике")
        self.run_heal("--scheduled")
        self.assertEqual(self.state()[0], "UNRESOLVED")
        open_before = (self.state_dir / "open").read_text(encoding="utf-8")
        self.assertIn("UFW соответствует последней управляемой политике", open_before)
        self.crash(2)
        self.run_heal("--scheduled")
        self.assertEqual(self.state()[0], "UNRESOLVED")
        events = (self.state_dir / "events").read_text(encoding="utf-8") if (self.state_dir / "events").exists() else ""
        self.assertNotIn("REPAIRED", events)
        # R-03. И «прошло само» тоже не записывается: по неполному списку нельзя
        # судить, что ошибка прошла. Она остаётся открытой с прежним временем начала.
        self.assertNotIn("CLEARED", events)
        self.assertNotIn("UFW соответствует", events)
        still_open = (self.state_dir / "open").read_text(encoding="utf-8")
        self.assertIn(open_before.strip(), still_open)

    def test_remarks_and_clean_runs_are_read_as_before(self) -> None:
        result = self.run_heal("--scheduled")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.state()[0], "OK")
        self.assertNotIn("awg-health", "".join(self.state()))


class Health02HealthyDnsmasqIsNotRestartedForUpstreamDns(heal_base.SelfHealCase):
    """HEALTH-02. Исправный dnsmasq перезапускался, когда не отвечал вышестоящий DNS.

    dnsmasq не держит кэш и пересылает запросы в Unbound. Пока не отвечает
    зарубежный путь, проверка клиентского DNS не проходит вместе с проверкой
    Unbound: dnsmasq перезапускался до трёх раз в час всё время отказа и обрывал
    запросы клиентов, в том числе к российским именам.
    """

    CLIENT = "клиентский DNS по UDP"
    AAAA = "AAAA подавляются для предотвращения обхода IPv4-каскада"

    def test_upstream_failure_is_named_and_dnsmasq_is_left_alone(self) -> None:
        self.health("last", self.CLIENT, self.AAAA, "основной DNS по UDP")
        self.run_heal("--scheduled")
        self.assertEqual(self.changes(), ["unbound-control flush_infra all"])
        self.assertIn(f"{self.CLIENT} - причина вне сервера", self.state()[3])
        self.assertIn("вышестоящий DNS", self.state()[3])

    def test_dnsmasq_alone_is_still_restarted(self) -> None:
        self.health("last", self.CLIENT)
        self.run_heal("--scheduled")
        self.assertEqual(self.changes(), ["systemctl restart dnsmasq.service"])

    def test_stopped_dnsmasq_is_restarted_whatever_the_upstream(self) -> None:
        self.health("last", "служба dnsmasq", self.CLIENT, "основной DNS по UDP")
        self.run_heal("--scheduled")
        self.assertIn("systemctl restart dnsmasq.service", self.changes())


class Health03FrontNginxIsNotRestartedForItsOwnName(heal_base.SelfHealCase):
    """HEALTH-03. Nginx на FRONT перезапускался из-за внешней причины.

    Проверка «прямой TLS endpoint FRONT доступен» идёт по имени домена через
    внешний адрес: она зависит от резолвера FRONT, A-записи и маршрута к
    собственному адресу. Её сбой перезапускал Nginx до трёх раз в час и обрывал
    все сессии VLESS, хотя сам Nginx отвечал.
    """

    role = "front"
    LABEL = "прямой TLS endpoint FRONT доступен"

    def heal(self, local_answer: int):
        self.write_tool(
            "openssl",
            heal_base.FAKE_TOOL.format(state=heal_base.shlex.quote(str(self.dir))) + f"exit {local_answer}\n",
        )
        self.health("last", self.LABEL)
        return self.run_heal("--scheduled", front_direct_domain="front.example.org")

    def test_nginx_that_answers_locally_is_left_alone(self) -> None:
        result = self.heal(0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([line for line in self.changes() if not line.startswith("openssl")], [])
        self.assertIn("причина вне сервера", self.state()[3])
        self.assertIn("A-запись", self.state()[3])
        # Проверка шла мимо DNS и внешнего адреса, с именем домена в SNI.
        probe = self.calls("openssl")[0]
        self.assertIn("-connect 127.0.0.1:443", probe)
        self.assertIn("-servername front.example.org", probe)
        self.assertIn("-verify_return_error", probe)

    def test_nginx_that_does_not_answer_locally_is_restarted(self) -> None:
        self.heal(1)
        self.assertIn("systemctl restart nginx.service", self.changes())

    def test_stopped_nginx_is_restarted_without_the_probe(self) -> None:
        self.write_tool("openssl", "#!/usr/bin/env bash\nexit 0\n")
        self.health("last", self.LABEL, "служба Nginx FRONT-релея")
        self.run_heal("--scheduled", front_direct_domain="front.example.org")
        self.assertIn("systemctl restart nginx.service", self.changes())


class Health04ClosedVaultDoesNotBlockSshAndFirewall(heal_base.SelfHealCase):
    """HEALTH-04. Неудачное открытие хранилища секретов блокировало все действия цикла.

    Открытие стояло раньше SSH, UFW и параметров ядра и при неудаче отменяло всё,
    что шло после. Пока соседний сервер с долей ключа недоступен, остановленный
    SSH не запускался, а выключенный UFW не включался.
    """

    def setUp(self) -> None:
        super().setUp()
        quoted = heal_base.shlex.quote(str(self.dir))
        text = heal_base.FAKE_SYSTEMCTL.format(state=quoted, unlock=heal_base.UNLOCK)
        marker = '[[ ! -e "$state/systemctl-fails" ]] || exit 1\n'
        self.assertIn(marker, text)
        # Не открывается только хранилище: остальные команды systemctl выполняются.
        self.write_tool("systemctl", text.replace(marker, f'[[ "$*" != "start {heal_base.UNLOCK}" ]] || exit 1\n'))

    def test_ssh_and_firewall_are_repaired_while_the_vault_stays_closed(self) -> None:
        self.health("last", VAULT, "SSH активен", "UFW активен", "служба клиентского AWG", "служба dnsmasq")
        result = self.run_heal("--scheduled")
        self.assertEqual(result.returncode, 0, result.stderr)
        changes = self.changes()
        unlock = changes.index(f"systemctl start {heal_base.UNLOCK}")
        # Независимые от хранилища действия идут раньше его открытия.
        self.assertLess(changes.index("ufw --force enable"), unlock)
        self.assertLess(changes.index("systemctl start ssh.service"), unlock)
        # После неудачного открытия ждёт всё, что стоит в порядке действий за ним,
        # как и до исправления: меняется только место SSH, UFW и параметров ядра.
        self.assertNotIn("systemctl restart awg-quick@awg0.service", changes)
        self.assertNotIn("systemctl restart dnsmasq.service", changes)
        self.assertEqual(changes[unlock + 1:], [])
        waiting = self.state()[3]
        self.assertIn("служба клиентского AWG - ждёт открытия хранилища секретов", waiting)
        self.assertIn("служба dnsmasq - ждёт открытия хранилища секретов", waiting)
        self.assertNotIn("SSH активен - ждёт", waiting)
        self.assertNotIn("UFW активен - ждёт", waiting)

    def test_rebuilds_that_read_the_vault_wait_for_it(self) -> None:
        # R-02. Пересборка списков доменов, российских зон DNS и согласование порта
        # клиентов читают файлы из хранилища. Над пустым каталогом они записали бы
        # пустые производные настройки, поэтому при закрытом хранилище не запускаются.
        labels = (
            "rule-set REALITY для entry-domain корректен",
            "российские имена разрешает российский DoT с ENTRY",
            "внешний порт клиентского AWG открыт только при наличии клиентов",
        )
        self.health("last", VAULT, *labels)
        result = self.run_heal("--scheduled")
        self.assertEqual(result.returncode, 0, result.stderr)
        changes = self.changes()
        self.assertEqual(changes[changes.index(f"systemctl start {heal_base.UNLOCK}") + 1:], [])
        for word in ("ru-domain", "awg-client-port", "unbound"):
            self.assertFalse([line for line in changes if word in line], changes)
        for label in labels:
            self.assertIn(f"{label} - ждёт открытия хранилища секретов", self.state()[3])

    def test_dependent_repairs_still_wait_without_spending_attempts(self) -> None:
        self.health("last", VAULT, "служба клиентского AWG", "служба маршрутизации")
        for _ in range(3):
            self.run_heal("--scheduled")
        attempts = (self.state_dir / "attempts").read_text(encoding="utf-8")
        self.assertNotIn("awg_client", attempts)
        self.assertNotIn("routing", attempts)


class TelegramMonitorCase(commands_base.CommandCase):
    """Монитор Telegram с подставными server-audit и curl; состояние живёт между запусками."""

    def setUp(self) -> None:
        super().setUp()
        self.env_file = self.dir / "telegram.env"
        self.env_file.write_text("TELEGRAM_BOT_TOKEN=123456:test-token-value\nTELEGRAM_CHAT_ID=1\n", encoding="utf-8")
        self.audit_text = self.dir / "audit.txt"
        self.audit_code = self.dir / "audit.code"
        self.curl_code = self.dir / "curl.code"
        self.sent_log = self.dir / "sent.log"
        quote = commands_base.shlex.quote
        audit = self.dir / "server-audit"
        audit.write_text(
            f"#!/usr/bin/env bash\ncat {quote(str(self.audit_text))}\nexit \"$(cat {quote(str(self.audit_code))})\"\n",
            encoding="utf-8",
        )
        audit.chmod(0o755)
        curl = self.fakebin / "curl"
        curl.write_text(
            "#!/usr/bin/env bash\ncat >/dev/null\n"
            f"code=\"$(cat {quote(str(self.curl_code))} 2>/dev/null || echo 0)\"\n"
            '[[ "$code" == 0 ]] || exit "$code"\n'
            'for argument in "$@"; do\n'
            f'    [[ "$argument" != text=* ]] || printf \'%s\\x1e\' "${{argument#text=}}" >>{quote(str(self.sent_log))}\n'
            "done\n",
            encoding="utf-8",
        )
        curl.chmod(0o755)
        text = commands_base.render(
            "telegram-monitor.sh.j2",
            awg_telegram_monitor_env_path=str(self.env_file),
            awg_telegram_monitor_state_dir=str(self.dir / "state"),
            awg_node_role="entry",
            entry_ru_proxy_enabled=False,
            awg_server_audit_path=str(audit),
            awg_telegram_monitor_fail_delay=0,
        )
        self.program = self.install("awg-telegram-monitor", text)
        self.audit("OK   UFW активен\n", 0)

    def audit(self, text: str, code: int) -> None:
        self.audit_text.write_text(text, encoding="utf-8")
        self.audit_code.write_text(f"{code}\n", encoding="utf-8")

    def telegram(self, available: bool) -> None:
        self.curl_code.write_text("0\n" if available else "7\n", encoding="utf-8")

    def check(self, *arguments: str):
        return self.execute(self.program, *arguments)

    def sent(self) -> list[str]:
        if not self.sent_log.exists():
            return []
        return [item for item in self.sent_log.read_text(encoding="utf-8").split("\x1e") if item]

    def status(self) -> str:
        path = self.dir / "state" / "status"
        return path.read_text(encoding="utf-8").strip() if path.exists() else ""


class Ops02UndeliveredMessageDoesNotFailTheUnit(TelegramMonitorCase):
    """OPS-02. Недоставленное сообщение делало неисправным исправный сервер.

    Сбой отправки завершал службу ошибкой до записи состояния. Модуль числился
    неисправным, пока Telegram не ответит, и аудит, ночное обслуживание и
    самовосстановление видели «неисправный модуль systemd» на исправном сервере.
    """

    def test_unreachable_telegram_is_not_a_failure_of_the_monitor(self) -> None:
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual(self.status(), "healthy")
        self.audit("FAIL служба dnsmasq\n", 1)
        self.telegram(False)
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("не доставлено", result.stderr)
        # Состояние прежнее: сообщение об отказе ещё не ушло и уйдёт позже.
        self.assertEqual(self.status(), "healthy")
        self.assertTrue((self.dir / "state" / "undelivered").exists())
        self.assertEqual(self.sent(), [])
        self.telegram(True)
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual(self.sent(), ["AWG ENTRY: проверка состояния не пройдена\nFAIL служба dnsmasq"])
        self.assertEqual(self.status(), "failed")
        self.assertFalse((self.dir / "state" / "undelivered").exists())

    def test_delivered_message_is_not_repeated(self) -> None:
        self.check()
        self.audit("FAIL служба dnsmasq\n", 1)
        self.check()
        self.check()
        self.assertEqual(len(self.sent()), 1)


class Ops03NewFailureIsReportedWhileAlreadyFailed(TelegramMonitorCase):
    """OPS-03. Новая неисправность при уже неисправном состоянии не сообщалась.

    Сравнивалось только слово состояния: сервер с давним замечанием аудита молчал,
    когда к нему добавлялся отказ туннеля.
    """

    def test_new_failed_check_is_named_once(self) -> None:
        self.check()
        self.audit("FAIL UFW соответствует последней управляемой политике\n", 1)
        self.check()
        self.audit("FAIL UFW соответствует последней управляемой политике\nFAIL свежий handshake ENTRY–EXIT\n", 1)
        self.check()
        self.check()
        self.assertEqual(
            self.sent(),
            [
                "AWG ENTRY: проверка состояния не пройдена\nFAIL UFW соответствует последней управляемой политике",
                "AWG ENTRY: к непройденным проверкам добавились новые\nFAIL свежий handshake ENTRY–EXIT",
            ],
        )

    def test_check_that_comes_and_goes_is_not_announced_again(self) -> None:
        self.check()
        first = "FAIL UFW соответствует последней управляемой политике\n"
        both = first + "FAIL служба dnsmasq\n"
        for text in (first, both, first, both, first, both):
            self.audit(text, 1)
            self.check()
        self.assertEqual(len(self.sent()), 2)

    def test_recovery_forgets_what_was_reported(self) -> None:
        self.check()
        self.audit("FAIL служба dnsmasq\n", 1)
        self.check()
        self.audit("OK   UFW активен\n", 0)
        self.check()
        self.assertFalse((self.dir / "state" / "failed-reported").exists())
        self.audit("FAIL служба dnsmasq\n", 1)
        self.check()
        self.assertEqual(
            [message.splitlines()[0] for message in self.sent()],
            ["AWG ENTRY: проверка состояния не пройдена", "AWG ENTRY: состояние восстановлено",
             "AWG ENTRY: проверка состояния не пройдена"],
        )

    def test_new_failure_waits_for_telegram_like_any_message(self) -> None:
        self.check()
        self.audit("FAIL служба dnsmasq\n", 1)
        self.check()
        self.audit("FAIL служба dnsmasq\nFAIL служба Unbound\n", 1)
        self.telegram(False)
        self.assertEqual(self.check().returncode, 0)
        self.telegram(True)
        self.check()
        self.assertEqual(self.sent()[-1], "AWG ENTRY: к непройденным проверкам добавились новые\nFAIL служба Unbound")
        self.assertEqual(len(self.sent()), 2)


class Ops07TestCommandWaitsForTheScheduledCheck(TelegramMonitorCase):
    """OPS-07. telegram-test молча завершался успехом, если шла плановая проверка."""

    def test_test_message_is_sent_or_the_command_says_why_not(self) -> None:
        result = self.check("--test")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Тестовое уведомление Telegram отправлено", result.stdout)
        text = self.program.read_text(encoding="utf-8")
        waiting = text.index("flock -w 90 9")
        self.assertLess(text.index('if [[ "$test_mode" == true ]]; then', waiting - 400), waiting)
        self.assertIn("Плановая проверка состояния ещё идёт", text)


class EntryRoutingCase(proxy_base.ShellCase):
    """awg-entry-routing с подставными ip, iptables, ipset: что и в каком порядке применяется."""

    tools = ("ip", "iptables", "iptables-restore", "ipset")

    def script(self, **variables) -> Path:
        self.ports = self.dir / "ru-direct-ports"
        if not self.ports.exists() and not variables.pop("without_ports", False):
            self.ports.write_text("", encoding="utf-8")
        (self.dir / "proxy-udp.mode").write_text("proxy\n", encoding="utf-8")
        context = {
            "entry_client_interface": "awg0",
            "entry_client_subnet": "10.66.0.0/24",
            "entry_client_listen_address": "10.66.0.1",
            "entry_exit_interface": "awg3",
            "entry_ru_proxy_interface": "sb-ru",
            "entry_wan_interface": "eth0",
            "entry_exit_mark": "0x1",
            "entry_exit_table": 100,
            "entry_exit_rule_priority": 100,
            "entry_ru_mark": "0x2",
            "entry_ru_table": 200,
            "entry_ru_rule_priority": 110,
            "entry_ru_direct_tcp_ports_file": str(self.ports),
            "entry_ru_proxy_disabled_flag": str(self.dir / "proxy.disabled"),
            "entry_ru_proxy_manual_disabled_flag": str(self.dir / "proxy.manual-off"),
            "entry_ru_proxy_udp_mode_path": str(self.dir / "proxy-udp.mode"),
            "entry_ru_zone_cache_path": str(self.dir / "ru.zone"),
            "entry_ru_proxy_enabled": False,
            "entry_ru_proxy_scope": "all",
            "entry_ru_proxy_address_file": str(self.policy / "proxy-address"),
            "awg3_peer_tunnel_address": "10.77.0.1",
            **variables,
        }
        return self.install("awg-entry-routing", proxy_base.render(proxy_base.ROUTING, **context))

    def lines(self) -> list[str]:
        return self.calls.read_text(encoding="utf-8").splitlines()

    def first(self, fragment: str) -> int:
        for index, line in enumerate(self.lines()):
            if fragment in line:
                return index
        raise AssertionError(f"вызов не найден: {fragment}\n" + "\n".join(self.lines()))

    GUARD = "iptables -w 10 -I FORWARD 1 -o eth0 -m mark --mark 0x1 -j REJECT"
    BACKSTOP = "ip route replace unreachable default metric 4294967295 table 100"
    JUMP = "iptables -w 10 -t mangle -A PREROUTING -i awg0 -s 10.66.0.0/24 -j AWG_RU_PROXY"


class Net03GuardIsAppliedBeforeAnythingThatCanFail(EntryRoutingCase):
    """NET-03. Защита от выхода с адреса ENTRY ставилась после шагов, которые могли оборвать применение.

    Нет интерфейса до EXIT, нет файла прямых портов, негодная строка в списке
    proxy-address - скрипт выходил до защиты и до цепочки меток, служба оставалась
    в состоянии failed, а пакеты клиентов без метки пересылались в WAN.
    """

    def test_guard_and_backstop_come_before_interfaces_and_sets(self) -> None:
        self.assertEqual(self.execute(self.script()).returncode, 0)
        guard, backstop = self.first(self.GUARD), self.first(self.BACKSTOP)
        rule = self.first("ip rule add fwmark 0x1 table 100 priority 100")
        for later in ("ip link show awg0", "ip link show awg3", "ipset create force_exit", "ipset restore"):
            self.assertLess(max(guard, backstop, rule), self.first(later), later)

    def test_missing_exit_tunnel_leaves_the_server_protected_and_clients_marked(self) -> None:
        self.flag("missing-awg3")
        result = self.execute(self.script())
        # Служба сообщает об ошибке, но защита, цепочка меток и NAT уже стоят.
        self.assertEqual(result.returncode, 1)
        self.assertIn("Нет интерфейса: awg3", result.stderr)
        self.first(self.GUARD)
        self.first(self.BACKSTOP)
        self.first(self.JUMP)
        self.assertTrue((self.dir / "restore.txt").read_text(encoding="utf-8").strip().endswith("COMMIT"))

    def test_missing_client_interface_does_not_stop_the_rules_of_the_others(self) -> None:
        self.flag("missing-awg0")
        result = self.execute(self.script(
            entry_mobile_client_available=True, entry_mobile_client_interface="awg2",
            entry_mobile_client_subnet="10.68.0.0/24", entry_mobile_client_listen_address="10.68.0.1",
        ))
        self.assertEqual(result.returncode, 1)
        self.first("iptables -w 10 -t mangle -A PREROUTING -i awg2 -s 10.68.0.0/24 -j AWG_RU_PROXY")
        self.first(self.GUARD)

    def test_missing_ports_file_and_bad_lines_do_not_abort(self) -> None:
        result = self.execute(self.script(without_ports=True))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("не читается", result.stderr)
        self.ports.write_text("443\nabc\n99999\n25\n0587\n", encoding="utf-8")
        (self.dir / "ipset-restore.txt").unlink(missing_ok=True)
        result = self.execute(self.script())
        self.assertEqual(result.returncode, 0, result.stderr)
        loaded = (self.dir / "ipset-restore.txt").read_text(encoding="utf-8")
        self.assertIn("add ru_direct_tcp_ports 443\n", loaded)
        self.assertIn("add ru_direct_tcp_ports 587\n", loaded)
        for bad in ("abc", "99999", "ru_direct_tcp_ports 25\n"):
            self.assertNotIn(bad, loaded)
        self.assertEqual(result.stderr.count("Некорректный прямой RU-порт пропущен"), 3)

    def test_only_addresses_ipset_accepts_reach_the_sets(self) -> None:
        (self.policy / "proxy-address").write_text(
            "203.0.113.7\n198.51.100.0/24\n10.0.0.300\n203.0.113.0/0\n1.2.3.4/33\n256.1.1.1\n", encoding="utf-8"
        )
        (self.dir / "ru.zone").write_text("5.8.0.0/16\n5.8.0.300/24\n6.0.0.0/0\n", encoding="utf-8")
        self.assertEqual(self.execute(self.script()).returncode, 0)
        loaded = (self.dir / "ipset-restore.txt").read_text(encoding="utf-8")
        self.assertIn("add force_proxy_net_load 203.0.113.7\n", loaded)
        self.assertIn("add force_proxy_net_load 198.51.100.0/24\n", loaded)
        self.assertIn("add ru_load 5.8.0.0/16\n", loaded)
        for bad in ("10.0.0.300", "/0", "/33", "256.1.1.1", "5.8.0.300"):
            self.assertNotIn(bad, loaded)

    def test_set_that_failed_to_load_does_not_replace_the_working_one(self) -> None:
        tool = self.fakebin / "ipset"
        tool.write_text(
            tool.read_text(encoding="utf-8") + '[[ "$1" != restore ]] || exit 1\n', encoding="utf-8"
        )
        (self.policy / "proxy-address").write_text("203.0.113.7\n", encoding="utf-8")
        (self.dir / "ru.zone").write_text("5.8.0.0/16\n", encoding="utf-8")
        result = self.execute(self.script())
        self.assertNotIn("ipset swap force_proxy_net_load force_proxy_net", "\n".join(self.lines()))
        self.assertNotIn("ipset swap ru_load ru", "\n".join(self.lines()))
        self.assertIn("оставлен без изменений", result.stderr)
        self.first(self.JUMP)


class Net01ExitResolverIsUnreachableWithoutItsTunnel(EntryRoutingCase):
    """NET-01. Запрос DNS к резолверу EXIT уходил в WAN, когда интерфейса туннеля нет.

    Маршрут до адреса EXIT в туннеле - одна строка /32 через интерфейс. Без
    интерфейса запрос Unbound шёл по маршруту по умолчанию открытым текстом.
    """

    def test_tunnel_address_of_every_exit_gets_an_unreachable_backstop(self) -> None:
        script = self.script(
            entry_standby_exit_enabled=True, entry_standby_exit_interface="awg4",
            entry_standby_exit_peer_tunnel_address="10.78.0.1",
            entry_third_exit_enabled=True, entry_third_exit_interface="awg5",
            entry_third_exit_peer_tunnel_address="10.79.0.1",
        )
        self.assertEqual(self.execute(script).returncode, 0)
        for address in ("10.77.0.1", "10.78.0.1", "10.79.0.1"):
            position = self.first(f"ip route replace unreachable {address}/32 metric 4294967295")
            # Наибольшая метрика: маршрут /32 через интерфейс туннеля точнее и действует, пока он есть.
            self.assertLess(position, self.first("ip link show awg3"))

    def test_reserve_that_is_not_connected_gets_no_route(self) -> None:
        script = self.script(entry_standby_exit_enabled=False, entry_standby_exit_peer_tunnel_address="10.78.0.1")
        self.execute(script)
        self.assertNotIn("10.78.0.1", "\n".join(self.lines()))


class Net01StaleBackstopOfARemovedExitIsTakenAway(EntryRoutingCase):
    """R-07. Запасной маршрут unreachable отключённого или заменённого EXIT оставался навсегда."""

    STANDBY = {
        "entry_standby_exit_enabled": True, "entry_standby_exit_interface": "awg4",
        "entry_standby_exit_peer_tunnel_address": "10.78.0.1",
    }
    DELETE = "ip route del unreachable {}/32 metric 4294967295"

    def test_address_that_left_the_settings_loses_its_route(self) -> None:
        self.assertEqual(self.execute(self.script(**self.STANDBY)).returncode, 0)
        peers = (self.run_dir / "awg-entry-routing.peers").read_text(encoding="utf-8").split()
        self.assertEqual(peers, ["10.77.0.1", "10.78.0.1"])
        self.assertFalse(self.call_lines("ip route del unreachable"))
        # Резервный EXIT отключён: его маршрут снимается, маршрут основного остаётся.
        self.assertEqual(self.execute(self.script()).returncode, 0)
        self.assertEqual(self.call_lines("ip route del unreachable"), [self.DELETE.format("10.78.0.1")])
        self.assertEqual((self.run_dir / "awg-entry-routing.peers").read_text(encoding="utf-8").split(), ["10.77.0.1"])

    def test_stopping_the_service_keeps_the_routes(self) -> None:
        # Пока служба остановлена, запрос к резолверу EXIT тем более не должен уйти в WAN.
        script = self.script(**self.STANDBY)
        self.assertEqual(self.execute(script).returncode, 0)
        self.assertEqual(self.execute(script, "remove").returncode, 0)
        self.assertFalse(self.call_lines("ip route del unreachable"))

    def test_broken_list_of_addresses_is_not_trusted(self) -> None:
        (self.run_dir / "awg-entry-routing.peers").write_text("default\n0.0.0.0/0\n10.78.0.1 x\n\n", encoding="utf-8")
        self.assertEqual(self.execute(self.script()).returncode, 0)
        self.assertFalse(self.call_lines("ip route del unreachable"))


class Net05WideNetworkInTheSavedListIsNotLoaded(EntryRoutingCase):
    """R-06. Сеть шире /8 проверялась только при загрузке списка, но не при применении.

    Файл с такой сетью, оставшийся от выпуска без проверки или попавший на сервер
    иначе, объявил бы российской часть интернета: её трафик пошёл бы мимо EXIT.
    """

    def test_saved_list_with_a_wide_network_leaves_the_working_set(self) -> None:
        (self.dir / "ru.zone").write_text("5.8.0.0/16\n64.0.0.0/2\n", encoding="utf-8")
        result = self.execute(self.script())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("есть сеть шире /8: набор ru оставлен без изменений", result.stderr)
        loaded = self.dir / "ipset-restore.txt"
        self.assertNotIn("ru_load", loaded.read_text(encoding="utf-8") if loaded.exists() else "")
        self.assertNotIn("ipset swap ru_load ru", "\n".join(self.lines()))
        # Правила клиентов при этом применены.
        self.first(self.JUMP)

    def test_slash_eight_itself_is_loaded(self) -> None:
        (self.dir / "ru.zone").write_text("5.0.0.0/8\n5.8.0.0/16\n", encoding="utf-8")
        result = self.execute(self.script())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("add ru_load 5.0.0.0/8\n", (self.dir / "ipset-restore.txt").read_text(encoding="utf-8"))
        self.first("ipset swap ru_load ru")


class Net02RulesAreReappliedWhenAnInterfaceChangesMeanwhile(EntryRoutingCase):
    """R-01. Применение заканчивалось устаревшим, если интерфейс пересоздали по ходу.

    Служба маршрутизации больше не останавливается вместе с интерфейсом (NET-02),
    поэтому интерфейс может быть пересоздан, пока идёт применение: маршрут таблицы
    EXIT уходит вместе с прежним интерфейсом, а согласование после запуска
    интерфейса идущее применение не прерывает. Номера интерфейсов сверяются в
    конце, и при расхождении правила применяются ещё раз.
    """

    ROUTE = "ip route replace default dev awg3 table 100"

    def recreate(self, times: int) -> None:
        """Туннель до EXIT пересоздают times раз: каждый раз сразу после постановки маршрута."""
        quote = proxy_base.shlex.quote
        state = quote(str(self.dir))
        (self.dir / "recreate").write_text(f"{times}\n", encoding="utf-8")
        tool = self.fakebin / "ip"
        tool.write_text(
            "#!/usr/bin/env bash\n"
            f"state={state}\n"
            'printf \'ip %s\\n\' "$*" >>"$state/calls.log"\n'
            'if [[ "$1" == -o && "$2" == link ]]; then\n'
            '    echo "$(cat "$state/ifindex-$5" 2>/dev/null || echo 7): $5: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1380"\n'
            'elif [[ "$1" == rule && "$2" == del ]]; then\n'
            "    exit 1\n"
            f'elif [[ "$*" == "{self.ROUTE[3:]}" ]]; then\n'
            '    left="$(cat "$state/recreate")"\n'
            "    if (( left > 0 )); then\n"
            '        echo $((left - 1)) >"$state/recreate"\n'
            '        echo $(( $(cat "$state/ifindex-awg3" 2>/dev/null || echo 7) + 1 )) >"$state/ifindex-awg3"\n'
            "    fi\n"
            "fi\n",
            encoding="utf-8",
        )

    def test_stable_interfaces_mean_one_pass(self) -> None:
        self.recreate(0)
        result = self.execute(self.script())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.call_lines(self.ROUTE)), 1)
        self.assertNotIn("применяются ещё раз", result.stderr)

    def test_recreated_tunnel_gets_its_route_and_rules_again(self) -> None:
        self.recreate(1)
        result = self.execute(self.script())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.count("Интерфейсы изменились во время применения"), 1)
        # Маршрут в новый интерфейс поставлен после его появления, правила применены заново.
        self.assertEqual(len(self.call_lines(self.ROUTE)), 2)
        self.assertEqual(len(self.call_lines("iptables-restore")), 2)

    def test_interface_that_keeps_changing_does_not_loop_forever(self) -> None:
        self.recreate(50)
        result = self.execute(self.script())
        self.assertEqual(result.returncode, 0, result.stderr)
        # Первое применение и не больше трёх повторов.
        self.assertEqual(len(self.call_lines(self.ROUTE)), 4)
        self.assertEqual(result.stderr.count("Интерфейсы изменились во время применения"), 3)

    def test_appeared_interface_is_a_change_too(self) -> None:
        # Клиентского интерфейса не было в начале применения, к концу он появился.
        self.recreate(0)
        tool = self.fakebin / "ip"
        tool.write_text(
            tool.read_text(encoding="utf-8").replace(
                'if [[ "$1" == -o && "$2" == link ]]; then\n',
                'if [[ "$1" == -o && "$2" == link && "$5" == awg0 && ! -e "$state/awg0-up" ]]; then\n'
                '    : >"$state/awg0-up"; exit 1\n'
                'elif [[ "$1" == -o && "$2" == link ]]; then\n',
            ),
            encoding="utf-8",
        )
        result = self.execute(self.script())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.count("Интерфейсы изменились во время применения"), 1)


class F18NatIsRemovedBeforeTheMarks(EntryRoutingCase):
    """F18. При остановке службы переход в цепочку меток снимался раньше NAT в WAN.

    Между двумя командами пакет клиента оставался без метки, но ещё с NAT:
    зарубежный трафик выходил с адреса ENTRY.
    """

    def test_wan_nat_of_every_client_subnet_goes_first(self) -> None:
        self.flag("rules-exist")
        # Правило «есть» ровно один раз: вторая проверка -C отвечает «нет».
        tool = self.fakebin / "iptables"
        seen = proxy_base.shlex.quote(str(self.dir / "seen"))
        tool.write_text(
            "#!/usr/bin/env bash\n"
            f"printf 'iptables %s\\n' \"$*\" >>{proxy_base.shlex.quote(str(self.calls))}\n"
            'if [[ " $* " == *" -C "* ]]; then\n'
            f'    key="$(printf \'%s\' "$*" | sha256sum | cut -c1-16)"; mkdir -p {seen}\n'
            f'    [[ ! -e {seen}/$key ]] || exit 1\n'
            f'    : >{seen}/$key\n'
            "fi\n",
            encoding="utf-8",
        )
        script = self.script(
            entry_mobile_client_available=True, entry_mobile_client_interface="awg2",
            entry_mobile_client_subnet="10.68.0.0/24", entry_mobile_client_listen_address="10.68.0.1",
        )
        self.assertEqual(self.execute(script, "remove").returncode, 0)
        deletions = [line for line in self.lines() if " -D " in line]
        nat = [index for index, line in enumerate(deletions) if "-o eth0 -j MASQUERADE" in line]
        jumps = [index for index, line in enumerate(deletions) if "-j AWG_RU_PROXY" in line]
        self.assertEqual(len(nat), 2, deletions)
        self.assertEqual(len(jumps), 2, deletions)
        self.assertLess(max(nat), min(jumps))


class Net02InterfaceRestartKeepsTheRules(unittest.TestCase):
    """NET-02. Перезапуск клиентского интерфейса или туннеля до EXIT снимал все правила ENTRY.

    Служба маршрутизации требовала (Requires=) интерфейсы: их явный перезапуск
    останавливал её, ExecStop снимал правила всех клиентов вместе с защитой, а
    за ней перезапускался backend FRONT и рвались все сессии VLESS.
    """

    UNIT = ROOT / "roles/entry_routing/templates/awg-entry-routing.service.j2"

    def directives(self, **variables) -> dict[str, str]:
        text = proxy_base.environment().from_string(self.UNIT.read_text(encoding="utf-8")).render(
            entry_client_interface="awg0", entry_exit_interface="awg3", entry_routing_script_path="/x",
            awg3_transit_service_name="awg3-transit.service", **variables,
        )
        return dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))

    def test_interfaces_are_wanted_and_ordered_but_not_required(self) -> None:
        unit = self.directives()
        self.assertNotIn("Requires", unit)
        for name in ("awg-quick@awg0.service", "awg-quick@awg3.service"):
            self.assertIn(name, unit["Wants"].split())
            self.assertIn(name, unit["After"].split())
        userspace = self.directives(awg3_transit_enabled=True)
        self.assertNotIn("Requires", userspace)
        self.assertIn("awg3-transit.service", userspace["Wants"].split())

    def test_every_tunnel_reapplies_the_rules_after_it_starts(self) -> None:
        # Правила после запуска интерфейса возвращает его ExecStartPost.
        dropin = (ROOT / "roles/operations/templates/awg-interface-reconcile.conf.j2").read_text(encoding="utf-8")
        self.assertIn("ExecStartPost=", dropin)
        self.assertIn("awg-entry-routing-reconcile", dropin)
        tasks = (ROOT / "roles/operations/tasks/main.yml").read_text(encoding="utf-8")
        block = tasks[tasks.index("src: awg-interface-reconcile.conf.j2"):][:900]
        for name in ("entry_client_interface", "entry_exit_interface", "entry_standby_exit_interface",
                     "entry_third_exit_interface"):
            self.assertIn(name, block)


class DeployB01InventoryLeftByAFinishedRunIsApplied(unittest.TestCase):
    """DEPLOY-B-01. Свои отметки установщика делали применённый inventory «неприменённым».

    После последнего site.yml установщик убирает из Vault запись первого клиента,
    отмечает показанные пароли, закрепляет версии пакетов. Отпечаток inventory
    менялся, и после чистой установки или обновления пакетов запуск без
    недоступного сервера (--skip-unreachable) и через туннель (--via-tunnel)
    отказывал: «в inventory есть изменения, которые ещё не применены целиком».
    """

    def setUp(self) -> None:
        import tempfile  # noqa: PLC0415

        self.deploy = proxy_base.MODULE
        self.state = self.deploy.cascade_state
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.repo, self.production, self.state_root = root / "repo", root / "production", root / "state"
        (self.production / "group_vars" / "all").mkdir(parents=True)
        self.repo.mkdir()
        (self.repo / "VERSION").write_text("4.0.0\n", encoding="utf-8")
        self.main_file = self.production / "group_vars" / "all" / "main.yml"
        self.main_file.write_text("security_account_passwords_delivered: false\n", encoding="utf-8")

    def digest(self) -> str:
        return self.state.inventory_digest(self.production)

    def run_installer(self, *steps, ending=None) -> None:
        """Запуск установщика: site.yml применён, затем шаги, затем конец запуска."""
        operation = self.state.Operation()

        def main() -> None:
            operation.begin(["--resume"], self.repo, self.production, self.state_root)
            operation.site_applied(operation.revision())
            for step in steps:
                step(operation)
            if ending is not None:
                raise ending

        with mock.patch.object(self.state, "OPERATION", operation):
            try:
                self.state.run_recorded(main)
            except SystemExit:
                pass

    def mark(self, operation) -> None:
        """Своя отметка установщика: пароли показаны."""
        with operation.bookkeeping():
            self.main_file.write_text("security_account_passwords_delivered: true\n", encoding="utf-8")

    def pin(self, operation) -> None:
        """Вторая отметка того же запуска: закреплены версии пакетов."""
        with operation.bookkeeping():
            self.main_file.write_text(
                self.main_file.read_text(encoding="utf-8") + "awg_package_version_mode: pinned\n", encoding="utf-8"
            )

    def foreign(self, _operation=None) -> None:
        """Изменение настроек не установщиком: оператор или kalimera-settings."""
        (self.production / "group_vars" / "entry.yml").write_text(
            "entry_exit_path_loss_switch_enabled: true\n", encoding="utf-8"
        )

    def test_marks_written_after_the_last_apply_do_not_make_the_inventory_unapplied(self) -> None:
        applied_before = self.digest()
        self.run_installer(self.mark)
        self.assertNotEqual(self.digest(), applied_before)
        self.assertTrue(self.state.inventory_is_applied(self.state_root, self.digest()))
        # Сам применённый inventory тоже остаётся применённым.
        self.assertTrue(self.state.inventory_is_applied(self.state_root, applied_before))

    def test_several_marks_of_one_run_follow_each_other(self) -> None:
        self.run_installer(self.pin, self.mark)
        self.assertTrue(self.state.inventory_is_applied(self.state_root, self.digest()))

    def test_marks_stay_applied_when_the_run_fails_later(self) -> None:
        # site.yml применён и отметка записана; дальше не прошла проверка. Inventory
        # применён целиком независимо от того, чем кончился запуск.
        self.run_installer(self.mark, ending=SystemExit("проверка не пройдена"))
        self.assertTrue(self.state.inventory_is_applied(self.state_root, self.digest()))

    def test_change_made_by_someone_else_during_the_run_is_not_blessed(self) -> None:
        # R-05. Оператор изменил настройку, пока шёл запуск; затем установщик записал
        # свою отметку. Чужое изменение применённым не становится - ни до отметки,
        # ни после неё.
        self.run_installer(self.foreign, self.mark)
        self.assertFalse(self.state.inventory_is_applied(self.state_root, self.digest()))
        (self.production / "group_vars" / "entry.yml").unlink()
        self.main_file.write_text("security_account_passwords_delivered: false\n", encoding="utf-8")
        self.run_installer(self.mark, self.foreign)
        self.assertFalse(self.state.inventory_is_applied(self.state_root, self.digest()))
        # И цепочка отметок после чужого изменения его не подхватывает.
        (self.production / "group_vars" / "entry.yml").unlink()
        self.main_file.write_text("security_account_passwords_delivered: false\n", encoding="utf-8")
        self.run_installer(self.pin, self.foreign, self.mark)
        self.assertFalse(self.state.inventory_is_applied(self.state_root, self.digest()))

    def test_mark_that_was_not_written_settles_nothing(self) -> None:
        def broken(operation) -> None:
            with operation.bookkeeping():
                self.main_file.write_text("security_account_passwords_delivered: true\n", encoding="utf-8")
                raise SystemExit("запись не удалась")

        self.run_installer(broken)
        self.assertFalse(self.state.inventory_is_applied(self.state_root, self.digest()))

    def test_later_change_is_not_applied_and_the_next_apply_resets_the_mark(self) -> None:
        self.run_installer(self.mark)
        self.main_file.write_text("entry_exit_path_loss_switch_enabled: true\n", encoding="utf-8")
        self.assertFalse(self.state.inventory_is_applied(self.state_root, self.digest()))
        self.run_installer()
        record = self.state.applied_revision(self.state_root)
        self.assertEqual(record["inventory"], self.digest())
        self.assertNotIn("settled_inventory", record)

    def test_run_without_an_apply_settles_nothing(self) -> None:
        operation = self.state.Operation()
        operation.begin(["--journal"], self.repo, self.production, self.state_root)
        self.mark(operation)
        operation.finish("ok")
        self.assertIsNone(self.state.applied_revision(self.state_root))
        self.assertFalse(self.state.inventory_is_applied(self.state_root, self.digest()))
        self.assertFalse(self.state.inventory_is_applied(None, self.digest()))
        self.assertFalse(self.state.inventory_is_applied(self.state_root, ""))

    def test_installer_writes_its_marks_as_bookkeeping(self) -> None:
        # Сами функции установщика: показанные пароли и закреплённые версии пакетов.
        operation = self.state.Operation()
        operation.begin(["--resume"], self.repo, self.production, self.state_root)
        operation.site_applied(operation.revision())
        lock = Path(self.tmp.name) / "awg.lock"
        lock.write_text("amneziawg=1.0\namneziawg-dkms=1.0\namneziawg-tools=1.0\n", encoding="utf-8")
        with mock.patch.object(self.state, "OPERATION", operation):
            self.deploy.pin_resolved_awg_packages(self.main_file, lock)
            self.assertTrue(self.state.inventory_is_applied(self.state_root, self.digest()))
            self.deploy.mark_account_passwords_delivered(self.production)
        text = self.main_file.read_text(encoding="utf-8")
        self.assertIn("security_account_passwords_delivered: true", text)
        self.assertIn("awg_package_version_mode: pinned", text)
        self.assertTrue(self.state.inventory_is_applied(self.state_root, self.digest()))
        for name in ("finish_initial_clients", "mark_account_passwords_delivered", "pin_resolved_awg_packages"):
            self.assertTrue(getattr(getattr(self.deploy, name), "installer_bookkeeping", False), name)

    def test_guards_of_a_run_without_a_server_and_through_the_tunnel_accept_it(self) -> None:
        import argparse  # noqa: PLC0415

        self.run_installer(self.mark)
        arguments = argparse.Namespace()
        with mock.patch.object(self.deploy, "DEFERRED_HOSTS", ["exit-standby-managed"]):
            # До исправления: SystemExit «не применены целиком».
            self.deploy.require_deferral_allowed(arguments, False, {}, {}, self.state_root, self.digest())
        with mock.patch.object(self.deploy, "controller_runs_on_entry", lambda _hosts: True), \
                mock.patch.object(self.deploy, "TUNNEL_HOSTS", {"exit-managed": "10.77.0.1"}):
            self.deploy.require_tunnel_allowed(arguments, False, {}, {}, self.state_root, self.digest())
        # Настоящие неприменённые изменения по-прежнему останавливают оба запуска.
        self.main_file.write_text("entry_exit_path_loss_switch_enabled: true\n", encoding="utf-8")
        with mock.patch.object(self.deploy, "DEFERRED_HOSTS", ["exit-standby-managed"]):
            with self.assertRaises(SystemExit) as stopped:
                self.deploy.require_deferral_allowed(arguments, False, {}, {}, self.state_root, self.digest())
        self.assertIn("не применены", str(stopped.exception))
        with mock.patch.object(self.deploy, "controller_runs_on_entry", lambda _hosts: True), \
                mock.patch.object(self.deploy, "TUNNEL_HOSTS", {"exit-managed": "10.77.0.1"}):
            with self.assertRaises(SystemExit):
                self.deploy.require_tunnel_allowed(arguments, False, {}, {}, self.state_root, self.digest())


class DeploySupport01StalledStepDoesNotHoldTheDeployMark(unittest.TestCase):
    """DEPLOY-SUPPORT-01. Зависший шаг deploy бессрочно держал отметку «идёт deploy».

    Пока отметка свежая, переключатель путей не меняет путь, а самовосстановление
    ничего не чинит. Установщик подновлял её, пока жив процесс шага: если сервер
    пропадал из сети посреди задачи, ssh ждал до двух часов, и всё это время
    зарубежный трафик не уходил на исправный резерв.
    """

    def setUp(self) -> None:
        import os  # noqa: PLC0415
        import tempfile  # noqa: PLC0415

        self.os = os
        self.detach = proxy_base.MODULE.deploy_detach
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.marker = Path(self.tmp.name) / "kalimera-deploy.active"
        self.marker.touch()
        self.session = self.detach.DeploySession()
        self.session.marker_path = self.marker
        self.session.protected = True
        self.session.status = {"started_at": time.time() - 30, "stage": "шаг 2 из 4", "task": "security · UFW"}
        self.clock = [50_000.0]
        patcher = mock.patch.object(self.detach.time, "monotonic", lambda: self.clock[0])
        patcher.start()
        self.addCleanup(patcher.stop)

    def age_marker(self) -> float:
        old = time.time() - 20
        self.os.utime(self.marker, (old, old))
        return old

    def refreshed_after(self, seconds: float) -> bool:
        old = self.age_marker()
        self.clock[0] += seconds
        self.session.refresh_marker()
        return self.marker.stat().st_mtime > old + 10

    def test_mark_is_refreshed_while_the_step_moves_and_not_when_it_hangs(self) -> None:
        refresh = self.detach.MARKER_REFRESH_SECONDS + 1
        self.assertTrue(self.refreshed_after(refresh))
        # Задача та же, но срок зависания ещё не вышел: отметка подновляется.
        self.assertTrue(self.refreshed_after(self.detach.MARKER_STALL_SECONDS - 2 * refresh))
        # Задача не менялась дольше срока: шаг завис, отметка больше не подновляется.
        self.assertFalse(self.refreshed_after(3 * refresh))
        self.assertFalse(self.refreshed_after(3600))
        # Шаг пошёл дальше: отметка снова подновляется.
        self.session.status["task"] = "security · SSH"
        self.assertTrue(self.refreshed_after(refresh))

    def test_growing_percent_inside_one_task_is_not_progress(self) -> None:
        self.assertTrue(self.refreshed_after(self.detach.MARKER_REFRESH_SECONDS + 1))
        self.session.status["percent"] = 41
        self.clock[0] += self.detach.MARKER_STALL_SECONDS
        self.session.status["percent"] = 55
        self.assertFalse(self.refreshed_after(self.detach.MARKER_REFRESH_SECONDS + 1))

    def test_stall_term_covers_the_longest_task_and_is_below_the_life_of_the_mark(self) -> None:
        site = (ROOT / "playbooks/site.yml").read_text(encoding="utf-8")
        self.assertIn("awg_apt_wait_timeout_seconds | default(1800)", site)
        self.assertGreater(self.detach.MARKER_STALL_SECONDS, 1800)
        self.assertLess(self.detach.MARKER_STALL_SECONDS, 10800)

    def test_ssh_notices_a_vanished_server_within_a_minute(self) -> None:
        config = (ROOT / "ansible.cfg").read_text(encoding="utf-8")
        line = next(item for item in config.splitlines() if item.startswith("ssh_args"))
        self.assertIn("-o ServerAliveInterval=15", line)
        self.assertIn("-o ServerAliveCountMax=4", line)
        self.assertIn("-o ControlMaster=auto -o ControlPersist=60s", line)
        # Запуск через туннель задаёт параметры ssh сам: в них то же самое.
        source = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        tunnel = source[source.index('os.environ["ANSIBLE_SSH_ARGS"] = ('):][:260]
        self.assertIn("ServerAliveInterval=15", tunnel)
        self.assertIn("ServerAliveCountMax=4", tunnel)


def find_task(node, name: str):
    """Задача плейбука по названию, где бы она ни лежала (блоки, always, rescue)."""
    if isinstance(node, list):
        for item in node:
            found = find_task(item, name)
            if found is not None:
                return found
    elif isinstance(node, dict):
        if node.get("name") == name:
            return node
        for value in node.values():
            found = find_task(value, name)
            if found is not None:
                return found
    return None


class DeploySupport02FailedMtuProbeKeepsTheCurrentMtu(proxy_base.ShellCase):
    """DEPLOY-SUPPORT-02. Неудавшееся измерение MTU принималось за путь в 1280 байт.

    Если до сервера не проходил даже пакет в 1000 байт (ICMP сейчас не ходит, хотя
    SSH работает), сценарий оставлял 1280. Общий MTU каскада падал примерно до
    1144, интерфейсы перезапускались, а подняться сам MTU уже не мог: он меняется
    только вниз. Клиенты получали меньший MTU до ручного --raise-mtu.
    """

    TASK = "Определение максимального двустороннего IPv4 PMTU"

    def setUp(self) -> None:
        super().setUp()
        site = yaml.load((ROOT / "playbooks/site.yml").read_text(encoding="utf-8"), Loader=_AnsibleYaml)
        task = find_task(site, self.TASK)
        self.assertIsNotNone(task)
        self.saved = self.dir / "mtu.yml"
        text = proxy_base.environment().from_string(task["ansible.builtin.shell"]).render(
            awg_mtu_peer_ipv4s=["198.51.100.1", "198.51.100.2"], awg_mtu_wan_interface="eth0"
        )
        self.assertIn("/var/lib/awg-iac/mtu.yml", text)
        self.assertIn("known_peers=/var/lib/awg-iac/mtu-peers\n", text)
        self.known = self.dir / "mtu-peers"
        self.program = self.dir / "probe.sh"
        self.program.write_text(text.replace("/var/lib/awg-iac/", f"{self.dir}/"), encoding="utf-8")
        quote = proxy_base.shlex.quote
        for name, body in (
            ("ip", 'echo "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq state UP"\n'),
            ("sleep", ""),
            # ping -s РАЗМЕР АДРЕС: проходит, если размер не больше записанного для адреса.
            ("ping",
             'size=""; peer="${@: -1}"\n'
             'while (( $# )); do [[ "$1" != -s ]] || size="$2"; shift; done\n'
             f'limit="$(cat {quote(str(self.dir))}/ping-$peer 2>/dev/null || echo 0)"\n'
             '(( size <= limit ))\n'),
        ):
            tool = self.fakebin / name
            tool.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
            tool.chmod(0o755)

    def path(self, peer: str, outer_pmtu: int) -> None:
        """Путь до сервера пропускает пакеты до outer_pmtu байт; 0 - ICMP не ходит совсем."""
        (self.dir / f"ping-{peer}").write_text(f"{max(0, outer_pmtu - 28)}\n", encoding="utf-8")

    def probe(self):
        return self.execute(self.program)

    def test_measured_path_is_reported_as_before(self) -> None:
        self.path("198.51.100.1", 1500)
        self.path("198.51.100.2", 1420)
        result = self.probe()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "1420")
        self.assertEqual(result.stderr, "")

    def test_failed_measurement_keeps_the_current_value(self) -> None:
        self.saved.write_text("transit_mtu: 1284\nshared_outer_pmtu: 1420\n", encoding="utf-8")
        self.path("198.51.100.1", 1500)
        self.path("198.51.100.2", 0)
        result = self.probe()
        self.assertEqual(result.returncode, 0, result.stderr)
        # Раньше: 1280, то есть общий MTU около 1144.
        self.assertEqual(result.stdout.strip(), "1420")
        self.assertIn("MTU до 198.51.100.2 не измерен: оставлено действующее значение 1420", result.stderr)
        # Измеренный сервер запомнен, неизмеренный - нет.
        self.assertEqual(self.known.read_text(encoding="utf-8"), "198.51.100.1\n")

    def test_new_or_replaced_server_does_not_inherit_the_value_of_the_others(self) -> None:
        # R-10. Действующее значение измерено по путям до прежних серверов. Путь до
        # нового или заменённого EXIT никто не мерил: при неудаче измерения он
        # получает наименьший размер, а не чужое значение.
        self.saved.write_text("transit_mtu: 1284\nshared_outer_pmtu: 1420\n", encoding="utf-8")
        self.known.write_text("198.51.100.1\n", encoding="utf-8")
        self.path("198.51.100.1", 1500)
        self.path("198.51.100.2", 0)
        result = self.probe()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "1280")
        self.assertIn("MTU до 198.51.100.2 не измерен: принят наименьший размер 1280", result.stderr)
        # Когда путь до него измерен, сервер запоминается, и следующая неудача
        # измерения оставляет действующее значение.
        self.path("198.51.100.2", 1420)
        self.assertEqual(self.probe().stdout.strip(), "1420")
        self.assertEqual(self.known.read_text(encoding="utf-8"), "198.51.100.1\n198.51.100.2\n")
        self.path("198.51.100.2", 0)
        result = self.probe()
        self.assertEqual(result.stdout.strip(), "1420")
        self.assertIn("оставлено действующее значение 1420", result.stderr)

    def test_list_of_measured_servers_that_cannot_be_written_does_not_stop_the_probe(self) -> None:
        self.known.mkdir()
        self.path("198.51.100.1", 1500)
        self.path("198.51.100.2", 1420)
        result = self.probe()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "1420")

    def test_first_install_without_icmp_takes_the_smallest_size_and_says_so(self) -> None:
        self.path("198.51.100.1", 0)
        self.path("198.51.100.2", 0)
        result = self.probe()
        self.assertEqual(result.stdout.strip(), "1280")
        self.assertEqual(result.stderr.count("не измерен: принят наименьший размер 1280"), 2)

    def test_unreadable_saved_value_is_not_trusted(self) -> None:
        for content in ("shared_outer_pmtu: 99999\n", "shared_outer_pmtu: 900\n", "shared_outer_pmtu: тысяча\n", ""):
            with self.subTest(content=content):
                self.saved.write_text(content, encoding="utf-8")
                self.path("198.51.100.1", 0)
                self.path("198.51.100.2", 0)
                self.assertEqual(self.probe().stdout.strip(), "1280")

    def test_deploy_names_the_failed_measurement(self) -> None:
        site = yaml.load((ROOT / "playbooks/site.yml").read_text(encoding="utf-8"), Loader=_AnsibleYaml)
        warning = find_task(site, "Предупреждение о неудавшемся измерении MTU")
        self.assertIsNotNone(warning)
        self.assertEqual(warning["when"], "'не измерен' in (awg_mtu_outer_probe.stderr | default(''))")


class Ui01ProfileSetMenuKnowsEveryKindOfTheCascade(unittest.TestCase):
    """UI-01. Меню «Набор профилей» знало только AUTO, MAIN и RESERVE.

    На каскаде с запасным CDN или каналом через бакет оператор отмечал все
    предложенные виды, команда получала auto,main,reserve, и устройства молча
    теряли профили -SPARE и -BUCKET при следующем обновлении подписки.
    """

    def setUp(self) -> None:
        import test_kalimera_menu as menu_base  # noqa: PLC0415

        self.base = menu_base
        self.menu = menu_base.menu_module

    def session(self, **flags):
        return self.menu.Session(self.base.data("entry", **flags), self.base.FakeRunner())

    def kinds(self, session, common: bool = False) -> list[str]:
        return [kind for kind, _label in self.menu.profile_options(session, common=common)]

    def test_options_follow_the_functions_of_the_cascade(self) -> None:
        plain = self.session(spare_cdn=False, bucket_channel=False)
        self.assertEqual(self.kinds(plain), ["auto", "main", "reserve", "all"])
        both = self.session(spare_cdn=True, bucket_channel=True)
        self.assertEqual(self.kinds(both), ["auto", "main", "reserve", "spare", "bucket", "all"])
        self.assertEqual(self.kinds(self.session(spare_cdn=True, bucket_channel=False)),
                         ["auto", "main", "reserve", "spare", "all"])

    def test_old_options_keep_their_numbers(self) -> None:
        # Оператор набирает номера по памяти: 1 AUTO, 2 MAIN, 3 RESERVE, 4 «как у всех».
        # Новые варианты добавляются после них, а не сдвигают прежние.
        for flags in ({"spare_cdn": False, "bucket_channel": False}, {"spare_cdn": True, "bucket_channel": True}):
            session = self.session(**flags)
            self.assertEqual(self.kinds(session)[:3], ["auto", "main", "reserve"])
            self.assertEqual(self.kinds(session, common=True)[:4], ["auto", "main", "reserve", "common"])
            self.assertEqual(self.kinds(session, common=True)[-1], "all")

    def test_choice_keeps_every_marked_kind_and_all_means_all(self) -> None:
        choice = self.menu.profile_choice
        self.assertEqual(choice({"profiles": ["bucket", "auto", "spare", "main", "reserve"]}),
                         "auto,main,spare,reserve,bucket")
        self.assertEqual(choice({"profiles": ["all", "auto"]}), "all")
        self.assertEqual(choice({"profiles": ["common", "all"]}), "common")
        self.assertEqual(choice({"profiles": ["main"]}), "main")

    def test_every_profile_set_action_of_the_menu_offers_these_kinds(self) -> None:
        session = self.session(spare_cdn=True, bucket_channel=True)
        asked = []
        for _path, node in self.base.leaves(session):
            for ask in getattr(node, "ask", ()) or ():
                if getattr(ask, "key", "") == "profiles":
                    asked.append([kind for kind, _label in ask.options])
        device = self.menu.vless_device_menu("phone", session)
        for node in self.menu.walk(device):
            for ask in getattr(node[1], "ask", ()) or ():
                if getattr(ask, "key", "") == "profiles":
                    asked.append([kind for kind, _label in ask.options])
        self.assertGreaterEqual(len(asked), 3)
        for options in asked:
            for kind in ("all", "auto", "main", "spare", "reserve", "bucket"):
                self.assertIn(kind, options)

    def test_command_channel_accepts_what_the_menu_sends(self) -> None:
        remote = (ROOT / "roles/cascade_check/templates/kalimera-remote.py.j2").read_text(encoding="utf-8")
        self.assertIn('r"^(all|(auto|main|spare|reserve|bucket)(,(auto|main|spare|reserve|bucket)){0,4})$"', remote)


def vless_cascade_case():
    """Класс стенда vless-user (tests/test_vless_batch.py) без запуска его тестов здесь."""
    import test_vless_batch as batch  # noqa: PLC0415

    return batch.Cascade


class Front01RollbackDoesNotRestartXrayForNothing(vless_cascade_case()):
    """FRONT-01. Откат команды vless-user перезапускал Xray, хотя его конфигурация не менялась.

    Откат всегда переписывал config.json прежним содержимым и выполнял
    try-restart: сбой записи реестра, отклонённый кандидат конфигурации или
    Ctrl+C до первого изменения обрывали сессии всех устройств.
    """

    def setUp(self) -> None:
        super().setUp()
        import types  # noqa: PLC0415

        self.config = self.root / "xray-active.json"
        self.config.write_bytes(b'{"inbounds": "old"}\n')
        self.systemctl: list = []
        self.ns["XRAY_RESTARTED"] = False

        def run(argv, **_options):
            self.systemctl.append([str(part) for part in argv])
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        def write(path, data, _mode, _owner, mtime_ns=None):  # noqa: ARG001
            Path(path).write_bytes(data)

        for target, name, value in (
            (self.ns["subprocess"], "run", run),
            (self.ns["pwd"], "getpwnam", lambda _name: types.SimpleNamespace(pw_gid=0, pw_uid=0)),
        ):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.ns["atomic_write"] = write

    def restarts_in_rollback(self) -> list:
        return [call for call in self.systemctl if "try-restart" in call and self.ns["SERVICE"] in call]

    def test_refused_candidate_leaves_xray_and_its_sessions_alone(self) -> None:
        def rejected(_users: list) -> bool:
            raise SystemExit("Кандидат конфигурации отклонён Xray")

        self.ns["sync_config"] = rejected
        users_before, config_before = self.state_file.read_bytes(), self.config.read_bytes()
        code, _out, _err = self.run_main("create", "laptop")
        self.assertNotEqual(code, 0)
        # Реестр возвращён, конфигурация Xray не трогалась, перезапуска нет.
        self.assertEqual(self.state_file.read_bytes(), users_before)
        self.assertEqual(self.config.read_bytes(), config_before)
        self.assertEqual(self.restarts_in_rollback(), [])
        self.assertEqual(self.restarts, 0)

    def test_replaced_but_not_yet_restarted_config_is_returned_without_a_restart(self) -> None:
        def replace(_users: list) -> bool:
            self.config.write_bytes(b'{"inbounds": "new"}\n')
            return True

        def broken(_users: list, _settings: dict) -> bool:
            raise RuntimeError("служба канала")

        self.ns["sync_config"] = replace
        self.ns["sync_bucket_config"] = broken
        with self.assertRaises(RuntimeError):
            self.run_main("create", "laptop")
        self.assertEqual(self.config.read_bytes(), b'{"inbounds": "old"}\n')
        self.assertEqual(self.restarts_in_rollback(), [])

    def test_xray_already_on_the_new_config_is_returned_and_restarted(self) -> None:
        def replace(_users: list) -> bool:
            self.config.write_bytes(b'{"inbounds": "new"}\n')
            return True

        def restart() -> None:
            self.ns["XRAY_RESTARTED"] = True
            self.restarts += 1

        def broken(*_arguments: object, **_options: object) -> None:
            raise SystemExit(1)

        self.ns["sync_config"] = replace
        self.ns["restart_xray"] = restart
        self.ns["print_export"] = broken
        code, _out, _err = self.run_main("create", "laptop")
        self.assertEqual(code, 1)
        self.assertEqual(self.config.read_bytes(), b'{"inbounds": "old"}\n')
        self.assertEqual(len(self.restarts_in_rollback()), 1)

    def test_real_restart_marks_that_xray_runs_the_new_config(self) -> None:
        source = (ROOT / "roles/front/templates/vless-user.py.j2").read_text(encoding="utf-8")
        body = source[source.index("def restart_xray() -> None:"):][:400]
        self.assertLess(body.index("XRAY_RESTARTED = True"), body.index('"restart", SERVICE'))


class DeployB04ReplacedExitIsNamedByItsPlace(unittest.TestCase):
    """DEPLOY-B-04. Итог замены EXIT всегда говорил «Основной EXIT заменён»."""

    def test_summary_names_the_replaced_place(self) -> None:
        deploy = proxy_base.MODULE
        primary = deploy.replaced_exit_summary("primary")
        self.assertTrue(primary.startswith("Основной EXIT заменён, каскад проверен."))
        self.assertIn("вернётся на основной сам через 15 минут", primary)
        standby = deploy.replaced_exit_summary("standby")
        self.assertTrue(standby.startswith("Резервный EXIT заменён, каскад проверен."))
        self.assertNotIn("Основной EXIT заменён", standby)
        self.assertNotIn("вернётся на основной", standby)
        self.assertIn("exit-path drill.", standby)
        third = deploy.replaced_exit_summary("third")
        self.assertTrue(third.startswith("Третий EXIT заменён, каскад проверен."))
        self.assertIn("exit-path drill third", third)
        for text in (primary, standby, third):
            self.assertIn("Прежний сервер удалите у хостера", text)

    def test_place_chosen_by_the_question_reaches_the_summary(self) -> None:
        source = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        body = source[source.index("def replace_exit("):][:1800]
        self.assertIn("REPLACED_EXIT_SLOT = slot.name", body)
        self.assertIn("print(replaced_exit_summary(REPLACED_EXIT_SLOT or str(args.replace_exit)))", source)


class Net05RussianNetworkListIsChecked(proxy_base.ShellCase):
    """NET-05, NET-09, F23. Список российских сетей проверялся только по числу строк.

    Набор ru решает, какой трафик выходит с адреса ENTRY. Строка 0.0.0.0/1 среди
    обычных проходила проверку, и зарубежный трафик шёл с ENTRY. Перенаправление
    curl на http не запрещалось, размер ответа не ограничивался, а набор
    наполнялся запуском ipset на каждую из тысяч сетей.
    """

    tools = ("ipset", "install")

    def setUp(self) -> None:
        super().setUp()
        self.cache = self.dir / "ru.zone"
        self.source = self.dir / "list.txt"
        curl = self.fakebin / "curl"
        quote = proxy_base.shlex.quote
        curl.write_text(
            "#!/usr/bin/env bash\n"
            f"printf 'curl %s\\n' \"$*\" >>{quote(str(self.calls))}\n"
            'out=""; while (( $# )); do [[ "$1" != --output ]] || out="$2"; shift; done\n'
            f"cp {quote(str(self.source))} \"$out\"\n",
            encoding="utf-8",
        )
        curl.chmod(0o755)
        text = proxy_base.render(
            ROOT / "roles/entry_routing/templates/awg-ru-zone-update.sh.j2",
            entry_ru_zone_primary_url="https://lists.example.org/ru.zone",
            entry_ru_zone_fallback_url="https://mirror.example.org/ru.zone",
            entry_ru_zone_cache_path=str(self.cache),
            entry_ru_zone_min_networks=5,
        )
        self.program = self.install("awg-ru-zone-update", text)

    def networks(self, *extra: str) -> None:
        lines = [f"5.{index}.0.0/16" for index in range(8)] + list(extra)
        self.source.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_good_list_is_loaded_by_one_ipset_process(self) -> None:
        self.networks("# комментарий", "", "10.0.0.300/24", "1.2.3.4/33")
        result = self.execute(self.program)
        self.assertEqual(result.returncode, 0, result.stderr)
        loaded = (self.dir / "ipset-restore.txt").read_text(encoding="utf-8")
        self.assertEqual(loaded.count("add ru_tmp "), 8)
        self.assertNotIn("10.0.0.300", loaded)
        self.assertNotIn("/33", loaded)
        self.assertEqual(len(self.call_lines("ipset add")), 0)
        self.assertEqual(len(self.call_lines("ipset restore")), 1)
        self.assertEqual(len(self.call_lines("ipset swap ru_tmp ru")), 1)

    def test_network_wider_than_a_slash_eight_refuses_the_whole_list(self) -> None:
        for wide in ("0.0.0.0/1", "128.0.0.0/2", "64.0.0.0/7"):
            with self.subTest(network=wide):
                self.calls.write_text("", encoding="utf-8")
                self.networks(wide)
                result = self.execute(self.program)
                self.assertEqual(result.returncode, 1)
                self.assertIn("сеть шире /8", result.stderr)
                self.assertIn(wide, result.stderr)
                # Прежний набор и кэш не тронуты.
                self.assertEqual(self.call_lines("ipset swap"), [])
                self.assertEqual(self.call_lines("install"), [])

    def test_list_is_taken_over_https_only_and_bounded(self) -> None:
        self.networks()
        self.execute(self.program)
        fetch = self.call_lines("curl")[0]
        self.assertIn("--proto =https --proto-redir =https", fetch)
        self.assertIn("--max-filesize 4194304", fetch)


class Secdeps09ProjectNameIsNotSentToThirdParties(unittest.TestCase):
    """SECDEPS-09. Серверы и установщик называли проект в User-Agent запросов к сторонним службам."""

    def test_no_request_carries_the_project_name(self) -> None:
        updates = (ROOT / "roles/operations/templates/kalimera-updates.sh.j2").read_text(encoding="utf-8")
        self.assertNotRegex(updates, r"-A\s+KalimeraWG")
        self.assertGreaterEqual(updates.count("curl -fsS --max-time 15"), 4)
        installer = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertNotRegex(installer, r'"User-Agent":\s*"KalimeraWG')


class Health06TelegramTokenStaysInTheVault(unittest.TestCase):
    """HEALTH-06, F19. Шаблон с токеном бота заменял ссылку в хранилище файлом на диске."""

    def test_template_follows_the_link_into_the_runtime_vault(self) -> None:
        tasks = yaml.load(
            (ROOT / "roles/operations/tasks/main.yml").read_text(encoding="utf-8"), Loader=_AnsibleYaml
        )
        task = next(
            item for item in tasks
            if isinstance(item.get("ansible.builtin.template"), dict)
            and item["ansible.builtin.template"].get("src") == "telegram-monitor.env.j2"
        )
        self.assertIs(task["ansible.builtin.template"].get("follow"), True)
        self.assertEqual(task["ansible.builtin.template"]["mode"], "0600")
        self.assertIs(task.get("no_log"), True)
        # Путь файла - единственное отображение хранилища, которое является файлом, а не каталогом.
        mappings = (ROOT / "roles/runtime_secrets/templates/config.json.j2").read_text(encoding="utf-8")
        self.assertIn("{'source': '/etc/awg-telegram-monitor.env', 'target': 'telegram/monitor.env'}", mappings)


if __name__ == "__main__":
    unittest.main()
