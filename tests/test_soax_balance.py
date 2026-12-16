"""Баланс аккаунта SOAX: soax-auto balance, сообщения в Telegram, экраны и роль.

Программа проверяется с подставным API SOAX внутри процесса (FakeAccount -
FakeSoax из test_soax_auto с эндпоинтами аккаунта и аналитики по документации
SOAX). Сообщения в Telegram не отправляются: run_quiet подменён и записывает
текст. К настоящему API тесты не обращаются; что не проверено на живом
аккаунте, перечислено в docs/soax-auto.md.
"""

from __future__ import annotations

import contextlib
import http.client
import http.server
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

import test_soax_auto as base
import test_soax_auto_registration as registration
import test_status_screen as screen

soax = base.soax
ROOT = base.ROOT
ROLE = base.ROLE
BASH = shutil.which("bash")
NOTIFY = ["/usr/local/sbin/awg-telegram-monitor", "--notify"]
DAY = 86400
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def iso(stamp: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp))


def block(block_id: str, balance: float, expiry: int | None = None, status: str = "active",
          initial: float | None = None) -> dict:
    return {
        "id": block_id, "initial_balance": initial if initial is not None else max(balance, 100.0),
        "balance": balance, "effective_date": None, "expiry_date": iso(expiry) if expiry else None, "status": status,
    }


class FakeAccount(base.FakeSoax):
    """FakeSoax и эндпоинты аккаунта и аналитики кредитов (документация SOAX)."""

    def __init__(self) -> None:
        super().__init__()
        self.scopes = self.scopes + ["account:read"]
        self.blocks: list[dict] = []
        # Нет права account:read у ключа, хотя /api-keys/me его называет (ответ 403).
        self.account_scope = True
        self.subscription: dict | None = {
            "id": "sub-1", "plan": "Starter", "status": "active", "created_at": "2026-01-01T00:00:00Z",
            "started_at": "2026-01-01T00:00:00Z", "current_billing_period_start_date": "2027-01-01T00:00:00Z",
            "current_billing_period_end_date": "2027-02-01T00:00:00Z", "end_date": None,
        }
        self.account_week = 21.0
        self.package_week = 7.0
        self.credit_errors: list[tuple[int, dict]] = []
        # Ответы с ошибкой на чтение сведений: путь - (код, тело).
        self.detail_errors: dict[str, tuple[int, dict]] = {}

    def route(self, method: str, path: str, query: dict, body: object):
        if path in self.detail_errors:
            return self.detail_errors[path]
        if path.startswith("/account"):
            if not self.account_scope:
                return 403, {"detail": "Missing required scope: account:read"}
            if method == "GET" and path == "/account/credits":
                if self.credit_errors:
                    return self.credit_errors.pop(0)
                return 200, json.loads(json.dumps(self.blocks))
            if method == "GET" and path == "/account":
                return 200, {"name": "org", "status": "active", "plan": "Starter", "created_at": None}
            if method == "GET" and path == "/account/subscription":
                if self.subscription is None:
                    return 404, {"detail": "Subscription not found"}
                return 200, self.subscription
        if method == "POST" and path == "/proxy/analytics/credits-burned":
            assert "package_ids" not in body, "расход аккаунта - без отбора по пакетам"
            return 200, [
                {"date": "2027-01-10", "data": [{"key": "tier_1", "value": self.account_week - 1}]},
                {"date": "2027-01-11", "data": [{"key": "tier_2", "value": 1}, {"key": "tier_3", "value": "x"}]},
            ]
        if method == "POST" and path == "/proxy/analytics/summary":
            assert body["package_ids"] == [base.PACKAGE]
            span = soax.parse_time(body["to_date"]) - soax.parse_time(body["from_date"])
            if span > 2 * DAY:
                return 200, {"selected_period": {"traffic_gb": 0.45, "credits_burned": self.package_week},
                             "previous_period": {}}
        return super().route(method, path, query, body)

    def account_requests(self) -> list[tuple]:
        return [item for item in self.requests if item[1].startswith("/account")
                or item[1].endswith("credits-burned")]


class BalanceCase(base.SoaxCase):
    def setUp(self) -> None:
        super().setUp()
        self.fake = FakeAccount()
        self.fake.blocks = [block("blk-1", 120.0, self.now + 60 * DAY)]
        self.cfg = self.balance_config()
        self.sent: list[str] = []
        self.timeouts: list[int] = []
        self.notify_code = 0
        patcher = mock.patch.object(soax, "run_quiet", side_effect=self.notify)
        patcher.start()
        self.addCleanup(patcher.stop)
        clock = mock.patch.object(soax, "clock", return_value=0.0)
        clock.start()
        self.addCleanup(clock.stop)
        self.t = self.now

    def balance_config(self, **overrides: object) -> soax.Config:
        values = {"balance_enabled": True, "balance_notify_command": NOTIFY, "balance_telegram": "on"}
        values.update(overrides)
        return self.config(**values)

    def notify(self, argv: list[str], timeout: int = 15) -> int:
        assert argv[:2] == NOTIFY, argv
        self.sent.append(argv[-1])
        self.timeouts.append(timeout)
        return self.notify_code

    def tick(self, seconds: int = 0, **kwargs) -> dict:
        self.t += seconds
        return self.cycle(self.t, **kwargs)

    def start(self) -> dict:
        """Первая проверка создаёт сессию (баланс откладывается), вторая читает баланс."""
        self.cycle(self.now)
        return self.tick(30)

    def data(self) -> dict:
        return soax.read_balance(self.cfg)

    def set_credits(self, amount: float) -> None:
        self.fake.blocks = [block("blk-1", amount, self.now + 60 * DAY)]


# --- Настройки ---


class ConfigTests(BalanceCase):
    def test_without_balance_keys_nothing_changes(self) -> None:
        self.cfg = self.config()
        self.assertFalse(self.cfg.balance_enabled)
        self.cycle(self.now)
        for _ in range(3):
            self.tick(3600)
        self.assertEqual(self.fake.account_requests(), [])
        self.assertNotIn(("GET", "/api-keys/me"), [item[:2] for item in self.fake.requests])
        self.assertFalse((self.dir / "lib" / "balance.json").exists())
        # Обычная проверка - те же обращения, что и раньше: поиск сессии и трафик.
        self.fake.requests.clear()
        self.tick(3600)
        self.assertEqual([item[:2] for item in self.fake.requests], [
            ("GET", f"/proxy/packages/{base.PACKAGE}/stateful-sessions"), ("POST", "/proxy/analytics/summary"),
        ])

    def test_bad_settings_are_refused(self) -> None:
        for overrides in (
            {"balance_interval": 599}, {"balance_burn_window": 3600}, {"balance_remind_seconds": 60},
            {"balance_low_days": 1, "balance_critical_days": 2}, {"balance_critical_credits": -1},
            {"balance_low_credits": 1, "balance_critical_credits": 2}, {"balance_notify_command": "/notify"},
            {"balance_notify_command": [""]}, {"balance_telegram": "maybe"}, {"balance_low_days": "много"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(soax.ConfigError):
                self.balance_config(**overrides)

    def test_only_true_enables_the_balance(self) -> None:
        self.assertFalse(self.config(balance_enabled="true").balance_enabled)
        self.assertTrue(self.balance_config().balance_enabled)


# --- Расчёты ---


class RunwayTests(unittest.TestCase):
    now = 1_800_000_000

    def blocks(self, *items: tuple[float, int | None]) -> list[dict]:
        raw = [block(f"b{index}", amount, self.now + days * DAY if days is not None else None)
               for index, (amount, days) in enumerate(items)]
        return soax.normalize_blocks(raw, self.now)[0]

    def test_blocks_are_spent_in_expiry_order(self) -> None:
        way = soax.runway(self.blocks((20, None), (10, 30)), 1.0, self.now)
        self.assertAlmostEqual(way["days_left"], 30)
        self.assertIsNone(way["expiring"])
        self.assertEqual(way["runs_out_at"], self.now + 30 * DAY)

    def test_partly_lost_block_is_named(self) -> None:
        way = soax.runway(self.blocks((30, 10), (20, None)), 1.0, self.now)
        self.assertAlmostEqual(way["days_left"], 30)
        self.assertEqual(way["expiring"], {"amount": 30.0, "lost": 20.0, "at": self.now + 10 * DAY})

    def test_blocks_that_expire_before_they_are_spent(self) -> None:
        way = soax.runway(self.blocks((30, 5), (30, 8)), 1.0, self.now)
        self.assertAlmostEqual(way["days_left"], 8)
        self.assertEqual(way["expiring"]["lost"], 25.0)
        # Блок с тем же сроком, что у уже потраченного по сроку, сгорает целиком.
        same = soax.runway(self.blocks((10, 2), (5, 2)), 1.0, self.now)
        self.assertAlmostEqual(same["days_left"], 2)

    def test_block_without_expiry_is_spent_last(self) -> None:
        way = soax.runway(self.blocks((10, None), (10, 5)), 1.0, self.now)
        self.assertAlmostEqual(way["days_left"], 15)
        self.assertEqual((way["expiring"]["lost"], way["expiring"]["at"]), (5.0, self.now + 5 * DAY))

    def test_without_a_rate_only_a_near_expiry_is_named(self) -> None:
        way = soax.runway(self.blocks((10, 20), (5, 9)), None, self.now)
        self.assertEqual(way["days_left"], None)
        self.assertEqual(way["expiring"], {"amount": 5.0, "lost": None, "at": self.now + 9 * DAY})
        self.assertIsNone(soax.runway(self.blocks((10, 20)), 0.0, self.now)["expiring"])

    def test_far_expiry_is_not_named(self) -> None:
        way = soax.runway(self.blocks((300, 20), (10, None)), 1.0, self.now)
        self.assertIsNone(way["expiring"], "сгорит через 20 дней - дальше 14")

    def test_normalize_skips_spent_blocks(self) -> None:
        raw = [block("ok", 5.0, self.now + DAY), block("old", 5.0, self.now - DAY), block("zero", 0.0),
               block("used", 5.0, status="Expired"), {"id": "text", "balance": " 2.5 ", "initial_balance": "5"},
               {"id": "no-initial", "balance": 1.0, "initial_balance": None}, {"id": "bare", "balance": 0.5},
               block("open", 3.0)]
        raw[-1]["expiry_date"] = "не дата"
        blocks, problem = soax.normalize_blocks(raw, self.now)
        self.assertEqual(problem, "")
        self.assertEqual([item["id"] for item in blocks if item["usable"]], ["ok", "text", "no-initial", "bare", "open"])
        self.assertIsNone(blocks[-1]["expiry"])
        self.assertEqual([item["initial"] for item in blocks[4:7]], [5.0, None, None])
        self.assertEqual(soax.usable_total(blocks), 12.0)
        self.assertEqual(soax.parse_time("2027-01-15T08:00:00+03:00"), soax.parse_time("2027-01-15T05:00:00Z"))

    def test_block_without_a_number_fails_the_whole_answer(self) -> None:
        # Блок, пропущенный молча, уменьшил бы сумму, вплоть до ложного «кончились».
        for bad in ({"id": "flag", "balance": True}, {"id": "null", "balance": None}, {"id": "none"},
                    {"id": "word", "balance": "много"}, {"id": "inf", "balance": "inf"},
                    {"id": "nan", "balance": float("nan")}, "блок", None):
            with self.subTest(bad=bad):
                blocks, problem = soax.normalize_blocks([block("ok", 5.0), bad], self.now)
                self.assertEqual((blocks, problem), ([], soax.BLOCK_UNREADABLE))


class BurnTests(unittest.TestCase):
    now = 1_800_000_000

    def norm(self, *items: dict) -> list[dict]:
        return soax.normalize_blocks(list(items), self.now)[0]

    def test_decrease_is_burn_and_increase_is_not(self) -> None:
        before = self.norm(block("a", 50.0, self.now + 9 * DAY), block("b", 10.0))
        after = self.norm(block("a", 45.0, self.now + 9 * DAY), block("b", 30.0), block("c", 100.0))
        self.assertEqual(soax.burn_increment(before, after, self.now), 5.0)

    def test_vanished_blocks(self) -> None:
        expired = self.norm(block("a", 7.0, self.now + 600))
        self.assertEqual(soax.burn_increment(expired, [], self.now), 0.0, "истёк по сроку - не расход")
        used = self.norm(block("a", 7.0, self.now + 30 * DAY))
        self.assertEqual(soax.burn_increment(used, [], self.now), 7.0, "потрачен до срока - расход")
        open_ended = self.norm(block("a", 4.0))
        self.assertEqual(soax.burn_increment(open_ended, [], self.now), 4.0)

    def test_zeroed_expired_block_is_not_burn(self) -> None:
        before = self.norm(block("a", 9.0, self.now + 1200))
        after = soax.normalize_blocks([block("a", 0.0, self.now + 1200, status="expired")], self.now)[0]
        self.assertEqual(soax.burn_increment(before, after, self.now), 0.0)

    def test_rate_uses_the_oldest_sample_inside_the_window(self) -> None:
        cfg = soax.Config(base.config_document(Path("/nonexistent"), balance_enabled=True, balance_burn_window=60000))
        data = soax.empty_balance()
        data.update(burned_total=12.0, samples=[[self.now - 80000, 0.0], [self.now - 50000, 10.0], [self.now - 1000, 12.0]])
        rate = soax.burn_rate(cfg, data, self.now)
        self.assertEqual(rate["source"], "balance")
        self.assertAlmostEqual(rate["per_day"], 2 / 50000 * 86400, places=3)
        data["samples"] = [[self.now - 3600, 0.0]]
        self.assertIsNone(soax.burn_rate(cfg, data, self.now), "меньше 12 часов и аналитики нет")


class TimelineBurnTests(BalanceCase):
    def test_counter_falls_back_to_analytics_then_measures_by_itself(self) -> None:
        self.set_credits(50.0)
        self.start()
        data = self.data()
        self.assertEqual(data["usable"], 50.0)
        # Ключ без ограничения по пакетам: расход аккаунта по аналитике за 7 суток.
        self.assertEqual(data["rate"], {"per_day": 3.0, "source": "analytics_account", "span": 7 * DAY})
        self.assertEqual(len(self.fake.made("POST", "/credits-burned")), 1)
        self.set_credits(47.0)
        self.tick(6 * 3600)
        self.assertEqual(self.data()["burned_total"], 3.0)
        self.set_credits(44.0)
        self.tick(7 * 3600)
        data = self.data()
        self.assertEqual(data["rate"]["source"], "balance")
        self.assertAlmostEqual(data["rate"]["per_day"], 6 / (13 * 3600) * DAY, places=2)
        # Пополнение: новый блок, расходом не считается.
        self.fake.blocks.append(block("blk-2", 100.0))
        self.tick(3600)
        data = self.data()
        self.assertEqual(data["burned_total"], 6.0)
        self.assertEqual(data["topped_up_at"], self.t)
        self.assertEqual(data["usable"], 144.0)

    def test_restricted_key_gives_only_an_upper_bound(self) -> None:
        self.fake.key_packages = [base.PACKAGE]
        self.set_credits(5.0)
        self.start()
        data = self.data()
        self.assertEqual(data["rate"]["source"], "analytics_package")
        self.assertEqual(self.fake.made("POST", "/credits-burned"), [], "ограниченный ключ аккаунт не видит")
        self.assertEqual(data["package_burn"]["traffic_gb"], 0.45)
        self.assertEqual(data["level"], "low")
        text = self.sent[-1]
        self.assertIn("хватит не больше чем на 5 дн.", text)
        self.assertIn("другие пакеты аккаунта тратят тот же баланс", text)


class LevelTests(unittest.TestCase):
    def cfg(self, **overrides: object) -> soax.Config:
        return soax.Config(base.config_document(Path("/nonexistent"), balance_enabled=True, **overrides))

    @staticmethod
    def data(usable: float, days: float | None) -> dict:
        data = soax.empty_balance()
        data.update(checked=1, usable=usable, runway={"days_left": days})
        return data

    def test_thresholds(self) -> None:
        cfg = self.cfg()
        cases = [((100, None), "ok"), ((100, 30), "ok"), ((100, 6.5), "low"), ((9, None), "low"),
                 ((100, 1.5), "critical"), ((1.5, None), "critical"), ((0.0, None), "empty"), ((0.004, 50), "empty")]
        for (usable, days), level in cases:
            with self.subTest(usable=usable, days=days):
                self.assertEqual(soax.balance_level(cfg, self.data(usable, days), None), level)
        self.assertEqual(soax.balance_level(cfg, soax.empty_balance(), "low"), "unknown")

    def test_zero_turns_the_credit_thresholds_off(self) -> None:
        cfg = self.cfg(balance_low_credits=0, balance_critical_credits=0)
        self.assertEqual(soax.balance_level(cfg, self.data(1.0, None), None), "ok")

    def test_recovery_needs_one_and_a_half_thresholds(self) -> None:
        cfg = self.cfg()
        self.assertEqual(soax.balance_level(cfg, self.data(100, 8), "low"), "low")
        self.assertEqual(soax.balance_level(cfg, self.data(100, 8), None), "ok")
        self.assertEqual(soax.balance_level(cfg, self.data(100, 10.5), "critical"), "ok")
        self.assertEqual(soax.balance_level(cfg, self.data(12, None), "empty"), "low")
        self.assertEqual(soax.balance_level(cfg, self.data(15, None), "low"), "ok")


# --- Сообщения в Telegram ---


class NoticeTests(BalanceCase):
    def setUp(self) -> None:
        super().setUp()
        # Уровень задают только кредиты: сроки здесь не важны.
        self.cfg = self.balance_config(balance_low_days=0, balance_critical_days=0)

    def test_one_episode_from_low_to_refill(self) -> None:
        self.set_credits(8.0)
        self.start()
        self.assertEqual(len(self.sent), 1)
        self.assertTrue(self.sent[0].startswith("AWG ENTRY: баланс SOAX на исходе\n"), self.sent[0])
        self.tick(3600)
        self.tick(30)
        self.assertEqual(len(self.sent), 1, "повтора в течение суток нет")
        self.tick(DAY - 3630)
        self.assertEqual(len(self.sent), 2)
        self.assertTrue(self.sent[1].startswith("AWG ENTRY: напоминание - баланс SOAX на исходе\n"))
        self.set_credits(1.5)
        self.tick(3600)
        self.assertEqual(len(self.sent), 3)
        self.assertTrue(self.sent[2].startswith("AWG ENTRY: баланс SOAX почти исчерпан\n"))
        # Вниз, но не до «в порядке», и снова вверх в пределах эпизода - тишина.
        self.set_credits(5.0)
        self.tick(3600)
        self.set_credits(1.5)
        self.tick(3600)
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(self.data()["alert"]["episode_level"], "critical")
        self.set_credits(100.0)
        self.tick(3600)
        self.assertEqual(len(self.sent), 4)
        self.assertTrue(self.sent[3].startswith("AWG ENTRY: баланс SOAX пополнен\nОстаток кредитов: 100.0"), self.sent[3])
        self.assertEqual(len(self.sent[3].splitlines()), 2)
        self.assertIsNone(self.data()["alert"]["episode_level"])
        self.tick(3600)
        self.tick(DAY)
        self.assertEqual(len(self.sent), 4)

    def test_empty_and_its_reminder(self) -> None:
        self.set_credits(0.0)
        self.start()
        self.assertTrue(self.sent[0].startswith("AWG ENTRY: кредиты SOAX кончились\n"))
        self.assertIn("SOAX остановил пакеты аккаунта; RU-прокси работает напрямую с ENTRY.", self.sent[0])
        self.tick(DAY)
        self.assertTrue(self.sent[1].startswith("AWG ENTRY: напоминание - кредиты SOAX всё ещё не пополнены\n"))

    def test_recovery_without_a_refill_is_worded_so(self) -> None:
        data = soax.empty_balance()
        data["alert"].update(episode_level="low", since=100)
        self.assertEqual(soax.notice_title(data, "recover", "ok"), "баланс SOAX больше не на исходе")
        data["topped_up_at"] = 50
        self.assertEqual(soax.notice_title(data, "recover", "ok"), "баланс SOAX больше не на исходе")
        data["topped_up_at"] = 150
        self.assertEqual(soax.notice_title(data, "recover", "ok"), "баланс SOAX пополнен")

    def test_unknown_balance_is_silent(self) -> None:
        self.fake.account_scope = False
        self.start()
        self.tick(DAY)
        self.assertEqual(self.sent, [])
        self.assertEqual(self.data()["level"], "unknown")

    def test_failed_refresh_keeps_figures_and_stays_silent(self) -> None:
        self.set_credits(8.0)
        self.start()
        self.fake.credit_errors = [(500, {"detail": "internal"})]
        self.set_credits(1.0)
        self.tick(DAY)
        data = self.data()
        self.assertEqual((data["usable"], data["error"]["kind"]), (8.0, "api"))
        self.assertEqual(len(self.sent), 1, "при неудачном обновлении - ни напоминания, ни подъёма")
        self.assertEqual(data["next_at"], self.t + soax.BALANCE_ERROR_RETRY)

    def test_failed_send_is_retried_after_ten_minutes_with_fresh_figures(self) -> None:
        for code in (1, 3):
            with self.subTest(code=code):
                self.setUp()
                self.notify_code = code
                self.set_credits(8.0)
                self.start()
                self.assertEqual(len(self.sent), 1)
                pending = self.data()["alert"]["pending"]
                self.assertEqual(pending, {"kind": "enter", "retry_at": self.t + 600})
                self.assertIsNone(self.data()["alert"]["episode_level"])
                self.tick(300)
                self.assertEqual(len(self.sent), 1, "до 10 минут не повторяется")
                self.notify_code = 0
                self.set_credits(7.0)
                # Свежие цифры: обновление по сроку раньше повтора.
                balance = self.data()
                balance["next_at"] = 0
                soax.write_balance(self.cfg, balance)
                self.tick(300)
                self.assertEqual(len(self.sent), 2)
                self.assertIn("Остаток кредитов на аккаунте SOAX (общий для всех пакетов): 7.0.", self.sent[1])
                alert = self.data()["alert"]
                self.assertEqual((alert["episode_level"], alert["pending"]), ("low", None))
                self.tick(30)
                self.assertEqual(len(self.sent), 2)

    def test_pending_notice_is_dropped_when_the_balance_recovers(self) -> None:
        self.notify_code = 1
        self.set_credits(8.0)
        self.start()
        self.notify_code = 0
        self.set_credits(100.0)
        balance = self.data()
        balance["next_at"] = 0
        soax.write_balance(self.cfg, balance)
        self.tick(700)
        self.assertEqual(len(self.sent), 1, "о низком остатке после пополнения не сообщается")
        self.assertIsNone(self.data()["alert"]["pending"])

    def test_without_telegram_the_episode_is_still_kept(self) -> None:
        self.cfg = self.balance_config(balance_notify_command=[], balance_telegram="off",
                                       balance_low_days=0, balance_critical_days=0)
        self.set_credits(8.0)
        self.start()
        self.tick(DAY)
        self.assertEqual(self.sent, [])
        alert = self.data()["alert"]
        self.assertEqual(alert["episode_level"], "low")
        self.assertIs(alert["last"]["sent"], False)
        rows = dict((label, value) for label, value, _ in soax.balance_rows(self.cfg, self.data(), self.t))
        self.assertEqual(rows["Telegram"], "с этого каскада не сообщает (entry_soax_auto_balance_notify)")

    def test_notices_survive_a_reboot(self) -> None:
        self.set_credits(8.0)
        self.start()
        for _ in range(3):
            shutil.rmtree(self.dir / "run")
            self.tick(3600)
        self.assertEqual(len(self.sent), 1)


# --- Право account:read, порядок и лимит обращений ---


class ScopeTests(BalanceCase):
    def test_key_without_account_read(self) -> None:
        self.fake.scopes = [scope for scope in self.fake.scopes if scope != "account:read"]
        state = self.start()
        self.assertIs(state["api_ok"], True)
        self.assertIsNone(state["error_kind"])
        self.assertIsNotNone(state["session"])
        self.assertEqual(self.fake.account_requests(), [], "право известно - запроса с 403 нет")
        data = self.data()
        self.assertEqual(data["error"]["kind"], "scope")
        self.assertEqual(data["next_at"], self.t + DAY)
        rows = dict((label, value) for label, value, _ in soax.balance_rows(self.cfg, data, self.t))
        self.assertEqual(rows["Баланс аккаунта"], "неизвестен: у ключа нет права account:read")
        level, _check, _value, hint = soax.balance_summary(self.cfg, data, self.t)
        self.assertEqual(level, "INFO")
        self.assertIn("kalimera-deploy --resume --enable-soax-auto", hint)
        before = len(self.fake.made("GET", "/api-keys/me"))
        self.tick(3600)
        self.assertEqual(len(self.fake.made("GET", "/api-keys/me")), before, "следующая попытка - через сутки")
        self.tick(DAY)
        self.assertEqual(len(self.fake.made("GET", "/api-keys/me")), before + 1)

    def test_new_key_is_read_at_once(self) -> None:
        self.fake.scopes = [scope for scope in self.fake.scopes if scope != "account:read"]
        self.start()
        self.fake.scopes.append("account:read")
        balance = self.data()
        balance["key_tag"] = "0" * 16
        soax.write_balance(self.cfg, balance)
        self.tick(30)
        data = self.data()
        self.assertIsNone(data["error"])
        self.assertEqual(data["usable"], 120.0)
        self.assertEqual(data["key_tag"], self.api().key_tag())

    def test_forbidden_answer_is_a_scope_error(self) -> None:
        self.fake.account_scope = False
        state = self.start()
        self.assertEqual((state["api_ok"], state["error_kind"]), (True, None))
        data = self.data()
        self.assertEqual(data["error"]["kind"], "scope")
        self.assertIn("account:read", data["error"]["text"])
        self.assertEqual(data["next_at"], self.t + DAY)

    def test_balance_never_changes_the_session_summary(self) -> None:
        self.set_credits(0.0)
        self.start()
        self.assertEqual(self.data()["level"], "empty")
        report = self.run_main(["status", "--report"]).strip().split("\x1f")
        self.assertEqual(report[0], "OK")
        self.assertNotIn("баланс", report[1])


class BudgetTests(BalanceCase):
    def test_no_balance_calls_without_four_free_calls(self) -> None:
        self.cycle(self.now)
        self.tick(30, max_calls=4)
        self.assertEqual(self.fake.account_requests(), [])
        self.assertFalse((self.dir / "lib" / "balance.json").exists())
        self.tick(30)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), 1)

    def test_tick_with_a_session_action_defers_the_balance(self) -> None:
        state = self.cycle(self.now)
        self.assertEqual(state["last_action"]["kind"], "create")
        self.assertEqual(self.fake.account_requests(), [])
        self.tick(30)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), 1)

    def test_long_tick_defers_the_balance(self) -> None:
        self.cycle(self.now)
        with mock.patch.object(soax, "clock", side_effect=[0.0, 61.0]):
            self.tick(30)
        self.assertEqual(self.fake.account_requests(), [])

    def test_credit_answer_forces_a_refresh(self) -> None:
        self.start()
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), 1)
        state = {"package": {"at": self.t + 30, "reason": "Package has no credits"}, "error_kind": "package"}
        soax.maybe_balance(self.cfg, self.api(), state, self.t + 30)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), 2, "раньше часа - из-за ответа о кредитах")
        state["package"]["at"] = self.t + 60
        soax.maybe_balance(self.cfg, self.api(), state, self.t + 60)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), 2, "не чаще раза в 10 минут")

    def test_network_and_key_errors_skip_the_balance(self) -> None:
        for kind in ("network", "key"):
            soax.maybe_balance(self.cfg, self.api(), {"error_kind": kind}, self.now)
        self.assertEqual(self.fake.account_requests(), [])

    def test_subscription_and_analytics_are_read_rarely(self) -> None:
        self.start()
        for path in ("/account", "/account/subscription"):
            self.assertEqual(len(self.fake.made("GET", path)), 1)
        self.tick(3600)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), 2)
        self.assertEqual(len(self.fake.made("GET", "/account/subscription")), 1)
        self.assertEqual(len(self.fake.made("GET", "/api-keys/me")), 1)
        summaries = [item for item in self.fake.made("POST", "/proxy/analytics/summary")
                     if soax.parse_time(item[3]["to_date"]) - soax.parse_time(item[3]["from_date"]) > 2 * DAY]
        self.assertEqual(len(summaries), 1, "аналитика за 7 суток - раз в 6 часов")
        self.fake.subscription = None
        self.tick(DAY)
        data = self.data()
        self.assertEqual(data["subscription"]["error"], "подписки нет")
        self.assertEqual(data["account"]["status"], "active")

class HardeningTests(BalanceCase):
    """Сбои, найденные проверкой: медленный API, странные ответы, испорченный файл."""

    def setUp(self) -> None:
        super().setUp()
        self.cfg = self.balance_config(balance_low_days=0, balance_critical_days=0)

    def due(self, **changes: object) -> None:
        """Сделать обновление баланса положенным в ближайшей проверке."""
        data = self.data()
        data["next_at"] = 0
        data.update(changes)
        soax.write_balance(self.cfg, data)

    def test_slow_api_keeps_the_tick_under_the_systemd_limit(self) -> None:
        unit = (ROLE / "templates" / "kalimera-soax-auto.service.j2").read_text(encoding="utf-8")
        self.assertIn(f"TimeoutStartSec={soax.TICK_TIMEOUT}\n", unit)
        self.set_credits(8.0)
        self.notify_code = 1
        self.start()
        self.sent.clear()
        self.timeouts.clear()
        self.notify_code = 0
        # Сессия заняла 59 с, каждое обращение к SOAX идёт 15 с (API_TIMEOUT), всё
        # положено: права ключа, кредиты, аккаунт, подписка, аналитика и сообщение.
        self.due(key=None, account=None, subscription=None, package_burn=None, bootstrap=None,
                 alert=soax.empty_alert())
        now = [59.0]
        transport = self.fake.transport

        def slow(method, url, headers, data, timeout):
            now[0] += timeout
            return transport(method, url, headers, data, timeout)

        self.fake.transport = slow
        before = len(self.fake.requests)
        with mock.patch.object(soax, "clock", side_effect=lambda: now[0]):
            soax.maybe_balance(self.cfg, self.api(), soax.read_state(self.cfg), self.t + 3600, started=0.0)
        self.assertLessEqual(now[0], soax.BALANCE_DEADLINE)
        self.assertLess(now[0], soax.TICK_TIMEOUT - 10, "запас до TimeoutStartSec")
        self.assertEqual(len(self.fake.requests) - before, 3, "права, кредиты, аккаунт; подписка не успела бы")
        data = self.data()
        self.assertIsNone(data["error"], "нехватка времени - не ошибка")
        self.assertEqual((data["usable"], data["level"], data["next_at"]), (8.0, "low", self.t + 3600))
        self.assertEqual(self.sent, [], "на отправку не хватает времени")
        self.assertIsNone(data["alert"]["pending"])
        # Следующая проверка дочитывает сведения и отправляет сообщение.
        now[0] = 0.0
        with mock.patch.object(soax, "clock", side_effect=lambda: now[0]):
            soax.maybe_balance(self.cfg, self.api(), soax.read_state(self.cfg), self.t + 3630, started=0.0)
        data = self.data()
        self.assertEqual(data["subscription"]["plan"], "Starter")
        self.assertEqual(data["next_at"], self.t + 3630 + self.cfg.balance_interval)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.timeouts, [soax.NOTIFY_TIMEOUT])
        self.assertLessEqual(now[0], soax.BALANCE_DEADLINE)

    def test_out_of_time_before_the_credits_keeps_the_old_figures(self) -> None:
        self.set_credits(8.0)
        self.start()
        self.set_credits(1.0)
        self.due(key=None)
        # Шаг начат на 59-й секунде, права ключа читались 40 с: кредиты (до 15 с) не успеют к сроку.
        now = [59.0]
        transport = self.fake.transport

        def slow(method, url, headers, data, timeout):
            now[0] += 40
            return transport(method, url, headers, data, timeout)

        self.fake.transport = slow
        before = len(self.fake.requests)
        with mock.patch.object(soax, "clock", side_effect=lambda: now[0]):
            soax.maybe_balance(self.cfg, self.api(), soax.read_state(self.cfg), self.t + 60, started=0.0)
        self.assertEqual(now[0], 99.0)
        self.assertEqual(len(self.fake.requests) - before, 1, "права ключа - да, кредиты уже не успеют")
        data = self.data()
        self.assertEqual((data["usable"], data["level"], data["error"]), (8.0, "low", None))
        self.assertEqual(data["next_at"], self.t + 60, "продолжение в следующей проверке")

    def test_rate_limit_pause_is_not_taken_past_the_deadline(self) -> None:
        api = self.api()
        api.deadline = 105.0
        self.fake.throttle = 1
        with mock.patch.object(soax, "clock", return_value=90.0):
            with self.assertRaises(soax.ApiDeadlineError):
                api.key_info()
        self.assertEqual(self.sleeps, [], "пауза 3 с и ещё одно обращение не успели бы")
        self.assertTrue(api.rate_limited)
        api.deadline = None
        self.fake.throttle = 1
        api.key_info()
        self.assertEqual(self.sleeps, [3.0])

    def test_notice_waits_when_too_little_time_is_left(self) -> None:
        self.set_credits(8.0)
        self.notify_code = 1
        self.start()
        self.sent.clear()
        self.timeouts.clear()
        self.notify_code = 0
        self.due(alert=soax.empty_alert())
        with mock.patch.object(soax, "clock", return_value=soax.BALANCE_DEADLINE - soax.NOTIFY_MIN_TIME + 1):
            soax.maybe_balance(self.cfg, self.api(), soax.read_state(self.cfg), self.t + 60, started=0.0)
        self.assertEqual(self.sent, [])
        self.assertIsNone(self.data()["alert"]["pending"], "сообщение не начиналось - повтор не откладывается")
        with mock.patch.object(soax, "clock", return_value=soax.BALANCE_DEADLINE - soax.NOTIFY_MIN_TIME - 1):
            soax.maybe_balance(self.cfg, self.api(), soax.read_state(self.cfg), self.t + 90, started=0.0)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.timeouts, [soax.NOTIFY_MIN_TIME + 1], "не дольше, чем осталось до срока")

    def test_notify_timeout_outlasts_the_monitor(self) -> None:
        monitor = (ROOT / "roles" / "operations" / "templates" / "telegram-monitor.sh.j2").read_text(encoding="utf-8")
        body = monitor[monitor.index("send_message() {"):]
        body = body[:body.index("\n}\n")]
        # Срок отправки - переменная: вызывающая программа может его укоротить
        # (KALIMERA_NOTIFY_MAX_TIME), а без неё действует значение по умолчанию.
        self.assertEqual(body.count('--max-time "$SEND_MAX_TIME"'), 1, body)
        limits = [int(value) for value in re.findall(r"KALIMERA_NOTIFY_MAX_TIME:-(\d+)", monitor)]
        self.assertEqual(len(limits), 1, monitor)
        self.assertGreater(soax.NOTIFY_MIN_TIME, limits[0])
        self.assertGreaterEqual(soax.NOTIFY_TIMEOUT, soax.NOTIFY_MIN_TIME)
        self.set_credits(8.0)
        self.start()
        self.assertEqual(self.timeouts, [soax.NOTIFY_TIMEOUT])

    def test_unreadable_credit_answer_keeps_figures_and_level(self) -> None:
        for raw in ([{"id": "blk-1", "balance": "много", "initial_balance": 100}],
                    [{"id": "blk-1", "balance": None}], ["blk-1"],
                    [block("blk-1", 50.0), {"id": "blk-2", "balance": True}]):
            with self.subTest(raw=raw):
                self.setUp()
                self.set_credits(120.0)
                self.start()
                self.fake.blocks = raw
                self.due()
                self.tick(3600)
                data = self.data()
                self.assertEqual((data["usable"], data["level"]), (120.0, "ok"), "не «кончились»")
                self.assertEqual(data["error"], {"kind": "api", "text": soax.BLOCK_UNREADABLE, "at": self.t})
                self.assertEqual(data["next_at"], self.t + soax.BALANCE_ERROR_RETRY)
                self.assertEqual(self.sent, [])
                self.assertEqual(soax.balance_summary(self.cfg, data, self.t)[0], "OK")

    def test_numeric_strings_and_missing_initial_are_read(self) -> None:
        self.fake.blocks = [{"id": "blk-1", "initial_balance": "100.0", "balance": "120.0",
                             "effective_date": None, "expiry_date": None, "status": "active"},
                            {"id": "blk-2", "initial_balance": None, "balance": 30.0, "status": "active"}]
        self.start()
        data = self.data()
        self.assertEqual((data["usable"], data["level"], data["error"]), (150.0, "ok", None))
        self.assertEqual(self.sent, [])

    def test_credit_refusal_reads_the_balance_despite_a_key_error(self) -> None:
        self.start()
        self.sent.clear()
        self.set_credits(0.0)
        state = soax.read_state(self.cfg)
        state["error_kind"] = "key"
        state["last_error"] = {"at": self.t + 60, "text": "API SOAX ответил 403: PACKAGE_NO_CREDITS"}
        soax.maybe_balance(self.cfg, self.api(), state, self.t + 60)
        self.assertEqual(self.data()["level"], "empty")
        self.assertEqual(len(self.sent), 1)
        self.assertTrue(self.sent[0].startswith("AWG ENTRY: кредиты SOAX кончились\n"), self.sent[0])
        credits_read = len(self.fake.made("GET", "/account/credits"))
        state["last_error"]["at"] = self.t + 120
        soax.maybe_balance(self.cfg, self.api(), state, self.t + 120)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), credits_read, "не чаще раза в 10 минут")
        # Обычный сбой ключа или сети без слова о кредитах баланс по-прежнему пропускает.
        for kind, text in (("network", "нет связи с API SOAX: URLError"), ("key", "API SOAX ответил 401: bad key")):
            state = {"error_kind": kind, "last_error": {"at": self.t + 2000, "text": text}}
            soax.maybe_balance(self.cfg, self.api(), state, self.t + 2000)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), credits_read)

    def test_rate_limited_tick_skips_the_balance(self) -> None:
        self.start()
        self.due()
        credits_read = len(self.fake.made("GET", "/account/credits"))
        self.fake.throttle = 1
        self.tick(30)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), credits_read, "после 429 - не в этой проверке")
        self.tick(30)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), credits_read + 1)

    def test_temporary_detail_errors_are_retried_in_ten_minutes(self) -> None:
        self.fake.detail_errors["/account/subscription"] = (503, {"detail": "unavailable"})
        self.start()
        data = self.data()
        self.assertEqual(data["subscription"]["retry_at"], self.t + soax.BALANCE_ERROR_RETRY)
        self.assertEqual(data["next_at"], self.t + soax.BALANCE_ERROR_RETRY)
        self.assertIsNone(data["error"], "кредиты прочитаны")
        del self.fake.detail_errors["/account/subscription"]
        self.tick(soax.BALANCE_ERROR_RETRY)
        data = self.data()
        self.assertEqual(data["subscription"]["plan"], "Starter")
        self.assertEqual(data["next_at"], self.t + self.cfg.balance_interval)
        # Сбой при плановом чтении: прежние сведения остаются, повтор через 10 минут.
        self.fake.detail_errors["/account"] = (429, {"error": "Rate limit exceeded"})
        self.tick(DAY)
        data = self.data()
        self.assertEqual(data["account"]["status"], "active")
        self.assertEqual(data["next_at"], self.t + soax.BALANCE_ERROR_RETRY)
        del self.fake.detail_errors["/account"]
        self.tick(soax.BALANCE_ERROR_RETRY)
        self.assertEqual(self.data()["account"]["at"], self.t)
        # 403 и 404 - долгий перерыв, как раньше.
        self.fake.detail_errors["/account/subscription"] = (404, {"detail": "Subscription not found"})
        self.tick(DAY)
        data = self.data()
        self.assertEqual(data["subscription"], {"at": self.t, "error": "подписки нет"})
        self.assertEqual(data["next_at"], self.t + self.cfg.balance_interval)
        reads = len(self.fake.made("GET", "/account/subscription"))
        self.tick(self.cfg.balance_interval)
        self.assertEqual(len(self.fake.made("GET", "/account/subscription")), reads)

    def test_stale_or_unreadable_balance_is_not_shown_as_current(self) -> None:
        self.set_credits(8.0)
        self.start()
        data = self.data()
        checked = data["checked"]
        later = checked + 3 * self.cfg.balance_interval + 1
        level, check, value, hint = soax.balance_summary(self.cfg, data, later)
        self.assertEqual((level, check, hint), ("WARN", "баланс SOAX: сведения устарели", "soax-auto balance --refresh"))
        self.assertTrue(value.startswith("последнее известное (3 ч назад): на исходе, 8.0 кредита, хватит "), value)
        # Прежний «в порядке», но старый - сведение, а не OK.
        self.set_credits(120.0)
        self.due()
        self.tick(3600)
        data = self.data()
        level, check, value, _ = soax.balance_summary(self.cfg, data, data["checked"] + 4 * self.cfg.balance_interval)
        self.assertEqual((level, check), ("INFO", "баланс SOAX: сведения устарели"))
        self.assertIn("в порядке, 120.0 кредита", value)
        # Новый ключ без права account:read: цифры больше не обновятся.
        self.set_credits(8.0)
        self.due()
        self.tick(3600)
        self.fake.scopes.remove("account:read")
        self.due(key_tag="0" * 16)
        self.tick(60)
        data = self.data()
        self.assertEqual(data["error"]["kind"], "scope")
        level, check, value, hint = soax.balance_summary(self.cfg, data, self.t)
        self.assertEqual((level, check), ("WARN", "баланс SOAX: неизвестен, у ключа нет права account:read"))
        self.assertTrue(value.startswith("последнее известное (60 с назад): на исходе, 8.0 кредита"), value)
        self.assertEqual(hint, soax.BALANCE_SCOPE_HINT)
        # Строка отчёта: те же четыре поля через US и то же начало для kalimera и cascade-check.
        fields = self.run_main(["balance", "--report"]).rstrip("\n").split("\x1f")
        self.assertEqual(len(fields), 4)
        self.assertTrue(fields[1].startswith("баланс SOAX: "))

    def test_corrupt_balance_file_reads_as_unknown(self) -> None:
        self.set_credits(8.0)
        self.start()
        good = self.data()
        for changes in ({"blocks": ["oops"]}, {"usable": "8"}, {"runway": {"days_left": "5"}},
                        {"rate": {"per_day": None}}, {"checked": "вчера"}, {"samples": "x", "burned_total": None},
                        {"level": "panic"}):
            with self.subTest(changes=changes):
                soax.write_balance(self.cfg, {**good, **changes})
                data = self.data()
                self.assertEqual((data["checked"], data["level"], data["blocks"]), (None, "unknown", []))
                self.assertEqual(soax.balance_summary(self.cfg, data, self.t)[:2], ("INFO", "баланс SOAX: неизвестен"))
                self.assertEqual(data["alert"]["episode_level"], "low", "о чём сообщено - помнится")
                self.assertIn("Баланс аккаунта: неизвестен", "\n".join(soax.status_lines(self.cfg, soax.read_state(self.cfg), self.t)))
        # Испорченные остальные записи не трогают цифр и экранов.
        soax.write_balance(self.cfg, {**good, "alert": "x", "error": "boom", "key": {"scopes": "x"},
                                      "subscription": {"at": 1, "plan": 5}, "account": [],
                                      "package_burn": {"at": 1, "per_day": "много"}, "next_at": "скоро"})
        data = self.data()
        self.assertEqual((data["usable"], data["level"]), (8.0, "low"))
        self.assertEqual((data["alert"], data["error"], data["key"], data["subscription"], data["account"],
                          data["package_burn"], data["next_at"]), (soax.empty_alert(), None, None, None, None, None, 0))
        for argv in (["status"], ["balance"], ["balance", "--report"], ["status", "--json"]):
            for style in ("plain", "fancy"):
                with self.subTest(argv=argv, style=style):
                    self.assertTrue(self.run_main(argv, style=style).strip())
        # Файл не того вида целиком - как если бы его не было; проверка его переписывает.
        (self.dir / "lib" / "balance.json").write_text('["oops"]', encoding="utf-8")
        self.assertEqual(self.data()["level"], "unknown")
        soax.write_balance(self.cfg, {**good, "blocks": ["oops"], "next_at": 0})
        self.tick(30)
        data = self.data()
        self.assertEqual((data["usable"], data["level"], data["error"]), (8.0, "low", None))

    def test_permanent_detail_errors_wait_their_own_term(self) -> None:
        # 400, 401 и прочие 4xx сами не пройдут: кредиты из-за них не читаются каждые 10 минут.
        for status, body in ((400, {"detail": "unsupported field"}), (401, {"detail": "Invalid API key"}),
                             (422, {"detail": [{"loc": ["query", "x"], "msg": "bad"}]})):
            with self.subTest(status=status):
                self.setUp()
                self.start()
                self.fake.detail_errors["/account"] = (status, body)
                self.due(account=None)
                self.fake.requests.clear()
                for _ in range(36):  # 6 часов проверок раз в 10 минут
                    self.tick(600)
                self.assertEqual(len(self.fake.made("GET", "/account")), 1, "аккаунт - снова через сутки")
                self.assertEqual(len(self.fake.made("GET", "/account/credits")), 6, "кредиты - раз в час, как положено")
                data = self.data()
                self.assertIn(f"ответил {status}", data["account"]["error"])
                self.assertNotIn("retry_at", data["account"])
                self.assertEqual(data["next_at"], self.t - 600 * (36 - 31) + self.cfg.balance_interval)

    def test_malformed_analytics_answer_waits_its_own_term(self) -> None:
        self.start()
        route = self.fake.route

        def drifted(method, path, query, body):
            # SOAX переименовал поле расхода: ответ 200, но не того вида.
            if method == "POST" and path == "/proxy/analytics/summary":
                if soax.parse_time(body["to_date"]) - soax.parse_time(body["from_date"]) > 2 * DAY:
                    return 200, {"selected_period": {"traffic_gb": 0.4, "credits": "7.0"}}
            return route(method, path, query, body)

        self.fake.route = drifted
        self.due(package_burn=None)
        self.fake.requests.clear()
        for _ in range(12):  # 2 часа проверок раз в 10 минут
            self.tick(600)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), 2)
        burn = self.data()["package_burn"]
        self.assertEqual(burn["error"], "API SOAX ответил 200: в ответе нет расхода кредитов пакета")
        self.assertNotIn("retry_at", burn)

    def test_only_passing_detail_errors_are_retried_soon(self) -> None:
        for status in (0, 408, 429, 500, 502, 503, 599):
            self.assertTrue(soax.detail_error_passes(soax.ApiError(status, "x")), status)
        for status in (200, 400, 401, 404, 409, 422, 600):
            self.assertFalse(soax.detail_error_passes(soax.ApiError(status, "x")), status)
        # Ответ не JSON (страница обслуживания) может пройти сам; JSON без нужных полей - нет.
        self.assertTrue(soax.detail_error_passes(soax.ApiNotJson(200, "ответ не в формате JSON")))

    def test_timeout_and_maintenance_page_are_retried_soon(self) -> None:
        # Round-2 B2: 408 и ответ 200 не в формате JSON (страница обслуживания CDN)
        # проходят сами: повтор через 10 минут, а не через сутки без строки подписки.
        transport = self.fake.transport

        def maintenance(method, url, headers, data, timeout):
            if url.endswith("/account/subscription"):
                self.fake.requests.append((method, "/account/subscription", {}, None))
                return 200, {"content-type": "text/html"}, b"<html><body>Maintenance</body></html>"
            return transport(method, url, headers, data, timeout)

        self.fake.transport = maintenance
        self.start()
        data = self.data()
        self.assertEqual(data["subscription"]["retry_at"], self.t + soax.BALANCE_ERROR_RETRY)
        self.assertIn("не в формате JSON", data["subscription"]["error"])
        self.assertEqual(data["next_at"], self.t + soax.BALANCE_ERROR_RETRY)
        self.assertIsNone(data["error"], "кредиты прочитаны")
        self.fake.transport = transport
        self.fake.detail_errors["/account"] = (408, {"detail": "Request Timeout"})
        self.due(account=None)
        self.tick(soax.BALANCE_ERROR_RETRY)
        data = self.data()
        self.assertEqual(data["account"]["retry_at"], self.t + soax.BALANCE_ERROR_RETRY)
        self.assertEqual(data["subscription"]["plan"], "Starter", "подписка прочитана снова через 10 минут")
        self.assertEqual(data["next_at"], self.t + soax.BALANCE_ERROR_RETRY)
        del self.fake.detail_errors["/account"]
        self.tick(soax.BALANCE_ERROR_RETRY)
        data = self.data()
        self.assertEqual((data["account"]["status"], data["next_at"]),
                         ("active", self.t + self.cfg.balance_interval))

    def test_out_of_range_times_read_as_absent(self) -> None:
        self.set_credits(8.0)
        self.start()
        good = self.data()
        way = dict(good["runway"] or {"days_left": None, "runs_out_at": None, "expiring": None})
        for bad in (10**20, soax.TIME_LIMIT, -1):
            cases = {
                "runway.runs_out_at": {"runway": {**way, "days_left": 5.0, "runs_out_at": bad}},
                "runway.expiring.at": {"runway": {**way, "expiring": {"amount": 1.0, "lost": None, "at": bad}}},
                "checked": {"checked": bad},
                "topped_up_at": {"topped_up_at": bad},
                "blocks.expiry": {"blocks": [{**good["blocks"][0], "expiry": bad}]},
                "samples": {"samples": [[bad, 1.0]]},
                "alert.last.at": {"alert": {**good["alert"], "last": {
                    "kind": "enter", "level": "low", "at": bad, "title": "x", "sent": True}}},
                "alert.pending.retry_at": {"alert": {**good["alert"], "pending": {"kind": "enter", "retry_at": bad}}},
                "alert.since": {"alert": {**good["alert"], "since": bad}},
                "subscription.period_end": {"subscription": {**good["subscription"], "period_end": bad}},
                "key.at": {"key": {**good["key"], "at": bad}},
                "error.at": {"error": {"kind": "api", "text": "x", "at": bad}},
                "account.at": {"account": {**good["account"], "at": bad}},
                "next_at": {"next_at": bad},
                "forced_at": {"forced_at": bad},
            }
            for name, changes in cases.items():
                with self.subTest(bad=bad, field=name):
                    soax.write_balance(self.cfg, {**good, **changes})
                    data = self.data()
                    self.assertNotIn(bad, list(ints(data)), "время вне пределов - как отсутствующее")
                    soax.balance_summary(self.cfg, data, self.t)
                    soax.balance_rows(self.cfg, data, self.t)
                    soax.status_lines(self.cfg, soax.read_state(self.cfg), self.t)
                    for argv in (["status"], ["balance"], ["balance", "--report"], ["status", "--json"]):
                        for style in ("plain", "fancy"):
                            self.assertTrue(self.run_main(argv, style=style).strip(), (argv, style))
        # Экраны не падают и на том, что проверку вида обошло.
        self.assertEqual((soax.format_time(10**20), soax.day_stamp(10**20), soax.day_stamp("вчера")),
                         ("время неизвестно", "дата неизвестна", "дата неизвестна"))
        self.assertEqual(soax.format_time(0), "01-01 00:00 UTC")

    def test_tick_repairs_the_alert_and_far_retry_does_not_block_telegram(self) -> None:
        self.set_credits(8.0)
        self.start()
        self.sent.clear()
        good = self.data()
        path = self.dir / "lib" / "balance.json"
        # Огромный срок повтора: проверка переписывает файл, хоть баланс ещё не положено обновлять.
        soax.write_balance(self.cfg, {**good, "alert": {**good["alert"], "pending": {"kind": "enter", "retry_at": 10**20}}})
        self.tick(30)
        raw = json.loads(path.read_text(encoding="utf-8"))
        self.assertNotIn(10**20, list(ints(raw)))
        self.assertIsNone(raw["alert"]["pending"])
        # Срок в пределах, но дальше 10 минут вперёд (часы переводили назад): сообщение не держит.
        alert = {**good["alert"], "episode_level": None, "pending": {"kind": "enter", "retry_at": self.t + 30 * DAY}}
        soax.write_balance(self.cfg, {**self.data(), "alert": alert})
        self.tick(30)
        self.assertEqual(len(self.sent), 2, "файл без alert - эпизод заново; затем дальний срок повтора")
        self.assertIsNone(self.data()["alert"]["pending"])
        # Дальний срок обновления тоже не откладывает его навсегда.
        reads = len(self.fake.made("GET", "/account/credits"))
        soax.write_balance(self.cfg, {**self.data(), "next_at": self.t + 30 * DAY})
        self.tick(30)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), reads + 1)
        self.assertEqual(self.data()["next_at"], self.t + self.cfg.balance_interval)
        # И отметка принудительного обновления из будущего не глушит ответ SOAX о кредитах.
        soax.write_balance(self.cfg, {**self.data(), "forced_at": self.t + DAY})
        state = {"package": {"at": self.t + 30, "reason": "Package has no credits"}, "error_kind": "package"}
        soax.maybe_balance(self.cfg, self.api(), state, self.t + 30)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), reads + 2)


class FutureStampTests(BalanceCase):
    """Round-2 B3: отметка «сделано тогда-то» впереди часов ничего не держит."""

    due = HardeningTests.due

    def setUp(self) -> None:
        super().setUp()
        self.cfg = self.balance_config(balance_low_days=0, balance_critical_days=0, balance_low_credits=10)

    def test_future_notified_at_does_not_stop_reminders(self) -> None:
        self.set_credits(8.0)
        self.start()
        self.assertEqual(len(self.sent), 1, "сообщение о начале эпизода")
        self.sent.clear()
        # Чуть впереди (в пределах запаса) - как обычно: напоминания ещё рано.
        data = self.data()
        data["alert"]["notified_at"] = self.t + soax.BALANCE_FUTURE_MARGIN
        soax.write_balance(self.cfg, data)
        self.tick(3600)
        self.assertEqual(self.sent, [])
        # Сообщение ушло, пока часы спешили на 300 дней: напоминания не замирают.
        data = self.data()
        data["alert"]["notified_at"] = self.t + 300 * DAY
        soax.write_balance(self.cfg, data)
        self.tick(3600)
        self.assertEqual(len(self.sent), 1)
        self.assertTrue(self.sent[0].startswith("AWG ENTRY: напоминание - баланс SOAX на исходе\n"), self.sent[0])
        self.assertEqual(self.data()["alert"]["notified_at"], self.t)
        self.tick(self.cfg.balance_remind_seconds)
        self.assertEqual(len(self.sent), 2, "и дальше - раз в срок")

    def test_future_detail_stamps_are_read_again(self) -> None:
        self.set_credits(80.0)
        self.start()
        data = self.data()
        data["account"] = {**data["account"], "at": self.t + 200 * DAY, "status": "suspended"}
        data["key"] = {**data["key"], "at": self.t + 200 * DAY}
        data["subscription"] = {"at": self.t, "error": "x", "retry_at": self.t + 30 * DAY}
        soax.write_balance(self.cfg, data)
        self.fake.requests.clear()
        for _ in range(12):  # 3 суток проверок раз в 6 часов
            self.tick(6 * 3600)
        self.assertGreaterEqual(len(self.fake.made("GET", "/account")), 1)
        self.assertGreaterEqual(len(self.fake.made("GET", "/api-keys/me")), 1)
        data = self.data()
        self.assertEqual(data["account"]["status"], "active", "старое «suspended» не держится")
        self.assertLessEqual(data["account"]["at"], self.t)
        self.assertLessEqual(data["key"]["at"], self.t)
        self.assertEqual(data["subscription"]["plan"], "Starter")
        # Чуть впереди (в пределах запаса) - свежие, как обычно.
        self.assertTrue(soax.is_fresh({"at": self.t + soax.BALANCE_FUTURE_MARGIN}, self.t, DAY))
        self.assertFalse(soax.is_fresh({"at": self.t + soax.BALANCE_FUTURE_MARGIN + 1}, self.t, DAY))
        self.assertTrue(soax.detail_fresh({"at": self.t, "retry_at": self.t + 600}, self.t, DAY))
        self.assertFalse(soax.detail_fresh({"at": self.t, "retry_at": self.t + 30 * DAY}, self.t, DAY))

    def test_future_checked_is_stale_when_refreshes_fail(self) -> None:
        self.set_credits(8.0)
        self.start()
        data = self.data()
        data["checked"] = self.t + 300 * DAY
        soax.write_balance(self.cfg, data)
        self.fake.credit_errors = [(503, {"detail": "unavailable"})] * 3
        self.due()
        self.tick(30)
        data = self.data()
        self.assertEqual((data["checked"], data["error"]["kind"]), (self.t - 30 + 300 * DAY, "api"))
        self.assertTrue(soax.balance_stale(self.cfg, data, self.t))
        self.assertEqual(soax.balance_summary(self.cfg, data, self.t)[1], "баланс SOAX: сведения устарели")
        self.assertIn("сведения устарели", soax.updated_row(self.cfg, data, self.t)[1])
        data["checked"] = self.t + soax.BALANCE_FUTURE_MARGIN
        self.assertFalse(soax.balance_stale(self.cfg, data, self.t))

    def test_future_top_up_or_episode_start_reads_as_absent(self) -> None:
        now = 1_800_000_000
        data = soax.empty_balance()
        data["alert"].update(episode_level="low", since=now - DAY)
        data["topped_up_at"] = now + 300 * DAY
        self.assertEqual(soax.notice_title(data, "recover", "ok", now), "баланс SOAX больше не на исходе")
        data["topped_up_at"] = now - 3600
        self.assertEqual(soax.notice_title(data, "recover", "ok", now), "баланс SOAX пополнен")
        data["alert"]["since"] = now + 300 * DAY
        self.assertEqual(soax.notice_title(data, "recover", "ok", now), "баланс SOAX пополнен")


class ShortHandler(http.server.BaseHTTPRequestHandler):
    """Content-Length 100, а соединение закрывается после 5 байт: IncompleteRead у клиента."""

    def do_GET(self) -> None:  # noqa: N802
        self.short()

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.short()

    def short(self) -> None:
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b'{"a":')
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def log_message(self, *args) -> None:
        pass


def short_server(case: unittest.TestCase) -> str:
    """Свой «API SOAX» на 127.0.0.1, который обрывает каждый ответ; закрывается в конце теста."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ShortHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def close() -> None:
        server.shutdown()
        server.server_close()

    case.addCleanup(close)
    return f"http://127.0.0.1:{server.server_address[1]}"


class BrokenAnswerTests(BalanceCase):
    """Round-2: оборванный или искажённый ответ HTTP - сбой связи (ApiError 0), а не сбой программы."""

    due = HardeningTests.due

    def test_http_exceptions_are_network_errors(self) -> None:
        for error in (http.client.IncompleteRead(b"{", 99), http.client.LineTooLong("header line"),
                      http.client.BadStatusLine("garbage"), http.client.UnknownProtocol("HTTP/9")):
            with self.subTest(error=type(error).__name__):
                def transport(*_args, error=error):
                    raise error
                api = soax.SoaxApi(base.BASE, base.KEY, base.PACKAGE, transport=transport, sleep=lambda _s: None)
                with self.assertRaises(soax.ApiError) as caught:
                    api.key_info()
                self.assertEqual(caught.exception.status, 0)
                self.assertIn(type(error).__name__, str(caught.exception))

    def test_truncated_detail_answer_keeps_the_credits_read_in_the_same_tick(self) -> None:
        self.set_credits(8.0)
        self.start()
        self.sent.clear()
        self.logs.clear()
        url = short_server(self)
        transport = self.fake.transport

        def truncating(method, address, headers, data, timeout):
            if address.endswith("/account"):
                # Настоящий urllib против сервера, который обрывает ответ.
                return soax.urllib_transport(method, url + "/v1/account", headers, data, timeout)
            return transport(method, address, headers, data, timeout)

        self.fake.transport = truncating
        self.set_credits(50.0)
        self.due(account=None)
        self.tick(3600)
        data = self.data()
        self.assertEqual((data["usable"], data["error"]), (50.0, None), "кредиты этой проверки остаются")
        self.assertIn("IncompleteRead", data["account"]["error"])
        self.assertEqual(data["account"]["retry_at"], self.t + soax.BALANCE_ERROR_RETRY)
        self.assertEqual(data["next_at"], self.t + soax.BALANCE_ERROR_RETRY, "повтор через 10 минут")
        self.assertEqual([line for line in self.logs if "IncompleteRead" in line or "сбой" in line], [],
                         "не сбой программы")
        self.fake.transport = transport
        self.tick(soax.BALANCE_ERROR_RETRY)
        self.assertEqual(self.data()["account"]["status"], "active")

    def test_truncated_session_answer_is_a_network_error(self) -> None:
        url = short_server(self)
        api = soax.SoaxApi(url, base.KEY, base.PACKAGE, timeout=2.0)
        state = soax.run_cycle(self.cfg, api, now=self.t, watch=base.OK_WATCH, probe=self.probe)
        self.assertEqual(state["error_kind"], "network")
        self.assertIs(state["api_ok"], False)
        self.assertIn("IncompleteRead", state["last_error"]["text"])
        saved = soax.read_state(self.cfg)
        self.assertEqual((saved["checked"], saved["api_checked"], saved["error_kind"]), (self.t, self.t, "network"))
        self.assertFalse((self.dir / "lib" / "balance.json").exists(), "сбой сети - шаг баланса пропущен")


def ints(value: object):
    """Все целые в записи balance.json, на любой глубине."""
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from ints(item)
    elif isinstance(value, list):
        for item in value:
            yield from ints(item)


class TrickleHandler(http.server.BaseHTTPRequestHandler):
    """Ответ по байту раз в 0,2 с: тайм-аут сокета (0,5 с) не срабатывает ни разу."""

    def do_GET(self) -> None:  # noqa: N802
        body = b"[" + b" " * 14 + b"]"
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            for byte in body:
                if self.server.stop.wait(0.2):
                    return
                self.wfile.write(bytes([byte]))
                self.wfile.flush()
        except OSError:
            pass

    def log_message(self, *args) -> None:
        pass


def trickle_server(case: unittest.TestCase) -> str:
    """Свой медленный «API SOAX» на 127.0.0.1; закрывается в конце теста."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TrickleHandler)
    server.daemon_threads = True
    server.stop = threading.Event()
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def close() -> None:
        server.stop.set()
        server.shutdown()
        server.server_close()

    case.addCleanup(close)
    return f"http://127.0.0.1:{server.server_address[1]}"


class DeadlineTests(BalanceCase):
    """Срок шага баланса - по часам, а не только проверка перед обращением."""

    due = HardeningTests.due

    def test_slow_answer_cannot_outlast_the_deadline(self) -> None:
        # Тайм-аут urllib - на каждую операцию с сокетом: тело по байту тянуло бы
        # обращение 3 с при тайм-ауте 0,5 с и сроке через 1 с.
        url = trickle_server(self)
        with mock.patch.object(soax, "clock", time.monotonic):
            api = soax.SoaxApi(url, base.KEY, base.PACKAGE, timeout=0.5)
            begin = time.monotonic()
            api.deadline = begin + 1.0
            with self.assertRaises(soax.ApiDeadlineError):
                api.account_credits()
            elapsed = time.monotonic() - begin
        self.assertGreaterEqual(elapsed, 0.9)
        self.assertLess(elapsed, 1.0 + 0.5, "не дольше срока")
        self.assertEqual(api.calls, 1)

    def test_slow_answer_in_the_balance_step_ends_by_the_deadline(self) -> None:
        self.set_credits(8.0)
        self.start()
        self.sent.clear()
        self.logs.clear()
        self.due(key=None)
        url = trickle_server(self)
        api = soax.SoaxApi(url, base.KEY, base.PACKAGE, timeout=0.5)
        # Шаг начат на 59,5-й секунде, срок через 2 с; права ключа SOAX отдаёт по байту.
        with mock.patch.object(soax, "clock", time.monotonic), mock.patch.object(soax, "BALANCE_DEADLINE", 61.5):
            started = time.monotonic() - 59.5
            soax.maybe_balance(self.cfg, api, soax.read_state(self.cfg), self.t + 3600, started)
            ended = time.monotonic() - started
        self.assertLess(ended, 61.5 + 1.0, "шаг кончается к сроку")
        self.assertEqual(api.calls, 1)
        data = self.data()
        self.assertEqual((data["usable"], data["level"], data["error"]), (8.0, "low", None), "прежние цифры, не ошибка")
        self.assertEqual(data["next_at"], self.t + 3600, "продолжение в следующей проверке")
        self.assertEqual(self.sent, [])
        self.assertEqual(self.logs, [], "не сбой программы")

    def test_session_calls_are_not_watched(self) -> None:
        seen: list[tuple[str, bool]] = []
        transport = self.fake.transport

        def spy(method, url, headers, data, timeout):
            seen.append((url, threading.current_thread() is threading.main_thread()))
            return transport(method, url, headers, data, timeout)

        self.fake.transport = spy
        self.start()
        session = [main for url, main in seen if "/stateful-sessions" in url]
        balance = [main for url, main in seen if "/account" in url or url.endswith("/api-keys/me")]
        self.assertTrue(session and all(session), "работа с сессией - как прежде, без отдельного потока")
        self.assertTrue(balance and not any(balance), "шаг баланса - со сроком по часам")


# --- Тексты, секреты и команды ---


class TextTests(BalanceCase):
    def test_message_texts(self) -> None:
        self.cfg = self.balance_config(balance_low_days=20)
        self.fake.blocks = [block("blk-1", 6.0, self.now + 5 * DAY), block("blk-2", 40.0)]
        self.start()
        text = self.sent[0]
        self.assertLessEqual(len(text), 4096)
        for part in ("AWG ENTRY: баланс SOAX на исходе", "Остаток кредитов на аккаунте SOAX (общий для всех пакетов): 46.0.",
                     "Расход 3.0 в сутки (аналитика SOAX за 7 сут., весь аккаунт) - хватит примерно на 15 дн., до ",
                     "Пакет этого каскада тратит 1.0 в сутки.",
                     "Без кредитов SOAX останавливает все пакеты аккаунта; RU-прокси тогда работает напрямую с ENTRY.",
                     "→ пополнить: кабинет SOAX, Settings → Credits (там же Auto Top-Up); подробно: soax-auto balance"):
            self.assertIn(part, text)
        self.assertNotRegex(text, IPV4)
        for secret in (base.KEY, base.PACKAGE_PASSWORD, base.PACKAGE):
            self.assertNotIn(secret, text)

    def test_expiring_credits_are_named(self) -> None:
        self.fake.blocks = [block("blk-1", 30.0, self.now + 5 * DAY), block("blk-2", 100.0)]
        self.start()
        data = self.data()
        self.assertAlmostEqual(data["runway"]["expiring"]["lost"], 15.0, places=2)
        text = soax.balance_message_body(self.cfg, data, self.t, "low")
        self.assertIn("15.0 кредита сгорят ", text)
        self.assertIn(" неизрасходованными: срок блока кончается раньше.", text)
        rows = dict((label, value) for label, value, _ in soax.balance_rows(self.cfg, data, self.t))
        self.assertRegex(rows["Сгорит"], r"^30\.0 кредита \d\d-\d\d UTC \(неизрасходованными ~15\.0\)$")

    def test_unmeasured_rate_is_said_plainly(self) -> None:
        data = soax.empty_balance()
        data.update(checked=1, usable=3.0)
        text = soax.balance_message_body(self.cfg, data, 10, "low")
        self.assertIn("Расход ещё не измерен: нужно 12 ч наблюдений.", text)


class SecretTests(BalanceCase):
    def test_no_key_or_password_anywhere(self) -> None:
        self.set_credits(8.0)
        self.start()
        self.tick(DAY)
        outputs = {
            "balance.json": (self.dir / "lib" / "balance.json").read_text(encoding="utf-8"),
            "json": self.run_main(["balance", "--json"]),
            "report": self.run_main(["balance", "--report"]),
            "plain": self.run_main(["balance"]),
            "fancy": self.run_main(["balance"], style="fancy"),
            "status": self.run_main(["status"], style="fancy"),
            "logs": "\n".join(self.logs),
            "telegram": "\n".join(self.sent),
        }
        for name, text in outputs.items():
            with self.subTest(name=name):
                self.assertNotIn(base.KEY, text)
                self.assertNotIn(base.PACKAGE_PASSWORD, text)
                self.assertNotIn(base.ROTATION_TOKEN, text)
        self.assertNotIn(base.PACKAGE, outputs["balance.json"])
        self.assertEqual(oct((self.dir / "lib" / "balance.json").stat().st_mode & 0o777), "0o644")
        self.assertNotIn("samples", json.loads(outputs["json"])["data"])


class CommandTests(BalanceCase):
    def setUp(self) -> None:
        super().setUp()
        # Команды берут время с часов: те же часы, что у проверок теста. Иначе
        # сведения, записанные «в будущем» тестовых часов, читались бы как
        # проверенные впереди часов (BALANCE_FUTURE_MARGIN) - устаревшие.
        patcher = mock.patch.object(soax.time, "time", side_effect=lambda: self.t)
        patcher.start()
        self.addCleanup(patcher.stop)

    def main(self, argv: list[str], euid: int) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "plain"}), \
                mock.patch.object(soax.os, "geteuid", return_value=euid), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = soax.main(argv, config_path=self.config_path, api_factory=lambda _cfg: self.api())
        return code, out.getvalue(), err.getvalue()

    def test_balance_works_without_root_and_reads_only_the_file(self) -> None:
        self.start()
        before = len(self.fake.requests)
        code, out, _ = self.main(["balance"], euid=1000)
        self.assertEqual(code, 0)
        self.assertEqual(len(self.fake.requests), before)
        self.assertIn("Баланс аккаунта: 120.0 кредита · 1 блок · общий для всех пакетов", out)
        self.assertIn("Пороги: на исходе: < 7 дн. или < 10.0; почти исчерпан: < 2 дн. или < 2.0", out)
        self.assertIn("Итог: OK баланс SOAX: хватит примерно на 40 дн.", out)

    def test_refresh_needs_root(self) -> None:
        code, out, err = self.main(["balance", "--refresh"], euid=1000)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("без sudo: soax-auto balance --refresh", err)
        self.assertEqual(self.fake.requests, [])

    def test_refresh_reads_now(self) -> None:
        code, out, _ = self.main(["balance", "--refresh"], euid=0)
        self.assertEqual(code, 0)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), 1)
        self.assertIn("Баланс аккаунта: 120.0 кредита", out)
        code, out, _ = self.main(["balance", "--refresh"], euid=0)
        self.assertEqual(len(self.fake.made("GET", "/account/credits")), 2, "--refresh не ждёт срока")
        disabled = self.config()
        self.assertFalse(disabled.balance_enabled)
        code, _out, err = self.main(["balance", "--refresh"], euid=0)
        self.assertEqual(code, 1)
        self.assertIn("не отслеживается", err)

    def test_report_line(self) -> None:
        code, out, _ = self.main(["balance", "--report"], euid=1000)
        fields = out.rstrip("\n").split("\x1f")
        self.assertEqual((code, len(fields), fields[0], fields[1]), (0, 4, "INFO", "баланс SOAX: неизвестен"))
        self.start()
        self.set_credits(8.0)
        self.tick(3600)
        fields = self.main(["balance", "--report"], euid=1000)[1].rstrip("\n").split("\x1f")
        self.assertEqual(fields[:2], ["WARN", "баланс SOAX: на исходе"])
        self.assertTrue(fields[2].startswith("8.0 кредита, хватит "), fields[2])
        self.assertEqual(fields[3], "пополнить: кабинет SOAX, Settings → Credits")

    def test_status_shows_the_section_only_when_enabled(self) -> None:
        self.set_credits(8.0)
        self.start()
        fancy = self.run_main(["status"], style="fancy")
        self.assertIn("БАЛАНС SOAX", fancy)
        self.assertIn("! баланс SOAX: на исходе: 8.0 кредита", " ".join(fancy.split()))
        self.assertIn("Баланс аккаунта: 8.0 кредита", self.run_main(["status"]))
        document = json.loads(self.run_main(["status", "--json"]))
        self.assertEqual((document["balance"]["enabled"], document["balance"]["level"]), (True, "low"))
        self.cfg = self.config()
        self.assertNotIn("БАЛАНС SOAX", self.run_main(["status"], style="fancy"))
        self.assertNotIn("Баланс аккаунта", self.run_main(["status"]))

    def test_label_hint_when_two_cascades_cannot_be_told_apart(self) -> None:
        self.cfg = self.balance_config(balance_label=False)
        self.start()
        rows = dict((label, value) for label, value, _ in soax.balance_rows(self.cfg, self.data(), self.t))
        self.assertIn("awg_telegram_label", rows["Метка каскада"])
        self.cfg = self.balance_config()
        rows = dict((label, value) for label, value, _ in soax.balance_rows(self.cfg, self.data(), self.t))
        self.assertNotIn("Метка каскада", rows)


# --- Роль, экраны и отчёты ---


def render_config(**overrides: object) -> dict:
    values = base.role_defaults(
        entry_soax_auto_enabled=True, entry_soax_auto_package_id=base.PACKAGE, entry_soax_auto_session_name=base.NAME,
        **overrides,
    )
    text = base.jinja_environment().from_string(
        (ROLE / "templates" / "config.json.j2").read_text(encoding="utf-8")).render(**values)
    return json.loads(text)


class RoleTests(unittest.TestCase):
    def test_defaults(self) -> None:
        values = base.role_defaults()
        self.assertEqual({key: values[key] for key in values if key.startswith(("entry_soax_auto_balance",
                                                                             "entry_soax_auto_package_name",
                                                                             "entry_soax_auto_key_id"))}, {
            "entry_soax_auto_balance_enabled": True, "entry_soax_auto_balance_interval": 3600,
            "entry_soax_auto_balance_low_days": 7, "entry_soax_auto_balance_critical_days": 2,
            "entry_soax_auto_balance_low_credits": 10, "entry_soax_auto_balance_critical_credits": 2,
            "entry_soax_auto_balance_burn_window": 259200, "entry_soax_auto_balance_remind_hours": 24,
            "entry_soax_auto_balance_notify": True, "entry_soax_auto_package_name": "", "entry_soax_auto_key_id": "",
        })

    def test_config_template(self) -> None:
        document = render_config()
        cfg = soax.Config(document)
        self.assertTrue(cfg.balance_enabled)
        self.assertEqual((cfg.balance_interval, cfg.balance_remind_seconds, cfg.balance_burn_window), (3600, DAY, 259200))
        self.assertEqual((cfg.balance_notify_command, cfg.balance_telegram), ([], "none"))
        telegram = soax.Config(render_config(awg_telegram_monitor_enabled=True, awg_telegram_label="cascade-a"))
        self.assertEqual((telegram.balance_notify_command, telegram.balance_telegram), (NOTIFY, "on"))
        self.assertTrue(telegram.balance_label)
        quiet = soax.Config(render_config(awg_telegram_monitor_enabled=True, entry_soax_auto_balance_notify=False))
        self.assertEqual((quiet.balance_notify_command, quiet.balance_telegram, quiet.balance_label), ([], "off", False))
        named = soax.Config(render_config(entry_soax_auto_package_name="kalimera-a-kwabc", entry_soax_auto_balance_enabled=False))
        self.assertEqual((named.package_name, named.balance_enabled), ("kalimera-a-kwabc", False))

    def test_assert_covers_the_balance(self) -> None:
        tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        check = next(task for task in tasks if task["name"] == "Проверка параметров автонастройки SOAX")
        that = check["ansible.builtin.assert"]["that"]
        for line in (
            "entry_soax_auto_balance_interval | int >= 600",
            "entry_soax_auto_balance_low_days | float >= entry_soax_auto_balance_critical_days | float",
            "entry_soax_auto_balance_critical_days | float >= 0",
            "entry_soax_auto_balance_low_credits | float >= entry_soax_auto_balance_critical_credits | float",
            "entry_soax_auto_balance_critical_credits | float >= 0",
            "entry_soax_auto_balance_burn_window | int >= 43200",
            "entry_soax_auto_balance_remind_hours | int >= 1",
            "entry_soax_auto_package_name | default('', true) | string | length <= 50",
        ):
            self.assertIn(line, that)
        self.assertTrue(any(item.startswith("entry_soax_auto_key_id |") for item in that))
        self.assertIn("Баланс:", check["ansible.builtin.assert"]["fail_msg"])

    def test_unit_needs_no_change_for_the_notifier(self) -> None:
        service = (ROLE / "templates" / "kalimera-soax-auto.service.j2").read_text(encoding="utf-8")
        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n", service)
        self.assertNotIn("ReadWritePaths", service)

    def test_example_inventory_names_the_new_variables(self) -> None:
        text = (ROOT / "inventory" / "example" / "group_vars" / "entry.yml").read_text(encoding="utf-8")
        for name in ("entry_soax_auto_balance_notify", "entry_soax_auto_package_name", "entry_soax_auto_key_id"):
            self.assertIn(f"# {name}: ", text)

    def test_docs(self) -> None:
        text = (ROOT / "docs" / "soax-auto.md").read_text(encoding="utf-8")
        for part in ("## Баланс аккаунта и сообщения в Telegram", "`soax-auto balance [--refresh]`",
                     "/var/lib/kalimera-soax-auto/balance.json", "`entry_soax_auto_balance_notify`",
                     "account:read", "soax-package.md"):
            self.assertIn(part, text)
        self.assertIn("Баланс SOAX", (ROOT / "docs" / "operations.md").read_text(encoding="utf-8"))


class StatusScreenTests(unittest.TestCase):
    def server(self, report: str | None, **overrides: object) -> screen.Server:
        server = screen.Server("entry", **overrides)
        original = server.run
        self.calls: list[list[str]] = []

        def run(argv: list[str], timeout: float = 5, env: dict | None = None):
            if Path(argv[0]).name == "soax-auto":
                self.calls.append(argv)
                if report is None or argv[1:] != ["balance", "--report"]:
                    return subprocess.CompletedProcess(argv, 2, "", "")
                return subprocess.CompletedProcess(argv, 0, report, "")
            return original(argv, timeout, env)

        server.namespace["run"] = run
        return server

    def test_ok_row(self) -> None:
        text = self.server("OK\x1fбаланс SOAX: хватит примерно на 40 дн.\x1f120.0 кредита\x1f\n").screen(login=True)
        self.assertRegex(text, r"Баланс SOAX +✓ хватит примерно на 40 дн\. · 120\.0 кредита")
        self.assertIn("OK  ENTRY: все проверки пройдены", text)
        self.assertEqual(self.calls, [["/usr/local/sbin/soax-auto", "balance", "--report"]])

    def test_low_balance_reaches_the_summary(self) -> None:
        text = self.server(
            "WARN\x1fбаланс SOAX: на исходе\x1f8.0 кредита, хватит примерно на 3 дн.\x1f"
            "пополнить: кабинет SOAX, Settings → Credits\n"
        ).screen()
        self.assertIn("WARN  ENTRY: сервер работает, есть замечания", text)
        flat = " ".join(text.split())
        self.assertIn("Баланс SOAX ! на исходе · 8.0 кредита, хватит примерно на 3 дн. → пополнить: кабинет SOAX, "
                      "Settings → Credits", flat)
        self.assertRegex(text, r"│ ! Баланс SOAX +на исходе · 8\.0 кредита")

    def test_missing_answer_is_only_information(self) -> None:
        text = self.server(None).screen()
        self.assertRegex(text, r"Баланс SOAX +· сведения недоступны; подробно: soax-auto balance")
        self.assertIn("OK  ENTRY: все проверки пройдены", text)

    def test_stale_and_unreadable_balance_rows(self) -> None:
        text = self.server(
            "WARN\x1fбаланс SOAX: сведения устарели\x1fпоследнее известное (3 ч назад): на исходе, 8.0 кредита"
            "\x1fsoax-auto balance --refresh\n"
        ).screen()
        self.assertIn("Баланс SOAX ! сведения устарели · последнее известное (3 ч назад): на исходе, 8.0 кредита "
                      "→ soax-auto balance --refresh", " ".join(text.split()))
        text = self.server(
            "INFO\x1fбаланс SOAX: неизвестен, у ключа нет права account:read\x1f"
            "последнее известное (2 ч назад): в порядке, 120.0 кредита\x1fновый ключ\n"
        ).screen()
        self.assertIn("Баланс SOAX · неизвестен, у ключа нет права account:read · последнее известное (2 ч назад): "
                      "в порядке, 120.0 кредита", " ".join(text.split()))
        self.assertIn("OK  ENTRY: все проверки пройдены", text)

    def test_row_and_command_follow_the_settings(self) -> None:
        self.assertIn("soax-auto balance [--refresh]", self.server(None).names())
        for overrides in ({"entry_soax_auto_enabled": False}, {"entry_ru_proxy_enabled": False},
                          {"entry_soax_auto_balance_enabled": False}):
            with self.subTest(overrides=overrides):
                server = self.server("OK\x1fбаланс SOAX: x\x1f\x1f\n", **overrides)
                self.assertNotIn("Баланс SOAX", screen.without_components(server.screen()))
        self.assertNotIn("soax-auto balance [--refresh]", self.server(None, entry_soax_auto_enabled=False).names())
        exit_server = screen.Server("exit")
        self.assertNotIn("Баланс SOAX", screen.without_components(exit_server.screen()))


REPORT = ROOT / "roles" / "cascade_check" / "templates" / "kalimera-report.sh.j2"
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"


class ReportTests(unittest.TestCase):
    def test_report_reads_the_balance_line_on_entry(self) -> None:
        text = REPORT.read_text(encoding="utf-8")
        body = text[text.index("check_soax_balance() {"):text.index("# Выход через WARP: как зарубежный трафик")]
        self.assertIn('line="$("$soax_balance" balance --report 2>/dev/null || true)"', body)
        self.assertIn('WARN) add WARN "$label" "$value" "$hint" ;;', body)
        self.assertIn('OK|INFO) add OK "$label" "$value" "$hint" ;;', body)
        self.assertNotIn("FAIL", body, "деньги - замечание, а не отказ каскада")
        self.assertIn("            check_ru_proxy\n            check_proxy_refusals\n            check_soax_balance\n", text)

    def test_command_is_empty_when_the_balance_is_off(self) -> None:
        line = next(item for item in REPORT.read_text(encoding="utf-8").splitlines()
                    if item.startswith("readonly soax_balance="))
        environment = base.jinja_environment()
        environment.filters["quote"] = lambda value: "'" + str(value) + "'"
        on = {"awg_node_role": "entry", "entry_soax_auto_enabled": True, "entry_ru_proxy_enabled": True}
        self.assertEqual(environment.from_string(line).render(**on), "readonly soax_balance='/usr/local/sbin/soax-auto'")
        for off in ({"entry_soax_auto_balance_enabled": False}, {"awg_node_role": "exit"},
                    {"entry_soax_auto_enabled": False}, {"entry_ru_proxy_enabled": False}):
            with self.subTest(off=off):
                self.assertEqual(environment.from_string(line).render(**{**on, **off}), "readonly soax_balance=''")

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_levels_map_to_the_report(self) -> None:
        text = REPORT.read_text(encoding="utf-8")
        function = text[text.index("check_soax_balance() {"):text.index("# Выход через WARP: как зарубежный трафик")]
        cases = {
            "OK\x1fбаланс SOAX: хватит примерно на 40 дн.\x1f120.0 кредита\x1f": "OK|баланс SOAX: хватит примерно на 40 дн.|120.0 кредита|",
            "INFO\x1fбаланс SOAX: неизвестен\x1fу ключа нет права account:read\x1fновый ключ": "OK|баланс SOAX: неизвестен|у ключа нет права account:read|новый ключ",
            "WARN\x1fбаланс SOAX: на исходе\x1f8.0 кредита\x1fпополнить": "WARN|баланс SOAX: на исходе|8.0 кредита|пополнить",
            "WARN\x1fбаланс SOAX: сведения устарели\x1fпоследнее известное (3 ч назад): на исходе, 8.0 кредита\x1f"
            "soax-auto balance --refresh": "WARN|баланс SOAX: сведения устарели|последнее известное (3 ч назад): "
            "на исходе, 8.0 кредита|soax-auto balance --refresh",
            "INFO\x1fбаланс SOAX: сведения устарели\x1fпоследнее известное (4 ч назад): в порядке, 120.0 кредита\x1f"
            "soax-auto balance --refresh": "OK|баланс SOAX: сведения устарели|последнее известное (4 ч назад): "
            "в порядке, 120.0 кредита|soax-auto balance --refresh",
            "": "",
            "FAIL\x1fчто-то\x1f\x1f": "",
        }
        with tempfile.TemporaryDirectory() as folder:
            for line, expected in cases.items():
                with self.subTest(line=line):
                    stub = Path(folder) / "soax-auto"
                    stub.write_text("#!/usr/bin/env bash\nprintf '%s\\n' \"$LINE\"\n", encoding="utf-8")
                    stub.chmod(0o755)
                    script = (f"soax_balance={stub}\nadd() {{ local IFS='|'; echo \"$*\"; }}\n"
                              + function + "check_soax_balance\n")
                    result = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=30,
                                            env={**os.environ, "LINE": line})
                    self.assertEqual(result.stdout.strip(), expected, result.stderr)


class HealthTests(unittest.TestCase):
    def test_strict_health_has_no_balance_check(self) -> None:
        block = registration.health_block()
        code = "\n".join(line for line in block.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotIn("баланс", code.lower())
        self.assertNotIn("balance", code)
        self.assertIn("Баланс аккаунта SOAX сообщают soax-auto balance", block)
        checks = re.findall(r"^check '([^']+)'", HEALTH.read_text(encoding="utf-8"), flags=re.MULTILINE)
        self.assertFalse([name for name in checks if "баланс" in name.lower()])


if __name__ == "__main__":
    unittest.main()
