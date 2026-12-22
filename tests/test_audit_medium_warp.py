"""Регрессионные тесты второго прохода аудита 2026-12-22: сторож WARP.

Продолжение tests/test_audit_20261222.py; остальные области второго прохода -
в файлах tests/test_audit_medium_*.py. Каждый тест воспроизводит найденную
ошибку: на коде до исправления он не проходит. Номера в названиях классов -
номера находок из AUDIT_REPORT.md.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

import test_exit_warp as warp_base

ROOT = Path(__file__).parents[1]
warp = warp_base.warp


class Warp01UndeliveredNoticeIsNotRetriedEveryCheck(warp_base.WarpCase):
    """WARP-01. Неотправленное сообщение повторялось на каждой проверке сторожа WARP.

    Отправка идёт внутри проверки и ждёт Telegram до 10 секунд, а таймер считает
    период от конца проверки. Пока Telegram недоступен, период проверок вырастал
    с 10 до 20 секунд на срок до шести часов: уход с неисправного WARP занимал до
    40 секунд вместо 14-24, на которые рассчитан порог переключателя путей.
    """

    def queue(self, now: int, **extra) -> None:
        state = warp.read_state(self.cfg, now)
        state["notices"] = [dict({"text": "WARP не отвечает", "at": now}, **extra)]
        warp.write_state(self.cfg, state)

    def attempts(self, now: int, checks: int) -> list[int]:
        """Через сколько секунд после now сторож пытался отправить сообщение."""
        moments: list[int] = []
        moment = [now]
        self.server.on_notify = lambda _text: moments.append(moment[0] - now)
        for step in range(1, checks + 1):
            moment[0] = now + step * 10
            self.tick(moment[0])
        return moments

    def test_retries_grow_apart_while_telegram_is_down(self) -> None:
        now = self.bring_up()
        self.server.notify_code = 1
        self.queue(now)
        # Четверть часа проверок раз в 10 секунд. Раньше: 90 попыток по 10 секунд ожидания.
        self.assertEqual(self.attempts(now, 90), [10, 70, 190, 430])
        state = warp.read_state(self.cfg, now + 900)
        self.assertEqual(len(state["notices"]), 1, "сообщение ждёт в очереди")
        # Пауза не растёт дальше наибольшей.
        self.assertEqual(self.attempts(now + 900, 130), [10, 610, 1210])

    def test_message_goes_when_telegram_is_back(self) -> None:
        now = self.bring_up()
        self.server.notify_code = 1
        self.queue(now)
        self.attempts(now, 3)
        self.server.notify_code = 0
        self.attempts(now + 30, 10)
        self.assertEqual(self.server.notices, ["WARP не отвечает"])
        self.assertEqual(warp.read_state(self.cfg, now + 130)["notices"], [])

    def test_message_held_by_planned_works_is_tried_every_check(self) -> None:
        # Код 75: отправитель отвечает сразу, проверку он не задерживает. Сообщение
        # уходит первой же проверкой после работ.
        now = self.bring_up()
        self.server.notify_code = 75
        self.queue(now)
        self.assertEqual(self.attempts(now, 6), [10, 20, 30, 40, 50, 60])
        self.assertNotIn("retry_at", warp.read_state(self.cfg, now + 60)["notices"][0])
        self.server.notify_code = 0
        self.attempts(now + 60, 1)
        self.assertEqual(self.server.notices, ["WARP не отвечает"])

    def test_new_event_tries_at_once_and_keeps_the_count(self) -> None:
        state = {"notices": [{"text": "первое", "at": 100, "tries": 3, "retry_at": 700}]}
        with mock.patch.object(warp, "log", lambda _message: None):
            self.assertTrue(warp.queue_notice(self.cfg, state, "второе", 200, kind="setup"))
        self.assertEqual(state["notices"][0], {"text": "первое", "at": 100, "tries": 3})
        self.assertEqual(state["notices"][1], {"text": "второе", "at": 200})
        self.assertTrue(warp.notice_due(state["notices"][0], 200))

    def test_pause_from_a_clock_that_went_back_is_not_waited(self) -> None:
        self.assertFalse(warp.notice_due({"text": "x", "retry_at": 1060}, 1000))
        self.assertTrue(warp.notice_due({"text": "x", "retry_at": 1000 + warp.NOTICE_RETRY_MAX_SECONDS + 1}, 1000))

    def test_broken_marks_in_the_state_do_not_stop_the_check(self) -> None:
        now = self.bring_up()
        self.queue(now, retry_at="завтра", tries=True)
        state = warp.read_state(self.cfg, now)
        self.assertEqual(state["notices"], [{"text": "WARP не отвечает", "at": now}])
        self.assertEqual(self.attempts(now, 1), [10])


if __name__ == "__main__":
    unittest.main()
