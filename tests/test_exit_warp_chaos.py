"""Выход через WARP при хаотичных перебоях: воспроизведение по секундам через настоящий tick().

Живые данные (каскад YA, 05-07.12.2026): в час пик ближайший узел Cloudflare
даёт окна по 1,5-2 минуты, когда TCP через WARP открывается сразу, а
TLS-рукопожатие тянется 1,5-8 секунд; между окнами - затишья от 30 секунд до
20 минут; MASQUE на этом узле работает ровнее, но тоже не всегда. Прежняя логика
превращала такой час пик в «напрямую почти всё время» и рвала соединения
клиентов при каждом переходе.

Тест проигрывает заданную по секундам картину перебоев через настоящую функцию
tick() на подставном сервере из test_exit_warp: часы подставные, настройки -
настоящие, из шаблона роли со значениями по умолчанию, так что границы ниже
охраняют поставляемые значения. Настоящее время программа прочитать не может:
time.time подменён и бросает исключение. Одна проверка - раз в 10 секунд, как
у таймера.

Границы - значения модели проекта с запасом. Первые измерения на настоящем коде
записаны в строках документации каждого теста. Границу можно ужесточить; ослабить
- только с объяснением в коммите.
"""

from __future__ import annotations

import json
import os
import random
import statistics
import unittest
from unittest import mock

from test_exit_warp import (
    IFACE, NOTIFY, RETURN_IFACE, RETURN_RULE, RETURN_TABLE, SUBNET, TARGETS, MasqueCase, render_role, warp,
)

GOOD, MEDIUM, SLOW = 0.05, 1.5, 3.0
CALM = 600
STEP = 10
T0 = 1_000_000
# Что видит проверка в каждом виде секунды: время TLS-рукопожатия с каждым из
# трёх адресов. dead - рукопожатие WireGuard свежее, а соединения не открываются.
KINDS = {
    "good": [GOOD, GOOD, GOOD],
    "bad": [SLOW, SLOW, SLOW],
    "slow": [MEDIUM, MEDIUM, MEDIUM],
    "one": [SLOW, GOOD, GOOD],
    "onedead": [None, GOOD, GOOD],
    "onemedium": [MEDIUM, GOOD, GOOD],
    "dead": [None, None, None],
}
BAD_KINDS = ("bad", "slow", "dead")


class Chaos:
    """Картина перебоев: вид каждой секунды и какие протоколы она задевает.

    spans - [(вид, секунд)] начиная с CALM; до CALM и после конца - good.
    target_noise - доля отдельных медленных рукопожатий, tick_noise - доля
    проверок, медленных целиком. Шум выбирается один раз на 10-секундный отрезок
    генератором с заданным зерном: повторный прогон даёт то же самое.
    """

    def __init__(self, spans, total, affects=("wireguard", "masque"), target_noise=0.0, tick_noise=0.0,
                 seed=0, offline=None):
        self.total = total
        self.affects = affects
        self.kinds = ["good"] * total
        moment = CALM
        for kind, length in spans:
            for second in range(moment, min(moment + length, total)):
                self.kinds[second] = kind
            moment += length
        self.end = min(moment, total)
        rng = random.Random(seed)
        buckets = total // STEP + 1
        self.target_noise = [[rng.random() < target_noise for _ in TARGETS] for _ in range(buckets)]
        self.tick_noise = [rng.random() < tick_noise for _ in range(buckets)]
        # Сервер без связи: ни WARP, ни прямой выход не отвечают.
        self.offline = offline or (0, 0)

    def kind(self, second: int, transport: str) -> str:
        if not 0 <= second < self.total or transport not in self.affects:
            return "good"
        if self.tick_noise[second // STEP] and self.kinds[second] == "good":
            return "bad"
        return self.kinds[second]

    def bad(self, second: int, transport: str) -> bool:
        return self.kind(second, transport) in BAD_KINDS

    def outcome(self, second: int, transport: str, index: int) -> float | None:
        if self.offline[0] <= second < self.offline[1]:
            return None
        value = KINDS[self.kind(second, transport)][index]
        if value == GOOD and 0 <= second < self.total and self.target_noise[second // STEP][index]:
            return SLOW
        return value

    def bad_spans(self, transport: str = "wireguard") -> list[tuple[int, int]]:
        spans, start = [], None
        for second in range(self.total + 1):
            bad = second < self.total and self.bad(second, transport)
            if bad and start is None:
                start = second
            elif not bad and start is not None:
                spans.append((start, second))
                start = None
        return spans


def pattern(cycle, seconds):
    """Повторять цикл [(вид, секунд)], пока не наберётся seconds секунд."""
    spans, total = [], 0
    while total < seconds:
        for kind, length in cycle:
            length = min(length, seconds - total)
            spans.append((kind, length))
            total += length
            if total >= seconds:
                break
    return spans


def random_stalls(seed, seconds):
    rng = random.Random(seed)
    spans, total = [], 0
    while total < seconds:
        spans.append(("bad", rng.randint(60, 150)))
        spans.append(("good", int(min(1800, max(20, rng.expovariate(1 / 420))))))
        total += spans[-1][1] + spans[-2][1]
    return spans


def micro_stalls(seed, seconds):
    rng = random.Random(seed)
    spans, total = [], 0
    while total < seconds:
        spans.append(("good", rng.randint(60, 180)))
        spans.append(("bad", rng.randint(3, 8)))
        total += spans[-1][1] + spans[-2][1]
    return spans


class Trace:
    """Что происходило при воспроизведении: по строке на проверку."""

    def __init__(self, chaos: Chaos):
        self.chaos = chaos
        self.rows: list[dict] = []
        # Когда WireGuard проверялся на служебном интерфейсе (возврат с MASQUE).
        self.side_probes: list[int] = []

    def add(self, **row) -> None:
        self.rows.append(row)

    def window(self, start=CALM, end=None):
        end = self.chaos.end if end is None else end
        return [row for row in self.rows if start <= row["t"] < end]

    @property
    def switches(self) -> int:
        """Переходы на WARP и с него после первого включения: само включение не в счёт."""
        modes = ["warp" if row["mode"] == "warp" else "direct" for row in self.rows]
        first = modes.index("warp") if "warp" in modes else len(modes)
        modes = modes[first:]
        return sum(1 for before, after in zip(modes, modes[1:]) if before != after)

    @property
    def returns(self) -> list[int]:
        return [after["t"] for before, after in zip(self.rows, self.rows[1:])
                if before["mode"] == "direct" and after["mode"] == "warp"]

    @property
    def departures(self) -> list[int]:
        return [after["t"] for before, after in zip(self.rows, self.rows[1:])
                if before["mode"] == "warp" and after["mode"] != "warp"]

    def degraded(self, start=CALM, end=None) -> int:
        return STEP * sum(1 for row in self.window(start, end) if row["mode"] == "warp" and row["bad"])

    def good_warp_share(self, start=CALM, end=None) -> float:
        rows = self.window(start, end)
        return sum(1 for row in rows if row["mode"] == "warp" and not row["bad"]) / max(1, len(rows))

    def return_after(self, moment: int) -> int | None:
        for row in self.rows:
            if row["t"] >= moment and row["mode"] == "warp":
                return row["t"] - moment
        return None

    def total(self, key: str) -> int:
        return sum(row[key] for row in self.rows)

    @property
    def transport_changes(self) -> int:
        names = [row["transport"] for row in self.rows]
        return sum(1 for before, after in zip(names, names[1:]) if before != after)

    @property
    def max_hold(self) -> int:
        return max(row["hold"] for row in self.rows)

    def summary(self) -> dict:
        return {
            "switches": self.switches, "degraded": self.degraded(), "good_warp": round(self.good_warp_share(), 3),
            "return_after_end": self.return_after(self.last_bad_end()), "cuts_warp": self.total("cuts_warp"),
            "cuts_direct": self.total("cuts_direct"), "full_flushes": self.total("flushes"),
            "notices": self.total("notices"), "transport_changes": self.transport_changes, "max_hold": self.max_hold,
        }

    def last_bad_end(self, transport: str = "wireguard") -> int:
        spans = self.chaos.bad_spans(transport)
        return spans[-1][1] if spans else CALM


class ChaosCase(MasqueCase):
    """Подставной сервер с настройками из шаблона роли и проигрыватель перебоев."""

    def setUp(self) -> None:
        super().setUp()
        document = json.loads(render_role("config.json.j2", awg_telegram_monitor_enabled=True))
        for key in ("profile_path", "state_dir", "data_dir", "probe_targets"):
            document[key] = self.document[key]
        document["masque"] = dict(document["masque"], **{
            key: self.document["masque"][key] for key in ("binary", "config", "unit_dir")
        })
        self.assertEqual(document["notify_command"], [NOTIFY, "--notify"])
        self.document = document
        self.cfg = warp.Config(document)

    def without_masque(self) -> None:
        self.document["masque"]["enabled"] = False
        self.cfg = warp.Config(self.document)

    def replay(self, chaos: Chaos, seconds: int | None = None) -> Trace:
        server = self.server
        trace = Trace(chaos)
        current = {"t": 0}

        def transport_now() -> str:
            link = server.interfaces.get(IFACE) or {}
            return "masque" if link.get("kind") == "tun" else "wireguard"

        def tls_probe(interface, host, port, timeout):
            if interface == RETURN_IFACE:
                # Служебный интерфейс: на нём сторож проверяет WireGuard, пока
                # трафик идёт через MASQUE. Отвечает он как WireGuard в эту
                # секунду, а не как туннель с трафиком.
                side = server.interfaces.get(RETURN_IFACE)
                if side is None or str(RETURN_TABLE) not in server.routes or RETURN_RULE[0] not in server.rules:
                    return None
                trace.side_probes.append(current["t"])
                value = chaos.outcome(current["t"], "wireguard", [item[0] for item in TARGETS].index(host))
                return None if value is None else min(value, timeout)
            link = server.interfaces.get(IFACE)
            if link is None or "4100" not in server.routes:
                return None
            if link["kind"] == "tun" and server.service != "active":
                return None
            value = chaos.outcome(current["t"], transport_now(), [item[0] for item in TARGETS].index(host))
            return None if value is None else min(value, timeout)

        def tcp_connect(interface, host, port, timeout):
            offline = chaos.offline[0] <= current["t"] < chaos.offline[1]
            if interface is None:
                return not offline
            return tls_probe(interface, host, port, timeout) is not None

        def wall_clock():
            raise AssertionError("сторож читает настоящее время во время воспроизведения")

        seconds = chaos.total if seconds is None else seconds
        with mock.patch.object(warp, "tls_probe", tls_probe), mock.patch.object(warp, "tcp_connect", tcp_connect), \
                mock.patch.object(warp.time, "time", wall_clock):
            for offset in range(0, seconds, STEP):
                current["t"] = offset
                cuts = len(server.cuts)
                cut_warp = server.cuts.count(warp.mark_text(warp.MARK_WARP))
                cut_direct = server.cuts.count(warp.mark_text(warp.MARK_DIRECT))
                flushes = len([argv for argv in server.flushes if argv[-1] == SUBNET])
                notices = len(server.notices)
                server.now = T0 + offset
                state = warp.tick(self.cfg, T0 + offset)
                transport = str(state["transport"])
                trace.add(
                    t=offset,
                    mode=state["mode"],
                    transport=transport,
                    bad=chaos.bad(offset, transport),
                    quality=round(float(state["quality"][transport]), 1),
                    hold=int(state["recover_seconds"]),
                    cuts_warp=server.cuts.count(warp.mark_text(warp.MARK_WARP)) - cut_warp,
                    cuts_direct=server.cuts.count(warp.mark_text(warp.MARK_DIRECT)) - cut_direct,
                    cuts=len(server.cuts) - cuts,
                    flushes=len([argv for argv in server.flushes if argv[-1] == SUBNET]) - flushes,
                    notices=len(server.notices) - notices,
                    credit=int(state["credit"]),
                    restarts=server.masque_restarts,
                )
        report = os.environ.get("KALIMERA_CHAOS_REPORT")
        if report:
            # Для сравнения с прежней логикой: итог каждого прогона строкой JSON.
            with open(report, "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"test": self.id(), **trace.summary()}, ensure_ascii=False) + "\n")
        return trace


OWNER_CHAOS = [("bad", 90), ("good", 60), ("bad", 120), ("good", 30)]
SPARSE = [("bad", 100), ("good", 600), ("bad", 120), ("good", 900), ("bad", 90), ("good", 1200)]


class OwnerChaosTests(ChaosCase):
    """Картина владельца: перебой 90 с, затишье 60 с, перебой 120 с, затишье 30 с - полтора часа."""

    def chaos(self, **kwargs) -> Chaos:
        return Chaos(pattern(OWNER_CHAOS, 90 * 60), CALM + 90 * 60 + 45 * 60, **kwargs)

    def test_c1_wireguard_only(self) -> None:
        """C1. Измерено: 2 перехода, 10 с на медленном WARP, возврат через 80 с после
        последнего перебоя, соединения через WARP не обрывались (перебои по 90-120 с
        не длиннее срока ожидания), 1 перевод оставшихся напрямую, 2 сообщения
        (начало и итог), полных сбросов нет. Прежняя логика на той же картине:
        возврат через 300 с, 3 полных сброса."""
        self.without_masque()
        chaos = self.chaos()
        trace = self.replay(chaos)
        self.assertLessEqual(trace.switches, 4)
        self.assertLessEqual(trace.degraded(), 60)
        self.assertLessEqual(trace.return_after(trace.last_bad_end()), 120)
        self.assertEqual(trace.total("flushes"), 0)
        self.assertLessEqual(trace.total("cuts_warp"), 2)
        self.assertLessEqual(trace.total("cuts_direct"), 1)
        self.assertLessEqual(trace.total("notices"), 2)
        self.assertTrue(any("перебои WARP закончились" in text for text in self.server.notices), self.server.notices)
        # Возвратов в затишья по 30-60 секунд нет: трафик уходит один раз.
        self.assertEqual(len(trace.departures), 1)

    def test_c2_masque_clean(self) -> None:
        """C2. Измерено: проба MASQUE через 300 с на прямом выходе, через WARP по MASQUE
        через 6,8 мин после начала перебоев, хорошего WARP 92,4 % часа пик, после
        этого переходов нет, 1 сообщение (строка о смене протокола). Прежняя
        логика: MASQUE не пробовался, хорошего WARP 0 %."""
        chaos = self.chaos(affects=("wireguard",))
        trace = self.replay(chaos)
        on_masque = [row["t"] for row in trace.rows if row["mode"] == "warp" and row["transport"] == "masque"]
        self.assertTrue(on_masque)
        self.assertLessEqual(on_masque[0] - CALM, 8 * 60)
        self.assertGreaterEqual(trace.good_warp_share(), 0.85)
        self.assertEqual([moment for moment in trace.departures if moment > on_masque[0]], [])
        self.assertLessEqual(trace.total("notices"), 1)

    def test_c3_masque_also_hit(self) -> None:
        """C3. Измерено: 2 перехода, 4 смены протокола (протокол откладывается на 20,
        40, 80 минут), 10 с на медленном WARP, возврат через 80 с, 2 сообщения."""
        chaos = self.chaos()
        trace = self.replay(chaos)
        self.assertLessEqual(trace.switches, 4)
        self.assertLessEqual(trace.transport_changes, 6)
        self.assertLessEqual(trace.degraded(), 60)
        self.assertLessEqual(trace.return_after(trace.last_bad_end()), 120)
        self.assertLessEqual(trace.total("notices"), 2)

    def test_c15_pinned_wireguard_never_changes_the_transport(self) -> None:
        """C15. Закреплённый протокол: смен нет, остальное как в C1."""
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.transport_pin_file.write_text("wireguard\n", encoding="utf-8")
        trace = self.replay(self.chaos())
        self.assertEqual(trace.transport_changes, 0)
        self.assertLessEqual(trace.switches, 4)

    def test_c17_without_marks_connections_are_flushed_as_before(self) -> None:
        """C17. conntrack без отбора по отметке: тот же порядок переходов, при каждом
        переходе - прежний полный сброс (3: первое включение и два перехода),
        состояние предупреждает."""
        self.without_masque()
        self.server.conntrack_mark_supported = False
        trace = self.replay(self.chaos())
        self.assertLessEqual(trace.switches, 4)
        # Первое включение после запуска тоже сбрасывает соединения, как раньше.
        self.assertEqual(trace.total("flushes"), trace.switches + 1)
        self.assertEqual(trace.total("cuts"), 0)
        state = warp.read_state(self.cfg, T0 + trace.rows[-1]["t"])
        rows = {label: (value, level) for label, value, level in warp.state_rows(self.cfg, state, T0 + trace.rows[-1]["t"])}
        self.assertEqual(rows["Соединения клиентов"][1], "WARN")
        self.assertIn("обрываются при каждом переключении", rows["Соединения клиентов"][0])


class SparseStallTests(ChaosCase):
    """Перебои по 90-120 с раз в 10-20 минут, как на живых EXIT 07.12."""

    def chaos(self) -> Chaos:
        return Chaos(pattern(SPARSE, 3 * 3600), CALM + 3 * 3600 + 3600)

    def test_c4_sparse_stalls_on_both_transports(self) -> None:
        """C4. Измерено: хорошего WARP 77,6 %, на медленном WARP 120 с (1,1 %), возврат
        через 80-130 с после конца каждого перебоя (медиана 115 с; срок проверки
        90-149 с), 24 перехода, соединения через WARP не обрывались, 2 сообщения,
        полных сбросов нет. Прежняя логика: хорошего WARP 5,6 %, возврат через
        1200 с после конца перебоев, 7 полных сбросов, 7 сообщений."""
        chaos = self.chaos()
        trace = self.replay(chaos)
        self.assertGreaterEqual(trace.good_warp_share(), 0.70)
        self.assertLessEqual(trace.degraded() / (chaos.end - CALM), 0.03)
        waits = [trace.return_after(end) for _start, end in chaos.bad_spans()]
        self.assertNotIn(None, waits)
        self.assertLessEqual(max(waits), 240, waits)
        self.assertLessEqual(statistics.median(waits), 180, waits)
        self.assertLessEqual(trace.switches, 30)
        self.assertLessEqual(trace.total("notices"), 2)
        self.assertEqual(trace.total("flushes"), 0)

    def test_c18_replay_is_deterministic(self) -> None:
        """C18. Тот же прогон дважды - тот же след."""
        first = self.replay(self.chaos()).rows
        self.tearDown_and_setUp()
        second = self.replay(self.chaos()).rows
        self.assertEqual(first, second)

    def tearDown_and_setUp(self) -> None:
        self.doCleanups()
        self.setUp()


class RandomStallTests(ChaosCase):
    """Случайные перебои по 60-150 с, затишья в среднем 7 минут, оба протокола."""

    def check_seed(self, seed: int) -> dict:
        chaos = Chaos(random_stalls(seed, 3 * 3600), CALM + 3 * 3600 + 3600, seed=seed)
        trace = self.replay(chaos)
        self.assertGreaterEqual(trace.good_warp_share(), 0.45, seed)
        self.assertLessEqual(trace.degraded() / (chaos.end - CALM), 0.04, seed)
        self.assertLessEqual(trace.return_after(trace.last_bad_end()), 240, seed)
        # Начало и итог периода перебоев. Третье - строка о возврате на
        # WireGuard, если перебои кончились на запасном MASQUE: без неё владелец
        # считал бы, что сервер так и остался на медленном протоколе.
        returned = sum(1 for text in self.server.notices if "сторож вернул трафик с запасного MASQUE" in text)
        self.assertLessEqual(returned, 1, seed)
        self.assertLessEqual(trace.total("notices"), 2 + returned, seed)
        return trace.summary()

    def test_c5_random_stalls(self) -> None:
        """C5. Измерено (зёрна 1, 2, 3): хорошего WARP 64 %, 62 %, 55 %, на медленном
        WARP 1,3-1,9 %, последний возврат через 162-178 с, 2 сообщения. Прежняя
        логика: хорошего WARP 0-4 %, последний возврат через 1208-3602 с."""
        for seed in (1, 2, 3):
            with self.subTest(seed=seed):
                self.check_seed(seed)
                self.doCleanups()
                self.setUp()


class ShortPatternTests(ChaosCase):
    def test_c6_single_four_minute_stall(self) -> None:
        """C6. Один перебой 4 минуты (EXIT A 07.12): уход, возврат через 80 с после
        конца, соединения через WARP оборваны один раз (перебой дольше 120 с),
        сообщений нет."""
        self.without_masque()
        chaos = Chaos([("bad", 240)], CALM + 3600)
        trace = self.replay(chaos)
        self.assertEqual(trace.switches, 2)
        self.assertLessEqual(trace.return_after(CALM + 240), 100)
        self.assertEqual(trace.total("notices"), 0)
        self.assertLessEqual(trace.total("cuts_warp"), 1)
        self.assertEqual(trace.total("flushes"), 0)

    def test_c7_alternating_ticks(self) -> None:
        """C7. Через проверку плохо: уход через 40 с, на медленном WARP 20 с, 2 перехода.
        Прежняя логика оставалась на WARP с задержками половину времени (600 с)."""
        self.without_masque()
        chaos = Chaos(pattern([("bad", 10), ("good", 10)], 1200), CALM + 1200 + 1800)
        trace = self.replay(chaos)
        self.assertLessEqual(trace.departures[0] - CALM, 60)
        self.assertLessEqual(trace.degraded(), 60)
        self.assertLessEqual(trace.switches, 4)

    def test_c8_micro_stalls_are_ridden_through(self) -> None:
        """C8. Перебои по 3-8 с раз в 1-3 минуты час подряд: ни одного перехода."""
        self.without_masque()
        chaos = Chaos(micro_stalls(5, 3600), CALM + 3600 + 600)
        trace = self.replay(chaos)
        self.assertEqual(trace.switches, 0)

    def test_c9_one_slow_address_keeps_warp(self) -> None:
        """C9. Один адрес из трёх медленный полчаса: переходов нет. Качество
        проверки - по двум лучшим адресам, оценка не ниже 95 (по всем трём она
        держалась около 67, и одна проверка с задержкой уводила трафик)."""
        self.without_masque()
        chaos = Chaos([("one", 1800)], CALM + 1800 + 300)
        trace = self.replay(chaos)
        self.assertEqual(trace.switches, 0)
        self.assertGreaterEqual(min(row["quality"] for row in trace.window()), 95)

    def test_c10_six_calm_hours_with_noise(self) -> None:
        """C10. Шесть спокойных часов, каждое рукопожатие медленное с вероятностью 3 %:
        переходов и сообщений нет."""
        self.without_masque()
        chaos = Chaos([], CALM + 6 * 3600, target_noise=0.03, seed=11)
        chaos.end = chaos.total
        trace = self.replay(chaos)
        self.assertEqual(trace.switches, 0)
        self.assertEqual(trace.total("notices"), 0)

    def test_c11_return_through_noise(self) -> None:
        """C11. Перебой 120 с, затем час, в котором 2 % проверок медленные целиком:
        первый возврат не позже 300 с после перебоя (измерено: 80 с). Две медленные
        проверки подряд при этом зерне выпадают трижды и уводят трафик ненадолго."""
        self.without_masque()
        chaos = Chaos([("bad", 120)], CALM + 120 + 3600, tick_noise=0.02, seed=7)
        trace = self.replay(chaos)
        self.assertLessEqual(trace.return_after(CALM + 120), 300)

    def test_c12_flapping_with_two_minute_lulls(self) -> None:
        """C12. Перебой 30 с, затишье 120 с - час: один возврат в затишье, после
        него срок проверки 180 с (затишье ×1,5) и новых возвратов в затишья нет;
        измерено: 4 перехода, возврат через 170 с после конца."""
        self.without_masque()
        chaos = Chaos(pattern([("bad", 30), ("good", 120)], 3600), CALM + 3600 + 1800)
        trace = self.replay(chaos)
        self.assertLessEqual(trace.switches, 6)
        self.assertLessEqual(trace.return_after(trace.last_bad_end()), 200)

    def test_c13_flapping_with_long_lulls(self) -> None:
        """C13. Перебой 30 с, затишье 200 с - два часа: срок проверки не больше
        600 с, не больше 20 переходов в час, на медленном WARP не больше 6 %.
        Измерено: срок до 247 с, 36 переходов за два часа, на медленном WARP 180 с
        (2,5 %), соединения через WARP не обрывались."""
        self.without_masque()
        chaos = Chaos(pattern([("bad", 30), ("good", 200)], 7200), CALM + 7200 + 1800)
        trace = self.replay(chaos)
        self.assertLessEqual(trace.max_hold, 600)
        self.assertLessEqual(trace.switches, 40)
        self.assertLessEqual(trace.degraded() / 7200, 0.06)

    def test_c14_dead_tunnel_moves_to_masque(self) -> None:
        """C14. Рукопожатие свежее, соединения не открываются 10 минут, MASQUE исправен:
        уход за 2 проверки с обрывом соединений через WARP, проба MASQUE через
        300 с, через WARP по MASQUE через 400 с после ухода."""
        chaos = Chaos([("dead", 600)], CALM + 600 + 1200, affects=("wireguard",))
        trace = self.replay(chaos)
        departure = trace.departures[0]
        self.assertLessEqual(departure - CALM, STEP)
        self.assertEqual([row["t"] for row in trace.rows if row["cuts_warp"]], [departure])
        masque = [row["t"] for row in trace.rows if row["transport"] == "masque"]
        self.assertLessEqual(masque[0] - departure, 310)
        back = [row["t"] for row in trace.rows if row["mode"] == "warp" and row["transport"] == "masque"]
        self.assertLessEqual(back[0] - departure, 420)

    def test_c16_server_offline_changes_nothing(self) -> None:
        """C16. Сервер 10 минут без связи совсем: ни перехода, ни пробы, ни
        переподключения, ни сообщения; оценка и срок после перерыва те же."""
        chaos = Chaos([], CALM + 3600, offline=(1200, 1800))
        chaos.end = chaos.total
        trace = self.replay(chaos)
        self.assertEqual(trace.switches, 0)
        self.assertEqual(trace.transport_changes, 0)
        self.assertEqual(trace.total("notices"), 0)
        self.assertEqual(self.server.masque_restarts, 0)
        before = [row for row in trace.rows if row["t"] == 1190][0]
        after = [row for row in trace.rows if row["t"] == 1790][0]
        self.assertEqual((before["quality"], before["credit"]), (after["quality"], after["credit"]))
        self.assertFalse([line for line in self.logged if "переподключение WARP" in line])


class WeakTargetTests(ChaosCase):
    """Один проверочный адрес из трёх через WARP не отвечает или медленный, остальные - быстро."""

    def test_c19_one_silent_address_does_not_keep_traffic_direct(self) -> None:
        """C19. Перебой 60 с, затем 2 часа WARP исправен, но один адрес через него не
        отвечает (или отвечает за 1,5 с). Измерено: возврат через 80 с после
        перебоя, переходов больше нет, оценка 100. Прежняя логика: возврат через
        300 с. Качество по всем трём адресам (без кворума) не возвращало совсем:
        оценка застревала на 67-83, ниже порога возврата 90."""
        self.without_masque()
        for kind in ("onedead", "onemedium"):
            with self.subTest(kind=kind):
                chaos = Chaos([("bad", 60), (kind, 7200)], CALM + 60 + 7200)
                chaos.end = CALM + 60
                trace = self.replay(chaos)
                self.assertLessEqual(trace.return_after(CALM + 60), 120)
                self.assertEqual(trace.switches, 2)
                self.assertGreaterEqual(min(row["quality"] for row in trace.window(CALM + 600, chaos.total)), 95)
                self.doCleanups()
                self.setUp()
                self.without_masque()

    def test_c20_one_silent_address_from_the_start(self) -> None:
        """C20. Один адрес не отвечает через WARP с самого запуска: включение через
        60 с, как обычно, и как в прежней логике (по всем трём адресам без кворума
        сторож оставался в «включается»)."""
        self.without_masque()
        chaos = Chaos([], 3600)
        chaos.kinds = ["onedead"] * 3600
        trace = self.replay(chaos)
        self.assertLessEqual(trace.rows[[row["mode"] for row in trace.rows].index("warp")]["t"], 70)
        self.assertEqual(trace.switches, 0)


class TransportStarvationTests(ChaosCase):
    """Один протокол не отвечает совсем, другой - с перебоями: трафик не ждёт на молчащем."""

    def test_c21_dead_wireguard_does_not_hold_the_traffic_while_masque_is_clean(self) -> None:
        """C21. WireGuard мёртв 4 часа (рукопожатие есть, соединений нет), MASQUE: 240 с
        с задержкой, 660 с исправен. Измерено: на мёртвом WireGuard при исправном
        MASQUE 640 с за 4 часа, самое долгое 190 с; хорошего WARP 56 % (MASQUE
        исправен 73 % времени, остальное - срок проверки после каждого перебоя).
        Прежняя логика до MASQUE не доходила: 99,9 % напрямую. Без отметки
        «отложенный протокол отвечал» - 7180 с на мёртвом WireGuard, самое долгое
        3790 с: трафик ждал конца отсрочки MASQUE (20-80 минут)."""
        hours = 4
        chaos = Chaos([], CALM + hours * 3600 + 3600)
        original = chaos.kind

        def kind(second: int, transport: str) -> str:
            if CALM <= second and transport == "wireguard":
                return "dead"
            if CALM <= second < CALM + hours * 3600:
                return "bad" if (second - CALM) % 900 < 240 else "good"
            return original(second, transport)

        chaos.kind = kind
        chaos.end = CALM + hours * 3600
        trace = self.replay(chaos)
        stuck = longest = run = 0
        for row in trace.window():
            if row["transport"] == "wireguard" and not chaos.bad(row["t"], "masque"):
                stuck += STEP
                run += STEP
                longest = max(longest, run)
            else:
                run = 0
        self.assertLessEqual(stuck, 1200)
        self.assertLessEqual(longest, 400)
        self.assertGreaterEqual(trace.good_warp_share(), 0.5)

    def test_c22_pinned_choppy_masque_is_restarted(self) -> None:
        """C22. Закреплённый MASQUE застрял в состоянии «60 с с задержкой, 30 с
        исправен», которое лечит только перезапуск usque. Измерено: перезапуск
        через 120 с после ухода, возврат через 90 с после него, напрямую 2 % трёх
        часов. Прежняя логика: 3 часа напрямую, ни одного перезапуска. Пока
        перезапуск ждал, чтобы соединения через WARP кончились сами, - тоже
        (по сроку они не обрывались: ни один перебой не длиннее 120 с)."""
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.transport_pin_file.write_text("masque\n", encoding="utf-8")
        chaos = Chaos([], CALM + 3 * 3600)
        seen: dict = {}
        server = self.server

        def kind(second: int, transport: str) -> str:
            if second < CALM:
                return "good"
            seen.setdefault("restarts", server.masque_restarts)
            if server.masque_restarts == seen["restarts"]:
                return "bad" if (second - CALM) % 90 < 60 else "good"
            seen.setdefault("fixed", second)
            return "good"

        chaos.kind = kind
        chaos.end = CALM + 60
        trace = self.replay(chaos)
        self.assertIn("fixed", seen)
        self.assertLessEqual(seen["fixed"] - CALM, 300)
        self.assertLessEqual(trace.return_after(seen["fixed"]), 120)
        self.assertGreaterEqual(trace.good_warp_share(CALM, chaos.total), 0.9)

    def test_c23_choppy_start_moves_to_masque(self) -> None:
        """C23. Запуск, WireGuard час через проверку с задержкой, MASQUE исправен.
        Измерено: уход из «включается» через 300 с, через WARP по MASQUE через
        420 с после запуска. Прежняя логика: через WARP только через 3650 с, когда
        перебои кончились; без «включается → напрямую» - так же, ни пробы, ни
        сообщения."""
        chaos = Chaos([], 3600 + 1200, affects=("wireguard",))
        chaos.kinds = (["bad"] * 10 + ["good"] * 10) * 180 + ["good"] * 1200
        chaos.end = 3600
        trace = self.replay(chaos)
        on_masque = [row["t"] for row in trace.rows if row["mode"] == "warp" and row["transport"] == "masque"]
        self.assertTrue(on_masque)
        self.assertLessEqual(on_masque[0], 600)
        self.assertGreaterEqual(trace.good_warp_share(0, 3600), 0.8)

    def test_c24_transports_stall_in_turn(self) -> None:
        """C24. Протоколы попадают в перебои по очереди: 40 минут WireGuard, затем
        40 минут MASQUE, 8 часов. Измерено: напрямую при исправном другом
        протоколе 3600 с, самое долгое 300 с (срок пробы); хорошего WARP 83 %.
        Прежняя логика: 14340 с, самое долгое 2390 с. С отсрочкой, которая
        удваивается и протоколу, долго работавшему перед перебоем, - 9270 с,
        самое долгое 2390 с: трафик ждал напрямую весь перебой."""
        hours, period = 8, 2400
        chaos = Chaos([], CALM + hours * 3600 + 3600)

        def kind(second: int, transport: str) -> str:
            if not CALM <= second < CALM + hours * 3600:
                return "good"
            bad = "wireguard" if ((second - CALM) // period) % 2 == 0 else "masque"
            return "bad" if transport == bad else "good"

        chaos.kind = kind
        chaos.end = CALM + hours * 3600
        trace = self.replay(chaos)
        waiting = longest = run = 0
        for row in trace.window():
            other = "masque" if row["transport"] == "wireguard" else "wireguard"
            if row["mode"] != "warp" and chaos.bad(row["t"], row["transport"]) and not chaos.bad(row["t"], other):
                waiting += STEP
                run += STEP
                longest = max(longest, run)
            else:
                run = 0
        self.assertLessEqual(longest, 400)
        self.assertLessEqual(waiting, 5400)
        self.assertGreaterEqual(trace.good_warp_share(), 0.75)


class ReturnToWireguardTests(ChaosCase):
    """Возврат с запасного MASQUE на WireGuard: когда перебои кончились, и без «качелей», пока они идут.

    MASQUE в этих картинах исправен всё время, перебои - только у WireGuard.
    Пока трафик идёт через MASQUE, сторож проверяет WireGuard на служебном
    интерфейсе: проигрыватель отвечает через него так, как WireGuard работает в
    эту секунду.
    """

    @staticmethod
    def returns(trace: Trace) -> list[int]:
        """Когда сторож сам вернул трафик с исправного MASQUE на WireGuard."""
        return [
            after["t"] for before, after in zip(trace.rows, trace.rows[1:])
            if before["mode"] == "warp" and before["transport"] == "masque" and after["transport"] == "wireguard"
        ]

    @staticmethod
    def fallbacks(trace: Trace) -> list[int]:
        """Когда сторож ушёл с WireGuard на MASQUE."""
        return [
            after["t"] for before, after in zip(trace.rows, trace.rows[1:])
            if before["transport"] == "wireguard" and after["transport"] == "masque"
        ]

    @staticmethod
    def series(trace: Trace) -> list[tuple[int, int]]:
        """Проверки WireGuard на служебном интерфейсе: начало и конец каждой серии."""
        result: list[list[int]] = []
        for moment in sorted(set(trace.side_probes)):
            if result and moment - result[-1][1] <= 60:
                result[-1][1] = moment
            else:
                result.append([moment, moment])
        return [(start, end) for start, end in result]

    @staticmethod
    def direct_after(trace: Trace, moment: int) -> int:
        """Сколько секунд после момента новые соединения шли напрямую, пока туннель не взял их снова."""
        seconds = 0
        for row in trace.rows:
            if row["t"] < moment:
                continue
            if row["mode"] == "warp":
                break
            seconds += STEP
        return seconds

    def test_c25_wireguard_takes_the_traffic_back_when_the_chaos_is_over(self) -> None:
        """C25. Картина владельца полтора часа только у WireGuard, затем затишье.
        Измерено: MASQUE берёт трафик через 6,8 мин; за время перебоев две серии
        проверок WireGuard, обе кончились на первой же проверке с задержкой;
        третья серия началась через 39 мин после конца перебоев и после 30 минут
        без задержек (срок удвоен: прошлые проверки были неудачными) вернула
        трафик на WireGuard - через 69 мин после конца перебоев, один раз; на
        время смены напрямую 70 с; хорошего WARP за всё время 95,3 %. Прежняя
        логика: сервер оставался на MASQUE, пока тот работал."""
        chaos = Chaos(pattern(OWNER_CHAOS, 90 * 60), CALM + 90 * 60 + 80 * 60, affects=("wireguard",))
        trace = self.replay(chaos)
        returns = self.returns(trace)
        self.assertEqual(len(returns), 1, returns)
        self.assertGreater(returns[0], chaos.end, "пока у WireGuard перебои, трафик остаётся на MASQUE")
        self.assertLessEqual(returns[0] - chaos.end, 75 * 60)
        self.assertEqual(self.fallbacks(trace)[1:], [], "после возврата WireGuard трафик держит")
        self.assertEqual((trace.rows[-1]["mode"], trace.rows[-1]["transport"]), ("warp", "wireguard"))
        self.assertLessEqual(self.direct_after(trace, returns[0]), 100)
        series = self.series(trace)
        during = [item for item in series if item[0] < chaos.end]
        self.assertLessEqual(len(during), 3)
        for start, end in during:
            self.assertLessEqual(end - start, 150, "серия кончается на первой проверке с задержкой")
        self.assertGreaterEqual(trace.good_warp_share(CALM, chaos.total), 0.93)
        self.assertLessEqual(trace.total("notices"), 3)

    def test_c26_six_hours_of_chaos_do_not_swing_the_traffic(self) -> None:
        """C26. Картина владельца шесть часов только у WireGuard. Измерено: трафик
        всё время после перехода идёт через MASQUE, возвратов нет; проверок
        WireGuard четыре серии - через 30 мин, затем через 30 мин, 1 ч и 2 ч после
        неудачи, - и каждая кончилась не позже чем через 60 с; хорошего WARP
        98,1 %."""
        chaos = Chaos(pattern(OWNER_CHAOS, 6 * 3600), CALM + 6 * 3600, affects=("wireguard",))
        trace = self.replay(chaos)
        self.assertEqual(self.returns(trace), [])
        self.assertEqual(trace.transport_changes, 1)
        on_masque = [row["t"] for row in trace.rows if row["mode"] == "warp" and row["transport"] == "masque"]
        self.assertEqual([moment for moment in trace.departures if moment > on_masque[0]], [])
        series = self.series(trace)
        self.assertLessEqual(len(series), 5)
        gaps = [after[0] - before[1] for before, after in zip(series, series[1:])]
        self.assertEqual(gaps, sorted(gaps), "каждая следующая проверка - позже предыдущей")
        for start, end in series:
            self.assertLessEqual(end - start, 150)
        self.assertGreaterEqual(trace.good_warp_share(), 0.95)

    def test_c27_lull_between_two_waves_does_not_bring_the_traffic_back(self) -> None:
        """C27. 40 минут перебоев WireGuard, 45 минут затишья, снова час перебоев,
        затем затишье. Измерено: первая серия проверок попала в перебои; вторая
        началась в затишье, шла 17 минут без задержек и кончилась на второй
        волне - трафик с MASQUE не уходил. После конца перебоев третья серия за
        30 минут вернула трафик на WireGuard - через 31 мин, один раз; хорошего
        WARP за всё время 96,7 %, обрывов соединений через WARP два (переход на
        MASQUE и возврат). С одинаковым сроком в 15 минут вторая серия
        возвращала трафик за 100 с до второй волны: 470 с напрямую, ещё два
        обрыва, хорошего WARP 93,5 % - поэтому после неудачной проверки срок
        удвоен."""
        spans = pattern(OWNER_CHAOS, 2400) + [("good", 2700)] + pattern(OWNER_CHAOS, 3600)
        chaos = Chaos(spans, CALM + 2400 + 2700 + 3600 + 100 * 60, affects=("wireguard",))
        trace = self.replay(chaos)
        returns = self.returns(trace)
        second_wave = CALM + 2400 + 2700
        self.assertEqual(len(returns), 1, returns)
        self.assertGreater(returns[0], chaos.end)
        self.assertLessEqual(returns[0] - chaos.end, 45 * 60)
        self.assertEqual(len(self.fallbacks(trace)), 1, "с WireGuard на MASQUE сторож ушёл один раз, в начале")
        # Серия, начатая в затишье, дошла до второй волны и на ней кончилась.
        lull = [item for item in self.series(trace) if CALM + 2400 <= item[0] < second_wave]
        self.assertEqual(len(lull), 1, lull)
        self.assertGreaterEqual(lull[0][1] - lull[0][0], 15 * 60)
        self.assertLessEqual(lull[0][1] - second_wave, 60)
        on_masque = [row["t"] for row in trace.rows if row["mode"] == "warp" and row["transport"] == "masque"]
        self.assertEqual([moment for moment in trace.departures if on_masque[0] < moment < returns[0]], [])
        self.assertEqual((trace.rows[-1]["mode"], trace.rows[-1]["transport"]), ("warp", "wireguard"))
        self.assertLessEqual(trace.total("cuts_warp"), 2)
        self.assertGreaterEqual(trace.good_warp_share(CALM, chaos.total), 0.95)


if __name__ == "__main__":
    unittest.main()
