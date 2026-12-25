"""Самый быстрый путь: правило задержки в выборе пути.

Найдено на рабочем каскаде 2026-12-24 (три EXIT, все устойчивы и на прямом
транспорте; основной отвечает за 60 мс, резервный за 50, третий за 28). Трафик
стоял на резервном EXIT: часом раньше он ушёл на него с третьего по правилу
скорости (592,9 против 438,4 Мбит/с). Плановый выбор кончился строкой

    трафик остался на резервный EXIT; замеры: основной EXIT - 347,6 и 308,4 и
    352,2 Мбит/с; резервный EXIT - 176,0 и 398,3 Мбит/с; третий EXIT - 415,8 и
    371,2 и 429,6 Мбит/с

Вопрос владельца: почему действующий путь - резервный, а не третий, хотя третий
быстрее и отвечает с меньшей задержкой. В выборе задержка не сравнивалась вовсе:
она только упорядочивала выигравших по скорости, а для перехода по скорости
нужны два круга с перевесом в 1,25 раза. Сравнивалась она лишь в сравнении
кандидата рядом: при признаках деградации либо, с холодным резервом, на проверке
туннеля отдыхающего пути. Срок такой проверки по расписанию (2-6 часов)
отсчитывается заново после каждого выбора, так что при ежечасном плановом выборе
она не наступает; остаётся внеочередная - после смены сердцебиения сервера или
отказа отдыхающего пути.

Теперь выбор, в котором по скорости никто не выиграл, переводит трафик на путь,
который отвечает заметно быстрее (на 20% и 20 мс, как в сравнении рядом), за
время выбора ничего не терял и по двум и более общим кругам замеров загружает не
меньше действующего. Требование владельца прежнее: путь с наибольшей скоростью и
лучшим качеством, без метаний. Поэтому условие - «не медленнее», а не
«действующий не быстрее в 1,25 раза», а путь, взявший трафик по задержке, должен
его удержать: отдал раньше чем через сутки - правило задержки для него встаёт на
паузу от суток до недели (KeepTests, SimulationTests). Пауза прореживает
переходы, пока перевес более быстрого пути возвращается чаще раза в сутки; когда
реже - пара переходов приходится на возвращение или на каждое второе
(test_daily_return_of_the_advantage_costs_a_pair_of_moves_every_other_day).
"""

from __future__ import annotations

import io
import json
import random
import unittest
from unittest import mock

import test_cold_standby
from test_fastest_rechoice import LEAVE, PLAN, RechoiceCase
from test_standby_exit import PRIMARY, STANDBY, selector
from test_three_paths import THIRD

# Замер не в счёт: адрес проверки отказал.
REFUSED = {"bytes": 0, "seconds": 0.0, "code": "429", "kbit": 0, "rate": 0, "ok": False, "void": True}
# Причина перехода по задержке с резервного EXIT на третий, без скоростей.
QUICKER = "третий EXIT отвечает за 28 мс, резервный EXIT - за 50 мс, и загружает не меньше: "
SLOWER = "третий EXIT отвечает быстрее, но загружает меньше"
HOUR = 3600


class LatencyCase(RechoiceCase):
    """Задержки рабочего каскада: основной 60 мс, резервный 50, третий 28.

    Скорость пути в self.mbit - число, очередь чисел либо функция без аргументов;
    None в очереди - замер не в счёт (адрес проверки отказал).
    """

    LATENCY = {PRIMARY: 60, STANDBY: 50, THIRD: 28}

    def install_latency(self) -> None:
        super().install_latency()
        self.latency.update({name: delay / 1000 for name, delay in self.LATENCY.items()})

    def install_speed(self) -> None:
        super().install_speed()
        inner = selector.measure_transfer

        def measure(cfg, name: str, megabytes: int, *method) -> dict:
            speed = self.mbit[name]
            if callable(speed):
                self.mbit[name] = speed()
                try:
                    return inner(cfg, name, megabytes, *method)
                finally:
                    self.mbit[name] = speed
            if isinstance(speed, list) and speed[0] is None:
                if len(speed) > 1:
                    speed.pop(0)
                self.measured.append(name)
                return dict(REFUSED)
            return inner(cfg, name, megabytes, *method)

        patcher = mock.patch.object(selector, "measure_transfer", measure)
        patcher.start()
        self.addCleanup(patcher.stop)

    def on_standby(self) -> None:
        """Трафик на резервном EXIT (50 мс); следующий выбор - плановый, через час."""
        code, _output, errors = self.command(selector.command_use, path=STANDBY)
        self.assertEqual(code, 0, errors)
        selector.write_mode(self.cfg, "auto")
        self.assertEqual(self.state()["active"], STANDBY)

    def choose(self, speeds: dict[str, object]) -> dict:
        """Дождаться планового выбора и провести его с такими скоростями путей."""
        self.started(PLAN)
        self.mbit.update(
            {name: list(value) if isinstance(value, list) else value for name, value in speeds.items()}
        )
        self.measured.clear()
        self.messages.clear()
        return self.finished()

    def decision(
        self, speeds: dict[str, list[float | None]], latency: dict[str, int] | None = None,
        active: str = STANDBY, change=None, final: bool = False,
    ) -> tuple[str, object]:
        """Решение выбора, который идёт две минуты, по готовым замерам.

        speeds - Мбит/с пути по кругам: None - в этом круге путь не измерен, 0 -
        загрузка не прошла; latency - задержки путей за выбор, мс; change - что
        ещё поменять в состоянии или в выборе.
        """
        state = self.state()
        state["active"] = active
        delays = latency or self.LATENCY
        initial = selector.new_initial(self.now - 120, PLAN)
        initial["round"] = max(len(values) for values in speeds.values())
        initial["samples"] = {name: [10, 10, 10, 10 * delay, 30, 0] for name, delay in delays.items()}
        initial["checks"] = {name: [[1, 0]] * 9 for name in delays}
        initial["speeds"] = {
            name: [
                [number, int(value * 1000), int(value > 0)]
                for number, value in enumerate(values, 1)
                if value is not None
            ]
            for name, values in speeds.items()
        }
        if change:
            change(state, initial)
        return selector.initial_step(self.cfg, state, initial, self.now, final)

    def screen_text(self, state: dict) -> str:
        """Экран exit-path status одной строкой: длинные значения на нём перенесены."""
        return " ".join(self.screen(state).split())

    def answering(self, *names: str, answers: bool) -> None:
        """Серверы этих путей отвечают либо молчат на обоих транспортах."""
        for name in names:
            for transport in ("awg", "tls"):
                self.passes[(name, transport)] = answers

    def loaded(self, name: str, every: int, checks: int) -> dict:
        """Путь name несёт трафик и на каждой every-й проверке теряет одно подключение
        из трёх; checks проверок либо до ухода трафика с пути."""
        state = self.state()
        self.assertEqual(state["active"], name)
        for number in range(checks):
            self.slow[name] = int(number % every == 0)
            state = self.step()
            if state["active"] != name:
                break
        self.slow[name] = 0
        return state

    def carrying(self, checks: int, every: int = 20, leave: bool = False) -> list[tuple[str, str]]:
        """Каждый путь, пока несёт трафик, на каждой every-й проверке теряет одно
        подключение из трёх; остальные пути чисты. checks проверок либо, с leave, до
        первого перехода трафика. Вернуть переходы: откуда и куда."""
        moves = []
        active = self.state()["active"]
        for number in range(checks):
            for name in self.cfg.names:
                self.slow[name] = int(name == active and number % every == 0)
            state = self.step()
            if state["active"] != active:
                moves.append((active, state["active"]))
                active = state["active"]
                if leave:
                    break
        for name in self.cfg.names:
            self.slow[name] = 0
        return moves

    def count(self, state: dict) -> tuple[int, str, dict]:
        """Особый счёт: когда трафик перешёл по задержке, кто его тогда взял и паузы."""
        return state["latency_seat"], state["latency_taker"], state["latency_hold"]

    def lossy_until_choice(self, name: str, every: int = 20) -> None:
        """Путь name несёт трафик и на каждой every-й проверке теряет одно подключение
        из трёх, пока не начнётся плановый выбор."""
        for number in range(1000):
            self.slow[name] = int(number % every == 0)
            if (self.step()["initial"] or {}).get("after") == PLAN:
                break
        self.slow[name] = 0
        self.assertEqual((self.state()["initial"] or {}).get("after"), PLAN)

    def waiting(self) -> dict:
        """Довести идущий выбор до решения, пока маршрут перевести не удаётся: выбранный
        путь ждёт перевода трафика. Вернуть выбор."""
        with mock.patch.object(selector, "set_route", return_value=False):
            for _ in range(80):
                initial = self.step()["initial"]
                if isinstance(initial, dict) and initial.get("ready"):
                    return initial
        self.fail("выбор не кончился решением")

    def fails_before_the_move(self, name: str) -> dict:
        """Действующий путь name перестаёт отвечать раньше, чем маршрут удалось
        перевести; затем маршрут переводится. Вернуть состояние после перевода."""
        with mock.patch.object(selector, "set_route", return_value=False):
            self.answering(name, answers=False)
            self.steps(4)
        self.assertGreaterEqual(self.state()["paths"][name]["fail"], self.cfg.fail_threshold)
        return self.step()

    def edit(self, **values: object) -> None:
        """Записать значения в файл состояния рукой, как это сделал бы человек."""
        path = self.cfg.state_dir / "state.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        document.update(values)
        path.write_text(json.dumps(document, ensure_ascii=False) + "\n", encoding="utf-8")

    def shown(self) -> None:
        """Всё, что показывает exit-path status: текст, экран и строки --report."""
        state, mode = self.state(), selector.read_mode(self.cfg)
        selector.status_lines(self.cfg, state, mode, self.now)
        for width in (60, 100):
            ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=width)
            selector.status_screen(self.cfg, state, mode, self.now, ui)
        selector.report_rows(self.cfg, state, mode, self.now)


class OwnerCaseTests(LatencyCase):
    """Случай владельца: те же замеры и задержки, что в его exit-path status."""

    # Как замеры легли по кругам, из вывода не видно. Здесь раскладка, которая
    # даёт ту же строку: в первом круге оба пути обогнали резервный (176,0 после
    # повтора службы) по правилу скорости, во втором (398,3) - ни один, а дальше
    # отказывал адрес проверки: в третьем круге - резервному, в четвёртом - всем.
    SPEEDS = {
        STANDBY: [170.0, 176.0, 398.3, None],
        PRIMARY: [347.6, 308.4, 352.2, None],
        THIRD: [415.8, 371.2, 429.6, None],
    }
    MEASURES = (
        "основной EXIT - 347,6 и 308,4 и 352,2 Мбит/с{}; резервный EXIT - 176,0 и 398,3 Мбит/с{}; "
        "третий EXIT - 415,8 и 371,2 и 429,6 Мбит/с{}"
    )

    def setUp(self) -> None:
        super().setUp()
        # Часом раньше: трафик уходит с третьего на резервный по правилу скорости.
        self.mbit.update({PRIMARY: 350.0, STANDBY: 592.9, THIRD: 438.4})
        self.started(PLAN)
        self.until(lambda state: state["active"] == STANDBY, limit=40)
        self.assertEqual(
            self.state()["reason"],
            "плановый выбор пути: резервный EXIT загружает 592,9 Мбит/с, третий EXIT - 438,4 Мбит/с",
        )

    def test_traffic_moves_to_the_path_that_answers_quicker_and_is_not_slower(self) -> None:
        # Третий отдал трафик по скорости, но получал его не по задержке: паузы у
        # него нет, и трафик возвращается сразу.
        self.assertEqual(self.state()["latency_hold"], {})
        state = self.choose(self.SPEEDS)
        self.assertEqual(state["active"], THIRD)
        # Скорость пути - медиана его кругов: 415,8 у третьего, (176,0 + 398,3) / 2
        # у резервного.
        reason = "плановый выбор пути: " + QUICKER + "415,8 Мбит/с против 287,1 Мбит/с"
        self.assertEqual(state["reason"], reason)
        self.assertEqual(
            self.notices[-1],
            f"Зарубежный трафик переведён: резервный EXIT → третий EXIT. Причина: {reason}.",
        )
        measures = self.MEASURES.format(", 60 мс", ", 50 мс", ", 28 мс")
        self.assertIn(f"плановый выбор пути: замеры: {measures}", self.messages)
        self.assertIn(
            f"  последний выбор пути: 0 с назад; плановый выбор пути: выбран третий EXIT; замеры: {measures}",
            self.status_text(),
        )
        self.assertIn(f"Переключение 0 с назад · резервный EXIT → третий EXIT · {reason}", self.screen_text(state))
        # Правило скорости исчерпало свои круги; правило задержки новых не просило.
        self.assertEqual(len(self.measured), 1 + 3 * selector.INITIAL_MAX_ROUNDS)

    def test_with_the_rule_off_the_choice_ends_as_it_did_on_the_cascade(self) -> None:
        self.cfg.choice_latency = False
        state = self.choose(self.SPEEDS)
        self.assertEqual(state["active"], STANDBY)
        # Строка владельца, слово в слово.
        self.assertEqual(
            state["last_choice"]["text"],
            "плановый выбор пути: трафик остался на резервный EXIT; замеры: " + self.MEASURES.format("", "", ""),
        )
        self.assertIn("плановый выбор пути: трафик остаётся на резервный EXIT", self.messages)
        self.assertNotIn("по задержке", self.status_text())
        self.assertNotIn("По задержке", self.screen(state))

    def test_other_layouts_of_the_same_measurements_move_the_traffic_too(self) -> None:
        # Замеры резервного пришлись на первый и третий круги либо на второй и третий.
        others = {PRIMARY: [347.6, 308.4, 352.2, None], THIRD: [415.8, 371.2, 429.6, None]}
        for standby in ([176.0, None, 398.3, None], [None, 176.0, 398.3, None]):
            with self.subTest(standby=standby):
                action, detail = self.decision({STANDBY: standby, **others})
                self.assertEqual((action, detail[0]), ("switch", THIRD))
        # Общий круг с третьим у резервного один: по одному кругу трафик не переходит.
        self.assertEqual(
            self.decision({STANDBY: [176.0, None, None, 398.3], **others}),
            ("stay", "третий EXIT отвечает быстрее, но общих кругов замеров меньше двух"),
        )


class RuleTests(LatencyCase):
    """Правило по готовым замерам: трафик на резервном (50 мс), третий отвечает за 28 мс."""

    def test_equal_speed_in_two_rounds_moves_the_traffic(self) -> None:
        reason = "плановый выбор пути: " + QUICKER + "390,0 Мбит/с против 390,0 Мбит/с"
        self.assertEqual(
            self.decision({STANDBY: [400.0, 380.0], PRIMARY: [300.0], THIRD: [400.0, 380.0]}),
            ("switch", (THIRD, reason, selector.BY_LATENCY)),
        )

    def test_slower_path_does_not_get_the_traffic_and_the_choice_says_why(self) -> None:
        # Скорость по двум кругам ниже, хоть на немного: 389,5 против 390.
        self.assertEqual(
            self.decision({STANDBY: [400.0, 380.0], PRIMARY: [300.0], THIRD: [400.0, 379.0]}), ("stay", SLOWER)
        )
        # Первый же замер ниже: решающий круг ради него не запрашивается.
        self.assertEqual(self.decision({STANDBY: [400.0], PRIMARY: [300.0], THIRD: [399.0]}), ("stay", SLOWER))
        # Скорость по трём кругам не ниже (у действующего был провал замера: 380
        # против 400), но последний общий круг проигран по правилу скорости. Сказано
        # именно это: «загружает меньше» спорило бы с замерами в той же строке.
        others = {PRIMARY: [190.0], THIRD: [400.0, 400.0, 390.0]}
        self.assertEqual(
            self.decision({STANDBY: [160.0, 380.0, 500.0], **others}),
            ("stay", "третий EXIT отвечает быстрее, но последний круг замеров проиграл"),
        )
        # Тот же провал без проигранного последнего круга трафик переводит.
        self.assertEqual(self.decision({STANDBY: [160.0, 380.0, 400.0], **others})[0], "switch")

    def test_small_latency_gain_is_not_worth_a_move(self) -> None:
        speeds = {STANDBY: [400.0, 400.0], PRIMARY: [300.0], THIRD: [420.0, 420.0]}
        # 31 мс против 50 - быстрее на 38%, но на 19 мс; 85 против 105 - на 20 мс, но
        # на 19%: нужны оба порога.
        for delay, mine in ((31, 50), (85, 105)):
            with self.subTest(delay=delay, mine=mine):
                delays = {PRIMARY: mine + 10, STANDBY: mine, THIRD: delay}
                self.assertEqual(self.decision(speeds, delays), ("stay", ""))
        action, _detail = self.decision(speeds, {PRIMARY: 60, STANDBY: 50, THIRD: 30})
        self.assertEqual(action, "switch", "на 40% и 20 мс")

    def test_speed_winner_goes_before_the_quicker_path(self) -> None:
        # Основной выиграл у действующего два круга по правилу скорости, третий не
        # медленнее и отвечает быстрее всех: трафик получает выигравший по скорости.
        self.assertEqual(
            self.decision({STANDBY: [400.0, 400.0], PRIMARY: [520.0, 520.0], THIRD: [410.0, 410.0]}),
            ("switch", (PRIMARY, "плановый выбор пути: основной EXIT загружает 520,0 Мбит/с, "
                                 "резервный EXIT - 400,0 Мбит/с")),
        )
        # Пока правило скорости ждёт подтверждения, правило задержки молчит.
        self.assertEqual(
            self.decision({STANDBY: [400.0], PRIMARY: [520.0], THIRD: [410.0]}), ("confirm", [STANDBY, PRIMARY])
        )

    def test_unstable_path_does_not_get_the_traffic(self) -> None:
        speeds = {STANDBY: [400.0, 400.0], PRIMARY: [300.0], THIRD: [420.0, 420.0]}
        self.assertEqual(self.decision(speeds)[0], "switch")
        changes = {
            "не выдержал испытательный срок": lambda state, _initial: state.update(probation={THIRD: [1, self.now]}),
            "идёт запасным транспортом, а действующий - прямым": (
                lambda state, _initial: state["paths"][THIRD].update(transport="tls")
            ),
            "две из девяти последних проверок с потерей": (
                lambda _state, initial: initial["checks"].update({THIRD: [[1, 1]] * 2 + [[1, 0]] * 7})
            ),
            "не ответил на последней проверке": lambda state, _initial: state["paths"][THIRD].update(fail=1),
        }
        for title, change in changes.items():
            with self.subTest(title):
                self.assertEqual(self.decision(speeds, change=change), ("stay", ""))
        # Загрузка через путь во втором круге не прошла.
        self.assertEqual(self.decision(dict(speeds, **{THIRD: [420.0, 0]})), ("stay", ""))

    def test_path_that_lost_checks_does_not_get_the_traffic(self) -> None:
        # Переходу по скорости одна заминка за девять проверок не мешает. Переход
        # по задержке даёт меньше, и путь для него должен пройти весь выбор без
        # единой потери - проверок, оставшихся без ответа, и потерянных
        # подключений, - а за последний час, сколько о нём известно, быть чистым.
        lossy = "третий EXIT отвечает быстрее, но за последний час терял проверки"
        minute = self.now // 60

        def history(*items: list[int]):
            return lambda state, _initial: state["paths"][THIRD].update(quality=[list(item) for item in items])

        changes = {
            "одно подключение со второй попытки": lambda _state, initial: initial["samples"].update(
                {THIRD: [10, 10, 10, 280, 30, 1]}
            ),
            "одна проверка без ответа в начале выбора": lambda _state, initial: initial["samples"].update(
                {THIRD: [12, 11, 11, 308, 36, 0]}
            ),
            "двадцать минут назад туннель открывался и потерял подключение": history(
                [minute - 20, 18, 1, 0], [minute, 30, 0, 0]
            ),
        }
        speeds = {STANDBY: [400.0, 400.0], PRIMARY: [300.0], THIRD: [420.0, 420.0]}
        for title, change in changes.items():
            with self.subTest(title):
                self.assertEqual(self.decision(speeds, change=change), ("stay", lossy))
                # И решающего круга ради такого пути нет.
                once = {name: values[:1] for name, values in speeds.items()}
                self.assertEqual(self.decision(once, change=change), ("stay", lossy))
        # Путь нёс трафик полчаса назад и потерял одно подключение из 540: он чист.
        clean = history(*([minute - 59 + index, 18, int(index == 3), 0] for index in range(30)), [minute, 30, 0, 0])
        self.assertEqual(self.decision(speeds, change=clean)[1][0], THIRD)
        # Двадцать минут назад путь не ответил на проверке: это отказ, а не потери,
        # и после него путь проходит испытательный срок.
        failed = history([minute - 20, 0, 0, 3], [minute, 30, 0, 0])
        self.assertEqual(self.decision(speeds, change=failed)[1][0], THIRD)
        # Выигравшему по скорости та же заминка не мешает, как и раньше.
        faster = {STANDBY: [400.0, 400.0], PRIMARY: [300.0], THIRD: [520.0, 520.0]}
        self.assertEqual(self.decision(faster, change=changes["одно подключение со второй попытки"])[1][0], THIRD)

    def test_one_common_round_asks_for_a_decisive_one(self) -> None:
        speeds = {STANDBY: [400.0], PRIMARY: [300.0], THIRD: [410.0]}
        self.assertEqual(self.decision(speeds), ("confirm", [STANDBY, THIRD]))
        # Срок выбора вышел, кругов больше не будет: один общий круг трафик не переводит.
        self.assertEqual(
            self.decision(speeds, final=True),
            ("stay", "третий EXIT отвечает быстрее, но общих кругов замеров меньше двух"),
        )
        # Замер действующего пути во втором круге не в счёт: общий круг всё ещё один.
        again = {STANDBY: [400.0, None], PRIMARY: [300.0], THIRD: [410.0, 410.0]}
        self.assertEqual(self.decision(again), ("confirm", [STANDBY, THIRD]))
        # Четыре круга - предел одного выбора.
        spent = {STANDBY: [400.0, None, None, None], PRIMARY: [300.0], THIRD: [410.0] * 4}
        self.assertEqual(self.decision(spent)[0], "stay")

    def test_quickest_of_several_paths_wins_then_the_faster(self) -> None:
        # Трафик на основном (60 мс): и резервный, и третий отвечают заметно быстрее.
        speeds = {PRIMARY: [400.0, 400.0], STANDBY: [450.0, 450.0], THIRD: [410.0, 410.0]}
        delays = {PRIMARY: 60, STANDBY: 30, THIRD: 28}
        self.assertEqual(self.decision(speeds, delays, active=PRIMARY)[1][0], THIRD)
        self.assertEqual(self.decision(speeds, {**delays, THIRD: 30}, active=PRIMARY)[1][0], STANDBY)
        # Один общий круг: решающий круг - обоим, первым идёт путь с меньшей задержкой.
        once = {name: values[:1] for name, values in speeds.items()}
        self.assertEqual(self.decision(once, delays, active=PRIMARY), ("confirm", [PRIMARY, THIRD, STANDBY]))
        # Третий медленнее действующего: трафик получает резервный.
        slower = {**speeds, THIRD: [390.0, 390.0]}
        self.assertEqual(self.decision(slower, delays, active=PRIMARY)[1][0], STANDBY)

    def test_rule_can_be_switched_off(self) -> None:
        speeds = {STANDBY: [400.0, 380.0], PRIMARY: [300.0], THIRD: [400.0, 380.0]}
        self.assertEqual(self.decision(speeds)[0], "switch")
        self.cfg.choice_latency = False
        self.assertEqual(self.decision(speeds), ("stay", ""))
        self.assertEqual(self.decision({STANDBY: [400.0], PRIMARY: [300.0], THIRD: [410.0]}), ("stay", ""))


class ChoiceRunTests(LatencyCase):
    """Выбор целиком: проверки, круги замеров, переход."""

    SPEEDS = {PRIMARY: 300.0, STANDBY: 400.0, THIRD: 410.0}

    def test_first_round_without_a_speed_winner_gets_a_decisive_round(self) -> None:
        self.on_standby()
        self.mbit.update(self.SPEEDS)
        self.started(PLAN)
        self.measured.clear()
        self.methods.clear()
        # Первый круг - все пути: по скорости никто не выиграл, третий отвечает
        # быстрее и не медленнее. Один замер трафик не переводит.
        self.until(lambda state: int((state["initial"] or {}).get("round") or 0) == 2, limit=20)
        self.assertEqual(self.state()["active"], STANDBY)
        self.assertIn("круг замеров 2: подтверждение", self.status_text())
        self.until(lambda state: state["active"] == THIRD, limit=10)
        self.assertEqual(self.measured, [STANDBY, PRIMARY, THIRD, STANDBY, THIRD])
        # Решающий круг вдвое дольше обычного.
        self.assertEqual([method[1:] for method in self.methods[-2:]], [(200, 4, 4), (200, 4, 4)])
        self.assertEqual(
            self.state()["reason"], "плановый выбор пути: " + QUICKER + "410,0 Мбит/с против 400,0 Мбит/с"
        )

    def test_decisive_round_that_shows_a_slower_path_keeps_the_traffic(self) -> None:
        self.on_standby()
        self.mbit.update(self.SPEEDS)
        state = self.choose({THIRD: [410.0, 380.0]})
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.measured, [STANDBY, PRIMARY, THIRD, STANDBY, THIRD])
        self.assertIn("плановый выбор пути: трафик остаётся на резервный EXIT", self.messages)
        self.assertIn(f"плановый выбор пути: {SLOWER}", self.messages)
        self.assertIn(
            f"плановый выбор пути: трафик остался на резервный EXIT; {SLOWER}; замеры: основной EXIT - "
            "300,0 Мбит/с, 60 мс; резервный EXIT - 400,0 и 400,0 Мбит/с, 50 мс; третий EXIT - 410,0 и 380,0 "
            "Мбит/с, 28 мс",
            self.status_text(),
        )
        self.assertIn(f"трафик остался на резервный EXIT; {SLOWER}; замеры: ", self.screen_text(state))

    def test_slower_first_measurement_costs_no_extra_round(self) -> None:
        self.on_standby()
        self.mbit.update({**self.SPEEDS, THIRD: 390.0})
        state = self.choose({})
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.measured, [STANDBY, PRIMARY, THIRD], "один круг, как раньше")
        self.assertIn(SLOWER, state["last_choice"]["text"])

    def test_path_a_quarter_faster_takes_the_traffic_and_a_smaller_gain_does_not(self) -> None:
        self.cfg.speed["choice_minutes"] = 20
        # Трафик на третьем (28 мс). Резервный быстрее в 1,2 раза - меньше порога
        # скорости: трафик на месте.
        self.mbit.update({PRIMARY: 300.0, STANDBY: 480.0, THIRD: 400.0})
        self.assertEqual(self.choose({})["active"], THIRD)
        # В 1,3 раза: трафик уходит на него по скорости и по задержке обратно не
        # возвращается, пока резервный хоть немного быстрее.
        self.mbit[STANDBY] = 520.0
        self.started(PLAN)
        self.until(lambda state: state["active"] == STANDBY, limit=40)
        self.assertEqual(self.choose({})["active"], STANDBY)
        self.assertEqual(self.measured, [STANDBY, PRIMARY, THIRD], "решающего круга нет")
        self.mbit[STANDBY] = 401.0
        self.assertEqual(self.choose({})["active"], STANDBY)
        # Скорости сравнялись: трафик возвращается на путь, который отвечает быстрее.
        self.mbit[STANDBY] = 400.0
        self.assertEqual(self.choose({})["active"], THIRD)

    def test_choice_after_works_uses_the_rule(self) -> None:
        self.works(THIRD)
        self.assertEqual(self.state()["active"], STANDBY)
        self.steps(30)
        self.mbit.update(self.SPEEDS)
        self.works_off()
        self.until(lambda state: state["active"] == THIRD, limit=40)
        self.assertEqual(
            self.state()["reason"],
            "выбор пути после плановых работ: " + QUICKER + "410,0 Мбит/с против 400,0 Мбит/с",
        )

    def test_choice_after_a_forced_departure_uses_the_rule(self) -> None:
        # Третий путь отказал, трафик ушёл на резервный; через полчаса - повторный выбор.
        for transport in ("awg", "tls"):
            self.passes[(THIRD, transport)] = False
        self.until(lambda state: state["active"] == STANDBY, limit=20)
        for transport in ("awg", "tls"):
            self.passes[(THIRD, transport)] = True
        self.mbit.update(self.SPEEDS)
        self.started(LEAVE)
        self.until(lambda state: state["active"] == THIRD, limit=40)
        self.assertEqual(
            self.state()["reason"], "повторный выбор пути: " + QUICKER + "410,0 Мбит/с против 400,0 Мбит/с"
        )

    def test_status_states_the_rule(self) -> None:
        rule = (
            "  по задержке: переход в выборе пути, если другой путь отвечает быстрее на 20% и 20 мс и без "
            "потерь, а по двум и более кругам замеров загружает не меньше действующего; не удержал такой "
            "трафик 24 ч - пауза от 1 до 7 сут"
        )
        lines = self.status_text().splitlines()
        self.assertIn(rule, lines)
        self.assertTrue(lines[lines.index(rule) - 1].startswith("  по скорости: "))
        screen = self.screen(self.state())
        self.assertLess(screen.index("По скорости"), screen.index("По задержке"))
        # Паузы нет - нет и строки о ней.
        self.assertNotIn("пауза правила задержки", self.status_text())
        self.assertNotIn("Пауза по задержке", screen)
        # Без замеров скорости такого выбора нет: нет и строки о правиле.
        self.cfg.speed_on = False
        self.assertNotIn("по задержке", self.status_text())


class KeepTests(LatencyCase):
    """Путь, взявший трафик по задержке, должен его удержать.

    На рабочем каскаде перевес резервного EXIT непостоянен: 592,9 Мбит/с, а через
    час 176,0 и 398,3. Без этого два правила гоняли бы трафик по кругу: на третий -
    по задержке, обратно - по скорости, и так при каждой смене скорости.
    """

    SPEEDS = {PRIMARY: 300.0, STANDBY: 400.0, THIRD: 410.0}
    PAUSE = "третий EXIT отвечает быстрее, но не удержал трафик: пауза ещё "

    def seated(self, speeds: dict[str, float] | None = None) -> int:
        """Трафик переходит с резервного на третий по правилу задержки; вернуть, когда."""
        self.on_standby()
        state = self.choose(speeds or self.SPEEDS)
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(self.count(state), (self.now, THIRD, {}))
        return self.now

    def lost_by_speed(self) -> dict:
        """Резервный быстрее в 1,35 раза: трафик уходит на него по правилу скорости."""
        state = self.choose({STANDBY: 540.0})
        self.assertEqual(state["active"], STANDBY)
        self.assertTrue(state["reason"].startswith("плановый выбор пути: резервный EXIT загружает 540,0"))
        self.assertEqual((state["latency_seat"], state["latency_taker"]), (0, ""))
        return state

    def test_path_that_gave_the_traffic_back_by_speed_gets_a_pause(self) -> None:
        self.seated()
        state = self.lost_by_speed()
        left = self.now
        self.assertEqual(state["latency_hold"], {THIRD: [1, left]})
        self.assertIn(
            "третий EXIT: не удержал трафик, взятый по задержке 61 мин назад: по задержке трафик на него не "
            "переходит 24 ч (таких уходов подряд: 1)",
            self.messages,
        )
        # Скорости сравнялись, третий отвечает быстрее и не медленнее: без паузы
        # трафик вернулся бы на него. Решающего круга ради пути на паузе нет.
        state = self.choose({STANDBY: 400.0})
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.measured, [STANDBY, PRIMARY, THIRD])
        self.assertIn(f"плановый выбор пути: {self.PAUSE}22 ч", self.messages)
        self.assertIn(
            f"плановый выбор пути: трафик остался на резервный EXIT; {self.PAUSE}22 ч; замеры: ",
            state["last_choice"]["text"],
        )
        pause = "третий EXIT - ещё 22 ч: не удержал трафик, взятый по задержке (таких уходов подряд: 1)"
        self.assertIn(f"  пауза правила задержки: {pause}", self.status_text().splitlines())
        self.assertIn(f"Пауза по задержке {pause}", self.screen_text(state))
        # По скорости путь на паузе трафик получает, как любой другой.
        faster = {STANDBY: [400.0, 400.0], PRIMARY: [300.0], THIRD: [520.0, 520.0]}
        self.assertEqual(self.decision(faster)[1][0], THIRD)
        # Сутки после ухода: пауза кончилась, трафик возвращается по задержке.
        self.now = left + selector.LATENCY_HOLD_SECONDS
        state = self.choose({})
        self.assertEqual(state["active"], THIRD)
        self.assertTrue(state["reason"].startswith("плановый выбор пути: " + QUICKER))
        self.assertNotIn("пауза правила задержки", self.status_text())
        # И снова не удержал: пауза вдвое дольше.
        state = self.lost_by_speed()
        self.assertEqual(state["latency_hold"], {THIRD: [2, self.now]})
        self.assertTrue(any("не переходит 48 ч (таких уходов подряд: 2)" in line for line in self.messages))

    def test_pause_doubles_up_to_a_week_and_is_forgotten_a_day_after_its_end(self) -> None:
        for count, hours in ((1, 24), (2, 48), (3, 96), (4, 168), (9, 168)):
            with self.subTest(count=count):
                state = {"latency_hold": {THIRD: [count, self.now]}}
                self.assertEqual(selector.latency_hold(state, THIRD, self.now), (hours * HOUR, count))
                self.assertEqual(selector.latency_hold(state, THIRD, self.now + hours * HOUR - 1), (1, count))
                # Пауза кончилась; счёт уходов помнится ещё сутки.
                self.assertEqual(selector.latency_hold(state, THIRD, self.now + hours * HOUR), (0, count))
                self.assertEqual(selector.latency_hold(state, THIRD, self.now + (hours + 24) * HOUR - 1), (0, count))
                self.assertEqual(selector.latency_hold(state, THIRD, self.now + (hours + 24) * HOUR), (0, 0))
                self.assertEqual(selector.latency_hold(state, STANDBY, self.now), (0, 0))
        # Запись, которую программа не писала, паузы не даёт. Бесконечность в файле
        # состояния (JSON её допускает) не должна останавливать проверки путей.
        endless = float("inf")
        for record in (
            None, [], [0, self.now], ["раз", self.now], [1], {"count": 1}, [1, self.now + 60],
            [endless, self.now], [1, endless], [-endless, self.now], [float("nan"), self.now],
        ):
            with self.subTest(record=record):
                self.assertEqual(selector.latency_hold({"latency_hold": {THIRD: record}}, THIRD, self.now), (0, 0))
        self.assertEqual(selector.latency_hold({"latency_hold": [THIRD]}, THIRD, self.now), (0, 0))

    def test_path_that_kept_the_traffic_for_a_day_gets_no_pause(self) -> None:
        taken = self.seated()
        self.now = taken + selector.LATENCY_KEEP_SECONDS
        state = self.lost_by_speed()
        self.assertEqual(state["latency_hold"], {})
        self.assertFalse([line for line in self.messages if "не удержал" in line])
        # Через час скорости равны: трафик возвращается по задержке.
        self.assertEqual(self.choose({STANDBY: 400.0})["active"], THIRD)

    def test_command_and_works_do_not_count(self) -> None:
        # Оператор закрепил другой путь и вернул автоматику.
        self.seated()
        self.on_standby()
        state = self.state()
        self.assertEqual((state["latency_seat"], state["latency_hold"]), (0, {}))
        self.assertEqual(self.choose({})["active"], THIRD)
        # Плановые работы на сервере пути: трафик уведён и после работ возвращается.
        self.works(THIRD)
        state = self.state()
        self.assertEqual((state["active"], state["latency_seat"], state["latency_hold"]), (STANDBY, 0, {}))
        self.steps(30)
        self.works_off()
        self.until(lambda state: state["active"] == THIRD, limit=40)
        self.assertTrue(self.state()["reason"].startswith("выбор пути после плановых работ: " + QUICKER))

    def test_failure_of_the_path_counts_and_the_repeated_choice_waits(self) -> None:
        self.seated()
        for transport in ("awg", "tls"):
            self.passes[(THIRD, transport)] = False
        self.until(lambda state: state["active"] == STANDBY, limit=20)
        self.assertEqual(self.state()["latency_hold"], {THIRD: [1, self.now]})
        for transport in ("awg", "tls"):
            self.passes[(THIRD, transport)] = True
        # Повторный выбор через полчаса: испытательный срок третий выдержал, но
        # по задержке трафик на него не возвращается.
        self.started(LEAVE)
        state = self.finished()
        self.assertEqual(state["active"], STANDBY)
        self.assertIn(f"трафик остался на резервный EXIT; {self.PAUSE}23 ч; замеры: ", state["last_choice"]["text"])

    def test_path_that_loses_checks_after_the_move_gives_the_traffic_back(self) -> None:
        taken = self.seated()
        # Через десять минут третий путь десять минут теряет одно подключение из
        # трёх, потом снова чист. Сравнение рядом трафик не уводит: резервный
        # отвечает медленнее больше чем на 20 мс.
        self.steps(60)
        self.slow[THIRD] = 1
        self.steps(60)
        self.slow[THIRD] = 0
        self.assertEqual(self.state()["active"], THIRD)
        self.started(PLAN)
        self.messages.clear()
        state = self.finished()
        # В выборе путь уже чист и устойчив, но за час с перехода чистым не был:
        # 60 подключений из 1071. Потери уже кончились: о них сказано в прошедшем
        # времени, а о резервном - только то, что известно, - время выбора.
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(
            state["reason"],
            "плановый выбор пути: третий EXIT несёт трафик, взятый по задержке, и за последний час потерял "
            "5,60% проверок; резервный EXIT за время выбора отвечал без потерь",
        )
        self.assertEqual(state["latency_hold"], {THIRD: [1, self.now]})
        self.assertTrue(any("третий EXIT: не удержал трафик, взятый по задержке" in line for line in self.messages))
        # Особый счёт остался за трафиком: до конца тех же суток о резервном судят так
        # же. Паузу за этот переход по задержке третий уже получил.
        self.assertEqual((state["latency_seat"], state["latency_taker"]), (taken, ""))

    def test_path_that_answers_slower_under_load_gives_the_traffic_back_to_the_path_it_took_it_from(self) -> None:
        taken = self.seated()
        # Третий под трафиком перегружен: отвечает за 42 мс вместо 28 и теряет
        # подключение на каждой двадцатой проверке (1,7%). По задержкам выбора он
        # уже не «заметно быстрее» ни резервного (50 мс), ни основного (60 мс), но
        # трафик правило задержки взяло с резервного - ему он и возвращается.
        self.latency[THIRD] = 0.042
        self.messages.clear()
        state = self.loaded(THIRD, every=20, checks=720)
        self.assertEqual(state["active"], STANDBY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("третий EXIT", "резервный EXIT"))
        self.assertIn("третий EXIT - 410,0 Мбит/с, 42 мс", state["last_choice"]["text"])
        # Пауза - у третьего, а особый счёт остался за трафиком.
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, self.now]}))
        self.assertEqual(state["latency_from"], STANDBY)
        self.assertEqual(len([line for line in self.messages if "не удержал трафик, взятый" in line]), 1)

    def test_give_back_goes_to_the_path_the_traffic_was_taken_from_not_to_the_fastest_one(self) -> None:
        # Основной (60 мс) по замерам быстрее резервного (50 мс), и третий заметно
        # быстрее обоих по задержке. Трафик третий взял с резервного: на него возврат
        # и идёт, а не на путь с наибольшей задержкой.
        taken = self.seated({PRIMARY: 420.0, STANDBY: 400.0, THIRD: 410.0})
        self.assertEqual(self.recorded(), {PRIMARY: 420, STANDBY: 400, THIRD: 410})
        state = self.loaded(THIRD, every=20, checks=720)
        self.assertEqual(state["active"], STANDBY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("третий EXIT", "резервный EXIT"))
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, self.now]}))
        self.assertEqual(state["latency_from"], STANDBY)

    def test_path_the_traffic_was_taken_from_gets_it_back_only_when_it_is_not_slower(self) -> None:
        taken = self.seated({PRIMARY: 390.0, STANDBY: 400.0, THIRD: 410.0})
        # Третий отвечает за 42 мс и теряет 1,7% проверок, а резервный с этого часа
        # загружает 300 Мбит/с: третий обгоняет его по правилу скорости, и возврата
        # на резервный нет, хотя трафик взят с него. Основного третий не заметно
        # быстрее (60 мс против 42). Трафик остаётся.
        self.latency[THIRD] = 0.042
        self.mbit[STANDBY] = 300.0
        self.messages.clear()
        state = self.loaded(THIRD, every=20, checks=800)
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(self.count(state), (taken, THIRD, {}))
        stays = [line for line in self.messages if line == "плановый выбор пути: трафик остаётся на третий EXIT"]
        self.assertEqual(len(stays), 2, "два плановых выбора при особом счёте старше часа")
        self.assertGreater(selector.loss_share(state["paths"][THIRD], self.now, 60), 1.0)
        # Третий снова отвечает за 28 мс: основного он заметно быстрее, и по скорости
        # основной ему не уступает. Трафик уходит на основной - по прежнему условию,
        # а не потому, что с него взят.
        self.latency[THIRD] = 0.028
        state = self.loaded(THIRD, every=20, checks=400)
        self.assertEqual(state["active"], PRIMARY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("третий EXIT", "основной EXIT"))
        back = self.now
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, back]}))
        # Резервный снова загружает 400 Мбит/с, а основной под трафиком теряет так же.
        # Ни резервного, ни третьего основной не заметно быстрее, но с резервного
        # трафик взят, и по скорости тот больше не уступает: трафик возвращается на
        # него. Пауза - и у основного: трафик с него увёл возврат.
        self.mbit[STANDBY] = 400.0
        state = self.loaded(PRIMARY, every=20, checks=800)
        self.assertEqual(state["active"], STANDBY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("основной EXIT", "резервный EXIT"))
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, back], PRIMARY: [1, self.now]}))
        self.assertEqual(state["latency_from"], STANDBY)

    def test_path_the_traffic_was_taken_from_gets_it_back_only_when_it_is_clean(self) -> None:
        taken = self.seated()
        self.latency[THIRD] = 0.042
        # Первый плановый выбор: резервный на одной проверке из девяти теряет
        # подключение. Он устойчив, но не без потерь: трафик остаётся на третьем.
        self.lossy_until_choice(THIRD)
        self.slow[STANDBY] = 1
        self.until(lambda state: selector.quality_counts(state["paths"][STANDBY], self.now)[1] > 0, limit=6)
        self.slow[STANDBY] = 0
        state = self.finished()
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(self.count(state), (taken, THIRD, {}))
        # Через двадцать минут полминуты не отвечает ни один путь: остальные
        # открылись, когда не ответил действующий, и не ответили тоже. Во втором
        # выборе резервный отвечает без потерь, но за последний час у него есть
        # проверка без ответа: трафик остаётся.
        self.loaded(THIRD, every=20, checks=120)
        self.answering(PRIMARY, STANDBY, THIRD, answers=False)
        self.steps(3)
        self.answering(PRIMARY, STANDBY, THIRD, answers=True)
        self.assertEqual(self.state()["active"], THIRD)
        self.lossy_until_choice(THIRD)
        self.assertTrue(selector.quality_counts(self.state()["paths"][STANDBY], self.now)[2])
        state = self.finished()
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(self.count(state), (taken, THIRD, {}))
        # Третий час у резервного чист: трафик возвращается на него.
        state = self.loaded(THIRD, every=20, checks=500)
        self.assertEqual(state["active"], STANDBY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("третий EXIT", "резервный EXIT"))
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, self.now]}))

    def test_failure_before_the_move_starts_no_count(self) -> None:
        # Плановый выбор назвал третий по задержке, но маршрут перевести не удаётся,
        # и резервный перестаёт отвечать раньше перевода. Трафик уходит на третий
        # из-за отказа: это не переход по задержке, и особый счёт не начинается.
        self.on_standby()
        self.started(PLAN)
        self.mbit.update(self.SPEEDS)
        ready = self.waiting()
        self.assertEqual((ready["ready"][0], ready["by"]), (THIRD, selector.BY_LATENCY))
        state = self.fails_before_the_move(STANDBY)
        self.assertEqual((state["active"], state["reason"]), (THIRD, "резервный путь не отвечает"))
        self.assertEqual(self.count(state), (0, "", {}))
        self.assertEqual(state["latency_from"], "")

    def test_garbage_instead_of_the_path_the_traffic_was_taken_from_gives_the_traffic_to_nobody(self) -> None:
        taken = self.seated()
        # Третий отвечает за 42 мс и теряет 1,7% проверок: вернуть трафик можно
        # только пути, с которого он взят. В файле состояния вместо него записано
        # не имя, чужое имя либо сам действующий путь: проверки идут, exit-path
        # status работает, трафик остаётся.
        self.latency[THIRD] = 0.042
        self.messages.clear()
        values = ([STANDBY], 7, {"name": STANDBY}, "четвёртый", None, True, THIRD)
        for value in values:
            with self.subTest(latency_from=value):
                self.edit(latency_from=value)
                self.shown()
                self.lossy_until_choice(THIRD)
                self.shown()
                state = self.finished()
                self.shown()
                self.assertEqual(state["active"], THIRD)
                self.assertEqual(self.count(state), (taken, THIRD, {}))
        stays = [line for line in self.messages if line == "плановый выбор пути: трафик остаётся на третий EXIT"]
        self.assertEqual(len(stays), len(values), "по плановому выбору на каждую запись")
        # С именем резервного пути следующий выбор трафик возвращает.
        self.edit(latency_from=STANDBY)
        self.lossy_until_choice(THIRD)
        state = self.finished()
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, self.now]}))

    def test_without_cold_standby_a_give_back_ends_the_count(self) -> None:
        # Без холодного резерва туннели открыты всегда, и сравнение рядом через час
        # перевело бы трафик обратно на путь с малой задержкой: возврат повторялся
        # бы каждые два часа до конца суток. Там особый счёт на возврате кончается;
        # пауза пути, который терял проверки, та же.
        taken = self.seated()
        later = self.now + HOUR
        for cold, seat in ((True, taken), (False, 0)):
            with self.subTest(cold_standby=cold):
                state = self.state()
                self.cfg.cold_standby = cold
                selector.note_latency_move(
                    self.cfg, state, THIRD, STANDBY, True, True, selector.BY_GIVEBACK, False, later
                )
                self.assertEqual(self.count(state), (seat, "", {THIRD: [1, later]}))

    def test_judging_by_the_last_hour_has_its_limits(self) -> None:
        speeds = {THIRD: [400.0], STANDBY: [400.0], PRIMARY: [300.0]}

        def seat(lost: int, ago: int = HOUR):
            """Третий несёт трафик по задержке ago секунд; за последний час из 1080
            подключений lost - с потерей."""
            def change(state: dict, _initial: dict) -> None:
                minute = self.now // 60
                state["latency_seat"] = self.now - ago
                state["paths"][THIRD]["quality"] = [
                    [minute - index, 18, int(index < lost), 0] for index in range(59, -1, -1)
                ]
            return change

        def both(*changes):
            return lambda state, initial: [change(state, initial) for change in changes]

        def paused(name: str):
            return lambda state, _initial: state.update(latency_hold={name: [1, self.now - HOUR]})

        def origin(name: object):
            """Путь, с которого правило задержки взяло трафик, как он записан в состоянии."""
            return lambda state, _initial: state.update(latency_from=name)

        # 11 подключений из 1080 - больше 1%; с одним знаком вышло бы «1,0%».
        reason = (
            "плановый выбор пути: третий EXIT несёт трафик, взятый по задержке, и за последний час потерял "
            "1,02% проверок; {} за время выбора отвечал без потерь"
        )
        back = ("switch", (STANDBY, reason.format("резервный EXIT"), selector.BY_GIVEBACK))
        self.assertEqual(self.decision(speeds, active=THIRD, change=seat(11)), back)
        stays = {
            "путь чист: потерь не больше 1%": (speeds, seat(10)),
            "трафик получен не по задержке": (speeds, both(seat(11), lambda state, _i: state.update(latency_seat=0))),
            "путь несёт трафик дольше суток": (speeds, seat(11, selector.LATENCY_KEEP_SECONDS)),
            # Через четыре минуты после перехода одно подключение из 72 - уже 1,4%.
            "путь несёт трафик меньше часа": (speeds, seat(60, HOUR - 10)),
            # Deploy перезапускает туннели и серверы: молчание пути в нём - не потери.
            "в этот час шёл deploy": (speeds, both(seat(60), lambda state, _i: state.update(held_at=self.now - 3590))),
            "действующий обгоняет остальных по правилу скорости": ({**speeds, STANDBY: [310.0]}, seat(11)),
            "другой путь за время выбора сам терял проверки": (
                speeds, both(seat(11), lambda _s, initial: initial["samples"].update(
                    {STANDBY: [10, 10, 10, 500, 30, 1]}
                ))
            ),
            # Действующий путь не отвечал, остальные открылись и не ответили тоже.
            "сбой был общий: другой путь тогда тоже не ответил": (
                speeds, both(seat(11), lambda state, _i: state["paths"][STANDBY].update(
                    quality=[[self.now // 60 - 20, 0, 0, 3], [self.now // 60, 30, 0, 0]]
                ))
            ),
        }
        for title, (measured, change) in stays.items():
            with self.subTest(title):
                self.assertEqual(self.decision(measured, active=THIRD, change=change), ("stay", ""))
        # Deploy кончился час назад: час после него судится как обычно.
        ended = both(seat(11), lambda state, _i: state.update(held_at=self.now - HOUR))
        self.assertEqual(self.decision(speeds, active=THIRD, change=ended)[1][0], STANDBY)
        # Время deploy, записанное в файле состояния не числом, - как если бы его не было.
        for value in ("x", [1], {"at": 1}, float("nan"), float("inf"), -float("inf")):
            with self.subTest(held_at=value):
                broken = both(seat(11), lambda state, _i, value=value: state.update(held_at=value))
                self.assertEqual(self.decision(speeds, active=THIRD, change=broken), back)
        # Своя пауза правила возврату на путь не мешает: резервный недавно сам не
        # удержал такой трафик, но сейчас он чист, а действующий путь теряет.
        self.assertEqual(self.decision(speeds, active=THIRD, change=both(seat(11), paused(STANDBY))), back)
        # Из двух путей без потерь первым идёт путь без паузы: резервный на паузе,
        # основной не уступает - трафик уходит на основной.
        equal = {**speeds, PRIMARY: [400.0]}
        self.assertEqual(
            self.decision(equal, active=THIRD, change=both(seat(11), paused(STANDBY))),
            ("switch", (PRIMARY, reason.format("основной EXIT"), selector.BY_GIVEBACK)),
        )
        # Оба пути без потерь и без паузы, основной по замеру быстрее: трафик получает он.
        faster = {**speeds, PRIMARY: [420.0]}
        self.assertEqual(self.decision(faster, active=THIRD, change=seat(11))[1][0], PRIMARY)
        # Основной быстрее, но на паузе: путь без паузы идёт раньше.
        self.assertEqual(
            self.decision(faster, active=THIRD, change=both(seat(11), paused(PRIMARY)))[1][0], STANDBY
        )
        # Путь, с которого правило задержки взяло трафик, идёт первым: раньше более
        # быстрого по замеру и раньше пути без паузы.
        self.assertEqual(
            self.decision(faster, active=THIRD, change=both(seat(11), origin(STANDBY)))[1][0], STANDBY
        )
        self.assertEqual(
            self.decision(equal, active=THIRD, change=both(seat(11), paused(STANDBY), origin(STANDBY))), back
        )
        self.assertEqual(
            self.decision(faster, active=THIRD, change=both(seat(11), paused(PRIMARY), origin(PRIMARY)))[1][0],
            PRIMARY,
        )
        # Любой другой путь получает трафик, только если действующий отвечает заметно
        # быстрее него. Основной отвечает почти так же быстро, как третий (30 мс
        # против 28): трафик получает резервный, хотя основной по замеру быстрее, -
        # второй путь с малой задержкой может терять под трафиком так же.
        quick = {PRIMARY: 30, STANDBY: 50, THIRD: 28}
        self.assertEqual(self.decision(faster, quick, active=THIRD, change=seat(11))[1][0], STANDBY)
        # А если резервный за время выбора сам терял проверки, трафик остаётся:
        # основному с такой же малой задержкой он не возвращается.
        lossy = both(seat(11), lambda _s, initial: initial["samples"].update({STANDBY: [10, 10, 10, 500, 30, 1]}))
        self.assertEqual(self.decision(faster, quick, active=THIRD, change=lossy), ("stay", ""))
        # И путь, с которого трафик взят, должен быть без потерь: терял проверки -
        # трафик остаётся либо уходит на путь, которого действующий заметно быстрее.
        self.assertEqual(self.decision(faster, quick, active=THIRD, change=both(lossy, origin(STANDBY))), ("stay", ""))
        self.assertEqual(self.decision(faster, active=THIRD, change=both(lossy, origin(STANDBY)))[1][0], PRIMARY)
        # Резервный отвечает медленнее третьего на 12 мс - меньше порога в 20 мс, - а
        # основного третий обгоняет по правилу скорости. Трафик правило задержки
        # взяло с резервного: ему он и возвращается, какой бы ни была его задержка
        # в этом выборе, - под нагрузкой задержка третьего растёт вместе с потерями.
        near = {PRIMARY: 60, STANDBY: 40, THIRD: 28}
        self.assertEqual(self.decision(speeds, near, active=THIRD, change=both(seat(11), origin(STANDBY))), back)
        # Взят он был с основного, или запись не называет другой путь каскада, -
        # возвращать некуда: резервного третий не заметно быстрее.
        for name in (PRIMARY, "", THIRD, "четвёртый", None, 7, True, [STANDBY], {"name": STANDBY}):
            with self.subTest(latency_from=name):
                change = both(seat(11), origin(name))
                self.assertEqual(self.decision(speeds, near, active=THIRD, change=change), ("stay", ""))
        # Действующий путь - тот самый, на котором трафик стоял до правила задержки:
        # трафик вернулся, и отменять правилу больше нечего. Возврата с него нет, хотя
        # резервный чист и третий отвечает заметно быстрее него (28 мс против 50), -
        # ни при равных скоростях, ни когда чист и не уступает ещё и основной. Иначе
        # два пути, которые теряют под трафиком, передавали бы его друг другу каждый час.
        for title, measured in (("один чистый путь с большей задержкой", speeds), ("два таких пути", equal)):
            with self.subTest(title, latency_from=THIRD):
                change = both(seat(11), origin(THIRD))
                self.assertEqual(self.decision(measured, active=THIRD, change=change), ("stay", ""))
        # Тот же путь с теми же потерями, но трафик взят с другого пути либо запись
        # пуста: возврат прежний - резервному, которого третий заметно быстрее.
        for name in (PRIMARY, ""):
            with self.subTest("возврат прежний", latency_from=name):
                self.assertEqual(self.decision(speeds, active=THIRD, change=both(seat(11), origin(name))), back)
        self.cfg.choice_latency = False
        self.assertEqual(self.decision(speeds, active=THIRD, change=seat(11)), ("stay", ""))

    def recorded(self) -> dict[str, int]:
        """Последний прошедший замер каждого пути, Мбит/с: по нему выбирается путь,
        который принимает трафик при отказе действующего."""
        state = self.state()
        return {
            name: [item[1] for item in selector.speed_records(state["paths"][name]) if item[2]][-1] // 1000
            for name in self.cfg.names
        }

    def test_path_that_took_over_from_a_failed_one_keeps_the_traffic_without_a_slower_clean_path(self) -> None:
        # Основной почти не уступает резервному по скорости, чтобы возврату на него
        # мешала только задержка; при отказе третьего трафик принимает резервный:
        # его последний замер больше.
        taken = self.seated({PRIMARY: 390.0, STANDBY: 400.0, THIRD: 410.0})
        self.assertEqual(self.recorded(), {PRIMARY: 390, STANDBY: 400, THIRD: 410})
        self.answering(THIRD, answers=False)
        self.until(lambda state: state["active"] != THIRD, limit=20)
        failed = self.now
        self.steps(15)
        self.answering(THIRD, answers=True)
        # Третий путь трафик не удержал, а особый счёт остался за трафиком: его
        # увёл отказ, а не выбор.
        state = self.state()
        self.assertEqual((state["active"], state["reason"]), (STANDBY, "третий путь не отвечает"))
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, failed]}))
        # Резервный теряет подключение на каждой 24-й проверке: 1,4% - больше порога
        # чистого пути и меньше признака деградации. Основной чист и не медленнее,
        # но отвечает за 60 мс против 50 у резервного - не «заметно медленнее», и
        # взят трафик был не с него, а с самого резервного: выбор трафик не
        # возвращает. Третий на паузе. Трафик остаётся, паузы у резервного нет.
        self.messages.clear()
        state = self.loaded(STANDBY, every=24, checks=1100)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, failed]}))
        self.assertIn("повторный выбор пути: трафик остаётся на резервный EXIT", self.messages)
        stays = [line for line in self.messages if line == "плановый выбор пути: трафик остаётся на резервный EXIT"]
        self.assertEqual(len(stays), 2, "два плановых выбора при особом счёте старше часа")
        self.assertEqual(
            state["last_choice"]["text"],
            "плановый выбор пути: трафик остался на резервный EXIT; третий EXIT отвечает быстрее, но не удержал "
            "трафик: пауза ещё 21 ч; замеры: основной EXIT - 390,0 Мбит/с, 60 мс; резервный EXIT - 400,0 Мбит/с, "
            "50 мс; третий EXIT - 410,0 Мбит/с, 28 мс",
        )
        self.assertFalse([line for line in self.messages if "не удержал трафик, взятый" in line])
        self.assertGreater(selector.loss_share(state["paths"][STANDBY], self.now, 60), 1.0)

    def test_chain_of_failures_costs_the_taker_one_pause_and_the_paths_that_took_over_none(self) -> None:
        taken = self.seated()
        self.assertEqual(self.recorded(), {PRIMARY: 300, STANDBY: 400, THIRD: 410})
        self.steps(30)
        # Третий не отвечает три минуты: трафик принимает резервный.
        self.answering(THIRD, answers=False)
        self.until(lambda state: state["active"] != THIRD, limit=20)
        failed = self.now
        self.assertEqual(self.state()["active"], STANDBY)
        self.assertEqual(self.count(self.state()), (taken, "", {THIRD: [1, failed]}))
        self.steps(12)
        self.answering(THIRD, answers=True)
        self.steps(60)
        # Теперь не отвечает резервный: трафик снова принимает третий - не по
        # задержке, а по отказу.
        self.answering(STANDBY, answers=False)
        self.until(lambda state: state["active"] != STANDBY, limit=20)
        state = self.state()
        self.assertEqual((state["active"], state["reason"]), (THIRD, "резервный путь не отвечает"))
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, failed]}))
        self.answering(STANDBY, answers=True)
        self.steps(60)
        # Третий отказывает ещё раз. Переход по задержке был один: пауза у третьего
        # одна, а не две; у резервного, который трафик только принимал, её нет.
        self.answering(THIRD, answers=False)
        self.until(lambda state: state["active"] != THIRD, limit=20)
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, failed]}))
        self.assertEqual(len([line for line in self.messages if "не удержал трафик, взятый" in line]), 1)
        self.assertIn(
            "пауза правила задержки: третий EXIT - ещё 23 ч: не удержал трафик, взятый по задержке "
            "(таких уходов подряд: 1)",
            self.status_text(),
        )

    def test_command_given_while_the_path_is_silent_costs_it_the_pause_and_ends_the_count(self) -> None:
        self.seated()
        # Ни один путь не отвечает, и уйти трафику некуда. Через 40 секунд основной и
        # резервный отвечают снова, и оператор закрепляет резервный раньше, чем
        # переключатель увёл бы трафик сам. Для третьего это отказ: пауза есть.
        self.answering(PRIMARY, STANDBY, THIRD, answers=False)
        self.steps(4)
        self.answering(PRIMARY, STANDBY, answers=True)
        code, _output, errors = self.command(selector.command_use, path=STANDBY)
        self.assertEqual(code, 0, errors)
        state = self.state()
        self.assertEqual((state["active"], state["reason"]), (STANDBY, "закреплён командой exit-path use"))
        # А особый счёт на команде кончился: путь выбрал оператор.
        self.assertEqual(self.count(state), (0, "", {THIRD: [1, self.now]}))
        pause = dict(state["latency_hold"])
        self.answering(THIRD, answers=True)
        self.steps(90)
        selector.write_mode(self.cfg, "auto")
        self.steps(3)
        self.assertEqual(self.count(self.state()), (0, "", pause))
        # После exit-path auto резервный теряет 1,4% проверок три часа подряд: по
        # правилу одного процента его не судят, трафик остаётся, паузы нет.
        self.messages.clear()
        state = self.loaded(STANDBY, every=24, checks=1100)
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.count(state), (0, "", pause))
        stays = [line for line in self.messages if line == "плановый выбор пути: трафик остаётся на резервный EXIT"]
        self.assertGreaterEqual(len(stays), 2)
        self.assertFalse([line for line in self.messages if "не удержал трафик, взятый" in line])
        self.assertGreater(selector.loss_share(state["paths"][STANDBY], self.now, 60), 1.0)

    def test_garbage_in_the_state_file_does_not_break_status(self) -> None:
        taken = self.seated()
        # Идёт плановый выбор, два круга замеров позади, скорости равны, особому
        # счёту больше часа: exit-path status доходит до суждения о потерях
        # действующего пути (seat_loss), а оно читает время последнего deploy.
        self.started(PLAN)
        self.assertGreaterEqual(self.now - taken, HOUR)
        initial = self.state()["initial"]
        self.assertIsNone(initial["ready"])
        names = list(self.cfg.names)
        initial.update(
            since=self.now - 120, round=2,
            samples={name: [10, 10, 10, 400, 30, 0] for name in names},
            checks={name: [[1, 0]] * 9 for name in names},
            speeds={name: [[1, 400000, 1], [2, 400000, 1]] for name in names},
        )
        with mock.patch.object(selector, "seat_loss", wraps=selector.seat_loss) as judged:
            for value in (0, "x", [1], {"at": 1}, float("nan"), float("inf"), -float("inf")):
                with self.subTest(held_at=value):
                    self.edit(initial=initial, speed_request=None, held_at=value)
                    judged.reset_mock()
                    self.shown()
                    self.assertTrue(judged.called)
        self.edit(held_at=0)
        self.assertEqual(self.finished()["active"], THIRD)
        # Имя пути, взявшего трафик, записано не строкой или названо чужое: проверки
        # идут, exit-path status работает.
        for value in ([THIRD], 7, {"name": THIRD}, "четвёртый", None, True):
            with self.subTest(latency_taker=value):
                self.edit(latency_taker=value)
                self.shown()
                self.step()
                self.shown()
        # Такая запись - как пустая: паузу за неё никто не получает, а переход её
        # стирает.
        self.edit(latency_taker=[THIRD])
        state = self.lost_by_speed()
        self.assertEqual(state["latency_hold"], {})
        self.shown()

    def test_deploy_that_silences_the_path_does_not_cost_it_the_traffic(self) -> None:
        self.seated()
        # Первый час третий путь чист: плановый выбор оставляет трафик на нём.
        self.assertEqual(self.choose({})["active"], THIRD)
        self.steps(60)
        # Deploy на пять минут; сервер третьего пути перезапускается и минуту молчит.
        # Пока идёт deploy, переключатель путь не меняет.
        with mock.patch.object(selector, "deploy_in_progress", return_value=True):
            for answers, count in ((False, 6), (True, 24)):
                for transport in ("awg", "tls"):
                    self.passes[(THIRD, transport)] = answers
                self.steps(count)
        self.assertEqual(self.state()["active"], THIRD)
        # После deploy пути мерятся заново сразу. За последний час третий путь не
        # ответил на шести проверках из 360 - 1,7%, - но это был deploy.
        self.messages.clear()
        self.started(PLAN, limit=30)
        state = self.finished()
        self.assertEqual((state["active"], state["latency_hold"]), (THIRD, {}))
        self.assertIn("плановый выбор пути: трафик остаётся на третий EXIT", self.messages)
        # Путь по-прежнему на особом счету: потери после deploy судятся как обычно.
        self.assertEqual(state["latency_seat"], self.state()["last_switch"]["at"])

    def test_advantage_that_returns_after_the_pause_gets_the_first_pause_again(self) -> None:
        self.seated()
        self.lost_by_speed()
        left = self.now
        # Пауза кончилась, пока резервный был быстрее: третий берёт трафик по
        # задержке не сразу, а через четыре часа после её конца.
        self.now = left + selector.LATENCY_HOLD_SECONDS + 4 * HOUR
        self.assertEqual(self.choose({STANDBY: 400.0})["active"], THIRD)
        taken = self.now
        # И отдаёт его через 21 час: раньше чем через сутки, но позже чем через
        # сутки после конца паузы. Счёт уходов к этому времени забыт: пауза снова
        # сутки, а не двое.
        self.now = taken + 21 * HOUR
        state = self.lost_by_speed()
        self.assertEqual(state["latency_hold"], {THIRD: [1, self.now]})
        self.assertTrue(any("не переходит 24 ч (таких уходов подряд: 1)" in line for line in self.messages))

    def test_without_speed_measurement_no_score_is_kept(self) -> None:
        self.seated()
        # Замеры скорости выключены: выбора пути нет, нет и паузы его правила.
        self.cfg.speed_on = False
        self.messages.clear()
        for transport in ("awg", "tls"):
            self.passes[(THIRD, transport)] = False
        self.until(lambda state: state["active"] == STANDBY, limit=20)
        state = self.state()
        self.assertEqual((state["latency_seat"], state["latency_hold"]), (0, {}))
        self.assertFalse([line for line in self.messages if "не удержал" in line])

    def test_switched_off_rule_keeps_no_score(self) -> None:
        self.seated()
        self.cfg.choice_latency = False
        state = self.lost_by_speed()
        self.assertEqual(state["latency_hold"], {})
        self.assertFalse([line for line in self.messages if "не удержал" in line])
        state["latency_hold"] = {THIRD: [1, self.now]}
        self.assertEqual(selector.latency_hold_text(self.cfg, state, self.now), "")


GIVEN_BACK = (
    r"^плановый выбор пути: {} несёт трафик, взятый по задержке, и за последний час потерял 1,\d\d% проверок; "
    r"{} за время выбора отвечал без потерь$"
)


class TwoQuickTests(LatencyCase):
    """Два пути с малой задержкой, основной (25 мс) и третий (29 мс), и резервный с
    большей (50 мс); скорости равны. Особый счёт остаётся за трафиком, но чистый
    путь с большей задержкой, который трафик только принял, паузу не получает:
    иначе возвращать трафик было бы некуда."""

    LATENCY = {PRIMARY: 25, STANDBY: 50, THIRD: 29}
    EQUAL = {PRIMARY: 400.0, STANDBY: 400.0, THIRD: 400.0}

    def seated(self) -> int:
        """Трафик с резервного берёт по задержке основной; вернуть, когда."""
        self.on_standby()
        state = self.choose(self.EQUAL)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.count(state), (self.now, PRIMARY, {}))
        return self.now

    def test_slow_path_that_took_over_gets_the_traffic_back_from_the_second_quick_path(self) -> None:
        first = self.seated()
        # Оба пути с малой задержкой три минуты не отвечают: трафик принимает
        # резервный, и особый счёт остаётся за трафиком.
        self.answering(PRIMARY, THIRD, answers=False)
        self.until(lambda state: state["active"] != PRIMARY, limit=20)
        failed = self.now
        self.steps(15)
        self.answering(PRIMARY, THIRD, answers=True)
        state = self.state()
        self.assertEqual((state["active"], state["reason"]), (STANDBY, "основной путь не отвечает"))
        self.assertEqual(self.count(state), (first, "", {PRIMARY: [1, failed]}))
        # Повторный выбор через полчаса: основной на паузе, третий отвечает заметно
        # быстрее резервного и забирает трафик по задержке.
        self.until(lambda state: state["active"] != STANDBY, limit=400)
        taken = self.now
        state = self.state()
        self.assertEqual(
            (state["active"], state["reason"]),
            (THIRD, "повторный выбор пути: третий EXIT отвечает за 29 мс, резервный EXIT - за 50 мс, и загружает "
                    "не меньше: 400,0 Мбит/с против 400,0 Мбит/с"),
        )
        # Резервный ничего не терял: трафик у него забрали по тому же правилу
        # задержки, и паузы у него нет.
        self.assertEqual(self.count(state), (taken, THIRD, {PRIMARY: [1, failed]}))
        # Третий под трафиком теряет подключение на каждой двадцатой проверке (1,7%):
        # через час выбор возвращает трафик на резервный, а пауза - у третьего.
        self.messages.clear()
        state = self.loaded(THIRD, every=20, checks=720)
        self.assertEqual(state["active"], STANDBY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("третий EXIT", "резервный EXIT"))
        self.assertEqual(self.count(state), (taken, "", {PRIMARY: [1, failed], THIRD: [1, self.now]}))
        self.assertEqual(
            [line.partition(":")[0] for line in self.messages if "по задержке трафик на него не переходит" in line],
            ["третий EXIT"],
        )

    def test_no_give_back_to_a_quick_peer(self) -> None:
        first = self.seated()
        # Резервный с этого часа загружает 300 Мбит/с: действующий путь обгоняет его
        # по правилу скорости, и возврата на резервный нет, хотя трафик взят с него.
        # Основной под трафиком теряет 1,4% проверок. Третий чист и без паузы, но
        # отвечает почти так же быстро (29 мс против 25): другому пути возврат
        # отдаёт трафик, только если действующий заметно быстрее него. Трафик остаётся.
        self.mbit[STANDBY] = 300.0
        self.messages.clear()
        state = self.loaded(PRIMARY, every=24, checks=1100)
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.count(state), (first, PRIMARY, {}))
        stays = [line for line in self.messages if line == "плановый выбор пути: трафик остаётся на основной EXIT"]
        self.assertEqual(len(stays), 2, "два плановых выбора при особом счёте старше часа")
        measures = (
            "; замеры: основной EXIT - 400,0 Мбит/с, 25 мс; резервный EXIT - 300,0 Мбит/с, 50 мс; третий EXIT - "
            "400,0 Мбит/с, 29 мс"
        )
        self.assertEqual(
            state["last_choice"]["text"], "плановый выбор пути: трафик остался на основной EXIT" + measures
        )
        self.assertGreater(selector.loss_share(state["paths"][PRIMARY], self.now, 60), 1.0)
        # Основной три минуты не отвечает: трафик принимает третий - его последний
        # замер больше, чем у резервного. Основной сам взял трафик по задержке:
        # пауза у него.
        self.answering(PRIMARY, answers=False)
        self.until(lambda state: state["active"] != PRIMARY, limit=20)
        failed = self.now
        self.steps(15)
        self.answering(PRIMARY, answers=True)
        state = self.state()
        self.assertEqual((state["active"], state["reason"]), (THIRD, "основной путь не отвечает"))
        self.assertEqual(self.count(state), (first, "", {PRIMARY: [1, failed]}))
        # Теперь так же теряет третий, а основной снова чист. Своя пауза возврату на
        # путь не мешает, но основной отвечает почти так же быстро: возврата на него
        # нет и теперь. Третий трафик только принял: паузы у него нет.
        self.messages.clear()
        state = self.loaded(THIRD, every=24, checks=1100)
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(self.count(state), (first, "", {PRIMARY: [1, failed]}))
        stays = [line for line in self.messages if line == "плановый выбор пути: трафик остаётся на третий EXIT"]
        self.assertEqual(len(stays), 2, "два плановых выбора после повторного")
        self.assertEqual(state["last_choice"]["text"], "плановый выбор пути: трафик остался на третий EXIT" + measures)
        self.assertGreater(selector.loss_share(state["paths"][THIRD], self.now, 60), 1.0)


class TiersTests(LatencyCase):
    """Три ступени задержки: основной 80 мс, резервный 50, третий 28. Каждый
    следующий отвечает заметно быстрее предыдущего."""

    LATENCY = {PRIMARY: 80, STANDBY: 50, THIRD: 28}
    EQUAL = {PRIMARY: 400.0, STANDBY: 400.0, THIRD: 400.0}

    def climbed(self) -> int:
        """Трафик с основного берёт по задержке резервный, а у него - третий;
        вернуть, когда его взял третий."""
        code, _output, errors = self.command(selector.command_use, path=PRIMARY)
        self.assertEqual(code, 0, errors)
        selector.write_mode(self.cfg, "auto")
        # Третий по замерам этого выбора медленнее действующего: трафик берёт резервный.
        state = self.choose({PRIMARY: 390.0, STANDBY: 400.0, THIRD: 380.0})
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual(self.count(state), (self.now, STANDBY, {}))
        # Через час третий не медленнее резервного.
        state = self.choose({THIRD: 400.0})
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(
            state["reason"], "плановый выбор пути: " + QUICKER + "400,0 Мбит/с против 400,0 Мбит/с"
        )
        # Резервный сам взял трафик по задержке и отдал его через час, но не потерял:
        # трафик у него забрал путь, который отвечает ещё быстрее. Паузы нет.
        self.assertEqual(self.count(state), (self.now, THIRD, {}))
        return self.now

    def test_give_back_returns_the_traffic_to_the_path_it_stood_on_before_the_rule_touched_it(self) -> None:
        taken = self.climbed()
        # Третий под трафиком теряет 1,7% проверок: через час выбор возвращает трафик
        # основному - на нём трафик стоял, пока правило задержки его не тронуло.
        # Резервный по замерам быстрее основного и тоже без паузы, но переход по
        # задержке внутри счёта путь возврата не меняет.
        state = self.loaded(THIRD, every=20, checks=720)
        self.assertEqual(state["active"], PRIMARY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("третий EXIT", "основной EXIT"))
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, self.now]}))
        self.assertEqual(state["latency_from"], PRIMARY)

    def test_traffic_returns_there_even_when_the_taker_is_no_longer_notably_quicker(self) -> None:
        taken = self.climbed()
        self.assertEqual(self.state()["latency_from"], PRIMARY)
        # Третий под трафиком отвечает за 44 мс и теряет 1,7% проверок, а основной в
        # эти часы отвечает за 62 мс: третий уже не «заметно быстрее» ни основного,
        # ни резервного (50 мс). Трафик возвращается на основной.
        self.latency.update({THIRD: 0.044, PRIMARY: 0.062})
        state = self.loaded(THIRD, every=20, checks=720)
        back = self.now
        self.assertEqual(state["active"], PRIMARY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("третий EXIT", "основной EXIT"))
        self.assertIn("основной EXIT - 390,0 Мбит/с, 62 мс", state["last_choice"]["text"])
        self.assertIn("третий EXIT - 400,0 Мбит/с, 44 мс", state["last_choice"]["text"])
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, back]}))
        self.assertEqual(state["latency_from"], PRIMARY)
        # Сутки с перехода по задержке прошли: особый счёт кончился сам. Задержки
        # прежние (80, 50 и 28 мс), пауза третьего кончилась: трафик с основного
        # берёт по задержке третий, и счёт начинается заново.
        self.latency.update({THIRD: 0.028, PRIMARY: 0.080})
        self.now = back + selector.LATENCY_HOLD_SECONDS
        state = self.choose({THIRD: 400.0})
        again = self.now
        self.assertEqual(state["active"], THIRD)
        self.assertEqual((state["latency_seat"], state["latency_taker"]), (again, THIRD))
        self.assertEqual(state["latency_from"], PRIMARY)
        # Третий держит трафик сутки, счёт кончился. Теперь резервный отвечает за
        # 5 мс и берёт трафик у третьего: путь возврата записан заново - третий, а
        # не основной, оставшийся в состоянии от прошлого счёта.
        self.now = again + selector.LATENCY_KEEP_SECONDS
        self.latency[STANDBY] = 0.005
        state = self.choose({})
        self.assertEqual(state["active"], STANDBY)
        self.assertEqual((state["latency_seat"], state["latency_taker"]), (self.now, STANDBY))
        self.assertEqual(state["latency_from"], THIRD)

    def test_failure_before_the_move_is_a_failure_whatever_the_finished_choice_named(self) -> None:
        code, _output, errors = self.command(selector.command_use, path=PRIMARY)
        self.assertEqual(code, 0, errors)
        selector.write_mode(self.cfg, "auto")
        state = self.choose({PRIMARY: 390.0, STANDBY: 400.0, THIRD: 380.0})
        taken = self.now
        self.assertEqual(self.count(state), (taken, STANDBY, {}))
        # Через час выбор называет третий по задержке, но маршрут перевести не
        # удаётся, и резервный перестаёт отвечать раньше перевода. Трафик уходит на
        # третий из-за отказа: резервный взял трафик по задержке и не удержал -
        # пауза у него; счёт остаётся прежним, заново он не начинается.
        self.started(PLAN)
        self.mbit.update({THIRD: 400.0})
        ready = self.waiting()
        self.assertEqual((ready["ready"][0], ready["by"]), (THIRD, selector.BY_LATENCY))
        state = self.fails_before_the_move(STANDBY)
        self.assertEqual((state["active"], state["reason"]), (THIRD, "резервный путь не отвечает"))
        self.assertEqual(self.count(state), (taken, "", {STANDBY: [1, self.now]}))
        self.assertEqual(state["latency_from"], PRIMARY)

    def test_count_goes_on_after_the_give_back_and_ends_with_a_move_by_speed(self) -> None:
        taken = self.climbed()
        state = self.loaded(THIRD, every=20, checks=720)
        back = self.now
        self.assertEqual(state["active"], PRIMARY)
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, back]}))
        # Особый счёт остался за трафиком. Через час резервный, у которого паузы
        # нет, снова берёт трафик по задержке: счёт начинается заново, а путь
        # возврата прежний - основной.
        state = self.choose({})
        again = self.now
        self.assertEqual(state["active"], STANDBY)
        taking = "плановый выбор пути: резервный EXIT отвечает за 50 мс, основной EXIT - за 80 мс, и загружает"
        self.assertTrue(state["reason"].startswith(taking), state["reason"])
        self.assertEqual(self.count(state), (again, STANDBY, {THIRD: [1, back]}))
        self.assertEqual(state["latency_from"], PRIMARY)
        # Резервный под трафиком теряет так же, и через час выбор возвращает трафик
        # основному. Третьему, который отвечает быстрее самого резервного, возврата
        # нет. Пауза - у пути, с которого трафик увёл возврат.
        state = self.loaded(STANDBY, every=20, checks=720)
        down = self.now
        self.assertEqual(state["active"], PRIMARY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("резервный EXIT", "основной EXIT"))
        pauses = {THIRD: [1, back], STANDBY: [1, down]}
        self.assertEqual(self.count(state), (again, "", pauses))
        self.assertEqual(state["latency_from"], PRIMARY)
        # Основной чист. Через час резервный быстрее в 1,35 раза и забирает трафик по
        # правилу скорости: основной трафик только принял, паузы у него нет, а
        # особый счёт на этом кончился.
        state = self.choose({STANDBY: 540.0})
        self.assertEqual(state["active"], STANDBY)
        self.assertTrue(state["reason"].startswith("плановый выбор пути: резервный EXIT загружает 540,0"))
        self.assertEqual(self.count(state), (0, "", pauses))
        self.assertEqual(state["latency_from"], "")
        self.assertFalse([line for line in self.messages if "основной EXIT: не удержал" in line])

    def test_give_back_costs_a_pause_to_a_path_that_only_took_the_traffic_over(self) -> None:
        code, _output, errors = self.command(selector.command_use, path=PRIMARY)
        self.assertEqual(code, 0, errors)
        selector.write_mode(self.cfg, "auto")
        # Трафик с основного берёт по задержке резервный: третий по замерам этого
        # выбора медленнее основного. Через час третий быстрее основного, но
        # медленнее резервного: трафик остаётся.
        state = self.choose({PRIMARY: 390.0, STANDBY: 400.0, THIRD: 380.0})
        taken = self.now
        self.assertEqual(self.count(state), (taken, STANDBY, {}))
        state = self.choose({THIRD: 395.0})
        self.assertEqual(self.count(state), (taken, STANDBY, {}))
        # Резервный три минуты не отвечает: трафик принимает третий - не по задержке,
        # а потому, что его последний замер больше, чем у основного.
        self.answering(STANDBY, answers=False)
        self.until(lambda state: state["active"] != STANDBY, limit=20)
        failed = self.now
        self.steps(15)
        self.answering(STANDBY, answers=True)
        state = self.state()
        self.assertEqual((state["active"], state["reason"]), (THIRD, "резервный путь не отвечает"))
        self.assertEqual(self.count(state), (taken, "", {STANDBY: [1, failed]}))
        # Третий под трафиком теряет 1,7% проверок: выбор возвращает трафик основному,
        # с которого он взят. Третий трафик только принял, но увёл его возврат:
        # пауза есть и у третьего.
        state = self.loaded(THIRD, every=20, checks=1100)
        self.assertEqual(state["active"], PRIMARY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("третий EXIT", "основной EXIT"))
        self.assertEqual(self.count(state), (taken, "", {STANDBY: [1, failed], THIRD: [1, self.now]}))

    def test_path_the_traffic_stood_on_does_not_give_it_back_when_it_loses_checks_itself(self) -> None:
        # Трафик стоит на резервном (50 мс): основного (80 мс) он заметно быстрее, а
        # третий (28 мс) заметно быстрее него. Скорости равны: третий берёт трафик
        # по задержке.
        self.on_standby()
        state = self.choose(self.EQUAL)
        taken = self.now
        self.assertEqual((state["active"], state["latency_from"]), (THIRD, STANDBY))
        self.assertEqual(self.count(state), (taken, THIRD, {}))
        moves = [(STANDBY, THIRD)]
        # Каждый путь, пока несёт трафик, теряет подключение на каждой двадцатой
        # проверке (1,7%). Третий терял полный час: выбор возвращает трафик
        # резервному, пауза - у третьего.
        moves += self.carrying(720, leave=True)
        back = self.now
        state = self.state()
        self.assertEqual(state["active"], STANDBY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("третий EXIT", "резервный EXIT"))
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, back]}))
        self.assertEqual(state["latency_from"], STANDBY)
        # Ещё три часа так же теряет резервный, а основной чист, и резервный отвечает
        # заметно быстрее него. Но трафик уже там, где стоял до правила задержки:
        # возврата с резервного нет, о нём судят, как без правила. Иначе основной
        # через час вернул бы трафик резервному, тот снова основному - и так до
        # конца суток. Переходов два, паузы у резервного нет, счёт идёт с прежнего
        # времени.
        self.messages.clear()
        moves += self.carrying(3 * 360 + 60)
        state = self.state()
        self.assertEqual(moves, [(STANDBY, THIRD), (THIRD, STANDBY)])
        self.assertEqual(self.count(state), (taken, "", {THIRD: [1, back]}))
        self.assertEqual(state["latency_from"], STANDBY)
        stays = [line for line in self.messages if line == "плановый выбор пути: трафик остаётся на резервный EXIT"]
        self.assertEqual(len(stays), 3, "три плановых выбора за три часа")
        self.assertGreater(selector.loss_share(state["paths"][STANDBY], self.now, 60), 1.0)
        self.assertFalse([line for line in self.messages if "не удержал трафик, взятый" in line])

    def test_quicker_path_without_a_pause_takes_the_traffic_from_the_path_it_stood_on(self) -> None:
        # Трафик стоит на резервном. В этот час основной отвечает за 5 мс: из двух
        # путей, которые отвечают заметно быстрее резервного, трафик берёт он.
        self.on_standby()
        self.latency[PRIMARY] = 0.005
        state = self.choose(self.EQUAL)
        first = self.now
        self.assertEqual((state["active"], state["latency_from"]), (PRIMARY, STANDBY))
        self.assertEqual(self.count(state), (first, PRIMARY, {}))
        # Под трафиком основной теряет 1,7% проверок: через час выбор возвращает
        # трафик резервному, пауза - у основного. Третий трафик не брал, паузы у
        # него нет.
        state = self.loaded(PRIMARY, every=20, checks=720)
        back = self.now
        self.assertEqual(state["active"], STANDBY)
        self.assertRegex(state["reason"], GIVEN_BACK.format("основной EXIT", "резервный EXIT"))
        self.assertEqual(self.count(state), (first, "", {PRIMARY: [1, back]}))
        # Основной снова отвечает за 80 мс и чист; резервный под трафиком теряет так
        # же. Трафик стоит там, где был до правила задержки: возврата с резервного
        # нет, и основной, которого он заметно быстрее, трафик не получает. Запрет
        # касается только возврата: третий без паузы, отвечает заметно быстрее и
        # загружает не меньше - он берёт трафик по задержке. Счёт начинается заново,
        # путь возврата прежний, паузы у резервного нет.
        self.latency[PRIMARY] = 0.080
        state = self.loaded(STANDBY, every=20, checks=720)
        self.assertEqual(state["active"], THIRD)
        self.assertEqual(
            state["reason"], "плановый выбор пути: " + QUICKER + "400,0 Мбит/с против 400,0 Мбит/с"
        )
        self.assertEqual(self.count(state), (self.now, THIRD, {PRIMARY: [1, back]}))
        self.assertEqual(state["latency_from"], STANDBY)


class SettingTests(unittest.TestCase):
    """Настройка entry_exit_path_fastest_choice_latency: роль, config.json, программа."""

    def render(self, **extra: object) -> dict:
        """Настройки переключателя, как их пишет роль: шаблон config.json.j2."""
        return test_cold_standby.RoleTests("render").render(**extra)

    def test_rule_is_on_by_default_in_the_role_and_in_the_program(self) -> None:
        document = self.render()
        self.assertIs(document["fastest_choice_latency"], True)
        cfg = selector.Config(document)
        self.assertIs(cfg.choice_latency, True)
        self.assertEqual(cfg.problems, [])
        del document["fastest_choice_latency"]
        self.assertIs(selector.Config(document).choice_latency, True, "без ключа - как в роли")

    def test_setting_reaches_the_program_with_and_without_the_mode_setting(self) -> None:
        # Ключ есть всегда: режим включают и командой exit-path prefer auto.
        for extra in ({}, {"entry_exit_path_fastest": True}):
            with self.subTest(extra=extra):
                document = self.render(entry_exit_path_fastest_choice_latency=False, **extra)
                self.assertIs(document["fastest_choice_latency"], False)
                cfg = selector.Config(document)
                self.assertIs(cfg.choice_latency, False)
                self.assertEqual(cfg.problems, [])
                self.assertEqual(selector.latency_rule_text(cfg), "")

    def test_wrong_value_switches_the_rule_off_and_says_so(self) -> None:
        for value in ("false", "да", 0, 1, None, [True]):
            with self.subTest(value=value):
                cfg = selector.Config(dict(self.render(), fastest_choice_latency=value))
                self.assertIs(cfg.choice_latency, False)
                self.assertEqual(cfg.problems, ["правило задержки в выборе пути задано неверно: оно выключено"])


class SimulationTests(LatencyCase):
    """Трое суток работы переключателя на шумных замерах: трафик не мечется.

    Каждый переход рвёт соединения клиентов и меняет их внешний адрес, поэтому
    правило, от которого трафик ходит туда и обратно, хуже, чем никакого. Здесь
    настоящий переключатель (tick) ведёт выбор за выбором: проверки путей, круги
    замеров, решение, переход, плановый замер действующего пути раз в полчаса и
    выбор раньше срока по его итогу. Пока ничего не происходит, часы переводятся
    к следующему замеру или выбору; расчёт без перевода часов даёт те же переходы
    (test_clock_jumps_do_not_change_the_outcome), а режимы с потерями идут без
    перевода целиком: о потерях судят по проверкам каждые 10 секунд.

    Задержки постоянны: основной 60 мс, резервный 50, третий 28. Обычные скорости:
    третий - 400 Мбит/с, основной - 300, резервный - по режиму. Шум замера - как на
    рабочем каскаде: отдельные замеры одного пути от 371 до 430 Мбит/с при 400, а
    каждый десятый замер - провал до 40% (замер намного ниже недавней скорости
    пути служба сразу повторяет и берёт больший, так что в выбор попадает малая
    часть провалов). Замер зависит от пути, часа и номера замера пути в этом
    часе: с правилом и без него пути показывают одни и те же цифры.
    """

    HOURS = 72
    SEEDS = (20261224, 7, 1917)
    SPREAD = (371 / 400, 430 / 400)
    WIDE = (0.75, 1.25)
    DIP_CHANCE, DIP_SHARE = 0.1, 0.4
    QUICK, SLOW = 400.0, 300.0
    # Режимы: обычная скорость резервного EXIT (50 мс) в этот час; у остальных
    # путей и у разброса замеров - значения выше, если режим не задаёт свои.
    REGIMES: dict[str, dict] = {
        "скорости равны": {"standby": lambda seed, hour: 400.0},
        "резервный быстрее на 10%": {"standby": lambda seed, hour: 440.0},
        "резервный быстрее на 25%, трафик на резервном": {"standby": lambda seed, hour: 500.0},
        "резервный быстрее на 25%, трафик на третьем": {"standby": lambda seed, hour: 500.0, "start": THIRD},
        "резервный быстрее на 40%": {"standby": lambda seed, hour: 560.0},
        "резервный то быстрее на 40%, то равен, по 4 часа": {
            "standby": lambda seed, hour: 560.0 if hour // 4 % 2 == 0 else 400.0,
        },
        # Как на рабочем каскаде: резервный давал то 593, то 398 Мбит/с.
        "резервный 593 или 398 Мбит/с по жребию каждый час": {
            "standby": lambda seed, hour: 593.0 if random.Random(f"{seed}:жребий:{hour}").random() < 0.5 else 398.0,
            "third": 420.0, "primary": 350.0,
        },
        "резервный быстрее на 20%, разброс замеров от 0,75 до 1,25": {
            "standby": lambda seed, hour: 480.0, "spread": WIDE,
        },
        "третий медленнее на 5%": {"standby": lambda seed, hour: 400.0, "third": 380.0},
        "третий теряет одно подключение из трёх на каждой двадцатой проверке": {
            "standby": lambda seed, hour: 400.0, "lossy": 20,
        },
        # Перевес резервного возвращается раз в 25 часов: с четвёртого часа - три
        # часа из каждых 25.
        "резервный быстрее на 45% три часа из каждых 25": {
            "standby": lambda seed, hour: 580.0 if hour >= 4 and (hour - 4) % 25 < 3 else 400.0,
        },
        # Основной (25 мс) и третий (29 мс) оба отвечают заметно быстрее резервного и
        # оба теряют подключение на каждой двенадцатой проверке (2,8%), но только
        # пока несут трафик: на проверках перед выбором оба чисты.
        "два пути с малой задержкой теряют проверки только под трафиком": {
            "standby": lambda seed, hour: 400.0, "primary": 400.0,
            "latency": {PRIMARY: 25, THIRD: 29}, "loaded": 12,
        },
    }

    def sample(self, name: str) -> float:
        """Замер пути в этот час."""
        hour = (self.now - self.begin) // HOUR
        usual = {
            PRIMARY: self.regime.get("primary", self.SLOW),
            STANDBY: self.regime["standby"](self.seed, hour),
            THIRD: self.regime.get("third", self.QUICK),
        }[name]
        number = self.taken[(name, hour)] = self.taken.get((name, hour), 0) + 1
        dice = random.Random(f"{self.seed}:{name}:{hour}:{number}")
        value = usual * dice.uniform(*self.regime.get("spread", self.SPREAD))
        return round(value * (self.DIP_SHARE if dice.random() < self.DIP_CHANCE else 1.0), 1)

    def simulate(
        self, title: str, rule: bool, seed: int = SEEDS[0], hours: int = HOURS, jump: bool = True
    ) -> dict:
        """Режим title с правилом или без него, hours часов.

        Итог: переходы (час, откуда, куда, причина), путь в конце, число решающих
        замеров, предельный объём всех замеров в МБ и строки журнала о паузах.
        """
        self.regime, self.seed, self.taken = self.REGIMES[title], seed, {}
        if self.regime.get("start", STANDBY) == STANDBY:
            self.on_standby()
        self.cfg.choice_latency = rule
        self.begin = self.now
        self.mbit.update({name: (lambda name=name: self.sample(name)) for name in self.cfg.names})
        self.latency.update({name: delay / 1000 for name, delay in self.regime.get("latency", {}).items()})
        self.methods.clear()
        self.messages.clear()
        moves: list[tuple[float, str, str, str]] = []
        state = self.state()
        end = self.begin + hours * HOUR
        while self.now < end:
            plan = state["rechoice"]
            idle = state["initial"] is None and state["speed_request"] is None and state["candidate"] is None
            if jump and idle and isinstance(plan, dict):
                due = min(int(plan["due"]), int(state["speed_due"]), end)
                self.now = max(self.now, due - 10)
            beat = (self.now - self.begin) // 10
            if self.regime.get("lossy"):
                self.slow[THIRD] = int(beat % self.regime["lossy"] == 0)
            if self.regime.get("loaded"):
                for name in (PRIMARY, THIRD):
                    self.slow[name] = int(name == state["active"] and beat % self.regime["loaded"] == 0)
            before = state["active"]
            state = self.step()
            if state["active"] != before:
                moves.append((round((self.now - self.begin) / HOUR, 2), before, state["active"], state["reason"]))
        return {
            "moves": moves, "active": state["active"],
            "decisive": sum(1 for method in self.methods if method[3] > int(self.cfg.speed["seconds"])),
            "megabytes": sum(method[1] for method in self.methods),
            "pauses": [line for line in self.messages if "по задержке трафик на него не переходит" in line],
        }

    def outcome(self, title: str, rule: bool, **how: object) -> dict:
        """Один расчёт на своём переключателе: подмены программы у стенда общие,
        поэтому расчёты идут по очереди, каждый с начала."""
        case = SimulationTests("simulate")
        case.setUp()
        try:
            return case.simulate(title, rule, **how)
        finally:
            case.doCleanups()

    def outcomes(self, title: str, **how: object) -> tuple[dict, dict]:
        """Один режим с правилом и без него: два переключателя на одних и тех же замерах."""
        return self.outcome(title, True, **how), self.outcome(title, False, **how)

    def by_latency(self, moves: list) -> list:
        return [move for move in moves if QUICKER in move[3]]

    def assert_bounded(self, on: dict) -> None:
        """Перевес резервного непостоянен либо мерещится из-за шума: правило
        задержки переводит трафик на третий не чаще раза за паузу.

        Первый переход свободен, после первого ухода пауза сутки, после второго -
        двое: за трое суток - не больше двух переходов по задержке и столько же
        обратных. Без паузы на тех же замерах их были десятки.
        """
        quick = self.by_latency(on["moves"])
        self.assertLessEqual(len(quick), 2, on["moves"])
        self.assertLessEqual(len(on["moves"]), 4, on["moves"])
        for earlier, later in zip(quick, quick[1:]):
            self.assertGreaterEqual(later[0] - earlier[0], 24, "между переходами по задержке - пауза")
        for _hour, source, target, _reason in on["moves"]:
            self.assertEqual({source, target}, {STANDBY, THIRD})

    def test_equal_speeds_settle_on_the_quicker_path(self) -> None:
        on, off = self.outcomes("скорости равны")
        # Скорости равны в пределах шума: трафик за несколько часов доходит до пути,
        # который отвечает быстрее, и остаётся на нём. Без правила он все трое суток
        # стоит на резервном.
        self.assertEqual(on["active"], THIRD)
        self.assertLessEqual(len(on["moves"]), 2, on["moves"])
        self.assertLessEqual(on["moves"][0][0], 9, "не позже девятого часа")
        self.assertTrue(on["moves"][0][3].startswith("плановый выбор пути: " + QUICKER))
        self.assertEqual((off["active"], off["moves"]), (STANDBY, []))

    def test_slightly_faster_path_does_not_trade_the_traffic(self) -> None:
        on, off = self.outcomes("резервный быстрее на 10%")
        # Где бы трафик ни оказался, он там и остаётся. Переход возможен один -
        # когда шум двух кругов подряд показал третий не медленнее; обратно при
        # такой разнице правило скорости его не вернёт.
        self.assertLessEqual(len(on["moves"]), 1, on["moves"])
        self.assertEqual(off["moves"], [])

    def test_difference_within_the_noise_ends_on_the_quicker_path(self) -> None:
        on, off = self.outcomes("третий медленнее на 5%")
        # Разница меньше разброса замеров: рано или поздно два круга покажут третий
        # не медленнее, трафик перейдёт на него (здесь - на вторые сутки) и
        # останется, хотя третий на двадцатую часть медленнее. Туда и обратно он не
        # ходит: для возврата резервному нужен перевес в 1,25 раза.
        self.assertEqual([move[2] for move in on["moves"]], [THIRD], on["moves"])
        self.assertEqual(len(self.by_latency(on["moves"])), 1)
        self.assertEqual(on["active"], THIRD)
        self.assertEqual((off["active"], off["moves"]), (STANDBY, []))

    def test_path_a_quarter_faster_does_not_flip_every_hour(self) -> None:
        # Ровно на пороге правила скорости. С резервного трафик не уходит: третий
        # медленнее. С третьего уходит на резервный, когда тот выиграл два круга,
        # и обратно по задержке не возвращается. С условием «действующий не быстрее
        # в 1,25 раза» вместо «не медленнее» он ходил бы туда и обратно.
        for title, most in (
            ("резервный быстрее на 25%, трафик на резервном", 0),
            ("резервный быстрее на 25%, трафик на третьем", 1),
        ):
            with self.subTest(title):
                on, off = self.outcomes(title)
                self.assertLessEqual(len(on["moves"]), most)
                self.assertEqual(on["active"], STANDBY)
                self.assertEqual(on["moves"], off["moves"])

    def test_clearly_faster_path_keeps_the_traffic(self) -> None:
        on, off = self.outcomes("резервный быстрее на 40%")
        self.assertEqual((on["active"], on["moves"]), (STANDBY, []))
        self.assertEqual((off["active"], off["moves"]), (STANDBY, []))
        self.assertEqual(on["megabytes"], off["megabytes"], "лишних замеров правило не просит")

    def test_path_that_is_faster_only_at_times_does_not_drag_the_traffic_back_and_forth(self) -> None:
        title = "резервный то быстрее на 40%, то равен, по 4 часа"
        on, off = self.outcomes(title)
        # Перевес появляется и пропадает каждые четыре часа. Трафик уходит на третий
        # по задержке, когда скорости сравнялись, и возвращается по скорости, когда
        # резервный снова быстрее; дальше - пауза, и трафик стоит на резервном, как
        # без правила. Без правила он стоит там все трое суток.
        self.assert_bounded(on)
        self.assertTrue(self.by_latency(on["moves"]))
        level = self.REGIMES[title]["standby"]
        for hour, _source, target, reason in on["moves"]:
            # На третий - только пока скорости равны, и по задержке; на резервный -
            # только пока он быстрее, и по скорости.
            self.assertEqual(target == THIRD, level(0, int(hour)) == 400.0, (hour, reason))
            self.assertEqual(target == THIRD, QUICKER in reason, reason)
        self.assertEqual(off["moves"], [])

    def test_hourly_coin_of_the_faster_path_does_not_drag_the_traffic_back_and_forth(self) -> None:
        title = "резервный 593 или 398 Мбит/с по жребию каждый час"
        for seed in self.SEEDS:
            with self.subTest(seed=seed):
                on = self.outcome(title, True, seed=seed)
                self.assert_bounded(on)
                self.assertTrue(self.by_latency(on["moves"]), "первый переход свободен")
        # Без правила трафик все трое суток стоит на резервном.
        self.assertEqual(self.outcome(title, False)["moves"], [])

    def test_noisy_measurements_do_not_drag_the_traffic_back_and_forth(self) -> None:
        title = "резервный быстрее на 20%, разброс замеров от 0,75 до 1,25"
        # Пути не меняются вовсе: третий на шестую часть медленнее. При таком
        # разбросе два круга нет-нет да покажут его не медленнее, а потом
        # резервный - быстрее в 1,25 раза. Пауза держит и эти переходы.
        for seed in self.SEEDS:
            with self.subTest(seed=seed):
                self.assert_bounded(self.outcome(title, True, seed=seed))
        self.assertEqual(self.outcome(title, False)["moves"], [])

    def test_clock_jumps_do_not_change_the_outcome(self) -> None:
        title = "резервный 593 или 398 Мбит/с по жребию каждый час"
        jumped = self.outcome(title, True, hours=6)
        self.assertEqual(jumped, self.outcome(title, True, hours=6, jump=False))
        self.assertTrue(jumped["moves"])

    def test_path_that_loses_checks_does_not_keep_the_traffic(self) -> None:
        title = "третий теряет одно подключение из трёх на каждой двадцатой проверке"
        on, off = self.outcomes(title, hours=4, jump=False)
        # Третий отвечает за 28 мс и не медленнее, но раз в 200 секунд теряет
        # подключение: 1,7% проверок. До признака деградации (2,5%) это не доходит,
        # и сравнение рядом не начинается; началось бы - трафик не увело бы:
        # остальные отвечают медленнее больше чем на 20 мс. Правило задержки отдаёт
        # такому пути трафик, только если выбор прошёл без единой потери, и через
        # час забирает: чистым путь не был. Дальше - пауза.
        self.assertEqual(on["active"], STANDBY)
        self.assertEqual([move[2] for move in on["moves"]], [THIRD, STANDBY], on["moves"])
        self.assertIn("несёт трафик, взятый по задержке, и за последний час потерял 1,69% проверок", on["moves"][1][3])
        self.assertLessEqual(on["moves"][1][0] - on["moves"][0][0], 1.5, "через час с небольшим")
        self.assertEqual((off["active"], off["moves"]), (STANDBY, []))

    def test_two_quick_paths_that_lose_under_load_give_the_traffic_back(self) -> None:
        title = "два пути с малой задержкой теряют проверки только под трафиком"
        on, off = self.outcomes(title, hours=6, jump=False)
        # Правило задержки отдаёт трафик основному: перед выбором он чист. Под
        # трафиком он теряет проверки, и по признакам деградации трафик принимает
        # третий - такой же. Обратно на резервный сравнение рядом трафик не отдаст:
        # тот отвечает медленнее больше чем на 20 мс. Особый счёт остался за
        # трафиком: через час третьего судят так же, и выбор возвращает трафик на
        # резервный. Без этого два пути передавали бы трафик друг другу без конца.
        self.assertEqual([move[2] for move in on["moves"]], [PRIMARY, THIRD, STANDBY], on["moves"])
        taken, passed, back = on["moves"]
        self.assertIn("основной EXIT отвечает за 25 мс, резервный EXIT - за 50 мс, и загружает не меньше", taken[3])
        self.assertIn("третий EXIT отвечает без потерь за 29 мс, а основной EXIT теряет", passed[3])
        self.assertIn("третий EXIT несёт трафик, взятый по задержке, и за последний час потерял 2,", back[3])
        self.assertLessEqual(back[0] - taken[0], 2.5, "чистый путь получает трафик обратно за два с небольшим часа")
        # Оба пути на паузе: сутки правило задержки трафик на них не переводит.
        self.assertEqual(
            [line.partition(":")[0] for line in on["pauses"]], ["основной EXIT", "третий EXIT"], on["pauses"]
        )
        self.assertEqual((off["active"], off["moves"]), (STANDBY, []))

    def test_daily_return_of_the_advantage_costs_a_pair_of_moves_every_other_day(self) -> None:
        title = "резервный быстрее на 45% три часа из каждых 25"
        # За 110 часов перевес приходил пять раз. Когда он возвращается не чаще
        # раза в сутки, пауза закрывает только ближайшее возвращение, а счёт уходов
        # к следующему разу обычно забыт: пауза снова сутки, и пар переходов - три.
        for seed in self.SEEDS:
            with self.subTest(seed=seed):
                on = self.outcome(title, True, seed=seed, hours=110)
                quick = self.by_latency(on["moves"])
                self.assertEqual((len(on["moves"]), len(quick)), (6, 3), on["moves"])
                for earlier, later in zip(quick, quick[1:]):
                    self.assertGreaterEqual(later[0] - earlier[0], 24, "между переходами по задержке - пауза")
                self.assertEqual(len(on["pauses"]), 3)
                self.assertIn("не переходит 24 ч (таких уходов подряд: 1)", on["pauses"][-1])
        self.assertEqual(self.outcome(title, False, hours=110)["moves"], [])


if __name__ == "__main__":
    unittest.main()
