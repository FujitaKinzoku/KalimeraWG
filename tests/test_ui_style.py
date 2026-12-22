"""Единое оформление вывода программ KalimeraWG.

Требование владельца: вывод команд разложен по разделам, итог стоит внизу, а
стиль у всех команд общий. Оформление задаёт один блок кода (KalimeraUi),
вставленный во все Python-программы проекта: общего модуля на серверах нет,
каждая программа самодостаточна. Здесь проверяется, что блок везде одинаков, и
то, что он выводит. Оформление - только для терминала: в файл и другим
программам команды отдают прежний текст.
"""

from __future__ import annotations

import io
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import deploy_progress  # noqa: E402

from test_cold_standby import ColdCase, selector  # noqa: E402
from test_standby_exit import PRIMARY, STANDBY  # noqa: E402

BLOCK_FILES = (
    "scripts/lib/deploy_progress.py",
    "roles/entry_exit_path/files/kalimera-exit-path.py",
    "roles/terminal/templates/kalimera-status.py.j2",
    "roles/front/templates/vless-user.py.j2",
    "roles/exit_warp/files/kalimera-exit-warp.py",
    "roles/exit_reverse_probe/files/kalimera-reverse-probe.py",
    "roles/sing_box/files/kalimera-proxy-stats.py",
    "roles/sing_box/files/kalimera-proxy-refusals.py",
    "roles/entry_soax_auto/files/kalimera-soax-auto.py",
    "roles/operations/templates/client-direct.py.j2",
    "roles/terminal/files/kalimera-menu.py",
    "roles/settings/templates/kalimera-settings.py.j2",
    "roles/operations/templates/cascade-maintenance.py.j2",
)
START, END = "# >>> kalimera-ui", "# <<< kalimera-ui"
Ui = deploy_progress.KalimeraUi


def block(relative: str) -> str:
    text = (ROOT / relative).read_text(encoding="utf-8")
    assert text.count(START) == 1 and text.count(END) == 1, relative
    return text[text.index(START): text.index(END) + len(END)]


def plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


class SharedBlockTests(unittest.TestCase):
    def test_block_is_the_same_in_every_program(self) -> None:
        reference = block(BLOCK_FILES[0])
        self.assertGreater(len(reference.splitlines()), 100)
        for relative in BLOCK_FILES[1:]:
            with self.subTest(file=relative):
                self.assertEqual(block(relative), reference)

    def test_every_program_with_the_block_is_checked(self) -> None:
        # Копия блока, которой нет в списке, со временем разошлась бы с остальными:
        # так вне проверки оказался kalimera-proxy-refusals.py.
        found = sorted(
            path.relative_to(ROOT).as_posix()
            for base in ("roles", "scripts")
            for path in (ROOT / base).rglob("*")
            if path.is_file() and path.suffix in (".py", ".j2") and START in path.read_text(encoding="utf-8")
        )
        self.assertEqual(found, sorted(BLOCK_FILES))

    def test_block_is_safe_inside_a_jinja_template(self) -> None:
        # Блок вставлен и в шаблоны: двойная фигурная скобка стала бы выражением Jinja.
        reference = block(BLOCK_FILES[0])
        for marker in ("{" + "{", "{" + "%", "{" + "#"):
            self.assertNotIn(marker, reference)


class ElementTests(unittest.TestCase):
    def ui(self, fancy: bool = False, width: int = 80) -> Ui:
        return Ui(io.StringIO(), fancy=fancy, width=width)

    def test_plain_output_has_no_control_characters(self) -> None:
        ui = self.ui()
        lines = (
            ui.header("пути до EXIT", "ENTRY") + ui.section("РАЗДЕЛ", "заметка")
            + ui.rows([("Метка", "значение", "OK"), ("Другая", "плохо", "FAIL")])
            + ui.table(["А", "Б"], [["1", ("2", "WARN")]]) + ui.box("WARN", "итог", ["строка"])
            + ui.hint("подсказка") + [ui.bar(50, 10)]
        )
        self.assertNotIn("\x1b", "\n".join(lines))

    def test_terminal_output_differs_only_by_colour_and_state_marks(self) -> None:
        for build in (
            lambda ui: ui.header("пути до EXIT", "ENTRY"),
            lambda ui: ui.section("РАЗДЕЛ", "заметка"),
            lambda ui: ui.table(["А", "Б"], [["1", ("2", "WARN")]]),
            lambda ui: ui.box("OK", "итог", ["строка", None, ("предупреждение", "WARN")]),
        ):
            self.assertEqual([plain(line) for line in build(self.ui(True))], build(self.ui(False)))
        # Без цвета состояние называет знак, в терминале - цветная точка.
        self.assertIn("✓ готово", self.ui().rows([("Метка", "готово", "OK")])[0])
        self.assertIn("● готово", plain(self.ui(True).rows([("Метка", "готово", "OK")])[0]))
        self.assertIn("✗ плохо", self.ui().rows([("Метка", "плохо", "FAIL")])[0])

    def test_style_follows_the_terminal_and_the_test_switch(self) -> None:
        self.assertFalse(Ui(io.StringIO()).fancy)

        class Terminal(io.StringIO):
            def isatty(self) -> bool:
                return True

        from unittest import mock

        with mock.patch.dict("os.environ", {"TERM": "xterm"}, clear=False) as environment:
            environment.pop("NO_COLOR", None)
            environment.pop("KALIMERA_REPORT_STYLE", None)
            self.assertTrue(Ui(Terminal()).fancy)
            environment["NO_COLOR"] = "1"
            self.assertFalse(Ui(Terminal()).fancy)
            environment["KALIMERA_REPORT_STYLE"] = "fancy"
            self.assertTrue(Ui(io.StringIO()).fancy)
            environment["KALIMERA_REPORT_STYLE"] = "plain"
            self.assertFalse(Ui(Terminal()).fancy)

    def test_nothing_is_wider_than_the_screen(self) -> None:
        long = "слово " * 60
        for width in (48, 60, 80, 100):
            ui = self.ui(True, width)
            lines = (
                ui.header(long, "ENTRY") + ui.section(long, long)
                + ui.rows([("метка " * 10, long, "WARN"), ("М", "x" * 300, "")])
                + ui.table(["Первый", "Второй", "Третий"], [[long, "x" * 200, ("z" * 90, "FAIL")]])
                + ui.box("FAIL", long, [long, ("    отступ " + long, "WARN")])
            )
            for line in lines:
                with self.subTest(width=width):
                    self.assertLessEqual(len(plain(line)), width, plain(line))

    def test_long_value_wraps_under_its_own_column(self) -> None:
        lines = self.ui(width=48).rows([("Метка", "раз два три четыре пять шесть семь восемь девять десять", "")])
        self.assertGreater(len(lines), 1)
        self.assertTrue(all(line.startswith("  ") for line in lines))
        self.assertEqual(lines[1][:9].strip(), "")

    # Обрезка таблиц. Владелец показал три экрана, где последний столбец
    # заканчивался многоточием: «причина не подтверждена; исходный пор…» в
    # exit-path status, «ждёт · скачало прежнюю в 16.1…» в vless-user list и
    # названия задач на экране deploy. Таблица не отбрасывает текст и не сужает
    # короткие столбцы. Длинный столбец либо переносится под себя (когда рядом
    # с остальными ему хватает места), либо идёт под записью строкой с названием.

    REASON = "причина не подтверждена; исходный порт туннеля сменён, запасной транспорт не понадобился"

    def wide_table(self, ui: Ui) -> list[str]:
        return ui.table(
            ["Начало", "Путь", "Причина"],
            [
                ["12-14 15:07", "основной EXIT", "причина не подтверждена"],
                ["12-12 20:16", "резервный EXIT", (self.REASON, "WARN")],
                ["12-07 14:31", "резервный EXIT", "блокировка по адресу"],
            ],
        )

    def test_table_wraps_a_long_cell_under_its_column_instead_of_cutting_it(self) -> None:
        lines = self.wide_table(self.ui(width=72))
        self.assertNotIn("…", "\n".join(lines))
        column = lines[0].index("Причина")
        second = [index for index, line in enumerate(lines) if line.startswith("  12-12 20:16")][0]
        third = [index for index, line in enumerate(lines) if line.startswith("  12-07 14:31")][0]
        # Весь текст длинной ячейки на экране, по порядку и в своём столбце.
        self.assertEqual(" ".join(line[column:].strip() for line in lines[second:third]), self.REASON)
        self.assertGreater(third - second, 1)
        # В строках продолжения остальные столбцы пусты: начало записи видно
        # по первому столбцу, и записи не сливаются в сплошной текст.
        for line in lines[second + 1:third]:
            self.assertEqual(line[:column].strip(), "", line)
        # Короткие записи остались одной строкой каждая, короткие столбцы целы.
        self.assertEqual(second, 2)
        self.assertEqual(third, len(lines) - 1)
        self.assertTrue(lines[second].startswith("  12-12 20:16  резервный EXIT  причина не"))
        for line in lines:
            self.assertLessEqual(len(line), 72, line)

    def test_column_without_room_beside_goes_under_the_record_with_its_name(self) -> None:
        # В узком окне рядом с датой и именем остаётся десяток знаков. Столбец в
        # десять знаков читать нельзя: значение идёт под записью во всю ширину.
        lines = self.wide_table(self.ui(width=48))
        self.assertEqual(lines[0], "  Начало       Путь")
        self.assertEqual(lines[1:3], ["  12-14 15:07  основной EXIT ", "      Причина: причина не подтверждена"])
        second = lines.index("  12-12 20:16  резервный EXIT")
        third = lines.index("  12-07 14:31  резервный EXIT")
        detail = lines[second + 1:third]
        self.assertTrue(detail[0].startswith("      Причина: причина не подтверждена;"))
        self.assertEqual(" ".join(line.strip() for line in detail), "Причина: " + self.REASON)
        # Продолжение стоит под началом значения, а не под названием столбца.
        for line in detail[1:]:
            self.assertTrue(line.startswith(" " * 15) and line[15] != " ", line)
        self.assertEqual(lines[third + 1:], ["      Причина: блокировка по адресу"])
        for line in lines:
            self.assertLessEqual(len(line), 48, line)
        self.assertNotIn("…", "\n".join(lines))

    def test_empty_value_of_a_column_under_the_record_is_not_printed(self) -> None:
        lines = self.ui(width=48).table(
            ["Начало", "Путь", "Причина"],
            [["12-14 15:07", "основной EXIT", ""], ["12-12 20:16", "резервный EXIT", self.REASON]],
        )
        self.assertEqual(lines[1], "  12-14 15:07  основной EXIT ")
        self.assertEqual(lines[2], "  12-12 20:16  резервный EXIT")

    def test_wrapped_cell_keeps_its_colour_on_every_line(self) -> None:
        for width in (48, 72):
            with self.subTest(width=width):
                fancy = self.wide_table(self.ui(True, width))
                self.assertEqual([plain(line) for line in fancy], self.wide_table(self.ui(False, width)))
                wrapped = [line for line in fancy if "\x1b[33m" in line]
                self.assertGreater(len(wrapped), 1)
                self.assertEqual(
                    " ".join(re.search(r"\x1b\[33m(.*?)\x1b\[0m", line).group(1).strip() for line in wrapped),
                    self.REASON,
                )

    def test_table_that_fits_is_printed_as_before(self) -> None:
        self.assertEqual(
            self.ui(width=60).table(["Имя", "Режим"], [["phone", ("через CDN", "OK")], ["tablet", "напрямую"]]),
            ["  Имя     Режим", "  phone   через CDN", "  tablet  напрямую "],
        )

    def test_words_are_not_broken_and_short_columns_stay_whole(self) -> None:
        lines = self.ui(width=60).table(
            ["Имя", "Адрес входа", "Обновление"],
            [["My_phone", "очень-длинное-имя-сервера.example.org и ещё слова о нём",
              "ждёт · скачало прежнюю в 16.12 04:11, новая собрана позже"]],
        )
        text = " ".join(" ".join(lines).split())
        for word in ("My_phone", "очень-длинное-имя-сервера.example.org", "16.12", "04:11,", "позже"):
            self.assertIn(word, text)
        self.assertNotIn("…", text)
        self.assertTrue(lines[1].startswith("  My_phone  очень-длинное-имя-сервера.example.org"))
        self.assertTrue(any(line.startswith("      Обновление: ждёт · скачало") for line in lines))
        for line in lines:
            self.assertLessEqual(len(line), 60, line)

    def test_list_of_devices_keeps_the_update_column_whole(self) -> None:
        # vless-user list владельца: шесть столбцов, последний - «Обновление».
        rows = [
            ["My_phone", "через CDN", "www.example.org", ("по подписке", "OK"), "общий",
             ("обновлено · скачано 04:11", "OK")],
            ["Ksenya_phone", "через CDN", "www.example.org", ("по подписке", "OK"), ("есть", "OK"),
             ("ждёт · скачало прежнюю в 16.12 04:11", "INFO")],
            ["Di", "через CDN", "www.example.org", ("по подписке", "OK"), ("есть", "OK"),
             ("ждёт · не скачивало с 16.12 04:02", "INFO")],
        ]
        headers = ["Имя", "Режим", "Адрес входа", "Профиль", "Свой список", "Обновление"]
        for width in (60, 80, 99):
            with self.subTest(width=width):
                lines = self.ui(width=width).table(headers, rows)
                text = " ".join(" ".join(lines).split())
                self.assertNotIn("…", text)
                for value in ("ждёт · скачало прежнюю в 16.12 04:11", "ждёт · не скачивало с 16.12 04:02",
                              "обновлено · скачано 04:11", "Ksenya_phone", "www.example.org"):
                    self.assertIn(value, text)
                for line in lines:
                    self.assertLessEqual(len(line), width, line)

    def test_lines_after_a_row_stay_with_that_row(self) -> None:
        # kalimera-settings печатает пояснение под каждой записью таблицы: запись
        # в несколько строк не должна отрывать пояснение от своей записи.
        lines = self.ui(width=48).table(
            ["Настройка", "Источник"],
            [["первая", "слово " * 12], ["вторая", "коротко"]],
            after=[["      пояснение первой"], ["      пояснение второй"]],
        )
        first, second = lines.index("      пояснение первой"), lines.index("      пояснение второй")
        self.assertFalse(any("вторая" in line for line in lines[:first]))
        self.assertTrue(any(line.startswith("  вторая") for line in lines[first + 1:second]))
        self.assertEqual(second, len(lines) - 1)
        self.assertGreater(first, 2)

    def test_section_note_that_does_not_fit_goes_below_in_full(self) -> None:
        ui = self.ui(width=48)
        note = "закрыт, резерв: проверка туннеля раз в 2-6 часов, сердцебиение раз в 3-9 минут"
        lines = ui.section("РЕЗЕРВНЫЙ EXIT · awg4", note)
        self.assertEqual(lines[0], "")
        self.assertRegex(lines[1], r"^▌ РЕЗЕРВНЫЙ EXIT · awg4 ─+$")
        self.assertEqual(" ".join(line.strip() for line in lines[2:]), note)
        # Короткая заметка по-прежнему стоит на линии раздела.
        short = ui.section("РАЗДЕЛ", "заметка")
        self.assertEqual(len(short), 2)
        self.assertTrue(short[1].endswith("─ заметка"))

    def test_label_longer_than_its_column_takes_its_own_line(self) -> None:
        lines = self.ui(width=60).rows([("Очень длинная метка настройки каскада", "значение", "")], label_width=12)
        self.assertEqual(lines, ["  Очень длинная метка настройки каскада", "  " + " " * 12 + "  значение"])

    def test_hint_wraps_under_its_text(self) -> None:
        ui = self.ui(width=48)
        self.assertEqual(ui.hint("коротко"), ["  → коротко"])
        lines = ui.hint("слово " * 16)
        self.assertGreater(len(lines), 1)
        self.assertTrue(lines[0].startswith("  → слово"))
        for line in lines[1:]:
            self.assertTrue(line.startswith("    слово"), line)
        for line in lines:
            self.assertLessEqual(len(line), 48)

    def test_note_marks_the_first_line_and_keeps_line_breaks(self) -> None:
        ui = Ui(io.StringIO(), fancy=False, width=48)
        self.assertEqual(ui.note("OK", "сделано"), ["  ✓ сделано"])
        self.assertEqual(ui.note("OFF", "уже так"), ["  ○ уже так"])
        self.assertEqual(ui.note("", "пояснение"), ["    пояснение"])
        wrapped = ui.note("WARN", "слово " * 16)
        self.assertGreater(len(wrapped), 1)
        self.assertTrue(wrapped[0].startswith("  ! слово"))
        for line in wrapped[1:]:
            self.assertTrue(line.startswith("    слово"), line)
        for line in wrapped:
            self.assertLessEqual(len(line), 48)
        # Перевод строки в сообщении сохраняется: вторая мысль не сливается с первой.
        self.assertEqual(ui.note("FAIL", "первая строка\nвторая строка"), ["  ✗ первая строка", "    вторая строка"])
        fancy = Ui(io.StringIO(), fancy=True, width=48)
        shown = fancy.note("WARN", "первая\nвторая")
        self.assertEqual([plain(line) for line in shown], ["  ● первая", "    вторая"])
        self.assertTrue(all("\x1b[33m" in line for line in shown))

    def test_steps_are_numbered_and_wrap_under_their_text(self) -> None:
        ui = Ui(io.StringIO(), fancy=False, width=48)
        lines = ui.steps(["первый шаг", "слово " * 16, "третий"])
        self.assertEqual(lines[0], "  1. первый шаг")
        self.assertTrue(lines[1].startswith("  2. слово"))
        self.assertTrue(lines[2].startswith("     слово"))
        self.assertEqual(lines[-1], "  3. третий")
        for line in lines:
            self.assertLessEqual(len(line), 48)
        self.assertEqual(ui.steps([]), [])

    def test_width_comes_from_the_stream_the_output_goes_to(self) -> None:
        # vless-user export ИМЯ > файл: пояснения идут в stderr, и ширина
        # берётся у него, а не у stdout, которого на экране нет.
        import os  # noqa: PLC0415
        import types  # noqa: PLC0415
        from unittest import mock  # noqa: PLC0415

        stream = types.SimpleNamespace(isatty=lambda: True, fileno=lambda: 7, write=lambda text: None)
        environment = {key: value for key, value in os.environ.items() if key != "COLUMNS"}
        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch.object(os, "get_terminal_size", lambda fd: os.terminal_size((72, 20)) if fd == 7 else 1 / 0):
            self.assertEqual(Ui(stream, fancy=False).width, 71)
        # COLUMNS по-прежнему главнее; поток без дескриптора берёт ширину как раньше.
        with mock.patch.dict(os.environ, {"COLUMNS": "64"}):
            self.assertEqual(Ui(stream, fancy=False).width, 63)
            self.assertEqual(Ui(io.StringIO(), fancy=False).width, 63)

    def test_box_is_closed_on_every_line(self) -> None:
        box = self.ui(width=60).box("WARN", "итог", ["первая", None, "вторая " * 20])
        self.assertTrue(all(len(line) == 60 for line in box))
        self.assertEqual((box[0][0], box[0][-1], box[-1][0], box[-1][-1]), ("┌", "┐", "└", "┘"))
        self.assertTrue(all(line[0] in "│├" and line[-1] in "│┤" for line in box[1:-1]))
        self.assertIn("WARN  итог", box[1])


class ExitPathScreenTests(ColdCase):
    """exit-path status в терминале: те же сведения, что в обычном выводе, по разделам."""

    def screen(self, mode: str = "auto", width: int = 99) -> str:
        state = selector.read_state(self.cfg)
        ui = selector.KalimeraUi(io.StringIO(), fancy=False, width=width)
        return "\n".join(selector.status_screen(self.cfg, state, mode, self.now, ui))

    def test_sections_follow_the_paths_and_the_summary_is_last(self) -> None:
        self.settle()
        text = self.screen()
        order = [
            "KalimeraWG · пути до EXIT", "▌ ДЕЙСТВУЮЩИЙ ПУТЬ", "▌ ОСНОВНОЙ EXIT · awg3", "▌ РЕЗЕРВНЫЙ EXIT · awg4",
            "┌", "OK  exit-path: зарубежный трафик идёт через основной EXIT", "└",
        ]
        positions = [text.index(fragment) for fragment in order]
        self.assertEqual(positions, sorted(positions))
        self.assertRegex(text, r"Трафик идёт через +✓ основной EXIT \(awg3\)")
        self.assertRegex(text, r"Режим +автоматический")
        self.assertRegex(text, r"Холодный резерв +включён · сердцебиение раз в 3 мин-9 мин · проверка")
        self.assertRegex(text, r"ОСНОВНОЙ EXIT · awg3 ─+ несёт трафик")
        self.assertRegex(text, r"Состояние +✓ отвечает \(\d из \d\) · без сбоев")
        self.assertRegex(text, r"РЕЗЕРВНЫЙ EXIT · awg4 ─+ закрыт, резерв")
        self.assertRegex(text, r"Туннель +○ закрыт: холодный резерв")
        self.assertRegex(text, r"Последняя проверка +\d+ с назад, отвечает")
        self.assertRegex(text, r"Следующая проверка +через 2 ч; сейчас: exit-path check")
        self.assertRegex(text, r"Сердцебиение +")
        # Итоговая таблица: состояние каждого пути одной строкой.
        self.assertRegex(text, r"│ Путь +Состояние +Туннель +Транспорт +Задержка +│")
        self.assertRegex(text, r"│ основной EXIT +отвечает +несёт трафик +")
        self.assertRegex(text, r"│ резервный EXIT +отвечает +закрыт, резерв +")

    def test_every_fact_of_the_plain_output_is_on_the_screen(self) -> None:
        self.settle()
        self.fail_over()
        self.mend_path(PRIMARY)
        self.steps(120)
        text = " ".join(self.screen(width=200).split())
        state = selector.read_state(self.cfg)
        # Значения строк о путях берутся теми же функциями, что и в обычном выводе:
        # качество, транспорт, проверка адреса, холодный резерв.
        for name in (PRIMARY, STANDBY):
            entry = state["paths"][name]
            values = selector.diagnosis_lines(self.cfg, state, name, self.now)
            values.append(selector.transport_text(self.cfg, state, name, self.now))
            if entry.get("cold"):
                values += selector.cold_lines(self.cfg, state, name, self.now)
            else:
                values += selector.quality_text(self.cfg, entry, self.now).split("; ")
            for value in filter(None, values):
                with self.subTest(path=name, value=value):
                    self.assertIn(value.partition(": ")[2] or value.removeprefix("задержка "), text)
        self.assertIn("причина не подтверждена", text)

    def test_failures_are_a_table_with_the_exact_time(self) -> None:
        self.settle()
        started = self.now
        self.fail_over()
        self.mend_path(PRIMARY)
        self.steps(120)
        text = self.screen()
        self.assertIn("▌ ПЕРЕКЛЮЧЕНИЯ И ОТКАЗЫ", text)
        self.assertRegex(text, r"Переключение +\d+ (с|мин) назад · резервный EXIT → основной EXIT · ")
        self.assertRegex(text, r"Начало, UTC +Закончился +Путь +Длился +Причина")
        import time

        stamp = time.strftime("%m-%d %H:%M", time.gmtime(started))
        self.assertRegex(text, rf"{stamp[:6]}\d\d:\d\d +\d+ (с|мин) назад +основной EXIT +\d+ (с|мин) ")

    def test_cause_of_a_failure_is_wrapped_not_cut_in_a_narrow_terminal(self) -> None:
        # В таблице отказов причина стоит последним столбцом. Раньше в узком
        # окне от неё оставалось начало с многоточием.
        self.settle()
        self.fail_over()
        self.mend_path(PRIMARY)
        self.steps(120)
        full = self.screen(width=200)
        cause = re.search(r"\d+ (?:с|мин) +(причина не подтверждена.*?)\s*$", full, re.M).group(1)
        for width in (60, 72):
            with self.subTest(width=width):
                text = self.screen(width=width)
                section = text[text.index("▌ ПЕРЕКЛЮЧЕНИЯ И ОТКАЗЫ"): text.index("┌")]
                self.assertNotIn("…", section)
                self.assertIn(cause, " ".join(section.split()))

    def test_trouble_turns_the_summary_yellow_or_red_and_names_it(self) -> None:
        self.settle()
        self.fail_over()
        text = self.screen()
        self.assertRegex(text, r"Трафик идёт через +! резервный EXIT")
        self.assertRegex(text, r"Состояние +! НЕ ОТВЕЧАЕТ")
        self.assertIn("WARN  exit-path: зарубежный трафик идёт через резервный EXIT", text)
        self.assertRegex(text, r"│ ! основной EXIT: отвечает 0 из \d проверочных адресов")
        # Не отвечает путь, который несёт трафик: это уже отказ.
        self.break_path(STANDBY)
        self.steps(3)
        self.assertRegex(self.screen(), r"┌─+┐\n│ FAIL  exit-path: ")
        # Путь закреплён вручную.
        self.assertRegex(self.screen(mode=PRIMARY), r"Режим +! закреплён основной EXIT; вернуть автоматику: exit-path auto")

    def test_narrow_terminal_keeps_the_layout(self) -> None:
        self.settle()
        self.fail_over()
        for width in (60, 80):
            for line in self.screen(width=width).splitlines():
                self.assertLessEqual(len(line), width, line)

    def test_plain_output_is_untouched_outside_a_terminal(self) -> None:
        self.settle()
        import argparse
        from contextlib import redirect_stdout

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            selector.command_status(self.cfg, argparse.Namespace(json=False, report=False))
        text = buffer.getvalue()
        self.assertTrue(text.startswith("Зарубежный трафик идёт через: основной EXIT (awg3)\n"))
        self.assertNotIn("▌", text)
        self.assertNotIn("\x1b", text)


if __name__ == "__main__":
    unittest.main()
