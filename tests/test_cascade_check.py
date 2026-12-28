"""cascade-check и kalimera-report: разбор строк, сводка, ключ и проводка ролей.

Шаблоны рендерятся Jinja2 с подставными значениями, функции запускаются в bash
через source: основной вызов main() при подключении не выполняется. Ключ и
сеть не нужны: ssh подменяется скриптом в PATH.
"""

from __future__ import annotations

import datetime
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
REPORT = ROOT / "roles" / "cascade_check" / "templates" / "kalimera-report.sh.j2"
CASCADE = ROOT / "roles" / "cascade_check" / "templates" / "cascade-check.sh.j2"
AWG_HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def render(template: Path, **variables) -> str:
    environment = jinja2.Environment(
        trim_blocks=True, undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    environment.filters["quote"] = lambda value: shlex.quote(str(value))
    environment.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
    return environment.from_string(template.read_text(encoding="utf-8")).render(**variables)


def shared_block(text: str) -> str:
    start = text.index("# >>> kalimera-report")
    end = text.index("\n", text.index("# <<< kalimera-report")) + 1
    return text[start:end]


def bash_path() -> str:
    executable = shutil.which("bash")
    if executable is None or os.name == "nt":
        raise unittest.SkipTest("нужен bash на Linux")
    return executable


def cascade_values(directory: Path, key: Path | None = None) -> dict:
    return {
        "cascade_check_report_path": str(directory / "missing-report"),
        "cascade_check_key_path": str(key or directory / "id_ed25519"),
        "cascade_check_known_hosts_path": str(directory / "known_hosts"),
        "cascade_check_user": "kalimera-report",
        "cascade_check_exit_host": "192.0.2.20",
        "cascade_check_exit_port": 56777,
        "cascade_check_front_present": True,
        "cascade_check_front_host": "192.0.2.30",
        "cascade_check_front_port": 56777,
        "cascade_check_cdn_enabled": True,
        "cascade_check_cdn_domain": "cdn.example.invalid",
    }


def row(segment: str, status: str, label: str, value: str = "", hint: str = "", ms: str = "") -> str:
    """Строка отчёта: СЕГМЕНТ, СТАТУС, ПРОВЕРКА, ЗНАЧЕНИЕ, РЕКОМЕНДАЦИЯ, МИЛЛИСЕКУНДЫ."""
    return "\t".join((segment, status, label, value, hint, ms)) + "\n"


class ShellcheckTests(unittest.TestCase):
    def test_rendered_scripts_pass_shellcheck(self) -> None:
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None or os.name == "nt":
            self.skipTest("нужен shellcheck")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            report = directory / "kalimera-report"
            report.write_text(render(REPORT, awg_node_role="entry"), encoding="utf-8")
            cascade = directory / "cascade-check"
            cascade.write_text(render(CASCADE, **cascade_values(directory)), encoding="utf-8")
            result = subprocess.run(
                [shellcheck, "--exclude=SC2317", str(report), str(cascade)],
                capture_output=True,
                text=True,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class CascadeCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.fakebin = self.dir / "bin"
        self.fakebin.mkdir()
        self.key = self.dir / "id_ed25519"
        self.key.write_text("not-a-real-key\n", encoding="utf-8")
        self.known_hosts = self.dir / "known_hosts"
        self.known_hosts.write_text("", encoding="utf-8")
        self.rows = self.dir / "rows.tsv"
        self.rows.write_text("", encoding="utf-8")
        self.script = self.dir / "cascade-check"
        self.script.write_text(render(CASCADE, **cascade_values(self.dir, self.key)), encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_body(self, body: str, *, style: str = "plain", fake_ssh: str | None = None):
        if fake_ssh is not None:
            ssh = self.fakebin / "ssh"
            ssh.write_text("#!/bin/sh\n" + fake_ssh, encoding="utf-8")
            ssh.chmod(0o755)
        env = {
            **os.environ,
            "KALIMERA_REPORT_STYLE": style,
            "PATH": f"{self.fakebin}{os.pathsep}{os.environ['PATH']}",
        }
        preamble = (
            f"source {shlex.quote(str(self.script))}\n"
            f"work={shlex.quote(str(self.dir))}\n"
            f"rows_file={shlex.quote(str(self.rows))}\n"
        )
        return subprocess.run(
            [bash_path(), "-c", preamble + body],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )

    def test_empty_middle_fields_are_kept(self) -> None:
        raw = self.dir / "raw.tsv"
        raw.write_text(row("ENTRY", "FAIL", "проверка", "", "рекомендация"), encoding="utf-8")
        result = self.run_body(f"import_rows local {shlex.quote(str(raw))}\ncat \"$rows_file\"\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        # read с табуляцией сдвинул бы рекомендацию в поле значения.
        self.assertEqual(result.stdout, row("ENTRY", "FAIL", "проверка", "", "рекомендация"))

    def test_milliseconds_field_is_kept(self) -> None:
        raw = self.dir / "raw.tsv"
        raw.write_text(row("LINK", "OK", "ENTRY → EXIT: SSH", "TCP 58 мс", "", "58"), encoding="utf-8")
        result = self.run_body(f"import_rows local {shlex.quote(str(raw))}\ncat \"$rows_file\"\n")
        self.assertEqual(result.stdout, row("LINK", "OK", "ENTRY → EXIT: SSH", "TCP 58 мс", "", "58"))

    def test_remote_rows_take_the_expected_segment(self) -> None:
        raw = self.dir / "raw.tsv"
        raw.write_text(
            row("ENTRY", "OK", "служба")
            + row("EXIT", "OK", "автопроверка", "значение"),
            encoding="utf-8",
        )
        result = self.run_body(f"import_rows EXIT {shlex.quote(str(raw))}\ncat \"$rows_file\"\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            row("EXIT", "OK", "служба") + row("EXIT", "OK", "автопроверка", "значение"),
        )

    def test_remote_link_rows_keep_the_link_segment(self) -> None:
        raw = self.dir / "raw.tsv"
        raw.write_text(row("LINK", "OK", "выход в Интернет с EXIT", "HTTP 200", "", "54"), encoding="utf-8")
        result = self.run_body(f"import_rows EXIT {shlex.quote(str(raw))}\ncat \"$rows_file\"\n")
        self.assertEqual(result.stdout, row("LINK", "OK", "выход в Интернет с EXIT", "HTTP 200", "", "54"))

    def test_local_rows_cannot_claim_another_segment(self) -> None:
        raw = self.dir / "raw.tsv"
        raw.write_text(row("FRONT", "OK", "чужая строка"), encoding="utf-8")
        result = self.run_body(f"import_rows local {shlex.quote(str(raw))}\ncat \"$rows_file\"\n")
        self.assertEqual(result.stdout, row("ENTRY", "OK", "чужая строка"))

    def test_control_characters_are_removed(self) -> None:
        raw = self.dir / "raw.tsv"
        raw.write_bytes(row("EXIT", "OK", "\x1b[31mметка\x07").encode("utf-8"))
        result = self.run_body(f"import_rows EXIT {shlex.quote(str(raw))}\ncat \"$rows_file\"\n")
        self.assertEqual(result.stdout, row("EXIT", "OK", "[31mметка"))

    def test_lines_with_wrong_shape_are_dropped(self) -> None:
        raw = self.dir / "raw.tsv"
        raw.write_text(
            "без табуляций\n" + row("EXIT", "BAD", "статус") + "EXIT\tOK\t\t\t\t\n",
            encoding="utf-8",
        )
        result = self.run_body(f"import_rows EXIT {shlex.quote(str(raw))}\ncat \"$rows_file\"\n")
        self.assertEqual(result.stdout, "")

    def test_exit_codes_follow_the_worst_status(self) -> None:
        cases = (
            (row("ENTRY", "OK", "всё"), 0, "GOOD:"),
            (row("ENTRY", "WARN", "замечание", "", "сделать"), 3, "WARN:"),
            (row("ENTRY", "FAIL", "ошибка", "", "сделать"), 1, "BAD:"),
        )
        for text, code, word in cases:
            with self.subTest(word=word):
                self.rows.write_text(text, encoding="utf-8")
                result = self.run_body('render\nexit "$exit_code"\n')
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertIn(word, result.stdout)

    def test_fancy_box_lists_fail_first_with_its_recommendation(self) -> None:
        self.rows.write_text(
            row("ENTRY", "OK", "служба")
            + row("ENTRY", "FAIL", "свежий handshake", "нет", "перезапустите туннель"),
            encoding="utf-8",
        )
        result = self.run_body('render\nexit "$exit_code"\n', style="fancy")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        plain = ANSI.sub("", result.stdout)
        self.assertIn("\x1b[1;31m┌", result.stdout)
        self.assertIn("✗ свежий handshake: нет", plain)
        self.assertIn("→ перезапустите туннель", plain)
        self.assertIn("ИТОГ: OK 1 · WARN 0 · FAIL 1", plain)
        # Итоговая рамка - последняя: после неё ничего не печатается.
        self.assertTrue(plain.rstrip().endswith("┘"), plain[-300:])

    def test_summary_groups_appear_in_order(self) -> None:
        self.rows.write_text(
            row("ENTRY", "OK", "служба")
            + row("LINK", "OK", "ENTRY → EXIT: SSH", "TCP 58 мс", "", "58")
            + row("DNS", "OK", "DNS: yandex.ru (РФ)", "77.88.44.55 за 1 мс", "", "1")
            + row("EXIT", "OK", "служба EXIT"),
            encoding="utf-8",
        )
        result = self.run_body("render\n")
        plain = ANSI.sub("", result.stdout)
        # Заголовки разделов в деталях похожи на группы сводки ("DNS: ..."),
        # поэтому поиск идёт от начала сводки.
        start = plain.index("СЕРВЕРЫ")
        titles = ("СЕРВЕРЫ", "САМОВОССТАНОВЛЕНИЕ", "СВЯЗИ И ЗАДЕРЖКИ", "СЕРТИФИКАТЫ", "DNS", "ИТОГ")
        positions = [plain.index(title, start) for title in titles]
        self.assertEqual(positions, sorted(positions), plain)

    def summary(self, rows: str, *, style: str = "plain") -> str:
        """Сводка о самовосстановлении: строки между её заголовком и следующей группой."""
        self.rows.write_text(rows, encoding="utf-8")
        result = self.run_body("render\n", style=style)
        self.assertEqual(result.returncode, 0, result.stderr)
        plain = ANSI.sub("", result.stdout)
        start = plain.index("САМОВОССТАНОВЛЕНИЕ", plain.index("СЕРВЕРЫ"))
        return plain[start:plain.index("СВЯЗИ И ЗАДЕРЖКИ", start)]

    def test_summary_counts_repairs_for_every_server(self) -> None:
        text = self.summary(
            row(
                "ENTRY", "OK", "самовосстановление: за сутки сбоев 2, восстановлено 2",
                "Fail2Ban активен (перезапуск Fail2Ban); строгая политика Fail2Ban применяется (перезапуск Fail2Ban)",
            )
            + row("EXIT", "OK", "самовосстановление: за сутки сбоев не было")
            + row("FRONT", "OK", "самовосстановление: за сутки сбоев 1, восстановлено 1", "служба Xray (перезапуск Xray)")
        )
        self.assertIn("ENTRY: за сутки сбоев 2, восстановлено 2 · статус OK\n", text)
        self.assertIn("EXIT: за сутки сбоев не было · статус OK\n", text)
        self.assertIn("FRONT: за сутки сбоев 1, восстановлено 1 · статус OK\n", text)
        # Серверы идут в порядке каскада независимо от порядка строк отчёта.
        self.assertLess(text.index("ENTRY:"), text.index("EXIT:"))
        self.assertLess(text.index("EXIT:"), text.index("FRONT:"))

    def test_summary_names_the_error_that_was_not_repaired(self) -> None:
        self.rows.write_text(
            row("ENTRY", "OK", "самовосстановление: за сутки сбоев не было")
            + row(
                "EXIT", "WARN", "самовосстановление: за сутки сбоев 2, восстановлено 1, не восстановлено 1",
                "служба Unbound - действие «перезапуск Unbound» не помогло, попытки на этот час исчерпаны",
                "подробности: self-heal status",
            )
            + row("FRONT", "OK", "самовосстановление: за сутки сбоев не было"),
            encoding="utf-8",
        )
        result = self.run_body('render\nexit "$exit_code"\n')
        # Неустранённая ошибка - замечание: итог отчёта не «все проверки пройдены».
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn(
            "EXIT: за сутки сбоев 2, восстановлено 1, не восстановлено 1 · статус WARN: "
            "служба Unbound - действие «перезапуск Unbound» не помогло, попытки на этот час исчерпаны\n",
            result.stdout,
        )
        self.assertIn("→ подробности: self-heal status", result.stdout)

    def test_summary_shows_a_paused_or_disabled_service(self) -> None:
        text = self.summary(
            row("ENTRY", "OK", "самовосстановление приостановлено", "идёт kalimera-deploy")
            + row("EXIT", "OK", "самовосстановление выключено администратором")
            + row("EXIT", "OK", "служба EXIT")
        )
        self.assertIn("ENTRY: приостановлено: идёт kalimera-deploy · статус OK\n", text)
        self.assertIn("EXIT: выключено администратором · статус OK\n", text)
        # От FRONT строки нет: служба выключена в настройках либо отчёт не получен.
        self.assertIn("FRONT: сведений нет", text)

    def total_block(self, rows: str) -> str:
        """Группа «ИТОГ» сводки."""
        self.rows.write_text(rows, encoding="utf-8")
        result = self.run_body("render\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        start = result.stdout.index("\nИТОГ\n")
        return result.stdout[start:]

    def test_total_adds_up_recoveries_of_the_whole_cascade(self) -> None:
        # Счёт по каскаду стоит рядом с остальными итогами, а не только в строках серверов.
        text = self.total_block(
            row("ENTRY", "OK", "самовосстановление: за 7 дней сбоев 3, восстановлено 2, прошло без действия службы 1")
            + row("EXIT", "OK", "самовосстановление: за 7 дней сбоев не было")
            + row("FRONT", "OK", "самовосстановление: за 7 дней сбоев 1, восстановлено 1", "служба Xray-core (перезапуск)")
        )
        self.assertIn("ИТОГ: OK 3 · WARN 0 · FAIL 0\n", text)
        self.assertIn(
            "самовосстановление за 7 дней: сбоев 4, восстановлено 3, прошло без действия службы 1 · статус OK\n",
            text,
        )

    def test_total_counts_what_was_not_repaired(self) -> None:
        text = self.total_block(
            row("ENTRY", "OK", "самовосстановление: за 7 дней сбоев 2, восстановлено 2")
            + row(
                "EXIT", "WARN", "самовосстановление: за 7 дней сбоев 2, восстановлено 1, не восстановлено 1",
                "служба Unbound - попытки исчерпаны", "подробности: self-heal status",
            )
        )
        self.assertIn(
            "самовосстановление за 7 дней: сбоев 4, восстановлено 3, не восстановлено 1 · статус WARN\n", text
        )

    def test_total_without_failures_and_without_data(self) -> None:
        text = self.total_block(
            row("ENTRY", "OK", "самовосстановление: за 7 дней сбоев не было")
            + row("EXIT", "OK", "самовосстановление: за 7 дней сбоев не было")
        )
        self.assertIn("самовосстановление за 7 дней: сбоев не было · статус OK\n", text)
        # Служба выключена на всех серверах: счёта нет, и это видно.
        text = self.total_block(row("ENTRY", "OK", "самовосстановление выключено администратором"))
        self.assertIn("самовосстановление: сведений нет\n", text)

    def updates_block(self, rows: str) -> str:
        self.rows.write_text(rows, encoding="utf-8")
        result = self.run_body("render\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        start = result.stdout.index("\nОБНОВЛЕНИЯ\n")
        return result.stdout[start:result.stdout.index("\nИТОГ\n", start)]

    def test_available_component_updates_are_listed_once(self) -> None:
        amnezia = "обновление компонента: доступен AmneziaWG: amneziawg-dkms 1.0 → 1.1"
        command = "на ENTRY: kalimera-deploy --resume --update-amneziawg"
        text = self.updates_block(
            row("ENTRY", "OK", amnezia, command)
            + row("EXIT", "OK", amnezia, command)
            + row(
                "FRONT", "OK", "обновление компонента: доступен Xray 26.11.9, работает 26.10.31",
                "на ENTRY: kalimera-deploy --resume --update-xray",
            )
        )
        self.assertEqual(text.count("доступен AmneziaWG"), 1, text)
        self.assertIn("доступен AmneziaWG: amneziawg-dkms 1.0 → 1.1 → " + command, text)
        self.assertIn("доступен Xray 26.11.9, работает 26.10.31 → на ENTRY: kalimera-deploy --resume --update-xray", text)
        # Найденное обновление - не замечание: итог отчёта остаётся OK.
        self.assertIn("GOOD:", self.run_body("render\n").stdout)

    def test_no_component_updates_is_said_plainly(self) -> None:
        self.assertIn("новых версий AmneziaWG и Xray нет", self.updates_block(row("ENTRY", "OK", "служба")))

    def test_tsv_mode_prints_rows_and_keeps_the_exit_code(self) -> None:
        cases = (
            (row("ENTRY", "OK", "служба"), 0),
            (row("ENTRY", "OK", "служба") + row("EXIT", "WARN", "замечание", "", "сделать"), 3),
            (row("EXIT", "WARN", "замечание") + row("FRONT", "FAIL", "ошибка", "нет ответа"), 1),
        )
        for text, code in cases:
            with self.subTest(code=code):
                self.rows.write_text(text, encoding="utf-8")
                result = self.run_body('print_rows\nexit "$exit_code"\n')
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(result.stdout, text)

    def test_summary_wraps_a_long_error_inside_the_box(self) -> None:
        text = self.summary(
            row(
                "ENTRY", "WARN", "самовосстановление: за сутки сбоев 1, восстановлено 0, не восстановлено 1",
                "UFW соответствует последней управляемой политике - расхождение настроек с выпуском: "
                "на ENTRY kalimera-deploy --resume",
                "подробности: self-heal status",
            ),
            style="fancy",
        )
        # Длинная строка переносится по словам: ни одна строка рамки не шире неё.
        widths = {len(line) for line in text.splitlines() if line.startswith("│") and line.endswith("│")}
        self.assertEqual(len(widths), 1, text)
        self.assertIn("kalimera-deploy --resume", " ".join(text.split()).replace("│ │ ", ""))

    def test_server_line_shows_response_time_from_the_ssh_link(self) -> None:
        self.rows.write_text(
            row("ENTRY", "OK", "служба")
            + row("LINK", "OK", "ENTRY → EXIT: SSH", "TCP 58 мс", "", "58")
            + row("EXIT", "OK", "служба EXIT"),
            encoding="utf-8",
        )
        result = self.run_body("render\n")
        self.assertIn("EXIT: OK 1 · WARN 0 · FAIL 0 · отклик 58 мс (SSH)", result.stdout)

    def test_dns_status_is_the_worst_check(self) -> None:
        self.rows.write_text(
            row("DNS", "OK", "DNS: example.com", "1.2.3.4 за 1 мс", "", "1")
            + row("DNS", "WARN", "DNS: yandex.ru", "медленно", "проверьте резолвер", "400"),
            encoding="utf-8",
        )
        result = self.run_body("render\n")
        self.assertIn("статус DNS: WARN (1 из 2)", result.stdout)

    def test_fancy_summary_colors_each_group(self) -> None:
        self.rows.write_text(
            row("ENTRY", "OK", "служба")
            + row("LINK", "OK", "туннель ENTRY–EXIT: TCP через туннель", "3 из 3, среднее 49 мс", "", "49")
            + row("DNS", "OK", "DNS: example.com", "1.2.3.4 за 1 мс", "", "1"),
            encoding="utf-8",
        )
        result = self.run_body("render\n", style="fancy")
        self.assertIn("\x1b[1;32m┌", result.stdout)  # рамка итога зелёная
        self.assertIn("\x1b[36m", result.stdout)  # связи и задержки голубые
        self.assertIn("\x1b[32m", result.stdout)  # серверы и DNS по статусу OK

    def test_same_recommendation_is_printed_once(self) -> None:
        self.rows.write_text(
            row("ENTRY", "WARN", "первое", "", "сделать одно")
            + row("ENTRY", "WARN", "второе", "", "сделать одно"),
            encoding="utf-8",
        )
        result = self.run_body("render\n")
        self.assertEqual(result.stdout.count("→ сделать одно"), 1, result.stdout)

    def test_failed_ssh_becomes_a_fail_row(self) -> None:
        result = self.run_body(
            'collect_remote EXIT 192.0.2.20 56777\ncat "$rows_file"\n',
            fake_ssh='echo "Permission denied (publickey)." >&2\nexit 255\n',
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "EXIT\tFAIL\tудалённый отчёт по SSH\tPermission denied (publickey).\t",
            result.stdout,
        )

    def test_remote_report_rows_are_checked_and_relabelled(self) -> None:
        result = self.run_body(
            'collect_remote EXIT 192.0.2.20 56777\ncat "$rows_file"\n',
            fake_ssh=(
                "printf 'ENTRY\\tOK\\tслужба\\t\\t\\t\\n'\n"
                "printf 'EXIT\\tOK\\tавтопроверка EXIT\\tзначение\\t\\t\\n'\n"
                "printf 'мусор без табуляций\\n'\n"
                "printf 'EXIT\\tBAD\\tстатус\\t\\t\\t\\n'\n"
                "exit 0\n"
            ),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            row("EXIT", "OK", "служба")
            + row("EXIT", "OK", "автопроверка EXIT", "значение"),
        )

    def test_ssh_is_restricted_to_the_report_user_and_known_host(self) -> None:
        args_file = self.dir / "ssh-args.txt"
        self.run_body(
            'collect_remote EXIT 192.0.2.20 56777\n',
            fake_ssh=f"printf '%s\\n' \"$@\" >{shlex.quote(str(args_file))}\nexit 0\n",
        )
        args = args_file.read_text(encoding="utf-8").split("\n")
        for expected in (
            "-F",
            "/dev/null",
            "-n",
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "StrictHostKeyChecking=yes",
            f"UserKnownHostsFile={self.known_hosts}",
            "-p",
            "56777",
            "kalimera-report@192.0.2.20",
        ):
            self.assertIn(expected, args)
        self.assertEqual(args[args.index("-i") + 1], str(self.key))

    def test_front_section_is_skipped_when_absent(self) -> None:
        text = self.script.read_text(encoding="utf-8")
        self.assertIn("readonly front_present=true", text)
        self.script.write_text(
            text.replace("readonly front_present=true", "readonly front_present=false"),
            encoding="utf-8",
        )
        result = self.run_body("render\n")
        self.assertIn("в каскаде не используется", result.stdout)
        self.assertNotIn("FRONT: OK", result.stdout)

    def test_cdn_group_combines_the_edge_probe_and_front_checks(self) -> None:
        self.rows.write_text(
            row("CDN", "OK", "CDN: TLS и HTTPS", "TLS за 35 мс, HTTP 404, всего 80 мс", "", "80")
            + row("FRONT", "OK", "TLS endpoint CDN доступен"),
            encoding="utf-8",
        )
        result = self.run_body("render\n")
        plain = ANSI.sub("", result.stdout)
        # Заголовок группы - отдельная строка сводки; заголовок раздела деталей
        # ("CDN: проверка с ENTRY") на отдельной строке не стоит.
        group = plain.index("\nCDN\n")
        self.assertIn("CDN: TLS и HTTPS", plain[group:])
        self.assertIn("TLS endpoint CDN доступен", plain[group:])
        self.assertLess(plain.index("\nСВЯЗИ И ЗАДЕРЖКИ\n"), group)
        self.assertLess(group, plain.index("\nDNS\n"))

    def certificates_block(self, rows: str) -> tuple[str, str]:
        """Группа «СЕРТИФИКАТЫ» сводки и вся сводка без оформления."""
        self.rows.write_text(rows, encoding="utf-8")
        result = self.run_body("render\n")
        plain = ANSI.sub("", result.stdout)
        start = plain.index("\nСЕРТИФИКАТЫ\n")
        return plain[start:plain.index("\nDNS\n", start) + 1], plain

    def test_every_certificate_is_listed_with_its_expiry(self) -> None:
        # Срок виден всегда, а не только при замечании: раньше действующий
        # сертификат в отчёт не попадал вовсе.
        group, plain = self.certificates_block(
            row("FRONT", "OK", "сертификат origin-домена FRONT origin.example.uk", "действует до 2027-01-20, осталось 59 дн.")
            + row("FRONT", "OK", "сертификат CDN-домена www.example.uk", "действует до 2027-02-08, осталось 78 дн.")
            + row("FRONT", "OK", "TLS endpoint CDN доступен")
        )
        self.assertIn("сертификат origin-домена FRONT origin.example.uk: действует до 2027-01-20, осталось 59 дн.\n", group)
        self.assertIn("сертификат CDN-домена www.example.uk: действует до 2027-02-08, осталось 78 дн.\n", group)
        # Группа стоит после CDN, и сертификат CDN в группе CDN не повторяется.
        cdn = plain[plain.index("\nCDN\n"):plain.index("\nСЕРТИФИКАТЫ\n")]
        self.assertIn("TLS endpoint CDN доступен", cdn)
        self.assertNotIn("сертификат", cdn)
        # В группе «ИТОГ» - сколько сертификатов и какой истекает первым.
        total = plain[plain.index("\nИТОГ\n"):]
        self.assertIn("сертификаты: 2, ближайший срок 2027-01-20 (осталось 59 дн.) · статус OK\n", total)
        # Строки есть и в разделе FRONT выше сводки.
        self.assertIn("сертификат CDN-домена www.example.uk", plain[:plain.index("\nСЕРВЕРЫ\n")])

    def test_expiring_certificate_is_a_warning_with_the_way_to_renew(self) -> None:
        self.rows.write_text(
            row("FRONT", "OK", "сертификат origin-домена FRONT origin.example.uk", "действует до 2027-01-20, осталось 59 дн.")
            + row(
                "FRONT", "WARN", "сертификат CDN-домена www.example.uk", "истекает 2026-12-01, осталось 9 дн.",
                "сертификат выпускает CDN: в личном кабинете CDN откройте ресурс и перевыпустите сертификат",
            ),
            encoding="utf-8",
        )
        result = self.run_body('render\nexit "$exit_code"\n')
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        plain = ANSI.sub("", result.stdout)
        self.assertIn("сертификат CDN-домена www.example.uk: истекает 2026-12-01, осталось 9 дн.\n", plain)
        self.assertIn("→ сертификат выпускает CDN: в личном кабинете CDN откройте ресурс и перевыпустите сертификат", plain)
        self.assertIn("сертификаты: 2, ближайший срок 2026-12-01 (осталось 9 дн.) · статус WARN\n", plain)

    def test_unknown_expiry_and_missing_data_are_said_plainly(self) -> None:
        group, plain = self.certificates_block(
            row("FRONT", "WARN", "срок сертификата CDN-домена www.example.uk не определён: домен не ответил по TLS", "", "повторить: на FRONT kalimera-updates")
        )
        self.assertIn("срок сертификата CDN-домена www.example.uk не определён", group)
        self.assertIn("сертификаты: 1 · статус WARN\n", plain)
        group, plain = self.certificates_block(row("FRONT", "OK", "служба"))
        self.assertIn("сведений нет: проверка на FRONT ещё не выполнялась", group)
        self.assertNotIn("сертификаты:", plain[plain.index("\nИТОГ\n"):])

    def test_cascade_without_front_has_no_certificates(self) -> None:
        text = self.script.read_text(encoding="utf-8")
        self.script.write_text(
            text.replace("readonly front_present=true", "readonly front_present=false"), encoding="utf-8"
        )
        group, _plain = self.certificates_block(row("ENTRY", "OK", "служба"))
        self.assertIn("в каскаде без FRONT TLS-сертификатов нет", group)

    def test_cdn_group_says_when_cdn_is_not_used(self) -> None:
        text = self.script.read_text(encoding="utf-8")
        self.assertIn("readonly cdn_enabled=true", text)
        self.script.write_text(
            text.replace("readonly cdn_enabled=true", "readonly cdn_enabled=false"),
            encoding="utf-8",
        )
        result = self.run_body("render\n")
        self.assertIn("CDN не используется в каскаде", result.stdout)
        self.assertIn("в каскаде не используется", result.stdout)

    def fake_curl(self, output: str, exit_code: int = 0, *, http_output: str = "", http_exit: int = 7) -> None:
        # Адрес - последний аргумент curl: запрос по http:// получает свой ответ
        # (по умолчанию порт 80 не отвечает, как curl с кодом 7), по https:// -
        # основной.
        curl = self.fakebin / "curl"
        curl.write_text(
            "#!/bin/sh\nfor arg; do last=$arg; done\n"
            f"case \"$last\" in http://*) printf '%s' '{http_output}'; exit {http_exit} ;; esac\n"
            f"printf '%s' '{output}'\nexit {exit_code}\n",
            encoding="utf-8",
        )
        curl.chmod(0o755)

    def test_cdn_rows_split_dns_network_and_http(self) -> None:
        # curl отдаёт накопленные времена от начала запроса: имя разрешено за
        # 0.320596 с, TCP готов на 0.322997 с, TLS на 0.354 с, ответ на 0.458131 с.
        self.fake_curl("200 0.320596 0.322997 0.354000 0.458131")
        result = self.run_body("cdn_rows\ncat \"$rows_file\"\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            row("CDN", "OK", "CDN: DNS имени", "разрешение за 320 мс через резолвер ENTRY", "", "320")
            + row("CDN", "OK", "CDN: TLS и HTTPS", "TCP 2 мс, TLS 31 мс, ответ 104 мс, HTTP 200", "", "458")
            + row("CDN", "OK", "CDN: запрос по HTTP", "порт 80 не отвечает, домен доступен только по HTTPS"),
        )

    def test_cdn_rows_report_failure_without_dns_row(self) -> None:
        self.fake_curl("", exit_code=28)
        result = self.run_body("cdn_rows\ncat \"$rows_file\"\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CDN\tFAIL\tCDN: TLS и HTTPS", result.stdout)
        self.assertNotIn("CDN: DNS имени", result.stdout)
        # Без ответа по HTTPS про HTTP ничего не утверждается.
        self.assertNotIn("CDN: запрос по HTTP", result.stdout)

    def test_cdn_answering_plain_http_is_a_warning(self) -> None:
        hint = ("в настройках ресурса CDN включите переадресацию клиентов с HTTP на HTTPS "
                "(Yandex Cloud CDN: «Переадресация клиентов» → «С HTTP на HTTPS»)")
        https = "200 0.320596 0.322997 0.354000 0.458131"
        cases = {
            # Edge CDN отдаёт страницу по обычному HTTP - так было на живом каскаде.
            ("200 ", 0): (
                "WARN", "отдаёт страницу по HTTP (HTTP 200) без перехода на HTTPS: между посетителем и CDN нет шифрования",
                hint),
            # Ошибка по HTTP - не страница, но HTTP всё равно открыт без перехода.
            ("404 ", 0): ("WARN", "отвечает по HTTP (HTTP 404) без перехода на HTTPS", hint),
            ("403 ", 0): ("WARN", "отвечает по HTTP (HTTP 403) без перехода на HTTPS", hint),
            # Перенаправление на HTTPS того же домена - норма, и с явным портом 443.
            ("301 https://cdn.example.invalid/", 0): ("OK", "перенаправляется на HTTPS (HTTP 301)", ""),
            ("308 https://cdn.example.invalid/", 0): ("OK", "перенаправляется на HTTPS (HTTP 308)", ""),
            ("301 https://cdn.example.invalid:443/", 0): ("OK", "перенаправляется на HTTPS (HTTP 301)", ""),
            # Похожее имя - не тот же домен.
            ("301 https://cdn.example.invalid.evil.test/", 0): (
                "WARN", "HTTP 301 ведёт не на https://cdn.example.invalid/, а на https://cdn.example.invalid.evil.test/",
                hint),
            # Перенаправление на другой домен (origin) или снова на HTTP - замечание.
            ("301 https://origin.example.invalid/", 0): (
                "WARN", "HTTP 301 ведёт не на https://cdn.example.invalid/, а на https://origin.example.invalid/", hint),
            ("302 http://cdn.example.invalid/x", 0): (
                "WARN", "HTTP 302 ведёт не на https://cdn.example.invalid/, а на http://cdn.example.invalid/x", hint),
            ("301 ", 0): ("WARN", "HTTP 301 ведёт не на https://cdn.example.invalid/, а на пустой адрес", hint),
            # Порт 80 закрыт или молчит.
            ("", 7): ("OK", "порт 80 не отвечает, домен доступен только по HTTPS", ""),
            ("000 ", 28): ("OK", "порт 80 не отвечает, домен доступен только по HTTPS", ""),
        }
        for (http_output, http_exit), (status, text, expected_hint) in cases.items():
            with self.subTest(http_output=http_output, http_exit=http_exit):
                self.rows.write_text("", encoding="utf-8")
                self.fake_curl(https, http_output=http_output, http_exit=http_exit)
                result = self.run_body("cdn_rows\ncat \"$rows_file\"\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(
                    result.stdout.endswith(row("CDN", status, "CDN: запрос по HTTP", text, expected_hint)),
                    result.stdout,
                )

    def test_block_is_identical_to_awg_health(self) -> None:
        self.assertEqual(
            shared_block(self.script.read_text(encoding="utf-8")),
            shared_block(AWG_HEALTH.read_text(encoding="utf-8")),
        )

    # Строка «выход в интернет» из отчёта EXIT, какой её собирает сторож WARP.
    WARP_WORKS = ("OK", "выход в интернет: через WARP", "без перерыва 3 ч", "")
    WARP_MASQUE = ("OK", "выход в интернет: через WARP (MASQUE)", "без перерыва 40 мин", "")
    WARP_SILENT = (
        "WARN", "выход в интернет: напрямую, WARP не отвечает",
        "с 12-04 10:15 UTC: ни WireGuard, ни MASQUE не отвечают",
        "вернётся само; состояние на этом сервере: exit-warp status",
    )
    WARP_UNREGISTERED = (
        "WARN", "выход в интернет: напрямую, сервер не зарегистрирован в WARP", "с 12-04 10:15 UTC",
        "повторить регистрацию: kalimera-deploy --resume на ENTRY",
    )
    WARP_OFF = (
        "OK", "выход в интернет: напрямую, WARP выключен командой exit-warp off", "с 12-04 10:15 UTC",
        "включить на этом сервере: exit-warp on",
    )
    WARP_STARTING = ("OK", "выход в интернет: напрямую, WARP включается после запуска", "с 12-04 10:15 UTC", "")
    WARP_STALE = ("WARN", "выход в интернет: состояние неизвестно", "сторож не работает", "")

    def warp_rows(self, primary: tuple | None, standby: tuple | None, prefer: str = "primary") -> list[list[str]]:
        """Строки, которые добавляет сравнение выхода через WARP на двух EXIT."""
        before = row("ENTRY", "OK", "служба") + row("EXIT", "OK", "служба") + row("EXIT2", "OK", "служба")
        # Строка связи с похожим названием к выходу через WARP не относится.
        before += row("LINK", "OK", "выход в Интернет с EXIT: example.com", "HTTP 200", "", "54")
        if primary is not None:
            before += row("EXIT", *primary)
        if standby is not None:
            before += row("EXIT2", *standby)
        self.rows.write_text(before, encoding="utf-8")
        result = self.run_body(f'preferred_exit={prefer}\nwarp_prefer_row\ncat "$rows_file"\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith(before), result.stdout)
        return [line.split("\t") for line in result.stdout[len(before):].splitlines()]

    def test_warp_only_on_the_standby_exit_offers_to_prefer_it(self) -> None:
        for working in (self.WARP_WORKS, self.WARP_MASQUE):
            for silent in (self.WARP_SILENT, self.WARP_UNREGISTERED):
                with self.subTest(working=working[1], silent=silent[1]):
                    self.assertEqual(
                        self.warp_rows(silent, working),
                        [[
                            "ENTRY", "WARN", "выход через WARP работает только на резервном EXIT",
                            "предпочитаемый путь - основной EXIT, и зарубежный трафик выходит с его "
                            "собственного адреса",
                            "сделать резервный EXIT предпочитаемым, на ENTRY: exit-path prefer standby; "
                            "чтобы переключатель переходил и возвращался сам: exit-path warp act; "
                            "описание: docs/standby-exit.md",
                            "",
                        ]],
                    )

    def test_warp_only_on_the_primary_exit_offers_to_prefer_it_back(self) -> None:
        # Предпочитаемым назначен резервный EXIT, а WARP работает только на основном.
        self.assertEqual(
            self.warp_rows(self.WARP_WORKS, self.WARP_SILENT, prefer="standby"),
            [[
                "ENTRY", "WARN", "выход через WARP работает только на основном EXIT",
                "предпочитаемый путь - резервный EXIT, и зарубежный трафик выходит с его "
                "собственного адреса",
                "сделать основной EXIT предпочитаемым, на ENTRY: exit-path prefer primary; "
                "чтобы переключатель переходил и возвращался сам: exit-path warp act; "
                "описание: docs/standby-exit.md",
                "",
            ]],
        )

    def test_no_advice_when_the_selector_moves_the_traffic_itself(self) -> None:
        self.rows.write_text(row("EXIT", *self.WARP_SILENT) + row("EXIT2", *self.WARP_WORKS), encoding="utf-8")
        for flag, count in (("true", 0), ("false", 1)):
            result = self.run_body(f'warp_by_selector={flag}\nwarp_prefer_row\ngrep -c "только на резервном" "$rows_file" || true\n')
            self.assertEqual(result.stdout.strip(), str(count), result.stderr)
        # О своём режиме переключатель говорит строкой отчёта.
        program = (ROOT / "roles/entry_exit_path/files/kalimera-exit-path.py").read_text(encoding="utf-8")
        script = (ROOT / "roles/cascade_check/templates/cascade-check.sh.j2").read_text(encoding="utf-8")
        for text in (program, script):
            self.assertIn("выбор пути по WARP: переключатель переводит трафик сам", text)

    def test_no_advice_when_the_preferred_exit_already_has_warp(self) -> None:
        self.assertEqual(self.warp_rows(self.WARP_SILENT, self.WARP_WORKS, prefer="standby"), [])
        self.assertEqual(self.warp_rows(self.WARP_WORKS, self.WARP_SILENT), [])

    def test_no_advice_when_warp_works_on_both_or_on_neither(self) -> None:
        for primary, standby in (
            (self.WARP_WORKS, self.WARP_MASQUE),
            (self.WARP_SILENT, self.WARP_SILENT),
            (self.WARP_SILENT, self.WARP_UNREGISTERED),
            # Отчёт второго сервера не получен или WARP на нём не установлен.
            (self.WARP_SILENT, None),
            (None, self.WARP_WORKS),
            (None, None),
            (self.WARP_SILENT, self.WARP_STALE),
        ):
            for prefer in ("primary", "standby"):
                with self.subTest(primary=primary, standby=standby, prefer=prefer):
                    self.assertEqual(self.warp_rows(primary, standby, prefer), [])

    def test_no_advice_for_a_choice_of_the_operator_or_a_start(self) -> None:
        # WARP выключен командой или включается после перезагрузки: это не отказ,
        # и новое замечание в отчёте без замечаний не появляется.
        for state in (self.WARP_OFF, self.WARP_STARTING, self.WARP_STALE):
            with self.subTest(state=state[1]):
                self.assertEqual(self.warp_rows(state, self.WARP_WORKS), [])
                self.assertEqual(self.warp_rows(self.WARP_WORKS, state, prefer="standby"), [])

    def test_advice_reaches_the_recommendations_of_the_report(self) -> None:
        self.rows.write_text(
            row("EXIT", *self.WARP_SILENT) + row("EXIT2", *self.WARP_WORKS), encoding="utf-8"
        )
        result = self.run_body('warp_prefer_row\nrender\nexit "$exit_code"\n')
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn(
            "WARN выход через WARP работает только на резервном EXIT: предпочитаемый путь - основной EXIT",
            result.stdout,
        )
        self.assertIn(
            "→ сделать резервный EXIT предпочитаемым, на ENTRY: exit-path prefer standby", result.stdout
        )
        self.assertIn("ENTRY: OK 0 · WARN 1 · FAIL 0", result.stdout)

    def test_quarantined_exit_is_not_asked_and_is_a_warning(self) -> None:
        tool = self.dir / "exit-path"
        values = cascade_values(self.dir, self.key)
        values.update(cascade_check_standby_present=True, cascade_check_standby_host="192.0.2.21",
                      cascade_check_standby_port=22, entry_exit_path_command_path=str(tool))
        self.script.write_text(render(CASCADE, **values), encoding="utf-8")
        tool.write_text(
            "#!/bin/sh\n[ \"$1\" = quarantine ] || exit 1\n"
            "echo 'резервный EXIT: карантин 26 ч, ENTRY к адресу не обращается'\n"
            "echo 'основной EXIT: карантин приостановлен, остальные пути не отвечают'\n",
            encoding="utf-8",
        )
        tool.chmod(0o755)
        body = (
            "tcp_row() { echo \"порт: $1\"; }\nlink_rows\n"
            "collect_remote EXIT2 192.0.2.21 22 ''\ncollect_remote EXIT 192.0.2.20 56777 ''\ncat \"$rows_file\"\n"
        )
        result = self.run_body(body, fake_ssh=f"echo \"$*\" >>{shlex.quote(str(self.dir / 'asked'))}\nexit 255\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("порт: ENTRY → EXIT: SSH", result.stdout)
        self.assertNotIn("резервный: SSH", result.stdout)
        self.assertIn(row("EXIT2", "WARN", "адрес в карантине", "ENTRY к серверу не обращается, отчёта нет",
                          "вернуть сервер в работу, на ENTRY: exit-path quarantine off"), result.stdout)
        self.assertIn("EXIT\tFAIL\tудалённый отчёт по SSH", result.stdout)
        asked = (self.dir / "asked").read_text(encoding="utf-8")
        self.assertIn("192.0.2.20", asked)
        self.assertNotIn("192.0.2.21", asked)

    def test_preferred_exit_comes_from_the_selector_report(self) -> None:
        tool = self.dir / "exit-path"
        values = cascade_values(self.dir, self.key)
        values.update(cascade_check_standby_present=True, entry_exit_path_command_path=str(tool))
        self.script.write_text(render(CASCADE, **values), encoding="utf-8")
        body = 'path_rows\nprintf \'%s\\n\' "$preferred_exit"\n'
        report = (
            "#!/bin/sh\n"
            "printf 'OK\\tосновной EXIT: отвечает 3 из 3 проверочных адресов\\n'\n"
            "printf 'OK\\tрезервный EXIT: отвечает 3 из 3 проверочных адресов\\n'\n"
            "{prefer}"
            "printf 'OK\\tзарубежный трафик идёт через {server}\\n'\n"
        )
        tool.write_text(report.format(prefer="", server="основной EXIT"), encoding="utf-8")
        tool.chmod(0o755)
        self.assertEqual(self.run_body(body).stdout, "primary\n")
        tool.write_text(
            report.format(
                prefer="printf 'INFO\\tпредпочитаемый путь: резервный EXIT (exit-path prefer standby)\\n'\n",
                server="резервный EXIT",
            ),
            encoding="utf-8",
        )
        self.rows.write_text("", encoding="utf-8")
        result = self.run_body(body + 'cat "$rows_file"\n')
        self.assertEqual(result.stdout.splitlines()[0], "standby")
        rows = [line.split("\t") for line in result.stdout.splitlines()[1:]]
        # Трафик на предпочитаемом резервном EXIT - обычное состояние: замечаний нет.
        self.assertEqual([item[1] for item in rows], ["OK", "OK", "OK", "OK"])
        self.assertEqual(rows[2][2], "пути до EXIT: предпочитаемый путь: резервный EXIT (exit-path prefer standby)")
        self.assertEqual(rows[3][2], "пути до EXIT: зарубежный трафик идёт через резервный EXIT")

    def test_fastest_path_takes_the_exit_that_carries_the_traffic_as_usual(self) -> None:
        tool = self.dir / "exit-path"
        values = cascade_values(self.dir, self.key)
        values.update(cascade_check_standby_present=True, entry_exit_path_command_path=str(tool))
        self.script.write_text(render(CASCADE, **values), encoding="utf-8")
        body = 'path_rows\nprintf \'%s %s\\n\' "$preferred_exit" "$fastest_path"\n'
        report = (
            "#!/bin/sh\n"
            "printf 'OK\\tосновной EXIT: отвечает 3 из 3 проверочных адресов\\n'\n"
            "printf 'INFO\\tвыбор пути: самый быстрый и устойчивый (exit-path prefer auto)\\n'\n"
            "printf 'OK\\tзарубежный трафик идёт через {server}\\n'\n"
        )
        tool.write_text(report.format(server="резервный EXIT"), encoding="utf-8")
        tool.chmod(0o755)
        self.assertEqual(self.run_body(body).stdout, "standby true\n")
        tool.write_text(report.format(server="основной EXIT"), encoding="utf-8")
        self.assertEqual(self.run_body(body).stdout, "primary true\n")
        # Без режима строка о трафике обычный путь не меняет: его называет prefer.
        tool.write_text(report.replace("выбор пути", "что-то ещё").format(server="резервный EXIT"),
                        encoding="utf-8")
        self.assertEqual(self.run_body(body).stdout, "primary false\n")

    def test_warp_advice_in_the_fastest_mode_names_what_the_pin_turns_off(self) -> None:
        before = row("EXIT", *self.WARP_WORKS) + row("EXIT2", *self.WARP_SILENT)
        self.rows.write_text(before, encoding="utf-8")
        result = self.run_body('preferred_exit=standby\nfastest_path=true\nwarp_prefer_row\ncat "$rows_file"\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        added = [line.split("\t") for line in result.stdout[len(before):].splitlines()]
        self.assertEqual(
            added,
            [[
                "ENTRY", "WARN", "выход через WARP работает только на основном EXIT",
                "трафик идёт через резервный EXIT как самый быстрый путь и выходит с его собственного адреса",
                "вести трафик через основной EXIT постоянно, на ENTRY: exit-path prefer primary (выбор самого "
                "быстрого пути при этом выключится; вернуть: exit-path prefer auto); описание: docs/standby-exit.md",
                "",
            ]],
        )

    def test_warp_comparison_runs_after_both_exit_reports(self) -> None:
        text = self.script.read_text(encoding="utf-8")
        main = text[text.index("\nmain() {"):]
        self.assertLess(main.index('collect_remote EXIT "$exit_host"'), main.index("warp_prefer_row"))
        self.assertLess(main.index('collect_remote EXIT2 "$standby_host"'), main.index("warp_prefer_row"))
        self.assertLess(main.index("collect_local"), main.index("warp_prefer_row"))
        self.assertLess(main.index("warp_prefer_row"), main.index("print_rows"))


class KalimeraReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.script = self.dir / "kalimera-report"
        self.script.write_text(
            render(
                REPORT,
                awg_node_role="entry",
                entry_client_listen_address="10.66.0.1",
                entry_dns_default_port=5353,
                entry_dns_ru_port=5354,
                entry_exit_interface="awg1",
                entry_ru_proxy_enabled=True,
                entry_ru_proxy_manual_disabled_flag=str(self.dir / "no-manual"),
                entry_ru_proxy_disabled_flag=str(self.dir / "no-failopen"),
                awg_maintenance_state_path=str(self.dir / "maintenance.state"),
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def failed_units(self, *units: str) -> str:
        """Подставной systemctl --failed и вызов проверки модулей."""
        lines = "".join(f"{unit} loaded failed failed описание\\n" for unit in units)
        return f"systemctl() {{ printf '{lines}'; }}\ncheck_services\n"

    def test_failed_maintenance_is_a_warning_with_the_recorded_reason(self) -> None:
        # Найдено на рабочем каскаде: одно неудачное ночное обслуживание давало
        # «FAIL: работа каскада нарушена» при исправном каскаде, а причина к утру
        # пропадала вместе с журналом.
        (self.dir / "maintenance.state").write_text(
            "FAIL\t2026-11-20 18:30 UTC\tитоговый аудит\tстрогая проверка роли сервера: основной DNS по UDP\n",
            encoding="utf-8",
        )
        result = self.run_body(self.failed_units("awg-maintenance.service"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            row(
                "ENTRY",
                "WARN",
                "неисправные модули systemd",
                "awg-maintenance.service",
                "ночное обслуживание 2026-11-20 18:30 UTC, этап «итоговый аудит»: строгая проверка роли "
                "сервера: основной DNS по UDP; повторить: sudo systemctl start awg-maintenance.service",
            ),
        )

    def test_other_failed_units_keep_the_general_hint(self) -> None:
        (self.dir / "maintenance.state").write_text(
            "OK\t2026-11-21 18:30 UTC\tитоговый аудит\t\n", encoding="utf-8"
        )
        result = self.run_body(self.failed_units("awg-maintenance.service", "certbot.service"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            row(
                "ENTRY",
                "WARN",
                "неисправные модули systemd",
                "awg-maintenance.service, certbot.service",
                "причина: sudo journalctl -u ИМЯ -b --no-pager; затем sudo systemctl restart ИМЯ",
            ),
        )

    def test_no_failed_units_is_ok(self) -> None:
        result = self.run_body("systemctl() { :; }\ncheck_services\n")
        self.assertEqual(result.stdout, row("ENTRY", "OK", "неисправные модули systemd отсутствуют"))

    def report(self, **variables) -> Path:
        """kalimera-report с путями состояния во временном каталоге."""
        values = {
            "awg_node_role": "entry",
            "awg_auto_reboot_state_dir": str(self.dir / "reboot"),
            "kalimera_updates_state_dir": str(self.dir / "updates"),
            "awg_telegram_monitor_path": str(self.dir / "telegram"),
            **variables,
        }
        script = self.dir / "kalimera-report-custom"
        text = render(REPORT, **values).replace("/var/run/reboot-required", str(self.dir / "reboot-required"))
        script.write_text(text, encoding="utf-8")
        return script

    def run_report(self, body: str, **variables):
        result = subprocess.run(
            [bash_path(), "-c", f"source {shlex.quote(str(self.report(**variables)))}\n" + body],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_pending_reboot_waits_for_the_automatic_window(self) -> None:
        marker = self.dir / "reboot-required"
        self.assertEqual(self.run_report("check_reboot\n"), row("ENTRY", "OK", "перезагрузка не требуется"))
        marker.write_text("", encoding="utf-8")
        # Ожидание еженедельного окна - обычное состояние, а не замечание.
        self.assertEqual(
            self.run_report("check_reboot\n"),
            row("ENTRY", "OK", "перезагрузка после обновления выполнится автоматически", "ожидает еженедельного окна"),
        )
        # Автоматика выключена в настройках: перезагрузка остаётся за человеком.
        output = self.run_report("check_reboot\n", awg_auto_reboot_enabled=False)
        self.assertTrue(output.startswith("ENTRY\tWARN\tтребуется перезагрузка после обновления системы\t"), output)
        self.assertIn("cascade-reboot --yes", output)

    def test_overdue_reboot_is_a_warning(self) -> None:
        marker = self.dir / "reboot-required"
        marker.write_text("", encoding="utf-8")
        old = time.time() - 30 * 86400
        os.utime(marker, (old, old))
        output = self.run_report("check_reboot\n")
        self.assertTrue(output.startswith("ENTRY\tWARN\tтребуется перезагрузка после обновления системы\t"), output)
        self.assertRegex(output, r"ждёт (29|30) дн\., автоматическая не выполнена")

    def test_stopped_automatic_reboot_is_reported_on_entry_only(self) -> None:
        state = self.dir / "reboot"
        state.mkdir()
        (state / "auto-blocked").write_text("2026-11-22 03:50 UTC: exit не вернулся после перезагрузки\n", encoding="utf-8")
        output = self.run_report("check_reboot\n")
        self.assertIn(
            "ENTRY\tWARN\tавтоматическая перезагрузка каскада остановлена\t"
            "2026-11-22 03:50 UTC: exit не вернулся после перезагрузки\t",
            output,
        )
        self.assertIn("cascade-reboot auto on", output)
        output = self.run_report("check_reboot\n", awg_node_role="exit")
        self.assertEqual(output, row("EXIT", "OK", "перезагрузка не требуется"))

    def test_watchdog_row_says_what_the_server_really_has(self) -> None:
        sysfs = self.dir / "watchdog0"
        variables = {"awg_watchdog_sysfs_dir": str(sysfs)}
        # Модуля softdog нет в части облачных ядер: это не замечание, исправить нечем.
        self.assertEqual(
            self.run_report("check_watchdog\n", **variables),
            row("ENTRY", "OK", "сторож зависания недоступен", "в ядре нет устройства сторожа и модуля softdog"),
        )
        sysfs.mkdir()
        (sysfs / "identity").write_text("Software Watchdog\n", encoding="utf-8")
        self.assertEqual(
            self.run_report("check_watchdog\n", **variables),
            row("ENTRY", "OK", "сторож зависания установлен", "Software Watchdog; состояние ядро не сообщает"),
        )
        (sysfs / "timeout").write_text("120\n", encoding="utf-8")
        (sysfs / "state").write_text("active\n", encoding="utf-8")
        self.assertEqual(
            self.run_report("check_watchdog\n", **variables),
            row("ENTRY", "OK", "сторож зависания взведён", "Software Watchdog, 120 с"),
        )
        # Устройство есть, но systemd в нём не отмечается: зависший сервер не перезагрузится.
        (sysfs / "state").write_text("inactive\n", encoding="utf-8")
        output = self.run_report("check_watchdog\n", **variables)
        self.assertTrue(output.startswith("ENTRY\tWARN\tсторож зависания не взведён\tSoftware Watchdog\t"), output)
        self.assertIn("systemctl daemon-reexec", output)
        self.assertEqual(self.run_report("check_watchdog\n", awg_watchdog_enabled=False, **variables), "")

    def test_memory_shortage_is_reported_from_the_kernel_counter(self) -> None:
        vmstat = self.dir / "vmstat"
        meminfo = self.dir / "meminfo"
        variables = {"awg_memory_vmstat_path": str(vmstat), "awg_memory_meminfo_path": str(meminfo)}
        meminfo.write_text(
            "MemTotal:        2013456 kB\nMemFree:          788480 kB\nMemAvailable:    1593344 kB\n", encoding="utf-8"
        )
        vmstat.write_text("nr_free_pages 197120\noom_kill 0\n", encoding="utf-8")
        self.assertEqual(
            self.run_report("check_memory\n", **variables),
            row("ENTRY", "OK", "нехватки памяти с загрузки сервера не было", "доступно 1556 из 1966 МБ"),
        )
        # Журнал в RAM к моменту проверки вытеснен, а счётчик ядра остаётся.
        vmstat.write_text("nr_free_pages 197120\noom_kill 3\n", encoding="utf-8")
        output = self.run_report("check_memory\n", **variables)
        self.assertTrue(
            output.startswith(
                "ENTRY\tWARN\tядро завершало процессы из-за нехватки памяти\t"
                "с загрузки сервера: 3; сейчас доступно 1556 из 1966 МБ\t"
            ),
            output,
        )
        self.assertIn("увеличьте память сервера", output)
        # Ядро без счётчика: строки нет, а не замечание.
        vmstat.write_text("nr_free_pages 197120\n", encoding="utf-8")
        self.assertEqual(self.run_report("check_memory\n", **variables), "")

    def tunnel_rows(self, connects: list[str], call: str = "check_tunnel") -> str:
        """check_tunnel с подставным curl: времена подключения по порядку вызовов."""
        counter = shlex.quote(str(self.dir / "curl-count"))
        (self.dir / "curl-count").unlink(missing_ok=True)
        times = " ".join(shlex.quote(value) for value in connects)
        body = (
            f"times=({times})\n"
            "curl() {\n"
            f'    local n; n="$(cat {counter} 2>/dev/null || echo 0)"\n'
            f"    echo $((n + 1)) >{counter}\n"
            '    [[ "${times[$n]}" != fail ]] || return 7\n'
            "    printf '200 0.000 %s' \"${times[$n]}\"\n"
            "}\n"
            f"{call}\n"
        )
        return self.run_report(body, entry_exit_interface="awg3")

    def test_tunnel_row_tells_packet_loss_from_a_long_route(self) -> None:
        # Найдено на рабочем каскаде: два подключения из трёх ждали повторной
        # отправки первого пакета (1 с), а строка показывала среднее 764 мс и
        # называла это задержкой маршрута, причём со ссылкой на строку SSH
        # основного EXIT.
        standby = "check_tunnel awg4 'ENTRY–EXIT резервный' 'резервного EXIT' 'ENTRY → EXIT резервный: SSH'"
        output = self.tunnel_rows(["0.100", "1.100", "1.100"], standby)
        self.assertTrue(
            output.startswith(
                "LINK\tWARN\tтуннель ENTRY–EXIT резервный: TCP через туннель\t"
                "3 из 3 подключений, от 100 до 1100 мс: неустойчиво, похоже на потери пакетов\t"
            ),
            output,
        )
        self.assertIn("в туннеле до резервного EXIT теряются пакеты", output)
        self.assertTrue(output.endswith("\t766\n"), output)
        # Дальний маршрут: все подключения медленные одинаково.
        output = self.tunnel_rows(["0.700", "0.720", "0.710"], standby)
        self.assertIn("\t3 из 3 подключений, среднее 710 мс: высокая задержка\t", output)
        self.assertIn("сравните со строкой «ENTRY → EXIT резервный: SSH»", output)
        self.assertIn("нагрузка резервного EXIT", output)
        output = self.tunnel_rows(["0.700", "0.720", "0.710"])
        self.assertTrue(output.startswith("LINK\tWARN\tтуннель ENTRY–EXIT: TCP через туннель\t"), output)
        self.assertIn("сравните со строкой «ENTRY → EXIT: SSH»", output)
        # Часть подключений не прошла: прежняя строка.
        output = self.tunnel_rows(["0.100", "fail", "0.100"])
        self.assertIn("\t2 из 3 подключений, среднее 100 мс: часть подключений не прошла\t", output)
        # Обычный случай не меняется.
        self.assertEqual(
            self.tunnel_rows(["0.050", "0.052", "0.054"]),
            row(
                "LINK",
                "OK",
                "туннель ENTRY–EXIT: TCP через туннель",
                "3 из 3 подключений, среднее 52 мс (без DNS)",
                "",
                "52",
            ),
        )

    def test_every_certificate_becomes_a_row_with_the_days_left(self) -> None:
        # Срок сертификата виден всегда, а не только при замечании. Остаток дней
        # считается на момент отчёта: итог проверки на FRONT хранится сутки.
        today = datetime.datetime.now(datetime.timezone.utc).date()
        valid = (today + datetime.timedelta(days=78)).isoformat()
        soon = (today + datetime.timedelta(days=9)).isoformat()
        past = (today - datetime.timedelta(days=2)).isoformat()
        updates = self.dir / "updates"
        updates.mkdir()
        (updates / "state").write_text(
            "#checked\t2026-11-22 06:10 UTC\n"
            f"OK\tcert\tсертификат origin-домена FRONT origin.example.uk действует до {valid}\tна FRONT: sudo systemctl start certbot.service\n"
            f"WARN\tcert\tсертификат CDN-домена www.example.uk истекает {soon} (через 8 дн.)\tперевыпустите сертификат в кабинете CDN\n"
            f"WARN\tcert\tсертификат CDN-домена old.example.uk истёк {past}\tперевыпустите сертификат в кабинете CDN\n"
            "INFO\tcert\tсрок сертификата CDN-домена new.example.uk не определён: домен не ответил по TLS\tповторить: на FRONT kalimera-updates\n",
            encoding="utf-8",
        )
        self.assertEqual(
            self.run_report("check_updates\n", awg_node_role="front"),
            # Команда продления действующему сертификату не нужна: в строке её нет.
            row("FRONT", "OK", "сертификат origin-домена FRONT origin.example.uk", f"действует до {valid}, осталось 78 дн.")
            + row(
                "FRONT", "WARN", "сертификат CDN-домена www.example.uk", f"истекает {soon}, осталось 9 дн.",
                "перевыпустите сертификат в кабинете CDN",
            )
            + row("FRONT", "WARN", "сертификат CDN-домена old.example.uk", f"истёк {past}", "перевыпустите сертификат в кабинете CDN")
            # Сертификат без известного срока - замечание: ради срока строка и существует.
            + row(
                "FRONT", "WARN", "срок сертификата CDN-домена new.example.uk не определён: домен не ответил по TLS", "",
                "повторить: на FRONT kalimera-updates",
            ),
        )

    def test_component_updates_become_rows_without_a_warning(self) -> None:
        updates = self.dir / "updates"
        updates.mkdir()
        (updates / "state").write_text(
            "#checked\t2026-11-21 06:10 UTC\n"
            "UPD\tkernel\tядро 6.8.0-99 установлено, работает 6.8.0-90\tsudo reboot\n"
            "UPD\tamneziawg\tдоступен AmneziaWG: amneziawg-dkms 1.0 → 1.1\tна ENTRY: kalimera-deploy --resume --update-amneziawg\n"
            "OK\txray\tXray 26.10.31 актуален\t\n"
            "WARN\tdomain\tрегистрация домена example.uk истекает 2026-12-11 (через 19 дн.)\tпродлите домен у регистратора\n"
            "OK\tdomain\tдомен example.org зарегистрирован до 2027-05-01\t\n",
            encoding="utf-8",
        )
        # Ядро ставит ночное обслуживание: в напоминание оно не входит. Срок
        # домена - замечание: оно появляется заранее.
        self.assertEqual(
            self.run_report("check_updates\n"),
            row(
                "ENTRY", "OK", "обновление компонента: доступен AmneziaWG: amneziawg-dkms 1.0 → 1.1",
                "на ENTRY: kalimera-deploy --resume --update-amneziawg",
            )
            + row(
                "ENTRY", "WARN", "регистрация домена example.uk истекает 2026-12-11 (через 19 дн.)", "",
                "продлите домен у регистратора",
            ),
        )

    # Подставной dig: отвечает адресом, начиная с вызова номер $ANSWER_FROM.
    FAKE_DIG = (
        "sleep() { :; }\n"
        "dig() {\n"
        '    count=$(( $(cat "$COUNT" 2>/dev/null || echo 0) + 1 )); echo "$count" >"$COUNT"\n'
        '    (( count >= ANSWER_FROM )) || return 0\n'
        "    printf 'yandex.ru. 60 IN A 77.88.44.55\\n;; Query time: 131 msec\\n'\n"
        "}\n"
    )

    def dns(self, body: str, answer_from: int, **variables) -> tuple[str, int]:
        count = self.dir / "dig-count"
        count.unlink(missing_ok=True)
        output = self.run_report(
            f"COUNT={shlex.quote(str(count))}\nANSWER_FROM={answer_from}\n" + self.FAKE_DIG + body, **variables
        )
        return output, int(count.read_text(encoding="utf-8"))

    def test_one_lost_dns_answer_is_not_a_failure(self) -> None:
        # Найдено на рабочем каскаде: единственный потерянный ответ DoH через прокси
        # давал «FAIL: работа каскада нарушена», а повторный запуск проходил.
        output, calls = self.dns("dns_row 'DNS: проверка' 127.0.0.1 5354 yandex.ru 'маршрут' 'подсказка'\n", 2)
        self.assertEqual(output, row("DNS", "OK", "DNS: проверка", "77.88.44.55 за 131 мс; маршрут", "", "131"))
        self.assertEqual(calls, 2)

    def test_dns_that_stays_silent_fails_after_three_attempts(self) -> None:
        output, calls = self.dns("dns_row 'DNS: проверка' 127.0.0.1 5354 yandex.ru 'маршрут' 'подсказка'\n", 99)
        self.assertEqual(output, row("DNS", "FAIL", "DNS: проверка", "нет ответа", "подсказка"))
        self.assertEqual(calls, 3)

    def test_proxy_dns_failure_is_a_warning_when_only_selected_traffic_uses_the_proxy(self) -> None:
        # Через прокси идут только выбранные домены: каскад при его сбое работает.
        body = "ru_state=active\ncheck_dns\n"
        output, _calls = self.dns(body, 99, entry_ru_proxy_enabled=True, entry_ru_proxy_scope="selected")
        doh = [line for line in output.splitlines() if "через RU DoH" in line]
        self.assertEqual(len(doh), 1, output)
        self.assertTrue(doh[0].startswith("DNS\tWARN\tDNS: yandex.ru напрямую через RU DoH\tнет ответа\t"), doh[0])
        self.assertIn("затронуты только домены и адреса из proxy-domain и proxy-address", doh[0])
        # Клиентский резолвер и Unbound - по-прежнему ошибка: через них идёт весь DNS.
        self.assertEqual(output.count("DNS\tFAIL\t"), 3, output)
        # Весь российский трафик идёт через прокси: его сбой - ошибка.
        output, _calls = self.dns(body, 99, entry_ru_proxy_enabled=True, entry_ru_proxy_scope="all")
        self.assertIn("DNS\tFAIL\tDNS: yandex.ru напрямую через RU DoH\tнет ответа\t", output)

    def test_health_follows_the_same_rule_for_the_proxy_dns(self) -> None:
        text = AWG_HEALTH.read_text(encoding="utf-8")
        start = text.index("check_minor 'прослушивание российского DoH' dns_resolves_a ")
        block = text[text.rindex("{% if", 0, start):text.index("{% endif %}", start)]
        self.assertIn("(entry_ru_proxy_scope | default('all')) == 'selected'", block)
        self.assertIn("{% else %}\n    check 'прослушивание российского DoH' unless_ru_proxy_failopen dns_resolves_a ",
                      block)

    def proxy_dns_checks(self, scope: str, strict: bool, failopen: bool = False) -> str:
        """Блок проверки DoH из awg-health с подставными dig и ss: SOAX отказывает адресу DoH."""
        bash = shutil.which("bash")
        if bash is None or os.name == "nt":
            self.skipTest("нужен bash на Linux")
        text = AWG_HEALTH.read_text(encoding="utf-8")
        start = text.index("check_minor 'прослушивание российского DoH' dns_resolves_a ")
        block = text[text.rindex("{% if", 0, start):text.index("{% endif %}", start) + len("{% endif %}")]

        def function(name: str) -> str:
            begin = text.index(f"{name}() {{")
            return text[begin:text.index("\n}\n", begin) + 3]

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            flag = root / "proxy.disabled"
            if failopen:
                flag.write_text("", encoding="utf-8")
            env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701
            env.filters["quote"] = lambda value: shlex.quote(str(value))
            fragment = env.from_string(function("unless_ru_proxy_failopen") + block).render(
                entry_ru_proxy_scope=scope, entry_dns_ru_port=5354, entry_ru_proxy_disabled_flag=str(flag))
            for name, body in (("dig", "exit 0\n"),  # SERVFAIL: SOAX отказал адресу DoH
                               ("ss", "echo 'UNCONN 0 0 127.0.0.1:5354 0.0.0.0:*'\n")):
                tool = root / name
                tool.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
                tool.chmod(0o755)
            script = ("set -Eeuo pipefail\n"
                      f"strict={'true' if strict else 'false'}\n"
                      "check() { if \"${@:2}\" >/dev/null 2>&1; then echo \"OK $1\"; else echo \"FAIL $1\"; fi; }\n"
                      "check_minor() { if \"${@:2}\" >/dev/null 2>&1; then echo \"OK $1\"; else echo \"WARN $1\"; fi; }\n"
                      "sleep() { :; }\n"
                      + function("dns_resolves_a")
                      + (function("udp_port_listening") if "udp_port_listening() {" in text else "")
                      + fragment + "\n")
            result = subprocess.run([bash, "-c", script], capture_output=True, text=True, check=False, timeout=60,
                                    env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"})
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_strict_health_does_not_depend_on_soax_answering_doh_in_selected_scope(self) -> None:
        # Клиенты в области selected порт RU DoH не используют, а сторож судит о
        # SOAX по проверочным адресам. Отказ SOAX адресу DoH при исправных
        # проверочных давал WARN, строгая проверка возвращала 3, и deploy
        # останавливался на шаге «проверка каскада» на рабочем каскаде.
        self.assertEqual(self.proxy_dns_checks("selected", strict=True),
                         "OK sing-box принимает запросы российского DoH\n")
        # Без --strict ответ через прокси по-прежнему виден как замечание.
        self.assertEqual(self.proxy_dns_checks("selected", strict=False),
                         "OK sing-box принимает запросы российского DoH\nWARN прослушивание российского DoH\n")
        # В области all через этот DoH идут российские имена клиентов: отказ - ошибка,
        # если сторож уже не перевёл прокси в fail-open.
        self.assertEqual(self.proxy_dns_checks("all", strict=True), "FAIL прослушивание российского DoH\n")
        self.assertEqual(self.proxy_dns_checks("all", strict=True, failopen=True),
                         "OK прослушивание российского DoH\n")

    def test_telegram_delivery_is_checked_only_when_enabled(self) -> None:
        tool = self.dir / "telegram"
        tool.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        tool.chmod(0o755)
        self.assertEqual(self.run_report("check_telegram\n"), "")
        output = self.run_report("check_telegram\n", awg_telegram_monitor_enabled=True)
        self.assertTrue(output.startswith("ENTRY\tWARN\tTelegram-уведомления не доставляются\t"), output)
        tool.write_text('#!/bin/sh\n[ "$1" = --check ]\n', encoding="utf-8")
        self.assertEqual(
            self.run_report("check_telegram\n", awg_telegram_monitor_enabled=True),
            row("ENTRY", "OK", "Telegram-уведомления: API доступен с этого сервера"),
        )

    def run_body(self, body: str):
        return subprocess.run(
            [
                bash_path(),
                "-c",
                f"source {shlex.quote(str(self.script))}\n" + body,
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_awg_health_export_becomes_entry_rows(self) -> None:
        export = self.dir / "health"
        export.write_text(
            "OK\tслужба\t\n"
            "FAIL\tправило mark 0x1\tsudo systemctl reload awg-entry-routing.service\n"
            "OK\tстрогая проверка роли сервера\t\n"
            "WARN\tcoredump не сохраняются\t\n",
            encoding="utf-8",
        )
        result = self.run_body(f"import_rows {shlex.quote(str(export))}\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            row("ENTRY", "OK", "служба")
            + row("ENTRY", "FAIL", "правило mark 0x1", "", "sudo systemctl reload awg-entry-routing.service")
            + row("ENTRY", "WARN", "coredump не сохраняются"),
        )

    def test_rendered_script_passes_bash_syntax_check(self) -> None:
        result = subprocess.run([bash_path(), "-n", str(self.script)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_report_is_root_only_and_has_one_forced_entry_point(self) -> None:
        text = REPORT.read_text(encoding="utf-8")
        self.assertIn("kalimera-report запускается от root", text)
        self.assertIn("--tsv) [[ $# -eq 1 ]]", text)

    def test_dns_rows_belong_to_the_dns_segment(self) -> None:
        text = REPORT.read_text(encoding="utf-8")
        self.assertIn("emit DNS OK", text)
        # Статус неответившей проверки - FAIL, если строка не задаёт иной.
        self.assertIn('failed="${7:-FAIL}"', text)
        self.assertIn('emit DNS "$failed"', text)

    def test_link_rows_are_measured_in_milliseconds(self) -> None:
        text = REPORT.read_text(encoding="utf-8")
        # Задержки уходят в шестое поле: сводка берёт их оттуда.
        self.assertIn("'' \"$ms\"", text)
        self.assertIn("'' \"$avg\"", text)


class CascadeRolePolicyTests(unittest.TestCase):
    def test_report_key_is_limited_to_entry_address_and_one_command(self) -> None:
        directory = ROOT / "roles" / "cascade_check" / "tasks"
        tasks = "".join((directory / name).read_text(encoding="utf-8") for name in ("main.yml", "entry_keys.yml"))
        # Адрес ENTRY и, на EXIT с запасным путём управления, его адрес внутри туннеля.
        self.assertEqual(tasks.count('from="{{ cascade_check_key_sources }}",command="sudo -n '), 4)
        self.assertIn("([security_cascade_report_source_ipv4 | string]", tasks)
        self.assertNotIn('from="{{ security_cascade_report_source_ipv4 }}"', tasks)
        self.assertIn(
            'command="sudo -n {{ cascade_check_report_path }} --tsv"', tasks
        )
        for option in ("no-pty", "no-port-forwarding", "no-agent-forwarding", "no-X11-forwarding"):
            self.assertIn(option, tasks)
        self.assertIn(
            "{{ security_cascade_report_user }} ALL=(root) NOPASSWD: "
            "{{ cascade_check_report_path }} --tsv",
            tasks,
        )
        self.assertIn("exclusive: true", tasks)

    def test_pager_run_through_sudo_leaves_no_history(self) -> None:
        # Найдено на рабочем каскаде трижды: команда вида «sudo git log» или «sudo
        # systemctl status» запускает less от root, и он заменяет ссылку
        # /root/.lesshst -> /dev/null обычным файлом. Аудит после этого находит
        # историю команд. Сеанс администратора задаёт LESSHISTFILE=-, а sudo
        # должен пропускать эту переменную.
        sudoers = (ROOT / "roles" / "security" / "templates" / "kalimera-admin.sudoers.j2").read_text(
            encoding="utf-8"
        )
        self.assertIn('Defaults:{{ security_admin_user }} env_keep += "LESSHISTFILE"\n', sudoers)
        tools = (ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2").read_text(
            encoding="utf-8"
        )
        self.assertIn("export LESSHISTFILE=-\n", tools)
        audit = (ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2").read_text(encoding="utf-8")
        self.assertIn("sudo ln -sf /dev/null /root/.lesshst", audit)

    def test_less_keeps_the_history_link_only_with_the_variable(self) -> None:
        if shutil.which("less") is None or shutil.which("script") is None or os.name == "nt":
            self.skipTest("нужны less и script")

        def link_survives(**variables: str) -> bool:
            with tempfile.TemporaryDirectory() as temporary:
                history = Path(temporary) / ".lesshst"
                history.symlink_to("/dev/null")
                environment = {**os.environ, "HOME": temporary, **variables}
                environment.pop("LESSHISTFILE", None) if not variables else None
                # script даёт less терминал; одна строка вывода, как у git log --oneline -1.
                subprocess.run(
                    ["script", "-qec", "echo строка | less -FRX", "/dev/null"],
                    input="q",
                    capture_output=True,
                    text=True,
                    env=environment,
                    timeout=30,
                )
                return history.is_symlink()

        # Без переменной less 590 из Ubuntu 24.04 заменяет ссылку файлом в 20 байт
        # даже при выводе в одну строку. Здесь это не утверждается: поведение
        # зависит от версии less, а проверяется защита от него.
        self.assertTrue(link_survives(LESSHISTFILE="-"))

    def test_report_user_is_a_system_account_without_password(self) -> None:
        tasks = (ROOT / "roles" / "cascade_check" / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("system: true", tasks)
        self.assertNotIn("password:", tasks)

    def test_cascade_role_follows_health_on_every_host(self) -> None:
        # После health: к этому моменту роли уже задали переменные (адрес ENTRY
        # для FRONT из роли front), которые попадают в отчёт kalimera-report.
        expected = {"site.yml": 3, "entry.yml": 1, "exit.yml": 1, "front.yml": 1}
        pattern = re.compile(
            r"- role: health\n\s+when: awg_adoption_mode == 'apply'\n"
            r"(?:\s+#[^\n]*\n)*"
            r"\s+- role: cascade_check\n"
        )
        for name, count in expected.items():
            with self.subTest(playbook=name):
                text = (ROOT / "playbooks" / name).read_text(encoding="utf-8")
                self.assertEqual(len(pattern.findall(text)), count)

    def test_entry_playbooks_do_not_require_a_manual_source_address(self) -> None:
        # Адрес ENTRY сервер-получатель видит сам (SSH_CONNECTION), поэтому
        # плейбуки ENTRY ни требуют его задавать, ни сверяют ansible_host.
        for name in ("site.yml", "entry.yml"):
            with self.subTest(playbook=name):
                text = (ROOT / "playbooks" / name).read_text(encoding="utf-8")
                self.assertNotIn("cascade_check_entry_source_ipv4", text)
                self.assertNotIn("Проверка внешнего адреса ENTRY", text)

    def test_report_source_survives_a_busy_server(self) -> None:
        # Живой deploy 2026-12-08: на FRONT с трафиком CDN задача «Адрес ENTRY по
        # TCP-соединению сессии деплоя» упала. awk выходил на первом совпадении,
        # ss при большом выводе получал SIGPIPE, и pipefail проваливал задачу.
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("нужен bash")
        tasks = yaml.safe_load((ROOT / "roles" / "cascade_check" / "tasks" / "report_source.yml").read_text(
            encoding="utf-8"))
        script = next(task for task in tasks if task["name"] == "Адрес ENTRY по TCP-соединению сессии деплоя")[
            "ansible.builtin.shell"]
        pipeline = script[script.index("ss -Htnp"):]
        with tempfile.TemporaryDirectory() as folder:
            fake = Path(folder) / "ss"
            # С фильтром «state established» ss не печатает столбец State: $4 - адрес собеседника.
            fake.write_text(
                "#!/bin/bash\n"
                "echo '0 0 192.0.2.10:22 198.51.100.7:51234 users:((sshd-session,pid=4242,fd=4))'\n"
                "for i in $(seq 1 200000); do echo \"0 0 192.0.2.10:443 203.0.113.9:$i users:((nginx,pid=9,fd=$i))\"; done\n",
                encoding="utf-8")
            fake.chmod(0o755)
            result = subprocess.run(
                [bash, "-c", "set -Eeuo pipefail\nsession=4242\n" + pipeline],
                capture_output=True, text=True, env={**os.environ, "PATH": f"{folder}:{os.environ['PATH']}"},
                check=False, timeout=120)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "198.51.100.7"), result.stderr)

    def test_report_source_is_the_address_exit_and_front_see(self) -> None:
        source = (ROOT / "roles" / "cascade_check" / "tasks" / "report_source.yml").read_text(
            encoding="utf-8"
        )
        # Адрес берётся из SSH_CONNECTION сессии деплоя; без become sudo его бы сбросил.
        self.assertIn("$SSH_CONNECTION", source)
        self.assertIn("become: false", source)
        self.assertIn("security_cascade_report_source_ipv4", source)
        # ENTRY может стоять за NAT: адрес берётся из TCP-соединения сессии на сервере.
        self.assertIn("ss -Htnp state established", source)
        self.assertIn("/proc/", source)
        self.assertNotIn("delegate_to", source)
        # Адрес выбирается в pre_tasks EXIT и FRONT, то есть до их ролей.
        plays = {
            "site.yml": ("Настройка EXIT сервера", "Настройка FRONT сервера"),
            "exit.yml": ("hosts: exit",),
            "front.yml": ("hosts: front",),
        }
        for name, markers in plays.items():
            text = (ROOT / "playbooks" / name).read_text(encoding="utf-8")
            for marker in markers:
                with self.subTest(playbook=name, play=marker):
                    start = text.index(marker)
                    include = text.index("tasks_from: report_source", start)
                    self.assertLess(include, text.index("roles:", start))
        defaults = (ROOT / "roles" / "security" / "defaults" / "main.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("hostvars[groups['entry'][0]].ansible_host", defaults)

    def test_menu_shows_a_green_line_when_no_reboot_is_needed(self) -> None:
        status = (ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2").read_text(
            encoding="utf-8"
        )
        self.assertIn('items.append(("Перезагрузка", reboot_text, reboot_level))', status)
        self.assertIn('return "OK", "перезагрузка не требуется"', status)

    def test_menu_colours_follow_the_scheme(self) -> None:
        # Зелёный - OK, синий - информация, жёлтый - действие или несоответствие,
        # красный - критическая ошибка.
        status = (ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2").read_text(
            encoding="utf-8"
        )
        # Цвета задаёт общий блок оформления (tests/test_ui_style.py): он один у
        # всех программ, поэтому схема одинакова на каждом экране.
        self.assertIn('"OK": "\\033[32m"', status)
        self.assertIn('"WARN": "\\033[33m"', status)
        self.assertIn('"FAIL": "\\033[31m"', status)
        self.assertIn('"INFO": "\\033[36m"', status)
        self.assertIn('text += " → " + fields[3]', status)
        self.assertIn(
            '("Happ для iOS", "выключите No Limit Mode, иначе резерв не включится", front)', status
        )

    def test_admin_gateway_allows_only_the_named_command(self) -> None:
        gateway = (
            ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
        ).read_text(encoding="utf-8")
        self.assertIn("|cascade-check|kalimera-updates)", gateway)

    def test_managed_files_are_sealed(self) -> None:
        text = (
            ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2"
        ).read_text(encoding="utf-8")
        self.assertIn("/usr/local/sbin/kalimera-report", text)
        self.assertIn("/usr/local/sbin/cascade-check", text)


if __name__ == "__main__":
    unittest.main()
