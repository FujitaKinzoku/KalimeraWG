"""Ревизия конфигурации каскада, журнал операций и история inventory.

Требование владельца: каскад управляется как одна система. Для этого контроллер
и серверы должны знать, что именно применено: каждый полный запуск получает
ревизию, серверы записывают её в начале и в конце применения, cascade-check
сверяет отметки серверов с отметкой ENTRY, а контроллер ведёт журнал операций и
хранит копии применённых inventory.

Здесь проверяются модуль scripts/lib/cascade_state.py, его подключение к
установщику, задачи site.yml, строка отчёта сервера и сверка в cascade-check
(настоящим bash), строка экрана состояния и допуск команды в шлюзе.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
sys.path.insert(0, str(Path(__file__).parent))
import cascade_state  # noqa: E402
import test_cascade_check as cascade  # noqa: E402
import test_status_screen as screen  # noqa: E402

REPORT = ROOT / "roles/cascade_check/templates/kalimera-report.sh.j2"
CHECK = ROOT / "roles/cascade_check/templates/cascade-check.sh.j2"
SITE = ROOT / "playbooks/site.yml"
INSTALLER = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
BASH = "/bin/bash"


class Case(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.repo = self.root / "repo"
        self.production = self.repo / "inventory" / "production"
        self.state = self.root / "state"
        (self.production / "group_vars" / "all").mkdir(parents=True)
        (self.repo / "VERSION").write_text("3.12.1\n", encoding="utf-8")
        (self.production / "hosts.yml").write_text("all: {}\n", encoding="utf-8")
        (self.production / "group_vars" / "all" / "main.yml").write_text("a: 1\n", encoding="utf-8")
        (self.production / "group_vars" / "all" / "vault.yml").write_text("$ANSIBLE_VAULT;1.1;AES256\n6162\n",
                                                                          encoding="utf-8")
        self.now = 1_800_000_000.0
        patcher = mock.patch.object(cascade_state, "clock", lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)
        # Каталог теста - не git: коммит проекта пуст, ревизия зависит от версии и inventory.
        git = mock.patch.object(cascade_state, "project_identity", lambda repo: ("3.12.1", "abc123abc123"))
        git.start()
        self.addCleanup(git.stop)

    def revision(self) -> dict:
        return cascade_state.revision_of(self.repo, self.production)


class RevisionTests(Case):
    def test_revision_follows_the_project_and_every_inventory_file(self) -> None:
        first = self.revision()
        self.assertRegex(first["id"], r"^[0-9a-f]{12}$")
        self.assertEqual(first, self.revision(), "та же конфигурация - та же ревизия")
        self.assertEqual((first["version"], first["commit"]), ("3.12.1", "abc123abc123"))
        seen = {first["id"]}
        # Изменение любого файла, новый файл, переименование и другой Vault меняют ревизию.
        (self.production / "group_vars" / "all" / "main.yml").write_text("a: 2\n", encoding="utf-8")
        seen.add(self.revision()["id"])
        (self.production / "domains").mkdir()
        (self.production / "domains" / "ru.txt").write_text("example.ru\n", encoding="utf-8")
        seen.add(self.revision()["id"])
        (self.production / "domains" / "ru.txt").rename(self.production / "domains" / "se.txt")
        seen.add(self.revision()["id"])
        (self.production / "group_vars" / "all" / "vault.yml").write_text("$ANSIBLE_VAULT;1.1;AES256\n6163\n",
                                                                          encoding="utf-8")
        seen.add(self.revision()["id"])
        self.assertEqual(len(seen), 5)
        with mock.patch.object(cascade_state, "project_identity", lambda repo: ("3.13.0", "abc123abc123")):
            seen.add(self.revision()["id"])
        with mock.patch.object(cascade_state, "project_identity", lambda repo: ("3.12.1", "def456def456")):
            seen.add(self.revision()["id"])
        self.assertEqual(len(seen), 7)

    def test_editor_leftovers_and_hidden_files_do_not_change_the_revision(self) -> None:
        before = self.revision()["id"]
        for name in ("hosts.yml~", ".hosts.yml.swp", "main.yml.bak", ".DS_Store", "vault.yml.tmp"):
            (self.production / name).write_text("x", encoding="utf-8")
        # Скрытый каталог целиком (например, .git, заведённый оператором в inventory).
        (self.production / ".git" / "objects").mkdir(parents=True)
        (self.production / ".git" / "objects" / "pack").write_text("x", encoding="utf-8")
        (self.production / ".git" / "HEAD").write_text("ref", encoding="utf-8")
        self.assertEqual(self.revision()["id"], before)
        copy = cascade_state.snapshot_inventory(self.production, self.state, self.revision())
        self.assertFalse((copy / "inventory" / ".git").exists())
        self.assertTrue((copy / "inventory" / "hosts.yml").is_file())

    def test_content_cannot_be_moved_between_files_without_a_new_revision(self) -> None:
        # Имя и длина входят в отпечаток: «ab» + «c» и «a» + «bc» - разные inventory.
        (self.production / "x").write_text("ab", encoding="utf-8")
        (self.production / "y").write_text("c", encoding="utf-8")
        first = self.revision()["inventory"]
        (self.production / "x").write_text("a", encoding="utf-8")
        (self.production / "y").write_text("bc", encoding="utf-8")
        self.assertNotEqual(self.revision()["inventory"], first)

    def test_project_identity_reads_the_version_and_survives_a_missing_git(self) -> None:
        self.addCleanup(mock.patch.stopall)
        mock.patch.stopall()
        version, commit = cascade_state.project_identity(self.repo)
        self.assertEqual(version, "3.12.1")
        self.assertEqual(commit, "")
        with mock.patch.object(cascade_state.subprocess, "run", side_effect=OSError("нет git")):
            self.assertEqual(cascade_state.project_identity(self.root / "missing"), ("", ""))
        # Настоящий каталог git: короткий коммит.
        git = cascade_state.shutil.which("git")
        if git is None:
            self.skipTest("нет git")
        environment = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                           GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        for command in (["init", "-q"], ["add", "VERSION"], ["commit", "-q", "-m", "x"]):
            subprocess.run([git, "-C", str(self.repo), *command], check=True, capture_output=True, env=environment,
                           timeout=60)
        version, commit = cascade_state.project_identity(self.repo)
        self.assertEqual(version, "3.12.1")
        self.assertRegex(commit, r"^[0-9a-f]{12}$")

    def test_ansible_variables_carry_no_spaces_or_quotes(self) -> None:
        variables = cascade_state.extra_vars(self.revision(), "20270115T080000Z-a1b2c3")
        self.assertEqual(set(variables), {"kalimera_revision_id", "kalimera_revision_version",
                                          "kalimera_revision_commit", "kalimera_revision_run",
                                          "kalimera_revision_time"})
        # Значения уходят в ansible-playbook в виде «-e ключ=значение»: пробел
        # разбил бы значение на отдельные переменные.
        for value in variables.values():
            self.assertRegex(value, r"^[A-Za-z0-9._:-]+$")
        self.assertEqual(variables["kalimera_revision_time"], "2027-01-15T08:00:00Z")


class JournalTests(Case):
    def begin(self, *argv: str, enabled: bool = True) -> cascade_state.Operation:
        operation = cascade_state.Operation()
        operation.begin(list(argv), self.repo, self.production, self.state, enabled=enabled)
        return operation

    def test_operation_writes_its_start_and_its_outcome(self) -> None:
        operation = self.begin("--resume", "--enable-exit-warp")
        self.assertTrue(operation.active)
        revision = operation.revision()
        self.now += 754
        operation.site_applied(revision)
        operation.finish("ok")
        self.assertFalse(operation.active)
        records = cascade_state.read_journal(self.state)
        self.assertEqual([record["event"] for record in records], ["start", "finish"])
        self.assertEqual(records[0]["arguments"], ["--resume", "--enable-exit-warp"])
        self.assertEqual(records[0]["revision"], "")
        self.assertEqual(records[1]["outcome"], "ok")
        self.assertEqual(records[1]["revision"], revision["id"])
        self.assertEqual(records[1]["seconds"], 754)
        self.assertIs(records[1]["applied"], True)
        self.assertEqual(os.stat(self.state / "journal.jsonl").st_mode & 0o777, 0o600)
        # Контроллер помнит применённую ревизию и хранит копию её inventory.
        applied = cascade_state.applied_revision(self.state)
        self.assertEqual(applied["id"], revision["id"])
        saved = cascade_state.history(self.state)
        self.assertEqual([item["id"] for item in saved], [revision["id"]])
        copy = Path(saved[0]["path"]) / "inventory"
        self.assertEqual((copy / "group_vars" / "all" / "vault.yml").read_text(encoding="utf-8"),
                         "$ANSIBLE_VAULT;1.1;AES256\n6162\n")
        self.assertEqual(os.stat(Path(saved[0]["path"])).st_mode & 0o777, 0o700)
        # Следующая операция начинается с этой ревизии.
        second = self.begin("--resume")
        second.finish("failed", "Шаг deploy завершился с ошибкой; секретные данные не показаны.\nвторая строка")
        last = cascade_state.read_journal(self.state)[-1]
        self.assertEqual((last["outcome"], last["revision"], last["applied"]), ("failed", revision["id"], False))
        self.assertEqual(last["message"], "Шаг deploy завершился с ошибкой; секретные данные не показаны. вторая строка")

    def test_unchanged_inventory_is_not_copied_twice_and_old_copies_are_dropped(self) -> None:
        with mock.patch.object(cascade_state, "HISTORY_KEEP", 3):
            for step in range(6):
                self.now += 60
                if step != 1:
                    (self.production / "hosts.yml").write_text(f"all: {{step: {step}}}\n", encoding="utf-8")
                revision = self.revision()
                created = cascade_state.snapshot_inventory(self.production, self.state, revision)
                self.assertEqual(created is None, step == 1, step)
        saved = cascade_state.history(self.state)
        self.assertEqual(len(saved), 3)
        self.assertEqual(Path(saved[-1]["path"], "inventory", "hosts.yml").read_text(encoding="utf-8"),
                         "all: {step: 5}\n")
        leftovers = [path.name for path in (self.state / "history").iterdir() if path.name.startswith(".")]
        self.assertEqual(leftovers, [])

    def test_journal_keeps_a_bounded_number_of_records(self) -> None:
        with mock.patch.object(cascade_state, "JOURNAL_KEEP", 6):
            for number in range(10):
                cascade_state.append_journal(self.state, {"run": f"r{number}", "event": "start"})
        records = cascade_state.read_journal(self.state)
        self.assertEqual([record["run"] for record in records], [f"r{number}" for number in range(4, 10)])
        # Испорченная строка журнал не ломает.
        with (self.state / "journal.jsonl").open("a", encoding="utf-8") as handle:
            handle.write("не JSON\n[1, 2]\n")
        self.assertEqual(len(cascade_state.read_journal(self.state)), 6)

    def test_arguments_are_bounded_and_single_line(self) -> None:
        cleaned = cascade_state.clean_arguments(["--resume", "a\nb\tc", "x" * 500, *["y"] * 60])
        self.assertEqual(cleaned[1], "a b c")
        self.assertEqual(len(cleaned[2]), cascade_state.ARGUMENT_LENGTH)
        self.assertEqual(len(cleaned), cascade_state.ARGUMENT_LIMIT)
        # Служебный путь каталога проекта, который ./deploy добавляет к каждому запуску, в журнал не идёт.
        self.assertEqual(cascade_state.clean_arguments(["--repo-root", "/root/KalimeraWG", "--resume",
                                                        "--repo-root=/x", "--skip-unreachable"]),
                         ["--resume", "--skip-unreachable"])

    def test_damaged_journal_neither_stops_an_operation_nor_loses_the_next_record(self) -> None:
        # Запись оборвана посреди русской буквы и без перевода строки: кончилось
        # место или пропало питание. Журнал читается, операция начинается, а её
        # запись встаёт на свою строку.
        first = self.begin("--resume")
        first.finish("ok")
        path = self.state / "journal.jsonl"
        cut = '{"schema":1,"run":"cut","event":"finish","message":"обры'.encode("utf-8")[:-1]
        with path.open("ab") as handle:
            handle.write(cut)
        self.assertEqual(len(cascade_state.read_journal(self.state)), 2)
        second = self.begin("--resume", "--enable-exit-warp")
        second.finish("ok")
        records = cascade_state.read_journal(self.state)
        self.assertEqual([record["event"] for record in records], ["start", "finish", "start", "finish"])
        self.assertEqual(records[2]["arguments"], ["--resume", "--enable-exit-warp"])
        self.assertIn("Операции (последние внизу):", cascade_state.journal_lines(self.state))
        # Любой сбой журнала, а не только ошибка файла, операцию не останавливает.
        err = io.StringIO()
        with mock.patch.object(cascade_state, "append_journal", side_effect=UnicodeDecodeError("utf-8", b"x", 0, 1, "y")), \
                mock.patch.object(cascade_state, "applied_revision", side_effect=ValueError("испорчен")), \
                mock.patch.object(sys, "stderr", err):
            third = self.begin("--resume")
            third.finish("ok")
        self.assertIn("Журнал операций не записан: UnicodeDecodeError.", err.getvalue())

    def test_switched_off_journal_writes_nothing_but_the_revision_is_still_tracked(self) -> None:
        operation = self.begin("--resume", enabled=False)
        revision = operation.revision()
        self.assertIsNotNone(revision)
        operation.site_applied(revision)
        operation.finish("ok")
        self.assertFalse((self.state / "journal.jsonl").exists())
        self.assertFalse((self.state / "history").exists())
        self.assertEqual(cascade_state.applied_revision(self.state)["id"], revision["id"])

    def test_a_journal_that_cannot_be_written_does_not_stop_the_operation(self) -> None:
        operation = self.begin("--resume")
        err = io.StringIO()
        with mock.patch.object(cascade_state, "append_journal", side_effect=PermissionError("нет прав")), \
                mock.patch.object(cascade_state, "remember_applied", side_effect=OSError("диск")), \
                mock.patch.object(sys, "stderr", err):
            operation.site_applied(self.revision())
            operation.finish("ok")
        self.assertIn("Журнал операций не записан: PermissionError.", err.getvalue())
        self.assertIn("Ревизия каскада не запомнена на контроллере: OSError.", err.getvalue())

    def recorded(self, action) -> dict:
        operation = cascade_state.Operation()
        with mock.patch.object(cascade_state, "OPERATION", operation):
            def main() -> None:
                operation.begin(["--resume"], self.repo, self.production, self.state)
                action()

            try:
                cascade_state.run_recorded(main)
            except BaseException as error:  # noqa: BLE001 - исход проверяется ниже
                self.raised = error
            else:
                self.raised = None
        return cascade_state.read_journal(self.state)[-1]

    def test_outcome_is_taken_from_the_way_the_installer_ends(self) -> None:
        self.assertEqual(self.recorded(lambda: None)["outcome"], "ok")
        self.assertIsNone(self.raised)

        def stop(code: object):
            def action() -> None:
                raise SystemExit(code)
            return action

        self.assertEqual(self.recorded(stop(0))["outcome"], "ok")
        self.assertEqual(self.recorded(stop(None))["outcome"], "ok")
        failed = self.recorded(stop("Сохранённый управляющий SSH-канал недоступен:\n  - exit"))
        self.assertEqual((failed["outcome"], failed["message"]),
                         ("failed", "Сохранённый управляющий SSH-канал недоступен:"))
        self.assertIsInstance(self.raised, SystemExit)
        self.assertEqual(self.recorded(stop(3))["outcome"], "failed")

        def interrupt() -> None:
            raise KeyboardInterrupt

        self.assertEqual(self.recorded(interrupt)["outcome"], "interrupted")
        self.assertIsInstance(self.raised, KeyboardInterrupt)

        def crash() -> None:
            raise RuntimeError("секрет в тексте ошибки")

        crashed = self.recorded(crash)
        # В журнал идёт только вид ошибки: её текст может содержать что угодно.
        self.assertEqual((crashed["outcome"], crashed["message"]), ("failed", "RuntimeError"))
        self.assertIsInstance(self.raised, RuntimeError)

    def test_run_without_an_operation_writes_nothing(self) -> None:
        with mock.patch.object(cascade_state, "OPERATION", cascade_state.Operation()):
            cascade_state.run_recorded(lambda: None)
        self.assertEqual(cascade_state.read_journal(self.state), [])

    def test_journal_text_names_the_revision_history_and_operations(self) -> None:
        self.assertEqual(cascade_state.journal_lines(self.state)[0],
                         "Ревизия каскада: ещё не записана - её запишет первый полный deploy.")
        operation = self.begin("--resume", "--enable-exit-warp")
        revision = operation.revision()
        self.now += 125
        operation.site_applied(revision)
        operation.finish("ok")
        failing = self.begin("--resume", "--update-xray")
        failing.note("откат Xray-core на FRONT выполнен")
        failing.finish("failed", "Обновление не прошло проверку")
        unfinished = self.begin("--resume")
        del unfinished
        text = "\n".join(cascade_state.journal_lines(self.state))
        self.assertIn(f"Ревизия каскада: {revision['id']} · версия 3.12.1 · применена 2027-01-15 08:02:05 UTC", text)
        self.assertIn("Копий inventory в истории: 1", text)
        self.assertIn(f"выполнено · 2 мин 5 с · ревизия нет -> {revision['id']}", text)
        self.assertIn("      --resume --enable-exit-warp", text)
        self.assertIn("ОТКАЗ · 0 мин 0 с", text)
        self.assertIn("      причина: Обновление не прошло проверку", text)
        self.assertIn("      откат Xray-core на FRONT выполнен", text)
        self.assertIn("не завершено", text)
        self.assertEqual(cascade_state.journal_lines(self.state, limit=1)[-2:],
                         [text.splitlines()[-2], text.splitlines()[-1]])


class InstallerWiringTests(unittest.TestCase):
    def test_site_playbook_gets_the_revision_and_the_controller_remembers_it(self) -> None:
        body = INSTALLER[INSTALLER.index("def ansible(\n"):INSTALLER.index("def operation_journal_enabled(")]
        self.assertIn('revision = cascade_state.OPERATION.revision() if playbook == "playbooks/site.yml" else None', body)
        self.assertIn("cascade_state.extra_vars(revision, cascade_state.OPERATION.run)", body)
        # Запомнить ревизию можно только после успешного конца site.yml.
        self.assertLess(body.index("run_playbook(argv"), body.index("cascade_state.OPERATION.site_applied(revision)"))

    def test_operation_is_recorded_for_changing_runs_only(self) -> None:
        self.assertIn("        not read_only and not args.controller_backup and not args.restore_entry\n"
                      "        and not (lock_only and deploy_busy)\n", INSTALLER)
        # Восстановление ENTRY заменяет каталог состояния вместе с журналом:
        # запись о начале пишется после него.
        restore = INSTALLER.index("        restore_entry(repo, production, vault_password, args.restore_entry")
        self.assertEqual(INSTALLER.count("cascade_state.OPERATION.begin("), 2)
        self.assertLess(restore, INSTALLER.rindex("cascade_state.OPERATION.begin("))
        self.assertTrue(INSTALLER.rstrip().endswith('if __name__ == "__main__":\n    cascade_state.run_recorded(main)'))
        # --journal только читает и выполняется отдельно, до блокировки deploy.
        journal = INSTALLER[INSTALLER.index("    if args.journal:"):]
        journal = journal[:journal.index("    update_flags = [")]
        self.assertIn('parser.error("--journal выполняется отдельно: kalimera-deploy --journal")', journal)
        self.assertIn("return", journal)
        self.assertLess(INSTALLER.index("    if args.journal:"), INSTALLER.index("SESSION.acquire(sys.argv[1:])"))

    def test_gateway_menu_and_catalogue_offer_the_journal(self) -> None:
        gateway = screen.GATEWAY.read_text(encoding="utf-8")
        self.assertIn("            '--journal') ;;", gateway)
        menu = (ROOT / "roles/terminal/files/kalimera-menu.py").read_text(encoding="utf-8")
        self.assertIn('"kalimera-deploy --journal"', menu)
        self.assertIn("kalimera-deploy --journal", screen.Server("entry").names())
        self.assertNotIn("kalimera-deploy --journal", screen.Server("exit").names())


class PlaybookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plays = yaml.safe_load(SITE.read_text(encoding="utf-8"))

    def tasks(self, play: dict) -> list[dict]:
        return [task for task in play.get("tasks", []) if isinstance(task, dict)]

    def test_attempt_is_marked_first_and_the_applied_revision_last(self) -> None:
        plays = [play for play in self.plays if "hosts" in play]
        first, last = self.tasks(plays[0]), self.tasks(plays[-1])
        names = [task["name"] for task in first]
        self.assertIn("Отметка начатого применения ревизии конфигурации", names)
        # Отметка «начато» стоит до первого изменения состояния серверов.
        self.assertLess(names.index("Отметка начатого применения ревизии конфигурации"),
                        names.index("Проверка системного DNS до изменения состояния серверов"))
        closing = [task["name"] for task in last]
        self.assertEqual(closing[-3:], ["Отметка применённой ревизии конфигурации",
                                        "Снятие отметки начатого применения ревизии",
                                        "Снятие отметки идущего deploy"])
        for play_tasks in (first, last):
            for task in play_tasks:
                if "ревизи" not in task["name"]:
                    continue
                conditions = task["when"]
                # Ручной запуск ansible-playbook без установщика отметок не трогает.
                self.assertIn("kalimera_revision_id is defined", conditions)
                self.assertIn("awg_node_role | default('') in ['entry', 'exit', 'front']", conditions)
        for other in plays[1:-1]:
            for task in self.tasks(other):
                self.assertNotIn("revision", json.dumps(task, ensure_ascii=False))

    def render_mark(self, **overrides: object) -> dict:
        values = {"kalimera_revision_id": "0123456789ab", "kalimera_revision_version": "3.12.1",
                  "kalimera_revision_commit": "abc123abc123", "kalimera_revision_run": "20270115T080000Z-a1b2c3",
                  "kalimera_revision_time": "2027-01-15T08:00:00Z"}
        values.update(overrides)
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["regex_replace"] = lambda value, pattern, replacement: re.sub(pattern, replacement, value)
        environment.filters["to_json"] = lambda value: json.dumps(value)
        template = (ROOT / "playbooks/tasks/revision-mark.json.j2").read_text(encoding="utf-8")
        return json.loads(environment.from_string(template).render(**values))

    def test_mark_is_json_and_cannot_be_broken_by_a_strange_value(self) -> None:
        self.assertEqual(self.render_mark(), {
            "schema": 1, "id": "0123456789ab", "version": "3.12.1", "commit": "abc123abc123",
            "run": "20270115T080000Z-a1b2c3", "time": "2027-01-15T08:00:00Z"})
        odd = self.render_mark(kalimera_revision_id='01"23\n}', kalimera_revision_version='3.12 "x"',
                               kalimera_revision_time="2027-01-15 08:00 UTC; rm")
        self.assertEqual((odd["id"], odd["version"], odd["time"]), ("0123", "3.12x", "2027-01-1508:00T"))


def render_bash(template: Path, **values: object) -> str:
    """Шаблон bash с переменными по умолчанию: неизвестная переменная - пустая строка."""
    environment = jinja2.Environment(trim_blocks=True, keep_trailing_newline=True)
    environment.filters["quote"] = lambda value: "'" + str(value).replace("'", "'\\''") + "'"
    environment.filters["bool"] = lambda value: str(value).strip().lower() in {"true", "yes", "on", "1"}
    environment.filters["regex_replace"] = lambda value, pattern, replacement: re.sub(pattern, replacement, str(value))
    return environment.from_string(template.read_text(encoding="utf-8")).render(**values)


@unittest.skipUnless(os.access(BASH, os.X_OK), "нет bash")
class ReportRowTests(unittest.TestCase):
    """Строка отчёта сервера о ревизии: настоящий bash на функции из шаблона."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.applied = self.root / "revision.json"
        self.attempt = self.root / "revision-attempt.json"
        self.marker = self.root / "deploy.active"
        source = render_bash(REPORT, kalimera_revision_path=str(self.applied),
                             kalimera_revision_attempt_path=str(self.attempt),
                             kalimera_deploy_marker_path=str(self.marker), awg_node_role="exit")
        self.script = self.root / "report.sh"
        self.script.write_text(source, encoding="utf-8")

    def mark(self, path: Path, identity: str, when: str = "2027-01-15T08:00:00Z") -> None:
        path.write_text(json.dumps({"schema": 1, "id": identity, "version": "3.12.1", "commit": "abc123abc123",
                                    "run": "r", "time": when}) + "\n", encoding="utf-8")

    def row(self) -> list[str]:
        result = subprocess.run([BASH, "-c", f'source "{self.script}"; check_revision'],
                                capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 1)
        return lines[0].split("\t")

    def test_applied_revision_leads_the_value(self) -> None:
        self.mark(self.applied, "0123456789ab")
        fields = self.row()
        self.assertEqual(fields[:4], ["EXIT", "OK", "ревизия конфигурации",
                                      "0123456789ab · версия 3.12.1 · применена 2027-01-15T08:00:00Z"])
        self.assertEqual(len(fields), 6)

    def test_server_without_a_mark_says_so(self) -> None:
        self.assertEqual(self.row()[1:4], ["OK", "ревизия конфигурации", "нет: её запишет kalimera-deploy --resume"])
        self.applied.write_text('{"id": "не ревизия"}\n', encoding="utf-8")
        self.assertEqual(self.row()[3], "нет: её запишет kalimera-deploy --resume")

    def test_unfinished_apply_is_a_warning_unless_a_deploy_is_running(self) -> None:
        self.mark(self.applied, "0123456789ab")
        self.mark(self.attempt, "ba9876543210", "2027-01-16T09:30:00Z")
        fields = self.row()
        self.assertEqual(fields[1], "WARN")
        self.assertEqual(fields[3], "0123456789ab действует; применение ревизии ba9876543210 начато "
                                    "2027-01-16T09:30:00Z и не завершено")
        self.assertEqual(fields[4], "на ENTRY: kalimera-deploy --resume")
        # Пока deploy идёт, отметка «начато» - обычное дело.
        self.marker.touch()
        self.assertEqual(self.row()[1], "OK")
        # Забытая отметка deploy (процесс контроллера убит) действует три часа,
        # как у самовосстановления, и незавершённое применение не скрывает.
        old = self.marker.stat().st_mtime - 10900
        os.utime(self.marker, (old, old))
        self.assertEqual(self.row()[1], "WARN")
        self.marker.unlink()
        # Та же ревизия в обеих отметках: применение прошло, отметку «начато» не успели убрать.
        self.mark(self.attempt, "0123456789ab")
        self.assertEqual(self.row()[1], "OK")
        # Первое применение не дошло до конца: действующей ревизии ещё нет.
        self.applied.unlink()
        self.mark(self.attempt, "ba9876543210")
        self.assertTrue(self.row()[3].startswith("нет действует; применение ревизии ba9876543210"))


@unittest.skipUnless(os.access(BASH, os.X_OK), "нет bash")
class CascadeCheckTests(unittest.TestCase):
    """Сверка ревизий серверов в cascade-check: настоящий bash на функции из шаблона."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.rows = self.root / "rows.tsv"

    def script(self, front: bool, standby: bool) -> Path:
        """Программа для каскада нужного состава: состав задаётся при установке."""
        values = cascade.cascade_values(self.root)
        values["cascade_check_front_present"] = front
        if standby:
            values.update(cascade_check_standby_present=True, cascade_check_standby_host="192.0.2.40",
                          cascade_check_standby_port=56777)
        path = self.root / f"check-{front}-{standby}.sh"
        path.write_text(cascade.render(CHECK, **values), encoding="utf-8")
        return path

    def compare(self, front: bool = True, standby: bool = True, **marks: str) -> list[str]:
        lines = []
        for segment, value in marks.items():
            lines.append(f"{segment}\tOK\tдругая проверка\tзначение\t\t")
            if value:
                lines.append(f"{segment}\t{'WARN' if 'не завершено' in value else 'OK'}\tревизия конфигурации\t{value}\t\t")
        self.rows.write_text("\n".join(lines) + "\n", encoding="utf-8")
        command = (f'source "{self.script(front, standby)}"; rows_file="{self.rows}"; '
                   'before=$(wc -l <"$rows_file"); revision_rows; tail -n +"$((before + 1))" "$rows_file"')
        result = subprocess.run([BASH, "-c", command], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        return [line.split("\t") for line in result.stdout.splitlines()]

    R1 = "0123456789ab · версия 3.12.1 · применена 2027-01-15T08:00:00Z"
    R2 = "ba9876543210 · версия 3.12.1 · применена 2027-01-16T09:30:00Z"

    def test_all_servers_on_one_revision(self) -> None:
        rows = self.compare(ENTRY=self.R2, EXIT=self.R2, EXIT2=self.R2, FRONT=self.R2)
        self.assertEqual(rows, [["LINK", "OK", "ревизия конфигурации каскада", "все серверы на ревизии ba9876543210",
                                 "", ""]])

    def test_server_that_missed_a_deploy_is_named_with_its_revision(self) -> None:
        rows = self.compare(ENTRY=self.R2, EXIT=self.R2, EXIT2=self.R1, FRONT=self.R2)
        self.assertEqual(rows[0][:4], ["LINK", "WARN", "ревизия конфигурации каскада",
                                       "ENTRY на ревизии ba9876543210, отстают: EXIT резервный - 0123456789ab"])
        self.assertIn("kalimera-deploy --resume", rows[0][4])
        rows = self.compare(ENTRY=self.R2, EXIT=self.R1, EXIT2=self.R2, FRONT="нет: её запишет kalimera-deploy --resume")
        self.assertEqual(rows[0][3], "ENTRY на ревизии ba9876543210, отстают: EXIT - 0123456789ab, FRONT - нет:")

    def test_unfinished_apply_anywhere_is_named_first(self) -> None:
        unfinished = "0123456789ab действует; применение ревизии ba9876543210 начато 2027-01-16T09:30:00Z и не завершено"
        rows = self.compare(ENTRY=self.R2, EXIT=unfinished, EXIT2=self.R1, FRONT=self.R2)
        self.assertEqual(rows[0][1:4], ["WARN", "ревизия конфигурации каскада", "применение не завершено: EXIT"])
        self.assertIn("kalimera-deploy --journal", rows[0][4])
        rows = self.compare(ENTRY=unfinished, EXIT=self.R1, EXIT2=self.R1, FRONT=self.R1)
        self.assertEqual(rows[0][3], "применение не завершено: ENTRY")

    def test_absent_and_silent_servers_are_not_counted(self) -> None:
        # Сервера нет в каскаде - его раздел не сверяется, даже если строка осталась.
        rows = self.compare(front=False, standby=False, ENTRY=self.R2, EXIT=self.R2, EXIT2=self.R1, FRONT=self.R1)
        self.assertEqual(rows[0][3], "все серверы на ревизии ba9876543210")
        # Сервер не ответил или его программа отчёта от прежнего выпуска: строки о
        # ревизии нет, и сказать «все серверы на одной ревизии» нельзя.
        rows = self.compare(ENTRY=self.R2, EXIT=self.R2, EXIT2="", FRONT=self.R2)
        self.assertEqual(rows[0][1:4], ["WARN", "ревизия конфигурации каскада",
                                        "ENTRY на ревизии ba9876543210, не сверены (сервер не ответил или его "
                                        "отчёт без ревизии): EXIT резервный"])
        rows = self.compare(ENTRY=self.R2, EXIT=self.R1, EXIT2="", FRONT="")
        self.assertEqual(rows[0][3], "ENTRY на ревизии ba9876543210, отстают: EXIT - 0123456789ab, не сверены "
                                     "(сервер не ответил или его отчёт без ревизии): EXIT резервный, FRONT")
        # У ENTRY ещё нет отметки (первый deploy после обновления не выполнен): сверять не с чем.
        self.assertEqual(self.compare(ENTRY="нет: её запишет kalimera-deploy --resume", EXIT=self.R1), [])
        self.assertEqual(self.compare(ENTRY="", EXIT=self.R1), [])

    def test_revisions_are_compared_after_every_server_has_reported(self) -> None:
        text = CHECK.read_text(encoding="utf-8")
        main = text[text.index("\nmain() {"):]
        self.assertLess(main.index('collect_remote FRONT "$front_host" "$front_port"'), main.index("    revision_rows\n"))
        self.assertLess(main.index("    revision_rows\n"), main.index('if [[ "$tsv" == true ]]; then'))


class StatusRowTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.server = screen.Server("exit")
        self.ns = self.server.namespace
        self.ns.update(REVISION_FILE=self.root / "revision.json", REVISION_ATTEMPT_FILE=self.root / "attempt.json",
                       DEPLOY_MARKER=str(self.root / "deploy.active"))

    def mark(self, name: str, identity: str, when: str = "2027-01-15T08:00:00Z") -> None:
        (self.root / name).write_text(json.dumps({"schema": 1, "id": identity, "version": "3.12.1", "time": when}),
                                      encoding="utf-8")

    def test_full_screen_shows_the_revision_and_login_only_a_problem(self) -> None:
        self.assertNotIn("Конфигурация", self.server.screen())
        self.mark("revision.json", "0123456789ab")
        self.assertRegex(self.server.screen(),
                         r"Конфигурация +· ревизия 0123456789ab · версия 3\.12\.1 · применена 2027-01-15T08:00:00Z")
        self.assertNotIn("Конфигурация", self.server.screen(login=True))
        self.mark("attempt.json", "ba9876543210", "2027-01-16T09:30:00Z")
        for shown in (self.server.screen(), self.server.screen(login=True)):
            self.assertRegex(shown, r"Конфигурация +! применение ревизии ba9876543210 начато 2027-01-16T09:30:00Z и не")
            self.assertIn("WARN  EXIT: сервер работает, есть замечания", shown)
        # Идёт deploy: отметка «начато» - не замечание.
        marker = self.root / "deploy.active"
        marker.touch()
        self.assertNotIn("Конфигурация", self.server.screen(login=True))
        # Забытая отметка deploy старше трёх часов замечание не скрывает.
        old = marker.stat().st_mtime - 10900
        os.utime(marker, (old, old))
        self.assertIn("и не", self.server.screen(login=True))
        self.assertIn("WARN  EXIT: сервер работает, есть замечания", self.server.screen(login=True))

    def test_broken_mark_never_breaks_the_screen(self) -> None:
        for content in ("", "не JSON", "[1]", '{"id": "../../etc/passwd"}', '{"id": 5}'):
            (self.root / "revision.json").write_text(content, encoding="utf-8")
            self.assertNotIn("Конфигурация", self.server.screen())


if __name__ == "__main__":
    unittest.main()
