"""Переключатель обхода отказов SOAX в установщике и строка «Отказы SOAX» в soax-auto.

--disable-proxy-refusal-fallback записывает false в переменную ENTRY,
--enable-proxy-refusal-fallback убирает эту строку (по умолчанию обход включён
вместе с RU-прокси). Строку soax-auto собирает программа обхода (report).
"""

from __future__ import annotations

import contextlib
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import test_soax_auto as base
from test_standby_exit import deploy

soax = base.soax


class SwitchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="refusal-switch-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        (self.dir / "group_vars").mkdir()
        self.entry = self.dir / "group_vars" / "entry.yml"

    def write(self, document: dict) -> None:
        self.entry.write_text(yaml.safe_dump(document, allow_unicode=True), encoding="utf-8")

    def read(self) -> dict:
        return yaml.safe_load(self.entry.read_text(encoding="utf-8")) or {}

    def switch(self, enabled: bool) -> tuple[bool, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            changed = deploy.set_proxy_refusal_fallback(self.dir, enabled)
        return changed, out.getvalue()

    def test_disable_writes_false_and_enable_removes_the_line(self) -> None:
        self.write({"entry_ru_proxy_enabled": True, "other": 1})
        changed, text = self.switch(False)
        self.assertTrue(changed)
        self.assertIs(self.read()[deploy.PROXY_REFUSAL_FALLBACK_KEY], False)
        self.assertEqual(self.read()["other"], 1)
        changed, text = self.switch(True)
        self.assertTrue(changed)
        self.assertNotIn(deploy.PROXY_REFUSAL_FALLBACK_KEY, self.read())
        self.assertIn("напрямую с ENTRY", text)

    def test_repeated_switch_changes_nothing(self) -> None:
        self.write({"entry_ru_proxy_enabled": True})
        before = self.entry.read_bytes()
        changed, text = self.switch(True)
        self.assertFalse(changed)
        self.assertIn("уже включён", text)
        self.assertEqual(self.entry.read_bytes(), before)
        self.switch(False)
        changed, text = self.switch(False)
        self.assertFalse(changed)
        self.assertIn("уже выключен", text)

    def test_enable_without_the_proxy_is_refused(self) -> None:
        self.write({"entry_ru_proxy_enabled": False, deploy.PROXY_REFUSAL_FALLBACK_KEY: False})
        before = self.entry.read_bytes()
        with self.assertRaises(SystemExit) as caught, contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            deploy.set_proxy_refusal_fallback(self.dir, True)
        self.assertIn("--enable-ru-proxy", str(caught.exception))
        self.assertEqual(self.entry.read_bytes(), before)

    def test_disable_without_the_proxy_is_allowed(self) -> None:
        self.write({"entry_ru_proxy_enabled": False})
        changed, _text = self.switch(False)
        self.assertTrue(changed)
        self.assertIs(self.read()[deploy.PROXY_REFUSAL_FALLBACK_KEY], False)

    def test_missing_inventory_is_refused(self) -> None:
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            deploy.set_proxy_refusal_fallback(self.dir / "absent", False)


class RowTests(base.SoaxCase):
    def program(self, body: str) -> Path:
        path = self.dir / "kalimera-proxy-refusals"
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def row(self, command: Path | None) -> tuple[str, str, str] | None:
        cfg = self.config(refusals_command=str(command) if command else "")
        return soax.refusals_row(cfg)

    def test_no_program_gives_no_row(self) -> None:
        self.assertIsNone(self.row(None))
        self.assertIsNone(self.row(self.dir / "absent"))

    @unittest.skipIf(os.name == "nt", "нужен исполняемый shell-скрипт")
    def test_report_line_becomes_the_row(self) -> None:
        program = self.program("printf 'OK\\037отказы SOAX: 2 сайта напрямую\\037gosuslugi.example.org\\037\\n'\n")
        self.assertEqual(self.row(program),
                         ("Отказы SOAX", "2 сайта напрямую; подробно: ru-proxy refused", ""))

    @unittest.skipIf(os.name == "nt", "нужен исполняемый shell-скрипт")
    def test_warning_keeps_its_tone_and_hint(self) -> None:
        program = self.program("printf 'WARN\\037отказы SOAX: поток журнала sing-box недоступен\\037\\037ru-proxy refused\\n'\n")
        label, text, tone = self.row(program)
        self.assertEqual((label, tone), ("Отказы SOAX", "WARN"))
        self.assertIn("поток журнала sing-box недоступен; подробно: ru-proxy refused; ru-proxy refused", text)

    @unittest.skipIf(os.name == "nt", "нужен исполняемый shell-скрипт")
    def test_unreadable_report_is_a_warning(self) -> None:
        for body in ("exit 3\n", "printf 'мусор\\n'\n", "printf 'FAIL\\037x\\037y\\n'\n"):
            with self.subTest(body=body):
                self.assertEqual(self.row(self.program(body)),
                                 ("Отказы SOAX", "состояние не прочитано: ru-proxy refused", "WARN"))

    @unittest.skipIf(os.name == "nt", "нужен исполняемый shell-скрипт")
    def test_empty_trailing_fields_are_kept(self) -> None:
        # US (\x1f) Python считает пробелом: strip() срезал пустые поля, и строка
        # с пустыми третьим и четвёртым полями читалась как «не прочитано».
        program = self.program("printf 'OK\\037отказы SOAX: нет\\037\\037\\n'\n")
        self.assertEqual(self.row(program), ("Отказы SOAX", "нет; подробно: ru-proxy refused", ""))

    @unittest.skipIf(os.name == "nt", "нужен исполняемый shell-скрипт")
    def test_row_is_shown_in_the_status(self) -> None:
        program = self.program("printf 'OK\\037отказы SOAX: 1 сайт напрямую\\037\\037\\n'\n")
        cfg = self.config(refusals_command=str(program))
        with mock.patch.object(soax, "run_command", wraps=soax.run_command) as runner:
            rows = soax.state_rows(cfg, {}, 1_800_000_000)
        self.assertIn(("Отказы SOAX", "1 сайт напрямую; подробно: ru-proxy refused", ""), rows)
        runner.assert_any_call([str(program), "report"])


if __name__ == "__main__":
    unittest.main()
