"""Что server-audit советует, когда опись управляемых файлов не сходится.

Deploy заменяет управляемые файлы по ходу работы, а их опись обновляет в конце.
Пока он идёт и после того, как он оборвался, проверка целостности не проходит на
каждом сервере, и совет «управляемые файлы изменены вне KalimeraWG» для этого
состояния неверен: на рабочем каскаде так выглядело обновление, не дошедшее до
конца. Функции взяты из шаблона server-audit как записаны.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
AUDIT = ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2"
BASH = shutil.which("bash")
LABEL = "целостность управляемых файлов подтверждена"


def function(name: str) -> str:
    """Текст функции bash из шаблона: от её имени до закрывающей скобки в начале строки."""
    found = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", AUDIT.read_text(encoding="utf-8"), re.M | re.S)
    assert found, name
    return found.group(0)


@unittest.skipUnless(BASH and os.name != "nt", "нужен bash")
class IntegrityHintTests(unittest.TestCase):
    def hint(self, marker_age: float | None, attempt: bool) -> str:
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            marker = directory / "deploy.active"
            mark = directory / "revision-attempt.json"
            if marker_age is not None:
                marker.write_text("", encoding="utf-8")
                moment = time.time() - marker_age
                os.utime(marker, (moment, moment))
            if attempt:
                mark.write_text('{"id": "0123456789ab"}\n', encoding="utf-8")
            script = directory / "hint.sh"
            script.write_text(
                "set -Eeuo pipefail\n"
                f"readonly deploy_marker='{marker}'\n"
                f"readonly revision_attempt='{mark}'\n"
                "swap_hint=''\n"
                + function("deploy_in_progress") + function("audit_hint")
                + f"audit_hint '{LABEL}'\n",
                encoding="utf-8",
            )
            result = subprocess.run(  # noqa: S603
                [BASH, str(script)], capture_output=True, text=True, timeout=30, check=False
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.strip()

    def test_running_deploy_is_named_instead_of_an_outside_change(self) -> None:
        for attempt in (True, False):
            with self.subTest(attempt=attempt):
                hint = self.hint(marker_age=60, attempt=attempt)
                self.assertIn("идёт kalimera-deploy", hint)
                self.assertIn("kalimera-deploy --attach", hint)
                self.assertIn("kalimera-deploy --resume", hint)
                self.assertNotIn("вне KalimeraWG", hint)

    def test_unfinished_deploy_is_named_after_its_marker_is_gone(self) -> None:
        # Отметку идущего deploy снимает и неудавшийся запуск; забытая перестаёт
        # действовать через три часа. Отметка начатого применения остаётся.
        for marker_age in (None, 4 * 3600):
            with self.subTest(marker_age=marker_age):
                hint = self.hint(marker_age=marker_age, attempt=True)
                self.assertIn("не дошёл до конца", hint)
                self.assertIn("kalimera-deploy --resume", hint)
                self.assertNotIn("вне KalimeraWG", hint)
                self.assertNotIn("--attach", hint)

    def test_change_outside_a_deploy_keeps_the_warning(self) -> None:
        for marker_age in (None, 4 * 3600):
            with self.subTest(marker_age=marker_age):
                hint = self.hint(marker_age=marker_age, attempt=False)
                self.assertIn("изменены вне KalimeraWG", hint)
                self.assertIn("проверьте сервер", hint)


if __name__ == "__main__":
    unittest.main()
