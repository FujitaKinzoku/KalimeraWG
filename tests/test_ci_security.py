"""Защита самого CI и проверки безопасности кода.

CI видит весь код и запускает сторонние actions, поэтому он сам - часть того,
что защищается. Здесь закреплено то, что легко потерять незаметной правкой:

- каждый action закреплён полным коммитом, а не тегом, который можно передвинуть;
- токен CI только на чтение и не остаётся в .git/config после checkout;
- сканеры zizmor и bandit ставятся из lock-файла с хешами в отдельное окружение
  и не попадают на серверы вместе с зависимостями deploy;
- каждое подавление bandit называет конкретную проверку;
- Dependabot предлагает новую версию зависимости не сразу после выхода.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
VALIDATE = ROOT / ".github" / "workflows" / "validate.yml"
CI_REQUIREMENTS = ROOT / "requirements-ci.txt"
CI_LOCK = ROOT / "requirements-ci.lock"
SCANNERS = ("bandit", "zizmor")


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def steps() -> list[tuple[Path, dict]]:
    found: list[tuple[Path, dict]] = []
    for path in WORKFLOWS:
        for job in load(path)["jobs"].values():
            found.extend((path, step) for step in job.get("steps", []))
    return found


def step_named(fragment: str) -> dict:
    matches = [step for _path, step in steps() if fragment in str(step.get("name", ""))]
    assert len(matches) == 1, f"ожидался один шаг «{fragment}», найдено {len(matches)}"
    return matches[0]


def locked_packages(text: str) -> dict[str, tuple[str, int]]:
    """Пакеты lock-файла pip-compile: версия и число хешей."""
    packages: dict[str, tuple[str, int]] = {}
    current = ""
    for line in text.splitlines():
        pinned = re.match(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", line)
        if pinned:
            current = pinned.group(1).lower()
            packages[current] = (pinned.group(2), 0)
        elif current and line.strip().startswith("--hash=sha256:"):
            version, hashes = packages[current]
            packages[current] = (version, hashes + 1)
    return packages


class WorkflowTests(unittest.TestCase):
    def test_every_action_is_pinned_to_a_full_commit(self) -> None:
        # Тег action его владелец может передвинуть на другой код; коммит - нет.
        uses = [str(step["uses"]) for _path, step in steps() if step.get("uses")]
        self.assertTrue(uses)
        for value in uses:
            with self.subTest(uses=value):
                self.assertRegex(value, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")

    def test_checkout_does_not_leave_the_token_in_git_config(self) -> None:
        checkouts = [step for _path, step in steps() if str(step.get("uses", "")).startswith("actions/checkout@")]
        self.assertTrue(checkouts)
        for step in checkouts:
            self.assertIs(step["with"]["persist-credentials"], False)

    def test_token_of_every_workflow_is_read_only(self) -> None:
        for path in WORKFLOWS:
            document = load(path)
            with self.subTest(workflow=path.name):
                self.assertEqual(document["permissions"], {"contents": "read"})
                for job in document["jobs"].values():
                    self.assertNotIn("permissions", job)

    def test_scanners_are_installed_with_hashes_into_their_own_environment(self) -> None:
        install = step_named("Установка сканеров безопасности")["run"]
        self.assertIn('python -m venv "$RUNNER_TEMP/ci-tools"', install)
        self.assertIn('"$RUNNER_TEMP/ci-tools/bin/pip" install --require-hashes -r requirements-ci.lock', install)
        # Окружение сканеров не попадает в PATH: иначе следующие шаги пошли бы на его
        # Python без зависимостей проекта.
        workflow = VALIDATE.read_text(encoding="utf-8")
        self.assertNotIn("GITHUB_PATH", workflow)

    def test_zizmor_checks_the_whole_repository_with_online_audits(self) -> None:
        step = step_named("(zizmor)")
        self.assertEqual(step["run"], '"$RUNNER_TEMP/ci-tools/bin/zizmor" --format github .')
        self.assertEqual(step["env"], {"GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}"})

    def test_bandit_fails_on_medium_and_high_findings(self) -> None:
        command = " ".join(step_named("(bandit)")["run"].split())
        self.assertEqual(
            command,
            '"$RUNNER_TEMP/ci-tools/bin/bandit" -q -r scripts roles '
            "--severity-level medium --confidence-level medium",
        )

    def test_scanners_run_before_the_long_checks(self) -> None:
        names = [str(step.get("name", "")) for _path, step in steps()]
        position = {name: index for index, name in enumerate(names)}
        install = next(i for name, i in position.items() if "Установка сканеров" in name)
        for fragment in ("(zizmor)", "(bandit)"):
            scan = next(i for name, i in position.items() if fragment in name)
            self.assertGreater(scan, install)
            self.assertLess(scan, next(i for name, i in position.items() if "Проверка Python-утилит" in name))


class LockTests(unittest.TestCase):
    def test_every_scanner_is_pinned_with_hashes(self) -> None:
        requested = {
            name.lower(): version
            for name, version in re.findall(r"(?m)^([A-Za-z0-9_.-]+)==(\S+)$", CI_REQUIREMENTS.read_text(encoding="utf-8"))
        }
        self.assertEqual(set(requested), set(SCANNERS))
        locked = locked_packages(CI_LOCK.read_text(encoding="utf-8"))
        for name, version in requested.items():
            self.assertEqual(locked[name][0], version)
        # Каждая зависимость сканеров тоже закреплена и проверяется по хешу.
        for name, (version, hashes) in locked.items():
            with self.subTest(package=name):
                self.assertGreater(hashes, 0, f"{name}=={version} без хеша")

    def test_lock_is_tracked_by_git(self) -> None:
        # Все *.lock скрыты в .gitignore; без исключения lock не попал бы в коммит,
        # и CI не смог бы поставить сканеры.
        result = subprocess.run(
            ["git", "check-ignore", "--quiet", "--no-index", str(CI_LOCK.relative_to(ROOT))],
            cwd=ROOT, capture_output=True, check=False,
        )
        if result.returncode == 128:
            self.skipTest("git недоступен")
        self.assertEqual(result.returncode, 1, "requirements-ci.lock скрыт .gitignore")

    def test_scanners_do_not_reach_the_servers(self) -> None:
        # deploy ставит на управляющий компьютер requirements.lock: сканерам там не место.
        deploy = (ROOT / "deploy").read_text(encoding="utf-8")
        self.assertIn("requirements.lock", deploy)
        self.assertNotIn("requirements-ci", deploy)
        controller = (ROOT / "requirements.txt").read_text(encoding="utf-8") + (
            ROOT / "requirements.lock"
        ).read_text(encoding="utf-8")
        for name in SCANNERS:
            self.assertNotRegex(controller, rf"(?mi)^{name}==")


class SuppressionTests(unittest.TestCase):
    def test_every_bandit_suppression_names_its_check(self) -> None:
        # Голый nosec отключает на строке все проверки, включая будущие.
        sources = [
            path
            for folder in ("scripts", "roles")
            for path in (ROOT / folder).rglob("*.py")
            if "__pycache__" not in path.parts
        ]
        self.assertTrue(sources)
        found = 0
        for path in sources:
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if "nosec" not in line:
                    continue
                found += 1
                with self.subTest(place=f"{path.relative_to(ROOT)}:{number}"):
                    self.assertRegex(line, r"#\s*nosec\s+B\d{3}\b")
        self.assertGreater(found, 0)

    def test_downloads_accept_only_https(self) -> None:
        # Подавление B310 у _http_get держится на этой проверке схемы: urllib открыл
        # бы и file:, и ftp:, а адрес бывает взят из ответа сервера или из inventory.
        spec = importlib.util.spec_from_file_location(
            "interactive_deploy_ci_security", ROOT / "scripts" / "lib" / "interactive_deploy.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with mock.patch.object(module.urllib.request, "urlopen") as urlopen:
            for url in ("file:///etc/shadow", "ftp://mirror.example/x", "http://ppa.example/x", "HTTPS://x"):
                with self.subTest(url=url), self.assertRaises(OSError):
                    module._http_get(url)
            urlopen.assert_not_called()
            urlopen.return_value.__enter__.return_value.read.return_value = b"ok"
            self.assertEqual(module._http_get("https://ppa.launchpadcontent.net/x"), b"ok")
            urlopen.assert_called_once()


class DependabotTests(unittest.TestCase):
    def test_new_versions_wait_a_week(self) -> None:
        updates = load(ROOT / ".github" / "dependabot.yml")["updates"]
        self.assertEqual({item["package-ecosystem"] for item in updates}, {"pip", "github-actions"})
        for item in updates:
            with self.subTest(ecosystem=item["package-ecosystem"]):
                self.assertGreaterEqual(item["cooldown"]["default-days"], 7)


if __name__ == "__main__":
    unittest.main()
