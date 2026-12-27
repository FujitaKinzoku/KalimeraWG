"""Установка коллекций Ansible: с Galaxy, а при его сбое - те же версии с GitHub.

Сеть тестам не нужна: адрес GitHub git заменяет на каталог теста (url.insteadOf),
а Galaxy - адрес на этой же машине, где никто не слушает.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = "scripts/lib/install-collections.sh"
LOCK = "requirements-collections.lock"
BASH = shutil.which("bash")
GIT = shutil.which("git")
GALAXY = shutil.which("ansible-galaxy")


def lock_rows(text: str) -> list[list[str]]:
    return [line.split() for line in text.splitlines() if line.strip() and not line.startswith("#")]


class LockTests(unittest.TestCase):
    def test_lock_names_the_same_versions_as_requirements(self) -> None:
        wanted = yaml.safe_load((ROOT / "requirements.yml").read_text(encoding="utf-8"))["collections"]
        rows = lock_rows((ROOT / LOCK).read_text(encoding="utf-8"))
        self.assertEqual([row[:2] for row in rows], [[item["name"], str(item["version"])] for item in wanted])
        for row in rows:
            self.assertEqual(len(row), 3, row)
            self.assertRegex(row[2], r"\A[0-9a-f]{40}\Z")

    def test_lock_is_not_hidden_from_git(self) -> None:
        # *.lock скрыты в .gitignore: без исключения файл не попал бы в репозиторий,
        # и запасной источник отказал бы на первой же чистой установке.
        rules = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertGreater(rules.index(f"!{LOCK}"), rules.index("*.lock"))

    def test_deploy_and_ci_install_through_the_script(self) -> None:
        for name in ("deploy", ".github/workflows/validate.yml"):
            with self.subTest(file=name):
                text = (ROOT / name).read_text(encoding="utf-8")
                self.assertIn(SCRIPT, text)
                self.assertIsNone(re.search(r"^[^#\n]*ansible-galaxy\"? collection install", text, re.MULTILINE))


@unittest.skipIf(os.name == "nt" or BASH is None or GIT is None, "нужны bash и git на Linux")
class FallbackTests(unittest.TestCase):
    NAMES = ("stand.first", "stand.second")

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.tree = self.root / "tree"
        (self.tree / "scripts" / "lib").mkdir(parents=True)
        shutil.copy(ROOT / SCRIPT, self.tree / SCRIPT)
        self.temporary = self.root / "tmp"
        self.temporary.mkdir()
        self.calls = self.root / "calls.txt"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.root),
            "TMPDIR": str(self.temporary),
            "CALLS": str(self.calls),
            "KALIMERA_COLLECTIONS_RETRY_SECONDS": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.file://{self.root}/github/.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/ansible-collections/",
        }
        self.commits = {name: self.publish(name) for name in self.NAMES}
        self.write_pins()

    def git(self, folder: Path, *arguments: str) -> str:
        return subprocess.run(  # noqa: S603
            [GIT, "-C", str(folder), "-c", "user.name=stand", "-c", "user.email=stand@example.invalid", *arguments],
            check=True, capture_output=True, text=True, env=self.env, timeout=60,
        ).stdout.strip()

    def publish(self, name: str) -> str:
        """Репозиторий коллекции: нужная версия - не последний коммит ветки."""
        folder = self.root / "github" / name
        folder.mkdir(parents=True)
        self.git(folder, "init", "--quiet")
        namespace, short = name.split(".")
        commits = []
        for version in ("1.2.0", "9.9.9"):
            (folder / "galaxy.yml").write_text(
                f"namespace: {namespace}\nname: {short}\nversion: {version}\nreadme: README.md\n"
                "authors: [stand]\ndependencies: {}\n", encoding="utf-8")
            (folder / "README.md").write_text(f"{name} {version}\n", encoding="utf-8")
            self.git(folder, "add", ".")
            self.git(folder, "commit", "--quiet", "-m", version)
            commits.append(self.git(folder, "rev-parse", "HEAD"))
        return commits[0]

    def write_pins(self) -> None:
        (self.tree / "requirements.yml").write_text(
            "---\ncollections:\n" + "".join(f"  - name: {name}\n    version: 1.2.0\n" for name in self.NAMES),
            encoding="utf-8")
        (self.tree / LOCK).write_text(
            "# пояснение\n\n" + "".join(f"{name} 1.2.0 {self.commits[name]}\n" for name in self.NAMES),
            encoding="utf-8")

    def fake_galaxy(self, network: int = 0, folders: int = 0) -> str:
        """ansible-galaxy стенда: код для установки по requirements.yml и из каталогов."""
        path = self.root / "ansible-galaxy"
        path.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$*" >> "$CALLS"\n'
            f'if [[ "$3" == -r ]]; then exit {network}; fi\n'
            'shift 2; for folder in "$@"; do printf "README %s\\n" "$(cat "$folder/README.md")" >> "$CALLS"; done\n'
            f"exit {folders}\n", encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    def run_script(self, galaxy: str) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(  # noqa: S603
            [BASH, str(self.tree / SCRIPT), galaxy], env=self.env, capture_output=True, text=True,
            timeout=120, check=False)
        # Временный каталог с загруженным убран при любом исходе.
        self.assertEqual(list(self.temporary.glob("tmp.*")), [])
        return result

    def recorded(self) -> list[str]:
        return self.calls.read_text(encoding="utf-8").splitlines()

    def test_working_galaxy_is_the_only_source(self) -> None:
        result = self.run_script(self.fake_galaxy())
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(self.recorded(), [f"collection install -r {self.tree}/requirements.yml"])

    def test_outage_takes_the_pinned_commits(self) -> None:
        result = self.run_script(self.fake_galaxy(network=1))
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.recorded()
        self.assertEqual(len(calls), 4, calls)
        self.assertEqual(calls[2:], ["README stand.first 1.2.0", "README stand.second 1.2.0"])
        self.assertIn("берутся с GitHub", result.stderr)

    def test_failed_install_from_github_is_a_failure(self) -> None:
        self.assertNotEqual(self.run_script(self.fake_galaxy(network=1, folders=7)).returncode, 0)

    def test_missing_commit_stops_before_anything_is_installed(self) -> None:
        self.commits["stand.second"] = "0" * 40
        self.write_pins()
        result = self.run_script(self.fake_galaxy(network=1))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(len(self.recorded()), 1)
        self.assertIn("GitHub не отдал stand.second 1.2.0", result.stderr)

    @unittest.skipIf(GALAXY is None, "нужен ansible-galaxy")
    def test_real_ansible_galaxy_replaces_the_old_version(self) -> None:
        collections = self.root / "collections"
        self.env.update({
            "ANSIBLE_COLLECTIONS_PATH": str(collections),
            "ANSIBLE_GALAXY_SERVER": "http://127.0.0.1:9/",
            "ANSIBLE_LOCAL_TEMP": str(self.root / "ansible-tmp"),
        })
        # Прежняя версия, как на каскаде до обновления: её нужно заменить.
        old = collections / "ansible_collections" / "stand" / "first"
        old.mkdir(parents=True)
        (old / "MANIFEST.json").write_text(json.dumps({
            "collection_info": {"namespace": "stand", "name": "first", "version": "1.0.0", "dependencies": {}},
            "format": 1}), encoding="utf-8")
        (old / "FILES.json").write_text(json.dumps({"files": [], "format": 1}), encoding="utf-8")
        for _ in range(2):  # второй запуск проходит без сети: нужные версии уже стоят
            result = self.run_script(GALAXY)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for name in self.NAMES:
                manifest = collections / "ansible_collections" / name.replace(".", "/") / "MANIFEST.json"
                info = json.loads(manifest.read_text(encoding="utf-8"))["collection_info"]
                self.assertEqual(info["version"], "1.2.0")
        self.assertNotIn("GitHub", result.stderr)


if __name__ == "__main__":
    unittest.main()
