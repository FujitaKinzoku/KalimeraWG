"""Автонастройка SOAX зарегистрирована в проверках сервера, как exit-warp и reverse-probe.

awg-health проверяет только то, что установлено на ENTRY: таймер включён и
работает, программа и настройки на месте. Состояние SOAX (сессия, узлы, API) в
строгую проверку не входит: deploy требует awg-health --strict, а отказ SOAX
сторож RU-прокси сам обходит прямым выходом с ENTRY. self-heal включает таймер и
повторяет неудачную проверку; список целостности знает программу, настройки и
модули; server-audit требует права 0600 у файла ключа API.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
SELF_HEAL = ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2"
INTEGRITY = ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2"
AUDIT = ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2"
DEFAULTS = ROOT / "roles" / "entry_soax_auto" / "defaults" / "main.yml"
BASH = shutil.which("bash")
GUARD = "{% if (entry_soax_auto_enabled | default(false) | bool) and (entry_ru_proxy_enabled | default(false) | bool) %}"
LABELS = ("таймер автонастройки SOAX", "программа и настройки автонастройки SOAX установлены")


def environment() -> jinja2.Environment:
    env = jinja2.Environment(trim_blocks=True, keep_trailing_newline=True)  # noqa: S701
    env.filters["quote"] = lambda value: shlex.quote(str(value))
    env.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
    return env


def health_block() -> str:
    text = HEALTH.read_text(encoding="utf-8")
    start = text.index("# Автонастройка SOAX: здесь проверяется только то, что установлено")
    guard = text.rindex("{% if ", 0, start)
    return text[guard:text.index("{% endif %}", start) + len("{% endif %}")]


class HealthTests(unittest.TestCase):
    def test_block_is_guarded_and_stands_in_the_entry_branch(self) -> None:
        text = HEALTH.read_text(encoding="utf-8")
        block = health_block()
        self.assertTrue(block.startswith(GUARD + "\n"), block[:200])
        start = text.index(block)
        self.assertLess(text.index("{% if awg_node_role == 'entry' %}"), start)
        self.assertLess(start, text.index("{% elif awg_node_role == 'exit' %}"))
        self.assertEqual(
            re.findall(r"^check '([^']+)' (\S+)$", block, flags=re.MULTILINE),
            [(LABELS[0], "soax_auto_timer_ready"), (LABELS[1], "soax_auto_files_present")],
        )

    def test_block_checks_only_what_is_installed(self) -> None:
        # Никакого состояния SOAX: ни API, ни сессии, ни сторожа прокси, ни ключа.
        code = "\n".join(line for line in health_block().splitlines() if not line.lstrip().startswith("#"))
        for outside in ("soax-auto status", "state.json", "failure.count", "api.platform", "curl", "api-key",
                        "secret", "awg-ru-proxy-watch", "check_minor", "proxy.soax.com"):
            self.assertNotIn(outside, code)

    def test_hints_name_the_timer_and_the_deploy(self) -> None:
        text = HEALTH.read_text(encoding="utf-8")
        hints = text[text.index("health_hint() {"):text.index("*'завершилась с ошибкой'*)")]
        self.assertIn(
            f"        '{LABELS[0]}')\n            hint='sudo systemctl enable --now "
            "{{ entry_soax_auto_timer_name | default(\"kalimera-soax-auto.timer\") }}; если не помогло - "
            "kalimera-deploy --resume' ;;",
            hints,
        )
        self.assertIn(f"        '{LABELS[1]}')\n            hint='kalimera-deploy --resume", hints)

    def test_defaults_used_here_match_the_role(self) -> None:
        defaults = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
        sources = "".join(path.read_text(encoding="utf-8") for path in (HEALTH, SELF_HEAL, INTEGRITY, AUDIT))
        found = re.findall(r"(entry_soax_auto_[a-z_]+) \| default\('([^']+)'\)", sources)
        found += re.findall(r'(entry_soax_auto_[a-z_]+) \| default\("([^"]+)"\)', sources)
        self.assertGreaterEqual(len(found), 10)
        for name, literal in found:
            with self.subTest(name=name):
                self.assertEqual(str(defaults[name]), literal)
        self.assertEqual(defaults["entry_soax_auto_key_path"], "{{ entry_soax_auto_secret_dir }}/api-key")
        self.assertEqual(defaults["entry_soax_auto_secret_dir"], "/etc/kalimera-soax")


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class HealthBehaviourTests(unittest.TestCase):
    """Функции проверки работают с подставным systemctl и настоящими файлами."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.state = self.root / "state"
        self.state.mkdir()
        systemctl = self.bin / "systemctl"
        systemctl.write_text(
            "#!/usr/bin/env bash\n"
            f"printf '%s\\n' \"$*\" >>{shlex.quote(str(self.root / 'calls.log'))}\n"
            f"state={shlex.quote(str(self.state))}\n"
            'case "$1" in\n'
            '    is-enabled) [[ -e "$state/enabled" ]] ;;\n'
            '    is-active) [[ -e "$state/active" ]] ;;\n'
            "    *) exit 0 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        systemctl.chmod(0o755)
        self.program = self.root / "kalimera-soax-auto"
        self.config_dir = self.root / "config"

    def render(self, **variables: object) -> str:
        return environment().from_string(health_block()).render(
            entry_soax_auto_script_path=str(self.program),
            entry_soax_auto_config_dir=str(self.config_dir),
            **variables,
        )

    def run_checks(self, **variables: object) -> dict[str, str]:
        script = (
            "set -u\n"
            "check() { local label=\"$1\"; shift; if \"$@\"; then echo \"OK\t$label\"; else echo \"FAIL\t$label\"; fi; }\n"
            + self.render(**variables)
        )
        result = subprocess.run(
            [BASH, "-c", script], capture_output=True, text=True, timeout=30,
            env={**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return dict(reversed(line.split("\t", 1)) for line in result.stdout.splitlines())

    def install(self) -> None:
        self.program.write_text("#!/bin/sh\n", encoding="utf-8")
        self.program.chmod(0o755)
        self.config_dir.mkdir(exist_ok=True)
        (self.config_dir / "config.json").write_text("{}\n", encoding="utf-8")
        (self.state / "enabled").touch()
        (self.state / "active").touch()

    def test_installed_timer_and_files_pass(self) -> None:
        self.install()
        rows = self.run_checks(entry_soax_auto_enabled=True, entry_ru_proxy_enabled=True)
        self.assertEqual(rows, {LABELS[0]: "OK", LABELS[1]: "OK"})
        calls = (self.root / "calls.log").read_text(encoding="utf-8").splitlines()
        self.assertEqual(calls, ["is-enabled --quiet kalimera-soax-auto.timer", "is-active --quiet kalimera-soax-auto.timer"])

    def test_stopped_or_disabled_timer_fails(self) -> None:
        self.install()
        (self.state / "active").unlink()
        self.assertEqual(self.run_checks(entry_soax_auto_enabled=True, entry_ru_proxy_enabled=True)[LABELS[0]], "FAIL")
        (self.state / "active").touch()
        (self.state / "enabled").unlink()
        self.assertEqual(self.run_checks(entry_soax_auto_enabled=True, entry_ru_proxy_enabled=True)[LABELS[0]], "FAIL")

    def test_missing_program_or_config_fails(self) -> None:
        self.install()
        (self.config_dir / "config.json").unlink()
        self.assertEqual(self.run_checks(entry_soax_auto_enabled=True, entry_ru_proxy_enabled=True)[LABELS[1]], "FAIL")
        self.install()
        self.program.chmod(0o644)
        self.assertEqual(self.run_checks(entry_soax_auto_enabled=True, entry_ru_proxy_enabled=True)[LABELS[1]], "FAIL")

    def test_nothing_is_checked_while_switched_off(self) -> None:
        for variables in (
            {"entry_soax_auto_enabled": False, "entry_ru_proxy_enabled": True},
            {"entry_soax_auto_enabled": True, "entry_ru_proxy_enabled": False},
            {},
        ):
            with self.subTest(variables=variables):
                self.assertEqual(self.render(**variables).strip(), "")


class SelfHealTableTests(unittest.TestCase):
    def test_labels_unit_and_timer_are_known(self) -> None:
        heal = SELF_HEAL.read_text(encoding="utf-8")
        self.assertIn(f"'{LABELS[0]}')\n            plan_action=timer_soax_auto ;;", heal)
        self.assertIn(f"'{LABELS[1]}')\n            plan_reason=deploy ;;", heal)
        units = heal[heal.index("classify_unit() {"):heal.index("exit_path_uses_standby() {")]
        self.assertRegex(units, r"\n +kalimera-soax-auto\.service\)\n(?: +#[^\n]*\n)* +plan_action=\"unit_rerun:\$1\"")
        order = heal[heal.index("readonly -a action_order=("):heal.index("action_title() {")]
        self.assertIn(" timer_soax_auto ", order)
        self.assertIn("|timer_soax_auto) echo 'включение таймера' ;;", heal)
        action = heal.index("        timer_soax_auto) systemctl enable --now")
        self.assertEqual(heal[heal.rindex("{% if ", 0, action):action].strip(), GUARD)


class IntegrityTests(unittest.TestCase):
    def managed(self, **variables: object) -> list[str]:
        text = environment().from_string(INTEGRITY.read_text(encoding="utf-8")).render(
            awg_managed_integrity_manifest="/var/lib/x/manifest", **variables
        )
        start = text.index("done <<'EOF'\n") + len("done <<'EOF'\n")
        return text[start:text.index("\nEOF\n", start)].splitlines()

    def test_program_config_and_units_are_listed_only_while_active(self) -> None:
        files = self.managed(awg_node_role="entry", entry_soax_auto_enabled=True, entry_ru_proxy_enabled=True)
        for path in ("/usr/local/sbin/kalimera-soax-auto", "/etc/kalimera-soax-auto/config.json",
                     "/etc/systemd/system/kalimera-soax-auto.service", "/etc/systemd/system/kalimera-soax-auto.timer"):
            self.assertIn(path, files)
        # Ключ меняется при каждом --enable-soax-auto: в списке целостности его нет.
        self.assertFalse([path for path in files if "kalimera-soax/" in path or "api-key" in path], files)
        for variables in (
            {"awg_node_role": "entry", "entry_soax_auto_enabled": True, "entry_ru_proxy_enabled": False},
            {"awg_node_role": "entry", "entry_soax_auto_enabled": False, "entry_ru_proxy_enabled": True},
            {"awg_node_role": "exit", "entry_soax_auto_enabled": True, "entry_ru_proxy_enabled": True},
        ):
            with self.subTest(variables=variables):
                self.assertFalse([path for path in self.managed(**variables) if "soax" in path])


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class AuditTests(unittest.TestCase):
    """server-audit требует права 0600 или 0400 у файла ключа API SOAX."""

    def function(self, role: str, key: Path | None = None) -> str:
        text = AUDIT.read_text(encoding="utf-8")
        start = text.index("sensitive_modes_ok() {")
        end = text.index("\n}\n", text.index("done <<'EOF'", start)) + 3
        variables: dict[str, object] = {"awg_node_role": role}
        if key is not None:
            variables["entry_soax_auto_key_path"] = str(key)
        return environment().from_string(text[start:end]).render(**variables)

    def modes_ok(self, role: str, key: Path) -> bool:
        result = subprocess.run(
            [BASH, "-c", self.function(role, key) + "sensitive_modes_ok\n"], capture_output=True, text=True, timeout=30
        )
        return result.returncode == 0

    def test_key_file_must_be_private(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            key = Path(temporary) / "api-key"
            key.write_text("s_live_test\n", encoding="utf-8")
            key.chmod(0o644)
            self.assertFalse(self.modes_ok("entry", key))
            key.chmod(0o600)
            self.assertTrue(self.modes_ok("entry", key))
            # Каталог ключа, перенесённый ссылкой в хранилище секретов, не мешает:
            # права проверяются у самого файла.
            store = Path(temporary) / "store"
            store.mkdir()
            (store / "api-key").write_text("s_live_test\n", encoding="utf-8")
            (store / "api-key").chmod(0o644)
            link = Path(temporary) / "linked"
            link.symlink_to(store)
            self.assertFalse(self.modes_ok("entry", link / "api-key"))
            (store / "api-key").chmod(0o600)
            self.assertTrue(self.modes_ok("entry", link / "api-key"))
            # На EXIT и FRONT этого файла нет и не проверяется.
            key.chmod(0o644)
            self.assertTrue(self.modes_ok("exit", key))

    def test_default_path_is_the_role_key_path(self) -> None:
        text = AUDIT.read_text(encoding="utf-8")
        self.assertIn(
            "{{ entry_soax_auto_key_path | default((entry_soax_auto_secret_dir | default('/etc/kalimera-soax')) ~ '/api-key') }}",
            text,
        )
        self.assertIn("\n/etc/kalimera-soax/api-key\n", self.function("entry"))
        self.assertNotIn("kalimera-soax", self.function("exit"))
        self.assertNotIn("kalimera-soax", self.function("front"))


if __name__ == "__main__":
    unittest.main()
