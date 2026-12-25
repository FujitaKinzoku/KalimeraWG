"""Самый быстрый путь в ролях и установщике.

Настройки переключателя, файл пути для маршрута после перезагрузки в службе
маршрутизации, awg-health и awg-self-heal, команда установщика
--enable-fastest-path и шлюз команд ограниченного администратора.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from test_cold_standby import RoleTests
from test_standby_exit import STANDBY, InstallerCase, deploy, selector

ROOT = Path(__file__).parents[1]
ROUTING = ROOT / "roles" / "entry_routing" / "templates" / "awg-entry-routing.sh.j2"
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
SELF_HEAL = ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
SELECTOR_ROLE = ROOT / "roles" / "entry_exit_path"


class ConfigTests(RoleTests):
    """Ключи самого быстрого пути в настройках переключателя."""

    def test_keys_appear_only_when_the_mode_is_on(self) -> None:
        document = self.render()
        # Ключи скорости и правила задержки в выборе есть всегда: действуют они только
        # в режиме (test_fastest_speed, test_fastest_latency).
        always = ("fastest_speed", "fastest_choice_latency")
        self.assertFalse(
            [key for key in document if key.startswith("fastest") and not key.startswith(always)]
        )
        self.assertFalse(selector.Config(document).fastest_default)
        document = self.render(entry_exit_path_fastest=True)
        self.assertIs(document["fastest"], True)
        cfg = selector.Config(document)
        self.assertTrue(cfg.fastest_default)
        self.assertEqual(cfg.problems, [])
        self.assertEqual(cfg.fast, selector.FASTEST_DEFAULTS)

    def test_role_defaults_are_the_program_defaults(self) -> None:
        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertIs(defaults["entry_exit_path_fastest"], False)
        for key, value in selector.FASTEST_DEFAULTS.items():
            with self.subTest(key=key):
                self.assertEqual(defaults[f"entry_exit_path_fastest_{key}"], value)

    def test_changed_thresholds_reach_the_program(self) -> None:
        document = self.render(
            entry_exit_path_fastest=True, entry_exit_path_fastest_better_ms=35,
            entry_exit_path_fastest_confirm_seconds=240,
        )
        cfg = selector.Config(document)
        self.assertEqual((cfg.fast["better_ms"], cfg.fast["confirm_seconds"]), (35, 240))


class BootFileTests(unittest.TestCase):
    """После перезагрузки маршрут ставится в туннель, который переключатель записал заранее."""

    def choose(self, files: dict[str, str]) -> str:
        template = ROUTING.read_text(encoding="utf-8")
        start = template.index("active_exit_if() {")
        function = template[start:template.index("\n}\n", start) + 3]
        self.assertNotIn("{{", function)
        with tempfile.TemporaryDirectory() as directory:
            for name, value in files.items():
                (Path(directory) / name).write_text(value + "\n", encoding="utf-8")
            script = (
                "set -Eeuo pipefail\n"
                "EXIT_IF=awg3\n"
                "EXIT_IFS=(awg3 awg4)\n"
                f"EXIT_PATH_ACTIVE_FILE={directory}/active\n"
                f"EXIT_PATH_PREFER_FILE={directory}/prefer\n"
                f"EXIT_PATH_BOOT_FILE={directory}/boot\n"
                "ip() { return 0; }\n"
                f"{function}\n"
                "active_exit_if\n"
            )
            result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_boot_file_wins_over_the_preference(self) -> None:
        # Самый быстрый путь: трафик последним нёс резервный, выбор - auto.
        self.assertEqual(self.choose({"boot": "awg4", "prefer": "auto"}), "awg4")
        self.assertEqual(self.choose({"boot": "awg3", "prefer": "standby"}), "awg3")

    def test_selector_choice_still_wins(self) -> None:
        self.assertEqual(self.choose({"active": "awg3", "boot": "awg4"}), "awg3")

    def test_unknown_tunnel_in_the_file_falls_back_to_the_primary(self) -> None:
        self.assertEqual(self.choose({"boot": "eth0"}), "awg3")

    def test_without_the_file_the_preference_decides_as_before(self) -> None:
        self.assertEqual(self.choose({"prefer": "standby"}), "awg4")
        self.assertEqual(self.choose({}), "awg3")

    def test_health_and_self_heal_read_the_same_file(self) -> None:
        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(defaults["entry_exit_path_boot_file"], "{{ entry_exit_path_mode_file | dirname }}/boot")
        expected = "entry_exit_path_boot_file | default('/var/lib/kalimera-exit-path/boot')"
        self.assertIn(expected, ROUTING.read_text(encoding="utf-8"))
        for path in (HEALTH, SELF_HEAL):
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIn(expected, text)
                # Файл читается раньше прежнего выбора, но после действующего пути
                # (в службе маршрутизации порядок проверяют тесты выше).
                self.assertLess(text.index("/run/kalimera-exit-path/active"), text.index(expected))
                self.assertLess(text.index(expected), text.rindex("/var/lib/kalimera-exit-path/prefer"))

    def test_selector_writes_the_file_the_templates_read(self) -> None:
        defaults = yaml.safe_load((SELECTOR_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        mode = Path(defaults["entry_exit_path_mode_file"])
        cfg = selector.Config(
            {
                "paths": [
                    {"name": "primary", "interface": "awg3", "tunnel_address": "10.77.0.2"},
                    {"name": "standby", "interface": "awg4", "tunnel_address": "10.78.0.2"},
                ],
                "probe_targets": [["192.0.2.1", 443]], "probe_quorum": 1, "probe_timeout_seconds": 1,
                "fail_threshold": 3, "failback_seconds": 900, "table": 100,
                "state_dir": "/run/kalimera-exit-path", "mode_file": str(mode),
            }
        )
        self.assertEqual(cfg.boot_file, Path("/var/lib/kalimera-exit-path/boot"))
        self.assertEqual(cfg.last_file, Path("/var/lib/kalimera-exit-path/last"))
        tasks = (SELECTOR_ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        for name in ("last", "boot"):
            self.assertIn(f'"{{{{ entry_exit_path_mode_file | dirname }}}}/{name}"', tasks)


class InstallerTests(InstallerCase):
    def entry_vars(self) -> dict:
        return deploy.load_yaml(self.entry_path)

    def test_mode_needs_a_standby_exit(self) -> None:
        with self.assertRaises(SystemExit), mock.patch("builtins.print"):
            deploy.set_fastest_path(self.production, True)
        self.assertNotIn(deploy.FASTEST_PATH_KEY, self.entry_vars())

    def test_enable_and_disable_write_one_variable(self) -> None:
        self.enable()
        with mock.patch("builtins.print"):
            self.assertTrue(deploy.set_fastest_path(self.production, True))
            self.assertFalse(deploy.set_fastest_path(self.production, True))
        self.assertIs(self.entry_vars()[deploy.FASTEST_PATH_KEY], True)
        with mock.patch("builtins.print"):
            self.assertTrue(deploy.set_fastest_path(self.production, False))
        self.assertNotIn(deploy.FASTEST_PATH_KEY, self.entry_vars())

    def test_mode_leaves_with_the_standby_exit(self) -> None:
        self.enable()
        with mock.patch("builtins.print"):
            deploy.set_fastest_path(self.production, True)
        self.assertTrue(self.disable())
        self.assertNotIn(deploy.FASTEST_PATH_KEY, self.entry_vars())

    def test_command_is_a_feature_switch_that_needs_the_standby(self) -> None:
        flags = [switch.flag for switch in deploy.FEATURE_SWITCHES]
        self.assertIn("--enable-fastest-path", flags)
        self.assertIn("--disable-fastest-path", flags)
        self.assertLess(flags.index("--enable-standby-exit"), flags.index("--enable-fastest-path"))
        self.assertLess(flags.index("--disable-fastest-path"), flags.index("--disable-standby-exit"))
        self.assertIn("fastest-path", deploy.FEATURES_NEEDING_STANDBY_EXIT)
        self.assertEqual(deploy.FEATURE_TITLES["fastest-path"], "выбор самого быстрого пути")

    def test_gateway_lets_the_owner_switch_the_mode(self) -> None:
        text = GATEWAY.read_text(encoding="utf-8")
        self.assertIn("'--resume --enable-fastest-path'|'--resume --disable-fastest-path'|", text)
        self.assertIn("--enable-fastest-path, --disable-fastest-path,", text)
        self.assertIn("|--enable-fastest-path|--disable-fastest-path|", text)
        self.assertIn("prefer ПУТЬ|auto", text)


if __name__ == "__main__":
    unittest.main()
