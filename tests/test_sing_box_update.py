"""Обновление sing-box до версии, проверенной в выпуске KalimeraWG.

Версия sing-box закреплена в inventory каскада и раньше менялась только вместе
со всеми профилями (--update-components). Здесь проверяется отдельная команда
--update-sing-box: что она берёт версию из выпуска, не понижает её, откатывается
и что роли ставят закреплённый пакет в обе стороны и переводят работающие
службы на новый бинарник.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
MODULE_PATH = ROOT / "scripts" / "lib" / "interactive_deploy.py"
SPEC = importlib.util.spec_from_file_location("interactive_deploy_sing_box", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

EXAMPLE_ENTRY = ROOT / "inventory" / "example" / "group_vars" / "entry.yml"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
SING_BOX_TASKS = ROOT / "roles" / "sing_box" / "tasks" / "main.yml"
SING_BOX_HANDLERS = ROOT / "roles" / "sing_box" / "handlers" / "main.yml"
TRANSIT_TASKS = ROOT / "roles" / "transit_tls" / "tasks" / "main.yml"
TRANSIT_HANDLERS = ROOT / "roles" / "transit_tls" / "handlers" / "main.yml"
CHECK_PLAYBOOK = ROOT / "tests" / "check-sing-box.yml"
PINNED = "1.14.11"
OLD_PACKAGES = {
    "x86_64": {
        "url": "https://github.com/SagerNet/sing-box/releases/download/v1.13.19/sing-box_1.13.19_linux_amd64.deb",
        "checksum": "sha256:e243c2856d62df33dd2ee588dc3327899a4e4605300c10fa252fdaefeca6c144",
    },
}


def manifest() -> dict:
    return yaml.safe_load(EXAMPLE_ENTRY.read_text(encoding="utf-8"))


class ManifestTests(unittest.TestCase):
    def test_release_pins_one_version_for_both_architectures(self) -> None:
        document = manifest()
        self.assertEqual(document["entry_sing_box_version"], PINNED)
        packages = document["entry_sing_box_packages"]
        self.assertEqual(set(packages), {"x86_64", "aarch64"})
        for architecture, suffix in (("x86_64", "amd64"), ("aarch64", "arm64")):
            self.assertEqual(
                packages[architecture]["url"],
                "https://github.com/SagerNet/sing-box/releases/download/"
                f"v{PINNED}/sing-box_{PINNED}_linux_{suffix}.deb",
            )
            self.assertRegex(packages[architecture]["checksum"], r"^sha256:[0-9a-f]{64}$")
        self.assertNotEqual(packages["x86_64"]["checksum"], packages["aarch64"]["checksum"])
        self.assertEqual(MODULE.sing_box_manifest(ROOT), {
            "entry_sing_box_version": PINNED,
            "entry_sing_box_packages": packages,
        })

    def test_documents_name_the_same_version_and_checksums(self) -> None:
        packages = manifest()["entry_sing_box_packages"]
        upstream = (ROOT / "docs" / "upstream.md").read_text(encoding="utf-8")
        self.assertIn(f"`v{PINNED}`", upstream)
        for package in packages.values():
            self.assertIn(package["checksum"].removeprefix("sha256:"), upstream)
        self.assertIn("--update-sing-box", upstream)
        self.assertIn("--update-sing-box", (ROOT / "docs" / "interactive-deploy.md").read_text(encoding="utf-8"))
        # Комментарий роли и описание транспорта называют закреплённую версию.
        for path in (ROOT / "roles" / "transit_tls" / "defaults" / "main.yml",
                     ROOT / "docs" / "fallback-transport.md"):
            self.assertIn(PINNED, path.read_text(encoding="utf-8"), path.name)

    def test_ci_checks_every_sing_box_config_with_the_pinned_binary(self) -> None:
        playbook = CHECK_PLAYBOOK.read_text(encoding="utf-8")
        # Версия берётся из примера inventory, отдельного литерала в проверке нет.
        self.assertNotRegex(playbook, r"sing-box_\d")
        self.assertIn("entry_sing_box_packages[sing_box_test_architecture].url", playbook)
        for template in ("roles/sing_box/templates/config.json.j2",
                         "roles/front_backend/templates/front-backend.json.j2",
                         "roles/transit_tls/templates/server.json.j2",
                         "roles/transit_tls/templates/client.json.j2"):
            self.assertTrue(
                template in playbook
                or template in (ROOT / "tests" / "tasks" / "render-sing-box-fixture.yml").read_text(encoding="utf-8"),
                template,
            )
        self.assertIn('transit-{{ item }}.json', playbook)


class PendingUpdateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.production = Path(self.directory.name) / "production"
        (self.production / "group_vars").mkdir(parents=True)
        self.entry_path = self.production / "group_vars" / "entry.yml"

    def write(self, version: object = "1.13.19") -> dict:
        document = {
            "entry_awg0_obfuscation": {"jc": 5},
            "entry_ru_proxy_enabled": True,
            "entry_sing_box_packages": OLD_PACKAGES,
        }
        if version is not None:
            document["entry_sing_box_version"] = version
        MODULE.yaml_write(self.entry_path, document)
        return document

    def test_older_pin_is_replaced_by_the_release_version(self) -> None:
        before = self.write()
        pending = MODULE.pending_sing_box_update(ROOT, self.production)
        self.assertIsNotNone(pending)
        self.assertEqual(pending["entry_sing_box_version"], PINNED)
        self.assertEqual(pending["previous_version"], "1.13.19")
        MODULE.apply_sing_box_release(self.production, pending)
        after = MODULE.load_yaml(self.entry_path)
        self.assertEqual(after["entry_sing_box_version"], PINNED)
        self.assertEqual(after["entry_sing_box_packages"], manifest()["entry_sing_box_packages"])
        self.assertNotIn("previous_version", after)
        # Профили и остальные настройки не тронуты: клиентов перевыпускать не нужно.
        for key in ("entry_awg0_obfuscation", "entry_ru_proxy_enabled"):
            self.assertEqual(after[key], before[key])
        self.assertIsNone(MODULE.pending_sing_box_update(ROOT, self.production))

    def test_same_and_newer_pins_are_left_alone(self) -> None:
        for version in (PINNED, "1.14.12", "1.15.0", "9.0"):
            self.write(version)
            self.assertIsNone(MODULE.pending_sing_box_update(ROOT, self.production), version)
            self.assertEqual(MODULE.sing_box_update_notice(ROOT, self.production), "")

    def test_older_minor_and_patch_versions_are_pending(self) -> None:
        for version in ("1.13.19", "1.14.5", "1.14.7", "1.14.8", "1.14.9", "1.14.10", "1.14", "1.9.99"):
            self.write(version)
            pending = MODULE.pending_sing_box_update(ROOT, self.production)
            self.assertIsNotNone(pending, version)
            self.assertEqual(pending["previous_version"], version)

    def test_missing_or_unreadable_pin_is_pending(self) -> None:
        self.write(None)
        self.assertEqual(MODULE.pending_sing_box_update(ROOT, self.production)["previous_version"], "не задана")
        self.write("1.14.0-rc.2")
        pending = MODULE.pending_sing_box_update(ROOT, self.production)
        self.assertEqual(pending["previous_version"], "1.14.0-rc.2")

    def test_missing_inventory_fails_and_gives_no_notice(self) -> None:
        self.entry_path.unlink(missing_ok=True)
        with self.assertRaises(SystemExit), mock.patch("builtins.print"):
            MODULE.pending_sing_box_update(ROOT, self.production)
        with mock.patch("builtins.print"):
            self.assertEqual(MODULE.sing_box_update_notice(ROOT, self.production), "")

    def test_notice_names_both_versions_and_the_command(self) -> None:
        self.write()
        notice = MODULE.sing_box_update_notice(ROOT, self.production)
        self.assertIn(PINNED, notice)
        self.assertIn("1.13.19", notice)
        self.assertIn("kalimera-deploy --resume --update-sing-box", notice)

    def test_broken_release_manifest_is_refused(self) -> None:
        self.write()
        for broken in ({"entry_sing_box_version": PINNED}, {
            "entry_sing_box_version": "latest", "entry_sing_box_packages": OLD_PACKAGES,
        }):
            with mock.patch.object(MODULE, "load_yaml", return_value=broken), \
                    mock.patch("builtins.print"), self.assertRaises(SystemExit):
                MODULE.sing_box_manifest(ROOT)


class ArgumentTests(unittest.TestCase):
    def run_main(self, *arguments: str) -> int:
        argv = ["deploy", "--repo-root", str(ROOT), *arguments]
        with mock.patch.object(sys, "argv", argv), mock.patch("sys.stderr"), \
                self.assertRaises(SystemExit) as raised:
            MODULE.main()
        return raised.exception.code

    def test_update_requires_resume(self) -> None:
        self.assertEqual(self.run_main("--update-sing-box"), 2)

    def test_only_one_update_per_run(self) -> None:
        for other in ("--update-xray", "--update-amneziawg", "--update-components", "--rotate-front-disguise"):
            self.assertEqual(self.run_main("--resume", "--update-sing-box", other), 2, other)

    def test_update_cannot_be_combined_with_other_operations(self) -> None:
        for other in ("--replace-front", "--enable-front", "--enable-size-masking",
                      "--enable-dns-signature", "--replace-exit", "--enable-ru-proxy"):
            self.assertEqual(self.run_main("--resume", "--update-sing-box", other), 2, other)


class WiringTests(unittest.TestCase):
    def test_gateway_and_menus_know_the_command(self) -> None:
        self.assertIn("'--resume --update-sing-box'|", GATEWAY.read_text(encoding="utf-8"))
        status = (ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2").read_text(encoding="utf-8")
        self.assertIn('"kalimera-deploy --resume --update-sing-box"', status)

    def test_update_is_transactional(self) -> None:
        source = MODULE_PATH.read_text(encoding="utf-8")
        self.assertIn('("--update-sing-box", args.update_sing_box),', source)
        transactional = source[source.index("transactional = ("):]
        self.assertIn("or args.update_sing_box", transactional[:260])
        # Прежний inventory сохраняется до записи новой версии.
        backup = source.index("component_backup[sing_box_vars_path] = sing_box_vars_path.read_bytes()")
        applied = source.index("apply_sing_box_release(production, sing_box_release)")
        self.assertLess(backup, applied)
        self.assertIn('rollback_target = "sing-box на ENTRY и EXIT..."', source)
        self.assertIn("Обновление sing-box и автоматический откат завершились", source)
        # Обычный --resume сообщает о более новой проверенной версии.
        self.assertIn("notice = sing_box_update_notice(repo, production)", source)

    def test_roles_install_the_pinned_package_in_both_directions(self) -> None:
        cases = (
            (SING_BOX_TASKS, "Установка: прокси sing-box - этап 5",
             "Перезапустить службы на новом пакете sing-box"),
            (TRANSIT_TASKS, "Установка sing-box",
             "Перезапустить запасной транспорт на новом пакете sing-box"),
        )
        for path, name, handler in cases:
            task = next(task for task in yaml.safe_load(path.read_text(encoding="utf-8")) if task.get("name") == name)
            module = task["ansible.builtin.apt"]
            # Без allow_downgrade модуль apt отказывается ставить .deb старее
            # установленного, и откат обновления падал бы на этой задаче.
            self.assertIs(module["allow_downgrade"], True, path)
            self.assertEqual(module["state"], "present")
            self.assertEqual(task["notify"], handler)

    def test_handlers_restart_only_running_services(self) -> None:
        expected = {
            SING_BOX_HANDLERS: ("Перезапустить службы на новом пакете sing-box", "sing_box_package_units", 8),
            TRANSIT_HANDLERS: ("Перезапустить запасной транспорт на новом пакете sing-box",
                               "transit_tls_package_units", 5),
        }
        for path, (title, variable, count) in expected.items():
            handlers = yaml.safe_load(path.read_text(encoding="utf-8"))
            handler = next(item for item in handlers if title in (item.get("name"), item.get("listen")))
            script = handler["ansible.builtin.shell"]
            self.assertIn('systemctl try-restart "$unit"', script)
            self.assertIn('systemctl cat "$unit"', script)
            self.assertNotRegex(script, r"systemctl (re)?start ")
            self.assertEqual(len(handler["vars"][variable]), count)
            self.assertIs(handler["changed_when"], True)
        units = "\n".join(yaml.safe_load(SING_BOX_HANDLERS.read_text(encoding="utf-8"))[-1]["vars"]["sing_box_package_units"])
        for fragment in ("sing_box_service_name", "front_backend_service_name", "@primary.service", "@standby.service",
                         "sing_box_package_client_unit | replace('@.service', '@third.service')", "sing_box_package_ssh_unit"):
            self.assertIn(fragment, units)


@unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "нужен bash")
class HandlerScriptTests(unittest.TestCase):
    """Сценарий перезапуска с подставным systemctl: что он трогает и чем завершается."""

    UNITS = ["sing-box.service", "kalimera-front-backend.service",
             "kalimera-transit-tls@primary.service", "kalimera-transit-tls@standby.service"]

    def run_script(self, existing: set[str], failing: set[str] = frozenset()) -> tuple[int, list[str]]:
        handler = yaml.safe_load(SING_BOX_HANDLERS.read_text(encoding="utf-8"))[-1]
        environment = jinja2.Environment(autoescape=False)  # noqa: S701 - формируется сценарий bash, не HTML
        environment.filters["quote"] = shlex.quote
        script = environment.from_string(handler["ansible.builtin.shell"]).render(sing_box_package_units=self.UNITS)
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "calls.log"
            fake = Path(temporary) / "systemctl"
            fake.write_text(
                "#!/usr/bin/env bash\n"
                'echo "$*" >>"$CALLS"\n'
                'case "$1" in\n'
                '  cat) [[ " $EXISTING " == *" $2 "* ]] ;;\n'
                '  try-restart) [[ " $FAILING " != *" $2 "* ]] ;;\n'
                "  *) exit 64 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            result = subprocess.run(
                ["bash", "-c", script],
                env={**os.environ, "PATH": f"{temporary}:{os.environ['PATH']}", "CALLS": str(log),
                     "EXISTING": " ".join(existing), "FAILING": " ".join(failing)},
                capture_output=True, text=True, check=False,
            )
            calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        return result.returncode, calls

    def test_missing_units_are_skipped(self) -> None:
        code, calls = self.run_script({"sing-box.service", "kalimera-front-backend.service"})
        self.assertEqual(code, 0)
        self.assertEqual([call for call in calls if call.startswith("try-restart")],
                         ["try-restart sing-box.service", "try-restart kalimera-front-backend.service"])
        self.assertEqual(len([call for call in calls if call.startswith("cat ")]), 4)

    def test_failed_restart_fails_the_handler_but_other_units_are_still_handled(self) -> None:
        code, calls = self.run_script(set(self.UNITS), failing={"sing-box.service"})
        self.assertEqual(code, 1)
        self.assertEqual(len([call for call in calls if call.startswith("try-restart")]), 4)

    def test_server_without_any_unit_is_fine(self) -> None:
        code, calls = self.run_script(set())
        self.assertEqual(code, 0)
        self.assertFalse(any(call.startswith("try-restart") for call in calls))
        self.assertFalse(any(re.match(r"(re)?start ", call) for call in calls))


if __name__ == "__main__":
    unittest.main()
