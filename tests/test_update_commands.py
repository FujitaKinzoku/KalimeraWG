"""Обновления компонентов: Xray-core с GitHub и пакеты AmneziaWG без смены клиентов."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_combined_flags as combined_base
import test_front_xhttp_uplink as uplink

ROOT = Path(__file__).parents[1]
MODULE_PATH = ROOT / "scripts" / "lib" / "interactive_deploy.py"
SPEC = importlib.util.spec_from_file_location("interactive_deploy_updates", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

AMD64 = "a" * 64
ARM64 = "b" * 64
# Установщик, на котором main() проходит целиком с подставными серверами.
deploy = combined_base.deploy
# Версия, которую --update-xray записала в inventory до выпуска с более новой
# закреплённой: она старше любой версии, которую выпуск закрепит впредь.
OLDER = "v26.11.9"


def release(tag: str = "v26.11.9", *, digest: bool = True, prerelease: bool = False) -> dict:
    base = f"https://github.com/XTLS/Xray-core/releases/download/{tag}/"
    assets = []
    for name, checksum in (("Xray-linux-64.zip", AMD64), ("Xray-linux-arm64-v8a.zip", ARM64)):
        asset = {"name": name, "browser_download_url": base + name}
        if digest:
            asset["digest"] = f"sha256:{checksum}"
        assets.append(asset)
    assets.append({"name": "Xray-windows-64.zip", "browser_download_url": base + "Xray-windows-64.zip"})
    return {"tag_name": tag, "prerelease": prerelease, "draft": False, "assets": assets}


def fake_http(payload: dict, dgst: dict[str, str] | None = None):
    def get(url: str, *, accept: str = "") -> bytes:
        if url == MODULE.XRAY_RELEASES_API:
            return json.dumps(payload).encode()
        for name, checksum in (dgst or {}).items():
            if url.endswith(name + ".dgst"):
                return f"MD5= 0\nSHA2-256= {checksum}\n".encode()
        raise OSError(f"unexpected url {url}")

    return get


class LatestXrayReleaseTests(unittest.TestCase):
    def test_uses_github_digest(self) -> None:
        with mock.patch.object(MODULE, "_http_get", side_effect=fake_http(release())):
            result = MODULE.latest_xray_release()
        self.assertEqual(result["front_xray_version"], "v26.11.9")
        packages = result["front_xray_packages"]
        self.assertEqual(packages["x86_64"]["checksum"], f"sha256:{AMD64}")
        self.assertEqual(packages["aarch64"]["checksum"], f"sha256:{ARM64}")
        self.assertTrue(packages["x86_64"]["url"].endswith("/v26.11.9/Xray-linux-64.zip"))

    def test_falls_back_to_dgst_file(self) -> None:
        dgst = {"Xray-linux-64.zip": AMD64, "Xray-linux-arm64-v8a.zip": ARM64}
        with mock.patch.object(
            MODULE, "_http_get", side_effect=fake_http(release(digest=False), dgst)
        ):
            result = MODULE.latest_xray_release()
        self.assertEqual(result["front_xray_packages"]["aarch64"]["checksum"], f"sha256:{ARM64}")

    def test_rejects_prerelease(self) -> None:
        with mock.patch.object(
            MODULE, "_http_get", side_effect=fake_http(release(prerelease=True))
        ):
            with self.assertRaises(SystemExit):
                MODULE.latest_xray_release()

    def test_rejects_missing_checksum(self) -> None:
        with mock.patch.object(MODULE, "_http_get", side_effect=fake_http(release(digest=False))):
            with self.assertRaises(SystemExit):
                MODULE.latest_xray_release()

    def test_rejects_foreign_download_url(self) -> None:
        payload = release()
        payload["assets"][0]["browser_download_url"] = "https://example.invalid/Xray-linux-64.zip"
        with mock.patch.object(MODULE, "_http_get", side_effect=fake_http(payload)):
            with self.assertRaises(SystemExit):
                MODULE.latest_xray_release()


class XrayOverrideTests(unittest.TestCase):
    def production(self, root: Path, front_vars: dict) -> Path:
        production = root / "production"
        (production / "group_vars").mkdir(parents=True)
        MODULE.yaml_write(production / "group_vars" / "front.yml", front_vars)
        return production

    def test_override_dropped_when_release_catches_up(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            production = self.production(
                Path(temporary),
                {"front_origin_domain": "o.example", "front_xray_version": "v26.10.31",
                 "front_xray_packages": {"x86_64": {}}},
            )
            MODULE.drop_stale_xray_override(ROOT, production)
            front_vars = MODULE.load_yaml(production / "group_vars" / "front.yml")
        self.assertNotIn("front_xray_version", front_vars)
        self.assertNotIn("front_xray_packages", front_vars)
        self.assertEqual(front_vars["front_origin_domain"], "o.example")

    def test_newer_override_kept(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            production = self.production(
                Path(temporary),
                {"front_xray_version": "v99.1.1", "front_xray_packages": {"x86_64": {}}},
            )
            MODULE.drop_stale_xray_override(ROOT, production)
            front_vars = MODULE.load_yaml(production / "group_vars" / "front.yml")
        self.assertEqual(front_vars["front_xray_version"], "v99.1.1")

    def test_no_update_when_latest_is_not_newer(self) -> None:
        current = MODULE.default_xray_version(ROOT)
        with tempfile.TemporaryDirectory() as temporary:
            production = self.production(Path(temporary), {"front_origin_domain": "o.example"})
            with mock.patch.object(MODULE, "_http_get", side_effect=fake_http(release(current))):
                self.assertIsNone(MODULE.newer_xray_release(ROOT, production))

    def test_newer_release_applied_to_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            production = self.production(Path(temporary), {"front_origin_domain": "o.example"})
            with mock.patch.object(MODULE, "_http_get", side_effect=fake_http(release("v99.1.1"))):
                found = MODULE.newer_xray_release(ROOT, production)
            self.assertIsNotNone(found)
            self.assertEqual(found["previous_version"], MODULE.default_xray_version(ROOT))
            MODULE.apply_xray_release(production, found)
            front_vars = MODULE.load_yaml(production / "group_vars" / "front.yml")
        self.assertEqual(front_vars["front_xray_version"], "v99.1.1")
        self.assertEqual(front_vars["front_xray_packages"]["x86_64"]["checksum"], f"sha256:{AMD64}")
        self.assertNotIn("previous_version", front_vars)

    def test_missing_front_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            production = Path(temporary) / "production"
            (production / "group_vars").mkdir(parents=True)
            with self.assertRaises(SystemExit):
                MODULE.newer_xray_release(ROOT, production)


def xray_record(tag: str) -> dict:
    """Запись версии Xray в group_vars/front.yml, какой её оставляет --update-xray."""
    with mock.patch.object(MODULE, "_http_get", side_effect=fake_http(release(tag))):
        return MODULE.latest_xray_release()


class XrayUpdateRunTests(combined_base.CombinedCase):
    """Запуск kalimera-deploy --resume целиком: что становится с записью версии Xray в inventory.

    Выпуск KalimeraWG, который закрепляет более новый Xray-core, застаёт в
    inventory запись прежней версии от --update-xray. Обычный запуск её удаляет и
    ставит закреплённую версию, без отката. Запуск с --update-xray удалял её так
    же, ещё до сравнения с выпуском на GitHub: команда отвечала «обновлять нечего»,
    хотя на FRONT стояла прежняя версия, а при выпуске новее закреплённого её
    откат возвращал inventory без записи, то есть не ту версию, что работала.
    GitHub и Ansible здесь подставные.
    """

    NOTE = "запуск без --update-xray удалит его запись из inventory и поставит {pinned} без отката"

    def setUp(self) -> None:
        super().setUp()
        # Закреплённую версию установщик читает из значений роли в каталоге проекта.
        defaults = self.repo / "roles" / "front" / "defaults"
        defaults.mkdir(parents=True)
        shutil.copyfile(ROOT / "roles" / "front" / "defaults" / "main.yml", defaults / "main.yml")
        self.pinned = deploy.default_xray_version(self.repo)
        self.note = self.NOTE.format(pinned=self.pinned)

    def write_record(self, tag: str | None) -> bytes:
        """Записать в inventory версию tag (None - записи нет); вернуть файл, каким он стал."""
        front = {"awg_node_role": "front", "front_origin_domain": "o.example"}
        if tag is not None:
            front.update(xray_record(tag))
        deploy.yaml_write(self.front_path, front)
        return self.front_path.read_bytes()

    def recorded(self) -> str | None:
        return deploy.load_yaml(self.front_path).get("front_xray_version")

    def run_with_github(self, *flags: str, latest: str, stop: BaseException | None = None,
                        rollback_fails: bool = False) -> str:
        """main() с настоящим удалением устаревшей записи; GitHub называет последним выпуск latest.

        stop - чем заканчивается шаг после первого site.yml: проверка не прошла
        либо запуск прерван; rollback_fails - не проходит и site.yml отката. К
        шагам deploy в self.events добавляется, что запуск записал в inventory и
        что вернул туда откат: ("запись", версия).
        """
        steps = tuple(name for name in combined_base.MAIN_STEPS if name != "drop_stale_xray_override")
        apply, restore = deploy.apply_xray_release, deploy.restore_file

        def applied(production: Path, found: dict) -> None:
            apply(production, found)
            self.events.append(("запись", str(self.recorded())))

        def restored(path: Path, content: bytes | None) -> None:
            restore(path, content)
            self.events.append(("запись", str(self.recorded())))
            if rollback_fails:
                # Запись уже возвращена; следующий шаг установщика - site.yml отката.
                self.ansible.side_effect = SystemExit("откат не прошёл")

        def after_site(_production: Path) -> bool:
            # О восстановленном FRONT установщик спрашивает и до site.yml: останавливается только шаг после него.
            if stop is not None and self.site_runs() == 1:
                raise stop
            return False

        with mock.patch.object(combined_base, "MAIN_STEPS", steps), \
                mock.patch.object(deploy, "_http_get", side_effect=fake_http(release(latest))), \
                mock.patch.object(deploy, "apply_xray_release", side_effect=applied), \
                mock.patch.object(deploy, "restore_file", side_effect=restored), \
                mock.patch.object(deploy, "front_restored", side_effect=after_site):
            return self.run_deploy(*flags)

    def steps(self) -> list[str]:
        """Записи версии в inventory и запуски site.yml, по порядку."""
        return [
            "site.yml" if kind == "deploy" else f"запись {text}"
            for kind, text in self.events
            if kind == "запись" or text == "playbooks/site.yml"
        ]

    def site_variables(self) -> list:
        return [call.args[4] for call in self.ansible.call_args_list if call.args[3] == "playbooks/site.yml"]

    def rules_name(self) -> str:
        """Имя списка правил freedom, которое шаблон роли пишет для версии из inventory."""
        config = json.loads(uplink.render(uplink.SERVER_TEMPLATE, uplink.context(
            front_xray_version=self.recorded() or self.pinned, front_origin_domain="o.example",
            front_tunnel_subscription_active=True, front_tunnel_subscription_addresses=[])))
        (name,) = (key for key in config["outbounds"][1]["settings"] if key != "redirect")
        return name

    def test_update_keeps_the_older_record_and_installs_the_release_with_the_check(self) -> None:
        self.write_record(OLDER)
        text = self.run_with_github("--update-xray", latest=self.pinned)
        # До исправления: запись удалена до сравнения, ответ «обновлять нечего», site.yml не запускался.
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIn(f"Будет установлен Xray-core {self.pinned} вместо {OLDER}.", text)
        # Выпуск записан до deploy, deploy один, проверка CDN в нём обязательна.
        self.assertEqual(self.steps(), [f"запись {self.pinned}", "site.yml"])
        (variables,) = self.site_variables()
        self.assertIs(variables["front_cdn_check_required"], True)
        self.assertIn(f"Xray-core {self.pinned} установлен на FRONT и проверен через CDN", text)
        front = deploy.load_yaml(self.front_path)
        self.assertEqual(front["front_xray_packages"], xray_record(self.pinned)["front_xray_packages"])
        self.assertEqual(self.rules_name(), "firewall")

    def test_plain_run_drops_the_older_record_and_has_no_rollback(self) -> None:
        self.write_record(OLDER)
        self.run_with_github(latest=self.pinned)
        self.assertIsNone(self.stopped, self.stopped)
        # Запись удалена, версию даёт выпуск; запуск обычный: без обязательной проверки CDN и без отката.
        self.assertIsNone(self.recorded())
        self.assertNotIn("front_xray_packages", deploy.load_yaml(self.front_path))
        self.assertEqual(self.steps(), ["site.yml"])
        (variables,) = self.site_variables()
        self.assertNotIn("front_cdn_check_required", variables)

    def test_failed_update_returns_the_older_record_to_the_inventory_and_to_front(self) -> None:
        before = self.write_record(OLDER)
        text = self.run_with_github("--update-xray", latest=self.pinned, stop=SystemExit("проверка не прошла"))
        self.assertIsInstance(self.stopped, SystemExit)
        self.assertIn("Выполняется автоматический откат Xray-core на FRONT...", text)
        self.assertIn("Предыдущая рабочая версия компонентов восстановлена.", str(self.stopped))
        # Прежняя запись возвращена до второго site.yml: откат применяет её, а не закреплённую версию.
        self.assertEqual(self.steps(), [
            f"запись {self.pinned}", "site.yml", f"запись {OLDER}", "site.yml", f"запись {OLDER}"])
        forward, back = self.site_variables()
        self.assertIs(forward["front_cdn_check_required"], True)
        self.assertIs(back["front_cdn_check_required"], False)
        # Файл вернулся целиком: версия вместе с её архивами.
        self.assertEqual(self.front_path.read_bytes(), before)
        # По возвращённой версии шаблон роли снова называет список правил прежним именем.
        self.assertEqual(self.rules_name(), "finalRules")
        # Запись старше закреплённой держится до запуска без --update-xray: об этом сказано.
        self.assertIn(f"Xray-core {OLDER} старше версии {self.pinned}", str(self.stopped))
        self.assertIn(self.note, str(self.stopped))
        self.assertIn("kalimera-deploy --resume --update-xray", str(self.stopped))

    def test_interrupted_update_returns_the_older_record(self) -> None:
        before = self.write_record(OLDER)
        text = self.run_with_github("--update-xray", latest=self.pinned, stop=KeyboardInterrupt())
        self.assertIsInstance(self.stopped, KeyboardInterrupt)
        self.assertEqual(self.steps(), [f"запись {self.pinned}", "site.yml", f"запись {OLDER}"])
        self.assertEqual(self.front_path.read_bytes(), before)
        self.assertIn("Обновление прервано. Прежние версии возвращены в inventory", text)
        # Обычный запуск к прежней версии не вернул бы: он удаляет её запись.
        self.assertIn(self.note, text)
        self.assertNotIn("Чтобы привести их к прежнему состоянию, выполните: kalimera-deploy --resume", text)

    def test_failed_rollback_does_not_send_to_the_plain_run_over_an_older_record(self) -> None:
        failed = ("Обновление Xray-core и автоматический откат завершились ошибкой. "
                  "Прежняя версия возвращена в inventory")
        before = self.write_record(OLDER)
        self.run_with_github("--update-xray", latest=self.pinned, stop=SystemExit("проверка не прошла"),
                             rollback_fails=True)
        self.assertEqual(self.front_path.read_bytes(), before)
        # Обычный запуск запись удалил бы и поставил бы версию, которая только что не прошла проверку.
        self.assertIn(f"{failed}. Xray-core {OLDER} старше версии {self.pinned}", str(self.stopped))
        self.assertIn(self.note, str(self.stopped))
        self.assertNotIn("повторите 'kalimera-deploy --resume'", str(self.stopped))
        # Запись не старше закреплённой обычный запуск применяет: совет прежний.
        before = self.write_record(self.pinned)
        self.run_with_github("--update-xray", latest="v99.1.1", stop=SystemExit("проверка не прошла"),
                             rollback_fails=True)
        self.assertEqual(self.front_path.read_bytes(), before)
        self.assertEqual(str(self.stopped), f"{failed}; повторите 'kalimera-deploy --resume'")

    def test_newer_release_over_the_older_record_rolls_back_to_that_record(self) -> None:
        # На GitHub выпуск новее закреплённого. До исправления откат возвращал
        # inventory без записи: на FRONT вставала закреплённая версия, которой там не было.
        before = self.write_record(OLDER)
        text = self.run_with_github("--update-xray", latest="v99.1.1", stop=SystemExit("проверка не прошла"))
        self.assertIn(f"Будет установлен Xray-core v99.1.1 вместо {OLDER}.", text)
        self.assertEqual(self.steps(), ["запись v99.1.1", "site.yml", f"запись {OLDER}", "site.yml", f"запись {OLDER}"])
        self.assertEqual(self.front_path.read_bytes(), before)

    def test_record_equal_to_the_pinned_version_does_not_stay_forever(self) -> None:
        before = self.write_record(self.pinned)
        text = self.run_with_github("--update-xray", latest=self.pinned)
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIn("Xray-core на FRONT уже последней стабильной версии; обновлять нечего.", text)
        # Команда ничего не установила и inventory не тронула.
        self.assertEqual((self.steps(), self.front_path.read_bytes()), ([], before))
        self.assertEqual(self.snapshot(), self.before)
        # Запись, равную закреплённой версии, удаляет следующий обычный запуск.
        self.run_with_github(latest=self.pinned)
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIsNone(self.recorded())
        self.assertEqual(self.steps(), ["site.yml"])

    def test_rollback_to_a_record_that_is_not_older_says_nothing_about_it(self) -> None:
        before = self.write_record(self.pinned)
        self.run_with_github("--update-xray", latest="v99.1.1", stop=SystemExit("проверка не прошла"))
        self.assertIn("Предыдущая рабочая версия компонентов восстановлена.", str(self.stopped))
        self.assertEqual(self.front_path.read_bytes(), before)
        self.assertNotIn("без отката", str(self.stopped))

    def test_cascade_without_a_record_behaves_as_before(self) -> None:
        # На каскаде, где --update-xray не выполнялась, версию даёт выпуск: команда
        # сравнивает выпуск GitHub с ней, а ставит закреплённую версию обычный запуск.
        before = self.write_record(None)
        text = self.run_with_github("--update-xray", latest=self.pinned)
        self.assertIn("Xray-core на FRONT уже последней стабильной версии; обновлять нечего.", text)
        self.assertEqual((self.steps(), self.front_path.read_bytes()), ([], before))
        self.run_with_github(latest=self.pinned)
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual((self.steps(), self.front_path.read_bytes()), (["site.yml"], before))
        # Выпуск новее закреплённого ставится транзакцией; откат возвращает inventory без записи.
        text = self.run_with_github("--update-xray", latest="v99.1.1", stop=SystemExit("проверка не прошла"))
        self.assertIn(f"Будет установлен Xray-core v99.1.1 вместо {self.pinned}.", text)
        self.assertEqual(self.steps(), ["запись v99.1.1", "site.yml", "запись None", "site.yml", "запись None"])
        self.assertEqual(self.front_path.read_bytes(), before)
        self.assertNotIn("без отката", str(self.stopped))


class AmneziaWGPackageUpdateTests(unittest.TestCase):
    def test_only_packages_are_unpinned(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            production = Path(temporary) / "production"
            (production / "group_vars" / "all").mkdir(parents=True)
            all_path = production / "group_vars" / "all" / "main.yml"
            entry_path = production / "group_vars" / "entry.yml"
            MODULE.yaml_write(all_path, {
                "awg_package_version_mode": "pinned",
                "awg_package_versions": {"amneziawg": "1"},
                "security_admin_user": "kalimera",
            })
            entry_before = {"entry_awg0_obfuscation": {"jc": 5}, "entry_sing_box_version": "1.13.19"}
            MODULE.yaml_write(entry_path, entry_before)
            MODULE.prepare_amneziawg_update(production)
            all_vars = MODULE.load_yaml(all_path)
            entry_after = MODULE.load_yaml(entry_path)
        self.assertEqual(all_vars["awg_package_version_mode"], "candidate")
        self.assertNotIn("awg_package_versions", all_vars)
        self.assertEqual(all_vars["security_admin_user"], "kalimera")
        # Профили клиентов не перевыпускаются: старые конфиги продолжают работать.
        self.assertEqual(entry_after, entry_before)


class UpdateArgumentTests(unittest.TestCase):
    def run_main(self, *arguments: str) -> int:
        argv = ["deploy", "--repo-root", str(ROOT), *arguments]
        with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as raised:
            MODULE.main()
        return raised.exception.code

    def test_update_requires_resume(self) -> None:
        self.assertEqual(self.run_main("--update-xray"), 2)
        self.assertEqual(self.run_main("--update-amneziawg"), 2)

    def test_only_one_update_per_run(self) -> None:
        self.assertEqual(self.run_main("--resume", "--update-xray", "--update-amneziawg"), 2)
        self.assertEqual(self.run_main("--resume", "--update-components", "--update-xray"), 2)

    def test_update_cannot_be_combined_with_front_operation(self) -> None:
        self.assertEqual(self.run_main("--resume", "--update-xray", "--replace-front"), 2)


class AllowlistTests(unittest.TestCase):
    def test_admin_wrapper_allows_update_commands(self) -> None:
        wrapper = (ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2").read_text(
            encoding="utf-8"
        )
        self.assertIn("'--resume --update-amneziawg'", wrapper)
        self.assertIn("'--resume --update-xray'", wrapper)
        self.assertIn("|kalimera-updates)", wrapper)

    def test_shell_tool_and_integrity_cover_updates_command(self) -> None:
        tools = (ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2").read_text(
            encoding="utf-8"
        )
        integrity = (
            ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2"
        ).read_text(encoding="utf-8")
        self.assertIn("function kalimera-updates", tools)
        self.assertIn("kalimera_updates_path", integrity)
        self.assertIn("/etc/systemd/system/kalimera-updates.timer", integrity)


if __name__ == "__main__":
    unittest.main()
