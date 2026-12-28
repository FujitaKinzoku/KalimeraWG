"""Закреплённые пакеты для нового сервера: копия на управляющем узле.

Новый сервер, который ставится на место погибшего, скачивал всё из интернета
сам: Xray, sing-box, usque, wgcf - из выпусков на GitHub, AmneziaWG - из PPA. PPA
хранит только последнюю версию, а новый EXIT получает ту же версию, что работает
на каскаде: после очередного выпуска в PPA замена сервера останавливалась бы на
установке AmneziaWG.

Теперь каждый сервер отдаёт скачанный пакет управляющему узлу, а новый сервер
получает его оттуда. Здесь задачи выполняет настоящий Ansible: копия пополняется,
новый сервер берёт пакет из копии и не обращается к источнику, испорченная копия
не принимается; пакеты AmneziaWG ставятся из копии, только когда версии нет ни
на сервере, ни в PPA.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]
ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(candidate) for candidate in [Path(sys.executable).with_name("ansible-playbook")] if candidate.is_file()), "")
SEED = ROOT / "roles" / "common" / "tasks" / "package-seed.yml"
KEEP = ROOT / "roles" / "common" / "tasks" / "package-keep.yml"
RESTORE = ROOT / "roles" / "amneziawg" / "tasks" / "package-restore.yml"
STORE = ROOT / "roles" / "amneziawg" / "tasks" / "package-store.yml"
# Адрес, с которого ничего скачать нельзя: порт 9 никто не слушает.
UNREACHABLE = "http://127.0.0.1:9/package"


class WiringTests(unittest.TestCase):
    """Каждая загрузка закреплённого пакета обёрнута копией на управляющем узле."""

    SITES = (
        ("roles/front/tasks/main.yml", "Скачивание: закреплённый релиз Xray-core"),
        ("roles/sing_box/tasks/main.yml", "Загрузка: прокси sing-box - этап 4"),
        ("roles/transit_tls/tasks/main.yml", "Загрузка закреплённого пакета sing-box"),
        ("roles/exit_warp/tasks/main.yml", "Загрузка закреплённого выпуска usque"),
        ("roles/awg3_transit/tasks/main.yml", "Загрузка закреплённого компилятора Go"),
    )

    @staticmethod
    def flat(tasks: list) -> list:
        """Задачи файла подряд, вместе с задачами блоков."""
        found: list = []
        for task in tasks:
            found.append(task)
            for part in ("block", "rescue", "always"):
                found.extend(WiringTests.flat(task.get(part) or []))
        return found

    def around(self, path: str, name: str) -> tuple[dict, dict, dict]:
        tasks = self.flat(yaml.safe_load((ROOT / path).read_text(encoding="utf-8")))
        index = next(position for position, task in enumerate(tasks) if task.get("name") == name)
        return tasks[index - 1], tasks[index], tasks[index + 1]

    def test_every_pinned_download_takes_the_copy_first_and_keeps_it_after(self) -> None:
        sites = self.SITES + (("roles/exit_warp/tasks/register.yml", "Загрузка закреплённой программы wgcf"),)
        for path, name in sites:
            with self.subTest(path=path):
                before, download, after = self.around(path, name)
                module = download["ansible.builtin.get_url"]
                self.assertEqual(before["ansible.builtin.include_tasks"],
                                 "{{ role_path }}/../common/tasks/package-seed.yml")
                self.assertEqual(after["ansible.builtin.include_tasks"],
                                 "{{ role_path }}/../common/tasks/package-keep.yml")
                for step in (before, after):
                    # Тот же файл и та же сумма, что у задачи загрузки, и то же условие.
                    self.assertEqual(step["vars"]["package_seed_dest"], module["dest"])
                    self.assertEqual(step["vars"]["package_seed_checksum"], module["checksum"])
                    self.assertEqual(step.get("when"), download.get("when"))
                self.assertEqual(before["vars"].get("package_seed_mode", "0644"), module["mode"])
                # Пакет, который пришлось скачать заново, заменяет копию.
                self.assertEqual(after["vars"]["package_seed_refresh"],
                                 "{{ %s is changed }}" % download["register"])

    def test_no_pinned_download_is_left_without_the_copy(self) -> None:
        covered = {path for path, _name in self.SITES} | {"roles/exit_warp/tasks/register.yml",
                                                          "roles/amneziawg/tasks/main.yml"}
        found = set()
        for path in sorted((ROOT / "roles").glob("*/tasks/*.yml")):
            if "ansible.builtin.get_url:" in path.read_text(encoding="utf-8"):
                found.add(path.relative_to(ROOT).as_posix())
        self.assertEqual(found, covered, "новая загрузка из интернета: добавьте к ней копию на управляющем узле")

    def test_ppa_key_and_amneziawg_packages_are_covered(self) -> None:
        tasks = yaml.safe_load((ROOT / "roles/amneziawg/tasks/main.yml").read_text(encoding="utf-8"))
        names = [task.get("name") for task in tasks]
        order = [
            "Копия на управляющем узле: ключ PPA AmneziaWG для нового сервера",
            "Проверка уже установленного ключа PPA AmneziaWG",
            "Проверка полного отпечатка ключа PPA AmneziaWG",
            "Копия на управляющем узле: сохранение ключа PPA AmneziaWG",
            "Установка средств сборки для текущего ядра",
            "Пакеты AmneziaWG из копии на управляющем узле, если версии каскада уже нет в PPA",
            "Установка выбранных версий пакетов AmneziaWG",
            "Проверка доступности модуля ядра AmneziaWG",
            "Пакеты установленной версии AmneziaWG - в хранилище и на управляющий узел",
        ]
        positions = [names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))
        # Ключ из копии проверяется так же, как скачанный: по полному отпечатку.
        seed = tasks[names.index(order[0])]
        self.assertEqual(seed["vars"]["package_seed_checksum"], "gpg:{{ amneziawg_ppa_fingerprint | lower }}")
        # При явном обновлении версия берётся из PPA: копия прежней версии не нужна.
        self.assertEqual(tasks[names.index(order[5])]["when"], "not (awg_package_refresh | bool)")

    def test_copy_lives_next_to_the_controller_state_but_outside_its_backup(self) -> None:
        defaults = yaml.safe_load((ROOT / "roles/common/defaults/main.yml").read_text(encoding="utf-8"))
        self.assertIs(defaults["kalimera_package_cache_enabled"], True)
        self.assertEqual(defaults["kalimera_package_cache_dir"],
                         "{{ lookup('ansible.builtin.env', 'HOME') }}/.local/share/awg-iac/package-cache")
        # Каталог состояния контроллера - .../awg-iac/production: копия пакетов рядом, не внутри.
        self.assertNotIn("/production/", defaults["kalimera_package_cache_dir"])
        # Неудача сохранения копии не останавливает deploy.
        keep = yaml.safe_load(KEEP.read_text(encoding="utf-8"))
        for task in keep[:3]:
            self.assertIs(task["failed_when"], False)
        self.assertIn("ansible.builtin.debug", keep[3])
        # Сумма копии считается на управляющем узле, а пакет передаётся без
        # повышения прав: с ним файл читался бы в память целиком.
        self.assertEqual((keep[0]["delegate_to"], keep[0]["become"]), ("localhost", False))
        self.assertIs(keep[2]["become"], False)
        # Файл, который на сервере уже есть, копией не заменяется.
        seed = yaml.safe_load(SEED.read_text(encoding="utf-8"))
        self.assertIs(seed[0]["ansible.builtin.copy"]["force"], False)

    def test_registered_server_gives_its_registration_tool_too(self) -> None:
        # Давно зарегистрированный EXIT программу wgcf больше не скачивает: она
        # попадает в копию с него отдельной задачей, вне попытки регистрации.
        tasks = yaml.safe_load((ROOT / "roles/exit_warp/tasks/main.yml").read_text(encoding="utf-8"))
        names = [task.get("name") for task in tasks]
        keep = tasks[names.index("Копия на управляющем узле: программа wgcf с зарегистрированного сервера")]
        self.assertEqual(keep["ansible.builtin.include_tasks"], "{{ role_path }}/../common/tasks/package-keep.yml")
        self.assertEqual(keep["vars"]["package_seed_dest"], "{{ exit_warp_wgcf_path }}")
        self.assertEqual(keep["when"], ["awg_node_role == 'exit'", "exit_warp_enabled | bool"])
        self.assertLess(names.index("Регистрация устройства в Cloudflare WARP"), names.index(keep["name"]))
        store = yaml.safe_load(STORE.read_text(encoding="utf-8"))[0]
        self.assertIn("rescue", store)


class ReportRowTests(unittest.TestCase):
    """Строка cascade-check о пакетах AmneziaWG для нового сервера: настоящий bash."""

    LOCK = "amneziawg-dkms=1.0.20260210-1ppa1~24.04\namneziawg-tools=2:1.0.20260115-1ppa1~24.04\namneziawg=1.0.1\n"
    FILES = ("amneziawg-dkms_1.0.20260210-1ppa1~24.04_all.deb",
             "amneziawg-tools_2%3a1.0.20260115-1ppa1~24.04_amd64.deb", "amneziawg_1.0.1_all.deb")

    def setUp(self) -> None:
        import test_controller_backup

        self.helpers = test_controller_backup
        self.bash = test_controller_backup.bash_path()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        (self.dir / "copy" / "amneziawg").mkdir(parents=True)

    def row(self, lock: str | None = LOCK, files: tuple[str, ...] = FILES, **variables: object) -> str:
        values = {
            "awg_node_role": "entry", "runtime_secrets_enabled": True,
            "runtime_secrets_controller_vault_password_path": "/root/.config/awg-iac/production-vault.pass",
            "awg_controller_backup_dir": str(self.dir), "kalimera_package_cache_dir": str(self.dir / "copy"),
            "amneziawg_package_lock_path": str(self.dir / "lock.txt"), **variables,
        }
        if lock is not None:
            (self.dir / "lock.txt").write_text(lock, encoding="utf-8")
        for name in files:
            (self.dir / "copy" / "amneziawg" / name).write_bytes(b"deb")
        script = self.dir / "kalimera-report"
        script.write_text(self.helpers.render(self.helpers.REPORT, **values), encoding="utf-8")
        result = subprocess.run([self.bash, "-c", f"source {script}\ncheck_package_copy\n"],
                                capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_complete_set_is_one_ok_row(self) -> None:
        self.assertEqual(
            self.row(), "ENTRY\tOK\tпакеты AmneziaWG версии каскада сохранены для нового сервера\tпакетов 3\t\t\n")

    def test_missing_package_is_named_with_the_command(self) -> None:
        output = self.row(files=self.FILES[:1])
        self.assertIn("\tWARN\tпакетов AmneziaWG версии каскада нет в копии для нового сервера\t"
                      "amneziawg-tools amneziawg\t", output)
        self.assertIn("на ENTRY: kalimera-deploy --resume", output)
        # Пакет другой версии за пакет версии каскада не принимается.
        output = self.row(files=self.FILES[:2] + ("amneziawg_1.0.2_all.deb",))
        self.assertIn("\tWARN\t", output)
        self.assertIn("\tamneziawg\t", output)

    def test_no_row_without_a_list_or_a_local_controller_or_with_the_copy_switched_off(self) -> None:
        self.assertEqual(self.row(lock=None), "")
        self.assertEqual(self.row(runtime_secrets_controller_vault_password_path=""), "")
        self.assertEqual(self.row(kalimera_package_cache_enabled=False), "")

    def test_odd_lines_of_the_list_are_ignored_and_never_executed(self) -> None:
        marker = self.dir / "executed"
        lock = self.LOCK + f"$(touch {marker})=1\nname=$(touch {marker})\n* = *\n\n"
        self.assertIn("\tOK\t", self.row(lock=lock))
        self.assertFalse(marker.exists())


@unittest.skipUnless(ANSIBLE_PLAYBOOK and os.name != "nt", "нужен ansible-playbook")
class RealAnsibleCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.cache = self.work / "controller" / "package-cache"
        self.server = self.work / "server"
        self.server.mkdir()

    @staticmethod
    def unowned(items: list) -> list:
        """Те же задачи без владельца root: стенд работает без прав root."""
        for task in items:
            for key, value in task.items():
                if key.startswith("ansible.builtin.") and isinstance(value, dict):
                    value.pop("owner", None)
                    value.pop("group", None)
            for part in ("block", "rescue", "always"):
                RealAnsibleCase.unowned(task.get(part) or [])
        return items

    def play(self, tasks: list, variables: dict, expect: int | None = 0, roles: list | None = None,
             hosts: tuple[str, ...] = ("localhost",)) -> str:
        """Выполнить задачи (или роли из каталога стенда) настоящим Ansible на местных «серверах».

        expect - ожидаемый код завершения; None - код не важен.
        """
        self.unowned(tasks)
        # Под root задачи идут с повышением прав, как на серверах каскада: так
        # проверяется и передача файла через память (fetch с become).
        document = [{"name": "Стенд", "hosts": "all", "connection": "local", "gather_facts": False,
                     "become": os.geteuid() == 0,
                     "vars": {"kalimera_package_cache_dir": str(self.cache), **variables}, "tasks": tasks}]
        if roles:
            document[0]["roles"] = roles
        path = self.work / "play.yml"
        path.write_text(yaml.safe_dump(document, allow_unicode=True, sort_keys=False), encoding="utf-8")
        environment = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False",
                           ANSIBLE_INVENTORY_UNPARSED_WARNING="False", ANSIBLE_HOME=str(self.work / "home"),
                           ANSIBLE_LOCAL_TEMP=str(self.work / "tmp"), ANSIBLE_REMOTE_TEMP=str(self.work / "tmp"),
                           ANSIBLE_ROLES_PATH=str(self.work / "roles"))
        result = subprocess.run([ANSIBLE_PLAYBOOK, "-i", ",".join(hosts) + ",", str(path)], capture_output=True,
                                text=True, cwd=self.work, env=environment, timeout=300, check=False)
        text = result.stdout + result.stderr
        if expect is not None:
            self.assertEqual(result.returncode, expect, text[-3000:])
        return text

    @staticmethod
    def load(path: Path) -> list:
        return yaml.safe_load(path.read_text(encoding="utf-8"))


class ArchiveTests(RealAnsibleCase):
    """Пакет с закреплённой контрольной суммой: копия, новый сервер, испорченная копия."""

    def setUp(self) -> None:
        super().setUp()
        self.content = b"pinned package " * 4096
        self.checksum = "sha256:" + hashlib.sha256(self.content).hexdigest()
        self.cached = self.cache / self.checksum.replace(":", "-")

    def download(self, dest: Path, url: str = UNREACHABLE) -> dict:
        """Задача загрузки в том виде, в каком она стоит в ролях."""
        return {"name": "Загрузка закреплённого пакета",
                "ansible.builtin.get_url": {"url": url, "dest": str(dest), "checksum": self.checksum,
                                            "mode": "0644", "timeout": 5}}

    def variables(self, dest: Path, **extra: object) -> dict:
        return {"package_seed_dest": str(dest), "package_seed_checksum": self.checksum, **extra}

    def test_server_gives_the_package_and_a_new_server_takes_it_without_the_source(self) -> None:
        # Первый сервер скачал пакет (здесь - из файла) и отдал его управляющему узлу.
        source = self.work / "source.bin"
        source.write_bytes(self.content)
        first = self.server / "first.bin"
        self.play(self.load(SEED) + [self.download(first, source.as_uri())] + self.load(KEEP),
                  self.variables(first))
        self.assertEqual(self.cached.read_bytes(), self.content)
        # Новый сервер: источник недоступен, пакет приходит из копии, и задача
        # загрузки ничего не скачивает.
        second = self.server / "second.bin"
        log = self.play(self.load(SEED) + [self.download(second)] + self.load(KEEP), self.variables(second))
        self.assertEqual(second.read_bytes(), self.content)
        self.assertEqual(second.stat().st_mode & 0o777, 0o644)
        self.assertIn("ok: [localhost]", log.split("TASK [Загрузка закреплённого пакета]")[1].split("TASK")[0])
        # Повторный запуск ничего не меняет.
        again = self.play(self.load(SEED) + [self.download(second)] + self.load(KEEP), self.variables(second))
        self.assertIn("changed=0", again)

    def test_without_the_copy_the_source_is_still_needed(self) -> None:
        dest = self.server / "package.bin"
        log = self.play(self.load(SEED) + [self.download(dest)], self.variables(dest), expect=2)
        self.assertIn("Загрузка закреплённого пакета", log)
        self.assertFalse(dest.exists())

    def test_spoiled_copy_is_not_taken_on_trust(self) -> None:
        # Копии не верят на слово: сумму сверяет задача загрузки.
        self.cache.mkdir(parents=True)
        self.cached.write_bytes(b"something else")
        dest = self.server / "package.bin"
        self.play(self.load(SEED) + [self.download(dest)], self.variables(dest), expect=2)
        # С доступным источником сервер получает настоящий пакет.
        source = self.work / "source.bin"
        source.write_bytes(self.content)
        self.play(self.load(SEED) + [self.download(dest, source.as_uri())], self.variables(dest))
        self.assertEqual(dest.read_bytes(), self.content)

    def test_spoiled_copy_never_replaces_a_file_the_server_already_has(self) -> None:
        # Найдено независимой проверкой: копия заменяла файл на каждом сервере при
        # каждом запуске. Оборванная копия затирала бы исправный пакет, и сервер,
        # которому раньше ничего не было нужно, начинал зависеть от источника.
        self.cache.mkdir(parents=True)
        self.cached.write_bytes(b"cut short")
        dest = self.server / "package.bin"
        dest.write_bytes(self.content)
        # Источник недоступен, и он не нужен: пакет на сервере цел.
        self.play(self.load(SEED) + [self.download(dest)] + self.load(KEEP), self.variables(dest))
        self.assertEqual(dest.read_bytes(), self.content)
        # Копия при этом исправлена с этого же сервера: её сумма сверена на
        # управляющем узле и не сошлась с именем файла.
        self.assertEqual(self.cached.read_bytes(), self.content)
        again = self.play(self.load(SEED) + [self.download(dest)] + self.load(KEEP), self.variables(dest))
        self.assertIn("changed=0", again)

    def test_switch_and_odd_checksum_leave_everything_as_before(self) -> None:
        source = self.work / "source.bin"
        source.write_bytes(self.content)
        dest = self.server / "package.bin"
        self.play(self.load(SEED) + [self.download(dest, source.as_uri())] + self.load(KEEP),
                  self.variables(dest, kalimera_package_cache_enabled=False))
        self.assertFalse(self.cache.exists())
        # Сумма неожиданного вида в имя файла не превращается.
        odd = dict(self.variables(dest), package_seed_checksum="sha256:../../etc/passwd")
        self.play(self.load(SEED) + self.load(KEEP), odd)
        self.assertFalse(self.cache.exists())

    def test_only_the_pinned_file_goes_to_the_copy(self) -> None:
        # На сервере остался пакет прежней версии: под именем новой суммы он занял
        # бы в копии место настоящего. Отсутствующий файл тоже ничего не ломает.
        dest = self.server / "package.bin"
        self.play(self.load(KEEP), self.variables(dest))
        self.assertFalse(self.cached.exists())
        dest.write_bytes(b"previous version")
        self.play(self.load(KEEP), self.variables(dest))
        self.assertFalse(self.cached.exists())
        dest.write_bytes(self.content)
        self.play(self.load(KEEP), self.variables(dest))
        self.assertEqual(self.cached.read_bytes(), self.content)
        # Ключ PPA: имя копии - отпечаток, содержимое проверяет сама роль.
        key = self.server / "ppa.asc"
        key.write_text("KEY\n", encoding="utf-8")
        fingerprint = "gpg:" + "75c9dd72c799870e310542e24166f2c257290828"
        self.play(self.load(KEEP), {"package_seed_dest": str(key), "package_seed_checksum": fingerprint})
        self.assertEqual((self.cache / fingerprint.replace(":", "-")).read_text(encoding="utf-8"), "KEY\n")

    def test_copy_that_failed_the_check_is_replaced_after_the_download(self) -> None:
        # Испорченная копия: сервер скачивает пакет заново, и копия заменяется.
        # Иначе она так и осталась бы испорченной до дня, когда источник недоступен.
        self.cache.mkdir(parents=True)
        self.cached.write_bytes(b"cut short")
        source = self.work / "source.bin"
        source.write_bytes(self.content)
        dest = self.server / "package.bin"
        download = dict(self.download(dest, source.as_uri()), register="package_download")
        self.play(self.load(SEED) + [download] + self.load(KEEP),
                  self.variables(dest, package_seed_refresh="{{ package_download is changed }}"))
        self.assertEqual(dest.read_bytes(), self.content)
        self.assertEqual(self.cached.read_bytes(), self.content)
        # Обычный запуск после этого на сервере не выполняет ничего: копия на месте.
        log = self.play(self.load(SEED) + [download] + self.load(KEEP),
                        self.variables(dest, package_seed_refresh="{{ package_download is changed }}"))
        self.assertIn("changed=0", log)
        self.assertIn("skipping", log.split("Сумма пакета перед сохранением копии")[1].split("TASK")[0])

    def test_servers_with_the_same_package_give_it_one_at_a_time(self) -> None:
        # Один пакет стоит на нескольких серверах, а задачи идут на них сразу:
        # первый пополняет копию, остальные видят её и ничего не передают.
        dest = self.server / "package.bin"
        dest.write_bytes(self.content)
        log = self.play(self.load(KEEP), self.variables(dest), hosts=("exit-1", "exit-2", "exit-3"))
        self.assertEqual(self.cached.read_bytes(), self.content)
        fetch = log.split("TASK [Копия пакета на управляющем узле")[1].split("TASK [")[0]
        self.assertEqual((fetch.count("changed: ["), fetch.count("skipping: [")), (1, 2))
        self.assertIs(self.load(KEEP)[2]["throttle"], 1)

    def test_program_keeps_its_mode(self) -> None:
        self.cache.mkdir(parents=True)
        self.cached.write_bytes(self.content)
        dest = self.server / "wgcf"
        self.play(self.load(SEED), self.variables(dest, package_seed_mode="0755"))
        self.assertEqual(dest.stat().st_mode & 0o777, 0o755)


def build_package(directory: Path, name: str, version: str, architecture: str = "all",
                  file_name: str | None = None) -> Path:
    """Настоящий пакет Debian с названными именем и версией; имя файла - как в кэше apt."""
    with tempfile.TemporaryDirectory() as scratch:
        tree = Path(scratch) / "package"
        (tree / "DEBIAN").mkdir(parents=True)
        (tree / "DEBIAN" / "control").write_text(
            f"Package: {name}\nVersion: {version}\nArchitecture: {architecture}\n"
            "Maintainer: test <test@example.com>\nDescription: test package\n", encoding="utf-8")
        os.chmod(tree / "DEBIAN", 0o755)
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / (file_name or f"{name}_{version.replace(':', '%3a')}_{architecture}.deb")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(tree), str(target)],
                       check=True, capture_output=True)
    return target


@unittest.skipUnless(shutil.which("dpkg-query") and shutil.which("apt-cache") and shutil.which("dpkg-deb"),
                     "нужны dpkg-query, dpkg-deb и apt-cache")
class AmneziawgTests(RealAnsibleCase):
    """Пакеты AmneziaWG: хранилище, копия и установка из копии, когда версии нет в PPA."""

    def setUp(self) -> None:
        super().setUp()
        self.store = self.server / "store"
        self.archives = self.server / "apt-archives"
        self.archives.mkdir()
        self.log = self.work / "installed.txt"
        # Имена, которых нет ни в одном источнике apt и которые не установлены.
        self.packages = ["kalimera-test-wg=1.0-1", "kalimera-test-wg-dkms=1.0-1", "kalimera-test-wg-tools=2:1.0-1"]
        self.files = ["kalimera-test-wg_1.0-1_all.deb", "kalimera-test-wg-dkms_1.0-1_all.deb",
                      "kalimera-test-wg-tools_2%3a1.0-1_amd64.deb"]

    def variables(self, **extra: object) -> dict:
        return {
            "amneziawg_resolved_packages": self.packages,
            "amneziawg_package_store_dir": str(self.store),
            "amneziawg_apt_archive_dir": str(self.archives),
            "amneziawg_controller_store": str(self.cache / "amneziawg"),
            "amneziawg_deb_architecture": "amd64",
            # Вместо apt-get: записать, что было бы установлено.
            "amneziawg_local_install_argv": ["/bin/sh", "-c", f'printf "%s\\n" "$@" > {self.log}', "install"],
            # Настоящая команда: для имён, которых нет в источниках, она отказывает сразу.
            "amneziawg_download_argv": ["/usr/bin/apt-get", "download"],
            **extra,
        }

    def test_installed_packages_go_to_the_store_and_to_the_controller(self) -> None:
        for name in self.files[:2]:
            (self.archives / name).write_bytes(name.encode())
        # Третьего пакета нет ни в кэше apt, ни в PPA: остальные всё равно сохраняются.
        log = self.play(self.load(STORE), self.variables())
        self.assertEqual(sorted(path.name for path in self.store.iterdir()), sorted(self.files[:2]))
        self.assertEqual(sorted(path.name for path in (self.cache / "amneziawg").iterdir()), sorted(self.files[:2]))
        self.assertEqual((self.cache / "amneziawg" / self.files[0]).read_bytes(), self.files[0].encode())
        self.assertNotIn("Пакеты AmneziaWG не сохранены", log)
        # Повторный запуск ничего не копирует заново.
        again = self.play(self.load(STORE), self.variables())
        self.assertIn("changed=0", again)
        # Копия на управляющем узле испорчена (оборванная передача): сервер
        # заменяет её своим пакетом без чьего-либо участия.
        (self.cache / "amneziawg" / self.files[0]).write_bytes(b"cut")
        self.play(self.load(STORE), self.variables())
        self.assertEqual((self.cache / "amneziawg" / self.files[0]).read_bytes(), self.files[0].encode())

    def test_download_that_was_cut_short_does_not_reach_the_store(self) -> None:
        # Кэш apt очищен, пакет скачивается из PPA. Оборванная загрузка не оставляет
        # в хранилище файла, который потом приняли бы за пакет: ни откат, ни новый
        # сервер его не получат.
        whole = build_package(self.work / "ppa", "kalimera-test-wg", "1.0-1")
        cases = (
            (["/bin/sh", "-c", 'cp "$0" .', str(whole)], [self.files[0]]),
            (["/bin/sh", "-c", 'head -c 40 "$0" > kalimera-test-wg_1.0-1_all.deb', str(whole)], []),
        )
        for argv, expected in cases:
            with self.subTest(expected=expected):
                shutil.rmtree(self.store, ignore_errors=True)
                shutil.rmtree(self.cache, ignore_errors=True)
                log = self.play(self.load(STORE), self.variables(amneziawg_download_argv=argv))
                self.assertEqual(sorted(path.name for path in self.store.iterdir()), expected)
                controller = self.cache / "amneziawg"
                self.assertEqual(sorted(path.name for path in controller.iterdir()) if controller.exists() else [],
                                 expected)
                self.assertNotIn("Пакеты AmneziaWG не сохранены", log)
        # Одна команда на все недостающие пакеты и короткое ожидание.
        defaults = yaml.safe_load((ROOT / "roles/amneziawg/defaults/main.yml").read_text(encoding="utf-8"))
        self.assertEqual(defaults["amneziawg_download_argv"][:2], ["/usr/bin/apt-get", "download"])
        self.assertIn("Acquire::https::Timeout=15", defaults["amneziawg_download_argv"])
        self.assertIn("Acquire::Retries=0", defaults["amneziawg_download_argv"])

    def controller_set(self) -> Path:
        """Копия на управляющем узле: настоящие пакеты версий каскада."""
        controller = self.cache / "amneziawg"
        build_package(controller, "kalimera-test-wg", "1.0-1")
        build_package(controller, "kalimera-test-wg-dkms", "1.0-1")
        build_package(controller, "kalimera-test-wg-tools", "2:1.0-1", "amd64")
        self.assertEqual(sorted(path.name for path in controller.iterdir()), sorted(self.files))
        return controller

    def test_new_server_installs_the_whole_set_from_the_copy(self) -> None:
        controller = self.controller_set()
        # Пакет другой архитектуры и другой версии новому серверу не подходят.
        build_package(controller, "kalimera-test-wg-tools", "2:1.0-1", "arm64")
        build_package(controller, "kalimera-test-wg", "0.9-1")
        self.play(self.load(RESTORE), self.variables())
        installed = self.log.read_text(encoding="utf-8").split()
        self.assertEqual(installed, [str(self.store / name) for name in self.files])
        self.assertEqual(sorted(path.name for path in self.store.iterdir()), sorted(self.files))

    def test_file_in_the_copy_must_be_the_package_its_name_says(self) -> None:
        # Имя файла ничего не доказывает: передача могла оборваться, а под именем
        # нужной версии мог оказаться другой пакет. Такой набор не ставится.
        for spoil in ("cut", "empty", "other-version", "other-package"):
            with self.subTest(spoil=spoil):
                shutil.rmtree(self.cache, ignore_errors=True)
                shutil.rmtree(self.store, ignore_errors=True)
                controller = self.controller_set()
                target = controller / self.files[1]
                if spoil == "cut":
                    # Заголовок с именем и версией цел, оборвано содержимое.
                    target.write_bytes(target.read_bytes()[:-60])
                elif spoil == "empty":
                    target.write_bytes(b"")
                elif spoil == "other-version":
                    build_package(controller, "kalimera-test-wg-dkms", "0.9-1", file_name=self.files[1])
                else:
                    build_package(controller, "something-else", "1.0-1", file_name=self.files[1])
                log = self.play(self.load(RESTORE), self.variables(), expect=2)
                self.assertIn("повреждены или не той версии", log)
                self.assertIn("пакеты заново придут с работающего сервера", log)
                self.assertFalse(self.log.exists(), "набор с чужим файлом не ставится")

    def test_incomplete_copy_stops_with_the_way_out(self) -> None:
        controller = self.cache / "amneziawg"
        controller.mkdir(parents=True)
        build_package(controller, "kalimera-test-wg", "1.0-1")
        log = self.play(self.load(RESTORE), self.variables(), expect=2)
        self.assertIn("PPA AmneziaWG больше не отдаёт версию каскада", log)
        self.assertIn("kalimera-deploy --resume --update-amneziawg", log)
        self.assertFalse(self.log.exists(), "неполный набор не ставится")

    def test_version_that_is_installed_or_offered_needs_no_copy(self) -> None:
        # Пакет, который установлен в этой системе нужной версии: копия не нужна,
        # даже если она есть.
        version = subprocess.run(["dpkg-query", "-W", "-f=${Version}", "bash"], capture_output=True, text=True,
                                 check=True).stdout.strip()
        controller = self.cache / "amneziawg"
        controller.mkdir(parents=True)
        log = self.play(self.load(RESTORE), self.variables(amneziawg_resolved_packages=[f"bash={version}"]))
        self.assertFalse(self.log.exists())
        self.assertFalse(self.store.exists())
        self.assertIn("changed=0", log)
        # На таком сервере выполняется один запрос к dpkg: к источникам пакетов
        # обращаться незачем.
        self.assertNotIn("(item=", log.split("Версии пакетов AmneziaWG, которые отдаёт PPA")[1].split("TASK")[0])

    def test_installed_package_on_hold_counts_as_installed(self) -> None:
        # Обслуживание удерживает пакеты AmneziaWG (apt-mark hold); после оборванного
        # обслуживания отметка остаётся, и dpkg печатает «hi». Раньше такие пакеты
        # считались отсутствующими: если PPA уже отдавал другую версию, обычный
        # deploy останавливался на исправном сервере.
        tasks = self.load(RESTORE)
        self.assertEqual(tasks[0]["name"], "Версии пакетов AmneziaWG, которые уже установлены")
        listing = [f"hi {package}" for package in self.packages]
        tasks[0] = {"name": tasks[0]["name"], "ansible.builtin.set_fact": {
            "amneziawg_present_versions": {"stdout_lines": listing}}}
        log = self.play(tasks, self.variables())
        self.assertIn("changed=0", log)
        self.assertFalse(self.log.exists())
        self.assertNotIn("(item=", log.split("Версии пакетов AmneziaWG, которые отдаёт PPA")[1].split("TASK")[0])
        # Пакет с ошибкой установки или удалённый с настройками установленным не считается.
        for status in ("rc ", "iU ", "un "):
            tasks[0]["ansible.builtin.set_fact"]["amneziawg_present_versions"]["stdout_lines"] = [
                f"{status}{package}" for package in self.packages]
            log = self.play(tasks, self.variables(), expect=2)
            self.assertIn("PPA AmneziaWG больше не отдаёт версию каскада", log)

    def test_package_that_only_left_its_settings_is_not_taken_for_installed(self) -> None:
        # Пакет удалён, но не вычищен: dpkg по-прежнему называет его версию.
        # Настоящий вывод dpkg-query этой системы с таким состоянием.
        listing = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}${Package}=${Version}\n"],
                                 capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertTrue(any(line.startswith("ii ") for line in listing))
        removed = next((line for line in listing if line.startswith("rc ")), "")
        if not removed:
            self.skipTest("в этой системе нет пакета в состоянии «удалён, настройки остались»")
        log = self.play(self.load(RESTORE), self.variables(amneziawg_resolved_packages=[removed[3:].strip()]),
                        expect=None)
        self.assertIn("(item=", log.split("Версии пакетов AmneziaWG, которые отдаёт PPA")[1].split("TASK")[0])

    def test_version_the_source_still_offers_is_left_to_apt(self) -> None:
        # Настоящий вывод apt-cache madison: пакет не установлен, но источник его
        # отдаёт. Копия не нужна - дальше его поставит обычная задача установки.
        offered = ""
        for name in ("hello", "sl", "cowsay", "tree", "jq", "nano"):
            installed = subprocess.run(["dpkg-query", "-W", "-f=${Status}", name], capture_output=True, text=True,
                                       check=False).stdout
            lines = subprocess.run(["apt-cache", "madison", name], capture_output=True, text=True,
                                   check=False).stdout.splitlines()
            if "install ok installed" not in installed and lines:
                offered = f"{name}={lines[0].split('|')[1].strip()}"
                break
        if not offered:
            self.skipTest("в этой системе нет пакета, который не установлен, но есть в источниках apt")
        log = self.play(self.load(RESTORE), self.variables(amneziawg_resolved_packages=[offered]))
        self.assertFalse(self.log.exists())
        self.assertIn("changed=0", log)
        # Другой версии того же пакета источник не отдаёт: без копии запуск останавливается.
        log = self.play(self.load(RESTORE), self.variables(
            amneziawg_resolved_packages=[offered.split("=")[0] + "=0.0.0-never"]), expect=2)
        self.assertIn("PPA AmneziaWG больше не отдаёт версию каскада", log)


@unittest.skipUnless(shutil.which("dpkg-query"), "нужен dpkg-query")
class RoleContextTests(RealAnsibleCase):
    """Новые задачи включаются из настоящих файлов ролей, в окружении роли.

    Общие файлы подключаются по пути от каталога роли
    ({{ role_path }}/../common/tasks/...), а файлы роли amneziawg - по имени.
    Проверка синтаксиса playbook такие включения не загружает: ошибка в пути
    или в переданных переменных остановила бы обычный deploy уже на сервере.
    Здесь из каждой роли берутся её настоящие задачи - копия, загрузка,
    сохранение копии - и выполняются настоящим Ansible как роль.
    """

    PACKAGES = {
        # роль: (файл задач, задача загрузки, переменные места и суммы)
        "front": ("main.yml", "Скачивание: закреплённый релиз Xray-core"),
        "sing_box": ("main.yml", "Загрузка: прокси sing-box - этап 4"),
        "transit_tls": ("main.yml", "Загрузка закреплённого пакета sing-box"),
        "exit_warp": ("main.yml", "Загрузка закреплённого выпуска usque"),
        "awg3_transit": ("main.yml", "Загрузка закреплённого компилятора Go"),
    }

    def setUp(self) -> None:
        super().setUp()
        self.roles = self.work / "roles"
        # Общие файлы лежат там же, где в проекте: рядом с ролями, в roles/common/tasks.
        # Это те же задачи без владельца root: стенд работает без прав root.
        (self.roles / "common" / "tasks").mkdir(parents=True)
        for source in (SEED, KEEP):
            (self.roles / "common" / "tasks" / source.name).write_text(
                yaml.safe_dump(self.unowned(self.load(source)), allow_unicode=True, sort_keys=False),
                encoding="utf-8")
        for role, (file_name, download) in self.PACKAGES.items():
            tasks = WiringTests.flat(self.load(ROOT / "roles" / role / "tasks" / file_name))
            index = next(position for position, task in enumerate(tasks) if task.get("name") == download)
            chosen = tasks[index - 1:index + 2]
            if role == "exit_warp":
                # Программа wgcf: три задачи из попытки регистрации и сохранение с
                # уже зарегистрированного сервера.
                register = WiringTests.flat(self.load(ROOT / "roles/exit_warp/tasks/register.yml"))
                position = next(index for index, task in enumerate(register)
                                if task.get("name") == "Загрузка закреплённой программы wgcf")
                attempt = register[position - 1:position + 2]
                for task in attempt:
                    # В роли эти задачи стоят внутри попытки регистрации, которая
                    # подключается только при включённом выходе через WARP.
                    task["when"] = ["awg_node_role == 'exit'", "exit_warp_enabled | bool"]
                chosen = chosen + attempt + [
                    task for task in tasks
                    if task.get("name") == "Копия на управляющем узле: программа wgcf с зарегистрированного сервера"]
            self.write_role(role, chosen)
        amneziawg = self.load(ROOT / "roles/amneziawg/tasks/main.yml")
        wanted = (
            "Копия на управляющем узле: ключ PPA AmneziaWG для нового сервера",
            "Копия на управляющем узле: сохранение ключа PPA AmneziaWG",
            "Пакеты AmneziaWG из копии на управляющем узле, если версии каскада уже нет в PPA",
            "Пакеты установленной версии AmneziaWG - в хранилище и на управляющий узел",
        )
        self.write_role("amneziawg", [task for task in amneziawg if task.get("name") in wanted])
        for name in ("package-restore.yml", "package-store.yml"):
            tasks = self.unowned(self.load(ROOT / "roles/amneziawg/tasks" / name))
            (self.roles / "amneziawg" / "tasks" / name).write_text(
                yaml.safe_dump(tasks, allow_unicode=True, sort_keys=False), encoding="utf-8")
        self.bash = subprocess.run(["dpkg-query", "-W", "-f=${Version}", "bash"], capture_output=True, text=True,
                                   check=True).stdout.strip()

    def write_role(self, role: str, tasks: list) -> None:
        for task in tasks:
            # Недоступный источник не ждёт повторов по десять секунд.
            for key in ("retries", "delay", "until"):
                task.pop(key, None)
        directory = self.roles / role / "tasks"
        directory.mkdir(parents=True)
        (directory / "main.yml").write_text(
            yaml.safe_dump(self.unowned(tasks), allow_unicode=True, sort_keys=False), encoding="utf-8")

    def content(self, name: str) -> bytes:
        return f"pinned {name} ".encode() * 512

    def checksum(self, name: str) -> str:
        return "sha256:" + hashlib.sha256(self.content(name)).hexdigest()

    def variables(self, server: Path) -> dict:
        """Переменные ролей: всё включено, источники недоступны, места - в каталоге «сервера»."""
        def pinned(name: str) -> dict:
            return {"x86_64": {"url": UNREACHABLE, "checksum": self.checksum(name)}}

        return {
            "ansible_facts": {"architecture": "x86_64"}, "awg_node_role": "exit",
            "front_relay_enabled": True, "front_xray_packages": pinned("xray"),
            "front_xray_package_cache": str(server / "xray.zip"),
            "entry_ru_proxy_enabled": True, "reality_fallback_enabled": False,
            "entry_sing_box_packages": pinned("sing-box"), "sing_box_package_cache": str(server / "sing-box.deb"),
            "transit_tls_enabled": True, "transit_tls_package": pinned("transit")["x86_64"],
            "transit_tls_package_cache": str(server / "transit.deb"),
            "exit_warp_enabled": True, "exit_warp_masque_enabled": True,
            "exit_warp_masque_packages": pinned("usque"), "exit_warp_masque_archive_path": str(server / "usque.zip"),
            "exit_warp_wgcf_packages": pinned("wgcf"), "exit_warp_wgcf_path": str(server / "wgcf"),
            "awg3_transit_enabled": True, "awg3_cache_root": str(server),
            "awg3_go_archives": {"x86_64": {"filename": "go.tar.gz", "checksum": self.checksum("go")}},
            "amneziawg_ppa_keyring_path": str(server / "ppa.asc"),
            "amneziawg_ppa_fingerprint": "75C9DD72C799870E310542E24166F2C257290828",
            # Ключ на сервере уже верный: задача его загрузки пропущена.
            "amneziawg_ppa_key_download": {"changed": False, "skipped": True},
            "awg_package_refresh": False,
            "amneziawg_resolved_packages": [f"bash={self.bash}"],
            "amneziawg_package_store_dir": str(server / "store"),
            "amneziawg_apt_archive_dir": str(server / "apt-archives"),
            "amneziawg_controller_store": str(self.cache / "amneziawg"),
            "amneziawg_deb_architecture": "amd64",
            # Установка из копии здесь не нужна: если бы она началась, запуск упал бы.
            "amneziawg_local_install_argv": ["/bin/false"],
            # Вместо apt-get download: стенд не ходит в сеть.
            "amneziawg_download_argv": ["/bin/true"],
        }

    FILES = {"xray": "xray.zip", "sing-box": "sing-box.deb", "transit": "transit.deb", "usque": "usque.zip",
             "wgcf": "wgcf", "go": "go.tar.gz"}

    def test_installed_server_fills_the_copy_and_a_new_server_is_built_from_it(self) -> None:
        roles = ["front", "sing_box", "transit_tls", "exit_warp", "awg3_transit", "amneziawg"]
        # Сервер, на котором всё установлено: первый обычный запуск после обновления
        # каскада. Источники недоступны, но ничего скачивать и не нужно.
        old = self.server / "old"
        (old / "apt-archives").mkdir(parents=True)
        for name, file_name in self.FILES.items():
            (old / file_name).write_bytes(self.content(name))
        (old / "ppa.asc").write_text("PPA KEY\n", encoding="utf-8")
        package = f"bash_{self.bash.replace(':', '%3a')}_amd64.deb"
        (old / "apt-archives" / package).write_bytes(b"deb")
        log = self.play([], self.variables(old), roles=roles)
        self.assertIn("failed=0", log)
        for name in self.FILES:
            cached = self.cache / self.checksum(name).replace(":", "-")
            self.assertEqual(cached.read_bytes(), self.content(name), name)
        key = self.cache / "gpg-75c9dd72c799870e310542e24166f2c257290828"
        self.assertEqual(key.read_text(encoding="utf-8"), "PPA KEY\n")
        # Пакет установленной версии: из кэша apt в хранилище сервера и в копию.
        self.assertEqual((old / "store" / package).read_bytes(), b"deb")
        self.assertEqual((self.cache / "amneziawg" / package).read_bytes(), b"deb")
        self.assertNotIn("Пакеты AmneziaWG не сохранены", log)
        # Второй обычный запуск на том же сервере ничего не меняет.
        again = self.play([], self.variables(old), roles=roles)
        self.assertIn("changed=0", again)
        self.assertIn("failed=0", again)

        # Новый сервер: на нём ничего нет, источники недоступны. Всё приходит из копии.
        new = self.server / "new"
        (new / "apt-archives").mkdir(parents=True)
        log = self.play([], self.variables(new), roles=roles)
        self.assertIn("failed=0", log)
        for name, file_name in self.FILES.items():
            self.assertEqual((new / file_name).read_bytes(), self.content(name), name)
        self.assertEqual((new / "wgcf").stat().st_mode & 0o777, 0o755)
        self.assertEqual((new / "ppa.asc").read_text(encoding="utf-8"), "PPA KEY\n")
        # Версия установлена (здесь это bash этой системы): из копии ничего не
        # ставится - иначе запуск упал бы на подставленной команде установки.

    def test_feature_that_is_off_touches_nothing(self) -> None:
        # Функции выключены: включения пропущены вместе с загрузкой, и переменные
        # их пакетов не нужны вовсе.
        server = self.server / "plain"
        (server / "apt-archives").mkdir(parents=True)
        variables = self.variables(server)
        variables.update({"front_relay_enabled": False, "entry_ru_proxy_enabled": False,
                          "transit_tls_enabled": False, "exit_warp_enabled": False,
                          "awg3_transit_enabled": False})
        for name in ("front_xray_packages", "entry_sing_box_packages", "transit_tls_package",
                     "exit_warp_masque_packages", "exit_warp_wgcf_packages", "awg3_go_archives"):
            del variables[name]
        log = self.play([], variables, roles=["front", "sing_box", "transit_tls", "exit_warp", "awg3_transit"])
        self.assertIn("failed=0", log)
        self.assertIn("changed=0", log)
        self.assertFalse(self.cache.exists())


if __name__ == "__main__":
    unittest.main()
