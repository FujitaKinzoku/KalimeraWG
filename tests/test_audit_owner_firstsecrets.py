"""Аудит 2026-12-22, решение владельца по F9: секреты первой установки на диске.

Первая установка пишет секреты на постоянный диск: на ENTRY, который сам
управляет каскадом, - пароль Vault, управляющий ключ SSH и конфигурацию первого
клиента, на каждом сервере - конфигурации служб. В конце первого применения роль
runtime_secrets переносит их в хранилище в памяти. Оригиналы kalimera-secretctl
link только удалял (unlink, rmtree): содержимое оставалось в свободных блоках
диска и читалось из его образа.

Записать пароль Vault и управляющий ключ сразу в память нельзя. До первого
сохранения хранилища зашифрованного пакета ещё нет, а серверы уже пускают только
по этому ключу: перезагрузка ENTRY в такой момент оставила бы владельца без
входа на серверы. Поэтому до первого сохранения эти файлы лежат на диске, а при
переносе в хранилище их содержимое затирается на месте. Нули пишутся только
после того, как снятие имени файла дошло до диска: иначе обрыв питания вернул бы
файл под прежним именем уже с нулями. Если затереть не удалось, deploy это
показывает; если хранилище после перезагрузки ENTRY закрыто, установщик называет
команду, которая его открывает.

kalimera-secretctl здесь настоящий, на стенде из tests/test_audit_medium_secrets.py.
Что стало с блоками удалённого файла, видно через дескриптор, открытый до
переноса: он держит тот же файл и после снятия имени. Мастер установки
проходится целиком, на стенде из tests/test_one_run_install.py.

Здесь же остаток HEALTH-05. Шлюз администратора без пароля sudo выполняет только
просмотр, но форма vless-user backup на FRONT оставалась открытой: ею установщик
читал реестр пользователей при замене FRONT. Теперь он читает реестр под именем
шлюза с паролем и передаёт пароль sudo из Vault стандартным вводом ssh.
Установщик здесь настоящий, ssh и sudo «сервера» - подставные программы, шлюз -
настоящий шаблон роли security; тот же вызов проверен настоящими ssh и sshd.
"""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).parent))
import test_audit_medium_secrets as secrets_base  # noqa: E402
import test_first_login_key as key_login  # noqa: E402
import test_kalimera_remote as channel  # noqa: E402
import test_one_run_install as wizard  # noqa: E402

ROOT = Path(__file__).parents[1]
ROLE_TASKS = ROOT / "roles" / "runtime_secrets" / "tasks" / "main.yml"

# Запуск kalimera-secretctl с записью каждого fsync файла, у которого уже нет
# имени: номер файла, его размер и состоит ли содержимое из одних нулей. Так
# видно, что на диск сброшены именно нули и до закрытия файла: после закрытия
# файловая система освобождает блоки, не записывая в них ничего.
TRACER = '''
import json
import os
import runpy
import stat
import sys

log, program = sys.argv[1], sys.argv[2]
sys.argv = [program, *sys.argv[3:]]
real_fsync = os.fsync


def fsync(descriptor):
    status = os.fstat(descriptor)
    if stat.S_ISREG(status.st_mode) and status.st_nlink == 0:
        with open(f"/proc/self/fd/{descriptor}", "rb") as stream:
            data = stream.read()
        with open(log, "a", encoding="ascii") as stream:
            stream.write(json.dumps([status.st_ino, len(data), not any(data)]) + "\\n")
    return real_fsync(descriptor)


os.fsync = fsync
runpy.run_path(program, run_name="__main__")
'''

# Запуск kalimera-secretctl с записью порядка действий: снятие имени, создание
# ссылки, сброс каталога на диск (fsync), сброс всего (sync) и запись нулей в
# файл, у которого уже нет имени. С переменной STAND_DIRECTORY_FSYNC_FAILS сброс
# каталога кончается ошибкой ввода-вывода.
ORDER_TRACER = '''
import errno
import json
import os
import runpy
import stat
import sys

log, program = sys.argv[1], sys.argv[2]
sys.argv = [program, *sys.argv[3:]]
real = {name: getattr(os, name) for name in ("unlink", "symlink", "write", "fsync", "sync")}


def note(*event):
    with open(log, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(event) + "\\n")


def unlink(path, *arguments, **options):
    note("unlink", os.fspath(path))
    return real["unlink"](path, *arguments, **options)


def symlink(source, link, *arguments, **options):
    result = real["symlink"](source, link, *arguments, **options)
    note("symlink", os.fspath(link))
    return result


def write(descriptor, data):
    status = os.fstat(descriptor)
    if stat.S_ISREG(status.st_mode) and status.st_nlink == 0 and not any(data):
        note("zeros", status.st_ino)
    return real["write"](descriptor, data)


def fsync(descriptor):
    status = os.fstat(descriptor)
    directory = stat.S_ISDIR(status.st_mode)
    if directory and os.environ.get("STAND_DIRECTORY_FSYNC_FAILS"):
        raise OSError(errno.EIO, os.strerror(errno.EIO))
    result = real["fsync"](descriptor)
    if directory:
        note("directory", status.st_ino)
    return result


def sync():
    result = real["sync"]()
    note("sync")
    return result


os.unlink, os.symlink, os.write, os.fsync, os.sync = unlink, symlink, write, fsync, sync
runpy.run_path(program, run_name="__main__")
'''

ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(candidate) for candidate in [Path(sys.executable).with_name("ansible-playbook")] if candidate.is_file()), ""
)


def secret() -> bytes:
    """Содержимое файла секрета: создаётся на время теста."""
    return os.urandom(24).hex().encode("ascii") + b"\n"


@unittest.skipUnless(secrets_base.vault_available(), "нужны ssss и cryptography")
class F9PlaintextIsOverwrittenWhenTheStoreTakesIt(unittest.TestCase):
    """F9. Секреты первой установки оставались в свободных блоках диска.

    link снимал с файла имя, и только. Теперь содержимое файла, принятого в
    хранилище, перезаписывается нулями и сбрасывается на диск. Файл, у которого
    имя осталось, не трогается: иначе следующий adopt принял бы в хранилище нули.
    """

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        # Как на ENTRY, который сам управляет каскадом: два отдельных файла
        # установщика и каталог конфигураций со ссылкой внутри, как у certbot.
        self.password = self.dir / "home" / ".config" / "awg-iac" / "production-vault.pass"
        self.key = self.dir / "home" / ".ssh" / "awg-iac-production"
        self.configs = self.dir / "etc" / "letsencrypt"
        self.files = {
            self.password: secret(),
            self.key: secret() * 40,
            self.configs / "renewal.conf": secret(),
            self.configs / "archive" / "key.pem": secret() * 3,
        }
        for path, content in self.files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(0o600)
        (self.configs / "live").mkdir()
        (self.configs / "live" / "key.pem").symlink_to("../archive/key.pem")
        self.vault = secrets_base.Vault(
            self.dir / "vault",
            [
                (self.password, "controller/production-vault.pass"),
                (self.key, "controller/awg-iac-production"),
                (self.configs, "letsencrypt"),
            ],
        )

    def hold(self, paths) -> dict[Path, int]:
        """Открыть файлы на диске до переноса: дескриптор покажет их блоки и после удаления."""
        held = {}
        for path in paths:
            held[path] = os.open(path, os.O_RDONLY)
            self.addCleanup(os.close, held[path])
        return held

    def assert_overwritten(self, descriptor: int, content: bytes, path: Path) -> None:
        self.assertEqual(os.fstat(descriptor).st_nlink, 0, f"{path}: файл остался на диске под именем")
        self.assertEqual(
            os.pread(descriptor, len(content) + 1, 0),
            bytes(len(content)),
            f"{path}: содержимое осталось в блоках удалённого файла",
        )

    def test_disk_copies_are_overwritten_and_the_store_keeps_the_secrets(self) -> None:
        held = self.hold(self.files)
        self.vault.open()
        for path, content in self.files.items():
            self.assert_overwritten(held[path], content, path)
        # По прежним путям отвечает хранилище, и секреты в нём целы.
        for link in (self.password, self.key, self.configs):
            self.assertTrue(link.is_symlink(), link)
            self.assertTrue(link.resolve().is_relative_to(self.vault.runtime), link)
        inner = self.configs / "live" / "key.pem"
        self.assertTrue(inner.is_symlink())
        for path, content in self.files.items():
            self.assertEqual(path.read_bytes(), content, path)
        self.assertEqual(inner.read_bytes(), self.files[self.configs / "archive" / "key.pem"])
        # И после перезагрузки: в зашифрованный пакет попали секреты, а не нули.
        self.vault.reboot()
        for path, content in self.files.items():
            self.assertEqual(path.read_bytes(), content, path)

    def test_zeros_reach_the_disk_before_the_blocks_are_freed(self) -> None:
        self.vault.must("adopt", peer=True)
        self.vault.must("seal", peer=True)
        inodes = {path: path.stat().st_ino for path in self.files}
        tracer = self.dir / "tracer.py"
        tracer.write_text(TRACER, encoding="utf-8")
        log = self.dir / "fsync.log"
        result = subprocess.run(
            [sys.executable, str(tracer), str(log), str(self.vault.program), "link"],
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "KALIMERA_SECRET_CONFIG": str(self.vault.config)},
        )
        self.assertEqual((result.returncode, result.stdout.strip(), result.stderr), (0, "changed", ""))
        lines = log.read_text(encoding="ascii").splitlines() if log.exists() else []
        flushed = {inode: (size, zeros) for inode, size, zeros in map(json.loads, lines)}
        for path, content in self.files.items():
            self.assertEqual(
                flushed.get(inodes[path]), (len(content), True),
                f"{path}: нули не сброшены на диск, пока файл ещё занимал свои блоки",
            )
        self.vault.must("verify")

    def traced_link(self, vault, **environment: str) -> tuple[subprocess.CompletedProcess, list[list]]:
        """link с записью порядка действий: снятие имён, сброс каталогов, запись нулей."""
        tracer = self.dir / "order-tracer.py"
        tracer.write_text(ORDER_TRACER, encoding="utf-8")
        log = self.dir / "order.log"
        log.unlink(missing_ok=True)
        result = subprocess.run(
            [sys.executable, str(tracer), str(log), str(vault.program), "link"],
            capture_output=True, text=True, timeout=120,
            env={**os.environ, "KALIMERA_SECRET_CONFIG": str(vault.config), **environment},
        )
        events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
        return result, events

    def test_removal_of_the_names_reaches_the_disk_before_the_first_zero(self) -> None:
        # Нули fsync файла пишет на место сразу, а снятие имени попадает в журнал
        # файловой системы позже. Обрыв питания между ними возвращал файл под
        # прежним именем с нулями вместо секрета, и следующий adopt принимал нули
        # в хранилище. Каталог пути сбрасывается на диск до первой записи нулей.
        self.vault.must("adopt", peer=True)
        self.vault.must("seal", peer=True)
        inodes = {path: path.stat().st_ino for path in self.files}
        managed = {
            self.password: [self.password],
            self.key: [self.key],
            self.configs: [path for path in self.files if self.configs in path.parents],
        }
        parents = {path: path.parent.stat().st_ino for path in managed}
        result, events = self.traced_link(self.vault)
        self.assertEqual((result.returncode, result.stdout.strip(), result.stderr), (0, "changed", ""))
        for path, files in managed.items():
            linked = events.index(["symlink", str(path)])
            self.assertIn(
                ["directory", parents[path]], events[linked:],
                f"{path}: каталог не сброшен на диск после замены пути ссылкой",
            )
            flushed = events.index(["directory", parents[path]], linked)
            for file in files:
                self.assertIn(["zeros", inodes[file]], events, f"{file}: содержимое не затёрто")
                self.assertLess(
                    flushed, events.index(["zeros", inodes[file]]),
                    f"{file}: нули записаны раньше, чем снятие имени дошло до диска",
                )
        self.vault.must("verify")

    def test_file_beyond_the_reserve_loses_its_name_on_disk_before_its_content(self) -> None:
        # Файлы сверх запаса дескрипторов удаляются и затираются по одному, до
        # замены пути ссылкой: у каждого свой сброс каталога между этими шагами.
        reserve = re.search(r"^WIPE_HELD_FILES = (\d+)$", self.vault.program.read_text(encoding="utf-8"), re.M)
        self.assertIsNotNone(reserve, "kalimera-secretctl не затирает содержимое удаляемых файлов")
        tree = self.dir / "etc" / "awg"
        files = {tree / f"list-{index // 50}" / f"{index}.txt": secret() for index in range(int(reserve[1]) + 5)}
        for path, content in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        vault = secrets_base.Vault(self.dir / "large", [(tree, "awg")])
        vault.must("adopt", peer=True)
        vault.must("seal", peer=True)
        inodes = {path: path.stat().st_ino for path in files}
        parents = {path: path.parent.stat().st_ino for path in files}
        result, events = self.traced_link(vault)
        self.assertEqual((result.returncode, result.stdout.strip(), result.stderr), (0, "changed", ""))
        linked = events.index(["symlink", str(tree)])
        early = [path for path in files if events.index(["zeros", inodes[path]]) < linked]
        self.assertEqual(len(early), 5)
        for path in early:
            removed = events.index(["unlink", str(path)])
            wiped = events.index(["zeros", inodes[path]])
            self.assertIn(
                ["directory", parents[path]], events[removed:wiped],
                f"{path}: нули записаны раньше, чем снятие имени дошло до диска",
            )
        vault.must("verify")

    @unittest.skipIf(os.geteuid() == 0, "root удаляет каталог и из каталога без права записи")
    def test_after_a_failed_removal_everything_is_flushed_before_the_first_zero(self) -> None:
        # Удаление оборвалось: какие каталоги успели измениться, не известно.
        # До первой записи нулей на диск сбрасывается всё (sync).
        tree = self.dir / "etc" / "awg"
        locked = tree / "locked"
        removed = locked / "lists" / "first.json"
        content = secret()
        removed.parent.mkdir(parents=True)
        removed.write_bytes(content)
        vault = secrets_base.Vault(self.dir / "failing", [(tree, "awg")])
        vault.must("adopt", peer=True)
        vault.must("seal", peer=True)
        held = self.hold([removed])
        # Файл удаляется, а его каталог из каталога без права записи - нет.
        locked.chmod(0o555)
        self.addCleanup(lambda: locked.is_dir() and not tree.is_symlink() and locked.chmod(0o755))
        result, events = self.traced_link(vault)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(tree.is_symlink())
        self.assert_overwritten(held[removed], content, removed)
        zeros = [index for index, event in enumerate(events) if event[0] == "zeros"]
        self.assertIn(["sync"], events[:zeros[0]], "нули записаны раньше, чем снятие имён дошло до диска")

    def test_content_is_left_alone_when_the_removal_cannot_be_flushed(self) -> None:
        # Сброс каталога не удался: порядок «имя снято, потом нули» ничем не
        # обеспечен. Файлы удаляются, как раньше, без затирания, и об этом сказано.
        held = self.hold(self.files)
        self.vault.must("adopt", peer=True)
        self.vault.must("seal", peer=True)
        result, events = self.traced_link(self.vault, STAND_DIRECTORY_FSYNC_FAILS="1")
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "changed"), result.stderr)
        self.assertEqual([event for event in events if event[0] == "zeros"], [])
        for path, content in self.files.items():
            self.assertEqual(os.fstat(held[path]).st_nlink, 0, path)
            self.assertEqual(os.pread(held[path], len(content) + 1, 0), content, f"{path}: затёрт без сброса каталога")
        self.assertEqual(
            result.stderr.splitlines(),
            [
                f"Runtime-секреты: содержимое {path} не затёрто на диске: {os.strerror(errno.EIO)}"
                for path in (self.password, self.key, self.configs)
            ],
        )
        self.vault.must("verify")
        for path, content in self.files.items():
            self.assertEqual(path.read_bytes(), content, path)

    def test_tree_larger_than_the_descriptor_reserve_is_overwritten_whole(self) -> None:
        # Дескрипторы держатся открытыми с запасом ниже предела процесса (1024):
        # файлы сверх запаса не должны остаться незатёртыми.
        reserve = re.search(r"^WIPE_HELD_FILES = (\d+)$", self.vault.program.read_text(encoding="utf-8"), re.M)
        self.assertIsNotNone(reserve, "kalimera-secretctl не затирает содержимое удаляемых файлов")
        tree = self.dir / "etc" / "awg"
        files = {tree / f"list-{index // 50}" / f"{index}.txt": secret() for index in range(int(reserve[1]) + 12)}
        for path, content in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        vault = secrets_base.Vault(self.dir / "large", [(tree, "awg")])
        held = self.hold(files)
        vault.must("adopt", peer=True)
        vault.must("seal", peer=True)
        linked = vault.ctl("link", peer=True)
        self.assertEqual((linked.returncode, linked.stdout.strip(), linked.stderr), (0, "changed", ""))
        vault.must("verify")
        for path, content in files.items():
            self.assert_overwritten(held[path], content, path)
            self.assertEqual(path.read_bytes(), content, path)

    def test_file_with_a_second_name_keeps_its_content(self) -> None:
        # Вторая жёсткая ссылка вне управляемого пути: данные принадлежат и ей.
        second = self.dir / "second-name"
        os.link(self.key, second)
        self.vault.open()
        self.assertTrue(self.key.is_symlink())
        self.assertEqual(second.read_bytes(), self.files[self.key])
        self.assertEqual(self.key.read_bytes(), self.files[self.key])

    @unittest.skipIf(os.geteuid() == 0, "root удаляет файл и из каталога без права записи")
    def test_failed_link_leaves_every_named_file_intact(self) -> None:
        # Удаление обрывается на каталоге без права записи. Файл, который остался
        # под своим именем, обязан быть цел: следующий deploy снова принимает его
        # в хранилище (adopt). Затёрт может быть только файл, которого уже нет.
        tree = self.dir / "etc" / "awg"
        locked = tree / "locked"
        files = {
            self.dir / "etc" / "monitor.env": secret(),
            tree / "open" / "first.json": secret(),
            tree / "open" / "second.json": secret(),
            locked / "kept.json": secret(),
        }
        for path, content in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        vault = secrets_base.Vault(
            self.dir / "failing", [(self.dir / "etc" / "monitor.env", "telegram/monitor.env"), (tree, "awg")]
        )
        vault.must("adopt", peer=True)
        vault.must("seal", peer=True)
        held = self.hold(files)
        locked.chmod(0o555)
        self.addCleanup(lambda: locked.is_dir() and not tree.is_symlink() and locked.chmod(0o755))
        failed = vault.ctl("link", peer=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse(tree.is_symlink())
        self.assertEqual((locked / "kept.json").read_bytes(), files[locked / "kept.json"])
        for path, content in files.items():
            if path.is_symlink() or not path.exists():
                self.assert_overwritten(held[path], content, path)
            else:
                self.assertEqual(os.pread(held[path], len(content) + 1, 0), content, f"{path}: файл под именем затёрт")
        # Причина устранена: повтор тех же шагов роли доводит перенос до конца.
        locked.chmod(0o755)
        vault.open()
        vault.reboot()
        for path, content in files.items():
            self.assertEqual(path.read_bytes(), content, path)

    def test_repeat_on_a_working_server_changes_nothing(self) -> None:
        # Обновление работающего каскада: пути уже ссылки, удалять и затирать нечего.
        self.vault.open()
        bundle = self.vault.bundle.read_bytes()
        copies = {path: path.resolve() for path in self.files}
        held = self.hold(copies.values())
        for action in ("adopt", "seal", "link"):
            result = self.vault.ctl(action, peer=True)
            self.assertEqual((result.returncode, result.stdout.strip(), result.stderr), (0, "unchanged", ""), action)
        self.assertEqual(self.vault.bundle.read_bytes(), bundle)
        for path, content in self.files.items():
            self.assertEqual(os.fstat(held[copies[path]]).st_nlink, 1, path)
            self.assertEqual(path.read_bytes(), content, path)

    def test_role_removes_disk_copies_only_after_the_bundle_is_written(self) -> None:
        # Затёртый оригинал не вернуть: к этому шагу секрет обязан быть в пакете.
        tasks = yaml.safe_load(ROLE_TASKS.read_text(encoding="utf-8"))
        actions = [
            task["ansible.builtin.command"]["argv"][1]
            for task in tasks
            if "{{ runtime_secrets_ctl_path }}" in task.get("ansible.builtin.command", {}).get("argv", [])[:1]
        ]
        self.assertEqual(actions, ["adopt", "seal", "link", "verify"])


class F9ControllerSecretsOutliveARebootBeforeTheFirstSeal(wizard.WizardCase):
    """F9. Почему пароль Vault и управляющий ключ не создаются сразу в памяти.

    Первое применение заменяет пароли root случайными и закрывает вход по
    паролю задолго до первого сохранения хранилища: дальше серверы открывает
    только управляющий ключ, а пароль sudo лежит в Vault. Память после
    перезагрузки пуста, зашифрованного пакета ещё нет: с секретами только в
    памяти перезагрузка ENTRY в этот промежуток лишила бы владельца и пароля
    Vault, и ключа, а серверы пришлось бы переустанавливать у хостера. Поэтому
    установщик держит их обычными файлами на диске и только называет роли
    runtime_secrets: та принимает их в хранилище после первого сохранения и
    затирает копии на диске.
    """

    def test_installer_keeps_them_as_plain_files_until_the_role_takes_them(self) -> None:
        password = self.home / ".config" / "awg-iac" / "production-vault.pass"
        key = self.home / ".ssh" / "awg-iac-production"
        client = self.state / "clients" / "vpn-user.conf"
        applied: list[dict[str, bool]] = []
        real_ansible = wizard.deploy.ansible

        def recording(repo, inventory, vault_password, playbook, *arguments, **options):
            if playbook == "playbooks/site.yml":
                self.assertEqual(vault_password, password)
                applied.append(
                    {path.name: path.is_file() and not path.is_symlink() for path in (password, key, client)}
                )
            return real_ansible(repo, inventory, vault_password, playbook, *arguments, **options)

        self.install(
            wizard.EVERYTHING,
            local_entry=True,
            patches=(mock.patch.object(wizard.deploy, "ansible", side_effect=recording),),
        )
        # Первое применение site.yml переводит серверы на вход по ключу: к этому
        # моменту секреты лежат там, где переживут перезагрузку.
        self.assertEqual(len(applied), 2)
        self.assertEqual(
            applied[0], {"production-vault.pass": True, "awg-iac-production": True, "vpn-user.conf": True}
        )
        # Сам установщик их не удаляет и не переносит: это делает роль после сохранения.
        self.assertTrue(password.is_file() and not password.is_symlink())
        self.assertTrue(key.is_file() and not key.is_symlink())
        # Роль получает те же пути: она перенесёт файлы в хранилище и затрёт их на диске.
        entry = self.entry_at_first_deploy
        self.assertEqual(entry["runtime_secrets_controller_vault_password_path"], str(password))
        self.assertEqual(entry["runtime_secrets_controller_ssh_private_key_path"], str(key))
        self.assertEqual(entry["runtime_secrets_controller_client_state_path"], str(client.parent))
        hosts = self.hosts_at_first_deploy["all"]["children"]
        self.assertEqual(hosts["exit"]["hosts"]["exit-managed"]["ansible_ssh_private_key_file"], str(key))


@unittest.skipUnless(
    ANSIBLE_PLAYBOOK and secrets_base.vault_available() and os.geteuid() != 0,
    "нужны ansible-playbook, ssss и cryptography; root открывает на запись любой файл",
)
class F9FailedOverwriteIsShownByTheDeploy(unittest.TestCase):
    """F9. О содержимом, которое не удалось затереть на диске, deploy молчал.

    link при такой ошибке не останавливается и пишет строку в stderr, а задача
    роли скрывает свой вывод (no_log): секрет оставался в свободных блоках диска,
    и владелец об этом не узнавал. Теперь следующая задача роли показывает эти
    строки; в них только путь и причина. Настоящий Ansible выполняет здесь
    настоящие задачи роли с настоящим kalimera-secretctl.
    """

    LINK = "Замена открытых постоянных путей ссылками на tmpfs"
    WARNING = "Предупреждение о содержимом, которое не затёрто на диске"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.tree = self.dir / "etc" / "letsencrypt"
        self.closed = self.tree / "archive" / "key.pem"
        self.files = {self.tree / "renewal.conf": secret(), self.closed: secret()}
        for path, content in self.files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.vault = secrets_base.Vault(self.dir / "vault", [(self.tree, "letsencrypt")])
        self.vault.must("adopt", peer=True)
        self.vault.must("seal", peer=True)
        self.role = yaml.safe_load(ROLE_TASKS.read_text(encoding="utf-8"))
        self.names = [task.get("name") for task in self.role]

    def deploy(self, enabled: bool = True) -> str:
        """Выполнить перенос и задачу сразу за ним так, как их выполняет роль."""
        self.assertIn(self.WARNING, self.names, "роль не показывает строки link о незатёртом содержимом")
        position = self.names.index(self.LINK)
        self.assertEqual(self.names[position + 1], self.WARNING)
        play = [{
            "name": "Сервер", "hosts": "localhost", "connection": "local", "gather_facts": False,
            "tasks": self.role[position:position + 2],
        }]
        (self.dir / "play.yml").write_text(
            yaml.safe_dump(play, allow_unicode=True, sort_keys=False), encoding="utf-8"
        )
        values = {"runtime_secrets_enabled": enabled, "runtime_secrets_ctl_path": str(self.vault.command)}
        environment = dict(
            os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False",
            ANSIBLE_INVENTORY_UNPARSED_WARNING="False", ANSIBLE_HOME=str(self.dir / "ansible"),
            ANSIBLE_LOCAL_TEMP=str(self.dir / "tmp"), ANSIBLE_REMOTE_TEMP=str(self.dir / "tmp"),
        )
        result = subprocess.run(
            [ANSIBLE_PLAYBOOK, "-i", "localhost,", str(self.dir / "play.yml"), "-e", json.dumps(values)],
            capture_output=True, text=True, cwd=self.dir, env=environment, timeout=300, check=False,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-2500:])
        return result.stdout

    def test_path_and_reason_are_shown_without_the_content(self) -> None:
        # Файл, который link не может открыть на запись: затереть его нечем.
        self.closed.chmod(0o400)
        output = self.deploy()
        self.assertTrue(self.tree.is_symlink())
        self.assertIn(
            f"Runtime-секреты: содержимое {self.closed} не затёрто на диске: {os.strerror(errno.EACCES)}", output
        )
        self.assertIn("осталось в свободных блоках диска сервера", output)
        # Затёртый файл не назван, содержимого файлов в выводе нет.
        self.assertNotIn(str(self.tree / "renewal.conf"), output)
        for content in self.files.values():
            self.assertNotIn(content.decode("ascii").strip(), output)
        # Вывод самого переноса скрыт, как и раньше; предупреждение - нет.
        position = self.names.index(self.LINK)
        self.assertIs(self.role[position]["no_log"], True)
        self.assertNotIn("no_log", self.role[position + 1])
        for path, content in self.files.items():
            self.assertEqual(path.read_bytes(), content, path)

    def test_nothing_is_shown_when_everything_is_overwritten(self) -> None:
        output = self.deploy()
        self.assertTrue(self.tree.is_symlink())
        self.assertNotIn("свободных блоках", output)
        self.assertRegex(output, r"\bskipped=1\b")
        # Повтор на работающем сервере и сервер без хранилища: показывать нечего.
        self.assertNotIn("свободных блоках", self.deploy())
        self.assertRegex(self.deploy(enabled=False), r"\bskipped=2\b")


# Ответ установщика, когда пароль Vault лежит в закрытом хранилище, и прежний ответ.
CLOSED_STORE = (
    "Пароль Ansible Vault лежит в хранилище секретов ENTRY, а хранилище закрыто: после перезагрузки оно не "
    "открылось. Пароль не потерян, он в зашифрованном пакете на этом сервере. Откройте хранилище: "
    "sudo kalimera-secretctl unlock (нужен ответ ещё одного сервера каскада) - и повторите kalimera-deploy --resume"
)
NO_INVENTORY = "Не найден production inventory или внешний пароль Ansible Vault"


class F9ClosedStoreIsNamedWhenTheInstallationIsResumed(unittest.TestCase):
    """F9. После перезагрузки ENTRY с закрытым хранилищем установщик не говорил, что делать.

    На ENTRY, который сам управляет каскадом, пароль Vault после первого переноса -
    ссылка в хранилище в памяти. Службу, которая открывает хранилище при загрузке,
    роль включает позже переноса. Перезагрузка в этот промежуток, как и загрузка,
    при которой другие серверы не ответили, оставляет ссылку, которая никуда не
    ведёт. Установщик отвечал «Не найден production inventory или внешний пароль
    Ansible Vault», хотя пароль цел: он в зашифрованном пакете.
    """

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.home = self.root / "home"
        production = self.repo / "inventory" / "production"
        (production / "group_vars" / "all").mkdir(parents=True)
        (production / "hosts.yml").write_text(
            yaml.safe_dump({"all": {"children": {"entry": {"hosts": {"entry-managed": {
                "ansible_host": "192.0.2.10", "ansible_connection": "local",
            }}}}}}),
            encoding="utf-8",
        )
        (production / "group_vars" / "all" / "vault.yml").write_text("$ANSIBLE_VAULT;1.1;AES256\n", encoding="utf-8")
        (production / "group_vars" / "all" / "main.yml").write_text("{}\n", encoding="utf-8")
        self.password = self.home / ".config" / "awg-iac" / "production-vault.pass"
        self.password.parent.mkdir(parents=True)
        # Хранилище без содержимого: только его каталог в памяти и конфигурация.
        self.runtime = self.root / "run" / "kalimera-secrets"
        self.config = self.root / "etc" / "config.json"
        self.config.parent.mkdir()
        self.config.write_text(json.dumps({"runtime_root": str(self.runtime)}), encoding="utf-8")
        # Один запуск установщика на тест: блокировку deploy держит он же.
        self.session = deploy.deploy_detach.DeploySession()
        self.addCleanup(lambda: self.session.lock_fd is not None and os.close(self.session.lock_fd))

    def resume(self, config: Path | None = None) -> str:
        """kalimera-deploy --resume до первого отказа; возвращает его текст."""
        with contextlib.ExitStack() as stack:
            enter = stack.enter_context
            enter(mock.patch.object(deploy, "RUNTIME_SECRETS_CONFIG", config or self.config))
            enter(mock.patch.object(deploy, "SESSION", self.session))
            enter(mock.patch.object(deploy, "atexit"))
            enter(mock.patch.object(deploy.cascade_state, "OPERATION", deploy.cascade_state.Operation()))
            enter(mock.patch.dict(os.environ, {
                "HOME": str(self.home), deploy.deploy_progress.ENV_LOG_DIR: str(self.root / "deploy-run"),
            }))
            enter(mock.patch.object(sys, "argv", ["deploy", "--repo-root", str(self.repo), "--resume"]))
            enter(contextlib.redirect_stdout(io.StringIO()))
            with self.assertRaises(SystemExit) as stopped:
                deploy.main()
        return str(stopped.exception)

    @unittest.skipUnless(secrets_base.vault_available(), "нужны ssss и cryptography")
    def test_reboot_right_after_the_store_took_the_password(self) -> None:
        content = secret()
        self.password.write_bytes(content)
        vault = secrets_base.Vault(self.root / "vault", [(self.password, "controller/production-vault.pass")])
        vault.open()
        with mock.patch.object(deploy, "RUNTIME_SECRETS_CONFIG", vault.config):
            self.assertEqual(deploy.closed_store_hint(self.password), "")
        # Перезагрузка: память пуста, а службы, которая открывает хранилище, ещё нет.
        shutil.rmtree(vault.runtime)
        self.assertTrue(self.password.is_symlink())
        self.assertFalse(self.password.exists())
        self.assertEqual(self.resume(vault.config), CLOSED_STORE)
        # Команда из ответа возвращает пароль: дальше установщик читает его, как обычно.
        vault.must("unlock", peer=True)
        self.assertEqual(self.password.read_bytes(), content)
        with mock.patch.object(deploy, "RUNTIME_SECRETS_CONFIG", vault.config):
            self.assertEqual(deploy.closed_store_hint(self.password), "")

    def test_other_reasons_keep_the_former_answer(self) -> None:
        # Файла пароля нет вовсе: управляющий компьютер без хранилища или установка не начата.
        self.assertEqual(self.resume(), NO_INVENTORY)
        # Ссылка ведёт в закрытое хранилище: ответ называет его.
        self.password.symlink_to(self.runtime / "controller" / "production-vault.pass")
        self.assertEqual(self.resume(), CLOSED_STORE)
        # Хранилище открыто, а файла в нём нет: это не закрытое хранилище.
        self.runtime.mkdir(parents=True)
        (self.runtime / ".unlocked").write_text("stand\n", encoding="ascii")
        self.assertEqual(self.resume(), NO_INVENTORY)
        (self.runtime / ".unlocked").unlink()
        self.assertEqual(self.resume(), CLOSED_STORE)
        # На этом сервере хранилище не настроено.
        self.assertEqual(self.resume(self.root / "etc" / "absent.json"), NO_INVENTORY)
        # Ссылка ведёт не в хранилище.
        self.password.unlink()
        self.password.symlink_to(self.root / "elsewhere" / "production-vault.pass")
        self.assertEqual(self.resume(), NO_INVENTORY)


# --- HEALTH-05: реестр пользователей FRONT установщик читает с паролем sudo ---

deploy = key_login.deploy
OLD_FRONT = "192.0.2.30"
NEW_FRONT = "198.51.100.60"
PASSWORD_NAME = "/usr/local/libexec/kalimera-admin-password"
OPEN_NAME = "/usr/local/libexec/kalimera-admin-command"
# Команды, которые установщик выполняет на FRONT: с паролем sudo и прежняя, без него.
WITH_PASSWORD = f"env LC_ALL=C sudo -k -S -p '' {PASSWORD_NAME} vless-user backup"
WITHOUT_PASSWORD = f"sudo -n {OPEN_NAME} vless-user backup"
# Отказ, которым замена кончалась и раньше, когда прежний FRONT не отвечал.
SILENT_FRONT = (
    "Не удалось получить зашифрованный реестр пользователей со старого FRONT. Замена остановлена до "
    "изменения inventory. Если прежний FRONT погиб, поставьте новый из копии на ENTRY: "
    "kalimera-deploy --resume --restore-front"
)
# Конец отказа, когда сервер отвечает, но реестр не отдал ни с паролем, ни без него.
NO_REGISTRY = (
    ", а прежним способом, без пароля sudo, сервер реестр не отдал. Замена остановлена до изменения "
    "inventory. Новый FRONT ставится и без прежнего сервера, из копии на ENTRY: "
    "kalimera-deploy --resume --restore-front"
)
FORMER_WAY = "Реестр пользователей прочитан прежним способом, без пароля sudo."
# Причина, когда сервер ответил отказом, которого установщик не знает, и такой ответ sudo.
NOT_GIVEN = "под именем шлюза с паролем сервер реестр не отдал"
UNKNOWN_ANSWER = "sudo: PAM account management error: Permission denied"

# Подставной ssh управляющего узла: записывает свои аргументы и окружение и
# выполняет команду «на сервере», где первым в PATH стоит подставной sudo.
STAND_SSH = '''
import json
import os
import sys

stand = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(stand, "ssh.calls"), "a", encoding="utf-8") as stream:
    stream.write(json.dumps({"argv": sys.argv[1:], "env": dict(os.environ)}) + "\\n")
if os.path.exists(os.path.join(stand, "server", "silent")):
    sys.stderr.write("ssh: connect to host 192.0.2.30 port 56777: Connection timed out\\n")
    raise SystemExit(255)
os.environ["PATH"] = os.path.join(stand, "server", "bin") + ":/usr/bin:/bin"
os.execv("/bin/sh", ["/bin/sh", "-c", sys.argv[-1]])
'''

# Подставной sudo «сервера»: отвечает словами sudo 1.9 и записывает, что получил.
# Без пароля он выполняет только имя шлюза без пароля (правило NOPASSWD роли
# security). Остальное - после пароля, одну строку которого читает со
# стандартного ввода, как настоящий sudo с ключом -S.
STAND_SUDO = '''
import json
import os
import sys

server = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(server, "server.json"), encoding="utf-8") as stream:
    state = json.load(stream)
arguments = sys.argv[1:]
flags = []
while arguments and arguments[0].startswith("-"):
    flags.append(arguments.pop(0))
    if flags[-1] == "-p":
        arguments.pop(0)
record = {"argv": sys.argv[1:], "stdin": None, "env": dict(os.environ), "terminal": os.isatty(0)}
try:
    os.close(os.open("/dev/tty", os.O_RDWR))
    record["session_terminal"] = True
except OSError:
    record["session_terminal"] = False


def answer(code, *lines):
    with open(os.path.join(server, "sudo.calls"), "a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\\n")
    for line in lines:
        sys.stderr.write(line + "\\n")
    if code:
        raise SystemExit(code)


command = arguments[0] if arguments else ""
if command != "/usr/local/libexec/kalimera-admin-command":
    if "-n" in flags:
        answer(1, "sudo: a password is required")
    if "-S" not in flags or state["terminal_only"]:
        answer(1, "sudo: a terminal is required to read the password; either use the -S option to read "
                  "from standard input or configure an askpass helper")
    typed = b""
    while not typed.endswith(b"\\n"):
        byte = os.read(0, 1)
        if not byte:
            break
        typed += byte
    record["stdin"] = typed.decode("utf-8", "replace")
    if state.get("refusal"):
        answer(1, state["refusal"])
    if record["stdin"] != state["password"] + "\\n":
        answer(1, "Sorry, try again.", "sudo: no password was provided", "sudo: 1 incorrect password attempt")
if command not in state["commands"]:
    answer(1, f"sudo: {command}: command not found")
answer(0)
os.execv(state["commands"][command], [command, *arguments[1:]])
'''

# Подставной vless-user: записывает, что дошло до его ввода, и на форму backup
# отдаёт реестр стенда.
STAND_VLESS_USER = '''#!/usr/bin/env bash
cat >"$0.stdin"
[[ "$*" == backup ]] || { echo "vless-user $*"; exit 0; }
exec cat "$(dirname "$0")/registry.json"
'''

# Шлюз выпусков до сужения: под любым своим именем выполняет любую форму vless-user.
FORMER_GATEWAY = '''#!/usr/bin/env bash
[[ "${1:-}" == vless-user ]] || { echo "Команда ${1:-} не входит в ограниченный список KalimeraWG." >&2; exit 2; }
shift
exec "$(dirname "$0")/vless-user" "$@"
'''


def stand_password() -> str:
    """Пароль sudo стенда: создаётся на время теста."""
    return "stand-" + os.urandom(9).hex()


class StandFront:
    """«Сервер» FRONT: подставной sudo, шлюз администратора и vless-user с реестром стенда."""

    def __init__(self, base: Path, sudo: Path, password: str) -> None:
        self.base = base
        self.password = password
        self.users = [
            {"name": "phone", "id": str(uuid.uuid4()), "mode": "cdn"},
            {"name": "laptop", "id": str(uuid.uuid4()), "mode": "direct"},
        ]
        former = base / "former"
        former.mkdir(parents=True)
        # Шлюз нынешнего выпуска - шаблон роли security под обоими именами.
        self.gateways = {
            tier: channel.FakeGateway(base / "current", "front", tier) for tier in ("open", "password")
        }
        self.programs = [gateway.bin / "vless-user" for gateway in self.gateways.values()] + [former / "vless-user"]
        for program in self.programs:
            program.write_text(STAND_VLESS_USER, encoding="utf-8")
            program.chmod(0o755)
            (program.parent / "registry.json").write_text(
                json.dumps({"schema": 1, "users": self.users, "subscriptions": 1}), encoding="utf-8"
            )
        self.former = former / "gateway"
        self.former.write_text(FORMER_GATEWAY, encoding="utf-8")
        self.former.chmod(0o755)
        sudo.parent.mkdir(parents=True, exist_ok=True)
        sudo.write_text(f"#!{sys.executable}\n{STAND_SUDO}", encoding="utf-8")
        sudo.chmod(0o755)
        self.release("current")

    def release(self, name: str, terminal_only: bool = False, refusal: str = "") -> None:
        """Выпуск на сервере: нынешний, 4.0 (оба имени, прежний шлюз) или 3.10 (имени с паролем нет).

        terminal_only - sudo сервера читает пароль только с терминала; refusal -
        строка, которой sudo отвечает отказом на любой пароль.
        """
        commands = {
            "current": {
                OPEN_NAME: str(self.gateways["open"].path),
                PASSWORD_NAME: str(self.gateways["password"].path),
            },
            "4.0": {OPEN_NAME: str(self.former), PASSWORD_NAME: str(self.former)},
            "3.10": {OPEN_NAME: str(self.former)},
        }[name]
        (self.base / "server.json").write_text(
            json.dumps({
                "password": self.password, "commands": commands, "terminal_only": terminal_only, "refusal": refusal,
            }),
            encoding="utf-8",
        )

    def calls(self) -> list[dict]:
        """Запуски sudo на сервере по порядку: аргументы, строка со стандартного ввода, окружение."""
        path = self.base / "sudo.calls"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def started(self, tier: str) -> bool:
        """Запускал ли шлюз нынешнего выпуска vless-user под этим именем."""
        return Path(f"{self.gateways[tier].bin / 'vless-user'}.stdin").exists()

    def program_input(self) -> bytes:
        """Всё, что дошло до ввода vless-user под любым шлюзом."""
        records = [Path(f"{program}.stdin") for program in self.programs]
        return b"".join(record.read_bytes() for record in records if record.exists())


class Health05RegistryCase(key_login.KeyPlaceCase):
    """Действующий FRONT с паролем sudo в Vault и установщик, который читает его реестр."""

    def setUp(self) -> None:
        super().setUp()
        self.password = stand_password()
        self.store_password("vault_front_kalimera_password", self.password)
        self.point_front(
            ansible_user="kalimera", ansible_become=True, ansible_become_method="sudo",
            ansible_become_password="{{ vault_front_kalimera_password }}",
        )

    def store_password(self, key: str, value: str | None) -> None:
        """Записать значение в Vault; None - убрать его оттуда."""
        vault = wizard.read_vault(self.vault_path)
        vault.pop(key, None)
        if value is not None:
            vault[key] = value
        wizard.write_vault(self.vault_path, vault)

    def point_front(self, **values: object) -> None:
        """Изменить запись действующего FRONT в inventory; None убирает значение."""
        hosts = deploy.load_yaml(self.hosts_path)
        front = hosts["all"]["children"]["front"]["hosts"]["front-managed"]
        for key, value in values.items():
            front.pop(key, None)
            if value is not None:
                front[key] = value
        deploy.yaml_write(self.hosts_path, hosts)

    def read(self) -> object:
        """Прочитать реестр настоящей функцией установщика; что она напечатала - в self.printed."""
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            try:
                result: object = deploy._read_front_users_over_ssh(self.front(), self.production, self.vault_password)
            except SystemExit as stopped:
                result = stopped
        self.printed = stream.getvalue()
        return result


@unittest.skipIf(os.name == "nt" or channel.BASH is None, "нужен bash")
class Health05InstallerReadsTheFrontRegistryWithTheSudoPassword(Health05RegistryCase):
    """HEALTH-05. Реестр устройств FRONT выдавался по одному SSH-ключу, без пароля sudo.

    Форму vless-user backup шлюз выполнял под именем без пароля, потому что так её
    читал установщик при замене FRONT. Теперь установщик читает реестр под именем
    шлюза с паролем и передаёт пароль sudo из Vault стандартным вводом ssh. Сервер
    прежнего выпуска, Vault без пароля и пароль, который не подошёл, замену не
    останавливают, пока реестр отдаёт прежний вызов; попытка с паролем одна.
    """

    def setUp(self) -> None:
        super().setUp()
        deploy.yaml_write(self.front_path, {
            "awg_node_role": "front", "front_replacement_state": "active", "front_access_modes": ["direct"],
            "front_origin_domain": "old.example.com", "front_certbot_email": "owner@example.com",
        })
        self.stand = self.root / "stand"
        self.server = StandFront(self.stand / "server", self.stand / "server" / "bin" / "sudo", self.password)
        ssh = self.stand / "ssh"
        ssh.write_text(f"#!{sys.executable}\n{STAND_SSH}", encoding="utf-8")
        ssh.chmod(0o755)
        real_command, real_run = deploy.require_command, subprocess.run

        def run(argv, **options):
            # Прежний вызов наследует ввод установщика: в тесте это был бы ввод самого набора тестов.
            if "input" not in options and "stdin" not in options:
                options["stdin"] = subprocess.DEVNULL
            return real_run(argv, **options)

        for patcher in (
            mock.patch.object(
                deploy, "require_command", side_effect=lambda name: str(ssh) if name == "ssh" else real_command(name)
            ),
            mock.patch.object(deploy.subprocess, "run", side_effect=run),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def ssh_calls(self) -> list[dict]:
        """Запуски ssh установщиком по порядку: аргументы и окружение."""
        path = self.stand / "ssh.calls"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def commands(self) -> list[str]:
        """Команды, которые установщик выполнил на сервере, по порядку."""
        return [call["argv"][-1] for call in self.ssh_calls()]

    def snapshot(self) -> dict[str, bytes]:
        return {
            str(path.relative_to(self.production)): path.read_bytes()
            for path in sorted(self.production.rglob("*")) if path.is_file()
        }

    def replace(self) -> bool:
        """kalimera-deploy --resume --replace-front: реестр читает настоящая функция установщика.

        Пару VLESS Encryption читает Ansible с тем же паролем sudo: здесь это self.pair_read.
        """
        self.pair_read = mock.Mock(return_value=None)
        extra = (
            mock.patch.object(deploy, "_front_replacement_state_root", return_value=self.root / "replacement"),
            mock.patch.object(deploy, "read_front_vless_encryption_pair", self.pair_read),
        )
        return self.ask(
            deploy.prepare_front_replacement,
            typed=[NEW_FRONT, "root", str(self.key_file), "new.example.com", "owner@example.com"],
            extra=extra,
        )

    def assert_password_left_no_trace(self, secret: str, *texts: str) -> None:
        """Пароль есть только на вводе sudo: ни в аргументах, ни в окружении, ни в файлах, ни в тексте."""
        for text in texts:
            self.assertNotIn(secret, text)
        # Сами записи при отказе не печатаются: в них всё окружение запуска тестов.
        for program, calls in (("ssh", self.ssh_calls()), ("sudo", self.server.calls())):
            for number, call in enumerate(calls, start=1):
                environment = json.dumps(call["env"], ensure_ascii=False)
                self.assertFalse(secret in " ".join(call["argv"]), f"пароль в аргументах {program}, вызов {number}")
                self.assertFalse(secret in environment, f"пароль в окружении {program}, вызов {number}")
        # До программы за шлюзом пароль не дошёл: sudo прочитал его сам.
        self.assertEqual(self.server.program_input(), b"")
        # В файлах установщика пароля нет: в Vault он зашифрован, записи стенда о
        # сервере (ввод sudo, пароль «сервера») в счёт не идут.
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and self.server.base not in path.parents:
                self.assertFalse(secret.encode() in path.read_bytes(), f"пароль записан в файл {path}")

    def test_registry_is_read_under_the_password_name(self) -> None:
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users})
        # Один вход на сервер и одна команда: имя шлюза с паролем.
        (call,) = self.ssh_calls()
        self.assertEqual(call["argv"][-2:], [f"kalimera@{OLD_FRONT}", WITH_PASSWORD])
        self.assertEqual(call["argv"][call["argv"].index("-p") + 1], "56777")
        self.assertEqual(
            call["argv"][call["argv"].index("-i") + 1], str(self.home / ".ssh" / "awg-iac-production")
        )
        for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ConnectionAttempts=1"):
            self.assertIn(option, call["argv"])
        # Терминал у сервера не запрашивается: пароль читается со стандартного ввода.
        self.assertFalse({"-t", "-tt"} & set(call["argv"]))
        (sudo,) = self.server.calls()
        self.assertEqual(sudo["argv"], ["-k", "-S", "-p", "", PASSWORD_NAME, "vless-user", "backup"])
        self.assertEqual(sudo["stdin"], self.password + "\n")
        self.assertEqual(sudo["env"].get("LC_ALL"), "C")
        # Реестр отдал шлюз под именем с паролем; под именем без пароля программа не запускалась.
        self.assertEqual((self.server.started("password"), self.server.started("open")), (True, False))
        # Число выданных ссылок названо, как и раньше; о прежнем способе - ни слова.
        self.assertIn("На прежнем FRONT выданы ссылки подписки: 1.", self.printed)
        self.assertNotIn("прежним способом", self.printed)

    def test_password_travels_only_as_the_input_of_sudo(self) -> None:
        self.read()
        self.assert_password_left_no_trace(self.password, self.printed)
        # И когда сервер пароль не принял: отказ установщика его тоже не содержит.
        wrong = stand_password()
        self.store_password("vault_front_kalimera_password", wrong)
        stopped = self.read()
        self.assertIsInstance(stopped, SystemExit)
        self.assertEqual(self.server.calls()[1]["stdin"], wrong + "\n")
        self.assert_password_left_no_trace(wrong, self.printed, str(stopped))

    def test_replacement_is_prepared_from_the_registry_read_with_the_password(self) -> None:
        self.assertTrue(self.replace())
        self.assertEqual(self.commands(), [WITH_PASSWORD])
        vault = wizard.read_vault(self.vault_path)
        self.assertEqual(vault["vault_front_vless_users"], {"schema": 1, "users": self.server.users})
        self.assertEqual(self.front()["ansible_host"], NEW_FRONT)
        self.assertEqual(deploy.load_yaml(self.front_path)["front_replacement_state"], "prepared")
        # Пару VLESS Encryption установщик читает дальше, как и раньше.
        self.pair_read.assert_called_once_with(self.production, self.vault_password)
        # Пароль прежнего сервера остаётся в Vault и нигде больше.
        self.assertEqual(vault["vault_front_kalimera_password"], self.password)
        self.assert_password_left_no_trace(self.password, "\n".join(self.output))

    def test_front_of_a_release_without_the_password_name_is_read_the_former_way(self) -> None:
        # До 3.11.0 у шлюза одно имя: sudo принимает пароль и не находит команду.
        self.server.release("3.10")
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users})
        self.assertEqual(self.commands(), [WITH_PASSWORD, WITHOUT_PASSWORD])
        self.assertIn(
            f"Прежний FRONT ({OLD_FRONT}): имени шлюза с паролем на сервере нет (выпуск до 3.11.0). {FORMER_WAY}",
            self.printed,
        )
        self.assert_password_left_no_trace(self.password, self.printed)

    def test_front_of_a_release_before_the_narrowing_gives_the_registry_with_the_password(self) -> None:
        # С 3.11.0 имя с паролем есть, и шлюз под ним выполняет любую форму vless-user.
        self.server.release("4.0")
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users})
        self.assertEqual(self.commands(), [WITH_PASSWORD])
        self.assertNotIn("прежним способом", self.printed)

    def test_vault_without_the_password_uses_the_former_call(self) -> None:
        self.server.release("4.0")
        self.store_password("vault_front_kalimera_password", None)
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users})
        # Пароля нет - sudo его и не спрашивали: на сервер ушла одна прежняя команда.
        self.assertEqual(self.commands(), [WITHOUT_PASSWORD])
        self.assertEqual([call["stdin"] for call in self.server.calls()], [None])
        self.assertIn(f"Прежний FRONT ({OLD_FRONT}): пароля sudo этого сервера в Vault нет. {FORMER_WAY}", self.printed)

    def test_password_of_another_account_is_never_offered(self) -> None:
        # Сервер ещё не переведён на рабочего администратора: sudo выполняет
        # первоначальный пользователь, и его пароль лежит в Vault под другим именем.
        first = stand_password()
        self.store_password("vault_front_become_password", first)
        self.point_front(ansible_user="ubuntu", ansible_become_password="{{ vault_front_become_password }}")
        self.server.password = first
        self.server.release("current")
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users})
        self.assertEqual(self.ssh_calls()[0]["argv"][-2:], [f"ubuntu@{OLD_FRONT}", WITH_PASSWORD])
        self.assertEqual([call["stdin"] for call in self.server.calls()], [first + "\n"])
        # Вход от root: пароля sudo у сервера в inventory нет, и пароль kalimera ему не предлагается.
        self.point_front(ansible_user="root", ansible_become_password=None)
        self.server.release("4.0")
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users})
        self.assertEqual(self.commands()[1:], [WITHOUT_PASSWORD])
        self.assertEqual(len(self.server.calls()), 2)

    def test_wrong_password_is_offered_once_and_the_former_call_is_used(self) -> None:
        self.server.release("4.0")
        wrong = stand_password()
        self.store_password("vault_front_kalimera_password", wrong)
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users})
        # Одна попытка с паролем и ни одного повтора: вторым идёт прежний вызов без пароля.
        self.assertEqual(self.commands(), [WITH_PASSWORD, WITHOUT_PASSWORD])
        self.assertEqual([call["stdin"] for call in self.server.calls()], [wrong + "\n", None])
        self.assertIn(
            f"Прежний FRONT ({OLD_FRONT}): пароль sudo пользователя kalimera из Vault не подошёл. {FORMER_WAY}",
            self.printed,
        )
        self.assert_password_left_no_trace(wrong, self.printed)

    def test_refused_password_is_not_sent_to_the_server_a_second_time(self) -> None:
        # Пару VLESS Encryption читает Ansible с тем же паролем из Vault: после
        # отказа sudo это была бы вторая неудачная попытка входа подряд.
        self.server.release("4.0")
        self.store_password("vault_front_kalimera_password", stand_password())
        self.assertTrue(self.replace())
        self.pair_read.assert_not_called()
        self.assertEqual(self.commands(), [WITH_PASSWORD, WITHOUT_PASSWORD])
        shown = "\n".join(self.output)
        self.assertIn("пароль sudo пользователя kalimera из Vault не подошёл", shown)
        # Замена идёт дальше с реестром, а о профилях сказано прямо.
        self.assertIn("Пару VLESS Encryption действующего FRONT прочитать не удалось", shown)
        self.assertEqual(
            wizard.read_vault(self.vault_path)["vault_front_vless_users"], {"schema": 1, "users": self.server.users}
        )

    def test_server_that_refused_no_password_still_has_its_encryption_pair_read(self) -> None:
        # Имени с паролем на сервере нет, но пароль sudo принял: пара читается, как раньше.
        self.server.release("3.10")
        self.assertTrue(self.replace())
        self.pair_read.assert_called_once_with(self.production, self.vault_password)

    def test_wrong_password_stops_the_replacement_before_any_change(self) -> None:
        # Сервер нынешнего выпуска: без пароля его шлюз реестр больше не выдаёт.
        wrong = stand_password()
        self.store_password("vault_front_kalimera_password", wrong)
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace()
        self.assertEqual(
            str(stopped.exception),
            f"Не удалось получить реестр пользователей со старого FRONT ({OLD_FRONT}): пароль sudo пользователя "
            f"kalimera из Vault не подошёл{NO_REGISTRY}",
        )
        # Попытка с паролем одна; прежний вызов шлюз отклонил, не запуская программу.
        self.assertEqual(self.commands(), [WITH_PASSWORD, WITHOUT_PASSWORD])
        self.assertEqual([call["stdin"] for call in self.server.calls()], [wrong + "\n", None])
        self.assertEqual((self.server.started("password"), self.server.started("open")), (False, False))
        # До вопросов о новом сервере дело не дошло; inventory и Vault прежние.
        self.assertEqual([line for line in self.output if line.startswith("? ")], [])
        self.assertEqual(self.snapshot(), before)
        self.assert_password_left_no_trace(wrong, str(stopped.exception), "\n".join(self.output))

    def test_vault_without_the_password_stops_the_replacement_with_the_reason(self) -> None:
        self.store_password("vault_front_kalimera_password", None)
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace()
        self.assertEqual(
            str(stopped.exception),
            f"Не удалось получить реестр пользователей со старого FRONT ({OLD_FRONT}): пароля sudo этого "
            f"сервера в Vault нет{NO_REGISTRY}",
        )
        self.assertEqual(self.commands(), [WITHOUT_PASSWORD])
        self.assertEqual(self.snapshot(), before)

    def test_sudo_that_wants_a_terminal_leads_to_the_former_call(self) -> None:
        self.server.release("4.0", terminal_only=True)
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users})
        self.assertEqual(self.commands(), [WITH_PASSWORD, WITHOUT_PASSWORD])
        self.assertIn(f"Прежний FRONT ({OLD_FRONT}): sudo на сервере требует терминал. {FORMER_WAY}", self.printed)

    def test_answer_of_sudo_that_is_not_known_leads_to_the_former_call(self) -> None:
        self.server.release("4.0", refusal=UNKNOWN_ANSWER)
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users})
        self.assertEqual(self.commands(), [WITH_PASSWORD, WITHOUT_PASSWORD])
        self.assertIn(f"Прежний FRONT ({OLD_FRONT}): {NOT_GIVEN}. {FORMER_WAY}", self.printed)
        # Ответ сервера не печатается: по нему только выбирается причина.
        self.assertNotIn(UNKNOWN_ANSWER, self.printed)

    def test_answer_of_sudo_that_is_not_known_stops_the_replacement_and_names_the_server(self) -> None:
        # Сервер нынешнего выпуска отвечает, но реестр не отдал ни с паролем, ни
        # без него. Раньше отказ был общим: без адреса сервера и без слова о том,
        # что реестр запрашивался двумя способами.
        self.server.release("current", refusal=UNKNOWN_ANSWER)
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace()
        self.assertEqual(
            str(stopped.exception),
            f"Не удалось получить реестр пользователей со старого FRONT ({OLD_FRONT}): {NOT_GIVEN}{NO_REGISTRY}",
        )
        self.assertEqual(self.commands(), [WITH_PASSWORD, WITHOUT_PASSWORD])
        self.assertEqual([call["stdin"] for call in self.server.calls()], [self.password + "\n", None])
        self.assertEqual([line for line in self.output if line.startswith("? ")], [])
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn(UNKNOWN_ANSWER, str(stopped.exception) + "\n".join(self.output))
        self.assert_password_left_no_trace(self.password, str(stopped.exception), "\n".join(self.output))

    def test_front_that_does_not_answer_stops_the_replacement_as_before(self) -> None:
        (self.stand / "server" / "silent").touch()
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stopped:
            self.replace()
        # Отказ тот же, что и раньше: он называет восстановление из копии на ENTRY.
        self.assertEqual(str(stopped.exception), SILENT_FRONT)
        # И вход на сервер один, как раньше: второй вызов кончился бы так же.
        self.assertEqual(self.commands(), [WITH_PASSWORD])
        self.assertEqual(self.server.calls(), [])
        self.assertEqual([line for line in self.output if line.startswith("? ")], [])
        self.assertEqual(self.snapshot(), before)
        # Без пароля в Vault на сервер идёт сразу прежний вызов; отказ тот же.
        self.store_password("vault_front_kalimera_password", None)
        stopped = self.read()
        self.assertEqual(str(stopped), SILENT_FRONT)
        self.assertEqual(self.commands(), [WITH_PASSWORD, WITHOUT_PASSWORD])


@unittest.skipUnless(
    key_login.LINUX and key_login.SSHD and key_login.SSH and key_login.KEYGEN and channel.BASH,
    "нужны настоящие ssh, sshd и ssh-keygen на Linux",
)
class Health05RealOpenSshTests(Health05RegistryCase):
    """HEALTH-05. Тот же вызов настоящим ssh на настоящий sshd: пароль - ввод сеанса без терминала."""

    def setUp(self) -> None:
        super().setUp()
        self.control = key_login.real_key(self.root / "control")
        self.sshd = key_login.StandSshd(self.root / "sshd")
        self.addCleanup(self.sshd.stop)
        # sudo стенда входа по ключу заменяется на sudo «сервера» FRONT.
        self.server = StandFront(self.root / "sshd", self.root / "sshd" / "server-bin" / "sudo", self.password)
        self.sshd.authorized.write_text(Path(f"{self.control}.pub").read_text(encoding="ascii"), encoding="ascii")
        self.sshd.authorized.chmod(0o600)
        # Ключ узла записан заранее: установщик нового ключа прежнего FRONT не принимает.
        host_key = key_login.public_fields(Path(f"{self.sshd.host_key}.pub"))
        self.sshd.known_hosts.write_text(f"[127.0.0.1]:{self.sshd.port} {host_key}\n", encoding="ascii")
        if not self.sshd.start():
            self.skipTest("sshd не запустился от этого пользователя")
        self.point_front(
            ansible_host="127.0.0.1", ansible_user=self.sshd.user, ansible_port=self.sshd.port,
            ansible_ssh_private_key_file=str(self.control),
        )
        self.calls: list[tuple[list[str], dict]] = []
        real_run = subprocess.run
        known = ["-F", "/dev/null", "-o", f"UserKnownHostsFile={self.sshd.known_hosts}"]

        def run(argv, **options):
            # Тот же вызов ssh, только без настроек и известных узлов пользователя, от имени которого идёт тест.
            self.calls.append(([str(item) for item in argv], dict(options)))
            if "input" not in options and "stdin" not in options:
                options["stdin"] = subprocess.DEVNULL
            return real_run([argv[0], *known, *argv[1:]] if Path(str(argv[0])).name == "ssh" else argv, **options)

        patcher = mock.patch.object(deploy.subprocess, "run", side_effect=run)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_password_reaches_sudo_as_the_input_of_a_session_without_a_terminal(self) -> None:
        self.assertEqual(self.read(), {"schema": 1, "users": self.server.users}, self.printed)
        (sudo,) = self.server.calls()
        self.assertEqual(sudo["argv"], ["-k", "-S", "-p", "", PASSWORD_NAME, "vless-user", "backup"])
        self.assertEqual(sudo["stdin"], self.password + "\n")
        # Терминала у сеанса нет: ни на вводе sudo, ни управляющего.
        self.assertEqual((sudo["terminal"], sudo["session_terminal"]), (False, False))
        self.assertEqual(sudo["env"].get("LC_ALL"), "C")
        self.assertEqual(self.server.program_input(), b"")
        # Пароль ушёл вводом ssh: в аргументах и в окружении вызова его нет.
        ((argv, options),) = self.calls
        self.assertEqual(argv[-1], WITH_PASSWORD)
        self.assertNotIn(self.password, " ".join(argv))
        self.assertNotIn("env", options)
        self.assertEqual(options["input"], self.password + "\n")
        self.assertNotIn(self.password, self.printed)

    def test_wrong_password_is_offered_once_over_a_real_session(self) -> None:
        wrong = stand_password()
        self.store_password("vault_front_kalimera_password", wrong)
        stopped = self.read()
        self.assertIsInstance(stopped, SystemExit)
        self.assertEqual(
            str(stopped),
            f"Не удалось получить реестр пользователей со старого FRONT (127.0.0.1): пароль sudo пользователя "
            f"{self.sshd.user} из Vault не подошёл{NO_REGISTRY}",
        )
        self.assertEqual([argv[-1] for argv, _options in self.calls], [WITH_PASSWORD, WITHOUT_PASSWORD])
        self.assertEqual([call["stdin"] for call in self.server.calls()], [wrong + "\n", None])
        self.assertNotIn(wrong, str(stopped) + self.printed)


if __name__ == "__main__":
    unittest.main()
