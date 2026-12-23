"""Окно активного опроса канала через бакет меняется командой, без deploy.

Требование владельца: менять окно в секундах для канала через бакет без
повторного deploy. Раньше значение стояло только в inventory
(front_bucket_eager_seconds), и каждая правка означала kalimera-deploy --resume.

Теперь окно меняет команда на FRONT (с ENTRY - через kalimera-on front):
vless-user bucket window показывает действующее окно и откуда оно, vless-user
bucket window СЕКУНДЫ задаёт своё, vless-user bucket window default возвращает
значение из inventory. Здесь команды выполняются целиком, через main():
состояние лежит во временном каталоге, настройки FRONT пишет «deploy» из
шаблона роли, хранилище - имитация S3, которая считает запросы, systemctl и
проверка конфигурации Xray подставные. Проверяются три формы команды и отказы,
источник значения, deploy после команды, холодный резерв (ни одного запроса к
хранилищу), запущенная служба, команда без изменений, откат после сбоя каждого
шага, манифест целостности (настоящая awg-managed-integrity), испорченная
запись, копия состояния FRONT, формы команды с ENTRY и пакет резервов. С
переменной KALIMERA_TEST_XRAY конфигурацию и профиль проверяет настоящий Xray,
а запущенная на стенде служба получает новое окно.

Отдельно - то, что команда судит по службе и профилям, а не по одной записи
владельца: команда, оборванная посреди смены (дочерний процесс получает SIGHUP,
как при закрытом сеансе SSH), оставляет отметку, и повтор доводит смену до
конца; запись, с которой разошлись конфигурация службы и профили, не даёт
ответа «без изменений»; канал, выключенный своим таймером во время перезапуска
службы, - не отказ; откат возвращает прежнюю версию подписки и говорит, если
вернуть удалось не всё.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).parent))
# Первым - модуль канала: он загружает установщик с настоящими pwd и fcntl раньше
# заглушек, которые ставят тесты vless-user.
import test_bucket_channel as channel  # noqa: E402
import test_first_login_key as login  # noqa: E402
import test_front_xhttp_uplink as uplink  # noqa: E402
import test_kalimera_remote as remote  # noqa: E402
import test_vless_batch as batch  # noqa: E402
import test_vless_client_direct as direct  # noqa: E402
import test_vless_subscription as sub  # noqa: E402
from s3_stand import Stand  # noqa: E402

ROOT = Path(__file__).parents[1]
DEFAULTS = ROOT / "roles" / "front" / "defaults" / "main.yml"
TASKS = ROOT / "roles" / "front" / "tasks" / "main.yml"
READER = ROOT / "roles" / "front" / "tasks" / "read-state.yml"
MANAGER = ROOT / "roles" / "front" / "templates" / "vless-user.py.j2"
bucket = channel.bucket
SERVICE = channel.SERVICE
# Настоящий subprocess.run: в тестах его место занимает подставной «сервер».
REAL_RUN = subprocess.run
USAGE = "vless-user bucket window [СЕКУНДЫ|default]: СЕКУНДЫ - целое число от 2 до 300"
ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(candidate) for candidate in [Path(sys.executable).with_name("ansible-playbook")] if candidate.is_file()), "")
# Установщик: он принимает копию состояния FRONT на ENTRY и читает реестр при замене FRONT.
deploy = channel.deploy
ORIGIN = "front.example.com"
# Что сообщение об отказе говорит о службе, конфигурация которой записана заново.
RESTART_LATER = "ближайший deploy один раз перезапустит запущенную службу канала, и подключения через канал оборвутся."


def state_archive(record: bytes) -> bytes:
    """Архив состояния FRONT в том виде, в каком его собирает роль (tasks/read-state.yml): реестр и запись окна."""
    users = json.dumps({"schema": 1, "users": direct.USERS}).encode("utf-8")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as bundle:
        for name in (".", "./state", "./pair"):
            item = tarfile.TarInfo(name)
            item.type = tarfile.DIRTYPE
            bundle.addfile(item)
        for name, data in (("./state/users.json", users), ("./state/bucket-window.json", record)):
            item = tarfile.TarInfo(name)
            item.size = len(data)
            bundle.addfile(item, io.BytesIO(data))
    return stream.getvalue()


class Systemd(channel.FakeSystemd):
    """systemctl с try-restart и временем запуска: перезапускает только запущенную службу, как настоящий."""

    def __init__(self) -> None:
        super().__init__()
        self.dies = False
        self.on_restart = None
        # Когда служба канала запущена (время Unix): его называет systemctl show.
        self.started = 0.0

    def run(self, command: list, **options: object) -> types.SimpleNamespace:
        arguments = [str(part) for part in command[1:]]
        if arguments[:1] == ["show"]:
            # Тот же вид ответа, что у настоящего systemctl show --timestamp=unix:
            # «@секунды» у запущенной службы и пустая строка у остальных.
            self.calls.append(arguments)
            running = arguments[-1] in self.active and self.started > 0
            return types.SimpleNamespace(returncode=0, stdout=f"@{int(self.started)}\n" if running else "\n")
        if arguments[:1] != ["try-restart"]:
            was = SERVICE in self.active
            result = super().run(command, **options)
            if SERVICE in self.active and not was:
                self.started = time.time()
            return result
        self.calls.append(arguments)
        if arguments[1] in self.active:
            self.restarts += 1
            self.started = time.time()
            if self.dies:
                self.active.discard(arguments[1])
            elif self.on_restart:
                self.on_restart()
        return types.SimpleNamespace(returncode=0)


class WindowCase(batch.Cascade):
    """Один FRONT с каналом через бакет: команды через main(), настройки пишет «deploy» из шаблона роли."""

    # Адрес хранилища в настройках FRONT; None - стенд S3, который считает запросы.
    ENDPOINT: str | None = None
    # Чем проверяется кандидат конфигурации: None - подставной ответом xray_code, иначе настоящий Xray.
    real_binary: str | None = None

    def setUp(self) -> None:
        # Настоящие функции сохранения: стенд ниже ставит на их место счётчики.
        self.saving: dict = {}

        def program() -> dict:
            namespace = channel.manager(**channel.BUCKET_VARS)
            self.saving = {name: namespace[name] for name in ("seal_runtime", "persist_protected_state")}
            return namespace

        with mock.patch.object(direct, "manager", program):
            super().setUp()
        self.stand = Stand(bucket.sign, keys={channel.KEY_ID: channel.SECRET})
        self.addCleanup(self.stand.close)
        self.vars = dict(channel.BUCKET_VARS, front_bucket_endpoint=self.ENDPOINT or self.stand.endpoint,
                         front_bucket_name="lab", front_bucket_state_dir=str(self.root / "bucket-state"),
                         **getattr(self, "extra", {}))
        self.base = self.root / "config.base.json"
        self.base.write_text(uplink.render(uplink.SERVER_TEMPLATE, uplink.context(**self.vars)), encoding="utf-8")
        self.service_config = self.root / "bucket.json"
        self.window_file = self.root / "bucket-window.json"
        # Отметка незаконченной смены окна: на сервере лежит в /run.
        self.pending = self.root / "kalimera-bucket-window.pending"
        self.controller = self.root / "kalimera-bucket"
        self.controller.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.controller.chmod(0o755)
        self.systemd = Systemd()
        self.sealed: list = []
        self.programs: list = []
        self.xray_code = 0
        # Программы пакета секретов и манифеста целостности: откат вызывает их напрямую.
        self.seal_programs = [str(self.root / "kalimera-secretctl"), str(self.root / "awg-managed-integrity")]
        for program in self.seal_programs:
            Path(program).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            Path(program).chmod(0o755)
        self.ns.update(PROFILE_SETS_FILE=self.root / "vless-profile-sets.json", BASE_CONFIG=self.base,
                       BUCKET_CONFIG=self.service_config, BUCKET_WINDOW_FILE=self.window_file,
                       BUCKET_WINDOW_PENDING=self.pending,
                       BUCKET_CTL=str(self.controller), SECRETCTL=self.seal_programs[0],
                       INTEGRITY=self.seal_programs[1], seal_runtime=lambda: self.sealed.append("runtime"),
                       persist_protected_state=lambda: self.sealed.append("runtime+integrity"))
        account = types.SimpleNamespace(pw_gid=os.getgid(), pw_uid=os.getuid())
        for patcher in (mock.patch.object(self.ns["subprocess"], "run", side_effect=self.host),
                        mock.patch.object(self.ns["pwd"], "getpwnam", return_value=account, create=True),
                        mock.patch.object(self.ns["os"], "chown")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.assertIn("bucket-changed", self.deploy())
        code, _out, err = self.run_main("subscription", "phone")
        self.assertEqual(code, 0, err)
        # Дальше считается только то, что запечатала проверяемая команда.
        self.sealed.clear()

    # Подставной сервер: systemd, проверка конфигурации Xray и программа управления каналом

    def host(self, command: list, **options: object) -> object:
        argv = [str(part) for part in command]
        if argv[0] == self.ns["SYSTEMCTL"]:
            return self.systemd.run(argv)
        self.programs.append(argv)
        if argv[0] == self.ns["XRAY"] and argv[1:3] == ["run", "-test"]:
            if self.real_binary:
                return REAL_RUN([self.real_binary, *argv[1:]], capture_output=True, text=True, timeout=120,
                                check=False)
            return types.SimpleNamespace(returncode=self.xray_code, stdout="", stderr="")
        if argv[0] == str(self.controller):
            return self.control(argv[1:])
        if argv[0] in self.seal_programs and argv[1:] in (["seal"], ["seal-status"], ["check"]):
            # Сами программы на диске: по умолчанию пустые, тест манифеста ставит настоящую.
            # Кроме записи, откат спрашивает у них сверку: seal-status у пакета, check у манифеста.
            result = REAL_RUN(argv, capture_output=True, text=True, timeout=60, check=False)
            if options.get("check") and result.returncode != 0:
                raise subprocess.CalledProcessError(result.returncode, argv)
            return result
        raise AssertionError(f"команда запустила неожиданную программу: {argv}")

    def control(self, arguments: list) -> types.SimpleNamespace:
        """Настоящая kalimera-bucket в этом же процессе: её systemctl - подставной, хранилище - стенд."""
        original = bucket.Channel
        out = io.StringIO()
        with contextlib.redirect_stdout(out), \
                mock.patch.object(bucket, "LOCK_FILE", self.root / "kalimera-bucket.lock"), \
                mock.patch.object(bucket, "fcntl", types.SimpleNamespace(flock=lambda *_a: None, LOCK_EX=2)), \
                mock.patch.object(bucket, "Channel",
                                  lambda settings: original(settings, run=self.systemd.run, settle=0)):
            code = bucket.main(arguments)
        return types.SimpleNamespace(returncode=code, stdout=out.getvalue(), stderr="")

    def controller_calls(self) -> list:
        return [argv[4:] for argv in self.programs if argv[0] == str(self.controller)]

    def candidates(self) -> int:
        """Сколько раз кандидата конфигурации отдавали на проверку Xray."""
        return len([argv for argv in self.programs if argv[0] == self.ns["XRAY"]])

    # Действия владельца и deploy

    def deploy(self, **inventory: object) -> list:
        """Обычный deploy: роль записывает настройки FRONT из inventory и выполняет vless-user sync --no-restart."""
        self.settings = sub.settings(**{**self.vars, **inventory})
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")
        code, out, err = self.run_main("sync", "--no-restart")
        self.assertEqual(code, 0, err)
        return out.split()

    def window(self, *argv: str) -> tuple:
        return self.run_main("bucket", "window", *argv)

    def set_window(self, value: str) -> str:
        code, out, err = self.window(value)
        self.assertEqual(code, 0, out + err)
        return out

    def switch_on(self) -> None:
        code, out, err = self.run_main("bucket", "on")
        self.assertEqual(code, 0, out + err)
        self.assertIn(SERVICE, self.systemd.active)
        # Включение само убирает старые объекты из папки: дальше считаются запросы только проверяемой команды.
        self.stand.forget_requests()

    # Что действует

    def choice(self) -> object:
        return json.loads(self.window_file.read_text(encoding="utf-8")) if self.window_file.is_file() else None

    def service_window(self) -> int:
        config = json.loads(self.service_config.read_text(encoding="utf-8"))
        return config["inbounds"][0]["streamSettings"]["xdriveSettings"]["eagerWindowMs"]

    def bucket_profile(self, name: str = "phone") -> dict:
        own = [profile for profile in self.profiles(self.tokens()[name])
               if channel.short_title(profile["remarks"]) == "BUCKET"]
        self.assertEqual(len(own), 1)
        return own[0]

    def profile_window(self, name: str = "phone") -> int:
        return self.bucket_profile(name)["outbounds"][0]["streamSettings"]["xdriveSettings"]["eagerWindowMs"]

    def windows(self) -> tuple:
        """Окно в конфигурации службы и в профиле -BUCKET устройства, секунды."""
        return self.service_window() // 1000, self.profile_window() // 1000

    def footprint(self) -> tuple:
        """Всё, что команда могла изменить: запись владельца, конфигурация службы, файл подписки.

        Вместе с содержимым - время изменения и номер файла: видна и перезапись теми же байтами.
        """
        marks = []
        for path in (self.window_file, self.service_config, self.sub / self.tokens()["phone"]):
            if path.is_file():
                info = path.stat()
                marks.append((path.read_bytes(), info.st_mtime_ns, info.st_ino))
            else:
                marks.append(None)
        return tuple(marks)

    def contents(self) -> tuple:
        """То же без времени: что в файлах после отката."""
        return tuple(mark[0] if mark else None for mark in self.footprint())


class FormTests(WindowCase):
    """Три формы команды, источник значения и отказы."""

    def test_window_is_shown_with_its_source_and_the_way_to_change_it(self) -> None:
        before = self.footprint()
        code, out, err = self.window()
        self.assertEqual(code, 0, err)
        self.assertIn("Окно активного опроса: 10 с - значение из inventory (front_bucket_eager_seconds); своего "
                      "значения командой не задано.", out)
        self.assertIn("Изменить без deploy: vless-user bucket window СЕКУНДЫ (от 2 до 300). Вернуть значение из "
                      "inventory: vless-user bucket window default.", out)
        # Показ ничего не меняет и не запечатывает.
        self.assertEqual((self.footprint(), self.sealed), (before, []))
        self.set_window("45")
        code, out, err = self.window()
        self.assertEqual(code, 0, err)
        self.assertIn("Окно активного опроса: 45 с - задано командой vless-user bucket window. Без своего значения "
                      "действует значение из inventory (front_bucket_eager_seconds) - 10 с.", out)
        # Настройки FRONT прежнего deploy окна не несут: действует значение программы, и это названо.
        self.set_window("default")
        del self.settings["bucket"]["eager_seconds"]
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")
        code, out, err = self.window()
        self.assertEqual(code, 0, err)
        self.assertIn("Окно активного опроса: 10 с - значение программы (в настройках FRONT окна нет", out)

    def test_seconds_are_set_and_default_returns_the_inventory_value(self) -> None:
        self.assertEqual((self.choice(), self.windows()), (None, (10, 10)))
        out = self.set_window("30")
        self.assertEqual(self.choice(), {"schema": 1, "eager_seconds": 30})
        self.assertEqual(self.windows(), (30, 30))
        self.assertIn("Окно активного опроса канала через бакет: 30 с (было 10 с), задано командой. Deploy его не "
                      "сбросит; вернуть значение из inventory: vless-user bucket window default.", out)
        self.assertIn("получит новое окно при обновлении подписки", out)
        # Изменение сохранено: конфигурация службы входит и в пакет секретов, и в манифест целостности.
        self.assertEqual(self.sealed, ["runtime+integrity"])
        # Границы принимаются, как в проверке роли.
        for seconds in ("2", "300"):
            self.set_window(seconds)
            self.assertEqual(self.windows(), (int(seconds), int(seconds)))
        out = self.set_window("default")
        self.assertIsNone(self.choice())
        self.assertFalse(self.window_file.exists())
        self.assertEqual(self.windows(), (10, 10))
        self.assertIn("Окно активного опроса канала через бакет: 10 с (было 300 с). Своё значение убрано, действует "
                      "значение из inventory (front_bucket_eager_seconds).", out)
        # Остальное в профиле и в конфигурации службы команда не трогает.
        drive = self.bucket_profile()["outbounds"][0]["streamSettings"]["xdriveSettings"]
        self.assertEqual((drive["segmentBytes"], drive["concurrency"], drive["remoteFolder"]),
                         (1048576, 4, channel.FOLDER))

    def test_anything_else_is_refused_before_any_change(self) -> None:
        before = self.footprint()
        for value in ("1", "0", "301", "1000", "abc", "30s", "3.5", "030", "+30", "30;id", "$(id)", "30 40",
                      "default;id", "Default", "", " 30", "٣٠"):
            with self.subTest(value=value):
                code, out, err = self.window(value)
                self.assertEqual(code, 2, out + err)
                self.assertIn(USAGE, err)
                self.assertIn("Ничего не изменено.", err)
        # Значение у другой формы, ключ --hours у window, лишнее слово, число со знаком.
        code, _out, err = self.run_main("bucket", "status", "30")
        self.assertEqual(code, 2)
        self.assertIn("vless-user bucket window [СЕКУНДЫ|default]", err)
        code, _out, err = self.run_main("bucket", "window", "30", "--hours", "2")
        self.assertEqual(code, 2)
        self.assertIn("--hours относится только к on", err)
        for argv in (("30", "40"), ("-5",), ("--default",)):
            self.assertEqual(self.window(*argv)[0], 2, argv)
        self.assertEqual((self.footprint(), self.sealed, self.candidates(), self.systemd.restarts),
                         (before, [], 1, 0))

    def test_state_and_status_name_the_window(self) -> None:
        for argv in (("bucket",), ("bucket", "status")):
            with self.subTest(argv=argv):
                code, out, err = self.run_main(*argv)
                self.assertEqual(code, 0, err)
                self.assertIn("в холодном резерве", out)
                self.assertIn("Окно активного опроса: 10 с - значение из inventory", out)
        self.set_window("45")
        code, out, err = self.run_main("bucket")
        self.assertEqual(code, 0, err)
        self.assertIn("Окно активного опроса: 45 с - задано командой vless-user bucket window.", out)
        # Состояние читается без обращения к хранилищу.
        self.assertEqual(self.stand.count(), 0)

    def test_front_without_the_channel_refuses_the_form(self) -> None:
        self.settings = sub.settings(**dict(self.vars, front_bucket_enabled=False, front_bucket_active=False))
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")
        for argv in (("bucket", "window"), ("bucket", "window", "30")):
            code, _out, err = self.run_main(*argv)
            self.assertEqual(code, 2)
            self.assertIn("Канал через бакет на этом FRONT не подключён", err)
        self.assertIsNone(self.choice())


class DeployTests(WindowCase):
    """Значение из inventory - начальное: deploy своё значение владельца не сбрасывает."""

    def test_deploy_leaves_the_window_set_by_the_command(self) -> None:
        self.set_window("30")
        before = self.footprint()
        version = self.ns["file_etag"]((self.sub / self.tokens()["phone"]).stat())
        # Обычный deploy с прежним значением в inventory: служба и профили не меняются.
        self.assertNotIn("bucket-changed", self.deploy(front_bucket_eager_seconds=10))
        self.assertEqual(self.footprint(), before)
        # Владелец позже поправил и inventory: своё значение всё равно главнее.
        self.assertEqual(self.settings["bucket"]["eager_seconds"], 10)
        self.assertNotIn("bucket-changed", self.deploy(front_bucket_eager_seconds=60))
        self.assertEqual(self.settings["bucket"]["eager_seconds"], 60)
        self.assertEqual(self.footprint(), before)
        self.assertEqual(self.windows(), (30, 30))
        self.assertEqual(self.ns["file_etag"]((self.sub / self.tokens()["phone"]).stat()), version)
        code, out, err = self.window()
        self.assertEqual(code, 0, err)
        self.assertIn("30 с - задано командой vless-user bucket window. Без своего значения действует значение из "
                      "inventory (front_bucket_eager_seconds) - 60 с.", out)
        # Возврат - к нынешнему значению из inventory.
        out = self.set_window("default")
        self.assertEqual(self.windows(), (60, 60))
        self.assertIn("60 с (было 30 с). Своё значение убрано", out)

    def test_without_a_choice_the_inventory_value_is_applied_by_a_deploy(self) -> None:
        self.assertIn("bucket-changed", self.deploy(front_bucket_eager_seconds=45))
        self.assertEqual(self.windows(), (45, 45))
        code, out, _err = self.window()
        self.assertEqual(code, 0)
        self.assertIn("Окно активного опроса: 45 с - значение из inventory", out)

    def test_the_same_value_is_pinned_without_rewriting_anything(self) -> None:
        # Окно то же, что в inventory: меняется только запись владельца. После неё
        # другое значение в inventory окно уже не сдвинет.
        before = self.footprint()
        candidates = self.candidates()
        out = self.set_window("10")
        self.assertIn("Окно активного опроса закреплено командой: 10 с. Само окно прежнее: конфигурация службы "
                      "канала и профили без изменений.", out)
        self.assertEqual(self.choice(), {"schema": 1, "eager_seconds": 10})
        self.assertEqual(self.footprint()[1:], before[1:])
        self.assertEqual((self.candidates(), self.systemd.restarts, self.sealed), (candidates, 0, ["runtime"]))
        self.assertNotIn("bucket-changed", self.deploy(front_bucket_eager_seconds=45))
        self.assertEqual(self.windows(), (10, 10))
        # Своё значение, равное значению из inventory, убирается так же без пересборки.
        self.deploy(front_bucket_eager_seconds=10)
        marks = self.footprint()
        out = self.set_window("default")
        self.assertIn("Своё значение убрано: действует значение из inventory (front_bucket_eager_seconds) - 10 с. "
                      "Само окно прежнее", out)
        self.assertEqual(self.footprint()[1:], marks[1:])


class ColdReserveTests(WindowCase):
    """Холодный резерв остаётся холодным: команда ничего не запускает и в хранилище не ходит."""

    def test_cold_channel_is_not_started_and_the_storage_is_not_asked(self) -> None:
        self.systemd.calls.clear()
        self.programs.clear()
        out = self.set_window("30")
        self.assertEqual(self.windows(), (30, 30))
        # Ни одного запроса к хранилищу, ни одной запущенной или включённой службы.
        self.assertEqual(self.stand.count(), 0)
        self.assertEqual((self.systemd.active, self.systemd.enabled, self.systemd.restarts), (set(), set(), 0))
        for call in self.systemd.calls:
            self.assertIn(call[0], ("is-active", "try-restart"), call)
        # Программу управления каналом команда не вызывает вовсе: только проверка кандидата Xray.
        self.assertEqual(self.controller_calls(), [])
        self.assertEqual(self.candidates(), 1)
        self.assertFalse((self.root / "bucket-state").exists())
        self.assertIn("Служба канала сейчас не запущена: команда её не запускала и к хранилищу не обращалась. "
                      "Новое окно служба получит при включении канала (vless-user bucket on).", out)
        self.assertNotIn("перезапущена", out)
        # Канал включают позже: служба стартует уже с новым окном.
        self.switch_on()
        self.assertEqual(self.service_window(), 30000)


class RunningChannelTests(WindowCase):
    """Включённый канал: запущенная служба получает окно сразу."""

    def test_running_service_is_restarted_once_with_the_new_window(self) -> None:
        self.switch_on()
        seen: list = []
        self.systemd.on_restart = lambda: seen.append(self.service_window())
        out = self.set_window("30")
        # Перезапуск один и после замены конфигурации: служба читает уже новое окно.
        self.assertEqual((self.systemd.restarts, seen), (1, [30000]))
        self.assertIn(SERVICE, self.systemd.active)
        self.assertEqual(self.windows(), (30, 30))
        # Что это значит для подключённых устройств, сказано прямо.
        self.assertIn("Служба канала перезапущена с новым окном: подключения через канал оборвались. Устройство, "
                      "которое сейчас работает через канал, само связь может не вернуть: выключите и включите на нём "
                      "подключение.", out)
        # Канал остаётся включённым, как был, а сама команда к хранилищу не обращается.
        self.assertEqual(self.controller_calls(), [["on"]])
        self.assertEqual(self.stand.count(), 0)
        code, status, err = self.run_main("bucket")
        self.assertEqual(code, 0, err)
        self.assertIn("Канал через бакет включён командой", status)
        self.assertIn("Окно активного опроса: 30 с - задано командой", status)
        self.assertFalse(self.pending.exists())

    def test_channel_switched_off_by_its_timer_during_the_restart_is_not_a_failure(self) -> None:
        self.switch_on()
        run = self.systemd.run

        def timer_first(command: list, **options: object) -> object:
            if [str(part) for part in command[1:2]] == ["try-restart"]:
                # Между проверкой службы и её перезапуском вышел срок включения: таймер
                # канала выключает его сам, без замка vless-user (kalimera-bucket watch).
                self.systemd.run = run
                switched = self.control(["--settings", str(self.settings_file), "--json", "off"])
                self.assertEqual(switched.returncode, 0, switched.stdout)
            return run(command, **options)

        self.systemd.run = timer_first
        code, out, err = self.window("30")
        # Смена состоялась и сохранена; остановленная нарочно служба - не сбой перезапуска.
        self.assertEqual(code, 0, out + err)
        self.assertEqual((self.choice(), self.windows()), ({"schema": 1, "eager_seconds": 30}, (30, 30)))
        self.assertEqual((self.sealed, self.systemd.restarts), (["runtime+integrity"], 0))
        self.assertNotIn(SERVICE, self.systemd.active)
        self.assertIn("Окно активного опроса канала через бакет: 30 с (было 10 с), задано командой.", out)
        self.assertIn("Канал тем временем выключился (вышел срок включения, либо он уснул без трафика): служба "
                      "остановлена, и команда её не запускала. Новое окно служба получит при включении канала "
                      "(vless-user bucket on).", out)
        self.assertNotIn("перезапущена", out)
        self.assertNotIn("journalctl", out + err)
        # Включён ли канал, команда спросила у kalimera-bucket: status к хранилищу не обращается.
        self.assertEqual(self.controller_calls(), [["on"], ["status"]])
        self.assertFalse(self.pending.exists())
        code, status, err = self.run_main("bucket")
        self.assertEqual(code, 0, err)
        self.assertIn("в холодном резерве", status)
        # Служба стартует с новым окном, когда канал включат снова.
        self.switch_on()
        self.assertEqual(self.service_window(), 30000)

    def test_command_that_changes_nothing_rewrites_and_restarts_nothing(self) -> None:
        self.switch_on()
        self.set_window("30")
        before = self.footprint()
        marks = (len(self.writes), list(self.sealed), self.candidates(), self.systemd.restarts)
        code, out, err = self.window("30")
        self.assertEqual(code, 0, err)
        self.assertIn("Без изменений: окно активного опроса уже задано командой - 30 с.", out)
        self.assertEqual(self.footprint(), before)
        self.assertEqual((len(self.writes), self.sealed, self.candidates(), self.systemd.restarts), marks)
        self.assertEqual(self.stand.count(), 0)
        # Возврат к значению из inventory, когда своего значения и так нет.
        self.set_window("default")
        before = self.footprint()
        marks = (len(self.writes), list(self.sealed), self.candidates(), self.systemd.restarts)
        code, out, err = self.window("default")
        self.assertEqual(code, 0, err)
        self.assertIn("Без изменений: своего значения нет, действует значение из inventory "
                      "(front_bucket_eager_seconds) - 10 с.", out)
        self.assertEqual(self.footprint(), before)
        self.assertEqual((len(self.writes), self.sealed, self.candidates(), self.systemd.restarts), marks)

    def test_only_devices_with_the_bucket_profile_get_a_new_subscription_version(self) -> None:
        self.assertEqual(self.run_main("subscription", "tablet")[0], 0)
        self.assertEqual(self.run_main("profiles", "tablet", "main")[0], 0)
        tablet = self.sub / self.tokens()["tablet"]
        phone = self.sub / self.tokens()["phone"]
        versions = (self.ns["file_etag"](phone.stat()), self.ns["file_etag"](tablet.stat()), tablet.read_bytes())
        self.set_window("30")
        # У планшета профиля -BUCKET нет: его подписка не менялась, и версия прежняя.
        self.assertEqual((self.ns["file_etag"](tablet.stat()), tablet.read_bytes()), versions[1:])
        self.assertNotEqual(self.ns["file_etag"](phone.stat()), versions[0])


class FailureTests(WindowCase):
    """Сбой любого шага возвращает всё, как было до команды, и шаг назван."""

    def setUp(self) -> None:
        super().setUp()
        # Прежнее значение - своё, а не из inventory: откат возвращает именно его.
        self.set_window("30")
        self.switch_on()
        self.sealed.clear()
        self.restarted_with: list = []
        self.systemd.on_restart = lambda: self.restarted_with.append(self.service_window())
        self.before = self.footprint()
        self.version = self.ns["file_etag"]((self.sub / self.tokens()["phone"]).stat())

    def refused(self, value: str, step: str) -> str:
        code, out, err = self.window(value)
        self.assertEqual(code, 1, out + err)
        self.assertIn(f"Окно активного опроса не изменено: не выполнен шаг «{step}»", err)
        self.assertIn("Всё возвращено, как было до команды: действует прежнее окно - 30 с.", err)
        self.assertEqual(out, "")
        # Прежнее значение действует везде: запись владельца, служба, профиль.
        self.assertEqual(self.choice(), {"schema": 1, "eager_seconds": 30})
        self.assertEqual(self.windows(), (30, 30))
        self.assertEqual(self.contents(), tuple(mark[0] for mark in self.before))
        # Версия подписки у устройств прежняя: файл возвращён с прежним временем изменения,
        # и vless-user status не покажет устройства отставшими из-за несостоявшейся смены.
        self.assertEqual(self.ns["file_etag"]((self.sub / self.tokens()["phone"]).stat()), self.version)
        self.assertEqual(self.footprint()[2][:2], self.before[2][:2])
        self.assertEqual(self.stand.count(), 0)
        # Доводить нечего: отметки незаконченной смены нет.
        self.assertFalse(self.pending.exists())
        code, shown, _err = self.window()
        self.assertEqual(code, 0)
        self.assertIn("Окно активного опроса: 30 с - задано командой", shown)
        self.assertNotIn("оборвалась", shown)
        return err

    def config_placed_anew(self) -> bool:
        """Конфигурация службы встала на место заново (новый файл) с прежним содержимым."""
        now = self.footprint()[1]
        return now[0] == self.before[1][0] and now[2] != self.before[1][2]

    def test_candidate_refused_by_xray(self) -> None:
        self.xray_code = 1
        for value in ("60", "default"):
            with self.subTest(value=value):
                err = self.refused(value, "сборка конфигурации службы канала")
                self.assertIn("Кандидат конфигурации отклонён Xray", err)
                # До службы и до подписок дело не дошло: ни перезапуска, ни новой версии
                # подписки, ни записи в пакет; конфигурация службы не переписывалась.
                self.assertEqual((self.systemd.restarts, self.sealed, self.footprint()[1:]),
                                 (0, [], self.before[1:]))
                # Конфигурация на месте не менялась: deploy службу из-за этой команды не перезапустит.
                self.assertNotIn(RESTART_LATER, err)

    def test_subscriptions_that_cannot_be_rebuilt(self) -> None:
        rebuild = self.ns["refresh_subscriptions"]
        calls: list = []

        def failing(users: list, settings: dict) -> int:
            calls.append(self.ns["bucket_window"](settings)["seconds"])
            count = rebuild(users, settings)
            if len(calls) == 1:
                # Файлы уже записаны с новым окном, и тут диск кончился.
                self.assertEqual(self.profile_window(), 60000)
                raise OSError(28, "No space left on device")
            return count

        self.ns["refresh_subscriptions"] = failing
        err = self.refused("60", "пересборка подписок")
        self.assertIn("(OSError)", err)
        # Вторая сборка - откат: уже с прежним окном.
        self.assertEqual(calls, [60, 30])
        # Служба новую конфигурацию не читала: перезапуска нет.
        self.assertEqual((self.systemd.restarts, self.sealed), (0, []))
        # Но конфигурация вставала на место дважды, и теперь она новее запуска службы:
        # роль при deploy перезапустит запущенную службу, и сообщение об этом говорит.
        self.assertTrue(self.config_placed_anew())
        self.assertIn("Конфигурация службы канала при этом записана заново, хотя и прежняя: " + RESTART_LATER, err)

    def resealed(self) -> list:
        """Вызовы программ пакета секретов и манифеста целостности из отката."""
        return [argv for argv in self.programs if argv[0] in self.seal_programs]

    def test_service_that_does_not_come_back(self) -> None:
        self.systemd.dies = True
        self.programs.clear()
        err = self.refused("60", "перезапуск службы канала")
        self.assertIn(f"после перезапуска служба не запущена: journalctl -u {SERVICE}", err)
        # Новое состояние к этому шагу уже сохранено: после отката пакет и манифест записаны заново.
        self.assertEqual(self.sealed, ["runtime+integrity"])
        self.assertEqual(self.resealed(), [[program, "seal"] for program in self.seal_programs])
        # Канал по записи kalimera-bucket включён: остановленная служба - именно сбой.
        self.assertEqual(self.controller_calls(), [["status"]])
        # Служба не запущена: перезапускать при deploy нечего.
        self.assertNotIn(RESTART_LATER, err)

    def test_rollback_that_cannot_save_the_returned_state_says_so(self) -> None:
        # Новое состояние сохранено, служба после перезапуска не поднялась, а записать пакет
        # заново по возвращённым файлам не удаётся: в пакете осталось новое окно, и после
        # перезагрузки вернулось бы оно.
        self.systemd.dies = True
        Path(self.seal_programs[0]).write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        self.programs.clear()
        code, out, err = self.window("60")
        self.assertEqual(code, 1, out + err)
        self.assertIn("не выполнен шаг «перезапуск службы канала»", err)
        self.assertIn("Вернуть прежнее состояние удалось не полностью (зашифрованный пакет): проверьте vless-user "
                      "bucket window и выполните на ENTRY kalimera-deploy --resume.", err)
        self.assertNotIn("Всё возвращено", err)
        # Запись и сверка пакета, затем манифест: его запись удалась, сверять нечего.
        self.assertEqual(self.resealed(), [[self.seal_programs[0], "seal"], [self.seal_programs[0], "seal-status"],
                                           [self.seal_programs[1], "seal"]])
        # Сами файлы возвращены, а отметка незаконченной смены остаётся: показ о ней говорит.
        self.assertEqual((self.choice(), self.windows()), ({"schema": 1, "eager_seconds": 30}, (30, 30)))
        self.assertTrue(self.pending.exists())
        self.assertIn("Прошлая смена окна оборвалась, не дойдя до конца", self.window()[1])

    def test_returned_state_that_matches_the_saved_one_is_not_a_leftover(self) -> None:
        # Пакет не записывается (нет доли ключа второго сервера), но сверка говорит, что в нём
        # то же, что возвращено: первый раз он тоже не записался. Возвращать больше нечего.
        def failing() -> None:
            raise subprocess.CalledProcessError(1, ["kalimera-secretctl", "seal"])

        self.ns["persist_protected_state"] = failing
        Path(self.seal_programs[0]).write_text('#!/bin/sh\n[ "$1" = seal-status ] && exit 0\nexit 1\n',
                                               encoding="utf-8")
        self.programs.clear()
        self.refused("60", "сохранение в зашифрованном пакете")
        self.assertEqual(self.resealed(), [[self.seal_programs[0], "seal"], [self.seal_programs[0], "seal-status"],
                                           [self.seal_programs[1], "seal"]])

    def test_state_that_cannot_be_sealed(self) -> None:
        def failing() -> None:
            raise subprocess.CalledProcessError(1, ["kalimera-secretctl", "seal"])

        self.ns["persist_protected_state"] = failing
        self.programs.clear()
        err = self.refused("60", "сохранение в зашифрованном пакете")
        self.assertIn("(CalledProcessError)", err)
        # Перезапуск стоит после сохранения: служба и подключения через канал не тронуты.
        self.assertEqual((self.restarted_with, self.systemd.restarts), ([], 0))
        self.assertIn(SERVICE, self.systemd.active)
        # Пакет или манифест могли успеть сохранить новое: после отката они записаны заново.
        self.assertEqual(self.resealed(), [[program, "seal"] for program in self.seal_programs])
        # Служба запущена, а её конфигурация вставала на место заново: о перезапуске при deploy сказано.
        self.assertTrue(self.config_placed_anew())
        self.assertIn(RESTART_LATER, err)

    def test_running_service_is_restarted_only_after_everything_is_saved(self) -> None:
        order: list = []
        self.ns["persist_protected_state"] = lambda: order.append("сохранено")
        self.systemd.on_restart = lambda: order.append("перезапуск")
        self.set_window("60")
        # Перезапуск может оборвать и подключение, по которому введена команда.
        self.assertEqual(order, ["сохранено", "перезапуск"])

    def test_choice_that_cannot_be_written(self) -> None:
        write = self.ns["atomic_write"]

        def failing(path: Path, data: bytes, mode: int, owner: tuple, mtime_ns: int | None = None) -> None:
            if Path(path) == self.window_file and b"60" in data:
                raise OSError(30, "Read-only file system")
            write(path, data, mode, owner, mtime_ns)

        self.ns["atomic_write"] = failing
        self.programs.clear()
        self.refused("60", "запись своего значения")
        # Ни запись, ни конфигурация службы, ни подписки, ни служба, ни пакет не трогались.
        self.assertEqual((self.systemd.restarts, self.sealed, self.footprint(), self.programs),
                         (0, [], self.before, []))

    def test_interrupted_command_rolls_back_too(self) -> None:
        rebuild = self.ns["refresh_subscriptions"]
        calls: list = []

        def interrupted(users: list, settings: dict) -> int:
            calls.append(True)
            if len(calls) == 1:
                raise KeyboardInterrupt
            return rebuild(users, settings)

        self.ns["refresh_subscriptions"] = interrupted
        with self.assertRaises(KeyboardInterrupt):
            self.window("60")
        self.assertEqual(self.choice(), {"schema": 1, "eager_seconds": 30})
        self.assertEqual(self.windows(), (30, 30))
        self.assertEqual(self.systemd.restarts, 0)


def cut_command(arguments: list) -> None:  # pragma: no cover - выполняется в отдельном процессе
    """Тело отдельного процесса InterruptedTests: bucket window на каталоге родителя и SIGHUP сразу после шага.

    Процесс собирает такой же стенд, как родитель, и переставляет все его пути на
    каталог родителя: команда меняет те самые файлы, с которыми родитель потом
    повторит её. Обработчика SIGHUP у vless-user нет, поэтому процесс завершается,
    не дойдя ни до следующего шага, ни до отката, - как при закрытом сеансе SSH.
    """
    root, value, after, running = Path(arguments[0]), arguments[1], arguments[2], arguments[3] == "on"
    case = WindowCase(methodName="run")
    case.setUp()
    own = case.root

    def moved(item: object) -> object:
        if isinstance(item, Path) and (item == own or own in item.parents):
            return root / item.relative_to(own)
        if isinstance(item, str) and (item == str(own) or item.startswith(f"{own}/")):
            return str(root) + item[len(str(own)):]
        if isinstance(item, list):
            return [moved(part) for part in item]
        return item

    for holder in (case.ns, vars(case)):
        for name, item in list(holder.items()):
            holder[name] = moved(item)
    # Свой каталог стенда больше не нужен, а до обычной уборки процесс не доживёт.
    case.tmp.cleanup()
    if running:
        case.systemd.active.add(SERVICE)
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    step = case.ns[after]

    def cut(*positional: object, **options: object) -> None:
        step(*positional, **options)
        os.kill(os.getpid(), signal.SIGHUP)

    case.ns[after] = cut
    case.window(value)
    raise SystemExit("команда дошла до конца: шаг, после которого её обрывают, не выполнялся")


@unittest.skipIf(os.name == "nt", "нужны сигналы POSIX")
class InterruptedTests(WindowCase):
    """Команду оборвали посреди смены (закрылся сеанс SSH на FRONT): повтор доводит смену до конца."""

    RECORD = {"schema": 1, "eager_seconds": 30}

    def interrupted(self, value: str, after: str) -> None:
        """Выполнить bucket window в отдельном процессе, который получает SIGHUP сразу после шага after.

        На диске остаётся то, что команда успела записать. Подставной systemd этого
        процесса остаётся прежним: служба, как и на сервере, работает с тем, что
        прочитала при запуске.
        """
        program = "import sys, test_bucket_window; test_bucket_window.cut_command(sys.argv[1:])"
        running = "on" if SERVICE in self.systemd.active else "off"
        result = REAL_RUN([sys.executable, "-B", "-c", program, str(self.root), value, after, running],
                          cwd=Path(__file__).parent, capture_output=True, text=True, timeout=300, check=False)
        self.assertEqual(result.returncode, -signal.SIGHUP, (result.stdout + result.stderr)[-2000:])

    def switch_on_long_ago(self) -> None:
        self.switch_on()
        # Служба запущена давно: всё, что команда запишет, новее её запуска.
        self.systemd.started = time.time() - 600

    def finish(self) -> str:
        """Повтор той же команды: всё приведено к одному значению и сохранено, отметки больше нет."""
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.choice(), self.RECORD)
        # До повтора показ называет новое значение по записи и говорит, что смена не закончена.
        for argv in (("bucket", "window"), ("bucket",)):
            code, shown, err = self.run_main(*argv)
            self.assertEqual(code, 0, err)
            self.assertIn("Окно активного опроса: 30 с - задано командой", shown)
            self.assertIn("Прошлая смена окна оборвалась, не дойдя до конца: служба канала и подписки могли остаться "
                          "с прежним окном, а изменение - не попасть в зашифрованный пакет.", shown)
        self.programs.clear()
        out = self.set_window("30")
        self.assertNotIn("Без изменений", out)
        self.assertIn("Прошлая смена окна оборвалась, не дойдя до конца; эта команда привела всё к одному значению. "
                      "Окно активного опроса канала через бакет: 30 с", out)
        self.assertEqual((self.choice(), self.windows()), (self.RECORD, (30, 30)))
        # Что успела сохранить оборванная команда, неизвестно: пакет и манифест записаны заново.
        self.assertEqual(self.sealed, ["runtime+integrity"])
        self.assertFalse(self.pending.exists())
        self.assertNotIn("оборвалась", self.window()[1])
        # Канал повтор не включал, не выключал и не проверял.
        self.assertEqual(self.controller_calls(), [])
        return out

    def check_running(self, after: str, left: tuple) -> None:
        self.switch_on_long_ago()
        seen: list = []
        self.systemd.on_restart = lambda: seen.append(self.service_window())
        self.interrupted("30", after)
        # Запись владельца уже новая; служба и профиль - докуда дошла команда.
        self.assertEqual(self.windows(), left)
        out = self.finish()
        # Служба работала с прежней конфигурацией: перезапущена один раз и читает уже новую.
        self.assertEqual((self.systemd.restarts, seen), (1, [30000]))
        self.assertIn(SERVICE, self.systemd.active)
        self.assertIn("Служба канала перезапущена с новым окном", out)
        # Теперь та же команда и правда ничего не меняет.
        marks = (list(self.sealed), self.systemd.restarts, self.footprint())
        code, again, err = self.window("30")
        self.assertEqual(code, 0, err)
        self.assertIn("Без изменений: окно активного опроса уже задано командой - 30 с.", again)
        self.assertEqual((self.sealed, self.systemd.restarts, self.footprint()), marks)

    def test_hangup_right_after_the_record_is_written(self) -> None:
        self.check_running("write_bucket_window", (10, 10))

    def test_hangup_after_the_service_configuration_is_written(self) -> None:
        self.check_running("sync_bucket_config", (30, 10))

    def test_hangup_before_the_state_is_saved(self) -> None:
        self.check_running("refresh_subscriptions", (30, 30))

    def test_hangup_before_the_service_is_restarted(self) -> None:
        self.check_running("persist_protected_state", (30, 30))

    def test_hangup_after_the_restart_is_not_followed_by_a_second_restart(self) -> None:
        self.switch_on_long_ago()
        self.interrupted("30", "restart_bucket")
        # Перезапуск состоялся в оборванной команде: служба уже читает новую конфигурацию.
        self.systemd.started = time.time()
        out = self.finish()
        self.assertEqual(self.systemd.restarts, 0)
        self.assertIn("Служба канала уже запущена с нынешней конфигурацией: перезапуск не понадобился.", out)
        self.assertNotIn("перезапущена", out)

    def test_cold_channel_retry_saves_what_the_cut_command_did_not(self) -> None:
        # Холодный резерв, всё записано, но в пакет не попало: по одним файлам этого не видно,
        # и без отметки повтор ответил бы «без изменений», а перезагрузка вернула бы прежнее окно.
        self.interrupted("30", "refresh_subscriptions")
        self.assertEqual(self.windows(), (30, 30))
        self.systemd.calls.clear()
        out = self.finish()
        self.assertEqual((self.systemd.restarts, self.systemd.active, self.systemd.enabled), (0, set(), set()))
        self.assertEqual({call[0] for call in self.systemd.calls}, {"is-active"})
        self.assertIn("Служба канала сейчас не запущена: команда её не запускала", out)

    def test_another_value_after_a_hangup_is_applied_in_full(self) -> None:
        self.interrupted("30", "sync_bucket_config")
        self.assertTrue(self.pending.exists())
        out = self.set_window("default")
        self.assertIn("эта команда привела всё к одному значению. Окно активного опроса канала через бакет: 10 с "
                      "(было 30 с). Своё значение убрано, действует значение из inventory", out)
        self.assertEqual((self.choice(), self.windows()), (None, (10, 10)))
        self.assertEqual(self.sealed, ["runtime+integrity"])
        self.assertFalse(self.pending.exists())

    def test_failed_retry_keeps_the_mark(self) -> None:
        self.interrupted("30", "write_bucket_window")
        self.xray_code = 1
        code, _out, err = self.window("30")
        self.assertEqual(code, 1)
        self.assertIn("не выполнен шаг «сборка конфигурации службы канала»", err)
        # Откат вернул то, что было до повтора, - оборванную смену: отметка остаётся.
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.windows(), (10, 10))
        self.xray_code = 0
        self.finish()


class DriftTests(WindowCase):
    """«Без изменений» - это про службу и профили, а не про одну запись владельца."""

    def test_record_that_the_service_and_profiles_do_not_follow(self) -> None:
        # Запись есть, а конфигурация службы и профиль собраны с другим окном: запись
        # поправили мимо команды. Отметки незаконченной смены при этом нет.
        self.window_file.write_text(json.dumps({"schema": 1, "eager_seconds": 30}), encoding="utf-8")
        self.assertEqual(self.windows(), (10, 10))
        code, shown, err = self.window()
        self.assertEqual(code, 0, err)
        self.assertIn("Окно активного опроса: 30 с - задано командой", shown)
        self.assertIn("Конфигурация службы канала сейчас собрана с другим окном - 10 с. Привести службу и подписки к "
                      "одному значению: vless-user bucket window СЕКУНДЫ либо vless-user bucket window default.", shown)
        out = self.set_window("30")
        self.assertNotIn("Без изменений", out)
        self.assertIn("Окно активного опроса канала через бакет: 30 с (было 10 с), задано командой.", out)
        self.assertEqual(self.windows(), (30, 30))
        self.assertEqual(self.sealed, ["runtime+integrity"])
        self.assertNotIn("собрана с другим окном", self.window()[1])
        self.assertFalse(self.pending.exists())

    def test_damaged_record_over_another_window(self) -> None:
        # Окно было задано командой, потом запись испортили: действует значение из inventory,
        # а служба и профили ещё собраны с прежним своим окном.
        self.set_window("30")
        self.switch_on()
        self.sealed.clear()
        self.window_file.write_bytes(b'{"schema": 1, "eager_seconds": 600}')
        code, shown, err = self.window()
        self.assertEqual(code, 0, err)
        self.assertIn("Окно активного опроса: 10 с - значение из inventory", shown)
        self.assertIn("Конфигурация службы канала сейчас собрана с другим окном - 30 с.", shown)
        out = self.set_window("default")
        # Не «само окно прежнее»: служба и профили приведены к значению из inventory.
        self.assertNotIn("Само окно прежнее", out)
        self.assertIn("Окно активного опроса канала через бакет: 10 с (было 30 с). Испорченная запись о своём "
                      "значении убрана, действует значение из inventory (front_bucket_eager_seconds).", out)
        self.assertEqual((self.choice(), self.windows()), (None, (10, 10)))
        self.assertEqual((self.sealed, self.systemd.restarts), (["runtime+integrity"], 1))
        self.assertIn("Служба канала перезапущена с новым окном", out)
        # То же с числом: запись испорчена, служба на 10 с, владелец называет 45.
        self.window_file.write_bytes(b"{")
        out = self.set_window("45")
        self.assertIn("Окно активного опроса канала через бакет: 45 с (было 10 с), задано командой.", out)
        self.assertEqual((self.choice(), self.windows()), ({"schema": 1, "eager_seconds": 45}, (45, 45)))
        # А число, с которым служба уже собрана, только закрепляется: тут окно и правда прежнее.
        self.window_file.write_bytes(b"{")
        restarts = self.systemd.restarts
        out = self.set_window("45")
        self.assertIn("Окно активного опроса закреплено командой: 45 с. Само окно прежнее", out)
        self.assertEqual(self.systemd.restarts, restarts)


class IntegrityTests(WindowCase):
    """Конфигурация службы канала входит в манифест целостности: смена окна не должна выглядеть правкой извне."""

    def setUp(self) -> None:
        super().setUp()
        import test_managed_integrity_reseal as reseal

        if os.name == "nt" or shutil.which("bash") is None or shutil.which("sha256sum") is None:
            self.skipTest("нужны bash и sha256sum")
        # Настоящая awg-managed-integrity роли FRONT; системные пути - во временном каталоге.
        self.manifest = self.root / "integrity" / "managed-files.sha256"
        text = reseal.integrity_text(awg_node_role="front", front_bucket_enabled=True,
                                     front_bucket_config_path=str(self.service_config),
                                     awg_managed_integrity_manifest=str(self.manifest))
        self.integrity = Path(self.seal_programs[1])
        self.integrity.write_text(reseal.sandbox(text, self.root / "system"), encoding="utf-8")
        # Команда сохраняет состояние сама, настоящими функциями.
        self.ns.update(self.saving)

    def check(self) -> int:
        return REAL_RUN([str(self.integrity), "check"], capture_output=True, text=True, timeout=60).returncode

    def sealed_configuration(self) -> str:
        lines = [line for line in self.manifest.read_text(encoding="utf-8").splitlines()
                 if line.endswith(str(self.service_config))]
        self.assertEqual(len(lines), 1)
        return lines[0].split()[0]

    def test_new_configuration_is_sealed_and_is_not_reported_as_drift(self) -> None:
        # Конец deploy: манифест записан с окном из inventory.
        self.assertEqual(REAL_RUN([str(self.integrity), "seal"], timeout=60).returncode, 0)
        before = self.sealed_configuration()
        self.assertEqual(self.check(), 0)
        self.programs.clear()
        self.set_window("30")
        # Пакет секретов, затем манифест - обе программы вызваны самой командой.
        self.assertEqual([argv for argv in self.programs if argv[0] in self.seal_programs],
                         [[program, "seal"] for program in self.seal_programs])
        self.assertEqual(self.check(), 0)
        self.assertNotEqual(self.sealed_configuration(), before)
        # Deploy после команды конфигурацию не меняет: проверка проходит и после него.
        self.assertNotIn("bucket-changed", self.deploy(front_bucket_eager_seconds=30))
        self.assertEqual(self.check(), 0)
        # Своё значение, равное значению из inventory, убирается без пересборки: сохраняется
        # только пакет секретов, манифест не переписывается.
        stamp = self.manifest.stat().st_mtime_ns
        self.programs.clear()
        self.set_window("default")
        self.assertEqual(self.programs, [[self.seal_programs[0], "seal"]])
        self.assertEqual((self.manifest.stat().st_mtime_ns, self.check()), (stamp, 0))
        # Манифест в самом деле следит за файлом: правку мимо команды проверка замечает.
        self.service_config.write_text(self.service_config.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        self.assertNotEqual(self.check(), 0)

    def test_manifest_that_cannot_be_written_returns_the_previous_window(self) -> None:
        self.assertEqual(REAL_RUN([str(self.integrity), "seal"], timeout=60).returncode, 0)
        self.set_window("30")
        before = self.contents()
        # Манифест проверяется, но не записывается: так выглядит сбой seal на сервере.
        self.integrity.write_text("#!/usr/bin/env bash\n[[ \"$1\" == check ]] && exit 0\nexit 1\n", encoding="utf-8")
        code, out, err = self.window("60")
        self.assertEqual(code, 1, out + err)
        self.assertIn("не выполнен шаг «сохранение в зашифрованном пакете» (CalledProcessError)", err)
        self.assertEqual((self.contents(), self.windows()), (before, (30, 30)))
        # Манифест по-прежнему сходится с возвращёнными файлами: откат сверил его сам.
        self.assertIn("Всё возвращено, как было до команды", err)
        # Канал в холодном резерве: перезапускать при deploy нечего.
        self.assertNotIn(RESTART_LATER, err)


class DamagedStateTests(WindowCase):
    """Испорченная запись владельца vless-user не ломает: она не учитывается, и об этом сказано."""

    BROKEN = (b"{", b"[]", b"null", b"\xff\xfe\x00", b'{"schema": 1}', b'{"schema": 2, "eager_seconds": 30}',
              b'{"schema": 1, "eager_seconds": 1}', b'{"schema": 1, "eager_seconds": 301}',
              b'{"schema": 1, "eager_seconds": "30"}', b'{"schema": 1, "eager_seconds": 30.5}',
              b'{"schema": 1, "eager_seconds": true}', b"[" * 100000)

    def test_damaged_record_is_ignored_with_the_inventory_value_in_effect(self) -> None:
        for content in self.BROKEN:
            with self.subTest(content=content[:40]):
                self.window_file.write_bytes(content)
                self.assertEqual(self.ns["bucket_window_choice"](), (None, True))
                # Остальные команды работают, как без записи: deploy, список, подписки.
                self.assertNotIn("bucket-changed", self.deploy())
                self.assertEqual(self.run_main("list")[0], 0)
                self.assertEqual(self.run_main("subscription-refresh")[0], 0)
                self.assertEqual(self.windows(), (10, 10))
                code, out, err = self.window()
                self.assertEqual(code, 0, err)
                self.assertIn("Окно активного опроса: 10 с - значение из inventory", out)
                self.assertIn("Запись о своём значении (bucket-window.json) испорчена или вне пределов 2-300 с: она "
                              "не учитывается.", out)
                code, out, err = self.run_main("bucket")
                self.assertEqual(code, 0, err)
                self.assertIn("испорчена или вне пределов", out)
        self.assertEqual(self.stand.count(), 0)

    def test_record_that_stops_the_state_copy_is_named(self) -> None:
        # Архив с файлом состояния, который не разбирается как словарь JSON, установщик
        # отклоняет целиком: копия пользователей и ссылок на ENTRY перестаёт обновляться.
        # Команда говорит об этом ровно тогда, когда установщик такой архив не принимает.
        names = tuple(dict.fromkeys((*deploy.FRONT_STATE_FILES, "bucket-window.json")))
        line = ("Пока запись не разбирается, копия состояния FRONT на ENTRY не обновляется: в ней остаются прежние "
                "пользователи и ссылки подписки.")
        verdicts = []
        for content in self.BROKEN:
            with self.subTest(content=content[:40]):
                self.window_file.write_bytes(content)
                with mock.patch.object(deploy, "FRONT_STATE_FILES", names):
                    try:
                        deploy.parse_front_state(state_archive(content), ORIGIN)
                        refused = False
                    except ValueError:
                        refused = True
                verdicts.append(refused)
                for argv in (("bucket", "window"), ("bucket",)):
                    code, out, err = self.run_main(*argv)
                    self.assertEqual(code, 0, err)
                    self.assertIn("испорчена или вне пределов", out)
                    self.assertEqual(line in out, refused, out)
        # Среди примеров есть и те, и другие.
        self.assertEqual({True, False}, set(verdicts))
        # Каталог на месте файла роль в архив не кладёт: копии он не мешает.
        self.window_file.unlink()
        self.window_file.mkdir()
        self.assertNotIn(line, self.window()[1])

    def test_damaged_record_is_replaced_or_removed_by_the_command(self) -> None:
        self.window_file.write_bytes(b"{")
        before = self.footprint()
        out = self.set_window("default")
        self.assertIn("Испорченная запись о своём значении убрана: действует значение из inventory "
                      "(front_bucket_eager_seconds) - 10 с. Само окно прежнее", out)
        self.assertFalse(self.window_file.exists())
        self.assertEqual(self.footprint()[1:], before[1:])
        self.window_file.write_bytes(b'{"schema": 1, "eager_seconds": 100000}')
        self.set_window("20")
        self.assertEqual((self.choice(), self.windows()), ({"schema": 1, "eager_seconds": 20}, (20, 20)))
        self.assertNotIn("испорчена", self.window()[1])

    def test_record_that_cannot_be_read_is_reported_the_same_way(self) -> None:
        # На месте файла каталог: чтение отказывает, команды работают.
        self.window_file.mkdir()
        self.assertEqual(self.ns["bucket_window_choice"](), (None, True))
        self.assertNotIn("bucket-changed", self.deploy())
        code, out, err = self.window()
        self.assertEqual(code, 0, err)
        self.assertIn("испорчена или вне пределов", out)
        # Задать значение поверх каталога нельзя: отказ назван, окно прежнее.
        code, _out, err = self.window("30")
        self.assertEqual(code, 1)
        self.assertIn("не выполнен шаг «запись своего значения»", err)
        self.assertEqual(self.windows(), (10, 10))

    def test_valid_record_is_the_only_one_that_counts(self) -> None:
        self.assertEqual(self.ns["bucket_window_choice"](), (None, False))
        for seconds in (2, 10, 300):
            self.window_file.write_text(json.dumps({"schema": 1, "eager_seconds": seconds}), encoding="utf-8")
            self.assertEqual(self.ns["bucket_window_choice"](), (seconds, False))
            channel_settings = self.ns["bucket_channel"](self.settings)
            self.assertEqual(self.ns["xdrive_settings"](channel_settings)["eagerWindowMs"], seconds * 1000)
        # Настройки из inventory команда и чтение записи не меняют.
        self.assertEqual(self.settings["bucket"]["eager_seconds"], 10)


class BundleTests(WindowCase):
    """Пакет резервов несёт действующее окно, а канал другого каскада команда не трогает."""

    # Основной каскад принимает канал только с адресом хранилища по HTTPS.
    ENDPOINT = "https://storage.example.invalid"

    def bundle(self, *names: str) -> tuple:
        code, block, err = self.run_main("bundle", *names)
        self.assertEqual(code, 0, err)
        return block, err

    def test_bundle_carries_the_window_in_effect(self) -> None:
        block, _err = self.bundle("phone")
        carried = batch.block_document(block)["buckets"]["phone"]["streamSettings"]["xdriveSettings"]
        self.assertEqual(carried["eagerWindowMs"], 10000)
        self.set_window("45")
        # В inventory по-прежнему 10 с: в пакет идёт то, что действует.
        block, _err = self.bundle("phone")
        carried = batch.block_document(block)["buckets"]["phone"]["streamSettings"]["xdriveSettings"]
        self.assertEqual(carried["eagerWindowMs"], 45000)
        # Другой каскад (со своими доменами) принимает такой пакет и отдаёт устройству это окно.
        main = channel.BucketCascade(methodName="run")
        main.VARS, main.DOMAINS = {}, channel.RESERVE_DOMAINS
        main.setUp()
        self.addCleanup(main.doCleanups)
        code, _out, err = main.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        emergency = main.profiles(main.tokens()["phone"])[-1]
        self.assertEqual(channel.short_title(emergency["remarks"]), "RESERVE-BUCKET")
        self.assertEqual(emergency["outbounds"][0]["streamSettings"]["xdriveSettings"]["eagerWindowMs"], 45000)

    def test_channel_of_another_cascade_keeps_its_own_window(self) -> None:
        # Резервный каскад с окном 60 с отдал свой канал в подписку этого каскада.
        other = channel.BucketCascade(methodName="run")
        other.VARS = dict(channel.RESERVE_BUCKET_VARS, front_bucket_eager_seconds=60)
        other.DOMAINS = channel.RESERVE_DOMAINS
        other.setUp()
        self.addCleanup(other.doCleanups)
        code, block, err = other.run_main("bundle", "phone")
        self.assertEqual(code, 0, err)
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        stored = self.ns["RESERVES_FILE"].read_bytes()

        def reserve_window() -> int:
            copies = [profile for profile in self.profiles(self.tokens()["phone"])
                      if channel.short_title(profile["remarks"]) == "RESERVE-BUCKET"]
            self.assertEqual(len(copies), 1)
            return copies[0]["outbounds"][0]["streamSettings"]["xdriveSettings"]["eagerWindowMs"]

        self.assertEqual((self.profile_window(), reserve_window()), (10000, 60000))
        out = self.set_window("30")
        # Свой канал получил новое окно, копия канала резервного каскада осталась, как пришла.
        self.assertEqual((self.profile_window(), reserve_window()), (30000, 60000))
        self.assertEqual(self.ns["RESERVES_FILE"].read_bytes(), stored)
        self.assertEqual(self.ns["load_reserve_buckets"]()["phone"]["streamSettings"]["xdriveSettings"]
                         ["eagerWindowMs"], 60000)
        # Одна строка о копии этого канала в подписке другого каскада - только когда окно изменилось.
        line = ("Если канал этого каскада входит в подписку другого каскада (профиль -RESERVE-BUCKET), там окно "
                "прежнее: выдайте пакет заново (vless-user bundle ИМЯ...) и примите его на том каскаде (vless-user "
                "bundle-import).")
        self.assertEqual(out.count(line), 1)
        self.assertNotIn("RESERVE-BUCKET", self.set_window("30"))
        self.assertNotIn("RESERVE-BUCKET", self.window()[1])


class StateCopyTests(unittest.TestCase):
    """Своё значение лежит в зашифрованном каталоге и входит в копию состояния FRONT на ENTRY."""

    def setUp(self) -> None:
        self.defaults = uplink.load_defaults()
        self.tasks = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
        self.named = {task.get("name"): task for task in self.tasks}

    def test_record_is_a_state_file_of_its_own_in_the_sealed_directory(self) -> None:
        self.assertEqual(self.defaults["front_bucket_window_path"], "{{ front_xray_state_dir }}/bucket-window.json")
        # Не client-settings.json: его роль записывает из inventory при каждом deploy.
        self.assertNotEqual(self.defaults["front_bucket_window_path"],
                            self.defaults["front_vless_client_settings_path"])
        self.assertIn({"name": "bucket-window.json", "path": "{{ front_bucket_window_path }}"},
                      self.defaults["front_state_files"])
        source = MANAGER.read_text(encoding="utf-8")
        self.assertIn("BUCKET_WINDOW_FILE = Path({{ front_bucket_window_path | "
                      "default('/usr/local/etc/xray/bucket-window.json') | to_json }})", source)
        # Шаблон настроек по-прежнему несёт только значение из inventory.
        template = (ROOT / "roles/front/templates/vless-client-settings.json.j2").read_text(encoding="utf-8")
        self.assertIn('"eager_seconds": {{ front_bucket_eager_seconds | default(10) | int }},', template)
        self.assertNotIn("bucket_window", template)

    def test_role_restores_the_record_before_the_configuration_is_built_and_never_writes_it(self) -> None:
        names = [task.get("name") for task in self.tasks]
        restore = self.named["Восстановление: состояние VLESS из копии на ENTRY"]
        self.assertEqual(restore["loop"], "{{ front_state_files }}")
        self.assertIs(restore["ansible.builtin.copy"]["force"], False)
        self.assertLess(names.index(restore["name"]),
                        names.index("Синхронизация: пользователей с конфигурацией Xray-core"))
        self.assertIn("{% for item in front_state_files %}", READER.read_text(encoding="utf-8"))
        # Кроме восстановления из копии и удаления вместе с каналом, роль файл не трогает.
        touching = [task["name"] for task in self.tasks if "front_bucket_window_path" in json.dumps(task)]
        self.assertEqual(touching, ["Проверка: настройки канала через бакет",
                                    "Удаление: канал через бакет при отключении"])
        self.assertIn("front_bucket_window_path is match('^/')",
                      self.named["Проверка: настройки канала через бакет"]["ansible.builtin.assert"]["that"])

    def test_record_goes_away_with_the_channel(self) -> None:
        removal = self.named["Удаление: канал через бакет при отключении"]
        self.assertIn("{{ front_bucket_window_path }}", removal["loop"])
        self.assertIn("not (front_bucket_active | bool)", removal["when"])
        # Путь по умолчанию проходит защиту задачи: удаляется только файл JSON в каталоге Xray.
        guard = re.search(r"item is match\('(\^/usr/local/etc/xray/[^']+)'\)", " ".join(removal["when"])).group(1)
        self.assertRegex("/usr/local/etc/xray/bucket-window.json", guard)

    def test_installer_takes_the_copy_with_the_record(self) -> None:
        # Вторая половина копии состояния - на ENTRY: установщик разбирает архив роли по
        # своему списку имён. Файл, которого в списке нет, он считает неожиданным и
        # отклоняет архив целиком: с первой смены окна копия перестала бы обновляться.
        record = (json.dumps({"schema": 1, "eager_seconds": 30}, indent=2) + "\n").encode("utf-8")
        try:
            state = deploy.parse_front_state(state_archive(record), ORIGIN)
        except ValueError as error:
            self.fail(f"установщик отклонил копию состояния FRONT с записью окна: {error}")
        self.assertEqual(state.files["bucket-window.json"], record)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "restore"
            target.mkdir()
            deploy.unpack_front_state(state, target)
            # Отсюда запись берёт задача роли «Восстановление: состояние VLESS из копии на ENTRY».
            self.assertEqual((target / "state" / "bucket-window.json").read_bytes(), record)

    @unittest.skipUnless(ANSIBLE_PLAYBOOK and os.name != "nt", "нужен ansible-playbook")
    def test_real_ansible_reads_the_record_and_restores_it_on_another_server(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        work = Path(directory.name)
        old, new, fetched = work / "old", work / "new", work / "fetched"
        for path in (old, new, fetched):
            path.mkdir()
        record = json.dumps({"schema": 1, "eager_seconds": 30}) + "\n"
        (old / "bucket-window.json").write_text(record, encoding="utf-8")
        (old / "users.json").write_text(json.dumps({"schema": 1, "users": direct.USERS}), encoding="utf-8")

        def variables(base: Path, **extra: object) -> dict:
            return {"front_relay_enabled": True,
                    "front_state_files": [{"name": item["name"], "path": str(base / item["name"])}
                                          for item in self.defaults["front_state_files"]],
                    "front_vless_decryption_path": str(base / "vless-decryption"),
                    "front_vless_encryption_path": str(base / "vless-encryption"),
                    "front_letsencrypt_dir": str(base / "letsencrypt"), **extra}

        def play(tasks: list, values: dict) -> None:
            for task in tasks:
                for key, value in task.items():
                    if key.startswith("ansible.builtin.") and isinstance(value, dict):
                        value.pop("owner", None)
                        value.pop("group", None)
                task.pop("no_log", None)
            path = work / "play.yml"
            path.write_text(yaml.safe_dump([{"name": "Стенд", "hosts": "localhost", "connection": "local",
                                             "gather_facts": False, "vars": values, "tasks": tasks}],
                                           allow_unicode=True, sort_keys=False), encoding="utf-8")
            environment = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False",
                               ANSIBLE_INVENTORY_UNPARSED_WARNING="False", ANSIBLE_HOME=str(work / "home"),
                               ANSIBLE_LOCAL_TEMP=str(work / "tmp"), ANSIBLE_REMOTE_TEMP=str(work / "tmp"))
            result = REAL_RUN([ANSIBLE_PLAYBOOK, "-i", "localhost,", str(path)], capture_output=True, text=True,
                              cwd=work, env=environment, timeout=300, check=False)
            self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-2500:])

        play(yaml.safe_load(READER.read_text(encoding="utf-8")),
             variables(old, front_state_staging_dir=str(work), front_state_output_dir=str(fetched),
                       front_state_archive_path=str(work / "front-state.tgz")))
        with tarfile.open(fetched / "front-state.tgz", mode="r:gz") as archive:
            members = {member.name.lstrip("./"): member for member in archive if member.isfile()}
            self.assertIn("state/bucket-window.json", members)
            copied = archive.extractfile(members["state/bucket-window.json"]).read().decode("utf-8")
        self.assertEqual(copied, record)
        # Новый сервер: запись из копии встаёт на место; та, что на сервере уже есть, не заменяется.
        unpacked = work / "unpacked"
        (unpacked / "state").mkdir(parents=True)
        (unpacked / "state" / "bucket-window.json").write_text(copied, encoding="utf-8")
        restore = [self.named["Восстановление: состояние VLESS из копии на ENTRY"]]
        play(json.loads(json.dumps(restore)), variables(new, front_restore_state_dir=str(unpacked)))
        self.assertEqual((new / "bucket-window.json").read_text(encoding="utf-8"), record)
        (new / "bucket-window.json").write_text('{"schema": 1, "eager_seconds": 45}\n', encoding="utf-8")
        play(json.loads(json.dumps(restore)), variables(new, front_restore_state_dir=str(unpacked)))
        self.assertEqual(json.loads((new / "bucket-window.json").read_text(encoding="utf-8"))["eager_seconds"], 45)


class ReplaceFrontTests(login.KeyPlaceCase):
    """--replace-front: своё окно на новый сервер не переносится, и установщик говорит об этом сразу."""

    FRONT = login.FrontByKeyTests.FRONT
    replace_front = login.FrontByKeyTests.replace_front
    REMINDER = "На прежнем FRONT окно активного опроса канала через бакет задано командой: "

    def keep_copy(self, record: bytes) -> None:
        """Копия состояния FRONT на ENTRY с записью окна: там, где её ищет замена FRONT."""
        archive = state_archive(record)
        login.deploy.save_front_state(self.root, self.vault_password, archive,
                                      login.deploy.parse_front_state(archive, ORIGIN), ORIGIN, "198.51.100.5")

    def reminders(self) -> list:
        return [line for line in self.output if self.REMINDER in line]

    def test_window_set_by_command_is_named_with_the_command_to_set_it_again(self) -> None:
        self.keep_copy(b'{"schema": 1, "eager_seconds": 30}\n')
        self.assertTrue(self.replace_front("root", str(self.key_file)))
        self.assertEqual(self.reminders(), [
            self.REMINDER + "30 с (по копии состояния FRONT на ENTRY). На новый сервер оно не переносится: "
            "после замены задайте его заново (vless-user bucket window 30)."])
        # Сказано до первого вопроса о новом сервере: владелец ещё может отложить замену.
        self.assertLess(self.position(self.REMINDER), self.position("? IP-адрес или DNS-имя нового FRONT"))

    def test_nothing_is_said_without_a_usable_record_of_the_owner(self) -> None:
        # Копии нет вовсе; затем записи, которые сама команда vless-user не учитывает.
        self.assertTrue(self.replace_front("root", str(self.key_file)))
        self.assertEqual(self.reminders(), [])
        for record in (b'{"schema": 1, "eager_seconds": 1000}\n', b'{"schema": 1, "eager_seconds": 1}\n',
                       b'{"schema": 2, "eager_seconds": 30}\n', b'{"schema": 1, "eager_seconds": true}\n',
                       b'{"schema": 1, "eager_seconds": "30"}\n', b'{}\n'):
            with self.subTest(record=record):
                self.keep_copy(record)
                self.assertIsNone(login.deploy.front_bucket_window_in_copy(self.root, self.vault_password))
        self.keep_copy(b'{"schema": 1, "eager_seconds": 300}\n')
        self.assertEqual(login.deploy.front_bucket_window_in_copy(self.root, self.vault_password), 300)


class EntryFormsTests(unittest.TestCase):
    """Те же формы с ENTRY: показ - просмотр, смена - ключом изменений, остальное через канал не идёт."""

    ACCEPTED = (["vless-user", "bucket", "window", "2"], ["vless-user", "bucket", "window", "30"],
                ["vless-user", "bucket", "window", "300"], ["vless-user", "bucket", "window", "default"])
    HOSTILE = (["vless-user", "bucket", "window", "30;id"], ["vless-user", "bucket", "window", "$(id)"],
               ["vless-user", "bucket", "window", "`id`"], ["vless-user", "bucket", "window", "30 40"],
               ["vless-user", "bucket", "window", "-30"], ["vless-user", "bucket", "window", "+30"],
               ["vless-user", "bucket", "window", "030"], ["vless-user", "bucket", "window", "0"],
               ["vless-user", "bucket", "window", "1e2"], ["vless-user", "bucket", "window", "0x1e"],
               ["vless-user", "bucket", "window", "3.5"], ["vless-user", "bucket", "window", "1000"],
               ["vless-user", "bucket", "window", "30\n"], ["vless-user", "bucket", "window", "Default"],
               ["vless-user", "bucket", "window", "default", "--yes"], ["vless-user", "bucket", "window", "30", "40"],
               ["vless-user", "bucket", "window", "--settings", "/etc/shadow"],
               ["vless-user", "bucket", "window", "30", "--hours", "2"],
               ["vless-user", "bucket", "window", "../../etc/passwd"], ["vless-user", "bucket", "status", "30"],
               ["vless-user", "bucket", "window", "٣٠"])

    def test_forms_are_known_on_both_ends_of_the_channel(self) -> None:
        # Одна и та же программа сверяет форму на ENTRY и ещё раз на FRONT.
        for role in ("entry", "front"):
            classify = remote.program(role)["classify"]
            with self.subTest(role=role):
                self.assertEqual(classify(["vless-user", "bucket", "window"]), ("view", False))
                for argv in self.ACCEPTED:
                    self.assertEqual(classify(argv), ("admin", False), argv)
                for argv in self.HOSTILE:
                    self.assertIsNone(classify(argv), argv)
        # Прежние формы канала идут, как шли.
        classify = remote.program("front")["classify"]
        self.assertEqual(classify(["vless-user", "bucket"]), ("view", False))
        self.assertEqual(classify(["vless-user", "bucket", "on", "--hours", "12"]), ("admin", False))
        # Форму, которую пропустил канал, принимает и шлюз администратора на FRONT:
        # аргументы vless-user он не разбирает и передаёт программе.
        if os.name != "nt" and remote.BASH is not None:
            with tempfile.TemporaryDirectory() as directory:
                gateway = remote.FakeGateway(Path(directory), "front")
                for argv in (["vless-user", "bucket", "window"], *self.ACCEPTED):
                    with self.subTest(gateway=argv):
                        self.assertTrue(gateway.accepts(*argv), gateway.run(*argv).stderr.decode())

    def test_shell_on_entry_asks_for_the_password_only_for_a_change(self) -> None:
        # Оболочка ENTRY спрашивает у программы канала, какая это форма (classify):
        # показ окна идёт без пароля, смена - с паролем sudo, остальное - отказ.
        namespace = remote.program("entry")

        def kind(*arguments: str) -> tuple:
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["kalimera-remote", "classify", "vless-user", "bucket", *arguments]), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                try:
                    code = namespace["main"]()
                except SystemExit as stop:
                    code = stop.code
            return code, out.getvalue().strip()

        self.assertEqual(kind("window"), (0, "view"))
        self.assertEqual(kind("window", "30"), (0, "admin"))
        self.assertEqual(kind("window", "default"), (0, "admin"))
        self.assertEqual(kind("window", "30;id"), (2, "refused"))

    def test_help_of_the_channel_names_the_forms(self) -> None:
        text = remote.program("entry")["FORMS_TEXT"]
        self.assertIn("vless-user bucket [status|window]", text.split("Изменения, профили и ссылки")[0])
        self.assertIn("bucket on [--hours ЧАСЫ]|off|check|window СЕКУНДЫ|window default",
                      text.split("Изменения, профили и ссылки")[1])

    def test_program_on_front_checks_the_value_itself(self) -> None:
        # Шлюз FRONT аргументы vless-user не разбирает: значение сверяет сама программа.
        source = MANAGER.read_text(encoding="utf-8")
        body = source[source.index("def command_bucket_window("):source.index("def command_bucket(")]
        check = body.index('re.fullmatch(r"[1-9][0-9]{0,2}", value)')
        for change in ("write_bucket_window(wanted)", "sync_bucket_config(users, settings)", "restart_bucket()"):
            self.assertLess(check, body.index(change), change)
        self.assertIn('choices=("status", "on", "off", "check", "window")', source)


class RealXrayTests(WindowCase):
    """Настоящий Xray обеих закреплённых версий: что выдаёт команда и как служба получает окно."""

    def setUp(self) -> None:
        self.binaries = direct.xray_binaries()
        if not self.binaries:
            self.skipTest("KALIMERA_TEST_XRAY не задан")
        generated = REAL_RUN([self.binaries[0], "vlessenc"], capture_output=True, text=True, timeout=60).stdout
        tail = generated.split("ML-KEM-768", 1)[1]
        decryption = tail.split('"decryption": "', 1)[1].split('"', 1)[0]
        encryption = tail.split('"encryption": "', 1)[1].split('"', 1)[0]
        # Ключ REALITY выхода на ENTRY: настоящий, иначе Xray не примет конфигурацию.
        pair = REAL_RUN([self.binaries[0], "x25519"], capture_output=True, text=True, timeout=60).stdout
        found = re.search(r"(?mi)^(?:Password|Public ?key)[^:]*:\s*(\S+)", pair)
        self.assertIsNotNone(found, pair)
        # Имя списка правил freedom для сервера стенда: программу спрашивают здесь,
        # пока место subprocess.run не занял подставной сервер.
        self.rules = direct.freedom_rules_name(self.binaries[0])
        self.extra = {"front_vless_encryption": encryption, "front_vless_decryption": decryption,
                      "front_bucket_listen_port": channel.free_port(),
                      "front_bucket_metrics_port": channel.free_port(),
                      "front_entry_reality_public_key": found.group(1)}
        # Кандидата конфигурации при каждой смене проверяет настоящий Xray, как на сервере.
        self.real_binary = self.binaries[0]
        super().setUp()
        self.processes: list = []
        self.addCleanup(self.stop_all)

    def stop_all(self) -> None:
        for process in self.processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)

    def start(self, binary: str, config: dict, name: str) -> subprocess.Popen:
        path = self.root / f"{name}.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        log = open(self.root / f"{name}.log", "wb")
        self.addCleanup(log.close)
        process = subprocess.Popen([binary, "run", "-c", str(path)], stdout=log, stderr=subprocess.STDOUT)
        self.processes.append(process)
        return process

    def log(self, name: str) -> str:
        return (self.root / f"{name}.log").read_text(encoding="utf-8", errors="replace")[-1500:]

    def test_both_versions_accept_what_the_command_issues(self) -> None:
        for binary in self.binaries:
            self.real_binary = binary
            for value, seconds in (("2", 2), ("300", 300), ("default", 10)):
                with self.subTest(binary=binary, window=value):
                    self.set_window(value)
                    self.assertEqual(self.windows(), (seconds, seconds))
                    profile = self.root / "issued-profile.json"
                    profile.write_text(json.dumps(self.bucket_profile()), encoding="utf-8")
                    for path in (self.service_config, profile):
                        result = REAL_RUN([binary, "run", "-test", "-c", str(path)], capture_output=True, text=True,
                                          timeout=120, check=False)
                        self.assertEqual(result.returncode, 0, result.stdout[-600:] + result.stderr[-600:])
        # Проверка конфигурации в хранилище не ходит, команда - тоже.
        self.assertEqual(self.stand.count(), 0)

    def test_running_service_gets_the_new_window(self) -> None:
        target = channel.QuietServer(("127.0.0.1", 0), channel.Target)
        threading.Thread(target=target.serve_forever, daemon=True).start()
        self.addCleanup(target.server_close)
        self.addCleanup(target.shutdown)
        port = target.server_address[1]
        servers: list = []

        def launch() -> None:
            # Служба канала: вход и окно - из конфигурации, которую записал vless-user.
            # На стенде нет ENTRY, поэтому выход ведёт прямо к сайту на 127.0.0.1. Список
            # правил назван так, как его называет версия сервера стенда.
            config = json.loads(self.service_config.read_text(encoding="utf-8"))
            config["outbounds"] = [{"tag": "direct", "protocol": "freedom", "settings": {self.rules: [
                {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": str(port)}]}}]
            config.pop("routing", None)
            servers.append(self.start(self.binaries[0], config, f"server-{len(servers)}"))

        def stop() -> None:
            servers[-1].terminate()
            servers[-1].wait(timeout=10)

        self.systemd.on_start, self.systemd.on_stop = launch, stop
        self.systemd.on_restart = lambda: (stop(), launch())
        # Короткое окно на обеих сторонах: через несколько секунд тишины опрос редеет.
        self.set_window("2")
        self.switch_on()
        # Профиль устройства остаётся прежним, с окном 2 с: разницу после команды даёт только служба.
        profile = self.bucket_profile()
        socks = channel.free_port()
        profile["inbounds"] = [dict(profile["inbounds"][0], port=socks)]
        profile["log"] = {"loglevel": "warning"}

        def connect(name: str) -> subprocess.Popen:
            client = self.start(self.binaries[-1], profile, name)
            time.sleep(2)
            self.assertIsNone(client.poll(), self.log(name))
            return client

        def lists_after_a_pause() -> float:
            """Запросов списка в секунду через 4-8 с после передачи: окно 2 с к этому времени закрыто."""
            self.assertEqual(channel.through_socks(socks, port, 100, 120), 100)
            time.sleep(4)
            self.stand.forget_requests()
            time.sleep(4)
            return self.stand.count(kind="LIST") / 4

        client = connect("client")
        before = lists_after_a_pause()
        out = self.set_window("30")
        self.assertEqual((self.systemd.restarts, len(servers)), (1, 2))
        self.assertEqual(self.service_window(), 30000)
        self.assertIn("выключите и включите на нём подключение", out)
        # Устройство делает то, что советует команда: подключение выключено и включено.
        client.terminate()
        client.wait(timeout=10)
        connect("client-again")
        after = lists_after_a_pause()
        # Служба опрашивает хранилище уже с окном 30 с: через 4-8 с после передачи
        # запросов списка заметно больше, чем было с окном 2 с.
        self.assertGreater(after, before * 2, (before, after))
        self.assertEqual(self.stand.refused, [])
        # Сервер стенда не получил настройки, которую его версия считает устаревшей.
        for number in range(len(servers)):
            self.assertNotIn("deprecated", (self.root / f"server-{number}.log").read_text(encoding="utf-8",
                                                                                         errors="replace"))


if __name__ == "__main__":
    unittest.main()
